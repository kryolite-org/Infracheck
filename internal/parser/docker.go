package parser

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
	"gopkg.in/yaml.v3"
)

func parseDockerCompose(path string, result *Result) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var compose struct {
		Version  string `yaml:"version"`
		Services map[string]struct {
			Image       string      `yaml:"image"`
			Ports       []string    `yaml:"ports"`
			Volumes     []string    `yaml:"volumes"`
			Environment interface{} `yaml:"environment"`
			Privileged  bool        `yaml:"privileged"`
			User        string      `yaml:"user"`
			Restart     string      `yaml:"restart"`
			HealthCheck struct {
				Test []string `yaml:"test"`
			} `yaml:"healthcheck"`
			NetworkMode string `yaml:"network_mode"`
			Deploy      struct {
				Resources struct {
					Limits struct {
						CPUs   string `yaml:"cpus"`
						Memory string `yaml:"memory"`
					} `yaml:"limits"`
				} `yaml:"resources"`
			} `yaml:"deploy"`
			Secrets []string `yaml:"secrets"`
		} `yaml:"services"`
	}

	if err := yaml.Unmarshal(data, &compose); err != nil {
		return
	}

	dc := &types.DockerCompose{
		Version:  compose.Version,
		Services: make([]types.DockerService, 0, len(compose.Services)),
	}

	for name, svc := range compose.Services {
		envVars := parseEnvironment(svc.Environment)

		hasHealthCheck := false
		if svc.HealthCheck.Test != nil && len(svc.HealthCheck.Test) > 0 {
			hasHealthCheck = true
		}

		ds := types.DockerService{
			Name:        name,
			Image:       svc.Image,
			Ports:       svc.Ports,
			Volumes:     svc.Volumes,
			Environment: envVars,
			Privileged:  svc.Privileged,
			User:        svc.User,
			Restart:     svc.Restart,
			HealthCheck: hasHealthCheck,
			NetworkMode: svc.NetworkMode,
			CPULimit:    svc.Deploy.Resources.Limits.CPUs,
			MemoryLimit: svc.Deploy.Resources.Limits.Memory,
			Secrets:     svc.Secrets,
		}
		dc.Services = append(dc.Services, ds)
	}

	if result.DockerData == nil {
		result.DockerData = &types.DockerData{}
	}
	result.DockerData.Compose = dc
}

func parseDockerRuntime(result *Result) {
	if runtime.GOOS != "linux" {
		return
	}

	if _, err := exec.LookPath("docker"); err != nil {
		return
	}

	containers := parseRunningContainers()
	images := parseDockerImages()

	if result.DockerData == nil {
		result.DockerData = &types.DockerData{}
	}
	result.DockerData.Containers = containers
	result.DockerData.Images = images
}

func parseRunningContainers() []types.DockerContainer {
	cmd := exec.Command("docker", "ps", "--format", "{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}

	var containers []types.DockerContainer
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, line := range lines {
		parts := strings.SplitN(line, "|", 4)
		if len(parts) < 4 {
			continue
		}

		container := types.DockerContainer{
			ID:     parts[0],
			Name:   parts[1],
			Image:  parts[2],
			Status: parts[3],
		}

		details := inspectContainer(parts[0])
		if details != nil {
			container.Privileged = details.Privileged
			container.Ports = details.Ports
			container.Mounts = details.Mounts
			container.User = details.User
		}

		containers = append(containers, container)
	}
	return containers
}

func inspectContainer(id string) *types.DockerContainer {
	format := "{{.HostConfig.Privileged}}|{{.HostConfig.Binds}}|{{.Config.User}}|{{.HostConfig.PidMode}}|{{.HostConfig.CapAdd}}|{{.HostConfig.CapDrop}}|{{.HostConfig.ReadonlyRootfs}}"
	cmd := exec.Command("docker", "inspect", id, "--format", format)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}

	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 7)
	if len(parts) < 3 {
		return nil
	}

	container := &types.DockerContainer{}
	container.Privileged = parts[0] == "true"
	container.User = strings.TrimSpace(parts[2])
	container.HostPID = strings.TrimSpace(parts[3]) == "host"
	container.ReadonlyRootfs = len(parts) > 6 && parts[6] == "true"

	mountsStr := strings.Trim(parts[1], "[]")
	if mountsStr != "" {
		mounts := strings.Split(mountsStr, " ")
		container.Mounts = mounts
		for _, m := range mounts {
			if strings.Contains(m, "/var/run/docker.sock") {
				container.HasDockerSock = true
			}
		}
	}

	if len(parts) > 4 {
		capAdd := strings.Trim(parts[4], "[]")
		if capAdd != "" && capAdd != "<nil>" {
			container.CapAdd = parseCapList(capAdd)
		}
	}
	if len(parts) > 5 {
		capDrop := strings.Trim(parts[5], "[]")
		if capDrop != "" && capDrop != "<nil>" {
			container.CapDrop = parseCapList(capDrop)
		}
	}

	return container
}

func parseCapList(s string) []string {
	var caps []string
	for _, c := range strings.Split(s, " ") {
		c = strings.TrimSpace(c)
		if c != "" {
			caps = append(caps, c)
		}
	}
	return caps
}

func parseDockerImages() []types.DockerImage {
	cmd := exec.Command("docker", "images", "--format", "{{.ID}}|{{.Tag}}|{{.Size}}|{{.CreatedAt}}")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}

	var images []types.DockerImage
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, line := range lines {
		parts := strings.SplitN(line, "|", 4)
		if len(parts) < 4 {
			continue
		}
		images = append(images, types.DockerImage{
			ID:        parts[0],
			Tag:       parts[1],
			Size:      parseSize(parts[2]),
			CreatedAt: parts[3],
		})
	}
	return images
}

func parseEnvironment(env interface{}) []string {
	if env == nil {
		return nil
	}
	switch v := env.(type) {
	case []interface{}:
		result := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				result = append(result, s)
			}
		}
		return result
	case map[string]interface{}:
		result := make([]string, 0, len(v))
		for k, val := range v {
			result = append(result, k+"="+fmt.Sprintf("%v", val))
		}
		return result
	case map[interface{}]interface{}:
		result := make([]string, 0, len(v))
		for k, val := range v {
			result = append(result, fmt.Sprintf("%v=%v", k, val))
		}
		return result
	}
	return nil
}

func parseSize(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	var size int64
	fmt.Sscanf(s, "%d", &size)
	return size
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func findComposeFiles(dir string) []string {
	var files []string
	for _, name := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml"} {
		path := filepath.Join(dir, name)
		if fileExists(path) {
			files = append(files, path)
		}
	}
	return files
}
