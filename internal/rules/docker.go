package rules

import (
	"fmt"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func CheckDockerCompose(data *types.DockerData) []types.Finding {
	if data == nil || data.Compose == nil {
		return nil
	}

	var findings []types.Finding

	for _, svc := range data.Compose.Services {
		findings = append(findings, checkDockerService(svc)...)
	}

	for _, c := range data.Containers {
		findings = append(findings, checkDockerContainer(c)...)
	}

	for _, img := range data.Images {
		findings = append(findings, checkDockerImage(img)...)
	}

	return findings
}

func checkDockerService(svc types.DockerService) []types.Finding {
	var findings []types.Finding

	if svc.Image == "" {
		return findings
	}

	if strings.HasSuffix(svc.Image, ":latest") || !strings.Contains(svc.Image, ":") {
		findings = append(findings, types.Finding{
			ID:               "DOCK-SVC-001",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityMedium,
			Title:            "Service uses 'latest' tag",
			Description:      fmt.Sprintf("Service '%s' uses image '%s' without a specific version tag", svc.Name, svc.Image),
			Risk:             "Using 'latest' can lead to unexpected updates and breaks reproducibility across environments",
			Solution:         "Pin a specific version tag: image: myapp:1.2.3 instead of image: myapp:latest",
			Reference:        "https://docs.docker.com/develop/dev-best-practices/",
			File:             fmt.Sprintf("service: %s", svc.Name),
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP2,
		})
	}

	if svc.Privileged {
		findings = append(findings, types.Finding{
			ID:               "DOCK-SVC-002",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityCritical,
			Title:            "Container runs in privileged mode",
			Description:      fmt.Sprintf("Service '%s' runs with privileged: true", svc.Name),
			Risk:             "Privileged containers have full host access, breaking container isolation",
			Solution:         "Remove privileged: true. If specific capabilities are needed, use cap_add with only required capabilities",
			Reference:        "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities",
			File:             fmt.Sprintf("service: %s", svc.Name),
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP0,
		})
	}

	if svc.User == "" || svc.User == "root" {
		findings = append(findings, types.Finding{
			ID:               "DOCK-SVC-003",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityHigh,
			Title:            "Service runs as root or no USER specified",
			Description:      fmt.Sprintf("Service '%s' runs as root user", svc.Name),
			Risk:             "Running as root inside a container increases the risk of host compromise if the container is breached",
			Solution:         "Add 'user: 1000:1000' to the service definition or use a non-root user in the Dockerfile",
			Reference:        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#user",
			File:             fmt.Sprintf("service: %s", svc.Name),
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}

	if len(svc.Ports) > 0 {
		for _, port := range svc.Ports {
			parts := strings.SplitN(port, ":", 3)
			exposed := false
			if len(parts) == 2 {
				exposed = true
			} else if len(parts) == 3 && (parts[0] == "" || parts[0] == "0.0.0.0") {
				exposed = true
			}
			if exposed {
				findings = append(findings, types.Finding{
					ID:               "DOCK-SVC-004",
					Category:         types.CategoryDocker,
					Severity:         types.SeverityMedium,
					Title:            "Port exposed on all interfaces",
					Description:      fmt.Sprintf("Service '%s' exposes port '%s' on 0.0.0.0", svc.Name, port),
					Risk:             "Binding to 0.0.0.0 exposes the container to all network interfaces, including public ones. This might be unintended",
					Solution:         "Bind to specific IP, e.g., '127.0.0.1:8080:8080' instead of '8080:8080'",
					Reference:        "https://docs.docker.com/compose/compose-file/#ports",
					File:             fmt.Sprintf("service: %s", svc.Name),
					EstimatedFixTime: "5 min",
					Difficulty:       types.DifficultyEasy,
					Priority:         types.PriorityP2,
				})
			}
		}
	}

	for _, vol := range svc.Volumes {
		if strings.Contains(vol, "/") || strings.Contains(vol, ".") {
			if strings.HasPrefix(vol, "/") || strings.HasPrefix(vol, "./") || strings.HasPrefix(vol, "../") {
				findings = append(findings, types.Finding{
					ID:               "DOCK-SVC-005",
					Category:         types.CategoryDocker,
					Severity:         types.SeverityHigh,
					Title:            "Host bind mount detected",
					Description:      fmt.Sprintf("Service '%s' uses host bind mount: %s", svc.Name, vol),
					Risk:             "Bind mounts give the container access to host filesystem, increasing risk if container is compromised",
					Solution:         "Prefer Docker volumes over bind mounts. If bind mounts are needed, ensure read-only: 'volume:ro'",
					Reference:        "https://docs.docker.com/storage/bind-mounts/",
					File:             fmt.Sprintf("service: %s", svc.Name),
					EstimatedFixTime: "30 min",
					Difficulty:       types.DifficultyMedium,
					Priority:         types.PriorityP1,
				})
			}
		}
	}

	if svc.Restart == "always" || svc.Restart == "unless-stopped" {
		// This is acceptable, just informational
		findings = append(findings, types.Finding{
			ID:               "DOCK-SVC-006",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityInfo,
			Title:            "Service restart policy configured",
			Description:      fmt.Sprintf("Service '%s' uses restart policy: %s", svc.Name, svc.Restart),
			Risk:             "No direct security risk. Verify this is intentional",
			Solution:         "Confirm that the restart policy is appropriate for this service",
			Reference:        "https://docs.docker.com/compose/compose-file/#restart",
			File:             fmt.Sprintf("service: %s", svc.Name),
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP3,
		})
	}

	if !svc.HealthCheck {
		findings = append(findings, types.Finding{
			ID:               "DOCK-SVC-007",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityLow,
			Title:            "Service missing health check",
			Description:      fmt.Sprintf("Service '%s' does not have a healthcheck configured", svc.Name),
			Risk:             "Without health checks, Docker cannot determine if the service is running correctly",
			Solution:         "Add a healthcheck to the service definition",
			Reference:        "https://docs.docker.com/compose/compose-file/#healthcheck",
			File:             fmt.Sprintf("service: %s", svc.Name),
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP3,
		})
	}

	if svc.CPULimit == "" && svc.MemoryLimit == "" {
		findings = append(findings, types.Finding{
			ID:               "DOCK-SVC-008",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityLow,
			Title:            "Service missing resource limits",
			Description:      fmt.Sprintf("Service '%s' has no CPU or memory limits configured", svc.Name),
			Risk:             "Without resource limits, a single container can consume all host resources, causing denial of service",
			Solution:         "Add deploy.resources.limits with CPU and memory constraints",
			Reference:        "https://docs.docker.com/compose/compose-file/#resources",
			File:             fmt.Sprintf("service: %s", svc.Name),
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP3,
		})
	}

	for _, env := range svc.Environment {
		if containsSecretKey(env) {
			findings = append(findings, types.Finding{
				ID:               "DOCK-SVC-009",
				Category:         types.CategorySecrets,
				Severity:         types.SeverityCritical,
				Title:            "Secret exposed in docker-compose environment",
				Description:      fmt.Sprintf("Service '%s' has potential secret in environment: %s", svc.Name, env),
				Risk:             "Secrets in docker-compose files are visible to anyone with access to the file and are stored in plain text",
				Solution:         "Use Docker secrets or an external secret manager instead of plain text environment variables",
				Reference:        "https://docs.docker.com/compose/use-secrets/",
				File:             fmt.Sprintf("service: %s", svc.Name),
				EstimatedFixTime: "1 hour",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP0,
			})
		}
	}

	if svc.Secrets != nil {
		findings = append(findings, types.Finding{
			ID:               "DOCK-SVC-010",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityInfo,
			Title:            "Service uses Docker secrets",
			Description:      fmt.Sprintf("Service '%s' uses Docker secrets", svc.Name),
			Risk:             "Good practice detected. Verify secrets are properly managed",
			Solution:         "Ensure secrets are stored in a secure secret store",
			Reference:        "https://docs.docker.com/compose/use-secrets/",
			File:             fmt.Sprintf("service: %s", svc.Name),
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP3,
		})
	}

	if svc.NetworkMode == "host" {
		findings = append(findings, types.Finding{
			ID:               "DOCK-SVC-011",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityHigh,
			Title:            "Service uses host network mode",
			Description:      fmt.Sprintf("Service '%s' uses network_mode: host", svc.Name),
			Risk:             "Host network mode shares the host's network stack, bypassing Docker network isolation",
			Solution:         "Use a custom Docker network instead of host mode",
			Reference:        "https://docs.docker.com/compose/compose-file/#network_mode",
			File:             fmt.Sprintf("service: %s", svc.Name),
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP1,
		})
	}

	return findings
}

func checkDockerContainer(c types.DockerContainer) []types.Finding {
	var findings []types.Finding

	if c.Privileged {
		findings = append(findings, types.Finding{
			ID:               "DOCK-CON-001",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityCritical,
			Title:            "Running container uses privileged mode",
			Description:      fmt.Sprintf("Container '%s' (image: %s) is running in privileged mode", c.Name, c.Image),
			Risk:             "The container has full access to the host, breaking security isolation",
			Solution:         "Stop and recreate container without --privileged flag. Use specific capabilities instead",
			Reference:        "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities",
			File:             c.Name,
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP0,
		})
	}

	for _, mount := range c.Mounts {
		mount = strings.TrimSpace(mount)
		if mount != "" {
			findings = append(findings, types.Finding{
				ID:               "DOCK-CON-002",
				Category:         types.CategoryDocker,
				Severity:         types.SeverityHigh,
				Title:            "Running container has bind mounts",
				Description:      fmt.Sprintf("Container '%s' has bind mount: %s", c.Name, mount),
				Risk:             "Bind mounts expose host filesystem to the container",
				Solution:         "Use Docker volumes instead of bind mounts when possible",
				Reference:        "https://docs.docker.com/storage/bind-mounts/",
				File:             c.Name,
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP1,
			})
		}
	}

	if c.HasDockerSock {
		findings = append(findings, types.Finding{
			ID:               "DOCK-CON-003",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityCritical,
			Title:            "Docker socket is mounted inside container",
			Description:      fmt.Sprintf("Container '%s' has /var/run/docker.sock mounted", c.Name),
			Risk:             "Mounting the Docker socket gives the container full control over the host Docker daemon, enabling container escape",
			Solution:         "Remove the docker.sock bind mount. Use Docker API proxies or specific Docker-outside-of-Docker setups instead",
			Reference:        "https://docs.docker.com/engine/security/security/#docker-daemon-attack-surface",
			File:             c.Name,
			EstimatedFixTime: "1 hour",
			Difficulty:       types.DifficultyHard,
			Priority:         types.PriorityP0,
		})
	}

	if len(c.CapAdd) > 0 {
		dangerousCaps := []string{"SYS_ADMIN", "NET_ADMIN", "SYS_MODULE", "SYS_RAWIO",
			"SYS_PTRACE", "SYS_BOOT", "SYS_TIME", "LINUX_IMMUTABLE", "ALL"}
		hasDangerous := false
		for _, cap := range c.CapAdd {
			for _, dc := range dangerousCaps {
				if cap == dc {
					hasDangerous = true
					break
				}
			}
			if hasDangerous {
				break
			}
		}
		if hasDangerous {
			findings = append(findings, types.Finding{
				ID:               "DOCK-CON-004",
				Category:         types.CategoryDocker,
				Severity:         types.SeverityHigh,
				Title:            "Container has dangerous Linux capabilities",
				Description:      fmt.Sprintf("Container '%s' has added capabilities: %s", c.Name, strings.Join(c.CapAdd, ", ")),
				Risk:             "Extra capabilities reduce container isolation and can allow privilege escalation to the host",
				Solution:         "Drop all capabilities with --cap-drop=ALL and add only required ones. Avoid SYS_ADMIN, SYS_MODULE, NET_ADMIN",
				Reference:        "https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities",
				File:             c.Name,
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP1,
			})
		}
	}

	if c.HostPID {
		findings = append(findings, types.Finding{
			ID:               "DOCK-CON-005",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityHigh,
			Title:            "Container uses host PID namespace",
			Description:      fmt.Sprintf("Container '%s' shares the host PID namespace", c.Name),
			Risk:             "Host PID namespace allows the container to see all processes on the host, enabling privilege escalation",
			Solution:         "Remove --pid=host flag. Use a dedicated PID namespace for container isolation",
			Reference:        "https://docs.docker.com/engine/reference/run/#pid-settings---pid",
			File:             c.Name,
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP1,
		})
	}

	if !c.ReadonlyRootfs && !c.Privileged {
		findings = append(findings, types.Finding{
			ID:               "DOCK-CON-006",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityMedium,
			Title:            "Container has writable root filesystem",
			Description:      fmt.Sprintf("Container '%s' root filesystem is writable", c.Name),
			Risk:             "A writable root filesystem allows attackers to modify system binaries and configuration if they breach the container",
			Solution:         "Run container with --read-only flag and use tmpfs mounts for writable directories",
			Reference:        "https://docs.docker.com/engine/reference/run/#read-only-mounts",
			File:             c.Name,
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP2,
		})
	}

	return findings
}

func shortID(id string) string {
	if len(id) >= 12 {
		return id[:12]
	}
	if id != "" {
		return id
	}
	return "<unknown>"
}

func checkDockerImage(img types.DockerImage) []types.Finding {
	var findings []types.Finding

	if img.Tag == "latest" || img.Tag == "<none>" {
		findings = append(findings, types.Finding{
			ID:               "DOCK-IMG-001",
			Category:         types.CategoryDocker,
			Severity:         types.SeverityMedium,
			Title:            "Docker image uses 'latest' tag",
			Description:      fmt.Sprintf("Image '%s' uses tag: %s", shortID(img.ID), img.Tag),
			Risk:             "Images tagged 'latest' can lead to unpredictable deployments",
			Solution:         "Use specific version tags for all images",
			Reference:        "https://docs.docker.com/develop/dev-best-practices/",
			File:             shortID(img.ID),
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP2,
		})
	}

	return findings
}

func containsSecretKey(env string) bool {
	upper := strings.ToUpper(env)
	secretKeys := []string{"PASSWORD", "SECRET", "TOKEN", "API_KEY", "API_SECRET",
		"ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL", "AUTH_TOKEN", "JWT"}
	for _, sk := range secretKeys {
		if strings.Contains(upper, sk) && strings.Contains(env, "=") {
			parts := strings.SplitN(env, "=", 2)
			if len(parts) == 2 {
				val := parts[1]
				if val != "" && val != "\"\"" && !strings.HasPrefix(val, "${") && !strings.HasPrefix(val, "$(") {
					return true
				}
			}
		}
	}
	return false
}
