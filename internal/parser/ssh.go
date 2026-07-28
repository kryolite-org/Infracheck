package parser

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func parseSSHConfig(path string, result *Result) {
	if result.SSHData == nil {
		result.SSHData = &types.SSHData{
			PermitRootLogin:      "not-found",
			PasswordAuth:         "not-found",
			PubkeyAuth:           "not-found",
			Port:                 "not-found",
			PermitEmptyPasswords: "not-found",
		}
	}
	sd := result.SSHData
	sd.File = path

	parseSSHFile(path, sd)

	configDir := filepath.Dir(path)
	dropInDir := configDir + "/sshd_config.d"
	if entries, err := filepath.Glob(dropInDir + "/*.conf"); err == nil {
		sort.Strings(entries)
		for _, entry := range entries {
			parseSSHFile(entry, sd)
		}
	}

	parseSSHRuntimeConfig(sd)
}

func parseSSHRuntimeConfig(sd *types.SSHData) {
	out, err := exec.Command("sshd", "-T").Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		key := strings.ToLower(parts[0])
		value := strings.ToLower(strings.Join(parts[1:], " "))

		switch key {
		case "permitrootlogin":
			sd.PermitRootLogin = value
		case "passwordauthentication":
			sd.PasswordAuth = value
		case "pubkeyauthentication":
			sd.PubkeyAuth = value
		case "port":
			sd.Port = value
		case "protocol":
			sd.Protocol = value
		case "maxauthtries":
			sd.MaxAuthTries = strings.TrimSpace(parts[1])
		case "clientaliveinterval":
			sd.ClientAliveInterval = strings.TrimSpace(parts[1])
		case "permitemptypasswords":
			sd.PermitEmptyPasswords = value
		}
	}
}

func parseSSHFile(path string, sd *types.SSHData) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}

		key := strings.ToLower(parts[0])
		value := strings.ToLower(strings.Join(parts[1:], " "))

		switch key {
		case "permitrootlogin":
			sd.PermitRootLogin = value
		case "passwordauthentication":
			sd.PasswordAuth = value
		case "pubkeyauthentication":
			sd.PubkeyAuth = value
		case "port":
			sd.Port = value
		case "protocol":
			sd.Protocol = value
		case "maxauthtries":
			sd.MaxAuthTries = strings.TrimSpace(parts[1])
		case "clientaliveinterval":
			sd.ClientAliveInterval = strings.TrimSpace(parts[1])
		case "permitemptypasswords":
			sd.PermitEmptyPasswords = value
		case "include":
			globPath := value
			if !filepath.IsAbs(globPath) {
				globPath = filepath.Dir(path) + "/" + globPath
			}
			if matches, err := filepath.Glob(globPath); err == nil {
				sort.Strings(matches)
				for _, m := range matches {
					parseSSHFile(m, sd)
				}
			}
		}
	}
}

func findSSHConfigs(dir string) []string {
	candidates := []string{
		dir + "/sshd_config",
		dir + "/.ssh/sshd_config",
		"/etc/ssh/sshd_config",
	}
	var found []string
	for _, p := range candidates {
		if fileExists(p) {
			found = append(found, p)
		}
	}
	return found
}
