package parser

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

type Result struct {
	DockerData   *types.DockerData
	Dockerfile   *types.DockerfileData
	LinuxData    *types.LinuxData
	NginxData    *types.NginxData
	CaddyData    *types.CaddyData
	SSHData      *types.SSHData
	PostgresData *types.PostgresData
	RedisData    *types.RedisData
	TLSData      []types.TLSData
	EnvData      *types.EnvData
	Secrets      []types.SecretsData
}

func Parse(target string) (*Result, error) {
	result := &Result{}

	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}

	if info.IsDir() {
		if err := parseDir(target, result); err != nil {
			return nil, err
		}
	} else {
		if err := parseFile(target, result); err != nil {
			return nil, err
		}
	}

	return result, nil
}

func parseDir(dir string, result *Result) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if entry.IsDir() {
			if ShouldSkipDir(entry.Name()) {
				continue
			}
			continue
		}
		path := filepath.Join(dir, entry.Name())
		parseFileByType(path, result)
	}

	parseDockerRuntime(result)
	parseLinuxSystem(dir, result)

	return nil
}

func parseFile(path string, result *Result) error {
	return parseFileByType(path, result)
}

func parseFileByType(path string, result *Result) error {
	name := filepath.Base(path)

	switch name {
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		parseDockerCompose(path, result)
	case "Dockerfile", "Dockerfile.dockerignore":
		parseDockerfile(path, result)
	case "nginx.conf", "nginx.conf.template":
		parseNginxConfig(path, result)
	case "Caddyfile":
		parseCaddyConfig(path, result)
	case "sshd_config":
		parseSSHConfig(path, result)
	case "pg_hba.conf", "postgresql.conf":
		parsePostgresConfig(path, result)
	case "redis.conf", "valkey.conf":
		parseRedisConfig(path, result)
	case ".env", ".env.local", ".env.production", ".env.development":
		parseEnvFile(path, result)
	default:
		if isCertFile(name) {
			parseTLSCert(path, result)
		}
		if isPrivateKey(name) {
			parsePrivateKey(path, result)
		}
		if isSensitiveFile(name, path) {
			parseSensitiveFile(path, result)
		}
	}

	parseSecrets(path, result)

	return nil
}

func isCertFile(name string) bool {
	ext := filepath.Ext(name)
	return ext == ".crt" || ext == ".pem" || ext == ".cert" || ext == ".cer"
}

func isPrivateKey(name string) bool {
	ext := filepath.Ext(name)
	base := name
	if ext != "" {
		base = name[:len(name)-len(ext)]
	}
	privateKeyNames := map[string]bool{
		"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
		"private": true, "key": true, "privatekey": true, "secret": true,
	}
	if privateKeyNames[base] || privateKeyNames[name] {
		return true
	}
	return ext == ".key"
}

func isSensitiveFile(name, path string) bool {
	sensitive := []string{".env", ".env.local", ".env.production", ".credentials", ".aws", ".gcp", "credentials", "secret"}
	for _, s := range sensitive {
		if name == s {
			return true
		}
	}
	if strings.HasSuffix(name, ".env") && name != ".env" {
		return true
	}
	return false
}
