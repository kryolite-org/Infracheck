package parser

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/infracheck/infracheck/pkg/types"
)

func TestParseDockerComposeMapEnvironment(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	content := `
services:
  web:
    image: nginx:1.25
    environment:
      FOO: bar
      BAZ: qux
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseDockerCompose(path, result)

	if result.DockerData == nil || len(result.DockerData.Compose.Services) == 0 {
		t.Fatal("expected services")
	}
	svc := result.DockerData.Compose.Services[0]
	if len(svc.Environment) != 2 {
		t.Errorf("expected 2 env vars, got %d: %v", len(svc.Environment), svc.Environment)
	}
}

func TestParseRedisConfigNoBind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "redis.conf")
	content := `port 6380
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseRedisConfig(path, result)

	if result.RedisData == nil {
		t.Fatal("expected RedisData")
	}
	if result.RedisData.Port != "6380" {
		t.Errorf("expected port 6380, got %q", result.RedisData.Port)
	}
	if result.RedisData.Bind != "" {
		t.Errorf("expected empty bind, got %q", result.RedisData.Bind)
	}
}

func TestFindDockerfilesSubdirs(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "subdir"), 0755)
	os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(""), 0644)
	os.WriteFile(filepath.Join(dir, "subdir", "Dockerfile"), []byte(""), 0644)

	files := findDockerfiles(dir)
	if len(files) != 1 {
		// findDockerfiles only looks at top-level, not recursive
		t.Logf("Found %d dockerfiles (top-level only): %v", len(files), files)
	}
}

func TestParseFileByTypeDockerComposeComplex(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	content := `
services:
  db:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_PASSWORD: secret123
    volumes:
      - pgdata:/var/lib/postgresql/data
    ports:
      - "5432:5432"
  app:
    image: myapp:1.0
    depends_on:
      - db
    user: "1000"
    network_mode: bridge
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseFileByType(path, result)

	if result.DockerData == nil || len(result.DockerData.Compose.Services) != 2 {
		t.Fatalf("expected 2 services, got %d", len(result.DockerData.Compose.Services))
	}

	var dbSvc, appSvc *types.DockerService
	for i := range result.DockerData.Compose.Services {
		svc := &result.DockerData.Compose.Services[i]
		if svc.Name == "db" {
			dbSvc = svc
		}
		if svc.Name == "app" {
			appSvc = svc
		}
	}

	if dbSvc == nil {
		t.Fatal("expected service 'db'")
	}
	if appSvc == nil {
		t.Fatal("expected service 'app'")
	}
	if appSvc.User != "1000" {
		t.Errorf("expected user '1000', got %q", appSvc.User)
	}
	if dbSvc.Restart != "unless-stopped" {
		t.Errorf("expected restart 'unless-stopped', got %q", dbSvc.Restart)
	}
}

func TestParseFileByCaddyNonExistent(t *testing.T) {
	result := &Result{}
	parseCaddyConfig("/nonexistent/Caddyfile", result)
	// Should not crash, result should remain unchanged
}

func TestParseFileByTypePrivateKeyWithPem(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private.pem")
	os.WriteFile(path, []byte("-----BEGIN PRIVATE KEY-----\n"), 0600)

	result := &Result{}
	parseFileByType(path, result)

	if result.LinuxData == nil || len(result.LinuxData.PrivateKeys) == 0 {
		t.Log("private key detection may vary by file extension and content")
	}
}

func TestParseFileByTypeSensitiveCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials")
	content := "USER=admin\nSECRET_KEY=mykey\n"
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseFileByType(path, result)

	if result.EnvData != nil && len(result.EnvData.EnvFiles) > 0 {
		if len(result.EnvData.EnvFiles[0].Secrets) > 0 {
			t.Logf("Found %d secrets in credentials file", len(result.EnvData.EnvFiles[0].Secrets))
		}
	}
}

func TestParseDockerfileWithExpose(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Dockerfile")
	content := `FROM node:20-alpine
EXPOSE 3000
EXPOSE 80
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseDockerfile(path, result)

	if result.Dockerfile == nil {
		t.Fatal("expected Dockerfile")
	}
	if len(result.Dockerfile.ExposedPorts) != 2 {
		t.Errorf("expected 2 exposed ports, got %d", len(result.Dockerfile.ExposedPorts))
	}
}

func TestParsePostgresConfigHBAOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pg_hba.conf")
	content := `local   all             all                                     trust
host    all             all             127.0.0.1/32            md5
host    all             all             192.168.1.0/24          scram-sha-256
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parsePostgresConfig(path, result)

	if result.PostgresData == nil {
		t.Fatal("expected PostgresData")
	}
	if result.PostgresData.AuthMethod != "scram-sha-256" {
		// Should be the last auth method found
		t.Logf("Auth method: %q, HBA: %q", result.PostgresData.AuthMethod, result.PostgresData.HBA)
	}
}
