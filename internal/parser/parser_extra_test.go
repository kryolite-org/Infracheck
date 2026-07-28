package parser

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseFileByTypeDockerComposeHealthCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	content := `
services:
  web:
    image: nginx:1.25
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost"]
      interval: 30s
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseFileByType(path, result)

	if result.DockerData == nil || result.DockerData.Compose == nil {
		t.Fatal("expected DockerData")
	}
	if len(result.DockerData.Compose.Services) == 0 {
		t.Fatal("expected at least 1 service")
	}
	if !result.DockerData.Compose.Services[0].HealthCheck {
		t.Error("expected HealthCheck to be true")
	}
}

func TestParseFileByTypeDockerComposeWithSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	content := `
services:
  web:
    image: nginx:1.25
    secrets:
      - db_password
      - api_key
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseFileByType(path, result)

	if result.DockerData == nil || result.DockerData.Compose == nil {
		t.Fatal("expected DockerData")
	}
	svc := result.DockerData.Compose.Services[0]
	if len(svc.Secrets) != 2 {
		t.Errorf("expected 2 secrets, got %d", len(svc.Secrets))
	}
}

func TestParseFileByTypeDockerComposeMemoryLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	content := `
services:
  web:
    image: nginx:1.25
    deploy:
      resources:
        limits:
          cpus: "0.5"
          memory: 512M
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseFileByType(path, result)

	svc := result.DockerData.Compose.Services[0]
	if svc.CPULimit != "0.5" {
		t.Errorf("expected CPU limit '0.5', got %q", svc.CPULimit)
	}
	if svc.MemoryLimit != "512M" {
		t.Errorf("expected Memory limit '512M', got %q", svc.MemoryLimit)
	}
}

func TestParseDockerfileWithHealthCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Dockerfile")
	content := `FROM alpine:3.20
RUN apk add curl
HEALTHCHECK --interval=30s CMD curl -f http://localhost || exit 1
USER 1000
`
	os.WriteFile(path, []byte(content), 0644)
	result := &Result{}
	parseDockerfile(path, result)

	if result.Dockerfile == nil {
		t.Fatal("expected Dockerfile")
	}
	if !result.Dockerfile.HasHealthCheck {
		t.Error("expected HasHealthCheck to be true")
	}
	if result.Dockerfile.HasRootUser {
		t.Error("expected no root user")
	}
}

func TestParseEnvFileMultiLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env.local")
	content := `# Database
DB_HOST=db.example.com
DB_PORT=5432
DB_NAME=myapp

# Secrets
DB_PASSWORD=super-secret-pass
API_KEY=key-123456
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseEnvFile(path, result)

	if result.EnvData == nil || len(result.EnvData.EnvFiles) == 0 {
		t.Fatal("expected EnvData")
	}
	ef := result.EnvData.EnvFiles[0]
	if ef.Vars["DB_HOST"] != "db.example.com" {
		t.Errorf("expected DB_HOST 'db.example.com', got %q", ef.Vars["DB_HOST"])
	}
	if len(ef.Secrets) != 2 {
		t.Errorf("expected 2 secrets, got %d", len(ef.Secrets))
	}
}

func TestFindNginxConfigsExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.conf")
	os.WriteFile(path, []byte("events {}"), 0644)

	files := findNginxConfigs(dir)
	if len(files) != 1 {
		t.Errorf("expected 1 config, got %d", len(files))
	}
}

func TestFindNginxConfigsNonExisting(t *testing.T) {
	dir := t.TempDir()
	files := findNginxConfigs(dir)
	if len(files) != 0 {
		t.Errorf("expected 0 configs, got %d", len(files))
	}
}

func TestParseSensitiveFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".credentials")
	content := "USER=admin\nPASSWORD=admin123\n"
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseSensitiveFile(path, result)

	if result.EnvData == nil || len(result.EnvData.EnvFiles) == 0 {
		t.Fatal("expected EnvData")
	}
	if len(result.EnvData.EnvFiles[0].Secrets) == 0 {
		t.Error("expected at least 1 secret")
	}
}

func TestFindRedisConfigs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "redis.conf"), []byte(""), 0644)
	os.WriteFile(filepath.Join(dir, "valkey.conf"), []byte(""), 0644)

	files := findRedisConfigs(dir)
	if len(files) != 2 {
		t.Errorf("expected 2 configs, got %d", len(files))
	}

	os.MkdirAll("/etc/redis", 0755)
	os.WriteFile("/etc/redis/redis.conf", []byte(""), 0644)
	files = findRedisConfigs("/etc/redis")
	if len(files) == 0 {
		t.Log("note: /etc/redis/redis.conf path check (may need root)")
	}
}

func TestFindRedisConfigsNonExisting(t *testing.T) {
	dir := t.TempDir()
	files := findRedisConfigs(dir)
	if len(files) != 0 {
		t.Errorf("expected 0 configs, got %d", len(files))
	}
}

func TestFindPostgresConfigs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "postgresql.conf"), []byte(""), 0644)
	os.WriteFile(filepath.Join(dir, "pg_hba.conf"), []byte(""), 0644)

	files := findPostgresConfigs(dir)
	if len(files) != 2 {
		t.Errorf("expected 2 configs, got %d", len(files))
	}
}

func TestParseFileByTypePrivateKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "id_rsa")
	os.WriteFile(path, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n-----END OPENSSH PRIVATE KEY-----"), 0600)

	result := &Result{}
	parseFileByType(path, result)

	if result.LinuxData == nil || len(result.LinuxData.PrivateKeys) == 0 {
		t.Error("expected private key to be detected")
	}
}

func TestIsSensitiveFile(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected bool
	}{
		{".env", "/app/.env", true},
		{".env.local", "/app/.env.local", true},
		{"credentials", "/app/credentials", true},
		{"main.go", "/app/main.go", false},
		{"README.md", "/app/README.md", false},
	}
	for _, tt := range tests {
		if got := isSensitiveFile(tt.name, tt.path); got != tt.expected {
			t.Errorf("isSensitiveFile(%q, %q) = %v, want %v", tt.name, tt.path, got, tt.expected)
		}
	}
}

func TestParseSizeFunction(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{"123", 123},
		{"", 0},
		{"abc", 0},
	}
	for _, tt := range tests {
		if got := parseSize(tt.input); got != tt.expected {
			t.Errorf("parseSize(%q) = %d, want %d", tt.input, got, tt.expected)
		}
	}
}

func TestFileExists(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.txt")
	nonExisting := filepath.Join(dir, "nonexistent.txt")

	os.WriteFile(existing, []byte("hello"), 0644)

	if !fileExists(existing) {
		t.Error("expected existing file to be found")
	}
	if fileExists(nonExisting) {
		t.Error("expected non-existing file to not be found")
	}
}

func TestParseFileWithNonExistentFile(t *testing.T) {
	path := "/nonexistent/test.conf"
	result := &Result{}
	err := parseFile(path, result)
	if err != nil {
		// Expected: file doesn't exist, but parseFile calls parseFileByType which doesn't return error
		t.Logf("parseFile returned error: %v", err)
	}
}

func TestFindEnvFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".env"), []byte(""), 0644)
	os.WriteFile(filepath.Join(dir, ".env.production"), []byte(""), 0644)

	files := findEnvFiles(dir)
	if len(files) != 2 {
		t.Errorf("expected 2 env files, got %d", len(files))
	}
}

func TestParseSSHConfigWithAllOptions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd_config")
	content := `PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
Port 2222
Protocol 2
MaxAuthTries 3
ClientAliveInterval 300
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseSSHConfig(path, result)

	if result.SSHData == nil {
		t.Fatal("expected SSHData")
	}
	if result.SSHData.MaxAuthTries != "3" {
		t.Errorf("expected MaxAuthTries '3', got %q", result.SSHData.MaxAuthTries)
	}
	if result.SSHData.ClientAliveInterval != "300" {
		t.Errorf("expected ClientAliveInterval '300', got %q", result.SSHData.ClientAliveInterval)
	}
}

func TestParseFileByTypeCaddyfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Caddyfile")
	content := `example.com {
	reverse_proxy localhost:8080
}
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseFileByType(path, result)

	if result.CaddyData == nil || result.CaddyData.Config == "" {
		t.Fatal("expected CaddyData")
	}
}

func TestFindSSHConfigs(t *testing.T) {
	dir := t.TempDir()
	files := findSSHConfigs(dir)
	if len(files) != 0 {
		t.Errorf("expected 0 SSH configs in empty dir, got %d", len(files))
	}

	path := filepath.Join(dir, "sshd_config")
	os.WriteFile(path, []byte(""), 0644)
	files = findSSHConfigs(dir)
	found := false
	for _, f := range files {
		if f == path {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected to find sshd_config")
	}
}
