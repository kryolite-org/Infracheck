package parser

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseDir(t *testing.T) {
	dir := t.TempDir()

	result := &Result{}
	err := parseDir(dir, result)
	if err != nil {
		t.Fatalf("parseDir() error = %v", err)
	}
}

func TestParseFileByTypeDockerCompose(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	content := `
version: "3.8"
services:
  web:
    image: nginx:latest
    ports:
      - "80:80"
    privileged: true
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.DockerData == nil || result.DockerData.Compose == nil {
		t.Fatal("expected DockerData.Compose to be parsed")
	}

	if len(result.DockerData.Compose.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(result.DockerData.Compose.Services))
	}

	svc := result.DockerData.Compose.Services[0]
	if svc.Name != "web" {
		t.Errorf("expected service name 'web', got %q", svc.Name)
	}
	if svc.Image != "nginx:latest" {
		t.Errorf("expected image 'nginx:latest', got %q", svc.Image)
	}
	if !svc.Privileged {
		t.Error("expected privileged to be true")
	}
}

func TestParseFileByTypeDockerComposeYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yaml")
	content := `
services:
  api:
    image: myapp:1.0
    user: "1000"
    restart: always
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.DockerData == nil || result.DockerData.Compose == nil {
		t.Fatal("expected DockerData.Compose to be parsed")
	}

	if len(result.DockerData.Compose.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(result.DockerData.Compose.Services))
	}

	svc := result.DockerData.Compose.Services[0]
	if svc.User != "1000" {
		t.Errorf("expected user '1000', got %q", svc.User)
	}
	if svc.Restart != "always" {
		t.Errorf("expected restart 'always', got %q", svc.Restart)
	}
}

func TestParseFileByTypeDockerfile(t *testing.T) {
	path := createTempFile(t, "Dockerfile", `
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
USER root
COPY . /app
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.Dockerfile == nil {
		t.Fatal("expected Dockerfile to be parsed")
	}

	if result.Dockerfile.BaseImage != "ubuntu:22.04" {
		t.Errorf("expected base image 'ubuntu:22.04', got %q", result.Dockerfile.BaseImage)
	}
	if !result.Dockerfile.HasRootUser {
		t.Error("expected HasRootUser to be true")
	}
}

func TestParseFileByTypeDockerfileMultiStage(t *testing.T) {
	path := createTempFile(t, "Dockerfile", `
FROM golang:1.22 AS builder
WORKDIR /app
COPY . .
RUN go build -o app

FROM alpine:3.20
COPY --from=builder /app/app /app/
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if !result.Dockerfile.HasMultiStage {
		t.Error("expected multi-stage build")
	}
}

func TestParseFileByTypeNginx(t *testing.T) {
	path := createTempFile(t, "nginx.conf", `
events {}

http {
  server {
    listen 443 ssl;
    server_name example.com;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security max-age=31536000;
  }
}
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.NginxData == nil {
		t.Fatal("expected NginxData to be parsed")
	}

	if len(result.NginxData.Servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(result.NginxData.Servers))
	}

	server := result.NginxData.Servers[0]
	if !server.SSLEnabled {
		t.Error("expected SSL to be enabled")
	}
	if !server.HSTS {
		t.Error("expected HSTS to be enabled")
	}
}

func TestParseFileByTypeSSH(t *testing.T) {
	path := createTempFile(t, "sshd_config", `
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
Port 2222
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.SSHData == nil {
		t.Fatal("expected SSHData to be parsed")
	}
	if result.SSHData.PermitRootLogin != "no" {
		t.Errorf("expected PermitRootLogin 'no', got %q", result.SSHData.PermitRootLogin)
	}
	if result.SSHData.PasswordAuth != "no" {
		t.Errorf("expected PasswordAuth 'no', got %q", result.SSHData.PasswordAuth)
	}
	if result.SSHData.Port != "2222" {
		t.Errorf("expected Port '2222', got %q", result.SSHData.Port)
	}
}

func TestParseFileByTypeEnv(t *testing.T) {
	path := createTempFile(t, ".env", `
DB_HOST=localhost
DB_PASSWORD=supersecret123
API_KEY=abc123def456
NODE_ENV=production
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.EnvData == nil || len(result.EnvData.EnvFiles) == 0 {
		t.Fatal("expected EnvData to be parsed")
	}

	ef := result.EnvData.EnvFiles[0]
	if ef.Vars["DB_HOST"] != "localhost" {
		t.Errorf("expected DB_HOST 'localhost', got %q", ef.Vars["DB_HOST"])
	}
	if len(ef.Secrets) != 2 {
		t.Errorf("expected 2 secrets, got %d: %v", len(ef.Secrets), ef.Secrets)
	}
}

func TestParseFileByTypePostgres(t *testing.T) {
	path := createTempFile(t, "postgresql.conf", `
listen_addresses = '*'
port = 5432
ssl = on
max_connections = 200
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.PostgresData == nil {
		t.Fatal("expected PostgresData to be parsed")
	}
	if result.PostgresData.ListenAddr != "*" {
		t.Errorf("expected listen '*' , got %q", result.PostgresData.ListenAddr)
	}
	if !result.PostgresData.SSLEnabled {
		t.Error("expected SSL enabled")
	}
}

func TestParseFileByTypePostgresHBA(t *testing.T) {
	path := createTempFile(t, "pg_hba.conf", `
local   all             all                                     trust
host    all             all             127.0.0.1/32            md5
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.PostgresData == nil || result.PostgresData.AuthMethod == "" {
		t.Fatal("expected PostgresData with auth method")
	}
}

func TestParseFileByTypeRedis(t *testing.T) {
	path := createTempFile(t, "redis.conf", `
bind 127.0.0.1
port 6379
requirepass mysecurepassword
protected-mode yes
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.RedisData == nil {
		t.Fatal("expected RedisData to be parsed")
	}
	if !result.RedisData.RequirePass {
		t.Error("expected RequirePass to be true")
	}
	if result.RedisData.ProtectedMode != "yes" {
		t.Errorf("expected protected-mode 'yes', got %q", result.RedisData.ProtectedMode)
	}
}

func TestParseFileByTypeCaddy(t *testing.T) {
	path := createTempFile(t, "Caddyfile", `
example.com {
  reverse_proxy localhost:8080
}
`)

	result := &Result{}
	if err := parseFileByType(path, result); err != nil {
		t.Fatalf("parseFileByType() error = %v", err)
	}

	if result.CaddyData == nil {
		t.Fatal("expected CaddyData to be parsed")
	}
	if result.CaddyData.Config == "" {
		t.Error("expected non-empty Caddy config")
	}
}

func TestParseNonExistentPath(t *testing.T) {
	_, err := Parse("/nonexistent/path/12345")
	if err == nil {
		t.Error("expected error for non-existent path")
	}
}

func TestParseExistingFile(t *testing.T) {
	path := createTempFile(t, "test.txt", "hello world")
	result, err := Parse(path)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestShouldSkipDir(t *testing.T) {
	skipped := []string{".git", "node_modules", "vendor", ".venv"}
	allowed := []string{"src", "app", "config", "mydir"}

	for _, d := range skipped {
		if !ShouldSkipDir(d) {
			t.Errorf("expected %q to be skipped", d)
		}
	}
	for _, d := range allowed {
		if ShouldSkipDir(d) {
			t.Errorf("expected %q not to be skipped", d)
		}
	}
}

func TestIsCertFile(t *testing.T) {
	tests := []struct {
		name     string
		expected bool
	}{
		{"cert.pem", true},
		{"server.crt", true},
		{"ca-cert.crt", true},
		{"cert.cer", true},
		{"file.txt", false},
		{"Dockerfile", false},
		{"key.pem", true},
		{"nginx.conf", false},
	}
	for _, tt := range tests {
		if got := isCertFile(tt.name); got != tt.expected {
			t.Errorf("isCertFile(%q) = %v, want %v", tt.name, got, tt.expected)
		}
	}
}

func TestIsPrivateKey(t *testing.T) {
	tests := []struct {
		name     string
		expected bool
	}{
		{"id_rsa", true},
		{"id_ed25519", true},
		{"private.key", true},
		{"key.pem", true},
		{"file.txt", false},
		{"notes.txt", false},
	}
	for _, tt := range tests {
		if got := isPrivateKey(tt.name); got != tt.expected {
			t.Errorf("isPrivateKey(%q) = %v, want %v", tt.name, got, tt.expected)
		}
	}
}

func TestLookLikeSecret(t *testing.T) {
	tests := []struct {
		key      string
		val      string
		expected bool
	}{
		{"DB_PASSWORD", "secret123", true},
		{"API_KEY", "abc123", true},
		{"HOST", "localhost", false},
		{"PORT", "8080", false},
		{"SECRET", "", false},
		{"TOKEN", "***", false},
		{"GITHUB_TOKEN", "ghp_xxx", true},
	}
	for _, tt := range tests {
		if got := looksLikeSecret(tt.key, tt.val); got != tt.expected {
			t.Errorf("looksLikeSecret(%q, %q) = %v, want %v", tt.key, tt.val, got, tt.expected)
		}
	}
}

func TestFindComposeFiles(t *testing.T) {
	dir := t.TempDir()
	files := findComposeFiles(dir)
	if len(files) != 0 {
		t.Errorf("expected 0 compose files in empty dir, got %d", len(files))
	}

	os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(""), 0644)
	files = findComposeFiles(dir)
	if len(files) != 1 {
		t.Errorf("expected 1 compose file, got %d", len(files))
	}
}

func TestFindDockerfiles(t *testing.T) {
	dir := t.TempDir()
	files := findDockerfiles(dir)
	if len(files) != 0 {
		t.Errorf("expected 0 dockerfiles in empty dir, got %d", len(files))
	}

	os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(""), 0644)
	os.WriteFile(filepath.Join(dir, "Dockerfile.prod"), []byte(""), 0644)
	files = findDockerfiles(dir)
	if len(files) != 2 {
		t.Errorf("expected 2 dockerfiles, got %d", len(files))
	}
}

func TestExtractCaddySites(t *testing.T) {
	config := `example.com {
  reverse_proxy localhost:8080
}
app.example.com {
  reverse_proxy localhost:3000
}`
	sites := extractCaddySites(config)
	if len(sites) != 2 {
		t.Errorf("expected 2 sites, got %d: %v", len(sites), sites)
	}
}

func TestDockerEnvironmentParsing(t *testing.T) {
	var env interface{} = []interface{}{"FOO=bar", "BAZ=qux"}
	result := parseEnvironment(env)
	if len(result) != 2 {
		t.Errorf("expected 2 env vars, got %d", len(result))
	}

	env = map[string]interface{}{"FOO": "bar", "BAZ": "qux"}
	result = parseEnvironment(env)
	if len(result) != 2 {
		t.Errorf("expected 2 env vars from map, got %d", len(result))
	}

	env = nil
	result = parseEnvironment(env)
	if result != nil {
		t.Errorf("expected nil for nil env, got %v", result)
	}
}

func createTempFile(t *testing.T, name, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}
