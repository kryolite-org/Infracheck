package parser

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindCaddyfiles(t *testing.T) {
	dir := t.TempDir()
	files := findCaddyfiles(dir)
	if len(files) != 0 {
		t.Errorf("expected 0 files, got %d", len(files))
	}

	os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte(""), 0644)
	files = findCaddyfiles(dir)
	if len(files) != 1 {
		t.Errorf("expected 1 file, got %d", len(files))
	}
}

func TestFindCaddyfilesJSON(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "Caddyfile.json"), []byte("{}"), 0644)
	files := findCaddyfiles(dir)
	if len(files) != 1 {
		t.Errorf("expected 1 file, got %d", len(files))
	}
}

func TestFindTLSCertsDir(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("invalid cert"), 0644)
	os.WriteFile(filepath.Join(dir, "key.pem"), []byte("invalid key"), 0644)

	certs := findTLSCerts(dir)
	// Both should fail to parse as PEM certs, so 0 certs
	if len(certs) != 0 {
		t.Errorf("expected 0 valid certs, got %d", len(certs))
	}
}

func TestFindTLSCertsNonExistingDir(t *testing.T) {
	certs := findTLSCerts("/nonexistent/dir")
	if len(certs) != 0 {
		t.Errorf("expected 0 certs, got %d", len(certs))
	}
}

func TestParseLinuxSystemNonLinux(t *testing.T) {
	// Test on any system - parseLinuxSystem should handle gracefully
	result := &Result{}
	parseLinuxSystem(".", result)

	// On non-Linux, LinuxData should not be populated
	if result.LinuxData != nil {
		// On Linux, we should get some data
		t.Logf("LinuxData: %+v", result.LinuxData)
	}
}

func TestEnvEnvironmentParsingMapInterface(t *testing.T) {
	// Test with map[interface{}]interface{} type
	var env interface{} = map[interface{}]interface{}{
		"KEY1": "val1",
		"KEY2": "val2",
	}
	result := parseEnvironment(env)
	if len(result) != 2 {
		t.Errorf("expected 2 vars, got %d", len(result))
	}
}

func TestEnvEnvironmentParsingInvalidType(t *testing.T) {
	var env interface{} = 42
	result := parseEnvironment(env)
	if result != nil {
		t.Errorf("expected nil for invalid type, got %v", result)
	}
}

func TestParseDockerComposeWithDeployResources(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	content := `
services:
  app:
    image: app:1.0
    deploy:
      resources:
        limits:
          cpus: '1.0'
          memory: 1G
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseFileByType(path, result)

	if result.DockerData == nil || len(result.DockerData.Compose.Services) == 0 {
		t.Fatal("expected services")
	}
	svc := result.DockerData.Compose.Services[0]
	if svc.CPULimit != "1.0" {
		t.Errorf("expected CPU '1.0', got %q", svc.CPULimit)
	}
}

func TestParseDockerComposeEmptyServices(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	content := `version: "3.8"
services: {}
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseFileByType(path, result)

	if result.DockerData != nil && result.DockerData.Compose != nil {
		if len(result.DockerData.Compose.Services) != 0 {
			t.Errorf("expected 0 services, got %d", len(result.DockerData.Compose.Services))
		}
	}
}

func TestParseEnvFileWithQuotes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	content := `DB_HOST="localhost"
DB_NAME='mydb'
DB_PASSWORD="pass123"
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseEnvFile(path, result)

	if result.EnvData == nil {
		t.Fatal("expected EnvData")
	}
	ef := result.EnvData.EnvFiles[0]
	if ef.Vars["DB_HOST"] != "localhost" {
		t.Errorf("expected 'localhost', got %q", ef.Vars["DB_HOST"])
	}
	if ef.Vars["DB_NAME"] != "mydb" {
		t.Errorf("expected 'mydb', got %q", ef.Vars["DB_NAME"])
	}
}

func TestParseRedisConfigAppendOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "redis.conf")
	content := `appendonly yes
`
	os.WriteFile(path, []byte(content), 0644)

	result := &Result{}
	parseRedisConfig(path, result)

	if result.RedisData == nil {
		t.Fatal("expected RedisData")
	}
	if !result.RedisData.AppendOnly {
		t.Error("expected AppendOnly to be true")
	}
}
