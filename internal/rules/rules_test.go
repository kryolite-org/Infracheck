package rules

import (
	"testing"

	"github.com/infracheck/infracheck/pkg/types"
)

func TestCheckDockerServiceLatestTag(t *testing.T) {
	svc := types.DockerService{
		Name:  "web",
		Image: "nginx:latest",
	}
	findings := checkDockerService(svc)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-SVC-001" {
			found = true
			if f.Severity != types.SeverityMedium {
				t.Errorf("expected medium severity, got %v", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected DOCK-SVC-001 finding for latest tag")
	}
}

func TestCheckDockerServiceNoTag(t *testing.T) {
	svc := types.DockerService{
		Name:  "web",
		Image: "nginx",
	}
	findings := checkDockerService(svc)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-SVC-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-SVC-001 finding for image without tag")
	}
}

func TestCheckDockerServicePrivileged(t *testing.T) {
	svc := types.DockerService{
		Name:       "web",
		Image:      "nginx:1.25",
		Privileged: true,
	}
	findings := checkDockerService(svc)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-SVC-002" {
			found = true
			if f.Severity != types.SeverityCritical {
				t.Errorf("expected critical severity, got %v", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected DOCK-SVC-002 finding for privileged mode")
	}
}

func TestCheckDockerServiceBindMount(t *testing.T) {
	svc := types.DockerService{
		Name:    "web",
		Image:   "nginx:1.25",
		Volumes: []string{"/host/path:/container/path"},
	}
	findings := checkDockerService(svc)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-SVC-005" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-SVC-005 finding for bind mount")
	}
}

func TestCheckDockerServiceNoIssues(t *testing.T) {
	svc := types.DockerService{
		Name:        "web",
		Image:       "nginx:1.25-alpine",
		User:        "1000",
		Restart:     "on-failure",
		HealthCheck: true,
		CPULimit:    "0.5",
		MemoryLimit: "512m",
	}
	findings := checkDockerService(svc)
	for _, f := range findings {
		if f.ID == "DOCK-SVC-001" || f.ID == "DOCK-SVC-002" || f.ID == "DOCK-SVC-003" || f.ID == "DOCK-SVC-005" {
			t.Errorf("unexpected finding %s for well-configured service", f.ID)
		}
	}
}

func TestCheckDockerServiceHostNetwork(t *testing.T) {
	svc := types.DockerService{
		Name:        "web",
		Image:       "nginx:1.25",
		NetworkMode: "host",
	}
	findings := checkDockerService(svc)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-SVC-011" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-SVC-011 finding for host network")
	}
}

func TestCheckDockerfileNoBaseImage(t *testing.T) {
	data := &types.DockerfileData{
		Path:      "Dockerfile",
		BaseImage: "",
	}
	findings := checkDockerfile(data)
	found := false
	for _, f := range findings {
		if f.ID == "DOCKERFILE-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCKERFILE-001 finding for missing FROM")
	}
}

func TestCheckDockerfileRootUser(t *testing.T) {
	data := &types.DockerfileData{
		Path:        "Dockerfile",
		BaseImage:   "ubuntu:22.04",
		HasRootUser: true,
	}
	findings := checkDockerfile(data)
	found := false
	for _, f := range findings {
		if f.ID == "DOCKERFILE-004" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCKERFILE-004 finding for root user")
	}
}

func TestCheckDockerfileMultiStage(t *testing.T) {
	data := &types.DockerfileData{
		Path:          "Dockerfile",
		BaseImage:     "golang:1.22 AS builder",
		HasMultiStage: true,
	}
	findings := checkDockerfile(data)
	for _, f := range findings {
		if f.ID == "DOCKERFILE-003" {
			t.Error("should not flag multi-stage builds")
		}
	}
}

func TestCheckDockerfileVersionPinned(t *testing.T) {
	data := &types.DockerfileData{
		Path:      "Dockerfile",
		BaseImage: "golang:1.22-alpine",
	}
	findings := checkDockerfile(data)
	for _, f := range findings {
		if f.ID == "DOCKERFILE-002" {
			t.Error("should not flag pinned version")
		}
	}
}

func TestCheckLinuxWorldWritable(t *testing.T) {
	data := &types.LinuxData{
		Files: []types.LinuxFileInfo{
			{Path: "/tmp/test", Permissions: "-rwxrwxrwx", IsWorldWritable: true},
		},
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-001 finding for world-writable file")
	}
}

func TestCheckLinuxPrivateKeys(t *testing.T) {
	data := &types.LinuxData{
		PrivateKeys: []string{"/home/user/.ssh/id_rsa"},
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-002" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-002 finding for private keys")
	}
}

func TestCheckSSHRootLogin(t *testing.T) {
	data := &types.SSHData{
		PermitRootLogin: "yes",
	}
	findings := checkSSH(data)
	found := false
	for _, f := range findings {
		if f.ID == "SSH-001" {
			found = true
			if f.Severity != types.SeverityCritical {
				t.Errorf("expected critical severity for root login, got %v", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected SSH-001 finding for root login")
	}
}

func TestCheckSSHPasswordAuth(t *testing.T) {
	data := &types.SSHData{
		PasswordAuth: "yes",
	}
	findings := checkSSH(data)
	found := false
	for _, f := range findings {
		if f.ID == "SSH-003" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected SSH-003 finding for password auth")
	}
}

func TestCheckSSHSecure(t *testing.T) {
	data := &types.SSHData{
		PermitRootLogin: "no",
		PasswordAuth:    "no",
		PubkeyAuth:      "yes",
		Port:            "22",
		Protocol:        "2",
	}
	findings := checkSSH(data)
	if len(findings) > 0 {
		t.Errorf("expected no findings for secure SSH config, got %d", len(findings))
	}
}

func TestCheckNginxNoServers(t *testing.T) {
	data := &types.NginxData{}
	findings := checkNginx(data)
	found := false
	for _, f := range findings {
		if f.ID == "NGINX-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected NGINX-001 finding for no server blocks")
	}
}

func TestCheckNginxNoHSTS(t *testing.T) {
	data := &types.NginxData{
		Servers: []types.NginxServer{
			{ServerName: "example.com", SSLEnabled: true, HSTS: false},
		},
	}
	findings := checkNginx(data)
	found := false
	for _, f := range findings {
		if f.ID == "NGINX-003" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected NGINX-003 finding for missing HSTS")
	}
}

func TestCheckPostgresTrust(t *testing.T) {
	data := &types.PostgresData{
		AuthMethod: "trust",
	}
	findings := checkPostgres(data)
	found := false
	for _, f := range findings {
		if f.ID == "PG-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected PG-001 finding for trust auth")
	}
}

func TestCheckRedisNoPassword(t *testing.T) {
	data := &types.RedisData{
		RequirePass: false,
	}
	findings := checkRedis(data)
	found := false
	for _, f := range findings {
		if f.ID == "REDIS-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected REDIS-001 finding for no password")
	}
}

func TestCheckTLSExpired(t *testing.T) {
	data := []types.TLSData{
		{
			Path:         "/var/lib/postgres/data/server.crt",
			DaysUntilExp: -5,
			NotAfter:     "2025-01-01T00:00:00Z",
		},
	}
	findings := checkTLS(data)
	found := false
	for _, f := range findings {
		if f.ID == "TLS-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected TLS-001 finding for expired cert")
	}
}

func TestCheckTLSExpiringSoon(t *testing.T) {
	data := []types.TLSData{
		{
			Path:         "/var/lib/postgres/data/server.crt",
			DaysUntilExp: 15,
			NotAfter:     "2026-08-15T00:00:00Z",
		},
	}
	findings := checkTLS(data)
	found := false
	for _, f := range findings {
		if f.ID == "TLS-002" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected TLS-002 finding for expiring cert")
	}
}

func TestCheckTLSValid(t *testing.T) {
	data := []types.TLSData{
		{
			Path:         "/var/lib/postgres/data/server.crt",
			DaysUntilExp: 180,
			SelfSigned:   false,
		},
	}
	findings := checkTLS(data)
	for _, f := range findings {
		if f.ID == "TLS-001" || f.ID == "TLS-002" || f.ID == "TLS-004" {
			t.Errorf("unexpected finding %s for valid cert", f.ID)
		}
	}
}

func TestCheckEnvSecrets(t *testing.T) {
	data := &types.EnvData{
		EnvFiles: []types.EnvFile{
			{
				Path: ".env",
				Vars: map[string]string{
					"DB_PASSWORD": "supersecret123",
					"API_KEY":     "abc123def456",
					"HOST":        "localhost",
				},
				Secrets: []string{"DB_PASSWORD", "API_KEY"},
			},
		},
	}
	findings := checkEnv(data)
	if len(findings) != 2 {
		t.Errorf("expected 2 findings, got %d", len(findings))
	}
	for _, f := range findings {
		if f.ID != "ENV-001" {
			t.Errorf("expected ENV-001, got %s", f.ID)
		}
		if f.Severity != types.SeverityCritical {
			t.Errorf("expected critical severity, got %v", f.Severity)
		}
	}
}

func TestMaskValue(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"supersecret", "su****et"},
		{"ab", "****"},
		{"abc", "****"},
	}

	for _, tt := range tests {
		if got := maskValue(tt.input); got != tt.expected {
			t.Errorf("maskValue(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestNilChecks(t *testing.T) {
	if findings := RunDockerRules(nil); findings != nil {
		t.Error("expected nil for nil DockerData")
	}
	if findings := RunDockerfileRules(nil); findings != nil {
		t.Error("expected nil for nil DockerfileData")
	}
	if findings := RunLinuxRules(nil); findings != nil {
		t.Error("expected nil for nil LinuxData")
	}
	if findings := RunSSHRules(nil); findings != nil {
		t.Error("expected nil for nil SSHData")
	}
	if findings := RunNginxRules(nil); findings != nil {
		t.Error("expected nil for nil NginxData")
	}
	if findings := RunPostgresRules(nil); findings != nil {
		t.Error("expected nil for nil PostgresData")
	}
	if findings := RunRedisRules(nil); findings != nil {
		t.Error("expected nil for nil RedisData")
	}
	if findings := RunTLSRules(nil); findings != nil {
		t.Error("expected nil for nil TLSData")
	}
	if findings := RunEnvRules(nil); findings != nil {
		t.Error("expected nil for nil EnvData")
	}
}
