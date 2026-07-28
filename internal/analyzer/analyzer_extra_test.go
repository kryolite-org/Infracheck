package analyzer

import (
	"os"
	"testing"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/internal/parser"
	"github.com/infracheck/infracheck/pkg/types"
)

func TestEvaluateWithAllData(t *testing.T) {
	log := logger.New(logger.WithNoColor(true), logger.WithLevel(logger.LevelError))
	a := New("test", log)

	parsed := &parser.Result{
		DockerData: &types.DockerData{
			Compose: &types.DockerCompose{
				Version: "3.8",
				Services: []types.DockerService{
					{Name: "web", Image: "nginx:latest", Privileged: true},
				},
			},
		},
		Dockerfile: &types.DockerfileData{
			Path: "Dockerfile", BaseImage: "ubuntu:22.04",
			HasRootUser: true,
		},
		LinuxData: &types.LinuxData{
			Files: []types.LinuxFileInfo{
				{Path: "/tmp/test", Permissions: "drwxrwxrwx", IsWorldWritable: true},
			},
			PrivateKeys: []string{"/home/user/.ssh/id_rsa"},
		},
		SSHData: &types.SSHData{
			PermitRootLogin: "yes",
			PasswordAuth:    "yes",
		},
		NginxData: &types.NginxData{
			Servers: []types.NginxServer{
				{ServerName: "test.com", SSLEnabled: true, HSTS: false},
			},
			Config: "server { listen 443 ssl; }",
		},
		PostgresData: &types.PostgresData{
			AuthMethod: "trust",
		},
		RedisData: &types.RedisData{
			RequirePass: false,
		},
		EnvData: &types.EnvData{
			EnvFiles: []types.EnvFile{
				{Path: ".env", Vars: map[string]string{"DB_PASSWORD": "secret"}, Secrets: []string{"DB_PASSWORD"}},
			},
		},
		TLSData: []types.TLSData{
			{Path: "/etc/cert.pem", DaysUntilExp: -1, SelfSigned: true},
		},
	}

	findings := a.evaluate(parsed)
	if len(findings) == 0 {
		t.Fatal("expected multiple findings")
	}

	// Check that findings from each category are present
	categories := make(map[types.Category]bool)
	for _, f := range findings {
		categories[f.Category] = true
	}

	expectedCategories := []types.Category{
		types.CategoryDocker, types.CategoryDockerfile, types.CategoryLinux,
		types.CategorySSH, types.CategoryNginx, types.CategoryPostgreSQL,
		types.CategoryRedis, types.CategorySecrets, types.CategoryTLS,
	}
	for _, cat := range expectedCategories {
		if !categories[cat] {
			t.Errorf("missing findings for category: %s", cat)
		}
	}
}

func TestPrintSummary(t *testing.T) {
	log := logger.New(logger.WithNoColor(true), logger.WithLevel(logger.LevelError))
	a := New("test", log)

	report := &types.Report{
		Target:   "/test",
		Score:    75,
		Duration: "100ms",
		Version:  "1.0.0",
		Findings: []types.Finding{
			{ID: "T1", Severity: types.SeverityCritical},
			{ID: "T2", Severity: types.SeverityHigh},
			{ID: "T3", Severity: types.SeverityInfo},
		},
	}

	// Should not panic
	a.PrintSummary(report)
}

func TestEvaluateWithPartialData(t *testing.T) {
	log := logger.New(logger.WithNoColor(true), logger.WithLevel(logger.LevelError))
	a := New("test", log)

	// Only Docker data, everything else nil
	parsed := &parser.Result{
		DockerData: &types.DockerData{
			Compose: &types.DockerCompose{
				Services: []types.DockerService{
					{Name: "app", Image: "myapp:1.0"},
				},
			},
		},
	}

	findings := a.evaluate(parsed)
	for _, f := range findings {
		if f.Category != types.CategoryDocker {
			t.Errorf("expected only docker findings, got %s: %s", f.Category, f.ID)
		}
	}
}

func TestRunOnExistingDir(t *testing.T) {
	log := logger.New(logger.WithNoColor(true), logger.WithLevel(logger.LevelError))
	a := New("test", log)

	report, err := a.Run(".")
	if err != nil {
		t.Fatalf("Run('.') error = %v", err)
	}
	if report == nil {
		t.Fatal("expected non-nil report")
	}
	wd, _ := os.Getwd()
	expected := wd
	if report.Target != expected {
		t.Errorf("expected target %q, got %q", expected, report.Target)
	}
	if report.Version != "test" {
		t.Errorf("expected version 'test', got %q", report.Version)
	}
}
