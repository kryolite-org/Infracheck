package parser

import (
	"testing"
)

func TestExtractDirective(t *testing.T) {
	block := `server {
	listen 443 ssl;
	server_name example.com;
	ssl_protocols TLSv1.2 TLSv1.3;
}`
	result := extractDirective(block, "server_name")
	if result != "example.com" {
		t.Errorf("expected 'example.com', got %q", result)
	}

	result = extractDirective(block, "listen")
	if result != "443 ssl" && result != "443" {
		t.Logf("listen directive value: %q", result)
	}
}

func TestExtractDirectiveNotFound(t *testing.T) {
	block := `server {
	listen 80;
}`
	result := extractDirective(block, "nonexistent")
	if result != "" {
		t.Errorf("expected empty string, got %q", result)
	}
}

func TestHasDirective(t *testing.T) {
	block := `server {
	add_header X-Frame-Options SAMEORIGIN;
}`
	if !hasDirective(block, "x-frame-options") {
		t.Error("expected to find x-frame-options directive")
	}
	if hasDirective(block, "nonexistent") {
		t.Error("expected not to find nonexistent directive")
	}
}

func TestHasDirectiveCaseInsensitive(t *testing.T) {
	block := `server {
	add_header Strict-Transport-Security max-age=31536000;
}`
	if !hasDirective(block, "strict-transport-security") {
		t.Error("expected case-insensitive match for strict-transport-security")
	}
}

func TestExtractDirectiveWithBlock(t *testing.T) {
	block := `server {
	location / {
		proxy_pass http://backend;
	}
}`
	result := extractDirective(block, "location")
	if result != "/" {
		t.Errorf("expected '/', got %q", result)
	}
}

func TestSplitServerBlocks(t *testing.T) {
	config := `
events {}

http {
	server {
		listen 80;
		server_name example.com;
	}

	server {
		listen 443 ssl;
		server_name secure.example.com;
	}
}
`
	blocks := splitServerBlocks(config)
	if len(blocks) != 2 {
		t.Errorf("expected 2 server blocks, got %d", len(blocks))
	}
}

func TestParseNginxServers(t *testing.T) {
	content := `
events {}

http {
	server {
		listen 443 ssl;
		server_name example.com;
		ssl_protocols TLSv1.2 TLSv1.3;
		add_header Strict-Transport-Security max-age=31536000;
		gzip on;
	}
}
`
	servers := parseNginxServers(content)
	if len(servers) != 1 {
		t.Fatalf("expected 1 server, got %d", len(servers))
	}
	server := servers[0]
	if !server.SSLEnabled {
		t.Error("expected SSL enabled")
	}
	if !server.HSTS {
		t.Error("expected HSTS enabled")
	}
	if !server.Gzip {
		t.Error("expected gzip enabled")
	}
	if server.ServerName != "example.com" {
		t.Errorf("expected 'example.com', got %q", server.ServerName)
	}
}
