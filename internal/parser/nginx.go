package parser

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func parseNginxConfig(path string, result *Result) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	content := string(data)
	nd := &types.NginxData{
		Config:  content,
		Servers: parseNginxServers(content),
	}

	result.NginxData = nd
}

func parseNginxServers(content string) []types.NginxServer {
	var servers []types.NginxServer

	serverBlocks := splitServerBlocks(content)

	for _, block := range serverBlocks {
		server := types.NginxServer{}

		serverName := extractDirective(block, "server_name")
		if serverName != "" {
			server.ServerName = serverName
		}

		listen := extractDirective(block, "listen")
		if listen != "" {
			var port int
			fmt.Sscanf(listen, "%d", &port)
			server.ListenPort = port
			if strings.Contains(listen, "ssl") {
				server.SSLEnabled = true
			}
		}

		if hasDirective(block, "strict-transport-security") {
			server.HSTS = true
		}

		if hasDirective(block, "gzip") || hasDirective(block, "gzip on") {
			server.Gzip = true
		}

		sslProto := extractDirective(block, "ssl_protocols")
		if sslProto != "" {
			server.Protocols = strings.Fields(sslProto)
		}

		version := extractDirective(block, "server_tokens")
		if version != "" {
			server.Version = version
		}

		servers = append(servers, server)
	}

	return servers
}

func splitServerBlocks(content string) []string {
	var blocks []string
	lines := strings.Split(content, "\n")
	depth := 0
	start := -1

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "server ") || trimmed == "server {" {
			start = i
			depth = 1
		} else if start >= 0 {
			depth += strings.Count(trimmed, "{")
			depth -= strings.Count(trimmed, "}")
			if depth <= 0 {
				blocks = append(blocks, strings.Join(lines[start:i+1], "\n"))
				start = -1
			}
		}
	}

	return blocks
}

func extractDirective(block, directive string) string {
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(directive) + `\s+(.+?);`)
	matches := re.FindStringSubmatch(block)
	if len(matches) >= 2 {
		return strings.TrimSpace(matches[1])
	}

	re2 := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(directive) + `\s+(.+?)\s*\{`)
	matches2 := re2.FindStringSubmatch(block)
	if len(matches2) >= 2 {
		return strings.TrimSpace(matches2[1])
	}

	return ""
}

func hasDirective(block, directive string) bool {
	lower := strings.ToLower(block)
	return strings.Contains(lower, directive)
}

func findNginxConfigs(dir string) []string {
	var files []string
	for _, name := range []string{"nginx.conf", "nginx.conf.template"} {
		path := dir + "/" + name
		if fileExists(path) {
			files = append(files, path)
		}
	}
	return files
}
