package rules

import (
	"fmt"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func checkNginx(data *types.NginxData) []types.Finding {
	var findings []types.Finding

	if len(data.Servers) == 0 {
		findings = append(findings, types.Finding{
			ID:               "NGINX-001",
			Category:         types.CategoryNginx,
			Severity:         types.SeverityHigh,
			Title:            "No server blocks found in Nginx configuration",
			Description:      "The Nginx configuration does not contain any server blocks",
			Risk:             "Without server blocks, Nginx may not serve traffic correctly or may expose default behavior",
			Solution:         "Define at least one server block with the appropriate server_name and root directives",
			Reference:        "https://nginx.org/en/docs/http/server_names.html",
			EstimatedFixTime: "1 hour",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP1,
		})
		return findings
	}

	for _, server := range data.Servers {
		if !server.SSLEnabled && server.ListenPort == 443 {
			findings = append(findings, types.Finding{
				ID:               "NGINX-002",
				Category:         types.CategoryNginx,
				Severity:         types.SeverityHigh,
				Title:            "HTTPS server without SSL configured",
				Description:      fmt.Sprintf("Server '%s' listens on port 443 but SSL is not enabled", server.ServerName),
				Risk:             "Serving traffic on port 443 without SSL exposes data in plain text",
				Solution:         "Add ssl_certificate and ssl_certificate_key directives and 'ssl' parameter to listen directive",
				Reference:        "https://nginx.org/en/docs/http/configuring_https_servers.html",
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP1,
			})
		}

		if server.SSLEnabled && !server.HSTS {
			findings = append(findings, types.Finding{
				ID:               "NGINX-003",
				Category:         types.CategoryNginx,
				Severity:         types.SeverityMedium,
				Title:            "HSTS header is not set",
				Description:      fmt.Sprintf("Server '%s' has SSL enabled but no HSTS header", server.ServerName),
				Risk:             "Without HSTS, clients may be vulnerable to SSL stripping attacks",
				Solution:         "Add 'add_header Strict-Transport-Security max-age=31536000;' to the server block",
				Reference:        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
				EstimatedFixTime: "5 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP2,
			})
		}

		if server.SSLEnabled && len(server.Protocols) > 0 {
			for _, proto := range server.Protocols {
				if strings.Contains(proto, "SSLv2") || strings.Contains(proto, "SSLv3") ||
					strings.Contains(proto, "TLSv1.0") || strings.Contains(proto, "TLSv1") {
					findings = append(findings, types.Finding{
						ID:               "NGINX-004",
						Category:         types.CategoryTLS,
						Severity:         types.SeverityHigh,
						Title:            "Insecure SSL/TLS protocol enabled",
						Description:      fmt.Sprintf("Server '%s' allows '%s'", server.ServerName, proto),
						Risk:             "SSLv2, SSLv3, TLS 1.0, and TLS 1.1 have known vulnerabilities",
						Solution:         "Set 'ssl_protocols TLSv1.2 TLSv1.3;' to use only secure protocols",
						Reference:        "https://nginx.org/en/docs/http/configuring_https_servers.html",
						EstimatedFixTime: "5 min",
						Difficulty:       types.DifficultyEasy,
						Priority:         types.PriorityP1,
					})
				}
			}
		} else if server.SSLEnabled {
			findings = append(findings, types.Finding{
				ID:               "NGINX-005",
				Category:         types.CategoryNginx,
				Severity:         types.SeverityMedium,
				Title:            "SSL protocols not explicitly configured",
				Description:      fmt.Sprintf("Server '%s' does not specify ssl_protocols", server.ServerName),
				Risk:             "Without explicit ssl_protocols, Nginx may use insecure default protocols",
				Solution:         "Add 'ssl_protocols TLSv1.2 TLSv1.3;' to the server block",
				Reference:        "https://nginx.org/en/docs/http/configuring_https_servers.html",
				EstimatedFixTime: "5 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP2,
			})
		}

		if server.SSLEnabled && server.Gzip {
			findings = append(findings, types.Finding{
				ID:               "NGINX-006",
				Category:         types.CategoryNginx,
				Severity:         types.SeverityInfo,
				Title:            "HTTPS with gzip enabled",
				Description:      fmt.Sprintf("Server '%s' has gzip enabled over HTTPS", server.ServerName),
				Risk:             "gzip compression over HTTPS can make the server theoretically vulnerable to the BREACH attack",
				Solution:         "Disable gzip for sensitive responses, or keep enabled if risk is understood (BREACH requires specific conditions)",
				Reference:        "https://nginx.org/en/docs/http/ngx_http_gzip_module.html",
				EstimatedFixTime: "5 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP3,
			})
		}

		missingHeaders := checkMissingSecurityHeaders(data.Config)
		findings = append(findings, missingHeaders...)
	}

	return findings
}

func checkMissingSecurityHeaders(config string) []types.Finding {
	var findings []types.Finding
	requiredHeaders := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "SAMEORIGIN",
	}

	for header, expected := range requiredHeaders {
		if !strings.Contains(config, header) {
			findings = append(findings, types.Finding{
				ID:               fmt.Sprintf("NGINX-HDR-%s", header),
				Category:         types.CategoryNginx,
				Severity:         types.SeverityLow,
				Title:            fmt.Sprintf("Missing security header: %s", header),
				Description:      fmt.Sprintf("The HTTP header '%s' is not configured", header),
				Risk:             fmt.Sprintf("Missing '%s' header may expose clients to certain attacks", header),
				Solution:         fmt.Sprintf("Add 'add_header %s %s;' to the server block", header, expected),
				Reference:        "https://securityheaders.com/",
				EstimatedFixTime: "5 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP3,
			})
		}
	}

	return findings
}
