package rules

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

var systemTrustStores = []string{
	"/etc/ssl/cert.pem",
	"/etc/ssl/certs/",
	"/etc/pki/",
	"/usr/share/ca-certificates/",
	"/usr/local/share/ca-certificates/",
}

func isSystemTrustStore(path string) bool {
	clean := filepath.Clean(path)
	for _, prefix := range systemTrustStores {
		if clean == prefix || strings.HasPrefix(clean, prefix) {
			return true
		}
	}
	return false
}

func checkTLS(data []types.TLSData) []types.Finding {
	var findings []types.Finding

	for _, cert := range data {
		if isSystemTrustStore(cert.Path) {
			continue
		}

		if cert.DaysUntilExp <= 0 {
			findings = append(findings, types.Finding{
				ID:               "TLS-001",
				Category:         types.CategoryTLS,
				Severity:         types.SeverityCritical,
				Title:            "TLS certificate has expired",
				Description:      fmt.Sprintf("Certificate '%s' expired on %s", cert.Path, cert.NotAfter),
				Risk:             "Expired certificates cause TLS errors and service disruption. Clients cannot verify the server's identity",
				Solution:         "Renew the certificate immediately. For Let's Encrypt, run certbot renew. For self-signed, generate a new one",
				Reference:        "https://letsencrypt.org/docs/expiration-emails/",
				File:             cert.Path,
				EstimatedFixTime: "15 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP0,
			})
		} else if cert.DaysUntilExp < 30 {
			findings = append(findings, types.Finding{
				ID:               "TLS-002",
				Category:         types.CategoryTLS,
				Severity:         types.SeverityHigh,
				Title:            "TLS certificate is expiring soon",
				Description:      fmt.Sprintf("Certificate '%s' will expire in %d days (on %s)", cert.Path, cert.DaysUntilExp, cert.NotAfter),
				Risk:             "Certificates expiring within 30 days may cause service disruption if not renewed in time",
				Solution:         "Renew the certificate. For automated renewal, consider certbot or acme.sh with cron",
				Reference:        "https://letsencrypt.org/docs/expiration-emails/",
				File:             cert.Path,
				EstimatedFixTime: "15 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP1,
			})
		} else if cert.DaysUntilExp < 90 {
			findings = append(findings, types.Finding{
				ID:               "TLS-003",
				Category:         types.CategoryTLS,
				Severity:         types.SeverityLow,
				Title:            "TLS certificate expiring within 90 days",
				Description:      fmt.Sprintf("Certificate '%s' will expire in %d days", cert.Path, cert.DaysUntilExp),
				Risk:             "Plan to renew the certificate before it expires",
				Solution:         "Ensure automated renewal is configured and working",
				Reference:        "https://letsencrypt.org/docs/expiration-emails/",
				File:             cert.Path,
				EstimatedFixTime: "15 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP2,
			})
		}

		if cert.SelfSigned {
			findings = append(findings, types.Finding{
				ID:               "TLS-004",
				Category:         types.CategoryTLS,
				Severity:         types.SeverityMedium,
				Title:            "Self-signed TLS certificate is in use",
				Description:      fmt.Sprintf("Certificate '%s' is self-signed (issuer: %s)", cert.Path, cert.Issuer),
				Risk:             "Self-signed certificates are not trusted by browsers and clients, causing security warnings",
				Solution:         "Use a certificate from a trusted CA like Let's Encrypt, or add the self-signed cert to the trust store",
				Reference:        "https://letsencrypt.org/getting-started/",
				File:             cert.Path,
				EstimatedFixTime: "1 hour",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP2,
			})
		}

		if cert.IsCA {
			findings = append(findings, types.Finding{
				ID:               "TLS-005",
				Category:         types.CategoryTLS,
				Severity:         types.SeverityInfo,
				Title:            "Server certificate is marked as a Certificate Authority",
				Description:      fmt.Sprintf("Certificate '%s' has CA:TRUE in Basic Constraints", cert.Path),
				Risk:             "Server certificates should not have CA capabilities. A compromised server cert could be misused to sign other certificates",
				Solution:         "Regenerate the certificate without CA:TRUE. Use only the basicConstraints extension with CA:FALSE for server certs",
				Reference:        "https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9",
				File:             cert.Path,
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP3,
			})
		}
	}

	return findings
}
