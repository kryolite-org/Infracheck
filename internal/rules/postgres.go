package rules

import (
	"fmt"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func checkPostgres(data *types.PostgresData) []types.Finding {
	var findings []types.Finding

	if data.AuthMethod == "" || data.AuthMethod == "trust" {
		findings = append(findings, types.Finding{
			ID:               "PG-001",
			Category:         types.CategoryPostgreSQL,
			Severity:         types.SeverityCritical,
			Title:            "PostgreSQL authentication method is 'trust'",
			Description:      fmt.Sprintf("pg_hba.conf uses '%s' authentication method", data.AuthMethod),
			Risk:             "Trust authentication allows connections without a password, granting full access to anyone who can connect",
			Solution:         "Change 'trust' to 'md5' or 'scram-sha-256' in pg_hba.conf. Then reload PostgreSQL",
			Reference:        "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html",
			File:             data.Config,
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP0,
		})
	}

	if data.AuthMethod == "password" {
		findings = append(findings, types.Finding{
			ID:               "PG-002",
			Category:         types.CategoryPostgreSQL,
			Severity:         types.SeverityMedium,
			Title:            "PostgreSQL uses password authentication (cleartext)",
			Description:      "pg_hba.conf uses 'password' authentication which sends passwords in cleartext",
			Risk:             "Cleartext password authentication transmits passwords without encryption",
			Solution:         "Change 'password' to 'md5' or 'scram-sha-256' in pg_hba.conf",
			Reference:        "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html",
			File:             data.Config,
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP2,
		})
	}

	if data.ListenAddr == "*" || data.ListenAddr == "0.0.0.0" {
		findings = append(findings, types.Finding{
			ID:               "PG-003",
			Category:         types.CategoryPostgreSQL,
			Severity:         types.SeverityHigh,
			Title:            "PostgreSQL listens on all interfaces",
			Description:      fmt.Sprintf("listen_addresses is set to '%s'", data.ListenAddr),
			Risk:             "Listening on all interfaces exposes PostgreSQL to the network, increasing attack surface",
			Solution:         "Set listen_addresses to 'localhost' or specific IP addresses in postgresql.conf",
			Reference:        "https://www.postgresql.org/docs/current/runtime-config-connection.html",
			File:             data.Config,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}

	if !data.SSLEnabled {
		findings = append(findings, types.Finding{
			ID:               "PG-004",
			Category:         types.CategoryPostgreSQL,
			Severity:         types.SeverityHigh,
			Title:            "PostgreSQL SSL is not enabled",
			Description:      "SSL is not enabled in PostgreSQL configuration",
			Risk:             "Without SSL, data between client and server is transmitted unencrypted",
			Solution:         "Set 'ssl = on' in postgresql.conf and configure ssl_cert_file and ssl_key_file",
			Reference:        "https://www.postgresql.org/docs/current/ssl-tcp.html",
			File:             data.Config,
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP1,
		})
	}

	if data.Port != "" && data.Port != "5432" {
		findings = append(findings, types.Finding{
			ID:               "PG-005",
			Category:         types.CategoryPostgreSQL,
			Severity:         types.SeverityInfo,
			Title:            "PostgreSQL running on non-standard port",
			Description:      fmt.Sprintf("PostgreSQL port is set to '%s'", data.Port),
			Risk:             "Non-standard port provides minimal security benefit but may reduce automated attacks",
			Solution:         "Verify this is intentional. Standard port is 5432",
			Reference:        "https://www.postgresql.org/docs/current/runtime-config-connection.html",
			File:             data.Config,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP3,
		})
	}

	if strings.Contains(data.HBA, "all") && strings.Contains(data.HBA, "0.0.0.0/0") {
		findings = append(findings, types.Finding{
			ID:               "PG-006",
			Category:         types.CategoryPostgreSQL,
			Severity:         types.SeverityCritical,
			Title:            "PostgreSQL allows all connections from any address",
			Description:      "pg_hba.conf allows connections from all IPs to all databases",
			Risk:             "This configuration allows any host to attempt connecting to any database",
			Solution:         "Restrict pg_hba.conf entries to specific IP ranges and databases",
			Reference:        "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html",
			File:             data.Config,
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP0,
		})
	}

	return findings
}
