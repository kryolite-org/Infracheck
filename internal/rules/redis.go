package rules

import (
	"fmt"

	"github.com/infracheck/infracheck/pkg/types"
)

func checkRedis(data *types.RedisData) []types.Finding {
	var findings []types.Finding

	if !data.RequirePass {
		findings = append(findings, types.Finding{
			ID:               "REDIS-001",
			Category:         types.CategoryRedis,
			Severity:         types.SeverityCritical,
			Title:            "Redis has no password configured",
			Description:      "requirepass is not set in redis.conf",
			Risk:             "Without a password, anyone who can connect to Redis has full access to all data",
			Solution:         "Set a strong password: 'requirepass <strong-password>' in redis.conf and restart Redis",
			Reference:        "https://redis.io/docs/management/security/",
			File:             data.File,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP0,
		})
	}

	if data.Bind == "0.0.0.0" || data.Bind == "*" {
		findings = append(findings, types.Finding{
			ID:               "REDIS-002",
			Category:         types.CategoryRedis,
			Severity:         types.SeverityHigh,
			Title:            "Redis listens on all interfaces",
			Description:      fmt.Sprintf("bind is set to '%s'", data.Bind),
			Risk:             "Listening on all interfaces exposes Redis to the network, making it vulnerable to attacks",
			Solution:         "Set 'bind 127.0.0.1' in redis.conf to listen only on localhost",
			Reference:        "https://redis.io/docs/management/security/",
			File:             data.File,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}

	if data.ProtectedMode == "no" {
		findings = append(findings, types.Finding{
			ID:               "REDIS-003",
			Category:         types.CategoryRedis,
			Severity:         types.SeverityHigh,
			Title:            "Redis protected mode is disabled",
			Description:      "protected-mode is set to 'no'",
			Risk:             "Protected mode prevents external access when no password is set. Disabling it removes this protection",
			Solution:         "Set 'protected-mode yes' in redis.conf",
			Reference:        "https://redis.io/docs/management/security/",
			File:             data.File,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}

	if data.Port != "" && data.Port != "6379" {
		findings = append(findings, types.Finding{
			ID:               "REDIS-004",
			Category:         types.CategoryRedis,
			Severity:         types.SeverityInfo,
			Title:            "Redis running on non-standard port",
			Description:      fmt.Sprintf("Redis port is set to '%s'", data.Port),
			Risk:             "Non-standard port may reduce automated scanning but does not improve security",
			Solution:         "Verify this is intentional. Standard port is 6379",
			Reference:        "https://redis.io/docs/management/security/",
			File:             data.File,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP3,
		})
	}

	return findings
}
