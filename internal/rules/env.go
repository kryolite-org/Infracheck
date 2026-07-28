package rules

import (
	"fmt"

	"github.com/infracheck/infracheck/pkg/types"
)

func checkEnv(data *types.EnvData) []types.Finding {
	var findings []types.Finding

	for _, ef := range data.EnvFiles {
		if len(ef.Secrets) > 0 {
			for _, secret := range ef.Secrets {
				findings = append(findings, types.Finding{
					ID:               "ENV-001",
					Category:         types.CategorySecrets,
					Severity:         types.SeverityCritical,
					Title:            "Potential secret exposed in environment file",
					Description:      fmt.Sprintf("File '%s' contains potential secret: %s=%s", ef.Path, secret, maskValue(ef.Vars[secret])),
					Risk:             "Exposed secrets in environment files can lead to unauthorized access to services and data",
					Solution:         "Remove secrets from .env files. Use a secret manager like HashiCorp Vault, AWS Secrets Manager, or Docker secrets",
					Reference:        "https://12factor.net/config",
					File:             ef.Path,
					EstimatedFixTime: "1 hour",
					Difficulty:       types.DifficultyMedium,
					Priority:         types.PriorityP0,
				})
			}
		}
	}

	return findings
}

func maskValue(val string) string {
	if len(val) <= 4 {
		return "****"
	}
	return val[:2] + "****" + val[len(val)-2:]
}
