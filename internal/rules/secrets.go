package rules

import (
	"fmt"

	"github.com/infracheck/infracheck/pkg/types"
)

func checkSecrets(data *types.SecretsData) []types.Finding {
	var findings []types.Finding

	for _, match := range data.Matches {
		switch match.Pattern {
		case "aws":
			findings = append(findings, types.Finding{
				ID:               "SECRETS-001",
				Category:         types.CategorySecrets,
				Severity:         types.SeverityCritical,
				Title:            "AWS Access Key ID detected",
				Description:      fmt.Sprintf("Potential AWS key found at %s:%d", data.File, match.Line),
				Risk:             "Exposed AWS keys can lead to unauthorized cloud resource access and data breaches",
				Solution:         "Rotate the exposed key immediately. Remove it from the file. Use AWS IAM roles or secret manager",
				Reference:        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
				File:             data.File,
				Line:             match.Line,
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP0,
			})
		case "github":
			findings = append(findings, types.Finding{
				ID:               "SECRETS-002",
				Category:         types.CategorySecrets,
				Severity:         types.SeverityCritical,
				Title:            "GitHub token detected",
				Description:      fmt.Sprintf("Potential GitHub token found at %s:%d", data.File, match.Line),
				Risk:             "Exposed GitHub tokens can compromise repositories, workflows, and organization secrets",
				Solution:         "Revoke the token at GitHub.com > Settings > Developer settings. Use GitHub Actions secrets instead",
				Reference:        "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
				File:             data.File,
				Line:             match.Line,
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP0,
			})
		case "ssh":
			findings = append(findings, types.Finding{
				ID:               "SECRETS-003",
				Category:         types.CategorySecrets,
				Severity:         types.SeverityCritical,
				Title:            "SSH private key content detected",
				Description:      fmt.Sprintf("SSH private key header found at %s:%d", data.File, match.Line),
				Risk:             "Exposed SSH private keys can allow unauthorized server access and lateral movement",
				Solution:         "Rotate the key pair immediately. Remove the private key from this location. Use SSH agent or secret manager",
				Reference:        "https://docs.github.com/en/authentication/connecting-to-github-with-ssh/generating-a-new-ssh-key",
				File:             data.File,
				Line:             match.Line,
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP0,
			})
		case "jwt":
			findings = append(findings, types.Finding{
				ID:               "SECRETS-004",
				Category:         types.CategorySecrets,
				Severity:         types.SeverityHigh,
				Title:            "JWT token detected",
				Description:      fmt.Sprintf("Potential JWT token found at %s:%d", data.File, match.Line),
				Risk:             "Exposed JWT tokens can allow unauthorized API access and session hijacking",
				Solution:         "Rotate the JWT secret. Remove hardcoded tokens. Use environment variables or secret manager",
				Reference:        "https://jwt.io/introduction",
				File:             data.File,
				Line:             match.Line,
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP0,
			})
		case "api":
			findings = append(findings, types.Finding{
				ID:               "SECRETS-005",
				Category:         types.CategorySecrets,
				Severity:         types.SeverityHigh,
				Title:            "API key or secret detected",
				Description:      fmt.Sprintf("Potential API key/secret found at %s:%d", data.File, match.Line),
				Risk:             "Exposed API keys can allow unauthorized access to third-party services and APIs",
				Solution:         "Rotate the key. Store secrets in environment variables or a secret manager. Never hardcode secrets",
				Reference:        "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
				File:             data.File,
				Line:             match.Line,
				EstimatedFixTime: "30 min",
				Difficulty:       types.DifficultyMedium,
				Priority:         types.PriorityP0,
			})
		}
	}

	return findings
}

func RunSecretsRules(data *types.SecretsData) []types.Finding {
	if data == nil {
		return nil
	}
	return checkSecrets(data)
}
