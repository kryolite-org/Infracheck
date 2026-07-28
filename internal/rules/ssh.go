package rules

import (
	"fmt"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func checkSSH(data *types.SSHData) []types.Finding {
	var findings []types.Finding

	if data.PermitRootLogin == "yes" || data.PermitRootLogin == "without-password" {
		if data.PermitRootLogin == "yes" {
			findings = append(findings, types.Finding{
				ID:               "SSH-001",
				Category:         types.CategorySSH,
				Severity:         types.SeverityCritical,
				Title:            "SSH root login is enabled with password",
				Description:      fmt.Sprintf("PermitRootLogin is set to '%s'", data.PermitRootLogin),
				Risk:             "Allowing root login with password makes the server highly vulnerable to brute force attacks",
				Solution:         "Set 'PermitRootLogin prohibit-password' or 'PermitRootLogin no' in sshd_config",
				Reference:        "https://www.ssh.com/academy/ssh/sshd_config",
				File:             data.File,
				EstimatedFixTime: "5 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP0,
			})
		} else {
			findings = append(findings, types.Finding{
				ID:               "SSH-002",
				Category:         types.CategorySSH,
				Severity:         types.SeverityMedium,
				Title:            "SSH root login is enabled",
				Description:      fmt.Sprintf("PermitRootLogin is set to '%s'", data.PermitRootLogin),
				Risk:             "Root login via SSH is a security risk even with key-based authentication",
				Solution:         "Consider setting 'PermitRootLogin no' and using sudo or su for administrative tasks",
				Reference:        "https://www.ssh.com/academy/ssh/sshd_config",
				File:             data.File,
				EstimatedFixTime: "15 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP1,
			})
		}
	}

	if data.PasswordAuth == "yes" {
		findings = append(findings, types.Finding{
			ID:               "SSH-003",
			Category:         types.CategorySSH,
			Severity:         types.SeverityHigh,
			Title:            "SSH password authentication is enabled",
			Description:      "PasswordAuthentication is set to 'yes'",
			Risk:             "Password authentication is vulnerable to brute force and credential guessing attacks",
			Solution:         "Set 'PasswordAuthentication no' and use SSH keys instead",
			Reference:        "https://www.ssh.com/academy/ssh/sshd_config",
			File:             data.File,
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}

	if data.PubkeyAuth == "no" {
		findings = append(findings, types.Finding{
			ID:               "SSH-004",
			Category:         types.CategorySSH,
			Severity:         types.SeverityHigh,
			Title:            "SSH public key authentication is disabled",
			Description:      fmt.Sprintf("PubkeyAuthentication is set to '%s'", data.PubkeyAuth),
			Risk:             "Disabling public key authentication removes a secure authentication method",
			Solution:         "Set 'PubkeyAuthentication yes' in sshd_config",
			Reference:        "https://www.ssh.com/academy/ssh/sshd_config",
			File:             data.File,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}

	if data.Port != "" && data.Port != "22" && data.Port != "not-found" {
		findings = append(findings, types.Finding{
			ID:               "SSH-005",
			Category:         types.CategorySSH,
			Severity:         types.SeverityInfo,
			Title:            "SSH running on non-standard port",
			Description:      fmt.Sprintf("SSH is configured on port: %s", data.Port),
			Risk:             "Non-standard SSH port provides security through obscurity, which is not a real security measure",
			Solution:         "Using a non-standard port can reduce automated attacks. Ensure key-based auth is used regardless",
			Reference:        "https://www.ssh.com/academy/ssh/sshd_config",
			File:             data.File,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP3,
		})
	}

	if data.Protocol != "" && data.Protocol != "2" && strings.Contains(data.Protocol, "1") {
		findings = append(findings, types.Finding{
			ID:               "SSH-006",
			Category:         types.CategorySSH,
			Severity:         types.SeverityCritical,
			Title:            "SSH protocol 1 is enabled",
			Description:      fmt.Sprintf("SSH Protocol is set to '%s'", data.Protocol),
			Risk:             "SSH protocol 1 is deprecated and has known vulnerabilities",
			Solution:         "Set 'Protocol 2' in sshd_config to use only SSH protocol 2",
			Reference:        "https://www.ssh.com/academy/ssh/sshd_config",
			File:             data.File,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP0,
		})
	}

	if data.PermitEmptyPasswords == "yes" {
		findings = append(findings, types.Finding{
			ID:               "SSH-008",
			Category:         types.CategorySSH,
			Severity:         types.SeverityCritical,
			Title:            "SSH permits empty passwords",
			Description:      "PermitEmptyPasswords is set to 'yes'",
			Risk:             "Empty passwords allow anyone to log in without authentication, bypassing all password security",
			Solution:         "Set 'PermitEmptyPasswords no' in sshd_config",
			Reference:        "https://www.ssh.com/academy/ssh/sshd_config",
			File:             data.File,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP0,
		})
	}

	if data.MaxAuthTries != "" {
		tries := 0
		if _, err := fmt.Sscanf(data.MaxAuthTries, "%d", &tries); err == nil && tries > 6 {
			findings = append(findings, types.Finding{
				ID:               "SSH-007",
				Category:         types.CategorySSH,
				Severity:         types.SeverityMedium,
				Title:            "SSH MaxAuthTries is too high",
				Description:      fmt.Sprintf("MaxAuthTries is set to %d (recommended: 3-6)", tries),
				Risk:             "High authentication retry limit makes brute force attacks easier",
				Solution:         "Set 'MaxAuthTries 3' in sshd_config",
				Reference:        "https://www.ssh.com/academy/ssh/sshd_config",
				File:             data.File,
				EstimatedFixTime: "5 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP2,
			})
		}
	}

	return findings
}
