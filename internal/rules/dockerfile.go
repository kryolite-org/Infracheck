package rules

import (
	"fmt"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func checkDockerfile(data *types.DockerfileData) []types.Finding {
	var findings []types.Finding

	if data.BaseImage == "" {
		findings = append(findings, types.Finding{
			ID:               "DOCKERFILE-001",
			Category:         types.CategoryDockerfile,
			Severity:         types.SeverityHigh,
			Title:            "Dockerfile has no FROM instruction",
			Description:      fmt.Sprintf("File '%s' does not specify a base image", data.Path),
			Risk:             "A Dockerfile without FROM is invalid and will not build",
			Solution:         "Add a FROM instruction specifying a base image",
			Reference:        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/",
			File:             data.Path,
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}

	if data.BaseImage == "scratch" {
		return findings
	}

	if strings.HasSuffix(data.BaseImage, ":latest") || !strings.Contains(data.BaseImage, ":") {
		findings = append(findings, types.Finding{
			ID:               "DOCKERFILE-002",
			Category:         types.CategoryDockerfile,
			Severity:         types.SeverityMedium,
			Title:            "Base image without specific version tag",
			Description:      fmt.Sprintf("Dockerfile '%s' uses base image '%s' without a specific version", data.Path, data.BaseImage),
			Risk:             "Using mutable tags like 'latest' can break builds when the base image changes",
			Solution:         "Pin to a specific version: FROM golang:1.22-alpine instead of FROM golang:latest",
			Reference:        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/",
			File:             data.Path,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP2,
		})
	}

	if !data.HasMultiStage {
		findings = append(findings, types.Finding{
			ID:               "DOCKERFILE-003",
			Category:         types.CategoryDockerfile,
			Severity:         types.SeverityLow,
			Title:            "Dockerfile does not use multi-stage builds",
			Description:      fmt.Sprintf("Dockerfile '%s' uses a single stage build", data.Path),
			Risk:             "Single-stage builds produce larger images containing build dependencies and tools",
			Solution:         "Use multi-stage builds: FROM ... AS builder and FROM ... COPY --from=builder",
			Reference:        "https://docs.docker.com/develop/develop-images/multistage-build/",
			File:             data.Path,
			EstimatedFixTime: "1 hour",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP3,
		})
	}

	if data.HasRootUser {
		findings = append(findings, types.Finding{
			ID:               "DOCKERFILE-004",
			Category:         types.CategoryDockerfile,
			Severity:         types.SeverityHigh,
			Title:            "USER root or default root user",
			Description:      fmt.Sprintf("Dockerfile '%s' uses USER root or does not set a non-root user", data.Path),
			Risk:             "Running as root inside the container increases the attack surface",
			Solution:         "Add 'USER 1000:1000' at the end of the Dockerfile to run as non-root",
			Reference:        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#user",
			File:             data.Path,
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}

	for _, dir := range data.Directives {
		inst := strings.ToUpper(dir.Instruction)
		if inst == "COPY" || inst == "ADD" {
			parts := strings.Fields(dir.Value)
			if len(parts) >= 2 {
				src := parts[1]
				if src == "." || src == "/*" || src == "/" {
					findings = append(findings, types.Finding{
						ID:               "DOCKERFILE-005",
						Category:         types.CategoryDockerfile,
						Severity:         types.SeverityMedium,
						Title:            "Broad COPY/ADD source detected",
						Description:      fmt.Sprintf("Line %d: %s copies a broad source '%s'", dir.Line, inst, src),
						Risk:             "Copying the entire build context can include sensitive files and increases image size",
						Solution:         "Use a .dockerignore file and copy only specific files: COPY requirements.txt /app/",
						Reference:        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/",
						File:             data.Path,
						Line:             dir.Line,
						EstimatedFixTime: "15 min",
						Difficulty:       types.DifficultyEasy,
						Priority:         types.PriorityP2,
					})
				}
			}
		}

		if inst == "RUN" && containsPackageManager(dir.Value) {
			findings = append(findings, types.Finding{
				ID:               "DOCKERFILE-006",
				Category:         types.CategoryDockerfile,
				Severity:         types.SeverityInfo,
				Title:            "Package manager usage in RUN instruction",
				Description:      fmt.Sprintf("Line %d: %s", dir.Line, dir.Value),
				Risk:             "Verify that package manager cache is cleaned to keep image size small",
				Solution:         "Add '&& rm -rf /var/lib/apt/lists/*' after apt-get install to clean cache",
				Reference:        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/",
				File:             data.Path,
				Line:             dir.Line,
				EstimatedFixTime: "5 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP3,
			})
		}
	}

	reportedADD := false
	for _, dir := range data.Directives {
		inst := strings.ToUpper(dir.Instruction)

		if inst == "ADD" && !reportedADD {
			reportedADD = true
			findings = append(findings, types.Finding{
				ID:               "DOCKERFILE-007",
				Category:         types.CategoryDockerfile,
				Severity:         types.SeverityMedium,
				Title:            "ADD instruction used instead of COPY",
				Description:      fmt.Sprintf("Line %d: %s", dir.Line, dir.Value),
				Risk:             "ADD has extra features (URL download, tar auto-extraction) that can introduce unexpected files or remote dependencies",
				Solution:         "Use COPY instead of ADD when you only need to copy local files. Use curl/wget in RUN for remote downloads",
				Reference:        "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#add-or-copy",
				File:             data.Path,
				Line:             dir.Line,
				EstimatedFixTime: "15 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP2,
			})
		}

		if inst == "RUN" {
			if strings.Contains(dir.Value, "curl") && (strings.Contains(dir.Value, "| bash") || strings.Contains(dir.Value, "| sh")) {
				findings = append(findings, types.Finding{
					ID:               "DOCKERFILE-008",
					Category:         types.CategoryDockerfile,
					Severity:         types.SeverityHigh,
					Title:            "Piping curl to shell detected",
					Description:      fmt.Sprintf("Line %d: %s", dir.Line, dir.Value),
					Risk:             "Piping curl output directly to bash executes untrusted code without validation, enabling supply chain attacks",
					Solution:         "Download the script, verify its checksum, then execute. Or use a package manager to install the software",
					Reference:        "https://blog.sandstorm.io/news/2015-09-24-is-curl-bash-insecure.html",
					File:             data.Path,
					Line:             dir.Line,
					EstimatedFixTime: "30 min",
					Difficulty:       types.DifficultyMedium,
					Priority:         types.PriorityP1,
				})
			}

			if containsHardcodedSecret(dir.Value) {
				findings = append(findings, types.Finding{
					ID:               "DOCKERFILE-009",
					Category:         types.CategorySecrets,
					Severity:         types.SeverityCritical,
					Title:            "Hardcoded secret in Dockerfile",
					Description:      fmt.Sprintf("Line %d: %s", dir.Line, dir.Value),
					Risk:             "Hardcoded secrets in Dockerfiles are visible in image layers, registry, and source control",
					Solution:         "Use build args with --secret flag (BuildKit), Docker secrets, or external secret manager",
					Reference:        "https://docs.docker.com/build/building/secrets/",
					File:             data.Path,
					Line:             dir.Line,
					EstimatedFixTime: "1 hour",
					Difficulty:       types.DifficultyMedium,
					Priority:         types.PriorityP0,
				})
			}
		}
	}

	return findings
}

func containsHardcodedSecret(s string) bool {
	upper := strings.ToUpper(s)
	secretPatterns := []string{
		"API_KEY=", "API_SECRET=", "PASSWORD=", "SECRET=",
		"TOKEN=", "ACCESS_KEY=", "SECRET_KEY=", "PRIVATE_KEY=",
		"JWT_SECRET=", "AUTH_TOKEN=", "DB_PASSWORD=",
	}
	for _, pattern := range secretPatterns {
		idx := strings.Index(upper, pattern)
		if idx >= 0 {
			valStart := idx + len(pattern)
			if valStart < len(s) {
				val := strings.TrimSpace(s[valStart:])
				if val != "" && val != "\"\"" && val != "''" {
					return true
				}
			}
		}
	}
	return false
}

func containsPackageManager(cmd string) bool {
	lower := strings.ToLower(cmd)
	managers := []string{"apt-get", "apt", "apk", "yum", "dnf", "pip", "npm", "gem", "cargo"}
	for _, m := range managers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}
