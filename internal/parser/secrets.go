package parser

import (
	"bufio"
	"os"
	"regexp"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

var (
	awsKeyPat    = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	githubTokPat = regexp.MustCompile(`gh[pous]_[0-9a-zA-Z]{36}`)
	sshKeyPat    = regexp.MustCompile(`-----BEGIN (RSA|DSA|EC|OPENSSH|SSH2) PRIVATE KEY-----`)
	jwtPat       = regexp.MustCompile(`eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}`)
	apiKeyPat    = regexp.MustCompile(`(?i)(api[_-]?key|api[_-]?secret|app[_-]?secret)[=:]["']?([a-zA-Z0-9_\-]{16,64})["']?`)
)

type fileSecretScanner struct {
	name    string
	pattern *regexp.Regexp
}

var secretScanners = []fileSecretScanner{
	{"aws", awsKeyPat},
	{"github", githubTokPat},
	{"ssh", sshKeyPat},
	{"jwt", jwtPat},
	{"api", apiKeyPat},
}

func scanFileForSecrets(path string) []types.SecretsData {
	info, err := os.Stat(path)
	if err != nil {
		if logger.IsDebug() {
			logger.Debug("Cannot stat %s: %v", path, err)
		}
		return nil
	}

	cfg := getConfig()
	if info.Size() > cfg.MaxFileSize {
		if logger.IsDebug() {
			logger.Debug("Skipping oversized file (%d bytes): %s", info.Size(), path)
		}
		return nil
	}

	if !IsTextFile(path) && !looksLikeText(path) {
		if logger.IsDebug() {
			logger.Debug("Skipping non-text file: %s", path)
		}
		return nil
	}

	f, err := os.Open(path)
	if err != nil {
		if logger.IsDebug() {
			logger.Debug("Cannot open %s: %v", path, err)
		}
		return nil
	}
	defer f.Close()

	type matchAccum struct {
		name    string
		matches []types.SecretMatch
	}
	accum := make(map[string]*matchAccum)
	for _, s := range secretScanners {
		accum[s.name] = &matchAccum{name: s.name}
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		for _, s := range secretScanners {
			locs := s.pattern.FindAllStringIndex(line, -1)
			for _, loc := range locs {
				val := line[loc[0]:loc[1]]
				if len(val) > 64 {
					val = val[:64] + "..."
				}
				accum[s.name].matches = append(accum[s.name].matches, types.SecretMatch{
					Pattern: s.name,
					Value:   val,
					Line:    lineNum,
					File:    path,
				})
			}
		}
	}

	if err := scanner.Err(); err != nil {
		if logger.IsDebug() {
			logger.Debug("Error scanning %s: %v", path, err)
		}
		return nil
	}

	var results []types.SecretsData
	for _, a := range accum {
		if len(a.matches) > 0 {
			results = append(results, types.SecretsData{
				File:    path,
				Matches: a.matches,
			})
		}
	}

	return results
}

func parseSecrets(path string, result *Result) {
	secrets := scanFileForSecrets(path)
	if len(secrets) > 0 {
		result.Secrets = append(result.Secrets, secrets...)
	}
}
