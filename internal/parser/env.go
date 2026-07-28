package parser

import (
	"os"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func parseEnvFile(path string, result *Result) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	if result.EnvData == nil {
		result.EnvData = &types.EnvData{}
	}

	ef := types.EnvFile{
		Path: path,
		Vars: make(map[string]string),
	}

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		val = strings.Trim(val, "\"'")
		ef.Vars[key] = val
		if looksLikeSecret(key, val) {
			ef.Secrets = append(ef.Secrets, key)
		}
	}

	result.EnvData.EnvFiles = append(result.EnvData.EnvFiles, ef)
}

func findEnvFiles(dir string) []string {
	var files []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		if !entry.IsDir() && (entry.Name() == ".env" ||
			strings.HasPrefix(entry.Name(), ".env.") ||
			entry.Name() == ".env.local") {
			files = append(files, dir+"/"+entry.Name())
		}
	}
	return files
}
