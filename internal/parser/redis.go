package parser

import (
	"bufio"
	"os"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func parseRedisConfig(path string, result *Result) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()

	if result.RedisData == nil {
		result.RedisData = &types.RedisData{
			ProtectedMode: "not-found",
		}
	}
	rd := result.RedisData
	rd.File = path

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, " ", 2)
		if len(parts) < 2 {
			continue
		}

		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])

		switch key {
		case "bind":
			if rd.Bind == "" {
				rd.Bind = val
			}
		case "port":
			if rd.Port == "" {
				rd.Port = val
			}
		case "requirepass":
			rd.RequirePass = strings.ToLower(val) != "" && strings.ToLower(val) != "\"\""
		case "protected-mode":
			rd.ProtectedMode = val
		case "appendonly":
			rd.AppendOnly = strings.ToLower(val) == "yes"
		}
	}
}

func findRedisConfigs(dir string) []string {
	candidates := []string{
		dir + "/redis.conf",
		dir + "/valkey.conf",
		"/etc/redis/redis.conf",
		"/etc/valkey/valkey.conf",
	}
	var found []string
	for _, p := range candidates {
		if fileExists(p) {
			found = append(found, p)
		}
	}
	return found
}
