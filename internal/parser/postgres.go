package parser

import (
	"bufio"
	"os"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func parsePostgresConfig(path string, result *Result) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()

	if result.PostgresData == nil {
		result.PostgresData = &types.PostgresData{}
	}

	isHBA := strings.Contains(strings.ToLower(path), "pg_hba")

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if isHBA {
			parts := strings.Fields(line)
			if len(parts) >= 4 {
				authMethod := parts[len(parts)-1]
				result.PostgresData.AuthMethod = authMethod
				result.PostgresData.HBA += line + "\n"
			}
		} else {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])
			val = strings.Trim(val, "'\"")

			switch key {
			case "listen_addresses":
				result.PostgresData.ListenAddr = val
			case "port":
				result.PostgresData.Port = val
			case "ssl":
				result.PostgresData.SSLEnabled = val == "on"
			case "max_connections":
				result.PostgresData.MaxConn = val
			}
		}
	}

	result.PostgresData.Config = path
}

func findPostgresConfigs(dir string) []string {
	candidates := []string{
		dir + "/pg_hba.conf",
		dir + "/postgresql.conf",
	}
	knownDirs := []string{
		"/etc/postgresql/",
		"/var/lib/postgres/data/",
		"/var/lib/postgresql/data/",
		"/var/lib/pgsql/data/",
	}
	for _, d := range knownDirs {
		for _, name := range []string{"pg_hba.conf", "postgresql.conf"} {
			candidates = append(candidates, d+name)
		}
	}
	var found []string
	for _, p := range candidates {
		if fileExists(p) {
			found = append(found, p)
		}
	}
	return found
}
