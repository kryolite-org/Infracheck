package parser

import (
	"os"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func parseCaddyConfig(path string, result *Result) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	result.CaddyData = &types.CaddyData{
		Config: string(data),
	}
}

func findCaddyfiles(dir string) []string {
	for _, name := range []string{"Caddyfile", "Caddyfile.json"} {
		path := dir + "/" + name
		if _, err := os.Stat(path); err == nil {
			return []string{path}
		}
	}
	return nil
}

func extractCaddySites(config string) []string {
	var sites []string
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "{") || strings.HasPrefix(line, "}") {
			continue
		}
		firstWord := strings.Fields(line)
		if len(firstWord) > 0 && strings.Contains(firstWord[0], ".") {
			sites = append(sites, line)
		}
	}
	return sites
}
