package parser

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func parseDockerfile(path string, result *Result) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	df := &types.DockerfileData{
		Path: path,
	}

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "FROM "):
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				df.BaseImage = parts[1]
				if len(parts) >= 3 && strings.ToUpper(parts[2]) == "AS" {
					df.HasMultiStage = true
				}
			}
			df.Directives = append(df.Directives, types.DockerfileDirective{
				Instruction: "FROM",
				Value:       line,
				Line:        lineNum,
			})

		case strings.HasPrefix(upper, "USER "):
			val := strings.TrimSpace(line[5:])
			if val == "root" || val == "0" {
				df.HasRootUser = true
			}
			df.Directives = append(df.Directives, types.DockerfileDirective{
				Instruction: "USER",
				Value:       val,
				Line:        lineNum,
			})

		case strings.HasPrefix(upper, "COPY "), strings.HasPrefix(upper, "ADD "):
			df.Directives = append(df.Directives, types.DockerfileDirective{
				Instruction: strings.Split(upper, " ")[0],
				Value:       line,
				Line:        lineNum,
			})

		case strings.HasPrefix(upper, "EXPOSE "):
			parts := strings.Fields(line)
			for _, p := range parts[1:] {
				df.ExposedPorts = append(df.ExposedPorts, p)
			}

		case strings.HasPrefix(upper, "HEALTHCHECK"):
			df.HasHealthCheck = true
			df.Directives = append(df.Directives, types.DockerfileDirective{
				Instruction: "HEALTHCHECK",
				Value:       line,
				Line:        lineNum,
			})

		default:
			df.Directives = append(df.Directives, types.DockerfileDirective{
				Instruction: strings.Split(upper, " ")[0],
				Value:       line,
				Line:        lineNum,
			})
		}
	}

	result.Dockerfile = df
}

func findDockerfiles(dir string) []string {
	var files []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		if !entry.IsDir() && (entry.Name() == "Dockerfile" || strings.HasPrefix(entry.Name(), "Dockerfile.")) {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}
	return files
}
