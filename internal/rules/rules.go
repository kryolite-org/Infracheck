package rules

import (
	"github.com/infracheck/infracheck/pkg/types"
)

type Rule struct {
	ID          string
	Category    types.Category
	Severity    types.Severity
	Title       string
	Description string
	Risk        string
	Solution    string
	Reference   string
}

var RuleCountByCategory = map[types.Category]int{
	types.CategoryDocker:      18,
	types.CategoryDockerfile:  9,
	types.CategoryLinux:       11,
	types.CategoryPermissions: 8,
	types.CategorySSH:         8,
	types.CategoryNginx:       9,
	types.CategoryPostgreSQL:  6,
	types.CategoryRedis:       4,
	types.CategoryTLS:         4,
	types.CategorySecrets:     9,
	types.CategoryEnv:         1,
}

func RunDockerRules(data *types.DockerData) []types.Finding {
	return CheckDockerCompose(data)
}

func RunDockerfileRules(data *types.DockerfileData) []types.Finding {
	if data == nil {
		return nil
	}
	return checkDockerfile(data)
}

func RunLinuxRules(data *types.LinuxData) []types.Finding {
	if data == nil {
		return nil
	}
	return checkLinux(data)
}

func RunSSHRules(data *types.SSHData) []types.Finding {
	if data == nil {
		return nil
	}
	return checkSSH(data)
}

func RunNginxRules(data *types.NginxData) []types.Finding {
	if data == nil {
		return nil
	}
	return checkNginx(data)
}

func RunPostgresRules(data *types.PostgresData) []types.Finding {
	if data == nil {
		return nil
	}
	return checkPostgres(data)
}

func RunRedisRules(data *types.RedisData) []types.Finding {
	if data == nil {
		return nil
	}
	return checkRedis(data)
}

func RunTLSRules(data []types.TLSData) []types.Finding {
	if len(data) == 0 {
		return nil
	}
	return checkTLS(data)
}

func RunEnvRules(data *types.EnvData) []types.Finding {
	if data == nil {
		return nil
	}
	return checkEnv(data)
}
