package rules

import (
	"testing"

	"github.com/infracheck/infracheck/pkg/types"
)

func TestCheckDockerServiceSecrets(t *testing.T) {
	svc := types.DockerService{
		Name:  "web",
		Image: "nginx:1.25",
		Environment: []string{
			"DB_PASSWORD=mypassword",
			"NORMAL_VAR=hello",
		},
	}
	findings := checkDockerService(svc)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-SVC-009" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-SVC-009 finding for secret in env")
	}
}

func TestCheckDockerServiceNonStandardPort(t *testing.T) {
	svc := types.DockerService{
		Name:  "web",
		Image: "nginx:1.25",
		Ports: []string{"0.0.0.0:8080:8080"},
	}
	findings := checkDockerService(svc)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-SVC-004" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-SVC-004 finding for 0.0.0.0 binding")
	}
}

func TestCheckDockerServiceWithSecretsConfigured(t *testing.T) {
	svc := types.DockerService{
		Name:    "web",
		Image:   "nginx:1.25",
		Secrets: []string{"db_password"},
	}
	findings := checkDockerService(svc)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-SVC-010" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-SVC-010 finding for secrets configured")
	}
}

func TestCheckDockerContainer(t *testing.T) {
	// Test privileged container
	container := types.DockerContainer{
		ID:         "abc123",
		Name:       "test",
		Image:      "nginx",
		Privileged: true,
	}
	findings := checkDockerContainer(container)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-CON-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-CON-001 for privileged container")
	}

	// Test with bind mounts
	container2 := types.DockerContainer{
		Name:   "test2",
		Image:  "nginx",
		Mounts: []string{"/host:/container"},
	}
	findings2 := checkDockerContainer(container2)
	found2 := false
	for _, f := range findings2 {
		if f.ID == "DOCK-CON-002" {
			found2 = true
			break
		}
	}
	if !found2 {
		t.Error("expected DOCK-CON-002 for bind mount")
	}
}

func TestCheckDockerImage(t *testing.T) {
	img := types.DockerImage{
		ID:  "sha256:abc123def456",
		Tag: "latest",
	}
	findings := checkDockerImage(img)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-IMG-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-IMG-001 for latest tag")
	}

	// Tagged image should not trigger
	img2 := types.DockerImage{
		ID:  "sha256:abc123def456",
		Tag: "1.25",
	}
	findings2 := checkDockerImage(img2)
	if len(findings2) > 0 {
		t.Error("expected no findings for tagged image")
	}
}

func TestCheckDockerfileNoFrom(t *testing.T) {
	data := &types.DockerfileData{
		Path:      "Dockerfile",
		BaseImage: "scratch",
	}
	findings := checkDockerfile(data)
	for _, f := range findings {
		if f.ID == "DOCKERFILE-001" || f.ID == "DOCKERFILE-002" || f.ID == "DOCKERFILE-004" {
			t.Errorf("unexpected finding %s for scratch image", f.ID)
		}
	}
}

func TestContainsSecretKey(t *testing.T) {
	tests := []struct {
		env      string
		expected bool
	}{
		{"PASSWORD=secret123", true},
		{"DB_PASSWORD=", false},
		{"DB_PASSWORD=\"\"", false},
		{"NORMAL_VAR=hello", false},
		{"API_KEY=abc123", true},
		{"TOKEN=xyz", true},
	}
	for _, tt := range tests {
		if got := containsSecretKey(tt.env); got != tt.expected {
			t.Errorf("containsSecretKey(%q) = %v, want %v", tt.env, got, tt.expected)
		}
	}
}

func TestContainsPackageManager(t *testing.T) {
	tests := []struct {
		cmd      string
		expected bool
	}{
		{"RUN apt-get install curl", true},
		{"RUN apk add curl", true},
		{"RUN yum install -y httpd", true},
		{"RUN pip install flask", true},
		{"RUN npm install", true},
		{"RUN echo hello", false},
		{"RUN cp a b", false},
	}
	for _, tt := range tests {
		if got := containsPackageManager(tt.cmd); got != tt.expected {
			t.Errorf("containsPackageManager(%q) = %v, want %v", tt.cmd, got, tt.expected)
		}
	}
}

func TestCheckDockerfileBroadCopy(t *testing.T) {
	data := &types.DockerfileData{
		Path:      "Dockerfile",
		BaseImage: "ubuntu:22.04",
		Directives: []types.DockerfileDirective{
			{Instruction: "COPY", Value: "COPY . /app", Line: 5},
		},
	}
	findings := checkDockerfile(data)
	found := false
	for _, f := range findings {
		if f.ID == "DOCKERFILE-005" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCKERFILE-005 for broad COPY")
	}
}

func TestCheckPostgresListenAll(t *testing.T) {
	data := &types.PostgresData{
		ListenAddr: "*",
		SSLEnabled: false,
		AuthMethod: "md5",
	}
	findings := checkPostgres(data)
	found := false
	for _, f := range findings {
		if f.ID == "PG-003" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected PG-003 for listen all interfaces")
	}
}

func TestCheckPostgresNoSSL(t *testing.T) {
	data := &types.PostgresData{
		SSLEnabled: false,
		AuthMethod: "md5",
	}
	findings := checkPostgres(data)
	found := false
	for _, f := range findings {
		if f.ID == "PG-004" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected PG-004 for SSL disabled")
	}
}

func TestCheckPostgresCleartextPassword(t *testing.T) {
	data := &types.PostgresData{
		AuthMethod: "password",
	}
	findings := checkPostgres(data)
	found := false
	for _, f := range findings {
		if f.ID == "PG-002" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected PG-002 for password auth")
	}
}

func TestCheckRedisProtectedModeDisabled(t *testing.T) {
	data := &types.RedisData{
		RequirePass:   true,
		ProtectedMode: "no",
	}
	findings := checkRedis(data)
	found := false
	for _, f := range findings {
		if f.ID == "REDIS-003" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected REDIS-003 for protected mode disabled")
	}
}

func TestCheckRedisBindAll(t *testing.T) {
	data := &types.RedisData{
		Bind: "0.0.0.0",
	}
	findings := checkRedis(data)
	found := false
	for _, f := range findings {
		if f.ID == "REDIS-002" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected REDIS-002 for bind all")
	}
}

func TestCheckSSHProtocol1(t *testing.T) {
	data := &types.SSHData{
		Protocol: "2,1",
	}
	findings := checkSSH(data)
	found := false
	for _, f := range findings {
		if f.ID == "SSH-006" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected SSH-006 for protocol 1")
	}
}

func TestCheckSSHMaxAuthTries(t *testing.T) {
	data := &types.SSHData{
		MaxAuthTries: "10",
	}
	findings := checkSSH(data)
	found := false
	for _, f := range findings {
		if f.ID == "SSH-007" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected SSH-007 for high MaxAuthTries")
	}
}

func TestCheckNginxInsecureProtocols(t *testing.T) {
	data := &types.NginxData{
		Servers: []types.NginxServer{
			{
				ServerName: "test",
				SSLEnabled: true,
				Protocols:  []string{"TLSv1.0", "TLSv1.1"},
			},
		},
	}
	findings := checkNginx(data)
	found := false
	for _, f := range findings {
		if f.ID == "NGINX-004" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected NGINX-004 for insecure protocols")
	}
}

func TestCheckNginxNoSSLProtocols(t *testing.T) {
	data := &types.NginxData{
		Servers: []types.NginxServer{
			{
				ServerName: "test",
				SSLEnabled: true,
				Protocols:  nil,
			},
		},
	}
	findings := checkNginx(data)
	found := false
	for _, f := range findings {
		if f.ID == "NGINX-005" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected NGINX-005 for missing ssl_protocols")
	}
}

func TestCheckLinuxDiskHigh(t *testing.T) {
	data := &types.LinuxData{
		DiskUsage: 85.0,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-005" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-005 for high disk usage")
	}
}

func TestCheckLinuxDiskCritical(t *testing.T) {
	data := &types.LinuxData{
		DiskUsage: 95.0,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-004" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-004 for critical disk usage")
	}
}

func TestCheckLinuxMemoryHigh(t *testing.T) {
	data := &types.LinuxData{
		MemoryUsage: 85.0,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-007" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-007 for high memory usage")
	}
}

func TestCheckLinuxMemoryCritical(t *testing.T) {
	data := &types.LinuxData{
		MemoryUsage: 95.0,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-006" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-006 for critical memory usage")
	}
}

func TestCheckLinuxSwapDisabled(t *testing.T) {
	data := &types.LinuxData{
		SwapEnabled: false,
		MemoryUsage: 60.0,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-008" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-008 for disabled swap")
	}
}

func TestFormatSolution(t *testing.T) {
	result := formatSolution("chmod %s %s", "644", "file.txt")
	if result != "chmod 644 file.txt" {
		t.Errorf("expected 'chmod 644 file.txt', got %q", result)
	}
}

func TestCheckSSHPermitEmptyPasswords(t *testing.T) {
	data := &types.SSHData{
		PermitEmptyPasswords: "yes",
	}
	findings := checkSSH(data)
	found := false
	for _, f := range findings {
		if f.ID == "SSH-008" {
			found = true
			if f.Severity != types.SeverityCritical {
				t.Errorf("expected critical severity for empty passwords, got %v", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected SSH-008 finding for empty passwords")
	}
}

func TestCheckSSHNoPermitEmptyPasswords(t *testing.T) {
	data := &types.SSHData{
		PermitRootLogin:      "no",
		PasswordAuth:         "no",
		PubkeyAuth:           "yes",
		PermitEmptyPasswords: "no",
		Port:                 "22",
		Protocol:             "2",
	}
	findings := checkSSH(data)
	for _, f := range findings {
		if f.ID == "SSH-008" {
			t.Error("unexpected SSH-008 finding when disabled")
		}
	}
}

func TestCheckLinuxSUID(t *testing.T) {
	data := &types.LinuxData{
		SUIDBinaries: []types.LinuxFileInfo{
			{Path: "/usr/bin/suid-prog", Permissions: "-rwsr-xr-x"},
		},
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-010" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-010 finding for SUID binary")
	}
}

func TestCheckLinuxSGID(t *testing.T) {
	data := &types.LinuxData{
		SGIDBinaries: []types.LinuxFileInfo{
			{Path: "/usr/bin/sgid-prog", Permissions: "-rwxr-sr-x"},
		},
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-011" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-011 finding for SGID binary")
	}
}

func TestCheckLinuxPasswdPerms(t *testing.T) {
	data := &types.LinuxData{
		PasswdPerms: "-rw-rw-rw-",
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-012" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-012 finding for bad passwd perms")
	}
}

func TestCheckLinuxPasswdPermsOK(t *testing.T) {
	data := &types.LinuxData{
		PasswdPerms: "-rw-r--r--",
	}
	findings := checkLinux(data)
	for _, f := range findings {
		if f.ID == "LINUX-012" {
			t.Error("unexpected LINUX-012 finding for correct perms")
		}
	}
}

func TestCheckLinuxShadowPerms(t *testing.T) {
	data := &types.LinuxData{
		ShadowPerms: "-rw-rw-rw-",
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-013" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-013 finding for bad shadow perms")
	}
}

func TestCheckLinuxCronPerms(t *testing.T) {
	data := &types.LinuxData{
		CronPerms: "-rwxrwxrwx",
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-014" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-014 finding for bad cron perms")
	}
}

func TestCheckLinuxSudoNoPassword(t *testing.T) {
	data := &types.LinuxData{
		SudoNoPassword: true,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-015" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-015 finding for NOPASSWD")
	}
}

func TestCheckLinuxDuplicateUID0(t *testing.T) {
	data := &types.LinuxData{
		DuplicateUID0: true,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-016" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-016 finding for duplicate UID 0")
	}
}

func TestCheckLinuxPendingUpdates(t *testing.T) {
	data := &types.LinuxData{
		PendingUpdates: 25,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-017" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-017 finding for pending updates")
	}
}

func TestCheckLinuxPendingUpdatesMany(t *testing.T) {
	data := &types.LinuxData{
		PendingUpdates: 100,
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-017" && f.Severity == types.SeverityHigh {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-017 with high severity for many pending updates")
	}
}

func TestCheckLinuxInsecureMounts(t *testing.T) {
	data := &types.LinuxData{
		InsecureMounts: []string{"/dev/sda1 on /mnt (rw,relatime)"},
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-018" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-018 finding for insecure mount")
	}
}

func TestCheckLinuxKernelVersionOld(t *testing.T) {
	data := &types.LinuxData{
		KernelVersion: "Linux",
		KernelRelease: "4.19.0",
	}
	findings := checkLinux(data)
	found := false
	for _, f := range findings {
		if f.ID == "LINUX-019" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected LINUX-019 finding for old kernel")
	}
}

func TestCheckLinuxKernelVersionModern(t *testing.T) {
	data := &types.LinuxData{
		KernelVersion: "Linux",
		KernelRelease: "6.2.0",
	}
	findings := checkLinux(data)
	for _, f := range findings {
		if f.ID == "LINUX-019" {
			t.Error("unexpected LINUX-019 finding for modern kernel")
		}
	}
}

func TestCheckDockerContainerDockerSock(t *testing.T) {
	c := types.DockerContainer{
		Name:          "test",
		Image:         "nginx",
		HasDockerSock: true,
	}
	findings := checkDockerContainer(c)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-CON-003" {
			found = true
			if f.Severity != types.SeverityCritical {
				t.Errorf("expected critical severity for docker.sock, got %v", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected DOCK-CON-003 for docker.sock mount")
	}
}

func TestCheckDockerContainerDangerousCaps(t *testing.T) {
	c := types.DockerContainer{
		Name:   "test",
		Image:  "nginx",
		CapAdd: []string{"SYS_ADMIN", "NET_ADMIN"},
	}
	findings := checkDockerContainer(c)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-CON-004" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-CON-004 for dangerous capabilities")
	}
}

func TestCheckDockerContainerHostPID(t *testing.T) {
	c := types.DockerContainer{
		Name:    "test",
		Image:   "nginx",
		HostPID: true,
	}
	findings := checkDockerContainer(c)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-CON-005" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-CON-005 for host PID")
	}
}

func TestCheckDockerContainerWritableRootfs(t *testing.T) {
	c := types.DockerContainer{
		Name:           "test",
		Image:          "nginx",
		ReadonlyRootfs: false,
	}
	findings := checkDockerContainer(c)
	found := false
	for _, f := range findings {
		if f.ID == "DOCK-CON-006" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCK-CON-006 for writable rootfs")
	}
}

func TestCheckDockerContainerReadOnlyRootfs(t *testing.T) {
	c := types.DockerContainer{
		Name:           "test",
		Image:          "nginx",
		ReadonlyRootfs: true,
	}
	findings := checkDockerContainer(c)
	for _, f := range findings {
		if f.ID == "DOCK-CON-006" {
			t.Error("unexpected DOCK-CON-006 for readonly rootfs")
		}
	}
}

func TestCheckDockerfileADD(t *testing.T) {
	data := &types.DockerfileData{
		Path:      "Dockerfile",
		BaseImage: "ubuntu:22.04",
		Directives: []types.DockerfileDirective{
			{Instruction: "ADD", Value: "ADD app.tar.gz /app", Line: 3},
		},
	}
	findings := checkDockerfile(data)
	found := false
	for _, f := range findings {
		if f.ID == "DOCKERFILE-007" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCKERFILE-007 for ADD instruction")
	}
}

func TestCheckDockerfileNoADD(t *testing.T) {
	data := &types.DockerfileData{
		Path:      "Dockerfile",
		BaseImage: "ubuntu:22.04",
		Directives: []types.DockerfileDirective{
			{Instruction: "COPY", Value: "COPY . /app", Line: 3},
		},
	}
	findings := checkDockerfile(data)
	for _, f := range findings {
		if f.ID == "DOCKERFILE-007" {
			t.Error("unexpected DOCKERFILE-007 when only COPY is used")
		}
	}
}

func TestCheckDockerfileCurlBash(t *testing.T) {
	data := &types.DockerfileData{
		Path:      "Dockerfile",
		BaseImage: "ubuntu:22.04",
		Directives: []types.DockerfileDirective{
			{Instruction: "RUN", Value: "RUN curl -sSL https://example.com/install.sh | bash", Line: 5},
		},
	}
	findings := checkDockerfile(data)
	found := false
	for _, f := range findings {
		if f.ID == "DOCKERFILE-008" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCKERFILE-008 for curl bash")
	}
}

func TestCheckDockerfileSecrets(t *testing.T) {
	data := &types.DockerfileData{
		Path:      "Dockerfile",
		BaseImage: "ubuntu:22.04",
		Directives: []types.DockerfileDirective{
			{Instruction: "RUN", Value: "RUN echo API_KEY=supersecret123", Line: 5},
		},
	}
	findings := checkDockerfile(data)
	found := false
	for _, f := range findings {
		if f.ID == "DOCKERFILE-009" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected DOCKERFILE-009 for hardcoded secret")
	}
}

func TestCheckSecretsAWS(t *testing.T) {
	data := &types.SecretsData{
		File: "config.txt",
		Matches: []types.SecretMatch{
			{Pattern: "aws", Value: "AKIA1234567890123456", Line: 1, File: "config.txt"},
		},
	}
	findings := checkSecrets(data)
	found := false
	for _, f := range findings {
		if f.ID == "SECRETS-001" {
			found = true
			if f.Severity != types.SeverityCritical {
				t.Errorf("expected critical severity for AWS key, got %v", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected SECRETS-001 for AWS key")
	}
}

func TestCheckSecretsGitHub(t *testing.T) {
	data := &types.SecretsData{
		File: "config.txt",
		Matches: []types.SecretMatch{
			{Pattern: "github", Value: "ghp_123456789012345678901234567890123456", Line: 1, File: "config.txt"},
		},
	}
	findings := checkSecrets(data)
	found := false
	for _, f := range findings {
		if f.ID == "SECRETS-002" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected SECRETS-002 for GitHub token")
	}
}

func TestCheckSecretsSSH(t *testing.T) {
	data := &types.SecretsData{
		File: "id_rsa",
		Matches: []types.SecretMatch{
			{Pattern: "ssh", Value: "-----BEGIN RSA PRIVATE KEY-----", Line: 1, File: "id_rsa"},
		},
	}
	findings := checkSecrets(data)
	found := false
	for _, f := range findings {
		if f.ID == "SECRETS-003" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected SECRETS-003 for SSH private key")
	}
}

func TestCheckSecretsJWT(t *testing.T) {
	data := &types.SecretsData{
		File: "config.txt",
		Matches: []types.SecretMatch{
			{Pattern: "jwt", Value: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dae3e4b0e6f1", Line: 1, File: "config.txt"},
		},
	}
	findings := checkSecrets(data)
	found := false
	for _, f := range findings {
		if f.ID == "SECRETS-004" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected SECRETS-004 for JWT token")
	}
}

func TestCheckSecretsAPI(t *testing.T) {
	data := &types.SecretsData{
		File: "config.txt",
		Matches: []types.SecretMatch{
			{Pattern: "api", Value: "api_key=abcdef1234567890abcdef1234567890", Line: 1, File: "config.txt"},
		},
	}
	findings := checkSecrets(data)
	found := false
	for _, f := range findings {
		if f.ID == "SECRETS-005" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected SECRETS-005 for API key")
	}
}

func TestNilCheckSecretsRules(t *testing.T) {
	if findings := RunSecretsRules(nil); findings != nil {
		t.Error("expected nil for nil SecretsData")
	}
}

func TestPortSeverityLocalhost(t *testing.T) {
	tests := []struct {
		name        string
		port        types.LinuxPortInfo
		expectedSev types.Severity
		expectedPri types.Priority
	}{
		{"127.0.0.1:631", types.LinuxPortInfo{Port: 631, Address: "127.0.0.1:631"}, types.SeverityInfo, types.PriorityP3},
		{"::1:22", types.LinuxPortInfo{Port: 22, Address: "::1:22"}, types.SeverityInfo, types.PriorityP3},
		{"localhost:8080", types.LinuxPortInfo{Port: 8080, Address: "localhost:8080"}, types.SeverityInfo, types.PriorityP3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sev, pri := portSeverity(tt.port)
			if sev != tt.expectedSev {
				t.Errorf("portSeverity(%+v) severity = %v, want %v", tt.port, sev, tt.expectedSev)
			}
			if pri != tt.expectedPri {
				t.Errorf("portSeverity(%+v) priority = %v, want %v", tt.port, pri, tt.expectedPri)
			}
		})
	}
}

func TestPortSeverityExposed(t *testing.T) {
	tests := []struct {
		name        string
		port        types.LinuxPortInfo
		expectedSev types.Severity
		expectedPri types.Priority
	}{
		{"0.0.0.0:631", types.LinuxPortInfo{Port: 631, Address: "0.0.0.0:631"}, types.SeverityMedium, types.PriorityP2},
		{"0.0.0.0:22", types.LinuxPortInfo{Port: 22, Address: "0.0.0.0:22"}, types.SeverityHigh, types.PriorityP1},
		{":::8080", types.LinuxPortInfo{Port: 8080, Address: ":::8080"}, types.SeverityMedium, types.PriorityP2},
		{"10.0.0.1:5432", types.LinuxPortInfo{Port: 5432, Address: "10.0.0.1:5432"}, types.SeverityMedium, types.PriorityP2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sev, pri := portSeverity(tt.port)
			if sev != tt.expectedSev {
				t.Errorf("portSeverity(%+v) severity = %v, want %v", tt.port, sev, tt.expectedSev)
			}
			if pri != tt.expectedPri {
				t.Errorf("portSeverity(%+v) priority = %v, want %v", tt.port, pri, tt.expectedPri)
			}
		})
	}
}

func TestCheckOpenPortsLocalhost(t *testing.T) {
	data := &types.LinuxData{
		OpenPorts: []types.LinuxPortInfo{
			{Port: 631, Address: "127.0.0.1:631", Protocol: "tcp"},
		},
	}
	findings := checkOpenPorts(data)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != types.SeverityInfo {
		t.Errorf("expected info severity for localhost port, got %v", findings[0].Severity)
	}
	if findings[0].Priority != types.PriorityP3 {
		t.Errorf("expected P3 priority for localhost port, got %v", findings[0].Priority)
	}
}

func TestCheckOpenPortsExposed(t *testing.T) {
	data := &types.LinuxData{
		OpenPorts: []types.LinuxPortInfo{
			{Port: 631, Address: "0.0.0.0:631", Protocol: "tcp"},
		},
	}
	findings := checkOpenPorts(data)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != types.SeverityMedium {
		t.Errorf("expected medium severity for exposed port, got %v", findings[0].Severity)
	}
	if findings[0].Priority != types.PriorityP2 {
		t.Errorf("expected P2 priority for exposed port, got %v", findings[0].Priority)
	}
}

func TestCheckOpenPortsSSHExposed(t *testing.T) {
	data := &types.LinuxData{
		OpenPorts: []types.LinuxPortInfo{
			{Port: 22, Address: "0.0.0.0:22", Protocol: "tcp"},
		},
	}
	findings := checkOpenPorts(data)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != types.SeverityHigh {
		t.Errorf("expected high severity for exposed SSH, got %v", findings[0].Severity)
	}
	if findings[0].Priority != types.PriorityP1 {
		t.Errorf("expected P1 priority for exposed SSH, got %v", findings[0].Priority)
	}
}

func TestCheckOpenPortsEmpty(t *testing.T) {
	data := &types.LinuxData{}
	findings := checkOpenPorts(data)
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for no ports, got %d", len(findings))
	}
}

func TestContainsHardcodedSecret(t *testing.T) {
	tests := []struct {
		input    string
		expected bool
	}{
		{"echo API_KEY=supersecret", true},
		{"echo PASSWORD=123456", true},
		{"echo TOKEN=abc", true},
		{"echo hello world", false},
		{"ARG API_KEY", false},
		{"echo API_KEY=\"\"", false},
	}
	for _, tt := range tests {
		if got := containsHardcodedSecret(tt.input); got != tt.expected {
			t.Errorf("containsHardcodedSecret(%q) = %v, want %v", tt.input, got, tt.expected)
		}
	}
}
