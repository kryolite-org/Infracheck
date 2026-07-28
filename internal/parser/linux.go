package parser

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/infracheck/infracheck/pkg/types"
)

func parseLinuxSystem(dir string, result *Result) {
	if runtime.GOOS != "linux" {
		return
	}

	data := &types.LinuxData{}
	data.InContainer = isRunningInContainer()

	data.Files = findWorldWritableFiles(dir)
	data.PrivateKeys = findPrivateKeys(dir)
	data.OpenPorts = getOpenPorts()
	data.DiskUsage = getDiskUsage()
	data.MemoryUsage = getMemoryUsage()
	data.SwapEnabled = isSwapEnabled()
	data.FirewallStatus = detectFirewall()
	data.SUIDBinaries = findSUIDBinaries(dir)
	data.SGIDBinaries = findSGIDBinaries(dir)
	data.SudoNoPassword = checkSudoNoPassword()
	data.DuplicateUID0 = checkDuplicateUID0()
	data.PasswdPerms = getFilePerms("/etc/passwd")
	data.ShadowPerms = getFilePerms("/etc/shadow")
	data.CronPerms = getFilePerms("/etc/crontab")
	data.PendingUpdates = getPendingUpdates()
	data.InsecureMounts = getInsecureMounts(data.InContainer)
	data.KernelVersion, data.KernelRelease = getKernelVersion()

	result.LinuxData = data

	findAndParseEnvFiles(dir, result)

	detectRedisFromProcess(data.OpenPorts, result)
	for _, cfgPath := range findRedisConfigs(dir) {
		parseRedisConfig(cfgPath, result)
	}

	detectSSHFromProcess(data.OpenPorts, result)
	for _, cfgPath := range findSSHConfigs(dir) {
		parseSSHConfig(cfgPath, result)
	}

	detectPostgresFromProcess(data.OpenPorts, result)
	for _, cfgPath := range findPostgresConfigs(dir) {
		parsePostgresConfig(cfgPath, result)
	}

	knownTLSDirs := []string{
		"/var/lib/postgres/data/",
		"/var/lib/postgresql/data/",
		"/etc/nginx/ssl/",
		"/etc/ssl/",
		"/etc/nginx/",
	}
	for _, d := range knownTLSDirs {
		for _, td := range findTLSCerts(d) {
			already := false
			for _, existing := range result.TLSData {
				if existing.Path == td.Path {
					already = true
					break
				}
			}
			if !already {
				result.TLSData = append(result.TLSData, td)
			}
		}
	}
}

func findAndParseEnvFiles(dir string, result *Result) {
	WalkDir(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		name := info.Name()
		if strings.HasSuffix(name, ".env") {
			parseEnvFile(path, result)
			parseSecrets(path, result)
		} else if isSensitiveFile(name, path) {
			parseSensitiveFile(path, result)
			parseSecrets(path, result)
		}
		return nil
	})
}

func detectRedisFromProcess(ports []types.LinuxPortInfo, result *Result) {
	for _, p := range ports {
		if p.Port != 6379 {
			continue
		}
		process := strings.ToLower(p.Process)
		if !strings.Contains(process, "redis") && !strings.Contains(process, "valkey") {
			continue
		}
		if result.RedisData != nil {
			return
		}
		bind := p.Address
		if idx := strings.LastIndex(bind, ":"); idx >= 0 {
			bind = bind[:idx]
		}
		result.RedisData = &types.RedisData{
			Bind: bind,
			Port: "6379",
		}
		return
	}
}

func parsePrivateKey(path string, result *Result) {
	if result.LinuxData == nil {
		result.LinuxData = &types.LinuxData{}
	}
	if !isLikelyPrivateKey(path) {
		return
	}
	result.LinuxData.PrivateKeys = append(result.LinuxData.PrivateKeys, path)
}

func parseSensitiveFile(path string, result *Result) {
	if result.EnvData == nil {
		result.EnvData = &types.EnvData{}
	}

	ef := types.EnvFile{
		Path: path,
		Vars: make(map[string]string),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])
			val = strings.Trim(val, "\"'")
			ef.Vars[key] = val
			if looksLikeSecret(key, val) {
				ef.Secrets = append(ef.Secrets, key)
			}
		}
	}

	result.EnvData.EnvFiles = append(result.EnvData.EnvFiles, ef)
}

func looksLikeSecret(key, val string) bool {
	if val == "" || val == "***" || val == "xxxx" {
		return false
	}
	upper := strings.ToUpper(key)
	secretKeys := []string{"SECRET", "PASSWORD", "PASSWD", "TOKEN", "API_KEY", "API_SECRET",
		"ACCESS_KEY", "SECRET_KEY", "PRIVATE_KEY", "CREDENTIALS", "AUTH_TOKEN",
		"CONNECTION_STRING", "DATABASE_URL", "REDIS_URL", "MONGO_URI", "JWT_SECRET",
		"SECRET_KEY_BASE", "ENCRYPTION_KEY", "MASTER_KEY", "DB_PASSWORD", "DB_URL",
		"CLOUDINARY_URL", "STRIPE_KEY", "STRIPE_SECRET", "AWS_SECRET", "AWS_KEY",
		"GITHUB_TOKEN", "GITLAB_TOKEN", "SLACK_TOKEN", "DOCKER_PASSWORD", "DOCKER_TOKEN",
		"SSH_KEY", "PRIVATE_KEY_PATH"}

	for _, sk := range secretKeys {
		if strings.Contains(upper, sk) {
			return true
		}
	}
	return false
}

func findWorldWritableFiles(dir string) []types.LinuxFileInfo {
	var files []types.LinuxFileInfo
	WalkDir(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		// Skip pseudo-filesystems to avoid false positives and huge walks
		if strings.HasPrefix(path, "/proc/") || strings.HasPrefix(path, "/sys/") {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		perms := info.Mode().Perm()
		if perms&0002 != 0 {
			// Skip directories with sticky bit (e.g., /tmp, /var/tmp, /dev/shm)
			if info.IsDir() && info.Mode()&os.ModeSticky != 0 {
				return nil
			}
			files = append(files, types.LinuxFileInfo{
				Path:            path,
				Permissions:     perms.String(),
				Size:            info.Size(),
				IsWorldWritable: true,
			})
		}
		return nil
	})
	return files
}

func isRunningInContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	data, err := os.ReadFile("/proc/1/cgroup")
	if err == nil && strings.Contains(string(data), "docker") {
		return true
	}
	return false
}

func findPrivateKeys(dir string) []string {
	var keys []string
	WalkDir(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if !isPrivateKey(info.Name()) || !isLikelyPrivateKey(path) {
			return nil
		}
		if hasMatchingCert(path) {
			return nil
		}
		keys = append(keys, path)
		return nil
	})
	return keys
}

var snakeoilKeys = []string{
	"ssl-cert-snakeoil.key",
	"ssl-cert-snakeoil.pem",
}

func isSnakeoilKey(name string) bool {
	for _, s := range snakeoilKeys {
		if name == s {
			return true
		}
	}
	return false
}

var standardTLSKeyPrefixes = []string{
	"/etc/ssl/",
	"/etc/nginx/",
	"/etc/apache2/",
	"/etc/lighttpd/",
	"/var/lib/postgres",
	"/var/lib/postgresql",
}

func isStandardTLSPath(path string) bool {
	for _, prefix := range standardTLSKeyPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

var certDirAliases = []string{
	"",
	"/../certs/",
	"/../cert/",
}

func hasMatchingCert(keyPath string) bool {
	dir := filepath.Dir(keyPath)
	if ext := filepath.Ext(keyPath); ext != "" {
		keyPath = keyPath[:len(keyPath)-len(ext)]
	}
	certExts := []string{".crt", ".cert", ".cer", ".pem"}
	for _, alias := range certDirAliases {
		base := filepath.Clean(dir+alias) + "/" + filepath.Base(keyPath)
		for _, certExt := range certExts {
			if fileExists(base + certExt) {
				return true
			}
		}
	}
	if filepath.Base(keyPath) == "ssl-cert-snakeoil" {
		for _, certExt := range certExts {
			if fileExists("/etc/ssl/certs/ssl-cert-snakeoil" + certExt) {
				return true
			}
		}
	}
	return false
}

func isLikelyPrivateKey(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 4096)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return false
	}
	content := string(buf[:n])
	return strings.Contains(content, "-----BEGIN ")
}

func getOpenPorts() []types.LinuxPortInfo {
	cmd := exec.Command("ss", "-tlnp4")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}

	var ports []types.LinuxPortInfo
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		addr := fields[3]
		parts := strings.Split(addr, ":")
		if len(parts) < 2 {
			continue
		}
		portStr := parts[len(parts)-1]
		var port int
		if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
			continue
		}
		process := ""
		if len(fields) >= 6 {
			process = extractProcessName(fields[5])
		}
		ports = append(ports, types.LinuxPortInfo{
			Port:     port,
			Protocol: "tcp",
			Address:  addr,
			Process:  process,
		})
	}
	return ports
}

func detectPostgresFromProcess(ports []types.LinuxPortInfo, result *Result) {
	for _, p := range ports {
		if p.Port != 5432 {
			continue
		}
		process := strings.ToLower(p.Process)
		if !strings.Contains(process, "postgres") && !strings.Contains(process, "postmaster") {
			continue
		}
		if result.PostgresData != nil {
			return
		}
		result.PostgresData = &types.PostgresData{
			Port: "5432",
		}
		return
	}
}

func detectSSHFromProcess(ports []types.LinuxPortInfo, result *Result) {
	for _, p := range ports {
		if p.Port != 22 {
			continue
		}
		process := strings.ToLower(p.Process)
		if !strings.Contains(process, "ssh") {
			continue
		}
		if result.SSHData != nil {
			return
		}
		result.SSHData = &types.SSHData{
			Port: "22",
		}
		return
	}
}

func extractProcessName(raw string) string {
	if raw == "" || raw == "-" {
		return ""
	}
	idx := strings.Index(raw, "(\"")
	if idx == -1 {
		return raw
	}
	start := idx + 2
	end := strings.Index(raw[start:], "\"")
	if end == -1 {
		return raw
	}
	return raw[start : start+end]
}

func getDiskUsage() float64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err != nil {
		return 0
	}
	total := stat.Blocks * uint64(stat.Bsize)
	free := stat.Bfree * uint64(stat.Bsize)
	if total == 0 {
		return 0
	}
	return float64(total-free) / float64(total) * 100
}

func getMemoryUsage() float64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var total, free, buffers, cached uint64
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fmt.Sscanf(line, "MemTotal: %d kB", &total)
		}
		if strings.HasPrefix(line, "MemFree:") {
			fmt.Sscanf(line, "MemFree: %d kB", &free)
		}
		if strings.HasPrefix(line, "Buffers:") {
			fmt.Sscanf(line, "Buffers: %d kB", &buffers)
		}
		if strings.HasPrefix(line, "Cached:") {
			fmt.Sscanf(line, "Cached: %d kB", &cached)
		}
	}
	if total == 0 {
		return 0
	}
	used := total - free - buffers - cached
	return float64(used) / float64(total) * 100
}

func isSwapEnabled() bool {
	data, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return false
	}
	lines := strings.Split(string(data), "\n")
	return len(lines) > 1 && strings.TrimSpace(lines[1]) != ""
}

func findSUIDBinaries(dir string) []types.LinuxFileInfo {
	var files []types.LinuxFileInfo
	WalkDir(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if info.Mode()&os.ModeSetuid != 0 {
			files = append(files, types.LinuxFileInfo{
				Path:        path,
				Permissions: info.Mode().Perm().String(),
				Size:        info.Size(),
			})
		}
		return nil
	})
	return files
}

func findSGIDBinaries(dir string) []types.LinuxFileInfo {
	var files []types.LinuxFileInfo
	WalkDir(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if info.Mode()&os.ModeSetgid != 0 {
			files = append(files, types.LinuxFileInfo{
				Path:        path,
				Permissions: info.Mode().Perm().String(),
				Size:        info.Size(),
			})
		}
		return nil
	})
	return files
}

func checkSudoNoPassword() bool {
	data, err := os.ReadFile("/etc/sudoers")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "NOPASSWD") {
			return true
		}
	}
	return false
}

func checkDuplicateUID0() bool {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return false
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) >= 3 && parts[2] == "0" {
			count++
		}
	}
	return count > 1
}

func getFilePerms(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return info.Mode().Perm().String()
}

func getPendingUpdates() int {
	cmd := exec.Command("apt", "list", "--upgradable")
	cmd.Stderr = nil
	out, err := cmd.Output()
	if err != nil {
		return 0
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	count := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "/") && !strings.HasPrefix(line, "Listing") {
			count++
		}
	}
	return count
}

var realFSTypes = map[string]bool{
	"ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"f2fs": true, "vfat": true, "ntfs": true, "nfs": true,
	"cifs": true,
}

var skipMountFSTypes = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true,
	"tmpfs": true, "cgroup": true, "cgroup2": true, "overlay": true,
	"overlayfs": true, "nsfs": true, "tracefs": true, "debugfs": true,
	"securityfs": true, "configfs": true, "ramfs": true, "hugetlbfs": true,
	"mqueue": true, "fusectl": true, "binfmt_misc": true, "rpc_pipefs": true,
	"autofs": true, "portal": true, "bpf": true, "pstore": true,
	"efivarfs": true, "squashfs": true, "iso9660": true, "udf": true,
	"nfs4": true, "smb3": true, "fuse": true, "fuse.sshfs": true,
	"fuseblk": true, "ecryptfs": true, "docker": true, "overlay2": true,
	"aufs": true, "sockfs": true, "pipefs": true, "futexfs": true,
}

func getInsecureMounts(inContainer bool) []string {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	var insecure []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		fsType := fields[2]
		if skipMountFSTypes[fsType] {
			continue
		}
		if !realFSTypes[fsType] {
			continue
		}
		mountPoint := fields[1]
		if mountPoint == "/" || mountPoint == "/boot" || mountPoint == "/boot/efi" {
			continue
		}
		if strings.HasPrefix(mountPoint, "/snap/") {
			continue
		}
		if strings.HasPrefix(mountPoint, "/var/lib/docker") || strings.HasPrefix(mountPoint, "/var/lib/containerd") {
			continue
		}
		if strings.HasPrefix(mountPoint, "/var/lib/kubelet") {
			continue
		}
		if strings.HasPrefix(mountPoint, "/var/lib/lxd") || strings.HasPrefix(mountPoint, "/var/lib/machines") {
			continue
		}
		if strings.HasPrefix(mountPoint, "/media/") || strings.HasPrefix(mountPoint, "/mnt/") {
			continue
		}
		// Skip Docker-managed bind mounts when running inside a container
		if inContainer {
			if mountPoint == "/etc/hosts" || mountPoint == "/etc/hostname" || mountPoint == "/etc/resolv.conf" {
				continue
			}
		}
		opts := strings.Split(fields[3], ",")
		hasNoSuid := false
		hasNoDev := false
		hasNoExec := false
		for _, opt := range opts {
			opt = strings.TrimSpace(opt)
			if opt == "nosuid" {
				hasNoSuid = true
			}
			if opt == "nodev" {
				hasNoDev = true
			}
			if opt == "noexec" {
				hasNoExec = true
			}
		}
		if !hasNoSuid || !hasNoDev || !hasNoExec {
			insecure = append(insecure, fmt.Sprintf("%s on %s (%s)", fields[0], mountPoint, fields[3]))
		}
	}
	return insecure
}

func getKernelVersion() (string, string) {
	data, err := os.ReadFile("/proc/version")
	if err != nil {
		cmd := exec.Command("uname", "-r")
		out, err := cmd.Output()
		if err != nil {
			return "", ""
		}
		release := strings.TrimSpace(string(out))
		return release, release
	}
	line := strings.TrimSpace(string(data))
	parts := strings.Fields(line)
	if len(parts) >= 3 {
		return parts[0], parts[2]
	}
	return "", ""
}

func detectFirewall() types.FirewallStatus {
	if isRunningInContainer() {
		return types.FirewallUnknown
	}
	if os.Geteuid() != 0 {
		return types.FirewallUnknown
	}

	for _, path := range []string{"/usr/sbin/iptables", "/sbin/iptables"} {
		if _, err := os.Stat(path); err == nil {
			cmd := exec.Command(path, "-L", "-n")
			if err := cmd.Run(); err == nil {
				return types.FirewallActive
			}
		}
	}

	for _, path := range []string{"/usr/sbin/nft", "/sbin/nft"} {
		if _, err := os.Stat(path); err == nil {
			cmd := exec.Command(path, "list", "ruleset")
			if err := cmd.Run(); err == nil {
				return types.FirewallActive
			}
		}
	}

	if _, err := exec.LookPath("ufw"); err == nil {
		cmd := exec.Command("ufw", "status")
		if err := cmd.Run(); err == nil {
			return types.FirewallActive
		}
	}

	return types.FirewallInactive
}
