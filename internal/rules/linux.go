package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/infracheck/infracheck/pkg/types"
)

func checkLinux(data *types.LinuxData) []types.Finding {
	var findings []types.Finding

	findings = append(findings, checkWorldWritableFiles(data)...)
	findings = append(findings, checkPrivateKeys(data)...)
	findings = append(findings, checkOpenPorts(data)...)
	findings = append(findings, checkDiskUsage(data)...)
	findings = append(findings, checkMemoryUsage(data)...)
	findings = append(findings, checkSwap(data)...)
	findings = append(findings, checkFirewall(data)...)
	findings = append(findings, checkSUIDBinaries(data)...)
	findings = append(findings, checkSGIDBinaries(data)...)
	findings = append(findings, checkPasswdPerms(data)...)
	findings = append(findings, checkShadowPerms(data)...)
	findings = append(findings, checkCronPerms(data)...)
	findings = append(findings, checkSudoNoPassword(data)...)
	findings = append(findings, checkDuplicateUID0(data)...)
	findings = append(findings, checkPendingUpdates(data)...)
	findings = append(findings, checkInsecureMounts(data)...)
	findings = append(findings, checkKernelVersion(data)...)

	return findings
}

func checkWorldWritableFiles(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if len(data.Files) > 0 {
		for _, f := range data.Files {
			findings = append(findings, types.Finding{
				ID:               "LINUX-001",
				Category:         types.CategoryPermissions,
				Severity:         types.SeverityHigh,
				Title:            "World-writable file or directory",
				Description:      fmt.Sprintf("File '%s' has permissions: %s", f.Path, f.Permissions),
				Risk:             "World-writable files can be modified by any user on the system, allowing privilege escalation or data tampering",
				Solution:         "Run: chmod o-w '%s' or use more restrictive permissions like 755 for directories, 644 for files",
				Reference:        "https://www.gnu.org/software/coreutils/manual/html_node/File-permissions.html",
				File:             f.Path,
				EstimatedFixTime: "15 min",
				Difficulty:       types.DifficultyEasy,
				Priority:         types.PriorityP1,
			})
		}
	}
	return findings
}

var standardTLSKeyPrefixes = []string{
	"/etc/ssl/",
	"/etc/nginx/",
	"/etc/apache2/",
	"/etc/lighttpd/",
	"/var/lib/postgres",
	"/var/lib/postgresql",
}

func keySeverity(key string) (types.Severity, types.Priority, string) {
	info, err := os.Stat(key)
	if err != nil {
		return types.SeverityCritical, types.PriorityP0, ""
	}
	mode := info.Mode()
	perms := mode.Perm()
	isSymlink := mode&os.ModeSymlink != 0
	clean := filepath.Clean(key)

	inStandardPath := false
	for _, prefix := range standardTLSKeyPrefixes {
		if strings.HasPrefix(clean, prefix) {
			inStandardPath = true
			break
		}
	}

	name := filepath.Base(clean)
	isSnakeoil := name == "ssl-cert-snakeoil.key" || name == "ssl-cert-snakeoil.pem"

	switch {
	case perms&0004 != 0 || perms&0002 != 0:
		return types.SeverityCritical, types.PriorityP0, "World-readable permissions"
	case isSymlink:
		return types.SeverityHigh, types.PriorityP1, "Symlink to private key"
	case isSnakeoil:
		return types.SeverityInfo, types.PriorityP3, "Default snakeoil test certificate"
	case inStandardPath && perms <= 0640:
		return types.SeverityLow, types.PriorityP2, "Standard TLS path with restricted permissions"
	case inStandardPath:
		return types.SeverityMedium, types.PriorityP2, "Standard TLS path"
	default:
		return types.SeverityHigh, types.PriorityP1, "Unexpected location"
	}
}

func checkPrivateKeys(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	for _, key := range data.PrivateKeys {
		severity, priority, reason := keySeverity(key)
		risk := "Exposed private keys can allow unauthorized access to servers and services"
		solution := "Remove or secure the key file. Ensure SSH keys have 600 permissions and are not in world-readable locations"
		if severity >= types.SeverityMedium && severity < types.SeverityInfo {
			risk = fmt.Sprintf("Private key in standard location (%s)", reason)
			solution = "No action needed if the key is used by a service. Verify it is properly secured with 600 permissions"
		} else if severity == types.SeverityInfo {
			risk = "Default snakeoil test certificate - not suitable for production"
			solution = "Replace with a proper certificate for production use. Snakeoil certs are for testing only"
		}

		title := "Private key file found"
		if severity == types.SeverityInfo {
			title = "Default test certificate in use"
		}

		findings = append(findings, types.Finding{
			ID:               "LINUX-002",
			Category:         types.CategorySecrets,
			Severity:         severity,
			Title:            title,
			Description:      fmt.Sprintf("Private key found at: %s", key),
			Risk:             risk,
			Solution:         solution,
			Reference:        "https://docs.github.com/en/authentication/connecting-to-github-with-ssh/generating-a-new-ssh-key",
			File:             key,
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         priority,
		})
	}
	return findings
}

func checkOpenPorts(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	for _, port := range data.OpenPorts {
		severity, priority := portSeverity(port)

		risk := "Open ports increase the attack surface. Each open port is a potential entry point for attackers"
		solution := "Close unused ports with iptables/ufw. Ensure only necessary services are listening"
		title := "Open TCP port detected"
		if severity == types.SeverityInfo {
			title = "Local-only service detected"
			risk = "This service is only reachable from your own computer. It is not exposed to the Internet."
			solution = "No action needed. This service is intentionally local-only."
		} else if severity == types.SeverityLow {
			risk = "Service is bound to 0.0.0.0 (all interfaces), exposing it to the network"
			solution = "Bind the service to 127.0.0.1 if local-only access is intended, or restrict access with a firewall"
		}

		findings = append(findings, types.Finding{
			ID:               "LINUX-003",
			Category:         types.CategoryLinux,
			Severity:         severity,
			Title:            title,
			Description:      openPortDescription(port),
			Risk:             risk,
			Solution:         solution,
			Reference:        "https://man7.org/linux/man-pages/man8/ss.8.html",
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         priority,
		})
	}
	if len(data.OpenPorts) == 0 {
		return findings
	}
	return findings
}

func portSeverity(port types.LinuxPortInfo) (types.Severity, types.Priority) {
	addr := port.Address
	host := addr
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		host = addr[:idx]
	}

	switch host {
	case "127.0.0.1", "::1", "localhost":
		return types.SeverityInfo, types.PriorityP3
	case "0.0.0.0", "::", "":
		if port.Port == 22 || port.Port == 21 || port.Port == 23 || port.Port == 3389 {
			return types.SeverityHigh, types.PriorityP1
		}
		if port.Port < 1024 {
			return types.SeverityMedium, types.PriorityP2
		}
		return types.SeverityMedium, types.PriorityP2
	default:
		return types.SeverityMedium, types.PriorityP2
	}
}

func checkDiskUsage(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.DiskUsage > 90 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-004",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityHigh,
			Title:            "Disk usage critically high",
			Description:      fmt.Sprintf("Disk usage is at %.1f%%", data.DiskUsage),
			Risk:             "Running out of disk space can cause service failures, data loss, and system instability",
			Solution:         "Clean up old logs, remove unused packages, expand disk, or set up log rotation",
			Reference:        "https://man7.org/linux/man-pages/man1/df.1.html",
			EstimatedFixTime: "1 hour",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP1,
		})
	} else if data.DiskUsage > 80 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-005",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityMedium,
			Title:            "Disk usage is high",
			Description:      fmt.Sprintf("Disk usage is at %.1f%%", data.DiskUsage),
			Risk:             "High disk usage may lead to performance degradation",
			Solution:         "Investigate disk usage and clean up unnecessary files",
			Reference:        "https://man7.org/linux/man-pages/man1/df.1.html",
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkMemoryUsage(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.MemoryUsage > 90 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-006",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityHigh,
			Title:            "Memory usage critically high",
			Description:      fmt.Sprintf("Memory usage is at %.1f%%", data.MemoryUsage),
			Risk:             "High memory usage can cause OOM kills and service disruptions",
			Solution:         "Add more RAM, optimize applications, or configure swap properly",
			Reference:        "https://man7.org/linux/man-pages/man1/free.1.html",
			EstimatedFixTime: "2 hours",
			Difficulty:       types.DifficultyHard,
			Priority:         types.PriorityP1,
		})
	} else if data.MemoryUsage > 80 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-007",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityMedium,
			Title:            "Memory usage is high",
			Description:      fmt.Sprintf("Memory usage is at %.1f%%", data.MemoryUsage),
			Risk:             "High memory usage may impact application performance",
			Solution:         "Monitor memory trends and plan for capacity increase if needed",
			Reference:        "https://man7.org/linux/man-pages/man1/free.1.html",
			EstimatedFixTime: "2 hours",
			Difficulty:       types.DifficultyHard,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkSwap(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if !data.SwapEnabled && data.MemoryUsage > 50 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-008",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityLow,
			Title:            "Swap is disabled",
			Description:      "No swap space is configured on this system",
			Risk:             "Without swap, the system may run out of memory more quickly under load",
			Solution:         "Consider enabling swap: fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile",
			Reference:        "https://wiki.archlinux.org/title/Swap",
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkFirewall(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	switch data.FirewallStatus {
	case types.FirewallUnknown:
		desc := "Firewall could not be checked. Reason: the audit was not run as root."
		solution := "Run with: sudo infracheck audit"
		if data.InContainer {
			desc = "Firewall could not be checked. Reason: the audit is running inside a container, which cannot access the host firewall."
			solution = "Run the audit on the host system directly (not from inside a container)"
		}
		findings = append(findings, types.Finding{
			ID:               "LINUX-020",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityInfo,
			Title:            "Firewall status could not be verified",
			Description:      desc,
			Risk:             "Without firewall verification, exposed services may go undetected",
			Solution:         solution,
			Reference:        "https://help.ubuntu.com/community/UFW",
			EstimatedFixTime: "N/A",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP3,
		})
	case types.FirewallInactive:
		findings = append(findings, types.Finding{
			ID:               "LINUX-009",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityHigh,
			Title:            "No active firewall detected",
			Description:      "No iptables, nftables, or ufw firewall rules were detected",
			Risk:             "Without a firewall, all services are exposed to the network, increasing attack surface",
			Solution:         "Enable and configure a firewall: ufw enable, iptables, or nftables",
			Reference:        "https://help.ubuntu.com/community/UFW",
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP1,
		})
	}
	return findings
}

func checkSUIDBinaries(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	for _, f := range data.SUIDBinaries {
		findings = append(findings, types.Finding{
			ID:               "LINUX-010",
			Category:         types.CategoryPermissions,
			Severity:         types.SeverityMedium,
			Title:            "SUID binary detected",
			Description:      fmt.Sprintf("File '%s' has SUID bit set (permissions: %s)", f.Path, f.Permissions),
			Risk:             "SUID binaries run with the owner's privileges, potentially allowing privilege escalation if vulnerable",
			Solution:         "Review if the SUID bit is necessary. Remove with: chmod u-s '%s'",
			Reference:        "https://man7.org/linux/man-pages/man7/capabilities.7.html",
			File:             f.Path,
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkSGIDBinaries(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	for _, f := range data.SGIDBinaries {
		findings = append(findings, types.Finding{
			ID:               "LINUX-011",
			Category:         types.CategoryPermissions,
			Severity:         types.SeverityLow,
			Title:            "SGID binary detected",
			Description:      fmt.Sprintf("File '%s' has SGID bit set (permissions: %s)", f.Path, f.Permissions),
			Risk:             "SGID binaries run with the group's privileges, potentially allowing unauthorized access",
			Solution:         "Review if the SGID bit is necessary. Remove with: chmod g-s '%s'",
			Reference:        "https://man7.org/linux/man-pages/man7/capabilities.7.html",
			File:             f.Path,
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkPasswdPerms(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.PasswdPerms != "" && permExceeds(data.PasswdPerms, 0644) {
		findings = append(findings, types.Finding{
			ID:               "LINUX-012",
			Category:         types.CategoryPermissions,
			Severity:         types.SeverityMedium,
			Title:            "/etc/passwd has insecure permissions",
			Description:      fmt.Sprintf("/etc/passwd has permissions: %s (expected: -rw-r--r-- or more restrictive)", data.PasswdPerms),
			Risk:             "Insecure passwd permissions could allow unauthorized user modification",
			Solution:         "Run: chmod 644 /etc/passwd",
			Reference:        "https://linux.die.net/man/5/passwd",
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkShadowPerms(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.ShadowPerms != "" && permExceeds(data.ShadowPerms, 0640) {
		findings = append(findings, types.Finding{
			ID:               "LINUX-013",
			Category:         types.CategoryPermissions,
			Severity:         types.SeverityCritical,
			Title:            "/etc/shadow has insecure permissions",
			Description:      fmt.Sprintf("/etc/shadow has permissions: %s (expected: max -rw-r----- or 640)", data.ShadowPerms),
			Risk:             "The shadow file contains password hashes. Insecure permissions expose them to offline brute force attacks",
			Solution:         "Run: chmod 640 /etc/shadow",
			Reference:        "https://linux.die.net/man/5/shadow",
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP0,
		})
	}
	return findings
}

func checkCronPerms(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.CronPerms != "" && permExceeds(data.CronPerms, 0644) {
		findings = append(findings, types.Finding{
			ID:               "LINUX-014",
			Category:         types.CategoryPermissions,
			Severity:         types.SeverityMedium,
			Title:            "/etc/crontab has insecure permissions",
			Description:      fmt.Sprintf("/etc/crontab has permissions: %s (expected: max -rw-r--r-- or 644)", data.CronPerms),
			Risk:             "Insecure crontab permissions could allow unauthorized task execution or privilege escalation",
			Solution:         "Run: chmod 644 /etc/crontab",
			Reference:        "https://man7.org/linux/man-pages/man5/crontab.5.html",
			EstimatedFixTime: "5 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkSudoNoPassword(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.SudoNoPassword {
		findings = append(findings, types.Finding{
			ID:               "LINUX-015",
			Category:         types.CategoryPermissions,
			Severity:         types.SeverityHigh,
			Title:            "Sudo configured without password",
			Description:      "NOPASSWD directive found in /etc/sudoers, allowing passwordless sudo access",
			Risk:             "Passwordless sudo allows any process or user with sudo access to gain root privileges without authentication",
			Solution:         "Remove NOPASSWD directives from /etc/sudoers. Use 'sudo' with password prompt instead",
			Reference:        "https://www.sudo.ws/docs/man/sudoers.man/",
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP1,
		})
	}
	return findings
}

func checkDuplicateUID0(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.DuplicateUID0 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-016",
			Category:         types.CategoryPermissions,
			Severity:         types.SeverityCritical,
			Title:            "Duplicate UID 0 detected",
			Description:      "Multiple users have UID 0 (root) in /etc/passwd",
			Risk:             "Multiple UID 0 entries means multiple users have full root privileges, making accountability and security auditing impossible",
			Solution:         "Review /etc/passwd and ensure only root has UID 0. Remove or reassign other UID 0 entries",
			Reference:        "https://linux.die.net/man/5/passwd",
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyEasy,
			Priority:         types.PriorityP0,
		})
	}
	return findings
}

func checkPendingUpdates(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.PendingUpdates > 50 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-017",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityHigh,
			Title:            "Many pending package updates",
			Description:      fmt.Sprintf("There are %d pending package updates available", data.PendingUpdates),
			Risk:             "Unpatched software is vulnerable to known exploits. Each update may contain critical security fixes",
			Solution:         "Run: apt update && apt upgrade (or your package manager's equivalent)",
			Reference:        "https://wiki.debian.org/Security",
			EstimatedFixTime: fmt.Sprintf("%d min", data.PendingUpdates/2),
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP1,
		})
	} else if data.PendingUpdates > 10 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-017",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityMedium,
			Title:            "Pending package updates",
			Description:      fmt.Sprintf("There are %d pending package updates available", data.PendingUpdates),
			Risk:             "Unpatched software may contain security vulnerabilities",
			Solution:         "Run: apt update && apt upgrade (or your package manager's equivalent)",
			Reference:        "https://wiki.debian.org/Security",
			EstimatedFixTime: "30 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkInsecureMounts(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	for _, mount := range data.InsecureMounts {
		findings = append(findings, types.Finding{
			ID:               "LINUX-018",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityMedium,
			Title:            "Insecure mount options detected",
			Description:      fmt.Sprintf("Mount point missing secure options: %s", mount),
			Risk:             "Mounts without nosuid, nodev, or noexec can allow privilege escalation and unauthorized execution",
			Solution:         "Remount with: mount -o remount,nosuid,nodev,noexec <mount_point>",
			Reference:        "https://man7.org/linux/man-pages/man8/mount.8.html",
			EstimatedFixTime: "15 min",
			Difficulty:       types.DifficultyMedium,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func checkKernelVersion(data *types.LinuxData) []types.Finding {
	var findings []types.Finding
	if data.KernelRelease == "" {
		return findings
	}
	var major, minor int
	fmt.Sscanf(data.KernelRelease, "%d.%d", &major, &minor)
	if major < 5 {
		findings = append(findings, types.Finding{
			ID:               "LINUX-019",
			Category:         types.CategoryLinux,
			Severity:         types.SeverityMedium,
			Title:            "Old kernel version detected",
			Description:      fmt.Sprintf("Running kernel %s (version %s)", data.KernelRelease, data.KernelVersion),
			Risk:             "Older kernels may have known vulnerabilities that are patched in newer versions",
			Solution:         "Upgrade the kernel: apt update && apt upgrade linux-image-<version>",
			Reference:        "https://www.kernel.org/category/releases.html",
			EstimatedFixTime: "1 hour",
			Difficulty:       types.DifficultyHard,
			Priority:         types.PriorityP2,
		})
	}
	return findings
}

func openPortDescription(port types.LinuxPortInfo) string {
	if port.Process != "" {
		return fmt.Sprintf("Port %d (%s) is open on %s - Process: %s", port.Port, port.Protocol, port.Address, port.Process)
	}
	addr := port.Address
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		addr = addr[:idx]
	}
	if addr == "127.0.0.1" || addr == "::1" || addr == "localhost" {
		return fmt.Sprintf("A service on port %d (%s) is listening on %s. This service is only accessible from this machine.", port.Port, port.Protocol, port.Address)
	}
	return fmt.Sprintf("Port %d (%s) is open on %s", port.Port, port.Protocol, port.Address)
}

func formatSolution(template string, args ...interface{}) string {
	return fmt.Sprintf(template, args...)
}

func permExceeds(permStr string, maxBits os.FileMode) bool {
	if permStr == "" {
		return false
	}
	mode := parsePermString(permStr)
	return mode&^maxBits != 0
}

func parsePermString(s string) os.FileMode {
	if len(s) == 4 || len(s) == 3 {
		n, err := strconv.ParseUint(s, 8, 32)
		if err == nil {
			return os.FileMode(n)
		}
		return 0
	}
	if len(s) < 10 {
		return 0
	}
	var mode os.FileMode
	if s[1] == 'r' {
		mode |= 0400
	}
	if s[2] == 'w' {
		mode |= 0200
	}
	if s[3] == 'x' || s[3] == 's' || s[3] == 'S' {
		mode |= 0100
	}
	if s[4] == 'r' {
		mode |= 0040
	}
	if s[5] == 'w' {
		mode |= 0020
	}
	if s[6] == 'x' || s[6] == 's' || s[6] == 'S' {
		mode |= 0010
	}
	if s[7] == 'r' {
		mode |= 0004
	}
	if s[8] == 'w' {
		mode |= 0002
	}
	if s[9] == 'x' || s[9] == 't' || s[9] == 'T' {
		mode |= 0001
	}
	return mode
}
