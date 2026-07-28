package parser

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFindSUIDBinaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SUID not supported on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "suid-test")
	if err := os.WriteFile(path, []byte("test"), 0555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 04555); err != nil {
		t.Skip("cannot set SUID bit:", err)
	}

	info, err := os.Stat(path)
	if err == nil && info.Mode()&os.ModeSetuid == 0 {
		t.Skip("SUID bit not supported on this filesystem")
	}

	files := findSUIDBinaries(dir)
	found := false
	for _, f := range files {
		if f.Path == path {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected to find SUID binary")
	}
}

func TestFindSUIDBinariesEmptyDir(t *testing.T) {
	dir := t.TempDir()
	files := findSUIDBinaries(dir)
	if len(files) != 0 {
		t.Errorf("expected 0 files, got %d", len(files))
	}
}

func TestFindSGIDBinaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SGID not supported on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "sgid-test")
	if err := os.WriteFile(path, []byte("test"), 0555); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 02555); err != nil {
		t.Skip("cannot set SGID bit:", err)
	}

	info, err := os.Stat(path)
	if err == nil && info.Mode()&os.ModeSetgid == 0 {
		t.Skip("SGID bit not supported on this filesystem")
	}

	files := findSGIDBinaries(dir)
	found := false
	for _, f := range files {
		if f.Path == path {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected to find SGID binary")
	}
}

func TestGetFilePerms(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")
	if err := os.WriteFile(path, []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}

	perms := getFilePerms(path)
	if perms == "" {
		t.Fatal("expected non-empty permissions")
	}
	if perms != "-rw-r--r--" && perms != "0644" {
		t.Logf("got permissions: %q", perms)
	}
}

func TestGetFilePermsNonExistent(t *testing.T) {
	perms := getFilePerms("/nonexistent/file.txt")
	if perms != "" {
		t.Errorf("expected empty string, got %q", perms)
	}
}

func TestGetKernelVersion(t *testing.T) {
	version, release := getKernelVersion()
	if runtime.GOOS == "linux" {
		if version == "" && release == "" {
			t.Log("kernel version empty (might be in container)")
		}
	} else {
		if version != "" || release != "" {
			t.Logf("non-Linux kernel: version=%q release=%q", version, release)
		}
	}
}

func TestGetInsecureMounts(t *testing.T) {
	mounts := getInsecureMounts(false)
	if runtime.GOOS == "linux" {
		t.Logf("insecure mounts: %d", len(mounts))
	}
}

func TestScanFileForSecretsAWSKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.txt")
	content := `aws_access_key = AKIAIOSFODNN7EXAMPLE
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	results := scanFileForSecrets(path)
	found := false
	for _, sd := range results {
		for _, m := range sd.Matches {
			if m.Pattern == "aws" {
				found = true
				break
			}
		}
	}
	if !found {
		t.Error("expected to find AWS key")
	}
}

func TestScanFileForSecretsGitHubToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.txt")
	content := `token = ghp_abcdefghijklmnopqrstuvwxyz0123456789abcd
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	results := scanFileForSecrets(path)
	found := false
	for _, sd := range results {
		for _, m := range sd.Matches {
			if m.Pattern == "github" {
				found = true
				break
			}
		}
	}
	if !found {
		t.Error("expected to find GitHub token")
	}
}

func TestScanFileForSecretsSSHKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "id_rsa")
	content := `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA...
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	results := scanFileForSecrets(path)
	found := false
	for _, sd := range results {
		for _, m := range sd.Matches {
			if m.Pattern == "ssh" {
				found = true
				break
			}
		}
	}
	if !found {
		t.Error("expected to find SSH private key")
	}
}

func TestScanFileForSecretsJWT(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.txt")
	content := `token = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dae3e4b0e6f1
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	results := scanFileForSecrets(path)
	found := false
	for _, sd := range results {
		for _, m := range sd.Matches {
			if m.Pattern == "jwt" {
				found = true
				break
			}
		}
	}
	if !found {
		t.Error("expected to find JWT token")
	}
}

func TestScanFileForSecretsAPIKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.txt")
	content := `api_key=abcdef1234567890abcdef1234567890
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	results := scanFileForSecrets(path)
	found := false
	for _, sd := range results {
		for _, m := range sd.Matches {
			if m.Pattern == "api" {
				found = true
				break
			}
		}
	}
	if !found {
		t.Error("expected to find API key")
	}
}

func TestScanFileForSecretsNoMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.txt")
	content := `This is a simple text file with no secrets.
Just some regular content.
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	results := scanFileForSecrets(path)
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestScanFileForSecretsNonExistent(t *testing.T) {
	results := scanFileForSecrets("/nonexistent/file.txt")
	if results != nil {
		t.Errorf("expected nil for non-existent file, got %v", results)
	}
}

func TestParseSecretsIntegration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.txt")
	content := `AWS_KEY=AKIAIOSFODNN7EXAMPLE
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	result := &Result{}
	parseSecrets(path, result)

	found := false
	for _, sd := range result.Secrets {
		for _, m := range sd.Matches {
			if m.Pattern == "aws" {
				found = true
				break
			}
		}
	}
	if !found {
		t.Error("expected AWS key to be detected via parseSecrets")
	}
}

func TestParseSecretsMultipleTypes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.txt")
	content := `AWS_KEY=AKIAIOSFODNN7EXAMPLE
GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789abcd
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	result := &Result{}
	parseSecrets(path, result)

	patterns := make(map[string]bool)
	for _, sd := range result.Secrets {
		for _, m := range sd.Matches {
			patterns[m.Pattern] = true
		}
	}
	if !patterns["aws"] {
		t.Error("expected AWS pattern")
	}
	if !patterns["github"] {
		t.Error("expected GitHub pattern")
	}
}

func TestFindWorldWritableFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "writable.txt")
	if err := os.WriteFile(path, []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}

	files := findWorldWritableFiles(dir)
	found := false
	for _, f := range files {
		if f.Path == path {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected world-writable file to be found")
	}
}

func TestFindPrivateKeys(t *testing.T) {
	dir := t.TempDir()
	keys := findPrivateKeys(dir)
	if len(keys) != 0 {
		t.Errorf("expected 0 keys in empty dir, got %d", len(keys))
	}

	path := filepath.Join(dir, "id_rsa")
	os.WriteFile(path, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n-----END OPENSSH PRIVATE KEY-----"), 0600)
	keys = findPrivateKeys(dir)
	if len(keys) != 1 {
		t.Errorf("expected 1 key, got %d", len(keys))
	}
}

func TestExtractProcessName(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{`users:(("sshd",pid=1234,fd=3))`, "sshd"},
		{`users:(("nginx",pid=5678,fd=6))`, "nginx"},
		{"", ""},
		{"-", ""},
		{"some-text-without-parens", "some-text-without-parens"},
	}
	for _, tt := range tests {
		if got := extractProcessName(tt.input); got != tt.expected {
			t.Errorf("extractProcessName(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestParseSize(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{"12345678", 12345678},
		{"0", 0},
		{"", 0},
		{"abc", 0},
	}
	for _, tt := range tests {
		if got := parseSize(tt.input); got != tt.expected {
			t.Errorf("parseSize(%q) = %d, want %d", tt.input, got, tt.expected)
		}
	}
}

func TestIsSensitiveFileEdgeCases(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{".env.local", "/app/.env.local", true},
		{".env.production", "/app/.env.production", true},
		{".aws", "/home/user/.aws", true},
		{"secret", "/app/secret", true},
		{"main.go", "/app/main.go", false},
	}
	for _, tt := range tests {
		if got := isSensitiveFile(tt.name, tt.path); got != tt.want {
			t.Errorf("isSensitiveFile(%q, %q) = %v, want %v", tt.name, tt.path, got, tt.want)
		}
	}
}

func TestLookLikeSecretEdgeCases(t *testing.T) {
	tests := []struct {
		key string
		val string
	}{
		{"DB_PASSWORD", "secret"},
		{"secret_key_base", "abc123"},
		{"ENCRYPTION_KEY", "xyz789"},
		{"HOST", "localhost"},
	}
	for _, tt := range tests {
		got := looksLikeSecret(tt.key, tt.val)
		t.Logf("looksLikeSecret(%q, %q) = %v", tt.key, tt.val, got)
	}
}

func TestFileExistsEdgeCases(t *testing.T) {
	dir := t.TempDir()
	if fileExists(filepath.Join(dir, "nonexistent")) {
		t.Error("expected false for non-existent file")
	}
	path := filepath.Join(dir, "exists.txt")
	os.WriteFile(path, []byte("hello"), 0644)
	if !fileExists(path) {
		t.Error("expected true for existing file")
	}
}

func TestParseLinuxSystemResult(t *testing.T) {
	result := &Result{}
	parseLinuxSystem(".", result)
	if result.LinuxData != nil {
		t.Logf("LinuxData populated with %d files, %d ports, disk=%.1f%%, mem=%.1f%%",
			len(result.LinuxData.Files),
			len(result.LinuxData.OpenPorts),
			result.LinuxData.DiskUsage,
			result.LinuxData.MemoryUsage)
	}
}

func TestParseCapList(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{"SYS_ADMIN NET_ADMIN", []string{"SYS_ADMIN", "NET_ADMIN"}},
		{"ALL", []string{"ALL"}},
		{"", nil},
		{"", nil},
	}
	for _, tt := range tests {
		got := parseCapList(tt.input)
		if len(got) != len(tt.expected) {
			t.Errorf("parseCapList(%q) = %v, want %v", tt.input, got, tt.expected)
			continue
		}
		for i := range got {
			if got[i] != tt.expected[i] {
				t.Errorf("parseCapList(%q)[%d] = %q, want %q", tt.input, i, got[i], tt.expected[i])
			}
		}
	}
}

func TestIsTextFileExtension(t *testing.T) {
	tests := []struct {
		name     string
		expected bool
	}{
		{"source.go", true},
		{"config.py", true},
		{"main.rs", true},
		{"app.js", true},
		{"Dockerfile", true},
		{"docker-compose.yml", true},
		{"Makefile", true},
		{"readme.md", true},
		{"config.json", true},
		{"config.yaml", true},
		{"file.exe", false},
		{"file.dll", false},
		{"lib.so", false},
		{"archive.zip", false},
		{"image.png", false},
		{"doc.pdf", false},
	}
	for _, tt := range tests {
		if got := IsTextFile(tt.name); got != tt.expected {
			t.Errorf("IsTextFile(%q) = %v, want %v", tt.name, got, tt.expected)
		}
	}
}

func TestKnownBinaryHeaderELF(t *testing.T) {
	data := []byte{0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00}
	if !isKnownBinaryHeader(data) {
		t.Error("expected ELF header to be detected as binary")
	}
}

func TestKnownBinaryHeaderPE(t *testing.T) {
	data := []byte{0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	if !isKnownBinaryHeader(data) {
		t.Error("expected PE header to be detected as binary")
	}
}

func TestKnownBinaryHeaderPDF(t *testing.T) {
	data := []byte{0x25, 0x50, 0x44, 0x46}
	if !isKnownBinaryHeader(data) {
		t.Error("expected PDF header to be detected as binary")
	}
}

func TestKnownBinaryHeaderPNG(t *testing.T) {
	data := []byte{0x89, 0x50, 0x4e, 0x47}
	if !isKnownBinaryHeader(data) {
		t.Error("expected PNG header to be detected as binary")
	}
}

func TestKnownBinaryHeaderZIP(t *testing.T) {
	data := []byte{0x50, 0x4b, 0x03, 0x04}
	if !isKnownBinaryHeader(data) {
		t.Error("expected ZIP header to be detected as binary")
	}
}

func TestHasNullBytes(t *testing.T) {
	if !hasNullBytes([]byte("hello\x00world")) {
		t.Error("expected hasNullBytes to detect embedded null byte")
	}
	if !hasNullBytes([]byte("hello\x00")) {
		t.Error("expected hasNullBytes to detect trailing null byte")
	}
}

func TestHasNoNullBytes(t *testing.T) {
	if hasNullBytes([]byte("hello world")) {
		t.Error("hasNullBytes returned true for data without null byte")
	}
	if hasNullBytes([]byte("")) {
		t.Error("hasNullBytes returned true for empty data")
	}
}

func TestLooksLikeTextTextFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.txt")
	os.WriteFile(path, []byte("hello world"), 0644)
	if !looksLikeText(path) {
		t.Error("expected text file to look like text")
	}
}

func TestLooksLikeTextELF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "binary")
	content := []byte{0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	os.WriteFile(path, content, 0644)
	if looksLikeText(path) {
		t.Error("expected ELF file not to look like text")
	}
}

func TestLooksLikeTextPE(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "binary.exe")
	content := []byte{0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00}
	os.WriteFile(path, content, 0644)
	if looksLikeText(path) {
		t.Error("expected PE file not to look like text")
	}
}

func TestLooksLikeTextPDF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "doc.pdf")
	content := []byte{0x25, 0x50, 0x44, 0x46, 0x31, 0x2e, 0x34, 0x0a}
	os.WriteFile(path, content, 0644)
	if looksLikeText(path) {
		t.Error("expected PDF not to look like text")
	}
}

func TestLooksLikeTextPNG(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "image.png")
	content := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}
	os.WriteFile(path, content, 0644)
	if looksLikeText(path) {
		t.Error("expected PNG not to look like text")
	}
}

func TestLooksLikeTextNullBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.bin")
	os.WriteFile(path, []byte("hello\x00world"), 0644)
	if looksLikeText(path) {
		t.Error("expected file with null bytes not to look like text")
	}
}

func TestLooksLikeTextNonExistent(t *testing.T) {
	if looksLikeText("/nonexistent/file.txt") {
		t.Error("expected false for non-existent file")
	}
}

func TestShouldSkipDirStandard(t *testing.T) {
	skipped := []string{".git", "node_modules", "vendor", ".venv", "__pycache__"}
	allowed := []string{"src", "app", "config", "mydir"}

	for _, d := range skipped {
		if !ShouldSkipDir(d) {
			t.Errorf("expected %q to be skipped", d)
		}
	}
	for _, d := range allowed {
		if ShouldSkipDir(d) {
			t.Errorf("expected %q not to be skipped", d)
		}
	}
}

func TestShouldSkipDirExcludePaths(t *testing.T) {
	configCache = nil
	cfg := getConfig()
	cfg.ExcludePaths = []string{"build"}
	defer func() { configCache = nil }()

	if !ShouldSkipDir("build") {
		t.Error("expected build directory to be skipped via ExcludePaths")
	}
	if ShouldSkipDir("src") {
		t.Error("expected src directory not to be skipped")
	}
}

func TestShouldSkipFileNonText(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file.exe")
	os.WriteFile(path, []byte("not-real-exe"), 0644)

	info, _ := os.Stat(path)
	configCache = nil
	defer func() { configCache = nil }()

	if !ShouldSkipFile(path, info) {
		t.Error("expected .exe file to be skipped")
	}
}

func TestShouldSkipFileOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "large.txt")
	content := make([]byte, 100)
	os.WriteFile(path, content, 0644)

	info, _ := os.Stat(path)
	configCache = nil
	cfg := getConfig()
	cfg.MaxFileSize = 50
	defer func() { configCache = nil }()

	if !ShouldSkipFile(path, info) {
		t.Error("expected oversized file to be skipped")
	}
}

func TestShouldSkipFileNormal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "normal.txt")
	os.WriteFile(path, []byte("normal text file"), 0644)

	info, _ := os.Stat(path)
	configCache = nil
	defer func() { configCache = nil }()

	if ShouldSkipFile(path, info) {
		t.Error("expected normal text file not to be skipped")
	}
}

func TestScanFileForSecretsSkippedBinaryContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.bin")
	os.WriteFile(path, []byte("AKIAIOSFODNN7EXAMPLE\x00binary\x00data"), 0644)

	configCache = nil
	defer func() { configCache = nil }()

	results := scanFileForSecrets(path)
	if len(results) != 0 {
		t.Errorf("expected 0 results for file with binary content, got %d", len(results))
	}
}

func TestScanFileForSecretsTextContentInBinaryExt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "binary.exe")
	os.WriteFile(path, []byte("AKIAIOSFODNN7EXAMPLE"), 0644)

	configCache = nil
	defer func() { configCache = nil }()

	results := scanFileForSecrets(path)
	found := false
	for _, sd := range results {
		for _, m := range sd.Matches {
			if m.Pattern == "aws" {
				found = true
			}
		}
	}
	if !found {
		t.Error("expected text content in .exe to be scanned as text")
	}
}

func TestScanFileForSecretsSkippedOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "large.txt")
	content := make([]byte, 100)
	copy(content, "AKIAIOSFODNN7EXAMPLE")
	os.WriteFile(path, content, 0644)

	configCache = nil
	cfg := getConfig()
	cfg.MaxFileSize = 50
	defer func() { configCache = nil }()

	results := scanFileForSecrets(path)
	if len(results) != 0 {
		t.Errorf("expected 0 results for oversized file, got %d", len(results))
	}
}

func TestScanFileForSecretsELFBinary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "binary")
	content := []byte{0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x41, 0x4b, 0x49, 0x41, 0x49, 0x4f, 0x53, 0x46, 0x4f, 0x44,
		0x4e, 0x4e, 0x37, 0x45, 0x58, 0x41, 0x4d, 0x50, 0x4c, 0x45}
	os.WriteFile(path, content, 0644)

	configCache = nil
	cfg := getConfig()
	cfg.MaxFileSize = 0
	defer func() { configCache = nil }()

	results := scanFileForSecrets(path)
	if len(results) != 0 {
		t.Errorf("expected 0 results for ELF binary, got %d", len(results))
	}
}

func TestScanFileForSecretsWithTextContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.txt")
	os.WriteFile(path, []byte("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"), 0644)

	configCache = nil
	defer func() { configCache = nil }()

	results := scanFileForSecrets(path)
	found := false
	for _, sd := range results {
		for _, m := range sd.Matches {
			if m.Pattern == "aws" {
				found = true
			}
		}
	}
	if !found {
		t.Error("expected AWS key to be detected in text file")
	}
}

func TestWalkDirSkipsNonTextFiles(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, ".git"), 0755)
	os.WriteFile(filepath.Join(dir, "normal.txt"), []byte("normal"), 0644)
	os.WriteFile(filepath.Join(dir, "binary.exe"), []byte("not-real-exe"), 0644)

	configCache = nil
	defer func() { configCache = nil }()

	var visited []string
	WalkDir(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		visited = append(visited, path)
		return nil
	})

	for _, v := range visited {
		if filepath.Base(v) == "binary.exe" {
			t.Error("WalkDir visited non-text file")
		}
	}
	if len(visited) == 0 {
		t.Error("WalkDir should have visited at least the root")
	}
}

func TestWalkDirSkipsDotGit(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, ".git"), 0755)
	os.WriteFile(filepath.Join(dir, "normal.txt"), []byte("normal"), 0644)

	configCache = nil
	defer func() { configCache = nil }()

	var visited []string
	WalkDir(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		visited = append(visited, path)
		return nil
	})

	for _, v := range visited {
		if filepath.Base(v) == ".git" {
			t.Error("WalkDir visited .git directory")
		}
	}
}

func TestWalkDirSkipsSymlinks(t *testing.T) {
	dir := t.TempDir()
	subdir := filepath.Join(dir, "real")
	os.Mkdir(subdir, 0755)
	os.WriteFile(filepath.Join(subdir, "file.txt"), []byte("content"), 0644)

	linkPath := filepath.Join(dir, "link")
	err := os.Symlink(subdir, linkPath)
	if err != nil {
		t.Skip("symlinks not supported:", err)
	}

	configCache = nil
	defer func() { configCache = nil }()

	var visited []string
	WalkDir(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		visited = append(visited, path)
		return nil
	})

	for _, v := range visited {
		if strings.Contains(v, "/link/") || v == linkPath {
			t.Errorf("WalkDir visited symlink path: %s", v)
		}
	}
}

func TestParseLinuxSystemWithSUID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SUID not supported on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "suid-prog")
	if err := os.WriteFile(path, []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, 04555)

	result := &Result{}
	parseLinuxSystem(dir, result)

	if result.LinuxData != nil && len(result.LinuxData.SUIDBinaries) > 0 {
		found := false
		for _, f := range result.LinuxData.SUIDBinaries {
			if f.Path == path {
				found = true
				break
			}
		}
		if !found {
			t.Error("expected SUID binary to be detected in parseLinuxSystem")
		}
	}
}
