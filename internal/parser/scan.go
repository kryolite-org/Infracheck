package parser

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/infracheck/infracheck/internal/logger"
	"github.com/infracheck/infracheck/pkg/types"
)

var configCache *types.Config

func SetScanConfig(cfg *types.Config) {
	configCache = cfg
}

func getConfig() *types.Config {
	if configCache != nil {
		return configCache
	}
	cfg := types.DefaultConfig()
	configCache = &cfg
	return configCache
}

var textExtensions = map[string]bool{
	".go": true, ".rs": true, ".py": true, ".js": true, ".ts": true,
	".jsx": true, ".tsx": true, ".java": true, ".kt": true,
	".c": true, ".cpp": true, ".h": true, ".hpp": true,
	".cs": true, ".php": true, ".rb": true, ".swift": true, ".scala": true,
	".env": true, ".yaml": true, ".yml": true, ".toml": true,
	".ini": true, ".conf": true, ".cfg": true, ".properties": true,
	".json": true, ".xml": true, ".md": true, ".txt": true,
	".sh": true, ".bash": true, ".zsh": true, ".fish": true,
	".el": true, ".lisp": true, ".clj": true, ".cljs": true,
	".hs": true, ".lua": true, ".r": true, ".m": true, ".mm": true,
	".pl": true, ".pm": true, ".t": true,
	".sql": true, ".rql": true,
	".css": true, ".scss": true, ".less": true,
	".htm": true, ".html": true, ".shtml": true,
	".makefile": true, ".dockerfile": true,
	".infracheck.yaml": true, ".infracheck.yml": true,
	".mod": true, ".sum": true, ".out": true,
	".log": true, ".bak": true, ".tmp": true,
	".sample": true, ".example": true, ".template": true,
	".lock": true, ".patch": true, ".diff": true,
	".pem": true, ".key": true, ".p12": true, ".pfx": true, ".asc": true,
}

var textFileNames = map[string]bool{
	"dockerfile":     true,
	"makefile":       true,
	"gemfile":        true,
	"rakefile":       true,
	"docker-compose": true,
	"id_rsa":         true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	"private": true, "privatekey": true, "secret": true,
	"known_hosts": true, "authorized_keys": true,
	"ssh_config": true, "sshd_config": true,
	"credentials": true, ".credentials": true,
	".gitconfig": true, ".gitignore": true,
	".bashrc": true, ".zshrc": true, ".profile": true, ".bash_profile": true,
}

func IsTextFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if textExtensions[ext] {
		return true
	}
	base := strings.ToLower(filepath.Base(path))
	if textFileNames[base] {
		return true
	}
	if strings.Contains(base, "dockerfile") {
		return true
	}
	return false
}

func isKnownBinaryHeader(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	switch {
	case data[0] == 0x7f && data[1] == 0x45:
		return true
	case data[0] == 0x4d && data[1] == 0x5a:
		return true
	case data[0] == 0xcf && data[1] == 0xfa:
		return true
	case data[0] == 0xfe && data[1] == 0xed:
		return true
	case data[0] == 0xfe && data[1] == 0xef:
		return true
	case data[0] == 0xca && data[1] == 0xfe:
		return true
	case data[0] == 0xce && data[1] == 0xfa:
		return true
	}
	if len(data) < 4 {
		return false
	}
	switch {
	case data[0] == 0x25 && data[1] == 0x50 && data[2] == 0x44 && data[3] == 0x46:
		return true
	case data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4e && data[3] == 0x47:
		return true
	case data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return true
	case data[0] == 0x50 && data[1] == 0x4b && data[2] == 0x03 && data[3] == 0x04:
		return true
	case data[0] == 0x50 && data[1] == 0x4b && data[2] == 0x05 && data[3] == 0x06:
		return true
	case data[0] == 0x1f && data[1] == 0x8b:
		return true
	case data[0] == 0x42 && data[1] == 0x5a && data[2] == 0x68:
		return true
	case data[0] == 0xfd && data[1] == 0x37 && data[2] == 0x7a && data[3] == 0x58:
		return true
	case data[0] == 0x52 && data[1] == 0x61 && data[2] == 0x72 && data[3] == 0x21:
		return true
	case data[0] == 0x28 && data[1] == 0xb5 && data[2] == 0x2f && data[3] == 0xfd:
		return true
	case data[0] == 0x53 && data[1] == 0x51 && data[2] == 0x4c && data[3] == 0x69:
		return true
	case data[0] == 0x00 && data[1] == 0x00 && data[2] == 0x00 && data[3] == 0x18 &&
		data[4] == 0x66 && data[5] == 0x74 && data[6] == 0x79 && data[7] == 0x70:
		return true
	case data[0] == 0x00 && data[1] == 0x00 && data[2] == 0x00 && data[3] == 0x1c &&
		data[4] == 0x66 && data[5] == 0x74 && data[6] == 0x79 && data[7] == 0x70:
		return true
	case data[0] == 0x30 && data[1] == 0x26 && data[2] == 0xb2 && data[3] == 0x75 &&
		data[4] == 0x8e && data[5] == 0x66 && data[6] == 0xcf && data[7] == 0x11:
		return true
	case data[0] == 0x46 && data[1] == 0x4c && data[2] == 0x56:
		return true
	case data[0] == 0x4c && data[1] == 0x56 && data[2] == 0x4f && data[3] == 0x4e:
		return true
	case data[0] == 0x49 && data[1] == 0x44 && data[2] == 0x33:
		return true
	case data[0] == 0xff && data[1] == 0xfb:
		return true
	case data[0] == 0x66 && data[1] == 0x4c && data[2] == 0x61 && data[3] == 0x43:
		return true
	case data[0] == 0x52 && data[1] == 0x49 && data[2] == 0x46 && data[3] == 0x46:
		return true
	}
	return false
}

func hasNullBytes(data []byte) bool {
	for _, b := range data {
		if b == 0 {
			return true
		}
	}
	return false
}

func looksLikeText(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, 512)
	n, err := f.Read(buf)
	if err != nil || n == 0 {
		return true
	}
	buf = buf[:n]

	if isKnownBinaryHeader(buf) {
		return false
	}
	if hasNullBytes(buf) {
		return false
	}
	return utf8.Valid(buf)
}

func ShouldSkipDir(name string) bool {
	d := strings.ToLower(filepath.Base(name))
	switch d {
	case ".git", "node_modules", "vendor", ".venv", "venv", "__pycache__",
		".svn", ".hg", ".bzr", ".cache", ".sass-cache", ".npm",
		".yarn", ".pytest_cache", ".mypy_cache", ".terraform",
		".opencode", "target", "build", "dist", "out", ".next",
		".egg-info", ".eggs", ".gradle", ".idea", ".vscode", ".vs",
		".DS_Store", ".cargo", ".rustup", ".m2",
		".bundle", ".gem", ".composer", ".dotnet",
		"Pods", ".dart_tool", ".flutter-plugins",
		"site-packages", ".go":
		return true
	}
	cfg := getConfig()
	for _, p := range cfg.ExcludePaths {
		if matched, _ := filepath.Match(p, name); matched {
			return true
		}
		if matched, _ := filepath.Match(p, filepath.Base(name)); matched {
			return true
		}
	}
	return false
}

func ShouldSkipFile(path string, info os.FileInfo) bool {
	if info.Mode().IsDir() {
		return false
	}
	if !info.Mode().IsRegular() {
		if logger.IsDebug() {
			logger.Debug("Skipping non-regular file: %s", path)
		}
		return true
	}

	cfg := getConfig()
	if cfg.MaxFileSize > 0 && info.Size() > cfg.MaxFileSize {
		if logger.IsDebug() {
			logger.Debug("Skipping oversized file (%d bytes): %s", info.Size(), path)
		}
		return true
	}

	return !IsTextFile(path)
}

func WalkDir(root string, fn filepath.WalkFunc) error {
	cfg := getConfig()
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return fn(path, nil, err)
		}

		if d.IsDir() {
			if ShouldSkipDir(path) {
				if logger.IsDebug() {
					logger.Debug("Skipping directory: %s", path)
				}
				return filepath.SkipDir
			}
			info, err := d.Info()
			if err != nil {
				return fn(path, nil, err)
			}
			return fn(path, info, nil)
		}

		if !cfg.FollowSymlinks && d.Type()&os.ModeSymlink != 0 {
			if logger.IsDebug() {
				logger.Debug("Skipping symlink: %s", path)
			}
			return nil
		}

		if !d.Type().IsRegular() {
			if logger.IsDebug() {
				logger.Debug("Skipping non-regular file: %s", path)
			}
			return nil
		}

		if !IsTextFile(path) {
			if logger.IsDebug() {
				logger.Debug("Skipping non-text file: %s", path)
			}
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return fn(path, nil, err)
		}

		cfg := getConfig()
		if cfg.MaxFileSize > 0 && info.Size() > cfg.MaxFileSize {
			if logger.IsDebug() {
				logger.Debug("Skipping oversized file (%d bytes): %s", info.Size(), path)
			}
			return nil
		}

		return fn(path, info, nil)
	})
}
