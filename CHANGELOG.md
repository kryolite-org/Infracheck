# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog and this project follows Semantic Versioning.

---

# 1.0.0 — 2026-07-27

## Added

### Linux
- SSH PermitEmptyPasswords check (SSH-008)
- Linux SUID binary detection (LINUX-010)
- Linux SGID binary detection (LINUX-011)
- Linux passwd, shadow and cron permissions checks (LINUX-012, LINUX-013, LINUX-014)
- Linux sudo NOPASSWD detection (LINUX-015)
- Duplicate UID 0 account detection (LINUX-016)
- Pending package updates detection (LINUX-017)
- Insecure mount options detection (LINUX-018)
- Kernel version warning (LINUX-019)

### Docker
- Docker socket mount detection (DOCK-CON-003)
- Dangerous Linux capabilities detection (DOCK-CON-004)
- Host PID namespace detection (DOCK-CON-005)
- Writable root filesystem detection (DOCK-CON-006)

### Dockerfile
- ADD vs COPY recommendation (DOCKERFILE-007)
- curl | bash detection (DOCKERFILE-008)
- Hardcoded secrets detection (DOCKERFILE-009)

### Secrets
- AWS Access Key detection (SECRETS-001)
- GitHub Personal Access Token detection (SECRETS-002)
- SSH private key detection using PEM content parsing (SECRETS-003)
- JWT token detection (SECRETS-004)
- Generic API key detection (SECRETS-005)

### TLS
- Certificate Authority misuse detection (TLS-005)
- Detection of server certificates incorrectly marked with `CA:TRUE`

### Testing
- 35+ new rule tests
- 20+ parser tests
- Cross-distribution validation
- Extensive regression tests for previously reported bugs

---

## Changed

### TLS
- Improved self-signed certificate detection
- TLS scanning now ignores operating system trust stores
- System CA certificates are no longer reported as server certificates
- Better distinction between server certificates and Certificate Authorities

### Secrets
- Secret scanning now analyzes file contents instead of relying on filenames
- Improved PEM private key detection accuracy
- Reduced false positives across different Linux distributions

### PostgreSQL
- Improved PostgreSQL detection
- Better SSL configuration validation
- Improved compatibility across PostgreSQL installations

### Reporting
- More accurate scoring across categories
- Improved finding descriptions
- Better recommendations and remediation guidance

---

## Fixed

### Linux
- Fixed false positives when scanning pseudo filesystems
- Fixed private key detection on Debian/Ubuntu default snakeoil certificates
- Improved compatibility across Debian, Ubuntu, Arch Linux and Alpine
- Improved firewall detection when running inside containers

### Secrets
- Fixed content scanning being skipped for certain parsed file types
- Fixed Alpine Linux false positives caused by filename matching

### TLS
- Fixed false positives on `/etc/ssl/cert.pem`
- Fixed incorrect detection of operating system CA bundles
- Fixed duplicate certificate reporting
- Added detection for server certificates with invalid Basic Constraints (`CA:TRUE`)

### PostgreSQL
- Improved PostgreSQL service validation
- Fixed SSL certificate detection
- Improved PostgreSQL configuration parsing

### Docker
- Fixed `getPendingUpdates()` shell redirection
- Fixed mount option detection
- Fixed YAML parser test instability caused by map iteration order

---

## Tested

Successfully validated on:

- Debian 13
- Ubuntu (container)
- Arch Linux
- Alpine Linux

The following components were validated through real-world testing:

- Linux
- Permissions
- Secrets
- SSH
- Docker
- Dockerfile
- PostgreSQL
- Redis
- Nginx
- TLS

---

# 0.1.0 — 2026-07-27

## Initial Release

### Features

- Linux infrastructure audit
- SSH configuration audit
- Docker daemon and container audit
- Dockerfile audit
- Nginx audit
- PostgreSQL audit
- Redis audit
- TLS certificate audit
- Environment file audit

### Scoring

- 0–100 security score
- Severity-based weighted deductions
- Score recovery estimation
- Category-level scoring
- Console score visualization
- HTML score visualization

### Reporting

- Console output
- JSON output
- HTML reports
- Markdown reports

Each finding includes:

- Identifier
- Severity
- Title
- Description
- Risk
- Remediation
- Priority
- Difficulty
- Estimated fix time
- Score recovery
- Official documentation reference

### CLI

- `infracheck audit`
- `--json`
- `--output`
- `--config`
- CI/CD exit codes

### Architecture

- Clean Architecture
- Modular rule engine
- Independent scoring engine
- Multiple output renderers
- Self-contained HTML reports
- Official documentation references for every rule