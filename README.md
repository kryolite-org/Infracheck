# InfraCheck

InfraCheck is a command-line tool for auditing Linux infrastructure.

It performs a read-only security assessment of common infrastructure components and produces a prioritized report with practical remediation guidance.

Current supported targets include:

- Linux
- SSH
- Docker
- Dockerfiles
- Nginx
- PostgreSQL
- Redis
- TLS certificates
- Environment files

InfraCheck is distributed as a single static binary and does not require agents, external services or additional dependencies.

---

## Installation

Download the latest release:

```bash
curl -LO https://github.com/infracheck/infracheck/releases/latest/download/infracheck-linux-amd64

chmod +x infracheck

sudo mv infracheck /usr/local/bin/
```

---

## Usage

Audit the current directory:

```bash
infracheck audit .
```

Audit another path:

```bash
infracheck audit /srv
```

Generate an HTML report:

```bash
infracheck audit --output report.html .
```

Generate JSON output:

```bash
infracheck audit --json .
```

---

## Example

```text
$ infracheck audit .

Security Score: 86/100

Critical Findings: 0
Medium Findings:   2
Informational:     4

Audit completed in 94ms
```

---

## Features

### Linux

- Firewall detection
- Open ports
- World-writable files
- SUID and SGID binaries
- Private key discovery
- passwd, shadow and cron permission checks
- Duplicate UID 0 detection
- Pending package updates
- Mount option inspection
- Kernel version warnings

### SSH

- Root login
- Password authentication
- PermitEmptyPasswords
- MaxAuthTries
- Protocol version
- Non-standard ports

### Docker

- Privileged containers
- Docker socket mounts
- Dangerous capabilities
- Host PID namespace
- Writable root filesystem
- Resource limits
- Health checks

### Dockerfile

- ADD vs COPY
- USER root
- Latest tags
- Multi-stage builds
- curl | bash
- Hardcoded secrets

### Infrastructure Services

- Nginx
- PostgreSQL
- Redis
- TLS certificates

### Reporting

- Console
- JSON
- HTML
- Markdown

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Score >= 70 |
| 1 | Score 50–69 |
| 2 | Score < 50 |

---

## Design Goals

- Fast execution
- Read-only analysis
- Actionable findings
- Portable
- Zero runtime dependencies

---

## License

Licensed under the Functional Source License (FSL-1.1-Apache-2.0).
See [LICENSE](./LICENSE) for the full text.

In short: you can use, copy, and modify InfraCheck freely — including
in commercial and production environments — but you may not offer it
as a competing commercial service. The license automatically converts
to Apache 2.0 after the conversion period.