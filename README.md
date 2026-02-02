# Linux Audit Analyzer Skill

A Claude Code skill for parsing Linux auditd logs and identifying security-relevant or malicious activity.

## Overview

This skill enables Claude to analyze Linux audit daemon logs, detect suspicious patterns, and map findings to MITRE ATT&CK techniques. It handles multiple input formats and provides structured security analysis.

## Features

- **Multi-format input support**: Pasted log text, file paths, ausearch/aureport output
- **Automatic event grouping**: Correlates records by serial number
- **Pattern detection**: Identifies web shells, privilege escalation, persistence mechanisms, fileless malware
- **MITRE ATT&CK mapping**: Links findings to known attack techniques
- **Severity classification**: Categorizes events as Critical, High, Medium, or Low

## Installation

Copy `SKILL.md` and the `references/` directory to your Claude Code skills location:

```bash
cp -r SKILL.md references/ ~/.claude/skills/linux-audit-analyzer/
```

## Usage

Trigger the skill by providing audit logs to Claude with keywords like:
- "audit log"
- "auditd"
- "ausearch"
- "aureport"
- "/var/log/audit"

### Example

```
Analyze this audit log:

type=SYSCALL msg=audit(1706745600.123:456) arch=c000003e syscall=59 success=yes pid=1234 ppid=1000 auid=1000 uid=0 euid=0 comm="bash" exe="/usr/bin/bash"
type=EXECVE msg=audit(1706745600.123:456) argc=3 a0="bash" a1="-c" a2="whoami"
```

## What It Detects

| Category | Examples |
|----------|----------|
| Web Shells | Shell spawned by www-data, apache, nginx |
| Suspicious Locations | Execution from /tmp, /dev/shm, /var/tmp |
| Download & Execute | curl\|bash, wget\|sh patterns |
| Privilege Escalation | Unexpected uid changes, sudo abuse |
| Credential Access | /etc/shadow reads, credential dumping |
| Fileless Malware | memfd_create syscalls |
| Process Injection | ptrace on other processes |
| Persistence | Modifications to cron, systemd, authorized_keys |

## Files

- `SKILL.md` - Main skill definition with parsing rules and analysis guidelines
- `references/attack-patterns.md` - Comprehensive lookup table for malicious patterns

## License

MIT License - See [LICENSE](LICENSE) for details.
