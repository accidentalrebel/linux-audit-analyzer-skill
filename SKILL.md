---
name: linux-audit-analyzer
description: |
  Parse Linux auditd logs and identify malicious activity. Use when user provides:
  (1) Copy/pasted audit log entries
  (2) Path to audit.log file
  (3) ausearch or aureport output
  Triggers: "audit log", "auditd", "ausearch", "aureport", "/var/log/audit"
---

# Linux Audit Log Analyzer

Parse provided auditd logs and identify security-relevant or malicious activity.

## Input Handling

User may provide logs as:
- **Pasted text** - Parse directly
- **File path** - Read file, then parse
- **ausearch output** - Already filtered, analyze directly
- **ausearch -i output** - Pre-decoded, human readable

## Log Format

Each line is `key=value` pairs. Related records share the same serial in `msg=audit(EPOCH:SERIAL)`:

```
type=SYSCALL msg=audit(1706745600.123:456) arch=c000003e syscall=59 success=yes pid=1234 ppid=1000 auid=1000 uid=0 euid=0 comm="bash" exe="/usr/bin/bash"
type=EXECVE msg=audit(1706745600.123:456) argc=3 a0="bash" a1="-c" a2="whoami"
type=CWD msg=audit(1706745600.123:456) cwd="/tmp"
type=PATH msg=audit(1706745600.123:456) item=0 name="/usr/bin/bash"
```

**Always group records by serial number** - they form a single event.

### Key Fields

| Field | Meaning |
|-------|---------|
| `type` | Record type (SYSCALL, EXECVE, PATH, CWD, SOCKADDR) |
| `msg=audit(EPOCH:SERIAL)` | Timestamp and event ID |
| `auid` | **Audit UID** - original login user (persists through sudo) |
| `uid/euid` | Real/effective UID at event time |
| `syscall` | Syscall number |
| `exe` | Executable path |
| `comm` | Command name |
| `success` | yes/no |

### Important Syscalls

| # | Name | Why It Matters |
|---|------|----------------|
| 59 | execve | Process execution |
| 41 | socket | Network socket |
| 42 | connect | Outbound connection |
| 49 | bind | Listen on port |
| 101 | ptrace | Process injection |
| 304 | memfd_create | Fileless execution |
| 321 | bpf | eBPF (rootkit indicator) |

### Decoding

- **Hex args**: `a0=2F62696E2F7368` → `/bin/sh` (use xxd -r -p)
- **auid=4294967295**: Unset (process started before auditd)
- **arch=c000003e**: x86_64
- **Timestamps**: `date -d @EPOCH`

---

## Analysis: What to Look For

See [references/attack-patterns.md](references/attack-patterns.md) for detailed patterns.

### Red Flags (High Severity)

| Pattern | Indicator |
|---------|-----------|
| Shell spawned by web user (www-data, apache, nginx) | Web shell |
| `exe=` points to /tmp, /dev/shm, /var/tmp | Suspicious execution location |
| `curl\|bash` or `wget\|sh` in args | Download & execute |
| `auid=X` but `euid=0` unexpectedly | Privilege escalation |
| Access to /etc/shadow | Credential theft |
| memfd_create syscall | Fileless malware |
| ptrace on another process | Injection/debugging |
| Modifications to cron, systemd, authorized_keys | Persistence |

### Context Matters

- **auid** tells you WHO - tracks through sudo/su
- **exe** tells you WHAT - the actual binary
- **success=no** with sensitive files - recon or failed attack
- **Sequence** - discovery → credential access → lateral movement

---

## Output Format

Present findings as:

```
[SEVERITY] TIMESTAMP - Brief description
  Event ID: SERIAL
  User: USERNAME (auid=X) → EFFECTIVE_USER (euid=Y)
  Command: FULL_COMMAND
  Working Dir: CWD
  MITRE: TECHNIQUE_ID (if applicable)
```

Group related events. Summarize overall findings at end.
