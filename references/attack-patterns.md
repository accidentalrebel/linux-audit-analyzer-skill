# Attack Patterns Reference

Quick lookup for mapping audit events to malicious activity.

## Malicious Patterns by Severity

### Critical

| What to Look For | Indicates | MITRE |
|------------------|-----------|-------|
| Shell (bash/sh) executed by www-data/apache/nginx | Web shell | T1505.003 |
| `curl ... \| bash` or `wget ... \| sh` | Download & execute | T1059.004, T1105 |
| memfd_create syscall | Fileless execution | T1620 |
| Write to /etc/cron*, /etc/systemd/system | Persistence | T1053.003, T1543.002 |
| Write to ~/.ssh/authorized_keys | SSH persistence | T1098.004 |
| ptrace on another PID | Process injection | T1055.008 |
| bpf syscall (non-standard usage) | eBPF rootkit | T1014 |

### High

| What to Look For | Indicates | MITRE |
|------------------|-----------|-------|
| Read /etc/shadow | Credential access | T1003.008 |
| chmod with SUID bit (mode 4xxx or 2xxx) | Privesc setup | T1548.001 |
| Execution from /tmp, /dev/shm, /var/tmp | Suspicious binary | T1059 |
| init_module / finit_module syscall | Kernel module (rootkit) | T1547.006 |
| unlink on /var/log/* | Log deletion | T1070.002 |
| Writes to .bashrc, .profile, /etc/profile | Persistence | T1546.004 |

### Medium

| What to Look For | Indicates | MITRE |
|------------------|-----------|-------|
| Outbound connect to unusual port | C2 communication | T1071 |
| tar/zip of sensitive directories | Data staging | T1560.001 |
| curl/wget/scp to external host | Exfiltration | T1048 |
| Read /etc/passwd (by unusual process) | User enumeration | T1087.001 |
| bind syscall on high port | Backdoor listener | T1571 |

### Low (Context Dependent)

| What to Look For | Indicates | MITRE |
|------------------|-----------|-------|
| whoami, id, uname | Discovery | T1033, T1082 |
| cat /etc/*release | System info gathering | T1082 |
| netstat, ss, ip addr | Network discovery | T1016 |

---

## Suspicious Command Patterns

In EXECVE records, look for:

```
# Reverse shells
python -c 'import socket,subprocess,os;...'
perl -e 'use Socket;...'
nc -e /bin/sh
bash -i >& /dev/tcp/...
/dev/tcp/ in any argument

# Encoded execution
base64 -d | bash
echo ... | base64 -d | sh
eval "$(..."

# Privilege escalation
chmod +s (or chmod 4755, chmod u+s)
chown root

# Anti-forensics
history -c
unset HISTFILE
shred
rm -rf /var/log
```

---

## GTFOBins (Living off the Land)

Legitimate binaries abused for attacks:

| Binary | Suspicious Usage |
|--------|------------------|
| find | `find -exec /bin/sh` |
| awk | `awk 'BEGIN{system("/bin/sh")}'` |
| vim | `:!/bin/sh` |
| git | `git help config` → `!/bin/sh` |
| tar | `tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh` |

---

## Quick Severity Decision

```
Is shell spawned by web server user? → CRITICAL
Is execution from /tmp or /dev/shm? → HIGH
Is /etc/shadow being read? → HIGH
Is cron/systemd/authorized_keys modified? → CRITICAL
Is it just discovery commands (whoami, id)? → LOW
Does auid != euid in unexpected way? → MEDIUM-HIGH
```
