# Evidence and limitations

| ID | Evidence | Limit |
|---|---|---|
| system | os-release, kernel, architecture, Python, hostname, processors, procfs memory/CPU/uptime, root disk, process count, load, psutil interfaces and sessions | Session records may be empty; no interface addresses. CPU is sampled, not a trend. |
| kernel | ASLR, address and log disclosure, link protections, BPF and ptrace policy | Baseline recommendations, not workload-aware compliance rules. |
| ssh | Explicit global first values for PermitRootLogin, PasswordAuthentication, PubkeyAuthentication, PermitEmptyPasswords, Protocol; ownership/mode | Does not execute sshd or follow Include. Match stops parsing. Unset values, including obsolete directives, are not assumed. Check effective daemon policy manually. |
| firewall | UFW status, firewalld state, nft input hook, iptables IPv4 filter evidence | A running manager is not a restrictive ruleset. Tools may overlap. Inactive evidence is informational; other protection can exist. |
| users | Local passwd and group identity fields, duplicate/zero UIDs, selected privileged groups, interactive system shells, login.defs default max age | Not an effective sudoers, password or directory-service audit. Default aging alone is informational. |
| permissions | Root owner and write bits for /etc, passwd, group, shadow, gshadow and /usr/bin/passwd. Extra world-access check for shadow, gshadow and sudoers | Metadata only. Final symlinks skipped. No ACL, mount or capabilities assessment. Deep adds sudoers, cron.d, pam.d, su, ssh directory and login.defs. |
| services | systemd running unit names, otherwise bounded process-name inventory. Procfs wildcard TCP listener count | Not an external reachability test; no UDP inventory. Process names are not services. |
| updates | Detect apt/dnf/pacman/zypper. Only APT list with existing indexes is parsed | No network refresh. An old cache may be misleading. No CVE or security classification. |

## Writing a trusted plugin

Create your own package with a module `review.py`. Export an object like this class (static entry point):

```python
from aegis.model import Result

class Review:
    api = 1
    name = 'review'
    version = '1.0'

    @staticmethod
    def run(cfg):
        from pathlib import Path
        result = Result('review')
        mode = Path('/etc/hosts').stat().st_mode
        result.check(bool(mode & 2), 'hosts', 'World-writable hosts file',
                     'high', oct(mode & 0o777), 'Local resolution could be changed.',
                     'Compare write access to distribution policy.', 'Check owner, ACL and mode.')
        return result
```

Register in your package's pyproject.toml:

```toml
[project.entry-points."aegis.audit"]
review = "review:Review"
```

Install only reviewed software into the same environment. `aegis plugins list` examines metadata. Enable with `plugins = ["review"]` in your trusted config; remove it to disable. Standard, deep and custom invoke configured extensions. API version must equal 1 and names must be unique and non-built-in. Return JSON-safe, non-sensitive data. Ordinary exceptions become coverage gaps. An entry point is imported before API metadata can be checked; this is **not a sandbox**. Plugins can read files, modify state, hang or exit the interpreter. Do not enable code you do not trust.
