"""Read only explicitly selected metadata; never return raw configuration."""

import hashlib
import os
import platform
import re
import shutil
import stat
import time
from pathlib import Path

from .config import Config
from .model import Result


def read(path: str) -> str:
    with open(
        path,
        errors="replace",
        opener=lambda p, f: os.open(p, f | os.O_NONBLOCK | os.O_NOFOLLOW),
    ) as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise OSError("Not regular")
        data = src.read(1048577)
        if len(data) > 1048576:
            raise OSError("Input limit exceeded")
        return data


def usage() -> dict:
    def cpu() -> tuple[int, int]:
        values = list(map(int, read("/proc/stat").splitlines()[0].split()[1:9]))
        return sum(values), sum(values[3:5])

    start, idle = cpu()
    mem = {
        k: int(v)
        for k, v in re.findall(
            r"^(MemTotal|MemAvailable):\s+(\d+)", read("/proc/meminfo"), re.M
        )
    }
    disk = shutil.disk_usage("/")
    time.sleep(0.16)
    end, rest = cpu()
    return dict(
        cpu=round(100 * (1 - (rest - idle) / (end - start)), 1)
        if end > start
        else None,
        memory=round(100 * (1 - mem["MemAvailable"] / mem["MemTotal"]), 1),
        disk=round(100 * disk.used / disk.total, 1),
        uptime=int(float(read("/proc/uptime").split()[0])),
        processes=sum(p.name.isdigit() for p in Path("/proc").iterdir()),
        load=os.getloadavg(),
        ram_bytes=mem["MemTotal"] * 1024,
        disk_bytes=disk.total,
    )


def system(cfg: Config) -> Result:
    r = Result(
        "system",
        dict(
            hostname=platform.node(),
            kernel=platform.release(),
            architecture=platform.machine(),
            python=platform.python_version(),
            cores=os.cpu_count(),
        ),
    )
    try:
        r.facts["distribution"] = platform.freedesktop_os_release()["PRETTY_NAME"]
    except (OSError, KeyError):
        r.unknown.append("Distribution unavailable")
    try:
        r.facts["cpu_model"] = next(
            line.split(":")[-1].strip()
            for line in read("/proc/cpuinfo").splitlines()
            if line.startswith(("model name", "Hardware"))
        )
    except (StopIteration, OSError):
        r.unknown.append("CPU model unavailable")
    try:
        r.facts.update(usage())
    except (OSError, ValueError, IndexError, KeyError, ArithmeticError):
        r.unknown.append("Resource counters unavailable")
    try:
        import psutil

        r.facts["interfaces"] = {
            n: dict(up=i.isup, mtu=i.mtu) for n, i in psutil.net_if_stats().items()
        }
        r.facts["sessions"] = sorted({u.name for u in psutil.users()})
    except (ImportError, OSError, RuntimeError):
        r.unknown.append("Interface or session metadata unavailable")
    return r


def kernel(cfg: Config) -> Result:
    r = Result("kernel")
    for key, minimum, level, risk in [
        (
            "randomize_va_space",
            2,
            "high",
            "Predictable memory layouts weaken process isolation.",
        ),
        ("kptr_restrict", 1, "medium", "Kernel addresses may leak to local users."),
        (
            "dmesg_restrict",
            1,
            "low",
            "Kernel messages may reveal sensitive system details.",
        ),
        (
            "protected_symlinks",
            1,
            "medium",
            "Shared directories may permit unsafe link following.",
        ),
        (
            "protected_hardlinks",
            1,
            "medium",
            "Unsafe links can bypass file access assumptions.",
        ),
        (
            "unprivileged_bpf_disabled",
            1,
            "low",
            "Unrestricted BPF adds kernel attack surface.",
        ),
        ("yama/ptrace_scope", 1, "low", "Same-user debugging may expose process data."),
    ]:
        path = (
            "/proc/sys/" + ("fs/" if key.startswith("protected") else "kernel/") + key
        )
        try:
            value = int(read(path))
        except (OSError, ValueError):
            r.unknown.append(key + " unavailable")
            continue
        r.facts[key] = value
        r.check(
            value < minimum,
            key,
            key + " below defensive baseline",
            level,
            f"{key} = {value}",
            risk,
            f"Review workload compatibility before selecting a value of {minimum} or higher.",
            f"Compare {path} with the kernel documentation.",
        )
    return r


def inspect_path(r: Result, path: str) -> None:
    try:
        s = Path(path).lstat()
    except OSError:
        r.unknown.append(path + " unavailable")
        return
    if stat.S_ISLNK(s.st_mode):
        r.unknown.append(path + " is a symbolic link; skipped")
        return
    mode = stat.S_IMODE(s.st_mode)
    evidence = f"{path}: {mode:04o}, uid {s.st_uid}"
    r.facts[path] = evidence
    sensitive = path in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers")
    r.check(
        bool(mode & 0o022 or s.st_uid != 0 or (sensitive and mode & 7)),
        hashlib.sha256(path.encode()).hexdigest()[:16],
        "Unexpected file access",
        "critical" if mode & 2 else "high",
        evidence,
        "Sensitive system content could be changed or disclosed.",
        "Compare ownership and mode to packaged defaults before correcting access.",
        "Inspect owner, group, ACL and mode on " + path,
    )


def permissions(cfg: Config) -> Result:
    r = Result("permissions")
    for p in dict.fromkeys(
        [
            "/etc",
            "/etc/passwd",
            "/etc/group",
            "/etc/shadow",
            "/etc/gshadow",
            "/usr/bin/passwd",
            *cfg.paths,
        ]
    ):
        path = Path(p).expanduser()
        if not any(path.is_relative_to(Path(e).expanduser()) for e in cfg.exclude):
            inspect_path(r, str(path))
    if not r.checked:
        r.unknown.append("No paths evaluated")
    return r


def ssh(cfg: Config) -> Result:
    path = "/etc/ssh/sshd_config"
    r = Result("ssh")
    if any(Path(path).is_relative_to(Path(e).expanduser()) for e in cfg.exclude):
        r.unknown.append("SSH configuration excluded")
        return r
    try:
        text = read(path)
    except FileNotFoundError:
        r.unknown.append("Server configuration not present")
        return r
    except OSError:
        r.unknown.append("Server configuration inaccessible")
        return r
    inspect_path(r, path)
    rules = {
        "permitrootlogin": (
            "yes",
            "high",
            "Direct root access reduces accountability.",
            "Restrict root login after testing a named administrator.",
        ),
        "passwordauthentication": (
            "yes",
            "medium",
            "Passwords can be guessed or reused.",
            "Test key access and recovery before restricting passwords.",
        ),
        "pubkeyauthentication": (
            "no",
            "low",
            "Key-based access may be unavailable.",
            "Evaluate public key authentication.",
        ),
        "permitemptypasswords": (
            "yes",
            "critical",
            "Accounts without passwords may be accessible.",
            "Disallow empty passwords.",
        ),
        "protocol": (
            "1",
            "high",
            "Protocol 1 is obsolete.",
            "Verify a modern SSH server using protocol 2.",
        ),
    }
    for line in text.lower().splitlines():
        parts = line.split("#")[0].replace("=", " ").split()
        if len(parts) < 2:
            continue
        key, value = parts[:2]
        if key == "match":
            r.unknown.append("Conditional blocks not evaluated")
            break
        if key == "include":
            r.unknown.append("Includes not evaluated; verify effective policy")
        if (
            key in rules
            and key not in r.facts
            and value
            in (
                ("1", "2", "1,2", "2,1")
                if key == "protocol"
                else (
                    "yes",
                    "no",
                    "without-password",
                    "prohibit-password",
                    "forced-commands-only",
                )
                if key == "permitrootlogin"
                else ("yes", "no")
            )
        ):
            r.facts[key] = value
            bad, level, risk, action = rules[key]
            r.check(
                bad in value.split(","),
                key,
                "Review " + key,
                level,
                f"{key} {value}",
                risk,
                action,
                "Inspect effective sshd policy including Match and Include before changes.",
                "medium",
            )
    for k in rules:
        if k not in r.facts:
            r.unknown.append(k + ": implicit or unavailable")
    if r.facts.get("permitrootlogin") == r.facts.get("passwordauthentication") == "yes":
        r.facts["combination"] = (
            "Root and password access both explicitly enabled; verify effective policy."
        )
    return r


def users(cfg: Config) -> Result:
    r = Result("users")
    groups = {}
    admins = set()
    for line in read("/etc/group").splitlines():
        fields = line.split(":")
        if len(fields) == 4 and fields[0] in ("wheel", "sudo", "root", "docker"):
            groups[fields[2]] = fields[0]
            admins.update(filter(None, fields[3].split(",")))
    seen = set()
    for line in read("/etc/passwd").splitlines():
        fields = line.split(":")
        if len(fields) != 7 or not fields[2].isdigit():
            r.unknown.append("Invalid account record")
            continue
        name, _, uid, gid, _, _, shell = fields
        if gid in groups or uid == "0":
            admins.add(name)
        r.check(
            (uid == "0" and name != "root") or uid in seen,
            "uid-" + uid,
            "Shared or unexpected privileged UID",
            "high",
            f"UID {uid}",
            "Shared identities obscure ownership.",
            "Confirm each account has an intended identity.",
            "Review local UID assignments.",
        )
        seen.add(uid)
        if (
            name != "root"
            and int(uid) < 1000
            and shell.endswith(("/bash", "/sh", "/zsh"))
        ):
            r.facts.setdefault("interactive_system_accounts", []).append(name)
    r.facts.update(admin_candidates=sorted(admins), accounts=len(seen))
    r.check(
        bool(admins - {"root"}),
        "admins",
        "Additional privileged memberships",
        "info",
        f"{len(admins - {'root'})} non-root candidates",
        "Group membership may grant extensive access.",
        "Confirm ongoing business need.",
        "Review sudo, wheel, docker and root group membership.",
        "medium",
    )
    try:
        age = int(
            re.findall(r"^\s*PASS_MAX_DAYS\s+(\d+)", read("/etc/login.defs"), re.M)[-1]
        )
        r.facts["default_max_days"] = age
        r.check(
            age >= 99999,
            "aging",
            "No practical default password expiry",
            "info",
            str(age) + " days",
            "New local accounts may not inherit required aging limits.",
            "Compare with organizational policy; avoid arbitrary forced rotation.",
            "Review login.defs and identity provider policy.",
            "medium",
        )
    except (OSError, IndexError, ValueError):
        r.unknown.append("Default password policy unavailable")
    return r
