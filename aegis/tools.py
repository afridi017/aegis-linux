"""Fixed local queries only. No shell, user arguments or remote package refresh."""

import os
import re
import selectors
import shutil
import subprocess
import time
from pathlib import Path

from .config import Config
from .local import read
from .model import Result

COMMANDS = {
    "ufw": ["status"],
    "firewall-cmd": ["--state"],
    "nft": ["-n", "list", "ruleset"],
    "iptables": ["-S"],
    "systemctl": [
        "list-units",
        "--type=service",
        "--state=running",
        "--plain",
        "--no-legend",
        "--no-pager",
    ],
    "apt": [
        "-o",
        "Dir::Cache::pkgcache=",
        "-o",
        "Dir::Cache::srcpkgcache=",
        "list",
        "--upgradable",
    ],
}
PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def binary(name: str) -> str | None:
    return shutil.which(name, path=PATH)


def query(name: str) -> str | None:
    args = COMMANDS[name]
    exe = binary(name)
    if not exe:
        return None
    with (
        subprocess.Popen(
            [exe, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={"PATH": PATH, "LC_ALL": "C"},
            start_new_session=True,
        ) as p,
        selectors.DefaultSelector() as sel,
    ):
        assert p.stdout
        sel.register(p.stdout, selectors.EVENT_READ)
        data = bytearray()
        deadline = time.monotonic() + 3
        try:
            while len(data) <= 262144 and sel.select(
                max(0, deadline - time.monotonic())
            ):
                chunk = os.read(p.stdout.fileno(), 8192)
                if not chunk:
                    status = p.wait(timeout=max(0, deadline - time.monotonic()))
                    text = data.decode(errors="replace")
                    if not status or (
                        name == "firewall-cmd" and text.strip() == "not running"
                    ):
                        return text
                    break
                data.extend(chunk)
        except subprocess.TimeoutExpired:
            return None
        finally:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, 9)
                except ProcessLookupError:
                    pass
    return None


def firewall(cfg: Config) -> Result:
    r = Result("firewall")
    for name in ("ufw", "firewall-cmd", "nft", "iptables"):
        if not binary(name):
            continue
        text = query(name)
        state = "unknown"
        if text is not None:
            if name in ("ufw", "firewall-cmd"):
                state = {
                    "Status: active": "active",
                    "Status: inactive": "inactive",
                    "running": "active",
                    "not running": "inactive",
                }.get(text.partition("\n")[0], "unknown")
            elif name == "nft":
                if re.search(r"\bhook input\b", text):
                    state = "input hook present"
                elif not text.strip():
                    state = "empty ruleset"
            elif "-P INPUT DROP" in text or "-A INPUT " in text:
                state = "IPv4 input policy or rules present"
            elif "-P INPUT ACCEPT" in text:
                state = "no IPv4 input restrictions observed"
        r.facts[name] = state
        if state == "unknown":
            r.unknown.append(
                name + ": cannot verify; administrator access may be required"
            )
        else:
            r.check(
                state
                in ("inactive", "empty ruleset", "no IPv4 input restrictions observed"),
                name,
                name + " protection not observed",
                "info",
                state,
                "Without other filtering, listeners may be reachable.",
                "Verify alternate controls and management access before considering filtering.",
                "Review all host and upstream firewall policies.",
                "medium",
            )
    if not r.facts:
        r.unknown.append("No supported firewall utility found; protection unknown")
    return r


def services(cfg: Config) -> Result:
    r = Result("services")
    units = query("systemctl") if Path("/run/systemd/system").is_dir() else None
    if units is not None:
        r.facts["running_units"] = [
            s.split()[0] for s in units.splitlines() if s.strip()
        ]
    else:
        r.unknown.append(
            "Systemd inventory unavailable; process names are not proof of services"
        )
        names = set()
        for path in Path("/proc").glob("[0-9]*/comm"):
            try:
                names.add(read(str(path)).strip())
            except OSError:
                continue
        r.facts["process_names"] = sorted(names)[:256]
    count = 0
    for file in ("tcp", "tcp6"):
        try:
            rows = read("/proc/net/" + file).splitlines()[1:]
        except OSError:
            r.unknown.append(file + " listener metadata unavailable")
            continue
        for row in rows:
            parts = row.split()
            if parts[3] == "0A" and not parts[1].split(":")[0].strip("0"):
                count += 1
        r.checked += 1
    r.facts["wildcard_tcp_listeners"] = count
    if count:
        r.check(
            True,
            "listeners",
            "Review all-interface listeners",
            "low",
            f"{count} wildcard TCP bindings",
            "A service may accept non-local traffic. Bindings alone do not establish reachability.",
            "Confirm each service needs its current bind scope and has access controls.",
            "Review local socket inventory with the service owner.",
            "medium",
        )
    return r


def updates(cfg: Config) -> Result:
    r = Result("updates")
    r.facts["managers"] = [n for n in ("apt", "dnf", "pacman", "zypper") if binary(n)]
    if "apt" not in r.facts["managers"] or not any(
        Path("/var/lib/apt/lists").glob("*_Packages*")
    ):
        r.unknown.append("Supported local package index unavailable")
        return r
    data = query("apt")
    if data is None or not data.startswith("Listing"):
        r.unknown.append("Cached update inspection failed")
        return r
    count = sum("upgradable from:" in line for line in data.splitlines())
    r.facts["cached_status"] = (
        f"{count} updates available"
        if count
        else "Appears current against local cache only"
    )
    r.check(
        count > 0,
        "packages",
        "Cached updates available",
        "low",
        r.facts["cached_status"],
        "Installed versions may lack fixes.",
        "Review pending releases during maintenance.",
        "Confirm index freshness and vendor advisories.",
        "medium",
    )
    return r
