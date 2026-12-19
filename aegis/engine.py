import json
import logging
import platform
from collections.abc import Callable
from dataclasses import asdict, replace
from importlib.metadata import entry_points

from . import __version__, local, tools
from .config import MODULES, AuditError, Config
from .model import WEIGHTS, Result, now, score

REGISTRY = {
    f.__name__: f
    for f in (
        local.ssh,
        tools.firewall,
        local.users,
        local.permissions,
        tools.services,
        local.kernel,
        tools.updates,
        local.system,
    )
}
PROFILES = {
    "quick": ("kernel", "permissions", "users"),
    "standard": MODULES,
    "deep": MODULES,
    "custom": MODULES,
}
EXTRA = [
    "/etc/sudoers",
    "/etc/cron.d",
    "/etc/pam.d",
    "/usr/bin/su",
    "/etc/ssh",
    "/etc/login.defs",
]


def plugins():
    return entry_points(group="aegis.audit")


def extension(name: str, cfg: Config) -> Result:
    try:
        matches = list(plugins().select(name=name))
        if len(matches) != 1:
            raise ValueError
        obj = matches[0].load()
        if (
            obj.api != 1
            or obj.name != name
            or not isinstance(obj.version, str)
            or not obj.version
        ):
            raise ValueError
        result = obj.run(cfg)
        if (
            not isinstance(result, Result)
            or result.name != name
            or type(result.checked) is not int
            or result.checked < len(result.findings)
            or len({f.id for f in result.findings}) != len(result.findings)
            or not isinstance(result.facts, dict)
            or not isinstance(result.unknown, list)
            or not all(isinstance(v, str) for v in result.unknown)
            or any(
                f.severity not in WEIGHTS
                or f.component != name
                or not f.id.startswith(name + ".")
                for f in result.findings
            )
        ):
            raise ValueError
        json.dumps(asdict(result), allow_nan=False)
        return result
    except (
        Exception
    ) as exc:  # Third-party boundary; do not emit plugin exception contents.
        logging.error("plugin_failure:%s", type(exc).__name__)
        return Result(name, unknown=["Plugin unavailable, incompatible or failed"])


def run(
    profile: str, cfg: Config, progress: Callable[[str], None] | None = None
) -> dict:
    if platform.system() != "Linux":
        raise AuditError("Linux is required")
    if profile not in (*PROFILES, *MODULES):
        raise AuditError("Unknown profile or module")
    names = [n for n in PROFILES.get(profile, (profile,)) if n in cfg.modules]
    if not names:
        raise AuditError("No enabled modules for this profile")
    if profile == "deep":
        cfg = replace(cfg, paths=list(dict.fromkeys(cfg.paths + EXTRA)))
    if profile in ("standard", "deep", "custom"):
        names += cfg.plugins
    if "ssh" in names and "permissions" in names:
        cfg = replace(cfg, paths=[p for p in cfg.paths if p != "/etc/ssh/sshd_config"])
    results = []
    for name in names:
        if progress:
            progress(name)
        try:
            r = REGISTRY[name](cfg) if name in REGISTRY else extension(name, cfg)
        except (OSError, ValueError, LookupError, ArithmeticError, RuntimeError) as exc:
            logging.warning("inspection_failure:%s:%s", name, type(exc).__name__)
            r = Result(name, unknown=["Inspection failed or access denied"])
        results.append(r)
    return dict(
        version=__version__,
        timestamp=now(),
        profile=profile,
        score=score(results),
        modules=[asdict(r) for r in results],
    )
