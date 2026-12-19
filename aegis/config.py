import logging
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

MODULES = (
    "ssh",
    "firewall",
    "users",
    "permissions",
    "services",
    "kernel",
    "updates",
    "system",
)


class AuditError(Exception):
    """Safe user-facing failure."""


@dataclass
class Config:
    modules: list[str] = field(default_factory=lambda: list(MODULES))
    paths: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    plugins: list[str] = field(default_factory=list)
    interval: int = 2
    database: str = "~/.local/share/aegis/history.db"
    output: str = "~/.local/share/aegis/reports"
    level: str = "WARNING"

    def __post_init__(self) -> None:
        for values in (self.modules, self.paths, self.exclude, self.plugins):
            if (
                type(values) is not list
                or len(values) > 128
                or any(type(v) is not str or not v.isprintable() for v in values)
                or len(set(values)) != len(values)
            ):
                raise AuditError("Expected a unique list of printable strings")
        if (
            not self.modules
            or set(self.modules) - set(MODULES)
            or any(
                not re.fullmatch(r"[a-zA-Z][\w-]*", p) or p in MODULES
                for p in self.plugins
            )
        ):
            raise AuditError("Invalid module or plugin")
        if (
            type(self.interval) is not int
            or not 1 <= self.interval <= 60
            or self.level not in ("DEBUG", "INFO", "WARNING", "ERROR")
        ):
            raise AuditError("Invalid interval or log level")
        for p in [self.database, self.output, *self.paths, *self.exclude]:
            if (
                type(p) is not str
                or not p.isprintable()
                or not p.startswith(("/", "~/"))
                or ".." in Path(p).parts
            ):
                raise AuditError("Use absolute or ~/ paths without traversal")


def load(path: Path | None = None) -> Config:
    f = path or Path.home() / ".config/aegis/config.toml"
    try:
        cfg = Config(**tomllib.loads(f.read_text())) if path or f.exists() else Config()
    except (OSError, ValueError, TypeError) as exc:
        raise AuditError("Cannot read TOML configuration") from exc
    logging.basicConfig(
        level=cfg.level, format='{"level":"%(levelname)s","event":"%(message)s"}'
    )
    return cfg
