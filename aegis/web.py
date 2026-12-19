"""Restricted transport for a local dashboard. No user config or plugins."""

import json
import sys

from .config import MODULES, Config
from .engine import run
from .local import system, usage

SAFE_FACTS = {
    "distribution",
    "kernel",
    "architecture",
    "cores",
    "python",
    "cpu",
    "memory",
    "disk",
    "load",
    "processes",
    "uptime",
    "ram_bytes",
    "disk_bytes",
}


def snapshot(profile: str, modules: list[str]) -> dict:
    cfg = Config(modules=modules)
    data = run(profile, cfg)
    for m in data["modules"]:
        facts = m.pop("facts")
        if m["name"] == "system":
            data["host"] = {k: v for k, v in facts.items() if k in SAFE_FACTS}
        for f in m["findings"]:
            if m["name"] in ("permissions", "users", "ssh"):
                f["evidence"] = (
                    "Local policy observation; inspect details with the CLI."
                )
                f["description"] = f["title"]
    if "host" not in data:
        data["host"] = {k: v for k, v in system(cfg).facts.items() if k in SAFE_FACTS}
    return data


if __name__ == "__main__":
    print(
        json.dumps(
            usage()
            if sys.argv[1] == "metrics"
            else snapshot(sys.argv[1], sys.argv[2:] or list(MODULES))
        )
    )
