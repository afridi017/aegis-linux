import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from .config import AuditError, Config
from .model import WEIGHTS


def connect(cfg: Config) -> sqlite3.Connection:
    path = Path(cfg.database).expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.close(os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600))
    con = sqlite3.connect(path, timeout=4)
    con.execute(
        "CREATE TABLE IF NOT EXISTS audits(id INTEGER PRIMARY KEY,stamp TEXT,profile TEXT,score INTEGER,payload TEXT NOT NULL)"
    )
    return con


def save(cfg: Config, data: dict) -> int:
    with closing(connect(cfg)) as con, con:
        return (
            con.execute(
                "INSERT INTO audits(stamp,profile,score,payload) VALUES(?,?,?,?)",
                (data["timestamp"], data["profile"], data["score"], json.dumps(data)),
            ).lastrowid
            or 0
        )


def history(cfg: Config) -> list:
    with closing(connect(cfg)) as con:
        return con.execute(
            "SELECT id,stamp,profile,score FROM audits ORDER BY id DESC"
        ).fetchall()


def get(cfg: Config, number: int | None = None) -> dict:
    with closing(connect(cfg)) as con:
        row = con.execute(
            "SELECT payload FROM audits WHERE ? IS NULL OR id=? ORDER BY id DESC LIMIT 1",
            (number, number),
        ).fetchone()
    if not row:
        raise AuditError("No matching audit. Run an audit first.")
    try:
        data = json.loads(row[0])
        assert_data(data)
        return data
    except (ValueError, TypeError, LookupError, AttributeError) as exc:
        raise AuditError("Corrupt audit record") from exc


def assert_data(data: dict) -> None:
    if not isinstance(data["modules"], list) or any(
        key not in data for key in ("score", "profile", "timestamp", "version")
    ):
        raise ValueError
    if not all(
        isinstance(data[k], str) for k in ("profile", "version", "timestamp")
    ) or (
        data["score"] is not None
        and (type(data["score"]) is not int or not 0 <= data["score"] <= 100)
    ):
        raise ValueError
    for m in data["modules"]:
        if (
            not isinstance(m["facts"], dict)
            or not isinstance(m["unknown"], list)
            or not all(isinstance(u, str) for u in m["unknown"])
            or not isinstance(m["findings"], list)
            or not isinstance(m["name"], str)
            or not isinstance(m["checked"], int)
        ):
            raise ValueError
        for f in m["findings"]:
            if (
                type(f["admin"]) is not bool
                or f["severity"] not in WEIGHTS
                or any(
                    not isinstance(f[k], str)
                    for k in (
                        "id",
                        "title",
                        "action",
                        "risk",
                        "evidence",
                        "verify",
                        "confidence",
                        "component",
                        "timestamp",
                    )
                )
            ):
                raise ValueError


def compare(old: dict, new: dict) -> dict:
    def ids(a: dict) -> dict:
        return {f["id"]: m["name"] for m in a["modules"] for f in m["findings"]}

    a, b = ids(old), ids(new)
    complete = {m["name"] for m in new["modules"] if m["checked"] and not m["unknown"]}
    return {
        "newly observed": sorted(b.keys() - a.keys()),
        "persistent": sorted(a.keys() & b.keys()),
        "not observed (verify scope)": sorted(
            k for k in a.keys() - b.keys() if a[k] in complete
        ),
        "unverified": sorted(k for k in a.keys() - b.keys() if a[k] not in complete),
    }


def render(data: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(data, indent=2, allow_nan=False)
    if fmt != "html":
        raise AuditError("Choose html or json")
    from jinja2 import Environment, PackageLoader, StrictUndefined

    env = Environment(
        loader=PackageLoader("aegis", "."), autoescape=True, undefined=StrictUndefined
    )
    counts = {
        k: sum(f["severity"] == k for m in data["modules"] for f in m["findings"])
        for k in WEIGHTS
    }
    return env.get_template("report.html").render(a=data, counts=counts)


def export(cfg: Config, data: dict, fmt: str) -> Path:
    from uuid import uuid4

    document = render(data, fmt)
    folder = Path(cfg.output).expanduser()
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / f"aegis-{uuid4().hex[:10]}.{fmt}"
    with path.open("x", encoding="utf-8") as file:
        file.write(document)
    return path
