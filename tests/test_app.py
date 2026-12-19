import json
import sys
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from aegis import cli, engine, local, storage, web
from aegis.config import AuditError, Config, load
from aegis.model import Result


@pytest.fixture
def cfg(tmp_path):
    return Config(database=str(tmp_path / "db"), output=str(tmp_path / "out"))


@pytest.mark.parametrize(
    "content",
    [
        "interval=0",
        "interval=true",
        "interval = 69",
        'modules=["bad"]',
        'plugins=["ssh"]',
        'exclude=["relative"]',
        "wrong=1",
        'output="/a/../b"',
        "invalid",
    ],
)
def test_invalid(tmp_path, content):
    p = tmp_path / "bad"
    p.write_text(content)
    with pytest.raises(AuditError):
        load(p)


def test_profile(monkeypatch, cfg):
    monkeypatch.setitem(
        engine.REGISTRY,
        "permissions",
        lambda c: Result("permissions", {"paths": c.paths}),
    )
    cfg.modules = ["permissions"]
    assert engine.run("deep", cfg)["modules"][0]["facts"]["paths"] and not cfg.paths
    with pytest.raises(AuditError):
        engine.run("users", cfg)
    with pytest.raises(AuditError):
        engine.run("other", cfg)
    monkeypatch.setitem(
        engine.REGISTRY, "permissions", Mock(side_effect=PermissionError)
    )
    assert engine.run("quick", cfg)["modules"][0]["unknown"]


def test_plugin(monkeypatch, cfg):
    obj = SimpleNamespace(
        api=1, name="demo", version="1.0", run=lambda c: Result("demo", checked=1)
    )
    load_plugin = Mock(return_value=obj)
    monkeypatch.setattr(
        engine,
        "plugins",
        lambda: SimpleNamespace(select=lambda **k: [SimpleNamespace(load=load_plugin)]),
    )
    monkeypatch.setitem(engine.REGISTRY, "users", lambda c: Result("users"))
    cfg.modules = ["users"]
    engine.run("custom", cfg)
    load_plugin.assert_not_called()
    cfg.plugins = ["demo"]
    assert engine.run("custom", cfg)["score"] == 100
    obj.api = 0
    assert engine.extension("demo", cfg).unknown
    load_plugin.side_effect = RuntimeError("sensitive")
    assert "sensitive" not in str(engine.extension("demo", cfg))


def test_history_report(cfg, monkeypatch):
    with pytest.raises(AuditError):
        storage.get(cfg)
    result = Result("ssh", {"note": "<script>"})
    result.check(True, "one", "test", "high", "x", "test", "test", "manual")
    monkeypatch.setitem(engine.REGISTRY, "ssh", lambda _: result)
    a = engine.run("ssh", cfg)
    number = storage.save(cfg, a)
    result.findings.clear()
    b = engine.run("ssh", cfg)
    storage.save(cfg, b)
    assert (
        storage.get(cfg, number) == a
        and storage.get(cfg) == b
        and len(storage.history(cfg)) == 2
    )
    assert storage.compare(a, b)["not observed (verify scope)"] == ["ssh.one"]
    assert storage.compare(b, a)["newly observed"] == ["ssh.one"]
    assert json.loads(storage.export(cfg, a, "json").read_text()) == a
    text = storage.export(cfg, a, "html").read_text()
    assert "&lt;script&gt;" in text and "<script>" not in text and "manual" in text
    with pytest.raises(AuditError):
        storage.render(a, "xml")
    with closing(storage.connect(cfg)) as con, con:
        con.execute("update audits set payload='{}'")
    with pytest.raises(AuditError):
        storage.get(cfg)


def test_cli(monkeypatch, cfg):
    runner = CliRunner()
    monkeypatch.setattr(cli, "load", lambda _: cfg)
    monkeypatch.setattr(
        engine,
        "REGISTRY",
        {n: lambda _, n=n: Result(n, checked=1) for n in engine.MODULES},
    )
    for cmd in (
        "--help",
        "version",
        "system",
        "audit quick",
        "audit standard --json",
        "audit deep",
        "history",
        "history 1",
        "compare 1 2",
        "plugins list",
        "report --format html",
        "report --format json",
    ):
        r = runner.invoke(cli.app, cmd.split())
        assert r.exit_code == 0, (cmd, r.exception)
        if "--json" in cmd:
            assert json.loads(r.stdout)["score"] == 100
    monkeypatch.setattr(local, "usage", lambda: {"cpu": 50})
    monkeypatch.setattr(cli.time, "sleep", Mock(side_effect=KeyboardInterrupt))
    cli.monitor()


def test_integration_linux(cfg):
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux only")
    a = engine.run("standard", cfg)
    assert len(a["modules"]) == 8
    assert storage.get(cfg, storage.save(cfg, a)) == a or json.loads(
        json.dumps(a)
    ) == storage.get(cfg)
    redacted = web.snapshot("quick", list(engine.MODULES))
    assert "hostname" not in redacted["host"]
    assert not any("facts" in m for m in redacted["modules"])
