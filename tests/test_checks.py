import stat
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from aegis import local, tools
from aegis.config import Config
from aegis.model import Result, score

cfg = Config()


def test_commands_are_fixed(monkeypatch):
    monkeypatch.setattr(tools, "binary", lambda n: None)
    assert tools.query("apt") is None
    with pytest.raises(KeyError):
        tools.query("echo hello")
    assert tools.firewall(cfg).unknown
    assert tools.updates(cfg).unknown


@pytest.mark.parametrize(
    "name,response,state",
    [
        ("ufw", "Status: active", "active"),
        ("ufw", "Status: inactive", "inactive"),
        ("firewall-cmd", "not running", "inactive"),
        ("nft", "chain x { type filter hook input priority 0; }", "input hook present"),
        ("iptables", "-P INPUT DROP", "IPv4 input policy or rules present"),
        ("iptables", None, "unknown"),
    ],
)
def test_firewalls(monkeypatch, name, response, state):
    monkeypatch.setattr(tools, "binary", lambda n: n == name)
    monkeypatch.setattr(tools, "query", Mock(return_value=response))
    r = tools.firewall(cfg)
    assert r.facts[name] == state
    assert bool(r.unknown) == (state == "unknown")
    assert bool(r.findings) == (state == "inactive")


@pytest.mark.parametrize(
    "output,expected",
    [
        (None, "failed"),
        ("Listing...\n", "current"),
        ("Listing...\nx [upgradable from: 1]", "1 updates"),
    ],
)
def test_cached_updates(monkeypatch, output, expected):
    monkeypatch.setattr(tools, "binary", lambda n: n == "apt")
    monkeypatch.setattr(tools, "query", Mock(return_value=output))
    monkeypatch.setattr(tools.Path, "glob", lambda *a: ["sample"])
    r = tools.updates(cfg)
    assert expected in str(r.unknown or r.facts)


def test_ssh(monkeypatch):
    monkeypatch.setattr(
        local,
        "read",
        Mock(
            return_value="""# PermitRootLogin no
PermitRootLogin=yes
PermitRootLogin no
PasswordAuthentication yes # note
PubkeyAuthentication no
PermitEmptyPasswords yes
Protocol 1,2
Include other
Match User someone
PasswordAuthentication no"""
        ),
    )
    monkeypatch.setattr(local, "inspect_path", lambda *_: None)
    r = local.ssh(cfg)
    assert len(r.findings) == 5 and "combination" in r.facts and len(r.unknown) == 2
    assert all(
        f.action and f.risk and f.verify and f.confidence == "medium"
        for f in r.findings
    )
    assert score([r]) == 30


@pytest.mark.parametrize("exc", [PermissionError, FileNotFoundError])
def test_ssh_missing(monkeypatch, exc):
    monkeypatch.setattr(local, "read", Mock(side_effect=exc))
    r = local.ssh(cfg)
    assert r.unknown and score([r]) is None


def test_users(monkeypatch):
    monkeypatch.setattr(
        local,
        "read",
        Mock(
            side_effect=[
                "sudo:x:27:test",
                "root:x:0:0::/:/bin/bash\nbad:x:0:0::/:/bin/sh\ntest:x:1000:27::/:/bin/sh\nshort",
                "PASS_MAX_DAYS 99999",
            ]
        ),
    )
    r = local.users(cfg)
    assert r.facts["admin_candidates"] == ["bad", "root", "test"]
    assert r.findings[0].severity == "high" and r.unknown
    assert "/bin/" not in str(r.facts)


def test_metadata_only(monkeypatch):
    monkeypatch.setattr(local, "read", Mock(side_effect=AssertionError))
    monkeypatch.setattr(
        local.Path,
        "lstat",
        lambda p: SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o666),
    )
    r = local.permissions(Config(exclude=["/etc"]))
    assert r.checked == 1 and r.findings[0].severity == "critical"
    assert score([r]) == 70


def test_link(tmp_path):
    p = tmp_path / "link"
    p.symlink_to("missing")
    r = Result("permissions")
    local.inspect_path(r, str(p))
    assert r.unknown and not r.checked


def test_kernel(monkeypatch):
    monkeypatch.setattr(
        local,
        "read",
        Mock(side_effect=["2", "0", "0", "1", "1", "2", PermissionError()]),
    )
    r = local.kernel(cfg)
    assert score([r]) == 90 and r.checked == 6 and r.unknown


def test_services(monkeypatch):
    monkeypatch.setattr(tools.Path, "is_dir", lambda _: True)
    monkeypatch.setattr(tools, "query", lambda n: "sample.service loaded active")
    monkeypatch.setattr(
        tools,
        "read",
        Mock(
            side_effect=[
                "hdr\n1: 00000000:1111 0 0A\n2: 0100007F:2222 0 0A",
                PermissionError(),
            ]
        ),
    )
    r = tools.services(cfg)
    assert r.facts == {"running_units": ["sample.service"], "wildcard_tcp_listeners": 1}
    assert len(r.findings) == 1 and r.unknown


def test_system(monkeypatch):
    monkeypatch.setattr(
        local.platform, "freedesktop_os_release", lambda: {"PRETTY_NAME": "Fixture OS"}
    )
    monkeypatch.setattr(local, "usage", lambda: {"cpu": 12})
    monkeypatch.setattr(local, "read", lambda p: "model name: Test CPU")
    r = local.system(cfg)
    assert (
        r.facts["cpu"] == 12
        and r.facts["distribution"] == "Fixture OS"
        and r.facts["cpu_model"] == "Test CPU"
    )


def test_dedupe():
    r = Result("test")
    for i in range(6):
        r.check(
            True, str(i // 2), "risk", "critical", "test", "risk", "action", "verify"
        )
    assert len(r.findings) == 3 and score([r]) == 10
    r.check(True, "other", "risk", "high", "test", "risk", "action", "verify")
    assert score([r]) == 0
