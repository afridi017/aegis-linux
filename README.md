# ◈ AEGIS LINUX

**Local evidence. Explainable risk. Manual control.**

A read-only Linux auditing CLI for reviewing local configuration, monitoring resource usage and comparing security observations over time. Runs as your normal user. No remote targets, active probes, credential tests or remediation scripts.

## Start here

Linux, Python 3.11+ with `venv` and pip. Open a terminal in the folder containing `pyproject.toml` (extract the archive first).

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
aegis version
aegis
aegis audit standard
aegis history
aegis report --format html
aegis report --format json
```

`aegis` opens the terminal menu; select 0 to leave. Reports print their destination. No audit daemon is installed. The package works without Node, PostgreSQL, a browser or an account. See [installation](docs/INSTALLATION.md) for editable installs and troubleshooting.

## Capabilities

* Inspect distribution, CPU, kernel, RAM, root disk, interfaces, sessions, process counts and load. Stream usage with Ctrl+C cancellation.
* Review SSH global declarations, selected file ownership and modes, account metadata, privilege candidates, kernel settings, firewall indicators, service inventory and APT cache status.
* Track stable finding IDs, severity, confidence, evidence, consequences, verification and manual recommendations. Compare stored SQLite snapshots; export escaped offline HTML or JSON.
* Customize scope with [TOML](examples/config.toml). Add explicitly trusted Python entry points. See the [check matrix](docs/MODULES.md).

## Command reference

| Command | Purpose |
|---|---|
| `aegis --help`, `aegis version` | Discover options or identify build |
| `aegis system` | Show system facts without saving |
| `aegis audit quick` | Kernel, permissions, users |
| `aegis audit standard` | All enabled modules |
| `aegis audit deep` | Standard plus selected administration paths, not a filesystem crawl |
| `aegis --config examples/config.toml audit custom` | Configured module subset, additional paths and trusted plugins |
| `aegis audit ssh` | One module with detailed observations. Alternatives: `firewall`, `users`, `permissions`, `kernel`, `services`, `updates`, `system` |
| `aegis audit standard --json` | Save and emit one JSON snapshot to stdout |
| `aegis monitor` | Live system counters |
| `aegis history`, `aegis history 1` | List snapshots or show ID 1 |
| `aegis compare 1 2` | Compare two existing IDs in chronological order |
| `aegis report --format html --number 1` | Export historical snapshot 1 (omit number for latest) |
| `aegis report --format json` | Export latest snapshot for automation |
| `aegis plugins list` | List entry point names without importing them |

Exit 0 means the command completed, **not** that checks passed. Inspect `modules[].unknown`, `findings` and `checked`. Usage/configuration or missing records exit 2; operational failures exit 1. Partial inspections remain usable. Standard, quick and deep respect the configured module list.

### Example: synthetic fixture, not a host measurement

The [JSON](examples/fixture.json) and [HTML](examples/fixture.html) were rendered from an explicitly labeled fixture. Abbreviated audit output:

```text
AEGIS LINUX · fixture · 93/100
ssh · 1 evaluation · 1 medium finding
Review passwordauthentication — passwordauthentication yes
```

Start at 100, subtract 30 critical / 15 high / 7 medium / 3 low / 0 informational per distinct ID; floor 0. No evaluated checks → null. Unknown checks never earn points or count as passes, but omissions may leave an optimistic score. Compare only like scopes and privileges. Confidence describes evidence quality; it does not reweight the score.

## Layout and stack

```text
Typer / Rich ──> config.py ──> engine.py ──> local.py · tools.py · trusted plugins
                                   │                     │
                              model.py <───── observations
                                   │
                           storage.py ── SQLite / JSON / report.html (Jinja2)
Optional Next.js UI ──> web.py ──> same engine, no plugins, reduced snapshot
```

`aegis/` contains the installable package. `tests/` holds mocked cases and a Linux smoke test. `docs/` explains boundaries and extension points. `examples/` contains config and fixture outputs. `pyproject.toml` is the dependency authority. Typer handles argument validation, Rich terminal rendering, psutil interface and session metadata, Jinja2 strict autoescaped reports. TOML, SQLite, platform and procfs support use the standard library. pytest, pytest-cov and Ruff are development-only.

The optional full repository includes `src/app/` (Next.js, React, Lucide icons, local Inter font, Tailwind reset) and `scripts/archive.py`. The Python download intentionally omits the web project. For the repository UI, use Node 22+, `/usr/bin/python3` 3.11+, `npm ci`, then `npm run dev -- --hostname 127.0.0.1` and open http://127.0.0.1:3000. The template health route uses PostgreSQL; audit data does not. Keep the UI loopback-only: it has **no authentication**. It inspects the server, never a remote browser's device. Snapshot history is browser-local, not synced with CLI SQLite. Reloading runs a new standard audit. See [security policy](SECURITY.md).

## Compatibility and limitations

Targets Linux with readable procfs, including Debian/Ubuntu, Fedora-like, Arch and openSUSE installations. Not certified across distributions. Containers reflect visible namespaces and may expose host counters. macOS, native Windows and other kernels are unsupported. SSH includes, effective Match settings, external identity providers, full firewall semantics, remote reachability and vendor vulnerability feeds are outside scope. Only APT cached counts are interpreted. Missing permissions or unsupported tools mean unknown. Never change access policy without testing recovery access.

## Development

```bash
python -m pip install -r requirements-dev.txt
python -m pytest --cov=aegis --cov-report=term-missing
ruff check aegis tests
ruff format --check aegis tests
```

Follow [contributing](CONTRIBUTING.md) and [architecture](docs/ARCHITECTURE.md). Roadmap: expand isolated distro fixtures, support additional verified cache formats and improve contextual SSH policy coverage. [MIT license](LICENSE) · [changes](CHANGELOG.md).

**Suggested repository description:** Local Linux security auditing, system telemetry and explainable configuration findings with a Python CLI and offline reports.

**Topics:** `python`, `linux`, `cybersecurity`, `security-auditing`, `system-monitoring`, `defensive-security`, `cli`, `open-source`.
