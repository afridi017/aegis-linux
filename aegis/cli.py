import json
import os
import sqlite3
import sys
import time
from pathlib import Path

import typer
from jinja2 import TemplateError
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.prompt import IntPrompt
from rich.table import Table
from rich.text import Text

from . import __version__, engine, local, storage
from .config import MODULES, AuditError, Config, load

app = typer.Typer(
    help="AEGIS LINUX · Defensive local security intelligence",
    pretty_exceptions_enable=False,
    add_completion=False,
)
plugin_app = typer.Typer(help="Inspect installed extension metadata.")
app.add_typer(plugin_app, name="plugins")
console = Console()
cfg = Config()


def display(data: dict) -> None:
    table = Table("Module", "Checks", "Gaps", "Findings", border_style="cyan")
    for m in data["modules"]:
        table.add_row(
            m["name"],
            str(m["checked"]),
            str(len(m["unknown"])),
            str(len(m["findings"])),
        )
    console.print(
        Panel(
            table,
            title=f"AEGIS LINUX · {data['profile']} · {data['score'] if data['score'] is not None else '—'}/100",
            border_style="green",
        )
    )
    for m in data["modules"]:
        for u in m["unknown"]:
            console.print(Text(f"{m['name']} · {u}", style="yellow"))
        for f in m["findings"]:
            color = {
                "critical": "bold red",
                "high": "red",
                "medium": "yellow",
                "low": "cyan",
                "info": "green",
            }[f["severity"]]
            console.print(
                Text(
                    f"{f['severity'].upper()} · {f['title']} — {f['evidence']}",
                    style=color,
                )
            )
            console.print(Text(f"{f['risk']} {f['action']} Verify: {f['verify']}"))
        if len(data["modules"]) == 1:
            console.print_json(data=m["facts"])
    console.print(
        "Score reflects observed risks only. Gaps are not passes; some checks need administrator review.",
        style="dim",
    )


def execute(profile: str, machine: bool = False) -> None:
    from contextlib import nullcontext

    with nullcontext() if machine else console.status("Inspecting host") as status:
        data = engine.run(
            profile,
            cfg,
            (lambda n: status.update("Inspecting " + n)) if status else None,
        )
    number = storage.save(cfg, data)
    if machine:
        typer.echo(json.dumps(data))
        return
    display(data)
    console.print(f"Saved audit #{number}", style="green")


@app.command()
def audit(
    profile: str = typer.Argument(
        "standard", help="quick, standard, deep, custom or " + ", ".join(MODULES)
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Emit a machine-readable snapshot."
    ),
) -> None:
    """Run and save a read-only audit."""
    execute(profile, json_output)


@app.command()
def system() -> None:
    """Show local system metadata without saving."""
    display(engine.run("system", cfg))


@app.command()
def history(number: int | None = typer.Argument(None, min=1)) -> None:
    """List saved audits or open a snapshot by ID."""
    if number:
        display(storage.get(cfg, number))
        return
    table = Table("ID", "UTC", "Profile", "Score", border_style="cyan")
    for row in storage.history(cfg):
        table.add_row(*(str(x) for x in row))
    console.print(table)


@app.command()
def compare(old: int, new: int) -> None:
    """Compare finding IDs from two saved audit numbers."""
    console.print_json(
        data=storage.compare(storage.get(cfg, old), storage.get(cfg, new))
    )


@app.command()
def report(
    format: str = typer.Option("html", help="html or json"),
    number: int | None = typer.Option(
        None, min=1, help="Saved ID; defaults to latest."
    ),
) -> None:
    """Export a stored snapshot to the configured private directory."""
    console.print(Text(str(storage.export(cfg, storage.get(cfg, number), format))))


@app.command()
def monitor() -> None:
    """Stream local resource counters until Ctrl+C."""
    try:
        with Live(console=console, auto_refresh=False) as live:
            while True:
                table = Table(
                    "Resource",
                    "Value",
                    title="AEGIS · LIVE   Ctrl+C to exit",
                    border_style="green",
                )
                for key, value in local.usage().items():
                    table.add_row(
                        key,
                        str(value) + ("%" if key in ("cpu", "memory", "disk") else ""),
                    )
                live.update(table, refresh=True)
                time.sleep(cfg.interval)
    except KeyboardInterrupt:
        return


@plugin_app.command("list")
def plugin_list() -> None:
    """List entry points without importing plugins."""
    available = {p.name for p in engine.plugins()}
    for n in sorted(available | set(cfg.plugins)):
        console.print(
            Text(
                n
                + " · "
                + (
                    "missing"
                    if n not in available
                    else "enabled"
                    if n in cfg.plugins
                    else "disabled"
                )
            )
        )
    if not available and not cfg.plugins:
        console.print("No plugins registered.")


@app.command()
def version() -> None:
    """Print the release version."""
    typer.echo("AEGIS LINUX " + __version__)


@app.callback(invoke_without_command=True)
def start(
    ctx: typer.Context,
    config: Path | None = typer.Option(None, help="Trusted TOML file."),
) -> None:
    """Inspect the local Linux machine without changing security settings."""
    global cfg
    os.umask(0o077)
    cfg = load(config)
    if ctx.invoked_subcommand:
        return
    if not sys.stdin.isatty():
        typer.echo(ctx.get_help())
        return
    choices = [
        "system",
        "quick",
        "standard",
        "deep",
        "ssh",
        "firewall",
        "users",
        "permissions",
        "services",
        "kernel",
        "updates",
        "monitor",
        "history",
        "report",
        "plugins",
    ]
    while True:
        console.print(
            Panel(
                "\n".join(
                    f"{i:2}  {n.title()}" for i, n in enumerate(["Exit", *choices])
                ),
                title="AEGIS LINUX · SYSTEM INTELLIGENCE",
                border_style="green",
            )
        )
        index = IntPrompt.ask(
            "Select",
            choices=[str(i) for i in range(len(choices) + 1)],
            show_choices=False,
        )
        if not index:
            return
        name = choices[index - 1]
        actions = {
            "system": system,
            "monitor": monitor,
            "history": lambda: history(None),
            "report": lambda: report("html", None),
            "plugins": plugin_list,
        }
        if name in actions:
            actions[name]()
        else:
            execute(name)


def main() -> None:
    try:
        app()
    except AuditError as exc:
        typer.echo(str(exc), err=True)
        raise SystemExit(2) from exc
    except (
        OSError,
        sqlite3.Error,
        TemplateError,
        ValueError,
        LookupError,
        ArithmeticError,
        RuntimeError,
    ) as exc:
        typer.echo(
            "Operation failed: "
            + type(exc).__name__
            + ". Check access, storage and Linux support.",
            err=True,
        )
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
