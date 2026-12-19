# Install and operate

1. On Linux, extract the package to a directory you own. In your terminal change into `aegis-linux` or the repository root. Confirm `python3 --version` reports 3.11 or later.
2. Use a private environment. On Debian systems without ensurepip, install the distribution venv package matching the interpreter (often python3-venv) through your usual administrator process. Do not bypass system Python protections.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
aegis --help
aegis system
aegis audit quick
aegis report --format html
aegis report --format json
```

`requirements.txt` installs the local project, equivalent to `python -m pip install .`. Dependencies require a package index or approved local mirror. For development use `python -m pip install -e '.[dev]'` instead; run `python -m pytest --cov=aegis`. Start the menu with `aegis`. Use `deactivate` when done. Reactivate with `source .venv/bin/activate` in each new shell.

## Troubleshooting

* Command not found: confirm the environment is activated, then `python -m aegis.cli --help`. Check the installation log for missing wheels; psutil may need a compiler and Python development headers.
* Missing snapshots: check the configured database path and the current user. Audit once before reporting. Preserve a copy before investigating a corrupt database; never edit the live file during a run.
* Access denied: check ownership of the output directory and use paths under your home. Unknown system checks can be verified individually by an authorized administrator. Do not elevate the entire tool.
* No SSH config or systemd: normal for many containers and workstations. APT state uses existing package indexes only; absent indexes are not proof of a current machine.
* Optional dashboard: use the full repository only. The browser cannot access your workstation through a hosted preview. Run locally for workstation results. Browser storage is separate per origin; hosted shell access is not required to download the CLI from Documentation.
