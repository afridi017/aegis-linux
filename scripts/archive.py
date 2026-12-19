"""Assemble the downloadable Python distribution; never bundle local state."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

with ZipFile("public/aegis-linux.zip", "w", ZIP_DEFLATED) as archive:
    for pattern in (
        "aegis/*.py",
        "aegis/report.html",
        "tests/test_*.py",
        "docs/*.md",
        "examples/config.toml",
        "examples/fixture.*",
        "*.md",
        "LICENSE",
        "pyproject.toml",
        "requirements*.txt",
        ".github/workflows/tests.yml",
        ".gitignore",
    ):
        for path in sorted(Path(".").glob(pattern)):
            if path.is_file() and not path.is_symlink():
                archive.write(path, "aegis-linux/" + str(path))
