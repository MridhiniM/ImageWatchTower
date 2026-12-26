import json
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
SYFT_JSON = FIXTURES / "nginx-1.21.6-linux-amd64.syft.json"
GRYPE_JSON = FIXTURES / "nginx-1.21.6-linux-amd64.grype.json"
ERRORS = FIXTURES / "errors"

# A moment just after the fixture's DB was built, so the age check passes forever.
FIXTURE_NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)


def load(path: Path) -> Any:
    return json.loads(path.read_text())


@pytest.fixture
def syft_doc() -> Any:
    return load(SYFT_JSON)


@pytest.fixture
def grype_doc() -> Any:
    return load(GRYPE_JSON)


def error_text(name: str) -> str:
    return (ERRORS / f"{name}.stderr").read_text()


def fake_tool(
    path: Path,
    *,
    stdout: Path | None = None,
    stderr: Path | None = None,
    rc: int = 0,
    db_update_rc: int = 0,
    db_update_stderr: Path | None = None,
) -> Path:
    """A stand-in for syft or grype that replays captured output.

    Paths are baked into the script because imgwatch gives tools a clean environment.
    """
    lines = ["#!/bin/sh"]
    lines.append('if [ "$1" = "db" ]; then')
    if db_update_stderr:
        lines.append(f"  cat '{db_update_stderr}' >&2")
    lines.append(f"  exit {db_update_rc}")
    lines.append("fi")
    if stdout:
        lines.append(f"cat '{stdout}'")
    if stderr:
        lines.append(f"cat '{stderr}' >&2")
    lines.append(f"exit {rc}")
    path.write_text("\n".join(lines) + "\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path
