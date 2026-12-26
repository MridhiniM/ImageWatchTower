"""Settings from the environment."""

import os
import shutil
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from imgwatch.proc import InvalidInput, ToolNotFound

DEFAULT_PLATFORM = "linux/amd64"  # what the GKE node runs (SPEC section 16)
DEFAULT_SCAN_TIMEOUT_S = 600.0
DEFAULT_DB_UPDATE_TIMEOUT_S = 1800.0
FROZEN_DB_DIRNAME = ".frozen-db"
FROZEN_DB_MARKER = "FROZEN.txt"


@dataclass(frozen=True)
class Settings:
    syft: str
    grype: str
    grype_db_dir: Path
    scan_timeout_s: float = DEFAULT_SCAN_TIMEOUT_S
    db_update_timeout_s: float = DEFAULT_DB_UPDATE_TIMEOUT_S


def _tool(name: str, environ: Mapping[str, str]) -> str:
    explicit = environ.get(f"IMGWATCH_{name.upper()}")
    if explicit:
        return explicit
    found = shutil.which(name, path=environ.get("PATH"))
    if not found:
        raise ToolNotFound(
            f"{name} not found on PATH; run `make tools` and add .tools/bin to PATH, "
            f"or set IMGWATCH_{name.upper()}"
        )
    return found


def default_db_dir(environ: Mapping[str, str]) -> Path:
    if environ.get("IMGWATCH_GRYPE_DB_DIR"):
        return Path(environ["IMGWATCH_GRYPE_DB_DIR"]).expanduser()
    cache = environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(cache) / "imgwatch" / "grype-db"


def assert_not_frozen(db_dir: Path) -> None:
    """Normal scans must never read the frozen demo DB (SPEC section 15)."""
    resolved = db_dir.expanduser().resolve()
    for p in (resolved, *resolved.parents):
        if p.name == FROZEN_DB_DIRNAME or (p / FROZEN_DB_MARKER).exists():
            raise InvalidInput(
                f"refusing to use the frozen demo DB for a normal scan: {db_dir} "
                f"(the frozen DB is read only by the demo option planned for M2)"
            )


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if environ is None else environ
    db_dir = default_db_dir(env)
    assert_not_frozen(db_dir)
    return Settings(syft=_tool("syft", env), grype=_tool("grype", env), grype_db_dir=db_dir)
