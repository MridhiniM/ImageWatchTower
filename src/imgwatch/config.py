"""Settings from the environment."""

import hashlib
import os
import re
import shutil
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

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
    # Registries (host[:port]) that are reached over plain HTTP, e.g. a local registry
    # on localhost:5001 (SPEC 16). Everything else is HTTPS.
    insecure_registries: frozenset[str] = frozenset()
    db_source: str = "live"  # "frozen-demo" only via frozen_settings()
    frozen_built: str = ""  # DB build time recorded in FROZEN.txt, for the banner

    @property
    def frozen(self) -> bool:
        return self.db_source == "frozen-demo"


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
    return Settings(
        syft=_tool("syft", env),
        grype=_tool("grype", env),
        grype_db_dir=db_dir,
        insecure_registries=insecure_registries(env),
    )


_REGISTRY_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?")


def insecure_registries(environ: Mapping[str, str]) -> frozenset[str]:
    """IMGWATCH_INSECURE_REGISTRIES=localhost:5001,kind-registry:5000"""
    hosts = [h.strip() for h in environ.get("IMGWATCH_INSECURE_REGISTRIES", "").split(",")]
    for h in hosts:
        if h and not _REGISTRY_HOST.fullmatch(h):
            raise InvalidInput(f"IMGWATCH_INSECURE_REGISTRIES: not a host[:port]: {h[:60]!r}")
    return frozenset(h for h in hosts if h)


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def frozen_settings(base: Settings, frozen_dir: Path) -> Settings:
    """Demo only (SPEC section 15): read the frozen DB with the exact Grype that made it."""
    marker = frozen_dir / FROZEN_DB_MARKER
    if not marker.is_file():
        raise InvalidInput(f"{frozen_dir} is not a frozen DB (no {FROZEN_DB_MARKER})")
    fields = dict(line.split(":", 1) for line in marker.read_text().splitlines() if ":" in line)
    want = fields.get("grype_binary_sha256", "").strip()
    got = _sha256(base.grype)
    if not want or want != got:
        raise InvalidInput(
            f"the frozen DB was made by a different Grype binary (FROZEN.txt has "
            f"{want[:12] or 'none'}..., {base.grype} is {got[:12]}...); refusing"
        )
    return replace(
        base,
        grype_db_dir=frozen_dir,
        db_source="frozen-demo",
        frozen_built=fields.get("Built", "").strip(),
    )


def database_url(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    url = env.get("IMGWATCH_DATABASE_URL", "")
    if not url:
        raise InvalidInput("IMGWATCH_DATABASE_URL is not set (see .env.example)")
    return url


@dataclass(frozen=True)
class WatchItem:
    image: str
    platform: str = DEFAULT_PLATFORM


MAX_WATCHLIST = 200


def load_watchlist(path: Path) -> list[WatchItem]:
    """watchlist.yaml: {images: [{image: REF, platform: os/arch (optional)}]}."""
    from imgwatch.sbom import validate_image_ref, validate_platform

    try:
        doc = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as e:
        raise InvalidInput(f"cannot read watchlist {path}: {e}") from e
    if not isinstance(doc, dict) or set(doc) != {"images"} or not isinstance(doc["images"], list):
        raise InvalidInput(f"{path}: expected a mapping with one key, 'images', holding a list")
    if len(doc["images"]) > MAX_WATCHLIST:
        raise InvalidInput(f"{path}: more than {MAX_WATCHLIST} images")

    items: list[WatchItem] = []
    for n, entry in enumerate(doc["images"], 1):
        if not isinstance(entry, dict) or not set(entry) <= {"image", "platform"}:
            raise InvalidInput(f"{path}: entry {n} must have 'image' and optional 'platform'")
        image, platform = entry.get("image"), entry.get("platform", DEFAULT_PLATFORM)
        if not isinstance(image, str) or not isinstance(platform, str):
            raise InvalidInput(f"{path}: entry {n}: image and platform must be strings")
        validate_image_ref(image)
        validate_platform(platform)
        item = WatchItem(image, platform)
        if item in items:
            raise InvalidInput(f"{path}: entry {n} is a duplicate")
        items.append(item)
    return items
