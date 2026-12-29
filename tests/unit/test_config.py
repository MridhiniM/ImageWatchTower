import hashlib
from pathlib import Path

import pytest

from imgwatch.config import (
    Settings,
    assert_not_frozen,
    default_db_dir,
    frozen_settings,
    load_settings,
    load_watchlist,
)
from imgwatch.proc import InvalidInput, ToolNotFound


def test_normal_db_dir_is_allowed(tmp_path: Path) -> None:
    assert_not_frozen(tmp_path / "grype-db")


@pytest.mark.parametrize("sub", [".frozen-db", ".frozen-db/6", "repo/.frozen-db"])
def test_frozen_db_dir_is_refused(tmp_path: Path, sub: str) -> None:
    with pytest.raises(InvalidInput, match="frozen demo DB"):
        assert_not_frozen(tmp_path / sub)


def test_dir_with_frozen_marker_is_refused(tmp_path: Path) -> None:
    (tmp_path / "FROZEN.txt").write_text("x")
    with pytest.raises(InvalidInput):
        assert_not_frozen(tmp_path / "6")


def test_symlink_to_frozen_db_is_refused(tmp_path: Path) -> None:
    frozen = tmp_path / ".frozen-db"
    frozen.mkdir()
    link = tmp_path / "innocent"
    link.symlink_to(frozen)
    with pytest.raises(InvalidInput):
        assert_not_frozen(link)


def test_default_db_dir() -> None:
    assert default_db_dir({"XDG_CACHE_HOME": "/c"}) == Path("/c/imgwatch/grype-db")
    assert default_db_dir({"IMGWATCH_GRYPE_DB_DIR": "/x"}) == Path("/x")


def test_load_settings_refuses_frozen_db(tmp_path: Path) -> None:
    env = {
        "IMGWATCH_GRYPE_DB_DIR": str(tmp_path / ".frozen-db"),
        "IMGWATCH_SYFT": "/bin/true",
        "IMGWATCH_GRYPE": "/bin/true",
    }
    with pytest.raises(InvalidInput):
        load_settings(env)


def test_load_settings_reports_missing_tool(tmp_path: Path) -> None:
    env = {"IMGWATCH_GRYPE_DB_DIR": str(tmp_path), "PATH": str(tmp_path)}
    with pytest.raises(ToolNotFound, match="syft not found"):
        load_settings(env)


def test_demo_watchlist_loads() -> None:
    items = load_watchlist(Path(__file__).parents[2] / "demo" / "watchlist.yaml")
    assert [i.image.split("@")[0] for i in items] == [
        "nginx:1.21.6",
        "redis:6.2.6",
        "python:3.9.10-slim",
    ]
    assert all("@sha256:" in i.image and i.platform == "linux/amd64" for i in items)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "images: nginx",
        "- nginx",
        "images: [nginx]",
        "images:\n  - image: dir:/etc\n",
        "images:\n  - image: nginx\n    platform: amd64\n",
        "images:\n  - image: nginx\n    extra: 1\n",
        "images:\n  - image: nginx\n  - image: nginx\n",
        "images: []\nother: 1\n",
        "images:\n  - image: !!python/object/apply:os.system ['id']\n",
    ],
)
def test_bad_watchlists_are_rejected(tmp_path: Path, text: str) -> None:
    p = tmp_path / "w.yaml"
    p.write_text(text)
    with pytest.raises(InvalidInput):
        load_watchlist(p)


def _settings(tmp_path: Path, grype: Path) -> Settings:
    return Settings(syft="/x/syft", grype=str(grype), grype_db_dir=tmp_path / "db")


def test_frozen_settings_checks_the_grype_binary(tmp_path: Path) -> None:
    grype = tmp_path / "grype"
    grype.write_bytes(b"pretend grype binary")
    frozen = tmp_path / "frozen"
    frozen.mkdir()
    digest = hashlib.sha256(b"pretend grype binary").hexdigest()
    (frozen / "FROZEN.txt").write_text(
        f"grype_binary_sha256: {digest}\nBuilt:     2026-12-24T06:22:58Z\n"
    )
    s = frozen_settings(_settings(tmp_path, grype), frozen)
    assert s.frozen and s.db_source == "frozen-demo"
    assert s.grype_db_dir == frozen
    assert s.frozen_built == "2026-12-24T06:22:58Z"

    grype.write_bytes(b"a different grype")
    with pytest.raises(InvalidInput, match="different Grype binary"):
        frozen_settings(_settings(tmp_path, grype), frozen)


def test_frozen_settings_needs_marker(tmp_path: Path) -> None:
    grype = tmp_path / "grype"
    grype.write_bytes(b"x")
    with pytest.raises(InvalidInput, match="not a frozen DB"):
        frozen_settings(_settings(tmp_path, grype), tmp_path)


def test_insecure_registries() -> None:
    from imgwatch.config import insecure_registries

    assert insecure_registries({}) == frozenset()
    env = {"IMGWATCH_INSECURE_REGISTRIES": "localhost:5001, kind-registry:5000,"}
    assert insecure_registries(env) == {"localhost:5001", "kind-registry:5000"}
    with pytest.raises(InvalidInput):
        insecure_registries({"IMGWATCH_INSECURE_REGISTRIES": "http://evil/"})
