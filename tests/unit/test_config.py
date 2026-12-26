from pathlib import Path

import pytest

from imgwatch.config import assert_not_frozen, default_db_dir, load_settings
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
