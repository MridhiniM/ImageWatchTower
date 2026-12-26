"""Integration tests: real Postgres (scripts/test-integration.sh), fake tools, real fixtures."""

import os
import shutil
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from imgwatch import scanner, store
from imgwatch.config import Settings, load_watchlist
from imgwatch.proc import AlertFailed

from ..unit.conftest import FIXTURE_NOW
from .fakes import FakeTools

ROOT = Path(__file__).resolve().parents[2]
TABLES = "events, findings, scans, sboms, image_digests, images, runs"


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.fail(f"{name} is not set: run `make test-integration`, not pytest directly")
    return value


def _migrate(url: str) -> None:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.attributes["url"] = url
    command.upgrade(cfg, "head")


@pytest.fixture(scope="session")
def urls() -> dict[str, str]:
    test_url = _require("IMGWATCH_TEST_DATABASE_URL")
    demo_url = make_url(test_url).set(database=store.DEMO_DATABASE).render_as_string(False)
    admin = create_engine(test_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        exists = c.execute(
            text("SELECT 1 FROM pg_database WHERE datname = :d"), {"d": store.DEMO_DATABASE}
        ).first()
        if not exists:
            c.execute(text(f"CREATE DATABASE {store.DEMO_DATABASE}"))
    admin.dispose()
    for url in (test_url, demo_url):
        _migrate(url)
    return {"test": test_url, "demo": demo_url}


def _truncate(url: str) -> None:
    engine = create_engine(url)
    with engine.begin() as c:
        c.execute(text(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE"))
    engine.dispose()


@pytest.fixture
def sf(urls: dict[str, str]) -> store.SessionFactory:
    _truncate(urls["test"])
    return store.make_sessionmaker(urls["test"])


@pytest.fixture
def demo_sf(urls: dict[str, str]) -> store.SessionFactory:
    _truncate(urls["demo"])
    return store.make_sessionmaker(urls["demo"])


@pytest.fixture
def items() -> list[Any]:
    return load_watchlist(ROOT / "demo" / "watchlist.yaml")


@pytest.fixture
def tools(tmp_path: Path, items: list[Any], monkeypatch: pytest.MonkeyPatch) -> FakeTools:
    monkeypatch.setattr(scanner, "utcnow", lambda: FIXTURE_NOW)
    refs = dict(zip(("nginx", "redis", "python"), (i.image for i in items), strict=True))
    return FakeTools(tmp_path, refs)


@pytest.fixture
def settings(tools: FakeTools, tmp_path: Path) -> Settings:
    return Settings(
        syft=str(tools.syft),
        grype=str(tools.grype),
        grype_db_dir=tmp_path / "grype-db",
        scan_timeout_s=20,
    )


class Recorder:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def send(self, text: str) -> None:
        self.messages.append(text)


class Failing:
    def send(self, text: str) -> None:
        raise AlertFailed("webhook answered HTTP 500; alerts kept for retry")


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


# ---- Postgres kill / restart -------------------------------------------------------


def _container() -> str:
    return _require("IMGWATCH_TEST_PG_CONTAINER")


def _docker(*args: str) -> None:
    docker = shutil.which("docker")
    if not docker:
        pytest.fail("docker not found on PATH")
    # Fixed arguments plus a container name from the test runner script.
    subprocess.run([docker, *args], check=True, capture_output=True, timeout=30)  # noqa: S603


def kill_postgres() -> None:
    _docker("kill", _container())


def start_postgres(url: str) -> None:
    _docker("start", _container())
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            engine = create_engine(url)
            with engine.connect() as c:
                c.execute(text("SELECT 1"))
            engine.dispose()
            return
        except Exception:  # noqa: BLE001 -- still starting
            time.sleep(0.5)
    pytest.fail("Postgres did not come back within 60 seconds")


@pytest.fixture
def postgres_restarter(urls: dict[str, str]) -> Iterator[Any]:
    """Makes sure Postgres is running again after a test that kills it."""
    yield lambda: start_postgres(urls["test"])
    start_postgres(urls["test"])


def rows(url: str, sql: str, **params: Any) -> list[Any]:
    engine = create_engine(url)
    with engine.connect() as c:
        result = list(c.execute(text(sql), params))
    engine.dispose()
    return result


def count(url: str, sql: str, **params: Any) -> int:
    return int(rows(url, sql, **params)[0][0])
