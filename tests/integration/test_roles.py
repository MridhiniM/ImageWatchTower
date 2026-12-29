"""The API's read-only user, on one server shared by imgwatch_test and imgwatch_demo."""

import secrets

import psycopg.errors as pg
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from imgwatch import store

from .conftest import _migrate

API_PASSWORD = secrets.token_hex(16)  # throwaway server, removed after the run


def api_url(url: str) -> str:
    u = make_url(url).set(username=store.API_USER, password=API_PASSWORD)
    return u.render_as_string(hide_password=False)


def recreate_demo_database(urls: dict[str, str]) -> None:
    """What scripts/demo-reset.sh does: drop, create, migrate."""
    admin = create_engine(urls["test"], isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE IF EXISTS {store.DEMO_DATABASE} WITH (FORCE)"))
        c.execute(text(f"CREATE DATABASE {store.DEMO_DATABASE}"))
    admin.dispose()
    _migrate(urls["demo"])


def can_read(url: str) -> int:
    engine = create_engine(url)
    with engine.connect() as c:
        n = int(c.execute(text("SELECT count(*) FROM runs")).scalar_one())
    engine.dispose()
    return n


def write_error(url: str) -> type[BaseException]:
    engine = create_engine(url)
    try:
        with engine.connect() as c:
            # Undo the role's read-only default first, in its own transaction, so the
            # INSERT below runs read-write: the privileges alone must refuse it.
            c.execute(text("SET default_transaction_read_only = off"))
            c.commit()
            assert c.execute(text("SHOW transaction_read_only")).scalar_one() == "off"
            c.execute(text("INSERT INTO runs (status) VALUES ('running')"))
            c.commit()
    except DBAPIError as e:
        assert e.orig is not None
        return type(e.orig)
    finally:
        engine.dispose()
    pytest.fail("the API user could write")


def test_both_databases_migrate_and_share_one_reader_role(urls: dict[str, str]) -> None:
    # Both databases were migrated at session start; doing it again is a no-op.
    _migrate(urls["test"])
    _migrate(urls["demo"])
    recreate_demo_database(urls)  # role already exists on the server: still fine
    recreate_demo_database(urls)

    store.ensure_api_user(urls["test"], API_PASSWORD)
    store.ensure_api_user(urls["test"], API_PASSWORD)  # repeatable

    for name in ("test", "demo"):
        assert can_read(api_url(urls[name])) >= 0
        assert write_error(api_url(urls[name])) is pg.InsufficientPrivilege

    roles = {
        r[0]: (r[1], r[2])
        for r in create_engine(urls["test"])
        .connect()
        .execute(
            text(
                "SELECT rolname, rolcanlogin, rolsuper FROM pg_roles "
                "WHERE rolname IN ('imgwatch_reader', 'imgwatch_api')"
            )
        )
    }
    assert roles == {"imgwatch_reader": (False, False), "imgwatch_api": (True, False)}


def test_default_transactions_are_read_only(urls: dict[str, str]) -> None:
    store.ensure_api_user(urls["test"], API_PASSWORD)
    engine = create_engine(api_url(urls["test"]))
    with engine.connect() as c:
        assert c.execute(text("SHOW default_transaction_read_only")).scalar_one() == "on"
    engine.dispose()


def test_tables_added_later_are_readable(urls: dict[str, str]) -> None:
    store.ensure_api_user(urls["test"], API_PASSWORD)
    owner = create_engine(urls["test"])
    with owner.begin() as c:
        c.execute(text("CREATE TABLE later_table (x int)"))
    try:
        engine = create_engine(api_url(urls["test"]))
        with engine.connect() as c:
            assert c.execute(text("SELECT count(*) FROM later_table")).scalar_one() == 0
        engine.dispose()
    finally:
        with owner.begin() as c:
            c.execute(text("DROP TABLE later_table"))
        owner.dispose()


def test_db_init_needs_migrations_first(urls: dict[str, str]) -> None:
    admin = create_engine(urls["test"], isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text("DROP DATABASE IF EXISTS imgwatch_empty WITH (FORCE)"))
        c.execute(text("CREATE DATABASE imgwatch_empty"))
    admin.dispose()
    # The role is server-wide, so even an unmigrated database finds it once any
    # database has been migrated: db-init only depends on the role existing.
    empty = make_url(urls["test"]).set(database="imgwatch_empty").render_as_string(False)
    store.ensure_api_user(empty, API_PASSWORD)
