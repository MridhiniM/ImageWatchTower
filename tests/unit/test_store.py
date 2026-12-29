import psycopg
import psycopg.errors as pg
import pytest
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError

from imgwatch.store import postgres_unavailable


@pytest.mark.parametrize(
    ("wrapper", "orig", "expected"),
    [
        (OperationalError, pg.AdminShutdown("terminating connection"), True),  # 57P01
        (OperationalError, pg.CrashShutdown("crash"), True),  # 57P02
        (OperationalError, pg.CannotConnectNow("starting up"), True),  # 57P03
        (OperationalError, pg.ConnectionFailure("lost"), True),  # 08006
        (OperationalError, psycopg.OperationalError("connection refused"), True),  # no state
        (OperationalError, pg.ProgramLimitExceeded("index row size exceeds"), False),  # 54000
        (OperationalError, pg.QueryCanceled("statement timeout"), False),  # 57014
        (DBAPIError, pg.StringDataRightTruncation("value too long"), False),  # 22001
        (InterfaceError, psycopg.InterfaceError("bad call"), False),  # client bug, no state
    ],
)
def test_postgres_unavailable(wrapper: type[DBAPIError], orig: Exception, expected: bool) -> None:
    e = wrapper("SELECT 1", {}, orig)
    assert postgres_unavailable(e) is expected


def test_invalidated_connection_is_unavailable() -> None:
    e = DBAPIError("SELECT 1", {}, psycopg.InterfaceError("closed"), connection_invalidated=True)
    assert postgres_unavailable(e)
