"""read-only role for the api

Postgres roles belong to the whole server, not one database. imgwatch and
imgwatch_demo share a server, so creating the role must be safe to repeat, and
dropping it must never happen here (the other database may still use it).

Revision ID: 489694071df4
Revises: f9666cce262d
Create Date: 2026-12-28 15:18:17.432360

"""

from collections.abc import Sequence

from alembic import op

revision: str = "489694071df4"
down_revision: str | Sequence[str] | None = "f9666cce262d"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# imgwatch_reader: NOLOGIN group role; the API logs in as a member of it.
# Written out literally below (no string formatting in SQL).


def upgrade() -> None:
    op.execute("""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'imgwatch_reader') THEN
                CREATE ROLE imgwatch_reader NOLOGIN;
            END IF;
        EXCEPTION WHEN duplicate_object THEN
            NULL;  -- another database's migration created it at the same moment
        END
        $$;
        """)
    op.execute(
        "DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO imgwatch_reader', "
        "current_database()); END $$;"
    )
    op.execute("GRANT USAGE ON SCHEMA public TO imgwatch_reader")
    op.execute("GRANT SELECT ON ALL TABLES IN SCHEMA public TO imgwatch_reader")
    # Tables created later by the migration owner are readable too.
    op.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO imgwatch_reader"
    )


def downgrade() -> None:
    op.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE SELECT ON TABLES FROM imgwatch_reader"
    )
    op.execute("REVOKE SELECT ON ALL TABLES IN SCHEMA public FROM imgwatch_reader")
    op.execute("REVOKE USAGE ON SCHEMA public FROM imgwatch_reader")
    op.execute(
        "DO $$ BEGIN EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM imgwatch_reader', "
        "current_database()); END $$;"
    )
    # The role itself is left in place: other databases on this server may use it.
