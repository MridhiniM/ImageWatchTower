"""Database tables (SPEC section 6). Workloads arrive with discovery in M4."""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    false,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Stable constraint names, so Alembic migrations are predictable.
NAMING = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

EVENT_TYPES = (
    "BASELINE",
    "NEW",
    "RESOLVED",
    "FIX_AVAILABLE",
    "SEVERITY_CHANGED",
    "KEV_ADDED",
)
CAUSES = ("database_changed", "scanner_changed")
RUN_STATUSES = ("running", "succeeded", "failed", "abandoned")
SCAN_STATUSES = ("succeeded", "failed")
DB_SOURCES = ("live", "frozen-demo")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _now() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)
    type_annotation_map = {dict[str, Any]: JSONB, list[str]: JSONB}


class Image(Base):
    __tablename__ = "images"
    __table_args__ = (UniqueConstraint("repository", "digest", "platform"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    repository: Mapped[str] = mapped_column(String(512))
    digest: Mapped[str] = mapped_column(String(100))  # platform manifest digest
    platform: Mapped[str] = mapped_column(String(50))
    first_seen: Mapped[datetime] = _now()
    last_seen: Mapped[datetime] = _now()


class ImageDigest(Base):
    """Index and manifest digests for lookup (SPEC 5.2). Identity stays on images."""

    __tablename__ = "image_digests"
    __table_args__ = (
        UniqueConstraint("image_id", "digest"),
        CheckConstraint(_in("kind", ("index", "manifest")), name="kind"),
        Index(None, "digest"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    image_id: Mapped[int] = mapped_column(ForeignKey("images.id", ondelete="CASCADE"))
    repository: Mapped[str] = mapped_column(String(512))
    digest: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(10))
    first_seen: Mapped[datetime] = _now()


class Sbom(Base):
    __tablename__ = "sboms"
    __table_args__ = (UniqueConstraint("image_id", "syft_version"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    image_id: Mapped[int] = mapped_column(ForeignKey("images.id", ondelete="CASCADE"))
    syft_version: Mapped[str] = mapped_column(String(50))
    package_count: Mapped[int] = mapped_column(Integer)
    document: Mapped[dict[str, Any]]
    created_at: Mapped[datetime] = _now()


class Run(Base):
    __tablename__ = "runs"
    __table_args__ = (CheckConstraint(_in("status", RUN_STATUSES), name="status"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    started_at: Mapped[datetime] = _now()
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), server_default="running")
    images_total: Mapped[int] = mapped_column(Integer, server_default="0")
    images_failed: Mapped[int] = mapped_column(Integer, server_default="0")
    exit_code: Mapped[int | None] = mapped_column(Integer)


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(_in("status", SCAN_STATUSES), name="status"),
        CheckConstraint(_in("db_source", DB_SOURCES), name="db_source"),
        Index(None, "image_id", "status"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"))
    target: Mapped[str] = mapped_column(String(600))  # the reference as asked (untrusted)
    platform: Mapped[str] = mapped_column(String(50))
    image_id: Mapped[int | None] = mapped_column(ForeignKey("images.id", ondelete="CASCADE"))
    sbom_id: Mapped[int | None] = mapped_column(ForeignKey("sboms.id", ondelete="SET NULL"))
    sbom_reused: Mapped[bool] = mapped_column(Boolean, server_default=false())
    syft_version: Mapped[str | None] = mapped_column(String(50))
    grype_version: Mapped[str | None] = mapped_column(String(50))
    db_built_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    db_source: Mapped[str] = mapped_column(String(20), server_default="live")
    status: Mapped[str] = mapped_column(String(20))
    error: Mapped[str | None] = mapped_column(Text)
    simulated: Mapped[bool] = mapped_column(Boolean, server_default=false())
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime] = _now()


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint(
            "image_id",
            "vuln_id",
            "package_name",
            "package_version",
            "package_type",
            name="uq_findings_identity",  # the generated name is over Postgres' 63 chars
        ),
        Index(None, "image_id", "resolved_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    image_id: Mapped[int] = mapped_column(ForeignKey("images.id", ondelete="CASCADE"))
    vuln_id: Mapped[str] = mapped_column(String(100))
    package_name: Mapped[str] = mapped_column(Text)  # no length limit: real versions vary
    package_version: Mapped[str] = mapped_column(Text)  # no length limit: real versions vary
    package_type: Mapped[str] = mapped_column(String(50))
    severity: Mapped[str] = mapped_column(String(20))
    fix_state: Mapped[str] = mapped_column(String(20))
    fix_versions: Mapped[list[str]]
    epss: Mapped[float | None] = mapped_column(Float)
    known_exploited: Mapped[bool] = mapped_column(Boolean)
    risk: Mapped[float] = mapped_column(Float)
    first_scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    last_scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        CheckConstraint(_in("type", EVENT_TYPES), name="type"),
        CheckConstraint(f"cause IS NULL OR {_in('cause', CAUSES)}", name="cause"),
        Index(None, "notified_at"),
        Index(None, "image_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    image_id: Mapped[int] = mapped_column(ForeignKey("images.id", ondelete="CASCADE"))
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(20))
    cause: Mapped[str | None] = mapped_column(String(20))  # null for BASELINE
    old_value: Mapped[dict[str, Any] | None]
    new_value: Mapped[dict[str, Any] | None]
    alert: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = _now()
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
