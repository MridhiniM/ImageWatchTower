"""Persistence in Postgres: runs, images, SBOMs, scans, findings, events, alert delivery."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime

import psycopg
from psycopg import sql as pgsql
from sqlalchemy import create_engine, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from imgwatch.compare import Comparison, Identity, compare
from imgwatch.config import Settings
from imgwatch.models import Event, FindingRow, Image, ImageDigest, Run, Scan
from imgwatch.models import Sbom as SbomRow
from imgwatch.notify import AlertItem, Notifier
from imgwatch.proc import InvalidInput, ScanFailed, StateDatabaseError, printable
from imgwatch.sbom import Reference, Sbom
from imgwatch.scanner import Finding, ScanResult, Severity

DEMO_DATABASE = "imgwatch_demo"
SessionFactory = sessionmaker[Session]


def now() -> datetime:
    return datetime.now(UTC)


def make_sessionmaker(url: str) -> SessionFactory:
    engine = create_engine(url, pool_pre_ping=True, connect_args={"connect_timeout": 5})
    return sessionmaker(engine, expire_on_commit=False)


# SQLSTATEs that mean "Postgres is not there": connection exceptions (class 08) and
# shutdown / starting up. Other OperationalErrors, such as program limits (class 54,
# "index row size exceeds maximum"), are about one statement, not the server.
_UNAVAILABLE_PREFIXES = ("08",)
_UNAVAILABLE_STATES = frozenset({"57P01", "57P02", "57P03"})


def postgres_unavailable(e: DBAPIError) -> bool:
    if e.connection_invalidated:
        return True  # SQLAlchemy saw a disconnect
    sqlstate = getattr(e.orig, "sqlstate", None)
    if sqlstate is None:
        # No server answer at all (refused, timeout, DNS). Only for OperationalError:
        # other client-side errors without a state are bugs, not outages.
        return isinstance(e, OperationalError)
    return sqlstate.startswith(_UNAVAILABLE_PREFIXES) or sqlstate in _UNAVAILABLE_STATES


@contextmanager
def state_db_errors() -> Iterator[None]:
    """Only real connection loss or shutdown becomes exit code 5."""
    try:
        yield
    except DBAPIError as e:
        if postgres_unavailable(e):
            detail = printable(str(e.orig).strip().splitlines()[0][:300]) if e.orig else ""
            raise StateDatabaseError("the state database (Postgres) is unavailable", detail) from e
        raise


def current_database(sf: SessionFactory) -> str:
    with state_db_errors(), sf() as s:
        return str(s.execute(text("SELECT current_database()")).scalar_one())


# ---- runs -------------------------------------------------------------------


def start_run(sf: SessionFactory) -> int:
    with state_db_errors(), sf.begin() as s:
        # A run still "running" now was killed (crash, Postgres outage, OOM).
        s.execute(
            update(Run)
            .where(Run.status == "running")
            .values(status="abandoned", finished_at=func.now())
        )
        run = Run(status="running")
        s.add(run)
        s.flush()
        return run.id


def finish_run(sf: SessionFactory, run_id: int, total: int, failed: int, exit_code: int) -> None:
    with state_db_errors(), sf.begin() as s:
        s.execute(
            update(Run)
            .where(Run.id == run_id)
            .values(
                status="succeeded" if exit_code == 0 else "failed",
                finished_at=func.now(),
                images_total=total,
                images_failed=failed,
                exit_code=exit_code,
            )
        )


# ---- images and SBOMs -----------------------------------------------------------


@dataclass(frozen=True)
class Reusable:
    image_id: int
    sbom_id: int
    document: dict[str, object]


def find_reusable_sbom(
    sf: SessionFactory, ref: Reference, platform: str, syft_version: str
) -> Reusable | None:
    """An SBOM is made once per digest + platform + Syft version (SPEC 5.1)."""
    if ref.digest is None:
        return None  # a tag can move; only a digest says which image this is
    with state_db_errors(), sf() as s:
        row = s.execute(
            select(Image.id, SbomRow.id, SbomRow.document)
            .join(ImageDigest, ImageDigest.image_id == Image.id)
            .join(SbomRow, SbomRow.image_id == Image.id)
            .where(
                ImageDigest.digest == ref.digest,
                ImageDigest.repository == ref.repository,
                Image.platform == platform,
                SbomRow.syft_version == syft_version,
            )
        ).first()
    return Reusable(row[0], row[1], row[2]) if row else None


def _upsert_image(s: Session, sbom: Sbom) -> Image:
    image = s.scalars(
        select(Image).where(
            Image.repository == sbom.repository,
            Image.digest == sbom.manifest_digest,
            Image.platform == sbom.platform,
        )
    ).first()
    if image is None:
        image = Image(
            repository=sbom.repository, digest=sbom.manifest_digest, platform=sbom.platform
        )
        s.add(image)
        s.flush()
    else:
        image.last_seen = now()
    digests = [(sbom.repository, sbom.manifest_digest, "manifest")]
    digests += [(repo, d, "index") for repo, d in sbom.index_digests if d != sbom.manifest_digest]
    for repo, digest, kind in digests:
        s.execute(
            insert(ImageDigest)
            .values(image_id=image.id, repository=repo, digest=digest, kind=kind)
            .on_conflict_do_nothing(index_elements=["image_id", "digest"])
        )
    return image


def _sbom_row(s: Session, image_id: int, sbom: Sbom) -> int:
    existing = s.scalars(
        select(SbomRow.id).where(
            SbomRow.image_id == image_id, SbomRow.syft_version == sbom.syft_version
        )
    ).first()
    if existing is not None:
        return existing
    row = SbomRow(
        image_id=image_id,
        syft_version=sbom.syft_version,
        package_count=sbom.package_count,
        document=sbom.document,
    )
    s.add(row)
    s.flush()
    return row.id


# ---- scans ------------------------------------------------------------------------


def _to_finding(r: FindingRow) -> Finding:
    return Finding(
        vuln_id=r.vuln_id,
        package_name=r.package_name,
        package_version=r.package_version,
        package_type=r.package_type,
        severity=Severity(r.severity),
        fix_state=r.fix_state,
        fix_versions=tuple(r.fix_versions),
        known_exploited=r.known_exploited,
        epss=r.epss,
        risk=r.risk,
    )


def _apply(row: FindingRow, f: Finding, scan_id: int) -> None:
    row.severity = f.severity.value
    row.fix_state = f.fix_state
    row.fix_versions = list(f.fix_versions)
    row.epss = f.epss
    row.known_exploited = f.known_exploited
    row.risk = f.risk
    row.last_scan_id = scan_id
    row.resolved_at = None


@dataclass(frozen=True)
class Saved:
    scan_id: int
    image_id: int
    baseline: bool
    findings_open: int
    event_counts: dict[str, int]
    alerts: int
    cause: str | None


def save_scan(
    sf: SessionFactory,
    *,
    run_id: int,
    target: str,
    platform: str,
    sbom: Sbom,
    sbom_reused: bool,
    result: ScanResult,
    settings: Settings,
    started_at: datetime,
) -> Saved:
    """Compare and save one image. One transaction: all of it is written, or none."""
    with state_db_errors(), sf.begin() as s:
        image = _upsert_image(s, sbom)
        prev = s.scalars(
            select(Scan)
            .where(Scan.image_id == image.id, Scan.status == "succeeded")
            .order_by(Scan.id.desc())
            .limit(1)
        ).first()
        if settings.frozen and prev is not None and prev.db_source == "live":
            raise ScanFailed(
                f"refusing a frozen-DB scan of {target}: it already has a live scan, so the "
                "timeline would run backwards (run make demo-reset)"
            )

        rows = {
            (r.vuln_id, r.package_name, r.package_version, r.package_type): r
            for r in s.scalars(select(FindingRow).where(FindingRow.image_id == image.id))
        }
        previous: dict[Identity, Finding] | None = None
        if prev is not None:
            previous = {i: _to_finding(r) for i, r in rows.items() if r.resolved_at is None}
        cmp: Comparison = compare(previous, result.findings)

        cause: str | None = None
        if prev is not None:
            changed = prev.grype_version != result.grype_version or (
                prev.syft_version != sbom.syft_version
            )
            cause = "scanner_changed" if changed else "database_changed"

        scan = Scan(
            run_id=run_id,
            target=target,
            platform=platform,
            image_id=image.id,
            sbom_id=_sbom_row(s, image.id, sbom),
            sbom_reused=sbom_reused,
            syft_version=sbom.syft_version,
            grype_version=result.grype_version,
            db_built_at=result.db_built_at,
            db_source=settings.db_source,
            status="succeeded",
            started_at=started_at,
        )
        s.add(scan)
        s.flush()

        for ident, f in cmp.open_findings.items():
            row = rows.get(ident)
            if row is None:
                row = FindingRow(
                    image_id=image.id,
                    vuln_id=f.vuln_id,
                    package_name=f.package_name,
                    package_version=f.package_version,
                    package_type=f.package_type,
                    first_scan_id=scan.id,
                )
                rows[ident] = row
                s.add(row)
            _apply(row, f, scan.id)
        resolved_at = now()
        for ident in cmp.resolved:
            rows[ident].resolved_at = resolved_at
        s.flush()

        counts: dict[str, int] = {}
        alerts = 0
        for e in cmp.events:
            s.add(
                Event(
                    scan_id=scan.id,
                    image_id=image.id,
                    finding_id=rows[e.identity].id if e.identity else None,
                    type=e.type,
                    cause=None if e.type == "BASELINE" else cause,
                    old_value=e.old_value,
                    new_value=e.new_value,
                    alert=e.alert,
                )
            )
            counts[e.type] = counts.get(e.type, 0) + 1
            alerts += e.alert
        s.flush()
        return Saved(scan.id, image.id, cmp.baseline, len(cmp.open_findings), counts, alerts, cause)


def save_failed_scan(
    sf: SessionFactory,
    *,
    run_id: int,
    target: str,
    platform: str,
    error: str,
    settings: Settings,
    started_at: datetime,
    image_id: int | None = None,
) -> None:
    """Record the failure. Never touches findings (SPEC 5.5)."""
    with state_db_errors(), sf.begin() as s:
        s.add(
            Scan(
                run_id=run_id,
                target=target,
                platform=platform,
                image_id=image_id,
                db_source=settings.db_source,
                status="failed",
                error=printable(error)[:2000],
                started_at=started_at,
            )
        )


# ---- alerts -------------------------------------------------------------------------


def send_alerts(
    sf: SessionFactory, notifier: Notifier, build: Callable[[list[AlertItem]], str]
) -> int:
    """Claim unsent alert events, send one grouped message, mark them sent after success.

    The claim (FOR UPDATE SKIP LOCKED) and the mark happen in one transaction, so an
    overlapping run cannot send the same events, and a failed send leaves them unsent.
    """
    with state_db_errors(), sf.begin() as s:
        rows = s.execute(
            select(Event, Image, FindingRow, Scan.db_source)
            .join(Image, Event.image_id == Image.id)
            .join(Scan, Event.scan_id == Scan.id)
            .outerjoin(FindingRow, Event.finding_id == FindingRow.id)
            .where(Event.alert.is_(True), Event.notified_at.is_(None))
            .order_by(Event.id)
            .with_for_update(of=Event, skip_locked=True)
        ).all()
        if not rows:
            return 0
        items = [
            AlertItem(
                event_type=ev.type,
                cause=ev.cause,
                repository=img.repository,
                digest=img.digest,
                platform=img.platform,
                db_source=db_source,
                finding_id=ev.finding_id,
                severity=f.severity if f else "",
                vuln_id=f.vuln_id if f else "",
                package_name=f.package_name if f else "",
                package_version=f.package_version if f else "",
                fix_versions=tuple(f.fix_versions) if f else (),
                known_exploited=f.known_exploited if f else False,
                old_value=ev.old_value,
                new_value=ev.new_value,
            )
            for ev, img, f, db_source in rows
        ]
        notifier.send(build(items))  # raises AlertFailed -> rollback -> still unsent
        ids = [ev.id for ev, *_ in rows]
        s.execute(update(Event).where(Event.id.in_(ids)).values(notified_at=func.now()))
        return len(ids)


# ---- read side: imgwatch diff / db-status -------------------------------------------


@dataclass(frozen=True)
class ScanInfo:
    id: int
    finished_at: datetime
    db_source: str
    db_built_at: datetime | None
    grype_version: str | None
    syft_version: str | None
    sbom_reused: bool


@dataclass(frozen=True)
class EventLine:
    scan_id: int
    type: str
    cause: str | None
    severity: str
    vuln_id: str
    package: str
    old_value: dict[str, object] | None
    new_value: dict[str, object] | None
    alert: bool
    notified: bool


@dataclass(frozen=True)
class ImageHistory:
    repository: str
    digest: str
    platform: str
    scans: list[ScanInfo]  # newest first, successful only
    events: list[EventLine]


def image_history(
    sf: SessionFactory, ref: Reference, platform: str, all_events: bool
) -> ImageHistory | None:
    with state_db_errors(), sf() as s:
        q = select(Image).where(Image.repository == ref.repository, Image.platform == platform)
        if ref.digest:
            q = q.join(ImageDigest, ImageDigest.image_id == Image.id).where(
                ImageDigest.digest == ref.digest
            )
        image = s.scalars(q.order_by(Image.last_seen.desc()).limit(1)).first()
        if image is None:
            return None
        scans = [
            ScanInfo(
                id=sc.id,
                finished_at=sc.finished_at,
                db_source=sc.db_source,
                db_built_at=sc.db_built_at,
                grype_version=sc.grype_version,
                syft_version=sc.syft_version,
                sbom_reused=sc.sbom_reused,
            )
            for sc in s.scalars(
                select(Scan)
                .where(Scan.image_id == image.id, Scan.status == "succeeded")
                .order_by(Scan.id.desc())
            )
        ]
        eq = (
            select(Event, FindingRow)
            .outerjoin(FindingRow, Event.finding_id == FindingRow.id)
            .where(Event.image_id == image.id)
        )
        if not all_events and scans:
            eq = eq.where(Event.scan_id == scans[0].id)
        events = [
            EventLine(
                scan_id=ev.scan_id,
                type=ev.type,
                cause=ev.cause,
                severity=f.severity if f else "",
                vuln_id=f.vuln_id if f else "",
                package=f"{f.package_name} {f.package_version}" if f else "",
                old_value=ev.old_value,
                new_value=ev.new_value,
                alert=ev.alert,
                notified=ev.notified_at is not None,
            )
            for ev, f in s.execute(eq.order_by(Event.id))
        ]
        return ImageHistory(image.repository, image.digest, image.platform, scans, events)


@dataclass(frozen=True)
class Status:
    last_run: Run | None
    last_success: datetime | None
    live_db_built_at: datetime | None
    open_findings: int
    unsent_alerts: int


def status(sf: SessionFactory) -> Status:
    with state_db_errors(), sf() as s:
        last_run = s.scalars(select(Run).order_by(Run.id.desc()).limit(1)).first()
        last_success = s.scalar(
            select(func.max(Scan.finished_at)).where(Scan.status == "succeeded")
        )
        built = s.scalar(
            select(func.max(Scan.db_built_at)).where(
                Scan.status == "succeeded", Scan.db_source == "live"
            )
        )
        open_findings = s.scalar(
            select(func.count()).select_from(FindingRow).where(FindingRow.resolved_at.is_(None))
        )
        unsent = s.scalar(
            select(func.count())
            .select_from(Event)
            .where(Event.alert.is_(True), Event.notified_at.is_(None))
        )
        return Status(last_run, last_success, built, open_findings or 0, unsent or 0)


# ---- the API's read-only login (imgwatch db-init) ---------------------------------

READER_ROLE = "imgwatch_reader"  # created by migration 489694071df4
API_USER = "imgwatch_api"


def ensure_api_user(owner_url: str, password: str) -> None:
    """Create or update the API's login user as a member of the read-only role.

    Safe to repeat: roles are shared by every database on the server.
    """
    if len(password) < 16:
        raise InvalidInput("IMGWATCH_API_DB_PASSWORD must be at least 16 characters")
    engine = create_engine(owner_url, connect_args={"connect_timeout": 5})
    try:
        with state_db_errors(), engine.begin() as c:
            if not c.execute(
                text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": READER_ROLE}
            ).first():
                raise InvalidInput(f"role {READER_ROLE} does not exist yet: run migrations first")
            c.exec_driver_sql(
                f"""
                DO $$
                BEGIN
                    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{API_USER}') THEN
                        CREATE ROLE {API_USER} LOGIN;
                    END IF;
                EXCEPTION WHEN duplicate_object THEN
                    NULL;
                END
                $$;
                """
            )
            raw = c.connection.dbapi_connection
            if not isinstance(raw, psycopg.Connection):
                raise TypeError("expected a psycopg connection")
            alter = pgsql.SQL(
                "ALTER ROLE {} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD {}"
            ).format(pgsql.Identifier(API_USER), pgsql.Literal(password))
            c.exec_driver_sql(alter.as_string(raw))
            c.exec_driver_sql(f"GRANT {READER_ROLE} TO {API_USER}")
            # Belt and braces: even a missed grant cannot make the API write.
            c.exec_driver_sql(f"ALTER ROLE {API_USER} SET default_transaction_read_only = on")
    finally:
        engine.dispose()
