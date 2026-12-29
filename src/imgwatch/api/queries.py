"""Read-only queries behind the dashboard and the JSON API."""

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from imgwatch.models import Event, FindingRow, Image, ImageDigest, Run, Scan
from imgwatch.models import Sbom as SbomRow
from imgwatch.notify import SEVERITY_ORDER
from imgwatch.proc import printable
from imgwatch.sbom import parse_reference
from imgwatch.store import now

STALE_AFTER = timedelta(hours=26)  # SPEC 5.5
WINDOWS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
EVENT_RANK = {"KEV_ADDED": 0, "NEW": 1, "FIX_AVAILABLE": 2, "SEVERITY_CHANGED": 3, "RESOLVED": 4}


def short_repository(repository: str) -> str:
    """docker.io/library/nginx -> nginx; docker.io/bitnami/redis -> bitnami/redis."""
    for prefix in ("docker.io/library/", "docker.io/"):
        if repository.startswith(prefix):
            return repository[len(prefix) :]
    return repository


def tag_of(target: str | None) -> str | None:
    if not target:
        return None
    try:
        return parse_reference(target).tag
    except Exception:  # noqa: BLE001 -- stored text; never fail a page over it
        return None


@dataclass(frozen=True)
class ImageName:
    id: int
    repository: str
    digest: str
    platform: str
    tag: str | None

    @property
    def readable(self) -> str:
        """nginx 1.21.6"""
        name = short_repository(self.repository)
        return f"{name} {self.tag}" if self.tag else name

    @property
    def short_digest(self) -> str:
        return self.digest[:19]  # sha256: + 12 hex characters


def _latest_targets(s: Session, image_ids: list[int]) -> dict[int, str]:
    """The reference each image was last asked for (gives the readable tag)."""
    if not image_ids:
        return {}
    latest = (
        select(Scan.image_id, func.max(Scan.id).label("id"))
        .where(Scan.image_id.in_(image_ids), Scan.status == "succeeded")
        .group_by(Scan.image_id)
        .subquery()
    )
    rows = s.execute(select(Scan.image_id, Scan.target).join(latest, Scan.id == latest.c.id))
    return {r[0]: r[1] for r in rows if r[0] is not None}


def image_names(s: Session, images: list[Image]) -> dict[int, ImageName]:
    targets = _latest_targets(s, [i.id for i in images])
    return {
        i.id: ImageName(i.id, i.repository, i.digest, i.platform, tag_of(targets.get(i.id)))
        for i in images
    }


# ---- status banner (SPEC 5.5: never a false all-clear) ------------------------------


def readable_target(target: str) -> str:
    """nginx:1.21.6@sha256:... -> nginx 1.21.6 (falls back to the cleaned text)."""
    try:
        ref = parse_reference(target)
    except Exception:  # noqa: BLE001 -- stored text; never fail a page over it
        return printable(target)[:80]
    name = short_repository(ref.repository)
    return f"{name} {ref.tag}" if ref.tag else name


@dataclass(frozen=True)
class FailedScan:
    name: str  # readable, from the reference that was asked for
    error: str


@dataclass(frozen=True)
class Status:
    level: str  # "ok" | "warn" | "bad" | "empty"
    messages: list[str]  # other warnings (stale data)
    last_run: Run | None
    run_problem: str | None  # "failed" | "abandoned" | "running" for the last run
    failed: list[FailedScan]  # failed scans in the last run
    last_success: datetime | None
    live_db_built_at: datetime | None
    frozen_built_at: datetime | None  # set when the latest data came from the frozen DB
    simulated: bool

    @property
    def all_clear(self) -> bool:
        return self.level == "ok"


def _hours(delta: timedelta) -> str:
    h = delta.total_seconds() / 3600
    return f"{h:.0f} h" if h < 48 else f"{h / 24:.1f} days"


def status(s: Session) -> Status:
    t = now()
    last_run = s.scalars(select(Run).order_by(Run.id.desc()).limit(1)).first()
    last_success = s.scalar(select(func.max(Scan.finished_at)).where(Scan.status == "succeeded"))
    live_built = s.scalar(
        select(func.max(Scan.db_built_at)).where(
            Scan.status == "succeeded", Scan.db_source == "live"
        )
    )
    latest_ok = s.scalars(
        select(Scan).where(Scan.status == "succeeded").order_by(Scan.id.desc()).limit(1)
    ).first()
    frozen_built = (
        latest_ok.db_built_at if latest_ok and latest_ok.db_source == "frozen-demo" else None
    )
    simulated = bool(s.scalar(select(func.count()).select_from(Scan).where(Scan.simulated)))

    if last_run is None or last_success is None:
        return Status(
            "empty",
            ["Nothing has been scanned yet. There is no data to show, good or bad."],
            last_run,
            None,
            [],
            last_success,
            live_built,
            frozen_built,
            simulated,
        )
    messages: list[str] = []
    level = "ok"
    problem = None
    failed: list[FailedScan] = []
    if last_run.status in ("running", "failed", "abandoned"):
        problem = last_run.status
        level = "warn" if problem == "running" else "bad"
        failed = [
            FailedScan(readable_target(sc.target), printable(sc.error or ""))
            for sc in s.scalars(
                select(Scan)
                .where(Scan.run_id == last_run.id, Scan.status == "failed")
                .order_by(Scan.id)
            )
        ]
    age = t - last_success
    if age > STALE_AFTER:
        messages.append(
            f"The last successful scan was {_hours(age)} ago (over 26 hours). "
            "New vulnerabilities may be missing."
        )
        level = "bad"
    return Status(
        level,
        messages,
        last_run,
        problem,
        failed,
        last_success,
        live_built,
        frozen_built,
        simulated,
    )


# ---- overview ---------------------------------------------------------------------------


@dataclass
class ChangeRow:
    """One line on the Overview: several packages that share the same CVE, change,
    severity and fix are shown together (libc-bin, libc6)."""

    event_type: str
    cause: str | None
    severity: str
    vuln_id: str
    packages: list[tuple[str, str]]  # (name, version)
    fix_versions: list[str]
    known_exploited: bool
    old_value: dict[str, Any] | None
    new_value: dict[str, Any] | None
    alert: bool
    db_source: str
    simulated: bool

    @property
    def names(self) -> list[str]:
        return list(dict.fromkeys(name for name, _ in self.packages))

    @property
    def package_names(self) -> str:
        return ", ".join(self.names)

    @property
    def versions(self) -> str:
        return ", ".join(dict.fromkeys(version for _, version in self.packages))

    @property
    def needs_attention(self) -> bool:
        return self.alert and self.event_type != "RESOLVED"

    @property
    def count(self) -> int:
        """Changes are counted per package (one finding each), not per display row."""
        return len(self.packages)


@dataclass
class ImageChanges:
    image: ImageName
    rows: list[ChangeRow] = field(default_factory=list)

    @property
    def worst(self) -> tuple[int, int, int]:
        return _row_key(self.rows[0])[:3]

    @property
    def causes(self) -> list[str]:
        return sorted({r.cause for r in self.rows if r.cause})

    @property
    def simulated(self) -> bool:
        return any(r.simulated for r in self.rows)

    @property
    def frozen(self) -> bool:
        return any(r.db_source == "frozen-demo" for r in self.rows)


@dataclass(frozen=True)
class Baseline:
    image: ImageName
    total: int
    by_severity: dict[str, int]
    known_exploited: int
    created_at: datetime
    db_source: str
    simulated: bool


@dataclass(frozen=True)
class ImageRow:
    image: ImageName
    open_by_severity: dict[str, int]
    known_exploited: int
    last_scan: datetime | None
    last_status: str | None
    db_source: str | None
    simulated: bool


@dataclass(frozen=True)
class Summary:
    """The one-line headline, counted per package (one finding each). "Needs attention"
    is the alert rule in policy.py, as recorded on each event when it was created."""

    changes: int  # every change except baselines, including resolved
    changed_images: int
    attention: int
    attention_images: int
    attention_kev: int
    other: int
    resolved: int
    open_findings: int
    open_kev: int
    # Open now and not NEW in this period (first-scan findings count as already open).
    already_open_critical: int
    already_open_kev: int


@dataclass(frozen=True)
class OtherChanges:
    """Changes that do not need urgent attention, for one image: the most serious
    few, plus how many more there are on the image page."""

    image: ImageName
    rows: list[ChangeRow]
    hidden_rows: int
    causes: list[str]
    simulated: bool
    frozen: bool


OTHER_ROWS_PER_IMAGE = 10


@dataclass(frozen=True)
class Overview:
    window: str
    summary: Summary
    attention: list[ImageChanges]  # only rows that need attention, most serious first
    other: list[OtherChanges]  # everything else, the top few per image
    baselines: list[Baseline]
    totals: dict[str, int]
    images: list[ImageRow]


def split_changes(
    changes: list[ImageChanges], limit: int = OTHER_ROWS_PER_IMAGE
) -> tuple[list[ImageChanges], list[OtherChanges]]:
    """Needs attention first, in full; the rest below, at most `limit` rows per image."""
    attention: list[ImageChanges] = []
    other: list[OtherChanges] = []
    for g in changes:
        urgent = [r for r in g.rows if r.needs_attention]
        rest = [r for r in g.rows if not r.needs_attention]
        if urgent:
            attention.append(ImageChanges(g.image, urgent))
        if rest:
            other.append(
                OtherChanges(
                    g.image,
                    rest[:limit],
                    max(0, len(rest) - limit),
                    sorted({r.cause for r in rest if r.cause}),
                    any(r.simulated for r in rest),
                    any(r.db_source == "frozen-demo" for r in rest),
                )
            )
    return attention, other


def _row_key(r: ChangeRow) -> tuple[int, int, int, str]:
    # Most serious first: known exploited, then severity, then the kind of change.
    resolved = r.event_type == "RESOLVED"
    return (
        0 if r.known_exploited and not resolved else 1,
        SEVERITY_RANK.get(r.severity, 9) + (10 if resolved else 0),
        EVENT_RANK.get(r.event_type, 9),
        r.vuln_id,
    )


def _group_key(ev: Event, f: FindingRow, db_source: str) -> tuple[Any, ...]:
    return (
        ev.type,
        ev.cause,
        f.severity,
        f.vuln_id,
        tuple(f.fix_versions),
        f.known_exploited,
        json.dumps(ev.old_value, sort_keys=True),
        json.dumps(ev.new_value, sort_keys=True),
        ev.alert,
        db_source,
    )


def overview(s: Session, window: str) -> Overview:
    since = now() - WINDOWS[window]
    rows = s.execute(
        select(Event, FindingRow, Image, Scan.db_source, Scan.simulated)
        .join(Image, Event.image_id == Image.id)
        .join(Scan, Event.scan_id == Scan.id)
        .outerjoin(FindingRow, Event.finding_id == FindingRow.id)
        .where(Event.created_at >= since)
        .order_by(Event.id)
    ).all()
    names = image_names(s, list({img.id: img for _, _, img, _, _ in rows}.values()))

    grouped: dict[int, dict[tuple[Any, ...], ChangeRow]] = {}
    baselines: list[Baseline] = []
    for ev, f, img, db_source, simulated in rows:
        if ev.type == "BASELINE":
            v = ev.new_value or {}
            baselines.append(
                Baseline(
                    names[img.id],
                    int(v.get("total", 0)),
                    dict(v.get("by_severity") or {}),
                    int(v.get("known_exploited", 0)),
                    ev.created_at,
                    db_source,
                    simulated,
                )
            )
            continue
        if f is None:
            continue
        per_image = grouped.setdefault(img.id, {})
        key = _group_key(ev, f, db_source)
        if key in per_image:
            per_image[key].packages.append((f.package_name, f.package_version))
            per_image[key].simulated |= simulated
            continue
        per_image[key] = ChangeRow(
            ev.type,
            ev.cause,
            f.severity,
            f.vuln_id,
            [(f.package_name, f.package_version)],
            list(f.fix_versions),
            f.known_exploited,
            ev.old_value,
            ev.new_value,
            ev.alert,
            db_source,
            simulated,
        )

    changes = [
        ImageChanges(names[image_id], sorted(rows_.values(), key=_row_key))
        for image_id, rows_ in grouped.items()
    ]
    changes.sort(key=lambda g: (g.worst, g.image.readable))
    baselines.sort(key=lambda b: b.image.readable)

    all_rows = [r for g in changes for r in g.rows]
    attention = [r for r in all_rows if r.needs_attention]
    open_findings = int(
        s.scalar(
            select(func.count()).select_from(FindingRow).where(FindingRow.resolved_at.is_(None))
        )
        or 0
    )
    open_kev = int(
        s.scalar(
            select(func.count())
            .select_from(FindingRow)
            .where(FindingRow.resolved_at.is_(None), FindingRow.known_exploited)
        )
        or 0
    )
    new_in_period = (
        select(Event.finding_id)
        .where(Event.type == "NEW", Event.created_at >= since, Event.finding_id.is_not(None))
        .scalar_subquery()
    )
    already_open = (
        select(func.count())
        .select_from(FindingRow)
        .where(FindingRow.resolved_at.is_(None), FindingRow.id.not_in(new_in_period))
    )
    already_open_critical = int(
        s.scalar(already_open.where(FindingRow.severity == "Critical")) or 0
    )
    already_open_kev = int(s.scalar(already_open.where(FindingRow.known_exploited)) or 0)
    summary = Summary(
        changes=sum(r.count for r in all_rows),
        changed_images=len(changes),
        attention=sum(r.count for r in attention),
        attention_images=sum(any(r.needs_attention for r in g.rows) for g in changes),
        attention_kev=sum(r.count for r in attention if r.known_exploited),
        other=sum(
            r.count for r in all_rows if not r.needs_attention and r.event_type != "RESOLVED"
        ),
        resolved=sum(r.count for r in all_rows if r.event_type == "RESOLVED"),
        open_findings=open_findings,
        open_kev=open_kev,
        already_open_critical=already_open_critical,
        already_open_kev=already_open_kev,
    )
    urgent_groups, other_groups = split_changes(changes)

    totals = {
        sev: n
        for sev, n in s.execute(
            select(FindingRow.severity, func.count())
            .where(FindingRow.resolved_at.is_(None))
            .group_by(FindingRow.severity)
        )
    }
    return Overview(window, summary, urgent_groups, other_groups, baselines, totals, image_rows(s))


def image_rows(s: Session) -> list[ImageRow]:
    images = list(s.scalars(select(Image).order_by(Image.repository, Image.platform)))
    names = image_names(s, images)
    counts: dict[int, dict[str, int]] = {}
    for image_id, sev, n in s.execute(
        select(FindingRow.image_id, FindingRow.severity, func.count())
        .where(FindingRow.resolved_at.is_(None))
        .group_by(FindingRow.image_id, FindingRow.severity)
    ):
        counts.setdefault(image_id, {})[sev] = n
    kev = dict(
        s.execute(
            select(FindingRow.image_id, func.count())
            .where(FindingRow.resolved_at.is_(None), FindingRow.known_exploited)
            .group_by(FindingRow.image_id)
        ).all()
    )
    latest = (
        select(Scan.image_id, func.max(Scan.id).label("id"))
        .where(Scan.image_id.is_not(None))
        .group_by(Scan.image_id)
        .subquery()
    )
    last = {sc.image_id: sc for sc in s.scalars(select(Scan).join(latest, Scan.id == latest.c.id))}
    rows = [
        ImageRow(
            names[i.id],
            counts.get(i.id, {}),
            kev.get(i.id, 0),
            last[i.id].finished_at if i.id in last else None,
            last[i.id].status if i.id in last else None,
            last[i.id].db_source if i.id in last else None,
            last[i.id].simulated if i.id in last else False,
        )
        for i in images
    ]
    rows.sort(
        key=lambda r: (
            -r.known_exploited,
            -r.open_by_severity.get("Critical", 0),
            -r.open_by_severity.get("High", 0),
            r.image.readable,
        )
    )
    return rows


# ---- image detail -----------------------------------------------------------------------


@dataclass(frozen=True)
class ImageDetail:
    image: ImageName
    digests: list[tuple[str, str, str]]  # (kind, repository, digest)
    scans: list[Scan]
    findings: list[FindingRow]
    events: list[tuple[Event, FindingRow | None, str]]  # with db_source
    first_seen: dict[int, datetime]  # finding id -> when it was first seen


def image_detail(s: Session, image_id: int, event_limit: int = 300) -> ImageDetail | None:
    image = s.get(Image, image_id)
    if image is None:
        return None
    name = image_names(s, [image])[image.id]
    digests = [
        (d.kind, d.repository, d.digest)
        for d in s.scalars(
            select(ImageDigest)
            .where(ImageDigest.image_id == image_id)
            .order_by(ImageDigest.kind.desc(), ImageDigest.id)
        )
    ]
    scans = list(
        s.scalars(select(Scan).where(Scan.image_id == image_id).order_by(Scan.id.desc()).limit(50))
    )
    findings = list(
        s.scalars(
            select(FindingRow)
            .where(FindingRow.image_id == image_id, FindingRow.resolved_at.is_(None))
            .order_by(FindingRow.known_exploited.desc(), FindingRow.risk.desc(), FindingRow.vuln_id)
        )
    )
    first_scan_ids = {f.first_scan_id for f in findings}
    scan_times = dict(
        s.execute(select(Scan.id, Scan.finished_at).where(Scan.id.in_(first_scan_ids))).all()
    )
    first_seen = {f.id: scan_times[f.first_scan_id] for f in findings}
    events: list[tuple[Event, FindingRow | None, str]] = [
        (ev, f, db_source)
        for ev, f, db_source in s.execute(
            select(Event, FindingRow, Scan.db_source)
            .join(Scan, Event.scan_id == Scan.id)
            .outerjoin(FindingRow, Event.finding_id == FindingRow.id)
            .where(Event.image_id == image_id)
            .order_by(Event.id.desc())
            .limit(event_limit)
        )
    ]
    return ImageDetail(name, digests, scans, findings, events, first_seen)


# ---- runs -------------------------------------------------------------------------------


@dataclass(frozen=True)
class RunRow:
    run: Run
    failed_scans: list[Scan]


def runs(s: Session, limit: int = 50) -> list[RunRow]:
    run_list = list(s.scalars(select(Run).order_by(Run.id.desc()).limit(limit)))
    failed: dict[int, list[Scan]] = {}
    for sc in s.scalars(
        select(Scan)
        .where(Scan.run_id.in_([r.id for r in run_list]), Scan.status == "failed")
        .order_by(Scan.id)
    ):
        failed.setdefault(sc.run_id, []).append(sc)
    return [RunRow(r, failed.get(r.id, [])) for r in run_list]


# ---- JSON API helpers -------------------------------------------------------------------


def sbom_document(s: Session, image_id: int) -> dict[str, Any] | None:
    row = s.scalars(
        select(SbomRow).where(SbomRow.image_id == image_id).order_by(SbomRow.id.desc()).limit(1)
    ).first()
    return row.document if row else None


def findings(
    s: Session, image_id: int, severity: str | None, fixable: bool | None, limit: int
) -> list[FindingRow]:
    q = select(FindingRow).where(FindingRow.image_id == image_id, FindingRow.resolved_at.is_(None))
    if severity:
        q = q.where(FindingRow.severity == severity)
    if fixable is not None:
        q = q.where(
            (FindingRow.fix_state == "fixed") if fixable else (FindingRow.fix_state != "fixed")
        )
    return list(s.scalars(q.order_by(FindingRow.risk.desc(), FindingRow.vuln_id).limit(limit)))


def events_since(s: Session, since: datetime | None, limit: int) -> list[tuple[Event, Image]]:
    q = select(Event, Image).join(Image, Event.image_id == Image.id)
    if since is not None:
        q = q.where(Event.created_at >= since)
    return [(e, i) for e, i in s.execute(q.order_by(Event.id.desc()).limit(limit))]


def metrics(s: Session) -> dict[str, Any]:
    last_success = s.scalar(select(func.max(Scan.finished_at)).where(Scan.status == "succeeded"))
    live_built = s.scalar(
        select(func.max(Scan.db_built_at)).where(
            and_(Scan.status == "succeeded", Scan.db_source == "live")
        )
    )
    last_done = s.scalars(
        select(Run).where(Run.finished_at.is_not(None)).order_by(Run.id.desc()).limit(1)
    ).first()
    active = failures = 0
    if last_done is not None:
        active = int(
            s.scalar(
                select(func.count(func.distinct(Scan.image_id))).where(
                    Scan.run_id == last_done.id, Scan.status == "succeeded"
                )
            )
            or 0
        )
        failures = int(
            s.scalar(
                select(func.count())
                .select_from(Scan)
                .where(Scan.run_id == last_done.id, Scan.status == "failed")
            )
            or 0
        )
    open_by = dict(
        s.execute(
            select(FindingRow.severity, func.count())
            .where(FindingRow.resolved_at.is_(None))
            .group_by(FindingRow.severity)
        ).all()
    )
    return {
        "last_success": last_success,
        "live_db_built_at": live_built,
        "images_active": active,
        "scan_failures": failures,
        "findings_open": {sev: int(open_by.get(sev, 0)) for sev in SEVERITY_ORDER},
    }
