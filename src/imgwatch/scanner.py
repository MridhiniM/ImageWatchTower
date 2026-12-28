"""Vulnerability matching with Grype against a stored SBOM."""

import json
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import IO, Any

from imgwatch.config import Settings
from imgwatch.proc import (
    BadToolOutput,
    DatabaseError,
    ImgwatchError,
    InvalidInput,
    ScanFailed,
    ToolTimeout,
    clean_env,
    error_summary,
    run,
    without_nul,
)
from imgwatch.sbom import Sbom

# Grype's own default; we check it again on the result so stale data can never pass.
MAX_DB_AGE = timedelta(days=5)


def utcnow() -> datetime:
    """The clock for the DB age check (tests replace it)."""
    return datetime.now(UTC)


class Severity(Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    NEGLIGIBLE = "Negligible"
    UNKNOWN = "Unknown"

    @property
    def rank(self) -> int:
        """0 is the most severe."""
        return list(Severity).index(self)

    @classmethod
    def parse(cls, value: str) -> "Severity":
        for s in cls:
            if s.value.lower() == value.lower():
                return s
        raise BadToolOutput(f"unknown severity from grype: {value[:40]!r}")


FIX_STATES = frozenset({"fixed", "not-fixed", "wont-fix", "unknown"})


@dataclass(frozen=True)
class Finding:
    vuln_id: str
    package_name: str
    package_version: str
    package_type: str
    severity: Severity
    fix_state: str
    fix_versions: tuple[str, ...]
    known_exploited: bool
    epss: float | None
    risk: float

    @property
    def identity(self) -> tuple[str, str, str, str]:
        """SPEC section 5.3, minus the image."""
        return (self.vuln_id, self.package_name, self.package_version, self.package_type)


@dataclass(frozen=True)
class ScanResult:
    grype_version: str
    db_built_at: datetime
    db_schema: str
    findings: tuple[Finding, ...]


def _grype_env(settings: Settings, **extra: str) -> dict[str, str]:
    return clean_env(
        {
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_DB_CACHE_DIR": str(settings.grype_db_dir),
            "GRYPE_DB_AUTO_UPDATE": "false",  # updated explicitly by update_db()
            "GRYPE_DB_VALIDATE_AGE": "true",
            "GRYPE_DB_REQUIRE_UPDATE_CHECK": "true",
            **extra,
            # The one place the age check is relaxed: the frozen demo DB (SPEC section 15).
            **({"GRYPE_DB_VALIDATE_AGE": "false"} if settings.frozen else {}),
        }
    )


def update_db(settings: Settings, out: IO[str] = sys.stderr) -> None:
    """Download or refresh the vulnerability DB. Its own step, with a long timeout."""
    if settings.frozen:
        raise InvalidInput("refusing to update the frozen demo DB")
    print(
        f"Updating the vulnerability database in {settings.grype_db_dir} "
        "(the first download is large and can take several minutes)...",
        file=out,
        flush=True,
    )
    settings.grype_db_dir.mkdir(parents=True, exist_ok=True)
    timeout = settings.db_update_timeout_s
    env = _grype_env(settings, GRYPE_DB_UPDATE_DOWNLOAD_TIMEOUT=f"{int(timeout)}s")
    try:
        result = run([settings.grype, "db", "update"], timeout=timeout, env=env)
    except ToolTimeout as e:
        raise DatabaseError(f"vulnerability database update timed out after {timeout:g}s") from e
    if result.returncode != 0:
        raise DatabaseError(
            "could not update the vulnerability database", error_summary(result.stderr)
        )


def _classify_grype_failure(stderr: str) -> ImgwatchError:
    summary = error_summary(stderr)
    if "vulnerability database was built" in stderr and "max allowed age" in stderr:
        return DatabaseError("the vulnerability database is too old to trust", summary)
    if "failed to load vulnerability db" in stderr:
        return DatabaseError("the vulnerability database could not be loaded", summary)
    return ScanFailed("grype failed", summary)


def _str(d: dict[str, Any], key: str) -> str:
    v = d[key]
    if not isinstance(v, str):
        raise BadToolOutput(f"grype field {key!r} is not a string")
    return str(without_nul(v))


def _number(v: Any, what: str) -> float:
    if isinstance(v, bool) or not isinstance(v, int | float):
        raise BadToolOutput(f"grype field {what!r} is not a number")
    return float(v)


def _parse_match(m: dict[str, Any]) -> Finding:
    vuln, art, fix = m["vulnerability"], m["artifact"], m["vulnerability"]["fix"]
    # Grype 0.124.0 reports state "" for CPE-only matches on binaries (namespace
    # nvd:cpe, seen in the real redis and python output): no fix information.
    fix_state = _str(fix, "state") or "unknown"
    if fix_state not in FIX_STATES:
        raise BadToolOutput(f"unknown fix state from grype: {fix_state[:40]!r}")
    fix_versions = fix.get("versions") or []
    if not all(isinstance(v, str) for v in fix_versions):
        raise BadToolOutput("grype fix versions are not strings")

    # knownExploited: null, or a list of CISA KEV entries.
    kev = vuln.get("knownExploited")
    if kev is not None and not isinstance(kev, list):
        raise BadToolOutput("grype knownExploited is not a list")
    # epss: null, or a list of {cve, epss, percentile, date}. Keep the highest score.
    epss_entries = vuln.get("epss") or []
    if not isinstance(epss_entries, list):
        raise BadToolOutput("grype epss is not a list")
    scores = [_number(e["epss"], "epss") for e in epss_entries]

    return Finding(
        vuln_id=_str(vuln, "id"),
        package_name=_str(art, "name"),
        package_version=_str(art, "version"),
        package_type=_str(art, "type"),
        severity=Severity.parse(_str(vuln, "severity")),
        fix_state=fix_state,
        fix_versions=tuple(without_nul(fix_versions)),
        known_exploited=bool(kev),
        epss=max(scores) if scores else None,
        risk=_number(vuln["risk"], "risk"),
    )


def sort_key(f: Finding) -> tuple[bool, int, float, str, str]:
    """Known-exploited first, then severity, then EPSS (highest first)."""
    return (not f.known_exploited, f.severity.rank, -(f.epss or 0.0), f.vuln_id, f.package_name)


def parse_grype(doc: Any, now: datetime | None = None, check_age: bool = True) -> ScanResult:
    try:
        if doc["descriptor"]["name"] != "grype":
            raise BadToolOutput("output is not Grype JSON")
        version = _str(doc["descriptor"], "version")
        status = doc["descriptor"]["db"]["status"]
        built = datetime.fromisoformat(_str(status, "built"))
        schema = _str(status, "schemaVersion")
        matches = doc["matches"]
        if not isinstance(matches, list):
            raise BadToolOutput("grype matches is not a list")
        findings = [_parse_match(m) for m in matches]
    except (KeyError, TypeError, ValueError) as e:
        raise BadToolOutput(f"unexpected Grype JSON: missing or wrong field {e}") from e

    if built.tzinfo is None:
        raise BadToolOutput("grype DB build time has no time zone")
    age = (now or utcnow()) - built
    if check_age and age > MAX_DB_AGE:
        raise DatabaseError(f"the vulnerability database is {age.days} days old (max 5)")

    return ScanResult(version, built, schema, tuple(sorted(findings, key=sort_key)))


def scan_sbom(sbom: Sbom, settings: Settings) -> ScanResult:
    with tempfile.TemporaryDirectory(prefix="imgwatch-") as tmp:
        path = Path(tmp) / "sbom.syft.json"
        path.write_text(json.dumps(sbom.document))
        args = [settings.grype, f"sbom:{path}", "-o", "json"]
        result = run(args, timeout=settings.scan_timeout_s, env=_grype_env(settings))
    if result.returncode != 0:
        raise _classify_grype_failure(result.stderr)
    try:
        doc = json.loads(result.stdout)
    except json.JSONDecodeError as e:
        raise BadToolOutput("grype did not print valid JSON", error_summary(result.stderr)) from e
    return parse_grype(doc, check_age=not settings.frozen)
