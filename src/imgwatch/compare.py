"""Compare a scan with the previous successful one (SPEC section 5.3). Pure functions only."""

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from imgwatch.policy import should_alert
from imgwatch.scanner import Finding, Severity, sort_key

Identity = tuple[str, str, str, str]


@dataclass(frozen=True)
class PlannedEvent:
    type: str
    identity: Identity | None  # None for BASELINE
    finding: Finding | None  # state now (or, for RESOLVED, the last known state)
    old_value: dict[str, Any] | None
    new_value: dict[str, Any] | None
    alert: bool


@dataclass(frozen=True)
class Comparison:
    baseline: bool
    open_findings: dict[Identity, Finding]  # everything in this scan
    resolved: tuple[Identity, ...]
    events: tuple[PlannedEvent, ...]


def _merge(a: Finding, b: Finding) -> Finding:
    severity = a.severity if a.severity.rank <= b.severity.rank else b.severity
    epss = [e for e in (a.epss, b.epss) if e is not None]
    fix_state = "fixed" if "fixed" in (a.fix_state, b.fix_state) else a.fix_state
    return replace(
        a,
        severity=severity,
        known_exploited=a.known_exploited or b.known_exploited,
        epss=max(epss) if epss else None,
        risk=max(a.risk, b.risk),
        fix_state=fix_state,
        fix_versions=tuple(sorted(set(a.fix_versions) | set(b.fix_versions))),
    )


def merge_duplicates(findings: Iterable[Finding]) -> tuple[dict[Identity, Finding], int]:
    """One finding per identity; returns how many duplicates were merged away."""
    merged: dict[Identity, Finding] = {}
    duplicates = 0
    for f in findings:
        if f.identity in merged:
            duplicates += 1
            merged[f.identity] = _merge(merged[f.identity], f)
        else:
            merged[f.identity] = f
    return merged, duplicates


def summarise(findings: Iterable[Finding]) -> dict[str, Any]:
    items = list(findings)
    counts = Counter(f.severity.value for f in items)
    return {
        "total": len(items),
        "by_severity": {s.value: counts[s.value] for s in Severity if counts[s.value]},
        "known_exploited": sum(f.known_exploited for f in items),
    }


def _event(type_: str, now: Finding, before: Finding | None, old: Any, new: Any) -> PlannedEvent:
    return PlannedEvent(type_, now.identity, now, old, new, should_alert(type_, now, before))


def compare(previous: Mapping[Identity, Finding] | None, current: Iterable[Finding]) -> Comparison:
    """previous is None when the image has no successful scan yet (BASELINE)."""
    now, _ = merge_duplicates(current)

    if previous is None:
        baseline = PlannedEvent("BASELINE", None, None, None, summarise(now.values()), True)
        return Comparison(True, now, (), (baseline,))

    events: list[PlannedEvent] = []
    for ident in sorted(now, key=lambda i: sort_key(now[i])):
        f, before = now[ident], previous.get(ident)
        if before is None:
            events.append(_event("NEW", f, None, None, {"severity": f.severity.value}))
            continue
        if before.fix_state != "fixed" and f.fix_state == "fixed":
            old = {"fix_state": before.fix_state}
            new = {"fix_state": f.fix_state, "fix_versions": list(f.fix_versions)}
            events.append(_event("FIX_AVAILABLE", f, before, old, new))
        if before.severity is not f.severity:
            old, new = {"severity": before.severity.value}, {"severity": f.severity.value}
            events.append(_event("SEVERITY_CHANGED", f, before, old, new))
        if f.known_exploited and not before.known_exploited:
            kev_old, kev_new = {"known_exploited": False}, {"known_exploited": True}
            events.append(_event("KEV_ADDED", f, before, kev_old, kev_new))

    resolved = tuple(sorted(ident for ident in previous if ident not in now))
    for ident in resolved:
        gone = previous[ident]
        events.append(
            PlannedEvent("RESOLVED", ident, gone, {"severity": gone.severity.value}, None, False)
        )
    return Comparison(False, now, resolved, tuple(events))
