"""Alert rule (SPEC 5.4), table-driven. Findings here are SYNTHETIC test values."""

from dataclasses import replace

import pytest

from imgwatch.policy import meets_alert_rule, should_alert
from imgwatch.scanner import Finding, Severity

BASE = Finding(
    vuln_id="CVE-0000-0001",
    package_name="pkg",
    package_version="1.0",
    package_type="deb",
    severity=Severity.MEDIUM,
    fix_state="not-fixed",
    fix_versions=(),
    known_exploited=False,
    epss=None,
    risk=0.0,
)


def f(severity: Severity, fixed: bool = False, kev: bool = False) -> Finding:
    return replace(
        BASE,
        severity=severity,
        fix_state="fixed" if fixed else "not-fixed",
        fix_versions=("1.1",) if fixed else (),
        known_exploited=kev,
    )


C, H, M, L, N, U = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.NEGLIGIBLE,
    Severity.UNKNOWN,
)


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        (f(C), True),
        (f(H, fixed=True), True),
        (f(H), False),  # High without a fix: dashboard only
        (f(M, kev=True), True),
        (f(L, kev=True), True),
        (f(M, fixed=True), False),
        (f(L), False),
        (f(N), False),
        (f(U), False),
    ],
)
def test_meets_alert_rule(finding: Finding, expected: bool) -> None:
    assert meets_alert_rule(finding) is expected


@pytest.mark.parametrize(
    ("event", "now", "before", "expected"),
    [
        # NEW, KEV_ADDED, FIX_AVAILABLE: alert when the finding meets the rule now.
        ("NEW", f(C), None, True),
        ("NEW", f(H, fixed=True), None, True),
        ("NEW", f(H), None, False),
        ("NEW", f(M), None, False),
        ("KEV_ADDED", f(L, kev=True), f(L), True),
        ("FIX_AVAILABLE", f(H, fixed=True), f(H), True),
        ("FIX_AVAILABLE", f(M, fixed=True), f(M), False),
        # SEVERITY_CHANGED: only when it crosses into the rule.
        ("SEVERITY_CHANGED", f(C), f(U), True),  # Unknown -> Critical
        ("SEVERITY_CHANGED", f(C), f(M), True),  # Medium -> Critical
        ("SEVERITY_CHANGED", f(H, fixed=True), f(M, fixed=True), True),  # Medium -> High+fix
        ("SEVERITY_CHANGED", f(H), f(M), False),  # Medium -> High, no fix: still below
        ("SEVERITY_CHANGED", f(H, fixed=True), f(C, fixed=True), False),  # stays in the rule
        ("SEVERITY_CHANGED", f(C, kev=True), f(M, kev=True), False),  # KEV: already alerted
        # Downgrades never alert.
        ("SEVERITY_CHANGED", f(M), f(C), False),  # Critical -> Medium
        ("SEVERITY_CHANGED", f(L), f(H, fixed=True), False),  # High+fix -> Low
        ("SEVERITY_CHANGED", f(U), f(C), False),  # Critical -> Unknown
        ("SEVERITY_CHANGED", f(N), f(L), False),
        # Never alerted / always one summary line.
        ("RESOLVED", f(C), f(C), False),
        ("BASELINE", None, None, True),
    ],
)
def test_should_alert(
    event: str, now: Finding | None, before: Finding | None, expected: bool
) -> None:
    assert should_alert(event, now, before) is expected


def test_unknown_event_type_is_an_error() -> None:
    with pytest.raises(ValueError):
        should_alert("SOMETHING", f(C))
