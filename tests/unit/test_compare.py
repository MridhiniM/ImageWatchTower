"""Change events (SPEC 5.3). Mutations of real findings are labelled SYNTHETIC."""

from dataclasses import replace
from typing import Any

import pytest

from imgwatch.compare import compare, merge_duplicates, summarise
from imgwatch.scanner import Finding, Severity, parse_grype

from .conftest import FIXTURE_NOW


@pytest.fixture
def real(grype_doc: Any) -> list[Finding]:
    return list(parse_grype(grype_doc, now=FIXTURE_NOW).findings)


def by_id(findings: list[Finding]) -> dict[tuple[str, str, str, str], Finding]:
    return {f.identity: f for f in findings}


def test_first_scan_is_one_baseline_event(real: list[Finding]) -> None:
    c = compare(None, real)
    assert c.baseline
    assert [e.type for e in c.events] == ["BASELINE"]
    assert c.events[0].alert
    assert c.events[0].new_value == summarise(real)
    assert (c.events[0].new_value or {}).get("total") == 20
    assert len(c.open_findings) == 20


def test_same_scan_twice_gives_no_events(real: list[Finding]) -> None:
    c = compare(by_id(real), real)
    assert not c.baseline
    assert c.events == ()
    assert c.resolved == ()


def test_previous_scan_with_zero_findings_is_not_a_baseline(real: list[Finding]) -> None:
    c = compare({}, real[:2])
    assert [e.type for e in c.events] == ["NEW", "NEW"]


def test_new_and_resolved(real: list[Finding]) -> None:
    c = compare(by_id(real[:15]), real[5:])
    types = [e.type for e in c.events]
    assert types.count("NEW") == 5
    assert types.count("RESOLVED") == 5
    assert set(c.resolved) == {f.identity for f in real[:5]}
    assert not any(e.alert for e in c.events if e.type == "RESOLVED")


def test_fix_severity_and_kev_changes(real: list[Finding]) -> None:
    # SYNTHETIC: one real finding with fix, severity and KEV changed.
    before = replace(
        real[10],
        fix_state="not-fixed",
        fix_versions=(),
        known_exploited=False,
        severity=Severity.MEDIUM,
    )
    now = replace(
        before,
        fix_state="fixed",
        fix_versions=("9.9",),
        severity=Severity.CRITICAL,
        known_exploited=True,
    )
    c = compare({before.identity: before}, [now])
    events = {e.type: e for e in c.events}
    assert set(events) == {"FIX_AVAILABLE", "SEVERITY_CHANGED", "KEV_ADDED"}
    assert events["SEVERITY_CHANGED"].old_value == {"severity": "Medium"}
    assert events["SEVERITY_CHANGED"].new_value == {"severity": "Critical"}
    assert events["FIX_AVAILABLE"].new_value == {"fix_state": "fixed", "fix_versions": ["9.9"]}
    assert all(e.alert for e in c.events)


def test_kev_removed_is_not_an_event(real: list[Finding]) -> None:
    kev = next(f for f in real if f.known_exploited)
    c = compare({kev.identity: kev}, [replace(kev, known_exploited=False)])
    assert c.events == ()


def test_merge_duplicates_is_safe(real: list[Finding]) -> None:
    # SYNTHETIC: the same identity reported twice with different details, as could
    # happen for one jar at two paths. (No real duplicates in the three demo images.)
    a = replace(
        real[12],
        severity=Severity.MEDIUM,
        epss=0.1,
        risk=1.0,
        known_exploited=False,
        fix_state="not-fixed",
        fix_versions=(),
    )
    b = replace(
        a,
        severity=Severity.HIGH,
        epss=0.3,
        risk=2.0,
        known_exploited=True,
        fix_state="fixed",
        fix_versions=("2.0",),
    )
    merged, dups = merge_duplicates([a, b])
    assert dups == 1
    (m,) = merged.values()
    assert (m.severity, m.epss, m.risk, m.known_exploited, m.fix_state, m.fix_versions) == (
        Severity.HIGH,
        0.3,
        2.0,
        True,
        "fixed",
        ("2.0",),
    )
    c = compare(None, [a, b])
    assert (c.events[0].new_value or {}).get("total") == 1
