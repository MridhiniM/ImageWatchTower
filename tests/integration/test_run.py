"""imgwatch run against real Postgres: SPEC 5.5 failure rules, alerts, exit codes."""

import hashlib
import io
from dataclasses import replace
from typing import Any

import pytest
from sqlalchemy import event, select, text

from imgwatch import runner, store
from imgwatch.config import Settings
from imgwatch.models import Event
from imgwatch.notify import build_message
from imgwatch.proc import InvalidInput, StateDatabaseError

from .conftest import Failing, Recorder, count, kill_postgres, rows
from .fakes import IMAGES, FakeTools, error

FINDINGS = {"nginx": 20, "redis": 15, "python": 17}  # trimmed real fixtures


def run(settings: Settings, items: list[Any], sf: Any, notifier: Any) -> tuple[int, str]:
    out = io.StringIO()
    code = runner.run_once(settings, items, sf, notifier, out=out, err=out)
    return code, out.getvalue()


def url_of(sf: store.SessionFactory) -> str:
    return str(sf.kw["bind"].url.render_as_string(hide_password=False))


def open_findings(url: str, name: str) -> int:
    return count(
        url,
        "SELECT count(*) FROM findings f JOIN images i ON i.id = f.image_id "
        "WHERE i.digest = :d AND f.resolved_at IS NULL",
        d=IMAGES[name],
    )


def latest_run(url: str) -> int:
    # Not "previous id + 1": after a crash Postgres skips ahead in its sequences.
    return count(url, "SELECT max(id) FROM runs")


def event_types(url: str, run_id: int | None = None) -> list[str]:
    sql = "SELECT e.type FROM events e JOIN scans s ON s.id = e.scan_id"
    if run_id is not None:
        return [r[0] for r in rows(url, sql + " WHERE s.run_id = :r ORDER BY e.id", r=run_id)]
    return [r[0] for r in rows(url, sql + " ORDER BY e.id")]


# ---- re-running creates no duplicates (5.5) -------------------------------------


def test_baseline_then_identical_rerun(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    code, out = run(settings, items, sf, recorder)
    assert code == 0, out
    assert event_types(url) == ["BASELINE"] * 3
    assert {n: open_findings(url, n) for n in FINDINGS} == FINDINGS
    (message,) = recorder.messages
    assert message.count("Baseline: first scan") == 3
    assert "SBOM created" in out

    calls_before = len(tools.calls())
    code, out = run(settings, items, sf, recorder)
    assert code == 0, out
    assert event_types(url, run_id=2) == []
    assert {n: open_findings(url, n) for n in FINDINGS} == FINDINGS
    assert count(url, "SELECT count(*) FROM findings") == sum(FINDINGS.values())
    assert len(recorder.messages) == 1  # nothing new to send
    assert out.count("SBOM reused (syft 1.58.0)") == 3
    syft_calls = [c for c in tools.calls()[calls_before:] if c.startswith("syft")]
    assert syft_calls == ["syft version -o json"]  # no pull on the second run
    assert count(url, "SELECT count(*) FROM scans WHERE run_id = 2 AND sbom_reused") == 3


# ---- a failed scan never resolves findings (5.5) ----------------------------------


def test_failed_scan_never_resolves(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    assert run(settings, items[:1], sf, recorder)[0] == 0
    tools.set_grype("nginx", stderr=error("grype-bad-sbom"), rc=1)
    code, out = run(settings, items[:1], sf, recorder)
    assert code == 3, out
    assert open_findings(url, "nginx") == FINDINGS["nginx"]
    assert count(url, "SELECT count(*) FROM findings WHERE resolved_at IS NOT NULL") == 0
    assert "RESOLVED" not in event_types(url)
    ((status, err),) = rows(url, "SELECT status, error FROM scans WHERE run_id = 2")
    assert status == "failed" and "grype failed" in err


# ---- one bad image never stops the others (5.5) ---------------------------------


def test_one_bad_image_does_not_stop_the_others(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    tools.set_syft("redis", stderr=error("syft-tag-not-found"), rc=1)
    code, out = run(settings, items, sf, recorder)
    assert code == 3, out
    assert open_findings(url, "nginx") == FINDINGS["nginx"]
    assert open_findings(url, "python") == FINDINGS["python"]
    assert rows(url, "SELECT images_total, images_failed, status, exit_code FROM runs") == [
        (3, 1, "failed", 3)
    ]
    ((target, err),) = rows(url, "SELECT target, error FROM scans WHERE status = 'failed'")
    assert target.startswith("redis:6.2.6@") and "image not found" in err
    (message,) = recorder.messages  # the two good images still alert
    assert message.count("Baseline:") == 2


def test_timed_out_image_is_a_failed_scan(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    tools.set_grype("redis", sleep=5, stdout=tools.derived_grype("redis", "same"))
    code, out = run(replace(settings, scan_timeout_s=1), items, sf, recorder)
    assert code == 3, out
    ((err,),) = rows(url, "SELECT error FROM scans WHERE status = 'failed'")
    assert "did not finish within 1 seconds" in err
    assert count(url, "SELECT count(*) FROM scans WHERE status = 'succeeded'") == 2


# ---- an outdated vulnerability DB fails loudly (5.5) --------------------------------


def test_db_update_failure_scans_nothing(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    assert run(settings, items, sf, recorder)[0] == 0
    tools.set_db_update(stderr=error("grype-db-update-no-network"), rc=1)
    code, out = run(settings, items, sf, recorder)
    assert code == 4, out
    assert count(url, "SELECT count(*) FROM scans WHERE run_id = 2") == 0
    assert rows(url, "SELECT status, exit_code FROM runs WHERE id = 2") == [("failed", 4)]
    assert {n: open_findings(url, n) for n in FINDINGS} == FINDINGS
    assert "could not update the vulnerability database" in out


def test_db_too_old_during_scan_stops_the_run(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    tools.set_grype("nginx", stderr=error("grype-db-too-old"), rc=1)
    code, out = run(settings, items, sf, recorder)
    assert code == 4, out
    assert rows(url, "SELECT status FROM scans") == [("failed",)]  # stopped after the first
    assert count(url, "SELECT count(*) FROM findings") == 0
    assert recorder.messages == []


# ---- change events and attribution ----------------------------------------------------


def test_new_resolved_and_cause(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    subset = tools.derived_grype("nginx", "subset", drop_first=5)
    tools.set_grype("nginx", stdout=subset)
    assert run(settings, items[:1], sf, recorder)[0] == 0

    tools.reset()  # full real output: the 5 dropped matches come back
    code, out = run(settings, items[:1], sf, recorder)
    assert code == 0, out
    assert event_types(url, run_id=2) == ["NEW"] * 5
    assert rows(url, "SELECT DISTINCT cause FROM events WHERE type = 'NEW'") == [
        ("database_changed",)
    ]
    assert "Cause: vulnerability database update" in recorder.messages[-1]

    tools.set_grype("nginx", stdout=subset)
    assert run(settings, items[:1], sf, recorder)[0] == 0
    assert event_types(url, run_id=3) == ["RESOLVED"] * 5
    assert count(url, "SELECT count(*) FROM events WHERE type = 'RESOLVED' AND alert") == 0

    tools.reset()  # reappearing findings reopen the same rows
    assert run(settings, items[:1], sf, recorder)[0] == 0
    assert event_types(url, run_id=4) == ["NEW"] * 5
    assert count(url, "SELECT count(*) FROM findings") == FINDINGS["nginx"]


def test_grype_upgrade_is_attributed_to_the_scanner(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    assert run(settings, items[:1], sf, recorder)[0] == 0
    tools.set_grype(
        "nginx", stdout=tools.derived_grype("nginx", "g", drop_first=3, version="0.125.0")
    )
    assert run(settings, items[:1], sf, recorder)[0] == 0
    assert rows(url, "SELECT DISTINCT cause FROM events WHERE scan_id = 2") == [
        ("scanner_changed",)
    ]


def test_syft_upgrade_makes_a_new_sbom_and_is_attributed_to_the_scanner(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(sf)
    assert run(settings, items[:1], sf, recorder)[0] == 0
    tools.cfg["syft_version"] = "1.59.0"
    tools.set_syft("nginx", stdout=tools.derived_syft("nginx", "s", version="1.59.0"))
    tools.set_grype("nginx", stdout=tools.derived_grype("nginx", "s", drop_first=2))
    code, out = run(settings, items[:1], sf, recorder)
    assert code == 0, out
    assert "SBOM created (syft 1.59.0)" in out
    assert count(url, "SELECT count(*) FROM sboms") == 2
    assert rows(url, "SELECT DISTINCT cause FROM events WHERE scan_id = 2") == [
        ("scanner_changed",)
    ]


# ---- alerts: retried when the send fails, never sent twice ------------------------------


def test_failed_alert_is_retried_exactly_once(
    settings: Settings, items: list[Any], sf: Any, recorder: Recorder
) -> None:
    url = url_of(sf)
    code, out = run(settings, items, sf, Failing())
    assert code == 6, out
    unsent = "SELECT count(*) FROM events WHERE alert AND notified_at IS NULL"
    assert count(url, unsent) == 3
    assert rows(url, "SELECT status, exit_code FROM runs") == [("failed", 6)]

    assert run(settings, items, sf, recorder)[0] == 0
    assert len(recorder.messages) == 1 and recorder.messages[0].count("Baseline:") == 3
    assert count(url, unsent) == 0

    assert run(settings, items, sf, recorder)[0] == 0
    assert len(recorder.messages) == 1  # not sent again


def test_locked_events_are_skipped_by_an_overlapping_sender(
    settings: Settings, items: list[Any], sf: Any
) -> None:
    assert run(settings, items, sf, Failing())[0] == 6  # leaves 3 unsent alert events
    first, second = Recorder(), Recorder()
    with sf.begin() as s:  # another run is in the middle of sending them
        s.execute(select(Event).with_for_update())
        assert store.send_alerts(sf, second, build_message) == 0
    assert second.messages == []
    assert store.send_alerts(sf, first, build_message) == 3
    assert store.send_alerts(sf, second, build_message) == 0


# ---- which exit code wins ---------------------------------------------------------------


def test_failed_image_beats_failed_alert(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools
) -> None:
    tools.set_syft("redis", stderr=error("syft-no-network"), rc=1)
    assert run(settings, items, sf, Failing())[0] == 3


def test_outdated_db_beats_failed_image(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    tools.set_syft("nginx", stderr=error("syft-tag-not-found"), rc=1)
    tools.set_grype("redis", stderr=error("grype-db-too-old"), rc=1)
    assert run(settings, items, sf, recorder)[0] == 4


# ---- Postgres killed mid-run ---------------------------------------------------------------


def test_postgres_killed_between_images(
    settings: Settings,
    items: list[Any],
    sf: Any,
    recorder: Recorder,
    monkeypatch: pytest.MonkeyPatch,
    postgres_restarter: Any,
) -> None:
    url = url_of(sf)
    original = runner.scan_item
    calls = {"n": 0}

    def scan_then_kill(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        result = original(*args, **kwargs)
        if calls["n"] == 2:  # image 1 is saved; image 2 is scanned but not yet saved
            kill_postgres()
        return result

    monkeypatch.setattr(runner, "scan_item", scan_then_kill)
    with pytest.raises(StateDatabaseError):
        run(settings, items, sf, recorder)
    postgres_restarter()

    assert open_findings(url, "nginx") == FINDINGS["nginx"]
    assert open_findings(url, "redis") == 0
    assert event_types(url) == ["BASELINE"]
    assert rows(url, "SELECT status FROM runs") == [("running",)]
    assert recorder.messages == []

    monkeypatch.setattr(runner, "scan_item", original)
    code, out = run(settings, items, sf, recorder)
    assert code == 0, out
    assert [r[0] for r in rows(url, "SELECT status FROM runs ORDER BY id")] == [
        "abandoned",
        "succeeded",
    ]
    assert event_types(url, run_id=latest_run(url)) == ["BASELINE"] * 2  # redis, python only
    assert {n: open_findings(url, n) for n in FINDINGS} == FINDINGS
    assert count(url, "SELECT count(*) FROM findings WHERE resolved_at IS NOT NULL") == 0


def test_postgres_killed_while_saving_one_image(
    settings: Settings,
    items: list[Any],
    sf: Any,
    tools: FakeTools,
    recorder: Recorder,
    postgres_restarter: Any,
) -> None:
    """The kill lands after this image's findings were written, before its events."""
    url = url_of(sf)
    tools.set_grype("nginx", stdout=tools.derived_grype("nginx", "subset", drop_first=5))
    assert run(settings, items[:1], sf, recorder)[0] == 0
    assert open_findings(url, "nginx") == 15
    tools.reset()  # the next scan would add 5 NEW findings and 5 NEW events

    seen: list[str] = []
    engine = sf.kw["bind"]

    def kill_before_events(conn: Any, cursor: Any, statement: str, *args: Any) -> None:
        verb = " ".join(statement.split()[:3])
        seen.append(verb)
        if verb.startswith("INSERT INTO events") and "killed" not in seen:
            seen.append("killed")
            kill_postgres()

    event.listen(engine, "before_cursor_execute", kill_before_events)
    try:
        with pytest.raises(StateDatabaseError):
            run(settings, items[:1], sf, recorder)
    finally:
        event.remove(engine, "before_cursor_execute", kill_before_events)
    postgres_restarter()

    # The transaction had really written findings before the kill...
    before_kill = seen[: seen.index("killed")]
    assert any(v.startswith("INSERT INTO findings") for v in before_kill)
    assert any(v.startswith("INSERT INTO scans") for v in before_kill)
    # ...and none of it survived: all or nothing.
    assert count(url, "SELECT count(*) FROM findings") == 15
    assert count(url, "SELECT count(*) FROM scans") == 1
    assert event_types(url) == ["BASELINE"]

    code, out = run(settings, items[:1], sf, recorder)
    assert code == 0, out
    assert event_types(url, run_id=latest_run(url)) == ["NEW"] * 5
    assert count(url, "SELECT count(*) FROM findings") == 20


# ---- the demo-only frozen DB ------------------------------------------------------------


def test_frozen_db_only_runs_against_the_demo_database(
    settings: Settings, items: list[Any], sf: Any, recorder: Recorder
) -> None:
    frozen = replace(settings, db_source="frozen-demo", frozen_built="2026-12-24T06:22:58Z")
    with pytest.raises(InvalidInput, match="imgwatch_demo"):
        run(frozen, items, sf, recorder)


def test_frozen_then_live_and_never_backwards(
    settings: Settings, items: list[Any], demo_sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    url = url_of(demo_sf)
    frozen = replace(settings, db_source="frozen-demo", frozen_built="2026-12-24T06:22:58Z")
    tools.set_grype("nginx", stdout=tools.derived_grype("nginx", "monday", drop_first=4))

    code, out = run(frozen, items[:1], demo_sf, recorder)
    assert code == 0, out
    assert "FROZEN DEMO DATABASE, built 2026-12-24T06:22:58Z" in out
    assert "[FROZEN DEMO DATABASE]" in recorder.messages[-1]
    assert not any(c.startswith("grype db update") for c in tools.calls())

    tools.reset()
    code, out = run(settings, items[:1], demo_sf, recorder)
    assert code == 0, out
    assert "SBOM reused" in out
    assert rows(url, "SELECT db_source FROM scans ORDER BY id") == [("frozen-demo",), ("live",)]
    assert event_types(url, run_id=2) == ["NEW"] * 4

    code, out = run(frozen, items[:1], demo_sf, recorder)
    assert code == 3, out
    assert "timeline would run backwards" in out
    assert count(url, "SELECT count(*) FROM events") == 5  # nothing changed


# ---- one bad image never stops the others, whatever goes wrong (5.5) ----------------

NUL = "\u0000"
LONG_VERSION = "1." + "9" * 398  # 400 characters
# 9,000 incompressible characters: beyond the btree index row limit even after
# Postgres compresses it (a run of one digit would compress and fit).
HUGE_VERSION = ("1." + "".join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(150)))[
    :9000
]


def _scanned_ok(url: str, name: str) -> bool:
    return (
        count(
            url,
            "SELECT count(*) FROM scans s JOIN images i ON i.id = s.image_id "
            "WHERE i.digest = :d AND s.status = 'succeeded'",
            d=IMAGES[name],
        )
        == 1
    )


def test_nul_character_in_sbom_is_stored_safely(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    """DERIVED: real redis SBOM with a NUL character in one package name.
    Postgres JSONB and text reject \\u0000."""

    def add_nul(doc: Any) -> None:
        doc["artifacts"][0]["name"] += NUL + "x"

    tools.set_syft("redis", stdout=tools.mutated("redis", "syft", "nul", add_nul))
    code, out = run(settings, items, sf, recorder)
    assert code == 0, out
    url = url_of(sf)
    assert all(_scanned_ok(url, n) for n in ("nginx", "redis", "python"))
    stored = rows(
        url,
        "SELECT document::text FROM sboms s JOIN images i ON i.id = s.image_id WHERE i.digest = :d",
        d=IMAGES["redis"],
    )[0][0]
    assert "\\u0000" not in stored and "�x" in stored


def test_very_long_package_version_is_stored(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    """DERIVED: real redis Grype output with one package version 400 characters long."""

    def lengthen(doc: Any) -> None:
        doc["matches"][0]["artifact"]["version"] = LONG_VERSION

    tools.set_grype("redis", stdout=tools.mutated("redis", "grype", "long", lengthen))
    code, out = run(settings, items, sf, recorder)
    assert code == 0, out
    url = url_of(sf)
    assert all(_scanned_ok(url, n) for n in ("nginx", "redis", "python"))
    assert (
        count(url, "SELECT count(*) FROM findings WHERE package_version = :v", v=LONG_VERSION) == 1
    )


def test_unexpected_error_on_one_image_is_a_short_failed_scan(
    settings: Settings,
    items: list[Any],
    sf: Any,
    recorder: Recorder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real Postgres DataError (statement + SBOM-like parameter in its text) for redis."""
    original = store.save_scan
    secret_ish = '{"artifacts": [' + "x" * 5000 + "]}"

    def failing_for_redis(sf_: Any, **kw: Any) -> Any:
        if kw["target"].startswith("redis"):
            with sf_.begin() as s:
                # runs.status is varchar(20): a real DataError whose text holds the SQL.
                s.execute(text("INSERT INTO runs (status) VALUES (:doc)"), {"doc": secret_ish})
        return original(sf_, **kw)

    monkeypatch.setattr(store, "save_scan", failing_for_redis)
    code, out = run(settings, items, sf, recorder)
    assert code == 3, out
    url = url_of(sf)
    assert _scanned_ok(url, "nginx") and _scanned_ok(url, "python")
    ((err,),) = rows(url, "SELECT error FROM scans WHERE status = 'failed'")
    assert err.startswith("unexpected error: DataError: ")
    assert "value too long" in err
    assert len(err) <= 300 and "INSERT" not in err and "xxxx" not in err and "\n" not in err
    assert "INSERT" not in out and "xxxx" not in out


def test_unexpected_python_exception_is_a_failed_scan(
    settings: Settings,
    items: list[Any],
    sf: Any,
    recorder: Recorder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = runner.scan_item

    def boom_for_redis(item: Any, *args: Any) -> Any:
        if item.image.startswith("redis"):
            raise KeyError("artifacts")
        return original(item, *args)

    monkeypatch.setattr(runner, "scan_item", boom_for_redis)
    code, out = run(settings, items, sf, recorder)
    assert code == 3, out
    url = url_of(sf)
    assert _scanned_ok(url, "nginx") and _scanned_ok(url, "python")
    assert rows(url, "SELECT error FROM scans WHERE status = 'failed'") == [
        ("unexpected error: KeyError: 'artifacts'",)
    ]


def test_program_limit_error_is_a_failed_scan_not_an_outage(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, recorder: Recorder
) -> None:
    """DERIVED: real redis Grype output with one version of 9,000 characters. Postgres
    raises ProgramLimitExceeded (an OperationalError) while staying up: exit 3, not 5."""

    def huge(doc: Any) -> None:
        doc["matches"][0]["artifact"]["version"] = HUGE_VERSION

    tools.set_grype("redis", stdout=tools.mutated("redis", "grype", "huge", huge))
    code, out = run(settings, items, sf, recorder)
    assert code == 3, out
    url = url_of(sf)
    assert _scanned_ok(url, "nginx") and _scanned_ok(url, "python")
    ((err,),) = rows(url, "SELECT error FROM scans WHERE status = 'failed'")
    assert (
        err
        == "unexpected error: OperationalError: index row requires 9048 bytes, maximum size is 8191"
    )
