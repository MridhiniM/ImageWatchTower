import copy
import json
import io
from collections.abc import Mapping, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from imgwatch import scanner
from imgwatch.config import Settings
from imgwatch.proc import BadToolOutput, Completed, DatabaseError, ScanFailed, ToolTimeout
from imgwatch.scanner import Severity, parse_grype, update_db

from .conftest import FIXTURE_NOW, FIXTURES, error_text


def test_parse_real_grype_output(grype_doc: Any) -> None:
    r = parse_grype(grype_doc, now=FIXTURE_NOW)
    assert r.grype_version == "0.124.0"
    assert r.db_schema == "v6.1.11"
    assert len(r.findings) == 20
    assert sum(f.known_exploited for f in r.findings) == 6
    assert [f.vuln_id for f in r.findings if f.epss is None] == ["CVE-2026-36849", "CVE-2026-9672"]
    assert len({f.identity for f in r.findings}) == 20


def test_known_exploited_without_fix(grype_doc: Any) -> None:
    r = parse_grype(grype_doc, now=FIXTURE_NOW)
    (f,) = [f for f in r.findings if f.identity[:2] == ("CVE-2023-44487", "nginx")]
    assert f.known_exploited
    assert f.severity is Severity.HIGH
    assert f.fix_state == "not-fixed"
    assert f.fix_versions == ()
    assert f.epss == pytest.approx(0.99999)


def test_findings_sorted_kev_then_severity(grype_doc: Any) -> None:
    findings = parse_grype(grype_doc, now=FIXTURE_NOW).findings
    assert all(f.known_exploited for f in findings[:6])
    ranks = [f.severity.rank for f in findings[6:]]
    assert ranks == sorted(ranks)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m["vulnerability"].update(severity="Spicy"),
        lambda m: m["vulnerability"]["fix"].update(state="maybe"),
        lambda m: m["vulnerability"].update(knownExploited="yes"),
        lambda m: m["vulnerability"].update(epss=[{"epss": "high"}]),
        lambda m: m["vulnerability"].pop("risk"),
        lambda m: m["artifact"].pop("version"),
    ],
)
def test_unexpected_match_fails_the_scan(grype_doc: Any, mutate: Any) -> None:
    doc = copy.deepcopy(grype_doc)
    mutate(doc["matches"][0])
    with pytest.raises(BadToolOutput):
        parse_grype(doc, now=FIXTURE_NOW)


def test_missing_matches_is_not_zero_findings(grype_doc: Any) -> None:
    doc = copy.deepcopy(grype_doc)
    del doc["matches"]
    with pytest.raises(BadToolOutput):
        parse_grype(doc, now=FIXTURE_NOW)


def test_stale_db_is_rejected_even_if_grype_accepted_it(grype_doc: Any) -> None:
    with pytest.raises(DatabaseError, match="days old"):
        parse_grype(grype_doc, now=FIXTURE_NOW + timedelta(days=6))


class FakeRun:
    def __init__(self, result: Completed | Exception) -> None:
        self.result = result
        self.calls: list[tuple[list[str], float, Mapping[str, str]]] = []

    def __call__(self, args: Sequence[str], *, timeout: float, env: Mapping[str, str]) -> Completed:
        self.calls.append((list(args), timeout, env))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(syft="/x/syft", grype="/x/grype", grype_db_dir=tmp_path / "db")


def test_update_db_is_its_own_step(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    fake = FakeRun(Completed(0, "", ""))
    monkeypatch.setattr(scanner, "run", fake)
    out = io.StringIO()
    update_db(settings, out=out)
    args, timeout, env = fake.calls[0]
    assert args == ["/x/grype", "db", "update"]
    assert timeout == 1800
    assert env["GRYPE_DB_UPDATE_DOWNLOAD_TIMEOUT"] == "1800s"
    assert env["GRYPE_DB_CACHE_DIR"] == str(settings.grype_db_dir)
    assert env["GRYPE_DB_VALIDATE_AGE"] == "true"
    assert env["GRYPE_CHECK_FOR_APP_UPDATE"] == "false"
    assert "Updating the vulnerability database" in out.getvalue()


def test_update_db_failure(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    stderr = error_text("grype-db-update-no-network")
    monkeypatch.setattr(scanner, "run", FakeRun(Completed(1, "", stderr)))
    with pytest.raises(DatabaseError, match="could not update") as exc:
        update_db(settings, out=io.StringIO())
    assert "no such host" in exc.value.detail


def test_update_db_timeout(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    monkeypatch.setattr(scanner, "run", FakeRun(ToolTimeout("grype did not finish")))
    with pytest.raises(DatabaseError, match="timed out"):
        update_db(settings, out=io.StringIO())


@pytest.mark.parametrize(
    ("fixture", "error", "message"),
    [
        ("grype-db-too-old", DatabaseError, "too old"),
        ("grype-no-db", DatabaseError, "could not be loaded"),
        ("grype-bad-sbom", ScanFailed, "grype failed"),
    ],
)
def test_real_grype_errors_are_classified(fixture: str, error: type, message: str) -> None:
    exc = scanner._classify_grype_failure(error_text(fixture))
    assert type(exc) is error
    assert message in exc.message


def test_empty_fix_state_from_cpe_match_is_unknown() -> None:
    # Real redis:6.2.6 output: Grype reports fix.state "" for nvd:cpe binary matches.
    doc = json.loads((FIXTURES / "redis-6.2.6-linux-amd64.grype.json").read_text())
    raw = [m for m in doc["matches"] if m["vulnerability"]["fix"]["state"] == ""]
    assert raw, "fixture should contain a real empty fix state"
    r = parse_grype(doc, now=FIXTURE_NOW)
    (f,) = [f for f in r.findings if f.vuln_id == raw[0]["vulnerability"]["id"]]
    assert f.fix_state == "unknown"
