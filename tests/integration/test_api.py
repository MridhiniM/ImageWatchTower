"""The API and dashboard, read through the real read-only user (imgwatch_api)."""

import io
import re
import secrets
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.engine import make_url

from imgwatch import runner, store
from imgwatch.api import create_app, queries
from imgwatch.config import Settings

from .conftest import Recorder
from .fakes import FakeTools, error

READER_PASSWORD = secrets.token_hex(16)
EVIL = "<script>alert(1)</script>"
CLOSED_PORT_URL = "postgresql+psycopg://nobody:nothing@127.0.0.1:1/none"


def reader_url(url: str) -> str:
    u = make_url(url).set(username=store.API_USER, password=READER_PASSWORD)
    return u.render_as_string(hide_password=False)


@pytest.fixture
def client(urls: dict[str, str], sf: Any) -> TestClient:
    store.ensure_api_user(urls["test"], READER_PASSWORD)
    return TestClient(create_app(reader_url(urls["test"])))


def run(settings: Settings, items: list[Any], sf: Any) -> int:
    out = io.StringIO()
    return runner.run_once(settings, items, sf, Recorder(), out=out, err=out)


# ---- health -------------------------------------------------------------------------


def test_healthz_never_touches_the_database() -> None:
    c = TestClient(create_app(CLOSED_PORT_URL))
    r = c.get("/healthz")
    assert (r.status_code, r.text) == (200, "ok")


def test_readyz_fails_when_postgres_is_down() -> None:
    c = TestClient(create_app(CLOSED_PORT_URL))
    assert c.get("/readyz").status_code == 503
    page = c.get("/")
    assert page.status_code == 503
    assert "This is not an all-clear" in page.text
    assert c.get("/api/images").status_code == 503


def test_readyz_ok(client: TestClient) -> None:
    r = client.get("/readyz")
    assert (r.status_code, r.text) == (200, "ready")


# ---- security ------------------------------------------------------------------------


def test_security_headers_and_no_docs(client: TestClient) -> None:
    r = client.get("/")
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert "script-src" not in r.headers["content-security-policy"]  # no scripts at all
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "<script" not in r.text
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_untrusted_package_name_is_escaped(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, client: TestClient
) -> None:
    """DERIVED: real nginx Grype output with a hostile package name and version."""

    def hostile(doc: Any) -> None:
        doc["matches"][0]["artifact"]["name"] = EVIL
        doc["matches"][0]["artifact"]["version"] = '1.0"><img src=x onerror=alert(2)>'

    tools.set_grype("nginx", stdout=tools.mutated("nginx", "grype", "evil", hostile))
    assert run(settings, items[:1], sf) == 0
    image_id = client.get("/api/images").json()[0]["id"]
    page = client.get(f"/images/{image_id}").text
    assert EVIL not in page and "<img" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "&lt;img src=x onerror=alert(2)&gt;" in page
    # The JSON API returns the stored text as JSON (not HTML), unchanged.
    names = [f["package_name"] for f in client.get(f"/api/images/{image_id}/findings").json()]
    assert EVIL in names


def test_api_user_cannot_write(client: TestClient, urls: dict[str, str]) -> None:
    from .test_roles import write_error

    store.ensure_api_user(urls["test"], READER_PASSWORD)
    assert write_error(reader_url(urls["test"])).__name__ in (
        "InsufficientPrivilege",
        "ReadOnlySqlTransaction",
    )


# ---- pages and status ------------------------------------------------------------------


def test_empty_database_says_nothing_scanned(client: TestClient) -> None:
    page = client.get("/").text
    assert "Nothing has been scanned yet" in page
    assert "No changes in the last" not in page


def test_baseline_run_overview(
    settings: Settings, items: list[Any], sf: Any, client: TestClient
) -> None:
    assert run(settings, items, sf) == 0
    page = client.get("/").text
    flat = " ".join(page.split())
    assert "No changes in the last 24 hours. 52 findings still open, 10 known exploited." in flat
    assert page.count("FROZEN DEMO DB") == 0
    for name in ("nginx 1.21.6", "redis 6.2.6", "python 3.9.10-slim"):
        assert name in page
    assert "First scans in the last 24 hours" in page


def test_changes_summary_and_grouping(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, client: TestClient
) -> None:
    """DERIVED: run 1 lacks the first 5 real redis matches; run 2 has them (NEW)."""
    tools.set_grype("redis", stdout=tools.derived_grype("redis", "subset", drop_first=5))
    assert run(settings, items, sf) == 0
    tools.reset()
    assert run(settings, items, sf) == 0
    page = client.get("/").text
    summary = re.search(r'<p class="summary">(.*?)</p>', page, re.S)
    assert summary is not None
    text = " ".join(re.sub(r"<[^>]+>", " ", summary.group(1)).split())
    assert re.match(r"\d+ issues? needs? attention in 1 image", text), text
    assert '<span class="nb">libc-bin</span>, <span class="nb">libc6</span>' in page  # one row
    assert already_open_line(sf) in " ".join(page.split())
    from .conftest import count

    url = sf.kw["bind"].url.render_as_string(hide_password=False)
    new_critical = count(
        url,
        "SELECT count(*) FROM events e JOIN findings f ON f.id = e.finding_id "
        "WHERE e.type = 'NEW' AND f.severity = 'Critical'",
    )
    assert new_critical > 0  # so the line above really has NEW findings to exclude


def test_failed_run_names_the_image_and_links_the_run(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, client: TestClient
) -> None:
    tools.set_grype("redis", stderr=error("grype-bad-sbom"), rc=1)
    assert run(settings, items, sf) == 3
    page = client.get("/").text
    assert "Not scanned:" in page and "<strong>redis 6.2.6</strong>" in page
    assert re.search(r'href="/runs#run-\d+"', page)
    assert "[0000]" not in page
    assert "No changes in the last 24 hours" in page and "This is not an all-clear" in page


def test_stale_data_warns_after_26_hours(
    settings: Settings,
    items: list[Any],
    sf: Any,
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert run(settings, items, sf) == 0
    later = store.now() + timedelta(hours=27)
    monkeypatch.setattr(queries, "now", lambda: later)
    page = client.get("/").text
    assert "over 26 hours" in page and "This is not an all-clear" in page


def test_image_and_runs_pages(
    settings: Settings, items: list[Any], sf: Any, client: TestClient
) -> None:
    assert run(settings, items, sf) == 0
    images = client.get("/api/images").json()
    nginx = next(i for i in images if i["name"] == "nginx 1.21.6")
    page = client.get(f"/images/{nginx['id']}").text
    assert "Open findings (20)" in page
    assert "sha256:2bcabc23b45489fb0885d69a06ba1d648aeda973fae7bb981bafbb884165e514" in page
    assert client.get("/images/999999").status_code == 404
    assert 'id="run-' in client.get("/runs").text


# ---- JSON API and metrics -------------------------------------------------------------


def test_json_api(settings: Settings, items: list[Any], sf: Any, client: TestClient) -> None:
    assert run(settings, items, sf) == 0
    images = client.get("/api/images").json()
    assert sorted(i["name"] for i in images) == [
        "nginx 1.21.6",
        "python 3.9.10-slim",
        "redis 6.2.6",
    ]
    nginx = next(i for i in images if i["name"] == "nginx 1.21.6")
    detail = client.get(f"/api/images/{nginx['id']}").json()
    assert {d["kind"] for d in detail["digests"]} == {"index", "manifest"}
    crit = client.get(f"/api/images/{nginx['id']}/findings?severity=Critical").json()
    assert crit and all(f["severity"] == "Critical" for f in crit)
    fixable = client.get(f"/api/images/{nginx['id']}/findings?fixable=true").json()
    assert fixable and all(f["fix_state"] == "fixed" for f in fixable)
    assert client.get(f"/api/images/{nginx['id']}/findings?severity=Spicy").status_code == 422
    assert client.get(f"/api/images/{nginx['id']}/findings?limit=501").status_code == 422
    assert client.get(f"/api/images/{nginx['id']}/sbom").json()["descriptor"]["name"] == "syft"
    events = client.get("/api/events?since=2000-01-01T00:00:00Z").json()
    assert sorted(e["type"] for e in events) == ["BASELINE"] * 3
    (r,) = client.get("/api/runs").json()
    assert (r["status"], r["exit_code"], r["images_total"]) == ("succeeded", 0, 3)


def test_metrics(settings: Settings, items: list[Any], sf: Any, client: TestClient) -> None:
    assert run(settings, items, sf) == 0
    text = client.get("/metrics").text
    assert re.search(r"^imgwatch_last_success_timestamp_seconds \d", text, re.M)
    assert "imgwatch_images_active 3.0" in text
    assert 'imgwatch_findings_open{severity="critical"}' in text
    assert "imgwatch_scan_failures 0.0" in text
    assert re.search(r"^imgwatch_vulnerability_db_age_seconds \d", text, re.M)


def test_changes_without_urgent_attention(
    settings: Settings, items: list[Any], sf: Any, tools: FakeTools, client: TestClient
) -> None:
    """DERIVED: run 1 lacks the real redis matches that do NOT meet the alert rule;
    run 2 has them, so every change is NEW but none needs urgent attention."""

    def urgent_only(doc: Any) -> None:
        def urgent(m: Any) -> bool:
            v = m["vulnerability"]
            fixed = v["fix"]["state"] == "fixed"
            return (
                bool(v.get("knownExploited"))
                or v["severity"] == "Critical"
                or (v["severity"] == "High" and fixed)
            )

        doc["matches"] = [m for m in doc["matches"] if urgent(m)]

    tools.set_grype("redis", stdout=tools.mutated("redis", "grype", "urgent", urgent_only))
    assert run(settings, items[1:2], sf) == 0
    tools.reset()
    assert run(settings, items[1:2], sf) == 0
    page = " ".join(client.get("/").text.split())
    m = re.search(
        r"<strong>(\d+) changes? in 1 image\.</strong> "
        r"None of these changes needs? urgent attention\.",
        page,
    )
    assert m, page[:2000]
    assert ">Changes</h2>" in page and "Other changes" not in page
    assert "need attention</strong>" not in page
    assert already_open_line(sf) in page


def already_open_line(sf: Any) -> str:
    """Expected text, from an independent query: open now, minus NEW in the last 24 h."""
    from .conftest import count

    url = sf.kw["bind"].url.render_as_string(hide_password=False)
    base = (
        "SELECT count(*) FROM findings f WHERE f.resolved_at IS NULL AND f.id NOT IN "
        "(SELECT finding_id FROM events WHERE type = 'NEW' AND finding_id IS NOT NULL "
        "AND created_at >= now() - interval '24 hours')"
    )
    crit = count(url, base + " AND f.severity = 'Critical'")
    kev = count(url, base + " AND f.known_exploited")
    noun = "critical finding was" if crit == 1 else "critical findings were"
    return f"{crit:,} {noun} already open, {kev:,} known exploited."


def test_runs_page_spacing(
    settings: Settings, items: list[Any], sf: Any, client: TestClient
) -> None:
    assert run(settings, items[:1], sf) == 0
    assert "succeeded (exit 0)" in client.get("/runs").text
