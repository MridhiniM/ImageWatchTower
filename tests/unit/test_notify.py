import json
import threading
from collections.abc import Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from imgwatch.notify import (
    MAX_LINES_PER_IMAGE,
    AlertItem,
    WebhookNotifier,
    build_message,
    notifier_from_env,
)
from imgwatch.proc import AlertFailed, InvalidInput

NGINX = {
    "repository": "docker.io/library/nginx",
    "digest": "sha256:" + "a" * 64,
    "platform": "linux/amd64",
    "db_source": "live",
}
REDIS = {**NGINX, "repository": "docker.io/library/redis", "digest": "sha256:" + "b" * 64}


def item(event: str, n: int = 1, image: dict[str, str] = NGINX, **kw: Any) -> AlertItem:
    base: dict[str, Any] = {
        "event_type": event,
        "cause": "database_changed",
        "finding_id": n,
        "severity": "Critical",
        "vuln_id": f"CVE-2026-{n:04d}",
        "package_name": "openssl",
        "package_version": "3.0.1",
        "fix_versions": ("3.0.9",),
    }
    return AlertItem(**{**image, **base, **kw})


def baseline(image: dict[str, str]) -> AlertItem:
    summary = {"total": 584, "by_severity": {"Critical": 33, "High": 233}, "known_exploited": 2}
    return AlertItem(
        event_type="BASELINE",
        cause=None,
        repository=image["repository"],
        digest=image["digest"],
        platform=image["platform"],
        db_source=image["db_source"],
        new_value=summary,
    )


def test_grouped_message() -> None:
    text = build_message([item("NEW", 1, known_exploited=True), item("NEW", 2), baseline(REDIS)])
    assert text.splitlines() == [
        "Image Watchtower: 2 new issue(s) in 2 image(s), 1 first scan(s)",
        f"docker.io/library/nginx@{NGINX['digest'][:19]}...  linux/amd64",
        "  CRITICAL  CVE-2026-0001  openssl 3.0.1 -> fixed in 3.0.9  (known exploited)  [new]",
        "  CRITICAL  CVE-2026-0002  openssl 3.0.1 -> fixed in 3.0.9  [new]",
        "  Cause: vulnerability database update. The image has not changed.",
        f"docker.io/library/redis@{REDIS['digest'][:19]}...  linux/amd64",
        "  Baseline: first scan, 584 findings (33 critical, 233 high), 2 known exploited",
    ]


def test_one_line_per_image_for_baseline() -> None:
    text = build_message([baseline(NGINX), baseline(REDIS)])
    assert sum("Baseline:" in ln for ln in text.splitlines()) == 2
    assert "CVE" not in text


def test_several_events_for_one_finding_share_a_line() -> None:
    sev = item(
        "SEVERITY_CHANGED", 7, old_value={"severity": "Medium"}, new_value={"severity": "Critical"}
    )
    text = build_message([item("FIX_AVAILABLE", 7), sev])
    (line,) = [ln for ln in text.splitlines() if "CVE-2026-0007" in ln]
    assert line.endswith("[fix now available, severity Medium -> Critical]")


def test_lines_per_image_are_capped() -> None:
    text = build_message([item("NEW", n) for n in range(1, MAX_LINES_PER_IMAGE + 6)])
    assert "...and 5 more" in text
    assert text.count("CVE-2026-") == MAX_LINES_PER_IMAGE


def test_scanner_change_and_frozen_label() -> None:
    frozen = {**NGINX, "db_source": "frozen-demo"}
    text = build_message([item("NEW", 1, image=frozen, cause="scanner_changed")])
    assert "[FROZEN DEMO DATABASE]" in text
    assert "Cause: scanner upgrade" in text


def test_untrusted_names_cannot_inject_terminal_escapes() -> None:
    text = build_message([item("NEW", 1, package_name="evil\x1b[2J\x07")])
    assert "\x1b" not in text and "\x07" not in text


@pytest.mark.parametrize(
    "url",
    ["http://hooks.example.com/x", "ftp://example.com/x", "file:///etc/passwd", "https://", "x"],
)
def test_webhook_url_must_be_https(url: str) -> None:
    with pytest.raises(InvalidInput):
        WebhookNotifier(url)


@pytest.mark.parametrize(
    "url",
    ["https://hooks.example.com/x", "http://127.0.0.1:9/x", "http://localhost/x", "http://[::1]/x"],
)
def test_webhook_url_allowed(url: str) -> None:
    WebhookNotifier(url)


class Receiver:
    def __init__(self, status: int) -> None:
        self.status = status
        self.bodies: list[Any] = []


@pytest.fixture
def receiver(request: pytest.FixtureRequest) -> Iterator[tuple[Receiver, str]]:
    rec = Receiver(getattr(request, "param", 200))

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 -- http.server API
            length = int(self.headers["Content-Length"])
            rec.bodies.append(json.loads(self.rfile.read(length)))
            self.send_response(rec.status)
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield rec, f"http://127.0.0.1:{server.server_port}/hook/SECRET-TOKEN"
    server.shutdown()


def test_webhook_posts_slack_json(receiver: tuple[Receiver, str]) -> None:
    rec, url = receiver
    WebhookNotifier(url).send("hello")
    assert rec.bodies == [{"text": "hello"}]


@pytest.mark.parametrize("receiver", [500, 404], indirect=True)
def test_webhook_error_status_fails_without_leaking_url(receiver: tuple[Receiver, str]) -> None:
    _, url = receiver
    with pytest.raises(AlertFailed) as exc:
        WebhookNotifier(url).send("hello")
    assert "SECRET-TOKEN" not in str(exc.value) and "SECRET-TOKEN" not in exc.value.detail
    assert exc.value.__cause__ is None


def test_webhook_unreachable() -> None:
    with pytest.raises(AlertFailed, match="unreachable"):
        WebhookNotifier("http://127.0.0.1:9/hook", timeout=2).send("hello")


def test_notifier_from_env() -> None:
    assert type(notifier_from_env({})).__name__ == "StdoutNotifier"
    with pytest.raises(InvalidInput):
        notifier_from_env({"IMGWATCH_NOTIFIER": "webhook"})
    with pytest.raises(InvalidInput):
        notifier_from_env({"IMGWATCH_NOTIFIER": "email"})


def test_baseline_severities_are_ordered_even_if_jsonb_reorders_keys() -> None:
    # The key order Postgres JSONB really returned in the M2 demo run.
    jsonb_order = {
        "Low": 39,
        "High": 252,
        "Medium": 305,
        "Unknown": 2,
        "Critical": 52,
        "Negligible": 142,
    }
    b = replace(
        baseline(NGINX), new_value={"total": 792, "by_severity": jsonb_order, "known_exploited": 6}
    )
    assert "(52 critical, 252 high, 305 medium, 39 low, 142 negligible, 2 unknown)" in (
        build_message([b])
    )
