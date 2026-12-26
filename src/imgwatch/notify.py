"""Grouped alert messages and where they go (SPEC section 5.4)."""

import ipaddress
import json
import sys
import urllib.error
import urllib.request
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import IO, Any, Protocol
from urllib.parse import urlsplit

from imgwatch.proc import AlertFailed, InvalidInput, printable

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")

MAX_LINES_PER_IMAGE = 20
MAX_MESSAGE_CHARS = 30_000  # well under Slack's limit for one message
WEBHOOK_TIMEOUT_S = 10.0

CAUSE_TEXT = {
    "database_changed": "vulnerability database update. The image has not changed.",
    "scanner_changed": (
        "scanner upgrade (Grype or Syft version changed). The image has not changed."
    ),
}


@dataclass(frozen=True)
class AlertItem:
    """One alert event, with what the message needs. Built by store.py."""

    event_type: str
    cause: str | None
    repository: str
    digest: str
    platform: str
    db_source: str
    finding_id: int | None = None
    severity: str = ""
    vuln_id: str = ""
    package_name: str = ""
    package_version: str = ""
    fix_versions: tuple[str, ...] = ()
    known_exploited: bool = False
    old_value: Mapping[str, Any] | None = None
    new_value: Mapping[str, Any] | None = None


def _baseline_line(item: AlertItem) -> str:
    v = item.new_value or {}
    counts = v.get("by_severity") or {}
    # Most severe first. Never rely on the stored key order: Postgres JSONB reorders keys.
    by = ", ".join(f"{counts[s]} {s.lower()}" for s in SEVERITY_ORDER if counts.get(s))
    return (
        f"  Baseline: first scan, {v.get('total', 0)} findings"
        f"{f' ({by})' if by else ''}, {v.get('known_exploited', 0)} known exploited"
    )


def _tag(item: AlertItem) -> str:
    if item.event_type == "SEVERITY_CHANGED":
        old = (item.old_value or {}).get("severity", "?")
        new = (item.new_value or {}).get("severity", "?")
        return f"severity {old} -> {new}"
    return {"NEW": "new", "FIX_AVAILABLE": "fix now available", "KEV_ADDED": "now known exploited"}[
        item.event_type
    ]


def _finding_line(items: Sequence[AlertItem]) -> str:
    f = items[0]
    fix = f" -> fixed in {', '.join(f.fix_versions)}" if f.fix_versions else " (no fix yet)"
    kev = "  (known exploited)" if f.known_exploited else ""
    tags = ", ".join(_tag(i) for i in items)
    return (
        f"  {f.severity.upper():<9} {f.vuln_id}  {f.package_name} {f.package_version}{fix}"
        f"{kev}  [{tags}]"
    )


def build_message(items: Sequence[AlertItem]) -> str:
    """One grouped message: per image, one line per finding and one line per baseline."""
    by_image: dict[tuple[str, str, str], list[AlertItem]] = defaultdict(list)
    for item in items:
        by_image[(item.repository, item.digest, item.platform)].append(item)

    issues = {(i.repository, i.digest, i.finding_id) for i in items if i.finding_id is not None}
    baselines = sum(i.event_type == "BASELINE" for i in items)
    header = f"Image Watchtower: {len(issues)} new issue(s) in {len(by_image)} image(s)"
    if baselines:
        header += f", {baselines} first scan(s)"
    lines = [header]

    for (repo, digest, platform), group in by_image.items():
        frozen = any(i.db_source == "frozen-demo" for i in group)
        label = "  [FROZEN DEMO DATABASE]" if frozen else ""
        lines.append(f"{repo}@{digest[:19]}...  {platform}{label}")
        lines.extend(_baseline_line(i) for i in group if i.event_type == "BASELINE")

        per_finding: dict[int, list[AlertItem]] = defaultdict(list)
        for i in group:
            if i.finding_id is not None:
                per_finding[i.finding_id].append(i)
        finding_lines = [_finding_line(v) for v in per_finding.values()]
        lines.extend(finding_lines[:MAX_LINES_PER_IMAGE])
        if len(finding_lines) > MAX_LINES_PER_IMAGE:
            lines.append(f"  ...and {len(finding_lines) - MAX_LINES_PER_IMAGE} more")

        causes = sorted({i.cause for i in group if i.cause})
        lines.extend(f"  Cause: {CAUSE_TEXT[c]}" for c in causes)

    text = printable("\n".join(lines))  # package names are untrusted; keeps newlines
    if len(text) > MAX_MESSAGE_CHARS:
        text = text[: MAX_MESSAGE_CHARS - 40] + "\n...(message truncated)"
    return text


class Notifier(Protocol):
    def send(self, text: str) -> None: ...


class StdoutNotifier:
    def __init__(self, out: IO[str] | None = None) -> None:
        self.out = out

    def send(self, text: str) -> None:
        print(text, file=self.out or sys.stdout, flush=True)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class WebhookNotifier:
    """Slack-compatible JSON ({"text": ...}). The URL is a secret: never printed."""

    def __init__(self, url: str, timeout: float = WEBHOOK_TIMEOUT_S) -> None:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if not host or not (
            parts.scheme == "https" or (parts.scheme == "http" and _is_loopback(host))
        ):
            raise InvalidInput("webhook URL must be https (plain http only for localhost)")
        self._url = url
        self.timeout = timeout

    def send(self, text: str) -> None:
        body = json.dumps({"text": text}).encode()
        req = urllib.request.Request(  # noqa: S310 -- scheme checked in __init__
            self._url, data=body, method="POST", headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                status = resp.status
        except urllib.error.HTTPError as e:
            raise AlertFailed(f"webhook answered HTTP {e.code}; alerts kept for retry") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            reason = type(getattr(e, "reason", e)).__name__
            raise AlertFailed(f"webhook unreachable ({reason}); alerts kept for retry") from None
        if not 200 <= status < 300:
            raise AlertFailed(f"webhook answered HTTP {status}; alerts kept for retry")


def notifier_from_env(environ: Mapping[str, str], out: IO[str] | None = None) -> Notifier:
    kind = environ.get("IMGWATCH_NOTIFIER", "stdout")
    if kind == "stdout":
        return StdoutNotifier(out)
    if kind == "webhook":
        url = environ.get("IMGWATCH_WEBHOOK_URL", "")
        if not url:
            raise InvalidInput("IMGWATCH_NOTIFIER=webhook needs IMGWATCH_WEBHOOK_URL")
        return WebhookNotifier(url)
    raise InvalidInput(f"unknown IMGWATCH_NOTIFIER {kind[:20]!r} (stdout or webhook)")
