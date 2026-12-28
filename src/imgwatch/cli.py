"""Command-line entry point (SPEC section 7)."""

import argparse
import os
import sys
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import IO

from imgwatch import __version__
from imgwatch.config import (
    DEFAULT_PLATFORM,
    Settings,
    database_url,
    frozen_settings,
    load_settings,
    load_watchlist,
)
from imgwatch.proc import (
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_SCAN_FAILED,
    ImgwatchError,
    InvalidInput,
    printable,
    short_error,
)
from imgwatch.sbom import Sbom, create_sbom, parse_reference, validate_platform
from imgwatch.scanner import Finding, ScanResult, Severity, scan_sbom, update_db

SEVERITY_CHOICES = [s.value.lower() for s in Severity if s is not Severity.UNKNOWN]
STALE_AFTER = timedelta(hours=26)  # SPEC 5.5


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="imgwatch",
        description="Keep an SBOM per container image and re-check it for new vulnerabilities.",
        epilog="Exit codes: 0 ok, 1 --fail-on reached, 2 usage, 3 scan failed, "
        "4 vulnerability DB problem, 5 state database unavailable, 6 alert not sent. "
        "When several apply: 2 > 5 > 4 > 3 > 6.",
    )
    parser.add_argument("--version", action="version", version=f"imgwatch {__version__}")
    sub = parser.add_subparsers(dest="command")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-v", "--verbose", action="store_true", help="show tool error details")
    frozen = argparse.ArgumentParser(add_help=False)
    frozen.add_argument(
        "--frozen-db",
        type=Path,
        metavar="PATH",
        help="DEMO ONLY: read the frozen vulnerability DB in PATH (SPEC section 15)",
    )

    scan = sub.add_parser(
        "scan",
        parents=[common, frozen],
        help="scan one image from its registry and print its findings (no database)",
    )
    scan.add_argument("image", help="image reference, e.g. nginx:1.21.6")
    scan.add_argument(
        "--platform",
        default=DEFAULT_PLATFORM,
        help=f"os/arch to scan (default: {DEFAULT_PLATFORM}, what the GKE node runs)",
    )
    scan.add_argument(
        "--fail-on", choices=SEVERITY_CHOICES, help="exit 1 if any finding is this severe"
    )

    run = sub.add_parser(
        "run", parents=[common, frozen], help="scan the watchlist, record changes, send alerts"
    )
    run.add_argument("--watchlist", type=Path, default=Path("watchlist.yaml"))

    diff = sub.add_parser("diff", parents=[common], help="show what changed for one image")
    diff.add_argument("image", help="image reference; add @sha256:... to pick one digest")
    diff.add_argument("--platform", default=DEFAULT_PLATFORM)
    diff.add_argument("--all", action="store_true", help="every event, not just the last scan")

    sub.add_parser("db-status", parents=[common], help="last run, data age, unsent alerts")
    serve = sub.add_parser("serve", parents=[common], help="read-only dashboard and API (no login)")
    serve.add_argument(
        "--host",
        default="127.0.0.1",
        help="address to listen on (default 127.0.0.1; there is no login, so keep it local)",
    )
    serve.add_argument("--port", type=int, default=8000)
    sub.add_parser(
        "db-init",
        parents=[common],
        help="create/update the API's read-only login (needs migrations first)",
    )
    return parser


def _table(headers: list[str], rows: list[list[str]], out: IO[str]) -> None:
    rows = [[printable(c) for c in r] for r in rows]
    widths = [max([len(h), *(len(r[i]) for r in rows)]) for i, h in enumerate(headers)]
    for r in [headers, *rows]:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip(), file=out)


def _row(f: Finding) -> list[str]:
    fixed = ", ".join(f.fix_versions) if f.fix_versions else f"({f.fix_state})"
    epss = f"{f.epss:.3f}" if f.epss is not None else "-"
    return [
        f.severity.value.upper(),
        f.vuln_id,
        f.package_name,
        f.package_version,
        fixed,
        "yes" if f.known_exploited else "",
        epss,
    ]


def print_report(sbom: Sbom, result: ScanResult, out: IO[str]) -> None:
    index = ", ".join(sbom.repo_digests) or "-"
    print(f"Image:     {sbom.image_ref}", file=out)
    print(f"Platform:  {sbom.platform}", file=out)
    print(f"Manifest:  {sbom.manifest_digest}", file=out)
    print(f"Pulled as: {index}", file=out)
    print(
        f"Tools:     syft {sbom.syft_version}, grype {result.grype_version}; "
        f"DB schema {result.db_schema} built {result.db_built_at:%Y-%m-%d %H:%M} UTC",
        file=out,
    )
    print(f"Packages:  {sbom.package_count}", file=out)
    print(file=out)

    headers = ["SEVERITY", "ID", "PACKAGE", "INSTALLED", "FIXED IN", "KEV", "EPSS"]
    _table(headers, [_row(f) for f in result.findings], out)

    counts = {s: 0 for s in Severity}
    for f in result.findings:
        counts[f.severity] += 1
    kev = sum(f.known_exploited for f in result.findings)
    summary = ", ".join(f"{n} {s.value.lower()}" for s, n in counts.items() if n)
    print(file=out)
    print(f"{len(result.findings)} findings ({summary or 'none'}); {kev} known exploited", file=out)


def _settings(args: argparse.Namespace) -> Settings:
    settings = load_settings()
    if getattr(args, "frozen_db", None):
        settings = frozen_settings(settings, args.frozen_db)
    return settings


def cmd_scan(args: argparse.Namespace, out: IO[str]) -> int:
    from imgwatch.runner import frozen_banner

    settings = _settings(args)
    if settings.frozen:
        print(frozen_banner(settings), file=out)
    else:
        update_db(settings)
    sbom = create_sbom(args.image, args.platform, settings)
    result = scan_sbom(sbom, settings)
    print_report(sbom, result, out)
    if args.fail_on:
        threshold = Severity.parse(args.fail_on).rank
        if any(f.severity.rank <= threshold for f in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK


def cmd_run(args: argparse.Namespace, out: IO[str]) -> int:
    from imgwatch import store
    from imgwatch.notify import notifier_from_env
    from imgwatch.runner import run_once

    settings = _settings(args)
    items = load_watchlist(args.watchlist)
    notifier = notifier_from_env(os.environ, out)
    sf = store.make_sessionmaker(database_url())
    return run_once(settings, items, sf, notifier, out=out)


def _change(old: object, new: object) -> str:
    if isinstance(old, dict) and isinstance(new, dict):
        return ", ".join(f"{k}: {old.get(k, '-')} -> {new.get(k, '-')}" for k in new)
    return ""


def cmd_diff(args: argparse.Namespace, out: IO[str]) -> int:
    from imgwatch import store

    ref = parse_reference(args.image)
    validate_platform(args.platform)
    sf = store.make_sessionmaker(database_url())
    h = store.image_history(sf, ref, args.platform, args.all)
    if h is None:
        print(f"no scans recorded for {ref.repository} ({args.platform})", file=out)
        return EXIT_OK
    print(f"{h.repository}@{h.digest}  {h.platform}", file=out)
    for label, sc in zip(("Latest scan  ", "Previous scan"), h.scans[:2], strict=False):
        built = f"{sc.db_built_at:%Y-%m-%d %H:%M} UTC" if sc.db_built_at else "?"
        source = "FROZEN DEMO DB" if sc.db_source == "frozen-demo" else "live DB"
        reused = "SBOM reused" if sc.sbom_reused else "SBOM created"
        print(
            f"{label}  #{sc.id}  {sc.finished_at:%Y-%m-%d %H:%M} UTC  {source} built {built}; "
            f"grype {sc.grype_version}, syft {sc.syft_version}; {reused}",
            file=out,
        )
    print(file=out)
    if not h.events:
        print("No change events.", file=out)
        return EXIT_OK
    rows = []
    for e in h.events:
        if e.type == "BASELINE":
            v = e.new_value or {}
            what = f"{v.get('total', 0)} findings, {v.get('known_exploited', 0)} known exploited"
        else:
            what = _change(e.old_value, e.new_value) if e.type != "NEW" else ""
        sent = "sent" if e.notified else ("pending" if e.alert else "")
        rows.append(
            [
                f"#{e.scan_id}",
                e.type,
                e.cause or "",
                e.severity.upper(),
                e.vuln_id,
                e.package,
                what,
                "yes" if e.alert else "",
                sent,
            ]
        )
    headers = ["SCAN", "EVENT", "CAUSE", "SEVERITY", "ID", "PACKAGE", "CHANGE", "ALERT", "SENT"]
    _table(headers, rows, out)
    return EXIT_OK


def cmd_db_status(args: argparse.Namespace, out: IO[str]) -> int:
    from imgwatch import store

    sf = store.make_sessionmaker(database_url())
    st = store.status(sf)
    now = store.now()
    if st.last_run:
        r = st.last_run
        print(
            f"Last run:             #{r.id} {r.status} (exit {r.exit_code}), "
            f"started {r.started_at:%Y-%m-%d %H:%M} UTC",
            file=out,
        )
    else:
        print("Last run:             none", file=out)
    if st.last_success:
        age = now - st.last_success
        warn = "  WARNING: older than 26 hours" if age > STALE_AFTER else ""
        print(f"Last successful scan: {st.last_success:%Y-%m-%d %H:%M} UTC{warn}", file=out)
    else:
        print("Last successful scan: none", file=out)
    if st.live_db_built_at:
        hours = (now - st.live_db_built_at).total_seconds() / 3600
        built = f"{st.live_db_built_at:%Y-%m-%d %H:%M} UTC"
        print(f"Vulnerability DB:     built {built} ({hours:.0f} h old)", file=out)
    print(f"Open findings:        {st.open_findings}", file=out)
    print(f"Unsent alert events:  {st.unsent_alerts}", file=out)
    return EXIT_OK


def cmd_serve(args: argparse.Namespace, out: IO[str]) -> int:
    import uvicorn

    from imgwatch.api import create_app

    database_url()  # fail now, with a clear message, if it is not set
    uvicorn.run(
        create_app(),
        host=args.host,
        port=args.port,
        server_header=False,
        proxy_headers=False,
        log_level="info",
    )
    return EXIT_OK


def cmd_db_init(args: argparse.Namespace, out: IO[str]) -> int:
    from imgwatch import store

    password = os.environ.get("IMGWATCH_API_DB_PASSWORD", "")
    if not password:
        raise InvalidInput("IMGWATCH_API_DB_PASSWORD is not set (scripts/dev-db-secret.sh)")
    store.ensure_api_user(database_url(), password)
    print(f"read-only login {store.API_USER} is ready (member of {store.READER_ROLE})", file=out)
    return EXIT_OK


COMMANDS = {
    "scan": cmd_scan,
    "run": cmd_run,
    "diff": cmd_diff,
    "db-status": cmd_db_status,
    "db-init": cmd_db_init,
    "serve": cmd_serve,
}


def main(argv: Sequence[str] | None = None, out: IO[str] = sys.stdout) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(out)
        return EXIT_OK
    try:
        return COMMANDS[args.command](args, out)
    except ImgwatchError as e:
        print(f"imgwatch: error: {printable(e.message)}", file=sys.stderr)
        if e.detail and args.verbose:
            print(f"  {printable(e.detail)}", file=sys.stderr)
        elif e.detail:
            print("  (run with -v for details)", file=sys.stderr)
        return e.exit_code
    except Exception as e:  # noqa: BLE001 -- an unexpected crash must not exit 0 or 1
        print(f"imgwatch: internal error: {short_error(e)}", file=sys.stderr)
        return EXIT_SCAN_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
