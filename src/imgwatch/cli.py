"""Command-line entry point (SPEC section 7)."""

import argparse
import sys
from collections.abc import Sequence
from typing import IO

from imgwatch import __version__
from imgwatch.config import DEFAULT_PLATFORM, load_settings
from imgwatch.proc import (
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_SCAN_FAILED,
    ImgwatchError,
    printable,
)
from imgwatch.sbom import Sbom, create_sbom
from imgwatch.scanner import Finding, ScanResult, Severity, scan_sbom, update_db

SEVERITY_CHOICES = [s.value.lower() for s in Severity if s is not Severity.UNKNOWN]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="imgwatch",
        description="Keep an SBOM per container image and re-check it for new vulnerabilities.",
    )
    parser.add_argument("--version", action="version", version=f"imgwatch {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser(
        "scan",
        help="scan one image from its registry and print its findings (no database)",
        description="Exit codes: 0 scanned, 1 --fail-on reached, 2 usage, "
        "3 scan failed, 4 vulnerability DB problem.",
    )
    scan.add_argument("image", help="image reference, e.g. nginx:1.21.6")
    scan.add_argument(
        "--platform",
        default=DEFAULT_PLATFORM,
        help=f"os/arch to scan (default: {DEFAULT_PLATFORM}, what the GKE node runs)",
    )
    scan.add_argument(
        "--fail-on",
        choices=SEVERITY_CHOICES,
        help="exit 1 if any finding is at or above this severity",
    )
    scan.add_argument("-v", "--verbose", action="store_true", help="show tool error details")
    return parser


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
    rows = [[printable(c) for c in _row(f)] for f in result.findings]
    widths = [max([len(h), *(len(r[i]) for r in rows)]) for i, h in enumerate(headers)]
    for r in [headers, *rows]:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip(), file=out)

    counts = {s: 0 for s in Severity}
    for f in result.findings:
        counts[f.severity] += 1
    kev = sum(f.known_exploited for f in result.findings)
    summary = ", ".join(f"{n} {s.value.lower()}" for s, n in counts.items() if n)
    print(file=out)
    print(f"{len(result.findings)} findings ({summary or 'none'}); {kev} known exploited", file=out)


def cmd_scan(args: argparse.Namespace, out: IO[str]) -> int:
    settings = load_settings()
    update_db(settings)
    sbom = create_sbom(args.image, args.platform, settings)
    result = scan_sbom(sbom, settings)
    print_report(sbom, result, out)
    if args.fail_on:
        threshold = Severity.parse(args.fail_on).rank
        if any(f.severity.rank <= threshold for f in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK


def main(argv: Sequence[str] | None = None, out: IO[str] = sys.stdout) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(out)
        return EXIT_OK
    try:
        return cmd_scan(args, out)
    except ImgwatchError as e:
        print(f"imgwatch: error: {printable(e.message)}", file=sys.stderr)
        if e.detail and args.verbose:
            print(f"  {printable(e.detail)}", file=sys.stderr)
        elif e.detail:
            print("  (run with -v for the tool's error)", file=sys.stderr)
        return e.exit_code
    except Exception as e:  # noqa: BLE001 -- an unexpected crash must not exit 0 or 1
        print(f"imgwatch: internal error: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_SCAN_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
