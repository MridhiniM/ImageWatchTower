"""The nightly run (SPEC section 5.1): update the DB, scan each image, save, notify."""

import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import IO

from imgwatch import store
from imgwatch.config import Settings, WatchItem
from imgwatch.notify import Notifier, build_message
from imgwatch.proc import (
    EXIT_ALERT,
    EXIT_DB,
    EXIT_OK,
    EXIT_SCAN_FAILED,
    AlertFailed,
    ImgwatchError,
    InvalidInput,
    StateDatabaseError,
    printable,
    short_error,
    worst_exit,
)
from imgwatch.sbom import Sbom, create_sbom, parse_reference, parse_syft, syft_version
from imgwatch.scanner import ScanResult, scan_sbom, update_db


@dataclass(frozen=True)
class Scanned:
    sbom: Sbom
    reused: bool
    result: ScanResult


def frozen_banner(settings: Settings) -> str:
    return (
        f"*** FROZEN DEMO DATABASE, built {settings.frozen_built or 'unknown'}: "
        "this is NOT today's vulnerability data ***"
    )


def scan_item(
    item: WatchItem, settings: Settings, sf: store.SessionFactory, syft_ver: str
) -> Scanned:
    ref = parse_reference(item.image)
    reuse = store.find_reusable_sbom(sf, ref, item.platform, syft_ver)
    if reuse is not None:
        sbom = parse_syft(reuse.document, item.platform)
        return Scanned(sbom, True, scan_sbom(sbom, settings))
    sbom = create_sbom(item.image, item.platform, settings)
    return Scanned(sbom, False, scan_sbom(sbom, settings))


def _describe(saved: store.Saved) -> str:
    if saved.baseline:
        return "BASELINE (first scan)"
    if not saved.event_counts:
        return "no changes"
    parts = [f"{n} {t}" for t, n in sorted(saved.event_counts.items())]
    return ", ".join(parts) + f"  cause={saved.cause}"


def run_once(
    settings: Settings,
    items: Sequence[WatchItem],
    sf: store.SessionFactory,
    notifier: Notifier,
    out: IO[str] = sys.stdout,
    err: IO[str] = sys.stderr,
) -> int:
    """Returns the exit code. Postgres failures raise StateDatabaseError (exit 5)."""
    if settings.frozen:
        if store.current_database(sf) != store.DEMO_DATABASE:
            raise InvalidInput(
                f"--frozen-db only runs against the {store.DEMO_DATABASE} database "
                "(use IMGWATCH_DEMO_DATABASE_URL, or make demo-monday)"
            )
        print(frozen_banner(settings), file=out)

    run_id = store.start_run(sf)
    print(f"Run {run_id}: {len(items)} image(s), DB source: {settings.db_source}", file=out)
    codes: list[int] = []
    failed = 0

    try:
        if not settings.frozen:
            update_db(settings, out=err)
        syft_ver = syft_version(settings)
    except ImgwatchError as e:
        print(f"imgwatch: error: {printable(e.message)}", file=err)
        store.finish_run(sf, run_id, len(items), 0, e.exit_code)
        return e.exit_code

    for item in items:
        started = store.now()
        label = f"{item.image}  {item.platform}"
        try:
            scanned = scan_item(item, settings, sf, syft_ver)
            saved = store.save_scan(
                sf,
                run_id=run_id,
                target=item.image,
                platform=item.platform,
                sbom=scanned.sbom,
                sbom_reused=scanned.reused,
                result=scanned.result,
                settings=settings,
                started_at=started,
            )
        except StateDatabaseError:
            raise  # nothing else can be recorded; the run is marked abandoned next time
        except ImgwatchError as e:
            failed += 1
            codes.append(e.exit_code if e.exit_code == EXIT_DB else EXIT_SCAN_FAILED)
            store.save_failed_scan(
                sf,
                run_id=run_id,
                target=item.image,
                platform=item.platform,
                error=f"{e.message}: {e.detail}" if e.detail else e.message,
                settings=settings,
                started_at=started,
            )
            print(f"  FAILED  {label}: {printable(e.message)}", file=out)
            if e.exit_code == EXIT_DB:
                print("  stopping: the vulnerability DB cannot be trusted for any image", file=out)
                break
            continue
        except Exception as e:  # noqa: BLE001 -- one bad image never stops the others (5.5)
            failed += 1
            codes.append(EXIT_SCAN_FAILED)
            message = short_error(e)
            store.save_failed_scan(  # if Postgres itself is gone, this raises: exit 5
                sf,
                run_id=run_id,
                target=item.image,
                platform=item.platform,
                error=message,
                settings=settings,
                started_at=started,
            )
            print(f"  FAILED  {label}: {message}", file=out)
            continue
        sbom_note = (
            f"SBOM reused (syft {scanned.sbom.syft_version})"
            if scanned.reused
            else f"SBOM created (syft {scanned.sbom.syft_version})"
        )
        print(
            f"  ok      {label}\n"
            f"          {scanned.sbom.repository}@{scanned.sbom.manifest_digest}\n"
            f"          {sbom_note}; grype {scanned.result.grype_version}, DB built "
            f"{scanned.result.db_built_at:%Y-%m-%d %H:%M} UTC; {saved.findings_open} findings; "
            f"{_describe(saved)}; {saved.alerts} alert(s)",
            file=out,
        )

    if EXIT_DB not in codes:
        try:
            sent = store.send_alerts(sf, notifier, build_message)
            print(f"Alerts: {sent} event(s) sent", file=out)
        except AlertFailed as e:
            codes.append(EXIT_ALERT)
            print(f"imgwatch: error: {printable(e.message)}", file=err)

    exit_code = worst_exit(codes or [EXIT_OK])
    store.finish_run(sf, run_id, len(items), failed, exit_code)
    print(f"Run {run_id} finished: {failed} of {len(items)} failed, exit {exit_code}", file=out)
    return exit_code
