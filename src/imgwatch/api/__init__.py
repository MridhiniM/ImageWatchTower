"""Read-only API, dashboard, health and metrics (SPEC section 7).

There is no login: anyone who can reach the port can read everything. That is why it
listens on 127.0.0.1 by default, compose publishes it on 127.0.0.1 only, and in
Kubernetes it is a ClusterIP Service reached with port-forward.
"""

import os
from collections.abc import Iterator
from datetime import datetime
from importlib.resources import files
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from jinja2 import Environment, PackageLoader, StrictUndefined
from prometheus_client import CollectorRegistry, generate_latest
from prometheus_client.core import GaugeMetricFamily
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from imgwatch import __version__
from imgwatch.api import queries
from imgwatch.models import Image
from imgwatch.notify import SEVERITY_ORDER
from imgwatch.proc import printable
from imgwatch.store import now as store_now

SECURITY_HEADERS = {
    # No JavaScript at all, styles only from our own /static.
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}
SEVERITIES = tuple(SEVERITY_ORDER)
MAX_LIMIT = 500


def _engine(url: str) -> Engine:
    # Read-only at the session level too, and short timeouts so /readyz answers quickly.
    return create_engine(
        url,
        pool_pre_ping=True,
        connect_args={
            "connect_timeout": 2,
            "options": "-c default_transaction_read_only=on -c statement_timeout=5000",
        },
    )


def _ago(value: datetime | None) -> str:
    if value is None:
        return "never"
    seconds = (store_now() - value).total_seconds()
    if seconds < 90:
        return "just now"
    if seconds < 5400:
        return f"{seconds / 60:.0f} min ago"
    if seconds < 172800:
        return f"{seconds / 3600:.0f} h ago"
    return f"{seconds / 86400:.0f} days ago"


def _utc(value: datetime | None) -> str:
    return f"{value:%Y-%m-%d %H:%M} UTC" if value else "-"


def templates() -> Environment:
    env = Environment(
        loader=PackageLoader("imgwatch.api", "templates"),
        autoescape=True,  # every value is HTML-escaped; data is never marked |safe
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["ago"] = _ago
    env.filters["utc"] = _utc
    env.filters["clean"] = lambda v: printable(str(v))
    env.globals.update(severities=SEVERITIES, version=__version__, windows=list(queries.WINDOWS))
    return env


def create_app(database_url: str | None = None) -> FastAPI:
    """No database connection is made here: /healthz works with Postgres down."""
    url = database_url or os.environ.get("IMGWATCH_DATABASE_URL", "")
    app = FastAPI(
        title="Image Watchtower",
        version=__version__,
        docs_url=None,  # no /docs or /redoc: they load outside scripts, which our CSP blocks
        redoc_url=None,
        openapi_url=None,
    )
    state: dict[str, Any] = {}
    env = templates()
    css = (files("imgwatch.api") / "static" / "style.css").read_text()

    def sessions() -> sessionmaker[Session]:
        if not url:
            raise HTTPException(503, "IMGWATCH_DATABASE_URL is not set")
        if "sf" not in state:
            state["sf"] = sessionmaker(_engine(url))
        sf: sessionmaker[Session] = state["sf"]
        return sf

    def db() -> Iterator[Session]:
        with sessions()() as s:
            yield s

    DB = Annotated[Session, Depends(db)]

    @app.middleware("http")
    async def headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.exception_handler(DBAPIError)
    async def database_down(request: Request, exc: DBAPIError) -> Response:
        if request.url.path.startswith("/api/") or request.url.path == "/metrics":
            return JSONResponse({"detail": "database unavailable"}, status_code=503)
        page = env.get_template("error.html").render(
            title="Database unavailable",
            message="The dashboard cannot reach its database, so it cannot show any results. "
            "This is not an all-clear.",
        )
        return HTMLResponse(page, status_code=503)

    def render(name: str, s: Session, **context: Any) -> HTMLResponse:
        return HTMLResponse(env.get_template(name).render(status=queries.status(s), **context))

    # ---- health --------------------------------------------------------------------

    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz() -> str:
        return "ok"  # the process is up; never touches the database

    @app.get("/readyz", response_class=PlainTextResponse)
    def readyz() -> Response:
        try:
            with sessions()() as s:
                s.execute(text("SELECT 1"))
        except (DBAPIError, HTTPException):
            return PlainTextResponse("database unavailable", status_code=503)
        return PlainTextResponse("ready")

    @app.get("/static/style.css")
    def style() -> Response:
        return Response(css, media_type="text/css")

    # ---- dashboard -----------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    def overview_page(s: DB, window: str = "24h") -> HTMLResponse:
        if window not in queries.WINDOWS:
            window = "24h"
        return render("overview.html", s, page="overview", ov=queries.overview(s, window))

    @app.get("/images/{image_id}", response_class=HTMLResponse)
    def image_page(s: DB, image_id: int) -> HTMLResponse:
        detail = queries.image_detail(s, image_id)
        if detail is None:
            raise HTTPException(404, "no such image")
        return render("image.html", s, page="image", d=detail)

    @app.get("/runs", response_class=HTMLResponse)
    def runs_page(s: DB) -> HTMLResponse:
        return render("runs.html", s, page="runs", runs=queries.runs(s))

    # ---- JSON API ------------------------------------------------------------------

    Limit = Annotated[int, Query(ge=1, le=MAX_LIMIT)]

    def image_json(name: queries.ImageName) -> dict[str, Any]:
        return {
            "id": name.id,
            "name": name.readable,
            "repository": name.repository,
            "digest": name.digest,
            "platform": name.platform,
            "tag": name.tag,
        }

    @app.get("/api/images")
    def api_images(s: DB) -> list[dict[str, Any]]:
        return [
            {
                **image_json(r.image),
                "open_findings": r.open_by_severity,
                "known_exploited": r.known_exploited,
                "last_scan": r.last_scan,
                "last_status": r.last_status,
                "db_source": r.db_source,
                "simulated": r.simulated,
            }
            for r in queries.image_rows(s)
        ]

    @app.get("/api/images/{image_id}")
    def api_image(s: DB, image_id: int) -> dict[str, Any]:
        d = queries.image_detail(s, image_id, event_limit=0)
        if d is None:
            raise HTTPException(404, "no such image")
        return {
            **image_json(d.image),
            "digests": [{"kind": k, "repository": r, "digest": dg} for k, r, dg in d.digests],
            "scans": [
                {
                    "id": sc.id,
                    "status": sc.status,
                    "finished_at": sc.finished_at,
                    "db_source": sc.db_source,
                    "db_built_at": sc.db_built_at,
                    "grype_version": sc.grype_version,
                    "syft_version": sc.syft_version,
                    "sbom_reused": sc.sbom_reused,
                    "simulated": sc.simulated,
                    "error": sc.error,
                }
                for sc in d.scans
            ],
        }

    @app.get("/api/images/{image_id}/findings")
    def api_findings(
        s: DB,
        image_id: int,
        severity: Annotated[str | None, Query(pattern="^(" + "|".join(SEVERITIES) + ")$")] = None,
        fixable: bool | None = None,
        limit: Limit = 100,
    ) -> list[dict[str, Any]]:
        if s.get(Image, image_id) is None:
            raise HTTPException(404, "no such image")
        return [
            {
                "vuln_id": f.vuln_id,
                "package_name": f.package_name,
                "package_version": f.package_version,
                "package_type": f.package_type,
                "severity": f.severity,
                "fix_state": f.fix_state,
                "fix_versions": f.fix_versions,
                "known_exploited": f.known_exploited,
                "epss": f.epss,
                "risk": f.risk,
            }
            for f in queries.findings(s, image_id, severity, fixable, limit)
        ]

    @app.get("/api/images/{image_id}/sbom")
    def api_sbom(s: DB, image_id: int) -> dict[str, Any]:
        doc = queries.sbom_document(s, image_id)
        if doc is None:
            raise HTTPException(404, "no SBOM for this image")
        return doc

    @app.get("/api/events")
    def api_events(
        s: DB, since: datetime | None = None, limit: Limit = 100
    ) -> list[dict[str, Any]]:
        return [
            {
                "id": e.id,
                "type": e.type,
                "cause": e.cause,
                "image_id": i.id,
                "repository": i.repository,
                "digest": i.digest,
                "finding_id": e.finding_id,
                "old_value": e.old_value,
                "new_value": e.new_value,
                "alert": e.alert,
                "created_at": e.created_at,
                "notified_at": e.notified_at,
            }
            for e, i in queries.events_since(s, since, limit)
        ]

    @app.get("/api/runs")
    def api_runs(s: DB, limit: Limit = 50) -> list[dict[str, Any]]:
        return [
            {
                "id": r.run.id,
                "status": r.run.status,
                "started_at": r.run.started_at,
                "finished_at": r.run.finished_at,
                "images_total": r.run.images_total,
                "images_failed": r.run.images_failed,
                "exit_code": r.run.exit_code,
                "failed_scans": [{"target": sc.target, "error": sc.error} for sc in r.failed_scans],
            }
            for r in queries.runs(s, limit)
        ]

    # ---- metrics (computed from Postgres: the scanner is short-lived) -----------------

    @app.get("/metrics")
    def metrics(s: DB) -> Response:
        m = queries.metrics(s)
        t = store_now()

        class Collector:
            def collect(self) -> Iterator[GaugeMetricFamily]:
                if m["last_success"] is not None:
                    yield GaugeMetricFamily(
                        "imgwatch_last_success_timestamp_seconds",
                        "Unix time of the last successful scan",
                        value=m["last_success"].timestamp(),
                    )
                yield GaugeMetricFamily(
                    "imgwatch_images_active",
                    "Images scanned successfully in the latest completed run",
                    value=m["images_active"],
                )
                fam = GaugeMetricFamily(
                    "imgwatch_findings_open", "Open findings by severity", labels=["severity"]
                )
                for sev, n in m["findings_open"].items():
                    fam.add_metric([sev.lower()], n)
                yield fam
                yield GaugeMetricFamily(
                    "imgwatch_scan_failures",
                    "Failed scans in the latest completed run",
                    value=m["scan_failures"],
                )
                if m["live_db_built_at"] is not None:
                    yield GaugeMetricFamily(
                        "imgwatch_vulnerability_db_age_seconds",
                        "Age of the newest live vulnerability DB used by a successful scan",
                        value=(t - m["live_db_built_at"]).total_seconds(),
                    )

        registry = CollectorRegistry(auto_describe=False)
        registry.register(Collector())
        return Response(generate_latest(registry), media_type="text/plain; version=0.0.4")

    return app
