"""FastAPI application entrypoint for ZeroPulse CVE Intelligence.

Author: @x4bhi (https://github.com/x4bhi)
Copyright (c) 2026 x4bhi. Retain original project attribution when redistributing.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.db import get_conn, init_db, utc_now_iso
from app.ingest.remediation import ensure_redhat_cve_synced
from app.ingest.runner import ALL_FEEDS, hydrate_single_cve, is_sync_running, run_sync_feeds
from app.models import (
    AnalyticsResponse,
    CveDetail,
    CveListResponse,
    FacetsResponse,
    RedhatScopeResponse,
    RemediationOverviewResponse,
    ScanImportDetail,
    ScanImportRequest,
    ScanImportSummary,
    SortField,
    SyncRunInfo,
    SyncStatusResponse,
    SyncTriggerRequest,
    WatchlistAlertItem,
    WatchlistCreate,
    WatchlistItem,
)
from app.services.query import (
    CVE_EXACT_RE,
    CveFilterParams,
    export_cves,
    extract_cve_ids,
    get_analytics,
    get_cve_detail,
    get_facets,
    get_redhat_scope,
    get_remediation_overview,
    search_cves,
)
from app.services.scanner_import import (
    get_scan_import_detail,
    import_scan_findings,
    list_scan_imports,
)
from app.services.watchlist import (
    acknowledge_alert,
    create_watchlist,
    delete_watchlist,
    evaluate_all_watchlists,
    list_watchlist_alerts,
    list_watchlists,
)


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        init_db(cfg.db_path)
        if not is_sync_running():
            with get_conn(cfg.db_path) as conn:
                conn.execute(
                    """
                    UPDATE sync_runs
                    SET status = 'error', finished_at = ?, error_message = 'Interrupted before completion'
                    WHERE status = 'running'
                    """,
                    (utc_now_iso(),),
                )
        yield

    app = FastAPI(
        title="ZeroPulse CVE Intelligence API",
        description="Real-time CVE, CISA KEV, FIRST EPSS, SSVC, and vendor remediation API by @x4bhi.",
        version="1.0.0",
        contact={"name": "x4bhi", "url": "https://github.com/x4bhi"},
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def _build_filters(
        q: str = "",
        severity: str = "",
        kev: bool | None = None,
        ransomware: bool | None = None,
        has_poc: bool | None = None,
        has_nuclei: bool | None = None,
        min_cvss: Annotated[float | None, Query(ge=0.0, le=10.0)] = None,
        min_epss: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
        vendor: str = "",
        product: str = "",
        ecosystem: str = "",
        cwe: str = "",
        ssvc: str = "",
        country: str = "",
        remediation_status: str = "",
        advisory_type: str = "",
        vendor_category: str = "",
        date_field: Literal["published", "modified", "patched"] = "published",
        date_from: str = "",
        date_to: str = "",
        include_rejected: bool = False,
        sort: SortField = "published_desc",
        page: int = 1,
        page_size: int = 25,
    ) -> CveFilterParams:
        sevs = [s.strip().upper() for s in severity.split(",") if s.strip()] if severity else None
        return CveFilterParams(
            q=q,
            severities=sevs,
            is_kev=kev,
            kev_ransomware=ransomware,
            has_poc=has_poc,
            has_nuclei=has_nuclei,
            min_cvss=min_cvss,
            min_epss=min_epss,
            vendor=vendor,
            product=product,
            ecosystem=ecosystem,
            cwe=cwe,
            ssvc=ssvc,
            country=country,
            remediation_status=remediation_status,
            advisory_type=advisory_type,
            vendor_category=vendor_category,
            date_field=date_field,
            date_from=date_from,
            date_to=date_to,
            include_rejected=include_rejected,
            sort=sort,
            page=page,
            page_size=page_size,
        )

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "db": str(cfg.db_path)}

    @app.get("/api/cves", response_model=CveListResponse)
    def list_cves(
        q: str = "",
        severity: str = "",
        kev: bool | None = None,
        ransomware: bool | None = None,
        has_poc: bool | None = None,
        has_nuclei: bool | None = None,
        min_cvss: Annotated[float | None, Query(ge=0.0, le=10.0)] = None,
        min_epss: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
        vendor: str = "",
        product: str = "",
        ecosystem: str = "",
        cwe: str = "",
        ssvc: str = "",
        country: str = "",
        remediation_status: str = "",
        advisory_type: str = "",
        vendor_category: str = "",
        date_field: Literal["published", "modified", "patched"] = "published",
        date_from: str = "",
        date_to: str = "",
        include_rejected: bool = False,
        sort: SortField = "published_desc",
        page: Annotated[int, Query(ge=1)] = 1,
        page_size: Annotated[int, Query(ge=1, le=200)] = 25,
    ) -> CveListResponse:
        filters = _build_filters(
            q=q,
            severity=severity,
            kev=kev,
            ransomware=ransomware,
            has_poc=has_poc,
            has_nuclei=has_nuclei,
            min_cvss=min_cvss,
            min_epss=min_epss,
            vendor=vendor,
            product=product,
            ecosystem=ecosystem,
            cwe=cwe,
            ssvc=ssvc,
            country=country,
            remediation_status=remediation_status,
            advisory_type=advisory_type,
            vendor_category=vendor_category,
            date_field=date_field,
            date_from=date_from,
            date_to=date_to,
            include_rejected=include_rejected,
            sort=sort,
            page=page,
            page_size=page_size,
        )
        cve_ids = extract_cve_ids(q or "")[:25]
        with get_conn(cfg.db_path) as conn:
            result = search_cves(conn, filters)
            if cve_ids and cfg.enable_on_demand_hydration:
                placeholders = ", ".join("?" for _ in cve_ids)
                existing_rows = conn.execute(
                    f"SELECT cve_id FROM cves WHERE cve_id IN ({placeholders})",
                    cve_ids,
                ).fetchall()
                existing_ids = {str(r["cve_id"]) for r in existing_rows}
                missing_ids = [cid for cid in cve_ids if cid not in existing_ids]
            else:
                missing_ids = []
        if missing_ids and cfg.enable_on_demand_hydration:
            hydrated_any = False
            for cid in missing_ids[:15]:
                if hydrate_single_cve(cfg, cid):
                    hydrated_any = True
            if hydrated_any:
                with get_conn(cfg.db_path) as conn:
                    result = search_cves(conn, filters)
        return result

    @app.get("/api/cves/export")
    def export_cves_endpoint(
        format: Literal["csv", "json"] = "csv",
        q: str = "",
        severity: str = "",
        kev: bool | None = None,
        ransomware: bool | None = None,
        has_poc: bool | None = None,
        has_nuclei: bool | None = None,
        min_cvss: Annotated[float | None, Query(ge=0.0, le=10.0)] = None,
        min_epss: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
        vendor: str = "",
        product: str = "",
        ecosystem: str = "",
        cwe: str = "",
        ssvc: str = "",
        country: str = "",
        remediation_status: str = "",
        advisory_type: str = "",
        vendor_category: str = "",
        date_field: Literal["published", "modified", "patched"] = "published",
        date_from: str = "",
        date_to: str = "",
        include_rejected: bool = False,
        sort: SortField = "published_desc",
    ) -> Response:
        filters = _build_filters(
            q=q,
            severity=severity,
            kev=kev,
            ransomware=ransomware,
            has_poc=has_poc,
            has_nuclei=has_nuclei,
            min_cvss=min_cvss,
            min_epss=min_epss,
            vendor=vendor,
            product=product,
            ecosystem=ecosystem,
            cwe=cwe,
            ssvc=ssvc,
            country=country,
            remediation_status=remediation_status,
            advisory_type=advisory_type,
            vendor_category=vendor_category,
            date_field=date_field,
            date_from=date_from,
            date_to=date_to,
            include_rejected=include_rejected,
            sort=sort,
        )
        with get_conn(cfg.db_path) as conn:
            media_type, body = export_cves(conn, filters, fmt=format)
        ext = "json" if format == "json" else "csv"
        return Response(
            content=body,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="cves-export.{ext}"'},
        )

    @app.get("/api/cves/{cve_id}", response_model=CveDetail)
    def get_cve(cve_id: str) -> CveDetail:
        with get_conn(cfg.db_path) as conn:
            detail = get_cve_detail(conn, cve_id)
        if not detail and cfg.enable_on_demand_hydration and CVE_EXACT_RE.fullmatch(cve_id.strip()):
            if hydrate_single_cve(cfg, cve_id.strip()):
                with get_conn(cfg.db_path) as conn:
                    detail = get_cve_detail(conn, cve_id)
        if not detail:
            raise HTTPException(status_code=404, detail=f"{cve_id} not found")
        return detail

    @app.post("/api/cves/{cve_id}/refresh", response_model=CveDetail)
    def refresh_cve(cve_id: str) -> CveDetail:
        cid = cve_id.strip().upper()
        if not CVE_EXACT_RE.fullmatch(cid):
            raise HTTPException(status_code=400, detail="Invalid CVE ID format")
        hydrate_single_cve(cfg, cid)
        with get_conn(cfg.db_path) as conn:
            ensure_redhat_cve_synced(conn, cid, cfg)
            detail = get_cve_detail(conn, cid)
        if not detail:
            raise HTTPException(status_code=404, detail=f"{cid} not found upstream")
        return detail

    @app.post("/api/redhat/cves/{cve_id}/sync", response_model=CveDetail)
    def sync_single_redhat_cve(cve_id: str) -> CveDetail:
        cid = cve_id.strip().upper()
        if not CVE_EXACT_RE.fullmatch(cid):
            raise HTTPException(status_code=400, detail="Invalid CVE ID format")
        with get_conn(cfg.db_path) as conn:
            exists = conn.execute("SELECT 1 FROM cves WHERE cve_id = ?", (cid,)).fetchone()
        if not exists:
            hydrate_single_cve(cfg, cid)
        with get_conn(cfg.db_path) as conn:
            ensure_redhat_cve_synced(conn, cid, cfg)
            detail = get_cve_detail(conn, cid)
        if not detail:
            raise HTTPException(status_code=404, detail=f"{cid} not found")
        return detail

    @app.get("/api/redhat/scope", response_model=RedhatScopeResponse)
    def redhat_scope(
        rhel_versions: str = "",
        fix_state: str = "",
        advisory_type: str = "",
        confirmed_only: bool = False,
        q: str = "",
        sort: Literal["published_desc", "patched_desc", "cvss_desc", "epss_desc", "kev_date_desc"] = "published_desc",
        page: Annotated[int, Query(ge=1)] = 1,
        page_size: Annotated[int, Query(ge=1, le=100)] = 20,
    ) -> RedhatScopeResponse:
        # On-demand Red Hat confirmation when searching specific CVE IDs inside the RHEL Scope
        cve_ids = extract_cve_ids(q or "")[:10]
        if cve_ids and cfg.enable_on_demand_hydration:
            with get_conn(cfg.db_path) as conn:
                ph = ",".join("?" for _ in cve_ids)
                in_cves = {r["cve_id"] for r in conn.execute(f"SELECT cve_id FROM cves WHERE cve_id IN ({ph})", cve_ids).fetchall()}
                in_rh = {r["cve_id"] for r in conn.execute(f"SELECT cve_id FROM redhat_advisory_meta WHERE cve_id IN ({ph})", cve_ids).fetchall()}
            for cid in cve_ids:
                if cid not in in_cves:
                    hydrate_single_cve(cfg, cid)
                if cid not in in_rh:
                    with get_conn(cfg.db_path) as conn:
                        ensure_redhat_cve_synced(conn, cid, cfg)

        versions = [v.strip() for v in rhel_versions.split(",") if v.strip()] if rhel_versions else []
        with get_conn(cfg.db_path) as conn:
            return get_redhat_scope(
                conn,
                rhel_versions=versions,
                fix_state=fix_state,
                advisory_type=advisory_type,
                confirmed_only=confirmed_only,
                q=q,
                sort=sort,
                page=page,
                page_size=page_size,
            )

    @app.get("/api/analytics", response_model=AnalyticsResponse)
    def analytics(
        q: str = "",
        severity: str = "",
        kev: bool | None = None,
        ransomware: bool | None = None,
        has_poc: bool | None = None,
        has_nuclei: bool | None = None,
        min_cvss: Annotated[float | None, Query(ge=0.0, le=10.0)] = None,
        min_epss: Annotated[float | None, Query(ge=0.0, le=1.0)] = None,
        vendor: str = "",
        product: str = "",
        ecosystem: str = "",
        cwe: str = "",
        ssvc: str = "",
        country: str = "",
        remediation_status: str = "",
        advisory_type: str = "",
        vendor_category: str = "",
        date_field: Literal["published", "modified", "patched"] = "published",
        date_from: str = "",
        date_to: str = "",
        include_rejected: bool = False,
    ) -> AnalyticsResponse:
        filters = _build_filters(
            q=q,
            severity=severity,
            kev=kev,
            ransomware=ransomware,
            has_poc=has_poc,
            has_nuclei=has_nuclei,
            min_cvss=min_cvss,
            min_epss=min_epss,
            vendor=vendor,
            product=product,
            ecosystem=ecosystem,
            cwe=cwe,
            ssvc=ssvc,
            country=country,
            remediation_status=remediation_status,
            advisory_type=advisory_type,
            vendor_category=vendor_category,
            date_field=date_field,
            date_from=date_from,
            date_to=date_to,
            include_rejected=include_rejected,
        )
        with get_conn(cfg.db_path) as conn:
            return get_analytics(conn, filters)

    @app.get("/api/remediations/overview", response_model=RemediationOverviewResponse)
    def remediation_overview(
        vendor_category: str = "",
        vendor: str = "",
        advisory_type: str = "",
        fix_state: str = "",
        backport_only: bool = False,
        has_release_date: bool = False,
        q: str = "",
        sort: Literal["release_date_desc", "cvss_desc", "status_asc", "vendor_asc", "cve_desc"] = "release_date_desc",
        limit: Annotated[int, Query(ge=1, le=200)] = 80,
    ) -> RemediationOverviewResponse:
        with get_conn(cfg.db_path) as conn:
            return get_remediation_overview(
                conn,
                vendor_category=vendor_category,
                vendor=vendor,
                advisory_type=advisory_type,
                fix_state=fix_state,
                backport_only=backport_only,
                has_release_date=has_release_date,
                q=q,
                sort=sort,
                limit=limit,
            )

    @app.get("/api/facets", response_model=FacetsResponse)
    def facets() -> FacetsResponse:
        with get_conn(cfg.db_path) as conn:
            return get_facets(conn)

    @app.get("/api/sync/status", response_model=SyncStatusResponse)
    def sync_status() -> SyncStatusResponse:
        with get_conn(cfg.db_path) as conn:
            state_rows = {
                r["feed_name"]: dict(r)
                for r in conn.execute("SELECT * FROM sync_state").fetchall()
            }
            recent = [
                SyncRunInfo(**dict(r))
                for r in conn.execute(
                    "SELECT * FROM sync_runs ORDER BY id DESC LIMIT 25"
                ).fetchall()
            ]
        feeds_info = []
        for feed in ALL_FEEDS:
            st = state_rows.get(feed) or {}
            feeds_info.append(
                {
                    "feed_name": feed,
                    "last_success_at": st.get("last_success_at"),
                    "cursor_value": st.get("cursor_value"),
                    "total_synced": st.get("total_synced", 0),
                }
            )
        return SyncStatusResponse(
            is_running=is_sync_running(),
            feeds=feeds_info,
            recent_runs=recent,
        )

    @app.post("/api/sync")
    def trigger_sync(req: SyncTriggerRequest, bg: BackgroundTasks) -> dict[str, str]:
        if is_sync_running():
            raise HTTPException(status_code=409, detail="A feed sync is already in progress")
        bg.add_task(
            run_sync_feeds,
            cfg,
            list(req.feeds),
            req.nvd_days,
            req.nvd_max_pages,
            req.cvelist_limit,
            req.osv_limit,
        )
        return {"status": "started", "feeds": ",".join(req.feeds)}

    @app.get("/api/watchlists", response_model=list[WatchlistItem])
    def get_watchlists() -> list[WatchlistItem]:
        with get_conn(cfg.db_path) as conn:
            return list_watchlists(conn)

    @app.post("/api/watchlists", response_model=WatchlistItem, status_code=201)
    def add_watchlist(req: WatchlistCreate) -> WatchlistItem:
        with get_conn(cfg.db_path) as conn:
            return create_watchlist(conn, req)

    @app.post("/api/watchlists/evaluate")
    def run_watchlist_eval() -> dict[str, int]:
        with get_conn(cfg.db_path) as conn:
            new_alerts = evaluate_all_watchlists(conn)
        return {"new_alerts": new_alerts}

    @app.delete("/api/watchlists/{watchlist_id}")
    def remove_watchlist(watchlist_id: int) -> dict[str, bool]:
        with get_conn(cfg.db_path) as conn:
            deleted = delete_watchlist(conn, watchlist_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Watchlist not found")
        return {"deleted": True}

    @app.get("/api/alerts", response_model=list[WatchlistAlertItem])
    def get_alerts(unacknowledged_only: bool = False) -> list[WatchlistAlertItem]:
        with get_conn(cfg.db_path) as conn:
            return list_watchlist_alerts(conn, only_unacknowledged=unacknowledged_only)

    @app.post("/api/alerts/{alert_id}/ack")
    def ack_alert(alert_id: int) -> dict[str, bool]:
        with get_conn(cfg.db_path) as conn:
            ok = acknowledge_alert(conn, alert_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Alert not found")
        return {"acknowledged": True}

    @app.get("/api/scans", response_model=list[ScanImportSummary])
    def get_scans() -> list[ScanImportSummary]:
        with get_conn(cfg.db_path) as conn:
            return list_scan_imports(conn)

    @app.post("/api/scans/import", response_model=ScanImportDetail, status_code=201)
    def create_scan_import(req: ScanImportRequest) -> ScanImportDetail:
        with get_conn(cfg.db_path) as conn:
            try:
                return import_scan_findings(conn, req.name, req.format, req.content)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/scans/{scan_id}", response_model=ScanImportDetail)
    def get_scan_detail(scan_id: int) -> ScanImportDetail:
        with get_conn(cfg.db_path) as conn:
            detail = get_scan_import_detail(conn, scan_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Scan import not found")
        return detail

    # Optional single-port serving of built frontend bundle
    dist_dir = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
    if dist_dir.exists():
        app.mount("/", StaticFiles(directory=str(dist_dir), html=True), name="spa")

    return app


app = create_app()
