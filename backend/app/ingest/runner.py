"""ZeroPulse sync orchestrator: runs feeds in deterministic merge order and updates sync_runs/watchlists.

Author: @x4bhi (https://github.com/x4bhi)
Copyright (c) 2026 x4bhi.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import re
import threading
from typing import Any

import httpx

from app.config import Settings
from app.db import get_conn, refresh_affected_cache, utc_now_iso
from app.ingest.cisa_kev import sync_cisa_kev
from app.ingest.cvelist_v5 import (
    cve_id_to_cvelist_raw_url,
    hydrate_missing_from_cvelist_v5,
    ingest_cvelist_v5_record,
    sync_cvelist_v5,
)
from app.ingest.exploits import sync_exploits
from app.ingest.first_epss import ingest_epss_records, sync_first_epss
from app.ingest.geo import resolve_assigner_geo, sync_cna_directory
from app.ingest.nvd import ingest_nvd_payload, sync_nvd
from app.ingest.osv import ingest_osv_vuln, sync_osv
from app.ingest.remediation import enrich_cve_vendor_advisories, sync_redhat_advisories
from app.services.watchlist import evaluate_all_watchlists

ALL_FEEDS = (
    "cvelist_v5",
    "nvd",
    "cisa_kev",
    "first_epss",
    "osv",
    "exploits",
    "hydrate_db",
    "redhat",
    "geo_cna",
)
_SYNC_LOCK = threading.Lock()
CVE_EXACT_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def is_sync_running() -> bool:
    return _SYNC_LOCK.locked()


def run_sync_feeds(
    settings: Settings,
    feeds: list[str],
    nvd_days: int = 14,
    nvd_max_pages: int = 3,
    cvelist_limit: int = 150,
    osv_limit: int = 50,
) -> list[dict[str, Any]]:
    """Execute requested feeds sequentially under a single lock so SQLite writes stay serial and safe."""
    ordered = [f for f in ALL_FEEDS if f in set(feeds)]
    results: list[dict[str, Any]] = []

    with _SYNC_LOCK:
        for feed_name in ordered:
            started_at = utc_now_iso()
            with get_conn(settings.db_path) as conn:
                cur = conn.execute(
                    """
                    INSERT INTO sync_runs (feed_name, status, started_at)
                    VALUES (?, 'running', ?)
                    """,
                    (feed_name, started_at),
                )
                run_id = cur.lastrowid

            try:
                with get_conn(settings.db_path) as conn:
                    if feed_name == "cisa_kev":
                        res = sync_cisa_kev(conn, settings)
                    elif feed_name == "first_epss":
                        res = sync_first_epss(conn, settings)
                    elif feed_name == "nvd":
                        res = sync_nvd(conn, settings, days=nvd_days, max_pages=nvd_max_pages)
                    elif feed_name == "cvelist_v5":
                        res = sync_cvelist_v5(conn, settings, limit=cvelist_limit)
                    elif feed_name == "osv":
                        res = sync_osv(conn, settings, limit=osv_limit)
                    elif feed_name == "exploits":
                        res = sync_exploits(conn, settings)
                    elif feed_name == "hydrate_db":
                        res = hydrate_missing_from_cvelist_v5(conn, settings, limit=cvelist_limit)
                    elif feed_name == "redhat":
                        res = sync_redhat_advisories(conn, settings)
                    elif feed_name == "geo_cna":
                        res = sync_cna_directory(conn, settings)
                    else:
                        raise ValueError(f"Unknown feed: {feed_name}")

                    finished_at = utc_now_iso()
                    conn.execute(
                        """
                        UPDATE sync_runs
                        SET status = 'success', finished_at = ?, items_processed = ?,
                            items_upserted = ?, cursor_value = ?, details = ?
                        WHERE id = ?
                        """,
                        (
                            finished_at,
                            int(res.get("processed", 0)),
                            int(res.get("upserted", 0)),
                            str(res.get("cursor") or ""),
                            str(res.get("details") or ""),
                            run_id,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO sync_state (feed_name, last_success_at, cursor_value, total_synced)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(feed_name) DO UPDATE SET
                            last_success_at = excluded.last_success_at,
                            cursor_value = CASE WHEN excluded.cursor_value != '' THEN excluded.cursor_value ELSE sync_state.cursor_value END,
                            total_synced = sync_state.total_synced + excluded.total_synced
                        """,
                        (
                            feed_name,
                            finished_at,
                            str(res.get("cursor") or ""),
                            int(res.get("upserted", 0)),
                        ),
                    )
                    results.append({"feed": feed_name, "status": "success", **res})
            except Exception as exc:
                finished_at = utc_now_iso()
                with get_conn(settings.db_path) as conn:
                    conn.execute(
                        """
                        UPDATE sync_runs
                        SET status = 'error', finished_at = ?, error_message = ?
                        WHERE id = ?
                        """,
                        (finished_at, str(exc), run_id),
                    )
                results.append({"feed": feed_name, "status": "error", "error": str(exc)})

        with get_conn(settings.db_path) as conn:
            evaluate_all_watchlists(conn)

    return results


def hydrate_single_cve(settings: Settings, raw_cve_id: str) -> bool:
    """On-demand lookup and enrichment of a single CVE ID across CVEListV5, NVD, EPSS, and OSV."""
    cve_id = raw_cve_id.strip().upper()
    if not CVE_EXACT_RE.fullmatch(cve_id):
        return False

    headers = {"Accept": "application/json"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    nvd_headers: dict[str, str] = {}
    if settings.nvd_api_key:
        nvd_headers["apiKey"] = settings.nvd_api_key

    def _fetch_v5() -> dict[str, Any] | None:
        url = cve_id_to_cvelist_raw_url(cve_id, settings.cvelist_raw_base_url)
        with httpx.Client(timeout=10.0, headers=headers, follow_redirects=True) as client:
            r = client.get(url)
            return r.json() if r.status_code == 200 else None

    def _fetch_nvd() -> dict[str, Any] | None:
        with httpx.Client(timeout=12.0, headers=nvd_headers, follow_redirects=True) as client:
            r = client.get(settings.nvd_api_url, params={"cveId": cve_id})
            return r.json() if r.status_code == 200 else None

    def _fetch_epss() -> list[tuple[str, float, float, str]]:
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            r = client.get(settings.first_epss_api_url, params={"cve": cve_id})
            if r.status_code != 200:
                return []
            out: list[tuple[str, float, float, str]] = []
            for item in r.json().get("data") or []:
                try:
                    out.append(
                        (
                            str(item["cve"]),
                            float(item["epss"]),
                            float(item["percentile"]),
                            str(item.get("date") or ""),
                        )
                    )
                except (KeyError, TypeError, ValueError):
                    continue
            return out

    def _fetch_osv() -> dict[str, Any] | None:
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            r = client.get(f"{settings.osv_api_url}/vulns/{cve_id}")
            return r.json() if r.status_code == 200 else None

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_v5 = pool.submit(_fetch_v5)
        f_nvd = pool.submit(_fetch_nvd)
        f_epss = pool.submit(_fetch_epss)
        f_osv = pool.submit(_fetch_osv)

        v5_data = None
        nvd_data = None
        epss_rows: list[tuple[str, float, float, str]] = []
        osv_data = None
        for fut_name, fut in (("v5", f_v5), ("nvd", f_nvd), ("epss", f_epss), ("osv", f_osv)):
            try:
                val = fut.result()
                if fut_name == "v5":
                    v5_data = val
                elif fut_name == "nvd":
                    nvd_data = val
                elif fut_name == "epss":
                    epss_rows = val
                elif fut_name == "osv":
                    osv_data = val
            except Exception:
                continue

    if not v5_data and not (nvd_data and (nvd_data.get("vulnerabilities") or [])):
        return False

    with get_conn(settings.db_path) as conn:
        if v5_data:
            ingest_cvelist_v5_record(conn, v5_data)
        if nvd_data and (nvd_data.get("vulnerabilities") or []):
            ingest_nvd_payload(conn, nvd_data)
        if epss_rows:
            ingest_epss_records(conn, epss_rows)
        if osv_data:
            ingest_osv_vuln(conn, cve_id, osv_data)
        refresh_affected_cache(conn, [cve_id])
        enrich_cve_vendor_advisories(conn, cve_id, settings)
        row_assigner = conn.execute(
            "SELECT assigner FROM cves WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        if row_assigner and row_assigner["assigner"]:
            country, org_name = resolve_assigner_geo(conn, row_assigner["assigner"])
            if country:
                conn.execute(
                    "UPDATE cves SET cna_country = ?, cna_org = ? WHERE cve_id = ?",
                    (country, org_name, cve_id),
                )
        evaluate_all_watchlists(conn)
    return True
