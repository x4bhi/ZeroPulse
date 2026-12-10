"""NVD API v2.0 incremental CVE ingester."""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from app.config import Settings
from app.db import refresh_affected_cache, utc_now_iso
from app.ingest.common import (
    CWE_ID_RE,
    merge_cvss_entries,
    merge_references,
    normalize_cve_id,
    normalize_ssvc_content,
    parse_cpe_applicability_nodes,
    sync_poc_flags,
    upsert_affected_rows,
    upsert_cwes,
    upsert_ssvc,
)
from app.ingest.remediation import extract_remediations_for_cves
from app.ingest.geo import apply_geo_attribution
from app.services.cvss import CvssEntry, normalize_severity


def _format_nvd_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _extract_nvd_cvss(metrics: dict[str, Any]) -> list[CvssEntry]:
    entries: list[CvssEntry] = []
    metric_keys = [
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ]
    for key, default_ver in metric_keys:
        for item in metrics.get(key) or []:
            data = item.get("cvssData") or {}
            raw_score = data.get("baseScore")
            if raw_score is None:
                continue
            try:
                score = float(raw_score)
            except (TypeError, ValueError):
                continue
            version = str(data.get("version") or default_ver)
            raw_sev = data.get("baseSeverity") or item.get("baseSeverity")
            entries.append(
                CvssEntry(
                    version=version,
                    score=score,
                    severity=normalize_severity(raw_sev, score, version),
                    vector=str(data.get("vectorString") or ""),
                    source=str(item.get("source") or "nvd@nist.gov"),
                    entry_type=str(item.get("type") or "Secondary"),
                )
            )
    return entries


def ingest_nvd_payload(conn: sqlite3.Connection, payload: dict[str, Any]) -> dict[str, Any]:
    """Parse and upsert an NVD API 2.0 response payload into SQLite."""
    vulns = payload.get("vulnerabilities") or []
    now = utc_now_iso()
    processed = 0
    upserted = 0
    newest_modified = ""
    touched: list[str] = []

    for wrapper in vulns:
        cve = wrapper.get("cve") or {}
        raw_id = cve.get("id")
        if not raw_id:
            continue
        cve_id = normalize_cve_id(str(raw_id))
        processed += 1

        assigner = str(cve.get("sourceIdentifier") or "").strip()
        published_at = str(cve.get("published") or "").strip() or None
        modified_at = str(cve.get("lastModified") or "").strip() or None
        vuln_status = str(cve.get("vulnStatus") or "").strip()
        state = "REJECTED" if vuln_status.lower() == "rejected" else "PUBLISHED"

        if modified_at and modified_at > newest_modified:
            newest_modified = modified_at

        descriptions = cve.get("descriptions") or []
        en_desc = next(
            (str(d.get("value") or "").strip() for d in descriptions if d.get("lang") == "en"),
            "",
        )
        if not en_desc and descriptions:
            en_desc = str(descriptions[0].get("value") or "").strip()

        incoming_cvss = _extract_nvd_cvss(cve.get("metrics") or {})
        incoming_refs = [
            {
                "url": str(r.get("url") or "").strip(),
                "source": str(r.get("source") or "").strip(),
                "tags": [str(t) for t in (r.get("tags") or [])],
            }
            for r in (cve.get("references") or [])
            if r.get("url")
        ]

        cwe_pairs: list[tuple[str, str]] = []
        for weakness in cve.get("weaknesses") or []:
            for desc in weakness.get("description") or []:
                val = str(desc.get("value") or "").strip().upper()
                if CWE_ID_RE.fullmatch(val):
                    cwe_pairs.append((val, ""))

        affected_rows = parse_cpe_applicability_nodes("nvd", cve.get("configurations") or [])
        ssvc_data: dict[str, Any] | None = None
        for ssvc_item in (cve.get("metrics") or {}).get("ssvcV203") or []:
            parsed_ssvc = normalize_ssvc_content(
                ssvc_item.get("ssvcData") or {}, source=str(ssvc_item.get("source") or "nvd")
            )
            if parsed_ssvc:
                ssvc_data = parsed_ssvc

        existing = conn.execute(
            """
            SELECT cve_id, description, assigner, published_at, modified_at,
                   all_cvss_json, references_json, source_origin
            FROM cves WHERE cve_id = ?
            """,
            (cve_id,),
        ).fetchone()

        existing_cvss_json = existing["all_cvss_json"] if existing else "[]"
        existing_refs_json = existing["references_json"] if existing else "[]"
        cvss_summary = merge_cvss_entries(existing_cvss_json, incoming_cvss)
        merged_refs = merge_references(existing_refs_json, incoming_refs)

        if existing is None:
            conn.execute(
                """
                INSERT INTO cves (
                    cve_id, state, source_origin, assigner, description,
                    published_at, modified_at, vuln_status,
                    cvss_score, cvss_version, cvss_vector, severity,
                    cvss_v4_score, cvss_v4_vector, cvss_v4_severity, cvss_v4_source,
                    cvss_v3_score, cvss_v3_vector, cvss_v3_severity, cvss_v3_source,
                    cvss_v2_score, cvss_v2_vector, cvss_v2_severity, cvss_v2_source,
                    all_cvss_json, references_json, updated_at
                ) VALUES (?, ?, 'nvd', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    state,
                    assigner,
                    en_desc,
                    published_at,
                    modified_at,
                    vuln_status,
                    cvss_summary["cvss_score"],
                    cvss_summary["cvss_version"],
                    cvss_summary["cvss_vector"],
                    cvss_summary["severity"],
                    cvss_summary["cvss_v4_score"],
                    cvss_summary["cvss_v4_vector"],
                    cvss_summary["cvss_v4_severity"],
                    cvss_summary["cvss_v4_source"],
                    cvss_summary["cvss_v3_score"],
                    cvss_summary["cvss_v3_vector"],
                    cvss_summary["cvss_v3_severity"],
                    cvss_summary["cvss_v3_source"],
                    cvss_summary["cvss_v2_score"],
                    cvss_summary["cvss_v2_vector"],
                    cvss_summary["cvss_v2_severity"],
                    cvss_summary["cvss_v2_source"],
                    json.dumps(cvss_summary["all_cvss"]),
                    json.dumps(merged_refs),
                    now,
                ),
            )
        else:
            conn.execute(
                """
                UPDATE cves SET
                    state = ?,
                    assigner = CASE WHEN assigner = '' THEN ? ELSE assigner END,
                    description = CASE WHEN ? != '' THEN ? ELSE description END,
                    published_at = COALESCE(?, published_at),
                    modified_at = COALESCE(?, modified_at),
                    vuln_status = ?,
                    cvss_score = ?, cvss_version = ?, cvss_vector = ?, severity = ?,
                    cvss_v4_score = ?, cvss_v4_vector = ?, cvss_v4_severity = ?, cvss_v4_source = ?,
                    cvss_v3_score = ?, cvss_v3_vector = ?, cvss_v3_severity = ?, cvss_v3_source = ?,
                    cvss_v2_score = ?, cvss_v2_vector = ?, cvss_v2_severity = ?, cvss_v2_source = ?,
                    all_cvss_json = ?,
                    references_json = ?,
                    updated_at = ?
                WHERE cve_id = ?
                """,
                (
                    state,
                    assigner,
                    en_desc,
                    en_desc,
                    published_at,
                    modified_at,
                    vuln_status,
                    cvss_summary["cvss_score"],
                    cvss_summary["cvss_version"],
                    cvss_summary["cvss_vector"],
                    cvss_summary["severity"],
                    cvss_summary["cvss_v4_score"],
                    cvss_summary["cvss_v4_vector"],
                    cvss_summary["cvss_v4_severity"],
                    cvss_summary["cvss_v4_source"],
                    cvss_summary["cvss_v3_score"],
                    cvss_summary["cvss_v3_vector"],
                    cvss_summary["cvss_v3_severity"],
                    cvss_summary["cvss_v3_source"],
                    cvss_summary["cvss_v2_score"],
                    cvss_summary["cvss_v2_vector"],
                    cvss_summary["cvss_v2_severity"],
                    cvss_summary["cvss_v2_source"],
                    json.dumps(cvss_summary["all_cvss"]),
                    json.dumps(merged_refs),
                    now,
                    cve_id,
                ),
            )

        if cwe_pairs:
            merged_cwes = upsert_cwes(conn, cve_id, cwe_pairs)
            conn.execute(
                "UPDATE cves SET cwes_json = ? WHERE cve_id = ?",
                (json.dumps(merged_cwes), cve_id),
            )

        if affected_rows:
            upsert_affected_rows(conn, cve_id, affected_rows, refresh_cache=False)

        if ssvc_data:
            upsert_ssvc(conn, cve_id, ssvc_data)

        sync_poc_flags(conn, cve_id)
        touched.append(cve_id)
        upserted += 1

    for idx in range(0, len(touched), 300):
        chunk = touched[idx : idx + 300]
        refresh_affected_cache(conn, chunk)
        extract_remediations_for_cves(conn, chunk)
    if touched:
        apply_geo_attribution(conn)

    return {
        "processed": processed,
        "upserted": upserted,
        "cursor": newest_modified,
        "total_results": int(payload.get("totalResults") or processed),
        "results_per_page": int(payload.get("resultsPerPage") or processed),
    }


def sync_nvd(
    conn: sqlite3.Connection,
    settings: Settings,
    days: int = 14,
    max_pages: int = 10,
) -> dict[str, Any]:
    """Incrementally fetch modified CVEs from NVD API v2.0 using max page size (2000)."""
    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(days=min(max(days, 1), 120))

    # Only resume from saved cursor if the previous window completed fully
    state_row = conn.execute(
        "SELECT cursor_value FROM sync_state WHERE feed_name = 'nvd'"
    ).fetchone()
    if state_row and state_row["cursor_value"]:
        try:
            saved_dt = datetime.fromisoformat(state_row["cursor_value"].replace("Z", "+00:00"))
            # Only shrink the lookback window when cursor represents a full completed sync
            if saved_dt > start_dt and (end_dt - saved_dt).days < 119:
                start_dt = saved_dt - timedelta(hours=1)
        except ValueError:
            pass

    headers: dict[str, str] = {}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key

    total_processed = 0
    total_upserted = 0
    newest_cursor = ""
    start_index = 0
    total_available = 0

    with httpx.Client(timeout=settings.request_timeout_s, headers=headers, follow_redirects=True) as client:
        for page_idx in range(max_pages):
            params = {
                "lastModStartDate": _format_nvd_dt(start_dt),
                "lastModEndDate": _format_nvd_dt(end_dt),
                "resultsPerPage": 2000,
                "startIndex": start_index,
            }
            resp = client.get(settings.nvd_api_url, params=params)
            resp.raise_for_status()
            payload = resp.json()
            stats = ingest_nvd_payload(conn, payload)
            total_processed += stats["processed"]
            total_upserted += stats["upserted"]
            total_available = stats["total_results"]
            if stats["cursor"] and stats["cursor"] > newest_cursor:
                newest_cursor = stats["cursor"]

            start_index += stats["results_per_page"]
            if start_index >= total_available or stats["processed"] == 0:
                break

            if page_idx + 1 < max_pages:
                time.sleep(0.7 if settings.nvd_api_key else 6.2)

    completed_window = total_processed >= total_available
    return {
        "processed": total_processed,
        "upserted": total_upserted,
        "cursor": end_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if completed_window else "",
        "details": f"NVD window={start_dt.date()}..{end_dt.date()} fetched={total_processed}/{total_available}",
    }


def fetch_nvd_single_cve(conn: sqlite3.Connection, settings: Settings, cve_id: str) -> bool:
    headers: dict[str, str] = {}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
    with httpx.Client(timeout=15.0, headers=headers, follow_redirects=True) as client:
        resp = client.get(settings.nvd_api_url, params={"cveId": cve_id.upper()})
        if resp.status_code != 200:
            return False
        stats = ingest_nvd_payload(conn, resp.json())
        return stats["upserted"] > 0
