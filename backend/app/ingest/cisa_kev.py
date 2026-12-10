"""CISA Known Exploited Vulnerabilities (KEV) JSON feed ingester."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

import httpx

from app.config import Settings
from app.db import refresh_affected_cache, utc_now_iso
from app.ingest.common import normalize_cve_id, upsert_affected_rows, upsert_cwes


def ingest_cisa_kev_payload(conn: sqlite3.Connection, payload: dict[str, Any]) -> dict[str, Any]:
    """Parse and upsert CISA KEV catalog JSON into SQLite cleanly without clobbering NVD/CNA fields."""
    vulns = payload.get("vulnerabilities") or []
    catalog_version = str(payload.get("catalogVersion") or "")
    date_released = str(payload.get("dateReleased") or "")
    now = utc_now_iso()

    processed = 0
    upserted = 0
    touched_cves: list[str] = []

    for item in vulns:
        raw_id = item.get("cveID")
        if not raw_id:
            continue
        cve_id = normalize_cve_id(str(raw_id))
        processed += 1

        vendor = str(item.get("vendorProject") or "").strip()
        product = str(item.get("product") or "").strip()
        vuln_name = str(item.get("vulnerabilityName") or "").strip()
        date_added = str(item.get("dateAdded") or "").strip()
        due_date = str(item.get("dueDate") or "").strip()
        short_desc = str(item.get("shortDescription") or "").strip()
        required_action = str(item.get("requiredAction") or "").strip()
        ransomware_raw = str(item.get("knownRansomwareCampaignUse") or "").strip()
        is_ransomware = 1 if ransomware_raw.lower() == "known" else 0
        notes = str(item.get("notes") or "").strip()
        cwes_list = [(str(c), "") for c in (item.get("cwes") or []) if c]

        published_fallback = f"{date_added}T00:00:00Z" if date_added else now
        existing = conn.execute(
            "SELECT cve_id, description, title FROM cves WHERE cve_id = ?", (cve_id,)
        ).fetchone()

        if existing is None:
            conn.execute(
                """
                INSERT INTO cves (
                    cve_id, state, source_origin, title, description, published_at, modified_at,
                    is_kev, kev_date_added, kev_due_date, kev_ransomware, kev_ransomware_raw,
                    kev_required_action, kev_vulnerability_name, kev_notes, updated_at
                ) VALUES (?, 'PUBLISHED', 'cisa_kev', ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    vuln_name,
                    short_desc,
                    published_fallback,
                    published_fallback,
                    date_added or None,
                    due_date or None,
                    is_ransomware,
                    ransomware_raw,
                    required_action,
                    vuln_name,
                    notes,
                    now,
                ),
            )
        else:
            conn.execute(
                """
                UPDATE cves SET
                    title = CASE WHEN title = '' THEN ? ELSE title END,
                    description = CASE WHEN description = '' THEN ? ELSE description END,
                    is_kev = 1,
                    kev_date_added = ?,
                    kev_due_date = ?,
                    kev_ransomware = ?,
                    kev_ransomware_raw = ?,
                    kev_required_action = ?,
                    kev_vulnerability_name = ?,
                    kev_notes = ?,
                    updated_at = ?
                WHERE cve_id = ?
                """,
                (
                    vuln_name,
                    short_desc,
                    date_added or None,
                    due_date or None,
                    is_ransomware,
                    ransomware_raw,
                    required_action,
                    vuln_name,
                    notes,
                    now,
                    cve_id,
                ),
            )

        if cwes_list:
            merged_cwes = upsert_cwes(conn, cve_id, cwes_list)
            conn.execute(
                "UPDATE cves SET cwes_json = ? WHERE cve_id = ?",
                (json.dumps(merged_cwes), cve_id),
            )

        if vendor or product:
            upsert_affected_rows(
                conn,
                cve_id,
                [{"source": "kev", "vendor": vendor, "product": product, "vulnerable": True}],
                refresh_cache=False,
            )

        touched_cves.append(cve_id)
        upserted += 1

    # Batch refresh cached vendor/product summaries
    for idx in range(0, len(touched_cves), 400):
        refresh_affected_cache(conn, touched_cves[idx : idx + 400])

    return {
        "processed": processed,
        "upserted": upserted,
        "cursor": catalog_version or date_released,
        "details": f"CISA KEV catalogVersion={catalog_version} released={date_released}",
    }


def sync_cisa_kev(conn: sqlite3.Connection, settings: Settings) -> dict[str, Any]:
    with httpx.Client(timeout=settings.request_timeout_s, follow_redirects=True) as client:
        resp = client.get(settings.cisa_kev_url)
        resp.raise_for_status()
        payload = resp.json()
    return ingest_cisa_kev_payload(conn, payload)
