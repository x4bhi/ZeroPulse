"""FIRST EPSS (Exploit Prediction Scoring System) ingester.

Supports both the daily compressed CSV bulk feed (updates every CVE currently in the local DB
in one streaming pass) and batched queries to api.first.org/data/v1/epss.
"""

from __future__ import annotations

import csv
import gzip
import io
import sqlite3
from typing import Any

import httpx

from app.config import Settings
from app.db import utc_now_iso
from app.ingest.common import normalize_cve_id


def ingest_epss_records(
    conn: sqlite3.Connection,
    records: list[tuple[str, float, float, str]],
) -> dict[str, Any]:
    """Update epss_score, epss_percentile, epss_date for matching CVEs and record epss_history."""
    existing_ids = {
        row["cve_id"] for row in conn.execute("SELECT cve_id FROM cves").fetchall()
    }
    now = utc_now_iso()
    processed = len(records)
    upserted = 0
    latest_date = ""

    for raw_cve, epss, percentile, rec_date in records:
        cve_id = normalize_cve_id(raw_cve)
        if rec_date and rec_date > latest_date:
            latest_date = rec_date
        if cve_id not in existing_ids:
            continue

        conn.execute(
            """
            UPDATE cves
            SET epss_score = ?, epss_percentile = ?, epss_date = ?, updated_at = ?
            WHERE cve_id = ?
            """,
            (epss, percentile, rec_date or None, now, cve_id),
        )
        if rec_date:
            conn.execute(
                """
                INSERT INTO epss_history (cve_id, recorded_date, epss_score, epss_percentile)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cve_id, recorded_date) DO UPDATE SET
                    epss_score = excluded.epss_score,
                    epss_percentile = excluded.epss_percentile
                """,
                (cve_id, rec_date, epss, percentile),
            )
        upserted += 1

    return {
        "processed": processed,
        "upserted": upserted,
        "cursor": latest_date,
        "details": f"EPSS matched {upserted}/{len(existing_ids)} DB CVEs (scanned {processed} rows)",
    }


def parse_epss_csv_bytes(raw_csv_text: str) -> list[tuple[str, float, float, str]]:
    """Parse FIRST EPSS CSV lines (including optional #model_version:...,score_date:... header)."""
    lines = raw_csv_text.splitlines()
    score_date = ""
    start_idx = 0
    if lines and lines[0].startswith("#"):
        comment = lines[0]
        for token in comment.lstrip("#").split(","):
            if token.strip().startswith("score_date:"):
                raw_dt = token.strip().split(":", 1)[1].strip()
                score_date = raw_dt[:10]
        start_idx = 1

    reader = csv.DictReader(lines[start_idx:])
    parsed: list[tuple[str, float, float, str]] = []
    for row in reader:
        cve = (row.get("cve") or "").strip()
        if not cve:
            continue
        try:
            epss = float(row["epss"])
            percentile = float(row["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        parsed.append((cve, epss, percentile, score_date))
    return parsed


def sync_first_epss(conn: sqlite3.Connection, settings: Settings) -> dict[str, Any]:
    """Download daily FIRST EPSS bulk gzip CSV; fallback to FIRST API batching if needed."""
    existing_ids = [
        row["cve_id"] for row in conn.execute("SELECT cve_id FROM cves").fetchall()
    ]
    if not existing_ids:
        return {"processed": 0, "upserted": 0, "cursor": "", "details": "No CVEs in DB yet"}

    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        try:
            resp = client.get(settings.first_epss_csv_url)
            resp.raise_for_status()
            decompressed = gzip.decompress(resp.content).decode("utf-8", errors="replace")
            records = parse_epss_csv_bytes(decompressed)
            if records:
                return ingest_epss_records(conn, records)
        except Exception:
            pass

        # Fallback: query api.first.org/data/v1/epss in chunks of 100 CVE IDs
        records: list[tuple[str, float, float, str]] = []
        for idx in range(0, len(existing_ids), 100):
            batch = existing_ids[idx : idx + 100]
            resp = client.get(
                settings.first_epss_api_url,
                params={"cve": ",".join(batch)},
            )
            resp.raise_for_status()
            body = resp.json()
            for item in body.get("data") or []:
                try:
                    records.append(
                        (
                            str(item["cve"]),
                            float(item["epss"]),
                            float(item["percentile"]),
                            str(item.get("date") or ""),
                        )
                    )
                except (KeyError, TypeError, ValueError):
                    continue
        return ingest_epss_records(conn, records)
