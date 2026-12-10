"""OSV.dev / GHSA ecosystem package and fixed-version enrichment ingester."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

import httpx

from app.config import Settings
from app.db import json_loads_safe, refresh_affected_cache
from app.ingest.common import merge_references, upsert_affected_rows
from app.ingest.remediation import extract_remediations_for_cves

GHSA_RE = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.IGNORECASE)


def _format_osv_ranges(ranges: list[dict[str, Any]], explicit_versions: list[str]) -> str:
    parts: list[str] = []
    for rng in ranges:
        events = rng.get("events") or []
        intro = ""
        fixed = ""
        last_aff = ""
        for ev in events:
            if "introduced" in ev:
                intro = str(ev["introduced"])
            elif "fixed" in ev:
                fixed = str(ev["fixed"])
            elif "last_affected" in ev:
                last_aff = str(ev["last_affected"])
            if fixed:
                parts.append(f">= {intro}, < {fixed}" if intro and intro != "0" else f"< {fixed}")
                intro = ""
                fixed = ""
            elif last_aff:
                parts.append(f">= {intro}, <= {last_aff}" if intro and intro != "0" else f"<= {last_aff}")
                intro = ""
                last_aff = ""
        if intro and not fixed and not last_aff:
            parts.append(f">= {intro}")
    if not parts and explicit_versions:
        return ", ".join(explicit_versions[:6])
    return "; ".join(parts[:6]) if parts else "*"


def ingest_osv_vuln(conn: sqlite3.Connection, cve_id: str, vuln: dict[str, Any]) -> int:
    """Apply OSV vulnerability affected package ranges and references onto a CVE."""
    affected_rows: list[dict[str, Any]] = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        ecosystem = str(pkg.get("ecosystem") or "").strip()
        pkg_name = str(pkg.get("name") or "").strip()
        ranges = aff.get("ranges") or []
        if not ecosystem and not pkg_name:
            # Handle GIT-repo based OSV entries (e.g. GitHub repo ranges without package registry name)
            repo_url = next((str(r.get("repo") or "").strip() for r in ranges if r.get("repo")), "")
            if repo_url:
                ecosystem = "GIT"
                pkg_name = repo_url.removeprefix("https://github.com/").removeprefix("https://").rstrip("/")
            else:
                continue
        ver_summary = _format_osv_ranges(
            ranges,
            [str(v) for v in (aff.get("versions") or [])],
        )
        affected_rows.append(
            {
                "source": "osv",
                "vendor": ecosystem,
                "product": pkg_name,
                "ecosystem": ecosystem,
                "package_name": pkg_name,
                "cpe_uri": "",
                "version_summary": ver_summary,
                "version_ranges": ranges,
                "vulnerable": True,
            }
        )

    incoming_refs = [
        {
            "url": str(r.get("url") or "").strip(),
            "source": "osv",
            "tags": [str(r.get("type") or "ADVISORY")],
        }
        for r in (vuln.get("references") or [])
        if r.get("url")
    ]
    if incoming_refs:
        row = conn.execute("SELECT references_json FROM cves WHERE cve_id = ?", (cve_id,)).fetchone()
        if row:
            merged = merge_references(row["references_json"], incoming_refs)
            conn.execute(
                "UPDATE cves SET references_json = ? WHERE cve_id = ?",
                (json.dumps(merged), cve_id),
            )

    if affected_rows:
        upsert_affected_rows(conn, cve_id, affected_rows, refresh_cache=False)
    return len(affected_rows)


def sync_osv(
    conn: sqlite3.Connection,
    settings: Settings,
    limit: int = 50,
) -> dict[str, Any]:
    """Query OSV.dev for recent/high-priority CVEs or GHSA references in the local DB."""
    rows = conn.execute(
        """
        SELECT c.cve_id, c.references_json
        FROM cves c
        WHERE NOT EXISTS (
            SELECT 1 FROM cve_affected a WHERE a.cve_id = c.cve_id AND a.source = 'osv'
        )
        ORDER BY c.is_kev DESC, COALESCE(c.epss_score, 0) DESC, c.published_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()

    processed = 0
    upserted = 0
    touched: list[str] = []

    with httpx.Client(timeout=20.0, follow_redirects=True) as client:
        for row in rows:
            cve_id = row["cve_id"]
            processed += 1
            refs = json_loads_safe(row["references_json"], [])
            ghsa_ids: list[str] = []
            for r in refs:
                m = GHSA_RE.search(str(r.get("url") or ""))
                if m:
                    ghsa_ids.append(m.group(0).upper())

            candidate_ids = [cve_id] + list(dict.fromkeys(ghsa_ids))
            for lookup_id in candidate_ids:
                try:
                    resp = client.get(f"{settings.osv_api_url}/vulns/{lookup_id}")
                    if resp.status_code == 200:
                        added = ingest_osv_vuln(conn, cve_id, resp.json())
                        if added > 0:
                            upserted += 1
                            touched.append(cve_id)
                        break
                except Exception:
                    continue

    for idx in range(0, len(touched), 200):
        chunk = touched[idx : idx + 200]
        refresh_affected_cache(conn, chunk)
        extract_remediations_for_cves(conn, chunk)

    return {
        "processed": processed,
        "upserted": upserted,
        "cursor": "",
        "details": f"OSV enriched {upserted}/{processed} CVEs with package ranges",
    }
