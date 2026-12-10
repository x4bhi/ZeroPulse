"""Official CVE.org CNA Partner Registry + NVD Source Directory geo-attribution."""

from __future__ import annotations

import sqlite3
from typing import Any

import httpx

from app.config import Settings
from app.db import utc_now_iso

_COUNTRY_ALIASES = {
    "usa": "United States",
    "u.s.a.": "United States",
    "united states": "United States",
    "united states of america": "United States",
    "uk": "United Kingdom",
    "u.k.": "United Kingdom",
    "united kingdom": "United Kingdom",
    "great britain": "United Kingdom",
    "republic of korea": "South Korea",
    "korea, republic of": "South Korea",
    "south korea": "South Korea",
    "czech republic": "Czechia",
    "czechia": "Czechia",
    "russian federation": "Russia",
    "russia": "Russia",
    "viet nam": "Vietnam",
    "taiwan, province of china": "Taiwan",
    "the netherlands": "Netherlands",
}


def normalize_country_name(raw: str | None) -> str:
    val = (raw or "").strip()
    if not val or val.upper() in ("N/A", "NONE", "UNKNOWN", "-"):
        return ""
    return _COUNTRY_ALIASES.get(val.lower(), val)


def sync_cna_directory(conn: sqlite3.Connection, settings: Settings) -> dict[str, Any]:
    """Fetch official CVE.org CNA list + NVD sources and resolve cves.cna_country / cna_org."""
    with httpx.Client(timeout=settings.request_timeout_s, follow_redirects=True) as client:
        cna_resp = client.get(settings.cna_list_url)
        cna_resp.raise_for_status()
        cna_list = cna_resp.json()

        nvd_headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
        sources: list[dict[str, Any]] = []
        start_index = 0
        while True:
            r = client.get(
                settings.nvd_sources_url,
                params={"startIndex": start_index, "resultsPerPage": 500},
                headers=nvd_headers,
            )
            if r.status_code != 200:
                break
            payload = r.json()
            batch = payload.get("sources") or []
            if not batch:
                break
            sources.extend(batch)
            start_index += len(batch)
            if start_index >= int(payload.get("totalResults") or 0):
                break

    now = utc_now_iso()
    email_map: dict[str, tuple[str, str, str]] = {}
    short_map: dict[str, tuple[str, str, str]] = {}
    org_map: dict[str, tuple[str, str, str]] = {}
    entries: list[tuple[str, str, str, str, str, str]] = []

    for cna in cna_list:
        if not isinstance(cna, dict):
            continue
        country = normalize_country_name(cna.get("country"))
        org = str(cna.get("organizationName") or "").strip()
        short = str(cna.get("shortName") or "").strip()
        if not country:
            continue
        info = (short, org, country)
        if short:
            short_map[short.lower()] = info
            entries.append((short.lower(), short, org, country, "cve_cna_list", now))
        if org:
            org_map[org.lower()] = info
            entries.append((org.lower(), short, org, country, "cve_cna_list", now))
        for contact_block in cna.get("contact") or []:
            for em in contact_block.get("email") or []:
                addr = str(em.get("emailAddr") or "").strip().lower()
                if addr:
                    email_map[addr] = info
                    entries.append((addr, short, org, country, "cve_cna_list", now))

    for src in sources:
        if not isinstance(src, dict):
            continue
        email = str(src.get("contactEmail") or "").strip().lower()
        name = str(src.get("name") or "").strip()
        info = email_map.get(email) or org_map.get(name.lower()) or short_map.get(name.lower())
        if not info:
            continue
        short, org, country = info
        for sid in src.get("sourceIdentifiers") or []:
            key = str(sid or "").strip().lower()
            if key:
                entries.append((key, short or name, org or name, country, "nvd_sources", now))

    conn.executemany(
        """
        INSERT INTO cna_directory (assigner_key, short_name, organization_name, country, source, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(assigner_key) DO UPDATE SET
            short_name = excluded.short_name,
            organization_name = excluded.organization_name,
            country = excluded.country,
            source = excluded.source,
            updated_at = excluded.updated_at
        """,
        entries,
    )

    updated = apply_geo_attribution(conn)
    return {
        "processed": len(entries),
        "upserted": updated,
        "cursor": f"cnas:{len(cna_list)}",
        "details": f"Resolved {updated} assigner groups from {len(cna_list)} CNAs & {len(sources)} NVD sources",
    }


def apply_geo_attribution(conn: sqlite3.Connection) -> int:
    """Apply cna_directory lookups onto cves.cna_country & cves.cna_org."""
    rows = conn.execute(
        "SELECT DISTINCT assigner FROM cves WHERE assigner != ''"
    ).fetchall()
    directory = {
        r["assigner_key"]: (r["country"], r["organization_name"] or r["short_name"])
        for r in conn.execute(
            "SELECT assigner_key, country, organization_name, short_name FROM cna_directory"
        ).fetchall()
    }
    if not directory:
        return 0

    matched_groups = 0
    for r in rows:
        raw_assigner = str(r["assigner"] or "").strip()
        info = directory.get(raw_assigner.lower())
        if not info:
            continue
        country, org_name = info
        conn.execute(
            """
            UPDATE cves
            SET cna_country = ?, cna_org = ?
            WHERE assigner = ? AND (cna_country != ? OR cna_org != ?)
            """,
            (country, org_name, raw_assigner, country, org_name),
        )
        matched_groups += 1
    return matched_groups


def resolve_assigner_geo(conn: sqlite3.Connection, assigner: str) -> tuple[str, str]:
    key = (assigner or "").strip().lower()
    if not key:
        return "", ""
    row = conn.execute(
        "SELECT country, organization_name, short_name FROM cna_directory WHERE assigner_key = ?",
        (key,),
    ).fetchone()
    if not row:
        return "", ""
    return str(row["country"] or ""), str(row["organization_name"] or row["short_name"] or "")
