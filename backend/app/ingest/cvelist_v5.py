"""CVEProject/cvelistV5 deltaLog + CVE JSON 5.x record ingester."""

from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor, as_completed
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


def cve_id_to_cvelist_raw_url(cve_id: str, base_url: str) -> str:
    parts = cve_id.strip().upper().split("-")
    year = parts[1]
    num = int(parts[2])
    bucket = f"{num // 1000}xxx"
    return f"{base_url.rstrip('/')}/cves/{year}/{bucket}/{cve_id.upper()}.json"


def _extract_v5_cvss_from_container(container: dict[str, Any], default_source: str) -> list[CvssEntry]:
    entries: list[CvssEntry] = []
    for metric in container.get("metrics") or []:
        for key, ver in (
            ("cvssV4_0", "4.0"),
            ("cvssV3_1", "3.1"),
            ("cvssV3_0", "3.0"),
            ("cvssV2_0", "2.0"),
        ):
            data = metric.get(key)
            if not isinstance(data, dict) or data.get("baseScore") is None:
                continue
            try:
                score = float(data["baseScore"])
            except (TypeError, ValueError):
                continue
            version = str(data.get("version") or ver)
            entries.append(
                CvssEntry(
                    version=version,
                    score=score,
                    severity=normalize_severity(data.get("baseSeverity"), score, version),
                    vector=str(data.get("vectorString") or ""),
                    source=default_source,
                    entry_type="Secondary",
                )
            )
    return entries


def _extract_v5_versions(versions: list[dict[str, Any]], default_status: str = "") -> tuple[str, bool]:
    """Build concise version summary and detect whether entry is solely unaffected."""
    parts: list[str] = []
    has_affected = False
    has_unaffected = False
    for v in versions:
        status = str(v.get("status") or default_status or "").lower()
        ver = str(v.get("version") or "").strip()
        lt = str(v.get("lessThan") or "").strip()
        lte = str(v.get("lessThanOrEqual") or "").strip()
        if status == "unaffected":
            has_unaffected = True
            if ver and ver != "0":
                parts.append(f"unaffected: {ver}")
            continue
        if status not in ("affected", ""):
            continue
        has_affected = True
        if lt and ver and ver != "0":
            parts.append(f"[{ver}, < {lt})")
        elif lt:
            parts.append(f"< {lt}")
        elif lte and ver and ver != "0":
            parts.append(f"[{ver}, <= {lte}]")
        elif lte:
            parts.append(f"<= {lte}")
        elif ver:
            parts.append(ver)
    if not parts and default_status.lower() == "unaffected":
        return "unaffected", False
    is_vulnerable = has_affected or not has_unaffected
    return ("; ".join(parts[:6]) if parts else "*"), is_vulnerable


def ingest_cvelist_v5_record(conn: sqlite3.Connection, record: dict[str, Any]) -> bool:
    """Ingest a single CVE JSON 5.x document (CNA + ADP containers)."""
    meta = record.get("cveMetadata") or {}
    raw_id = meta.get("cveId")
    if not raw_id:
        return False
    cve_id = normalize_cve_id(str(raw_id))
    state = str(meta.get("state") or "PUBLISHED").upper()
    assigner = str(meta.get("assignerShortName") or meta.get("assignerOrgId") or "").strip()
    published_at = str(meta.get("datePublished") or "").strip() or None
    modified_at = str(meta.get("dateUpdated") or "").strip() or published_at

    containers = record.get("containers") or {}
    cna = containers.get("cna") or {}
    adp_list = containers.get("adp") or []

    title = str(cna.get("title") or "").strip()
    descriptions = cna.get("descriptions") or []
    en_desc = next(
        (str(d.get("value") or "").strip() for d in descriptions if str(d.get("lang") or "").startswith("en")),
        "",
    )
    if not en_desc and descriptions:
        en_desc = str(descriptions[0].get("value") or "").strip()

    all_containers: list[tuple[dict[str, Any], str]] = [(cna, assigner or "cna")]
    for adp in adp_list:
        pm = adp.get("providerMetadata") or {}
        src = str(pm.get("shortName") or pm.get("orgId") or "adp")
        all_containers.append((adp, src))

    incoming_cvss: list[CvssEntry] = []
    incoming_refs: list[dict[str, Any]] = []
    cwe_pairs: list[tuple[str, str]] = []
    affected_rows: list[dict[str, Any]] = []
    ssvc_data: dict[str, Any] | None = None

    for cont, src in all_containers:
        incoming_cvss.extend(_extract_v5_cvss_from_container(cont, src))
        for metric in cont.get("metrics") or []:
            other = metric.get("other")
            if isinstance(other, dict) and str(other.get("type") or "").lower() == "ssvc":
                parsed_ssvc = normalize_ssvc_content(other.get("content") or {}, source=src)
                if parsed_ssvc:
                    ssvc_data = parsed_ssvc
        affected_rows.extend(
            parse_cpe_applicability_nodes("cvelist_v5", cont.get("cpeApplicability") or [])
        )
        for ref in cont.get("references") or []:
            url = str(ref.get("url") or "").strip()
            if url:
                incoming_refs.append(
                    {
                        "url": url,
                        "source": src,
                        "tags": [str(t) for t in (ref.get("tags") or [])],
                    }
                )
        for pt in cont.get("problemTypes") or []:
            for desc in pt.get("descriptions") or []:
                cwe_id = str(desc.get("cweId") or "").strip().upper()
                cwe_desc = str(desc.get("description") or "").strip()
                if CWE_ID_RE.fullmatch(cwe_id):
                    cwe_pairs.append((cwe_id, cwe_desc))
                else:
                    match = CWE_ID_RE.search(cwe_desc)
                    if match:
                        cwe_pairs.append((match.group(0).upper(), cwe_desc))

        for aff in cont.get("affected") or []:
            vendor = str(aff.get("vendor") or "").strip()
            product = str(aff.get("product") or "").strip()
            pkg = str(aff.get("packageName") or "").strip()
            collection = str(aff.get("collectionURL") or "").strip()
            ecosystem = "github" if "github.com" in collection else ("pypi" if "pypi.org" in collection else ("npm" if "npmjs" in collection else ""))
            versions = aff.get("versions") or []
            default_status = str(aff.get("defaultStatus") or "").strip()
            ver_summary, is_vuln = _extract_v5_versions(versions, default_status)
            cpes = aff.get("cpes") or []
            if cpes:
                for cpe_uri in cpes:
                    affected_rows.append(
                        {
                            "source": "cvelist_v5",
                            "vendor": "" if vendor.lower() == "n/a" else vendor,
                            "product": "" if product.lower() == "n/a" else product,
                            "ecosystem": ecosystem,
                            "package_name": pkg,
                            "cpe_uri": str(cpe_uri),
                            "version_summary": ver_summary,
                            "version_ranges": versions,
                            "vulnerable": is_vuln,
                        }
                    )
            elif vendor or product or pkg:
                affected_rows.append(
                    {
                        "source": "cvelist_v5",
                        "vendor": "" if vendor.lower() == "n/a" else vendor,
                        "product": "" if product.lower() == "n/a" else product,
                        "ecosystem": ecosystem,
                        "package_name": pkg,
                        "cpe_uri": "",
                        "version_summary": ver_summary,
                        "version_ranges": versions,
                        "vulnerable": is_vuln,
                    }
                )

    now = utc_now_iso()
    existing = conn.execute(
        "SELECT all_cvss_json, references_json FROM cves WHERE cve_id = ?", (cve_id,)
    ).fetchone()
    cvss_summary = merge_cvss_entries(existing["all_cvss_json"] if existing else "[]", incoming_cvss)
    merged_refs = merge_references(existing["references_json"] if existing else "[]", incoming_refs)

    if existing is None:
        conn.execute(
            """
            INSERT INTO cves (
                cve_id, state, source_origin, assigner, title, description,
                published_at, modified_at,
                cvss_score, cvss_version, cvss_vector, severity,
                cvss_v4_score, cvss_v4_vector, cvss_v4_severity, cvss_v4_source,
                cvss_v3_score, cvss_v3_vector, cvss_v3_severity, cvss_v3_source,
                cvss_v2_score, cvss_v2_vector, cvss_v2_severity, cvss_v2_source,
                all_cvss_json, references_json, updated_at
            ) VALUES (?, ?, 'cvelist_v5', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                cve_id,
                state,
                assigner,
                title,
                en_desc,
                published_at,
                modified_at,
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
                title = CASE WHEN title = '' THEN ? ELSE title END,
                description = CASE WHEN (? != '' AND (description = '' OR source_origin = 'cisa_kev')) THEN ? ELSE description END,
                published_at = COALESCE(published_at, ?),
                modified_at = COALESCE(?, modified_at),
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
                title,
                en_desc,
                en_desc,
                published_at,
                modified_at,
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
    extract_remediations_for_cves(conn, [cve_id])
    return True


def hydrate_missing_from_cvelist_v5(
    conn: sqlite3.Connection,
    settings: Settings,
    limit: int = 400,
) -> dict[str, Any]:
    """Hydrate existing DB CVEs (e.g. historical KEV rows) that still lack CVSS or descriptions."""
    rows = conn.execute(
        """
        SELECT cve_id FROM cves
        WHERE cvss_score IS NULL OR description = '' OR ssvc_decision = ''
        ORDER BY is_kev DESC, COALESCE(epss_score, 0) DESC, published_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    targets = [
        (r["cve_id"], cve_id_to_cvelist_raw_url(r["cve_id"], settings.cvelist_raw_base_url))
        for r in rows
    ]
    if not targets:
        return {"processed": 0, "upserted": 0, "cursor": "", "details": "All DB CVEs already hydrated"}

    headers = {"Accept": "application/json"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    records: list[dict[str, Any]] = []
    with httpx.Client(timeout=20.0, headers=headers, follow_redirects=True) as client:
        def fetch_one(url: str) -> dict[str, Any] | None:
            r = client.get(url)
            if r.status_code == 200:
                return r.json()
            return None

        with ThreadPoolExecutor(max_workers=12) as pool:
            futures = {pool.submit(fetch_one, url): cid for cid, url in targets}
            for fut in as_completed(futures):
                try:
                    data = fut.result()
                    if data:
                        records.append(data)
                except Exception:
                    continue

    upserted = 0
    touched: list[str] = []
    for rec in records:
        cid = normalize_cve_id(str((rec.get("cveMetadata") or {}).get("cveId") or ""))
        if ingest_cvelist_v5_record(conn, rec):
            upserted += 1
            if cid:
                touched.append(cid)

    for idx in range(0, len(touched), 200):
        refresh_affected_cache(conn, touched[idx : idx + 200])
    if touched:
        apply_geo_attribution(conn)

    return {
        "processed": len(targets),
        "upserted": upserted,
        "cursor": "",
        "details": f"Hydrated {upserted}/{len(targets)} unenriched DB CVEs via CVEListV5",
    }


def sync_cvelist_v5(
    conn: sqlite3.Connection,
    settings: Settings,
    limit: int = 150,
) -> dict[str, Any]:
    """Fetch recent CVEListV5 deltaLog entries and pull individual CVE JSON 5.x records."""
    headers = {"Accept": "application/json"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    with httpx.Client(timeout=settings.request_timeout_s, headers=headers, follow_redirects=True) as client:
        resp = client.get(settings.cvelist_delta_log_url)
        resp.raise_for_status()
        delta_log = resp.json()

        targets: list[tuple[str, str]] = []
        seen: set[str] = set()
        latest_fetch_time = ""

        if isinstance(delta_log, list):
            for entry in delta_log:
                ft = str(entry.get("fetchTime") or "")
                if ft and ft > latest_fetch_time:
                    latest_fetch_time = ft
                for bucket_key in ("new", "updated"):
                    for item in entry.get(bucket_key) or []:
                        cid = normalize_cve_id(str(item.get("cveId") or ""))
                        if not cid or cid in seen:
                            continue
                        seen.add(cid)
                        url = str(item.get("githubLink") or "").strip()
                        if not url:
                            url = cve_id_to_cvelist_raw_url(cid, settings.cvelist_raw_base_url)
                        targets.append((cid, url))
                        if len(targets) >= limit:
                            break
                    if len(targets) >= limit:
                        break
                if len(targets) >= limit:
                    break

        records: list[dict[str, Any]] = []

        def fetch_one(url: str) -> dict[str, Any] | None:
            r = client.get(url)
            if r.status_code == 200:
                return r.json()
            return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = {pool.submit(fetch_one, url): cid for cid, url in targets}
            for fut in as_completed(futures):
                try:
                    data = fut.result()
                    if data:
                        records.append(data)
                except Exception:
                    continue

    upserted = 0
    touched: list[str] = []
    for rec in records:
        cid = normalize_cve_id(str((rec.get("cveMetadata") or {}).get("cveId") or ""))
        if ingest_cvelist_v5_record(conn, rec):
            upserted += 1
            if cid:
                touched.append(cid)

    for idx in range(0, len(touched), 200):
        refresh_affected_cache(conn, touched[idx : idx + 200])
    if touched:
        apply_geo_attribution(conn)

    return {
        "processed": len(targets),
        "upserted": upserted,
        "cursor": latest_fetch_time,
        "details": f"CVEListV5 deltaLog pulled {upserted}/{len(targets)} records",
    }
