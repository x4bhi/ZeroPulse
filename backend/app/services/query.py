"""ZeroPulse faceted SQLite + FTS5 query engine, analytics aggregations, and export builders.

Author: @x4bhi (https://github.com/x4bhi)
Copyright (c) 2026 x4bhi.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from app.db import json_loads_safe
from app.ingest.remediation import detect_rhel_stream
from app.models import (
    AffectedItem,
    AnalyticsResponse,
    CountryMetric,
    CveDetail,
    CveListResponse,
    CveSummary,
    CvssScoreItem,
    CweItem,
    EpssHistoryPoint,
    ExploitItem,
    FacetBucket,
    FacetsResponse,
    KpiStats,
    RedhatMetaItem,
    RedhatProductEntry,
    RedhatScopeCveItem,
    RedhatScopeResponse,
    ReferenceItem,
    RemediationItem,
    RemediationLedgerRow,
    RemediationOverviewResponse,
    ScatterPoint,
    VendorCategorySummary,
    VolumeBucket,
)
from app.services.cvss import parse_vector_breakdown

CVE_EXACT_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CVE_TOKEN_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_CVE_SEPARATORS_ONLY_RE = re.compile(r"^[\s,;:|/&+\-\[\]()\"']*$")
FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")

SORT_SQL_MAP = {
    "published_desc": "COALESCE(c.published_at, '') DESC, c.cve_id DESC",
    "published_asc": "COALESCE(c.published_at, '') ASC, c.cve_id ASC",
    "modified_desc": "COALESCE(c.modified_at, '') DESC, c.cve_id DESC",
    "patched_desc": "CASE WHEN c.patched_at IS NOT NULL AND c.patched_at != '' THEN 0 ELSE 1 END ASC, COALESCE(c.patched_at, '') DESC, c.cve_id DESC",
    "remediation_status_asc": (
        "CASE c.remediation_status "
        "WHEN 'Backported' THEN 1 WHEN 'Fixed' THEN 2 WHEN 'Patched' THEN 2 "
        "WHEN 'Fixed in a Different Release' THEN 3 WHEN 'Advisory Available' THEN 4 "
        "WHEN 'Affected' THEN 5 WHEN 'Will Not Fix / Deferred' THEN 6 "
        "WHEN 'Under Investigation' THEN 7 WHEN 'Not Affected' THEN 8 ELSE 9 END ASC, "
        "COALESCE(c.cvss_score, -1) DESC, c.cve_id DESC"
    ),
    "cvss_desc": "COALESCE(c.cvss_score, -1) DESC, COALESCE(c.epss_score, -1) DESC, c.cve_id DESC",
    "epss_desc": "COALESCE(c.epss_score, -1) DESC, COALESCE(c.cvss_score, -1) DESC, c.cve_id DESC",
    "kev_date_desc": "c.is_kev DESC, COALESCE(c.kev_date_added, '') DESC, COALESCE(c.epss_score, -1) DESC",
}


@dataclass
class CveFilterParams:
    q: str = ""
    severities: list[str] | None = None
    is_kev: bool | None = None
    kev_ransomware: bool | None = None
    has_poc: bool | None = None
    has_nuclei: bool | None = None
    min_cvss: float | None = None
    min_epss: float | None = None
    vendor: str = ""
    product: str = ""
    ecosystem: str = ""
    cwe: str = ""
    ssvc: str = ""
    country: str = ""
    remediation_status: str = ""
    advisory_type: str = ""
    vendor_category: str = ""
    date_field: str = "published"
    date_from: str = ""
    date_to: str = ""
    include_rejected: bool = False
    sort: str = "published_desc"
    page: int = 1
    page_size: int = 25


def extract_cve_ids(raw_query: str) -> list[str]:
    """Return deduplicated uppercase CVE IDs when query only lists CVE tokens and separators."""
    stripped = (raw_query or "").strip()
    if not stripped:
        return []
    matches = CVE_TOKEN_RE.findall(stripped)
    if not matches:
        return []
    leftover = CVE_TOKEN_RE.sub("", stripped)
    if not _CVE_SEPARATORS_ONLY_RE.fullmatch(leftover):
        return []
    seen: dict[str, None] = {}
    for token in matches:
        seen.setdefault(token.upper(), None)
    return list(seen.keys())


def _build_fts_match(raw_query: str) -> str:
    tokens = FTS_TOKEN_RE.findall(raw_query.strip())
    if not tokens:
        return ""
    return " AND ".join(f'"{t}"*' for t in tokens[:10])


_SEARCH_STRIP_CHARS = "()[]\"',;"


def build_where_clause(filters: CveFilterParams) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    if not filters.include_rejected:
        clauses.append("c.state != 'REJECTED'")

    q = (filters.q or "").strip()
    if q:
        cve_ids = extract_cve_ids(q)[:500]
        if len(cve_ids) == 1:
            clauses.append("c.cve_id = ?")
            params.append(cve_ids[0])
        elif len(cve_ids) > 1:
            placeholders = ", ".join("?" for _ in cve_ids)
            clauses.append(f"c.cve_id IN ({placeholders})")
            params.extend(cve_ids)
        else:
            raw_terms = [t.strip(_SEARCH_STRIP_CHARS) for t in q.split() if t.strip(_SEARCH_STRIP_CHARS)][:8]
            term_added = False
            for term in raw_terms:
                fts_expr = _build_fts_match(term)
                if not fts_expr:
                    continue
                term_added = True
                sub_l = term.lower()
                adv_like = f"%{sub_l}%"
                extra_cpe = ""
                extra_params: list[Any] = []
                if "cpe:" in sub_l:
                    extra_cpe = " OR EXISTS (SELECT 1 FROM cve_affected a WHERE a.cve_id = c.cve_id AND LOWER(a.cpe_uri) LIKE ?)"
                    extra_params.append(adv_like)
                clauses.append(
                    "(c.rowid IN (SELECT rowid FROM cves_fts WHERE cves_fts MATCH ?) "
                    "OR c.cve_id IN (SELECT cve_id FROM cve_remediations_fts WHERE cve_remediations_fts MATCH ?) "
                    "OR LOWER(c.advisories_cache) LIKE ?"
                    f"{extra_cpe})"
                )
                params.extend([fts_expr, fts_expr, adv_like, *extra_params])
            if not term_added:
                clauses.append("(c.cve_id LIKE ? OR c.description LIKE ?)")
                like_q = f"%{q}%"
                params.extend([like_q, like_q])

    if filters.severities:
        clean_sevs = [s.strip().upper() for s in filters.severities if s.strip()]
        if clean_sevs:
            ph = ",".join("?" for _ in clean_sevs)
            clauses.append(f"c.severity IN ({ph})")
            params.extend(clean_sevs)

    if filters.is_kev is True:
        clauses.append("c.is_kev = 1")
    elif filters.is_kev is False:
        clauses.append("c.is_kev = 0")

    if filters.kev_ransomware is True:
        clauses.append("c.kev_ransomware = 1")

    if filters.has_poc is True:
        clauses.append("c.has_poc = 1")
    elif filters.has_poc is False:
        clauses.append("c.has_poc = 0")

    if filters.has_nuclei is True:
        clauses.append("c.has_nuclei = 1")

    if filters.min_cvss is not None:
        clauses.append("c.cvss_score IS NOT NULL AND c.cvss_score >= ?")
        params.append(float(filters.min_cvss))

    if filters.min_epss is not None:
        clauses.append("c.epss_score IS NOT NULL AND c.epss_score >= ?")
        params.append(float(filters.min_epss))

    if filters.vendor.strip():
        v_like = f"%{filters.vendor.strip().lower()}%"
        clauses.append(
            "(EXISTS (SELECT 1 FROM cve_affected a WHERE a.cve_id = c.cve_id AND LOWER(a.vendor) LIKE ?) "
            "OR EXISTS (SELECT 1 FROM cve_remediations r WHERE r.cve_id = c.cve_id AND (LOWER(r.vendor_name) LIKE ? OR LOWER(r.vendor_category) LIKE ?)))"
        )
        params.extend([v_like, v_like, v_like])

    if filters.product.strip():
        p_like = f"%{filters.product.strip().lower()}%"
        clauses.append(
            "(EXISTS (SELECT 1 FROM cve_affected a WHERE a.cve_id = c.cve_id AND (LOWER(a.product) LIKE ? OR LOWER(a.package_name) LIKE ?)) "
            "OR EXISTS (SELECT 1 FROM cve_remediations r WHERE r.cve_id = c.cve_id AND (LOWER(r.product_or_component) LIKE ? OR LOWER(r.package_name) LIKE ?)))"
        )
        params.extend([p_like, p_like, p_like, p_like])

    if filters.ecosystem.strip():
        clauses.append(
            "EXISTS (SELECT 1 FROM cve_affected a WHERE a.cve_id = c.cve_id AND LOWER(a.ecosystem) = ?)"
        )
        params.append(filters.ecosystem.strip().lower())

    if filters.cwe.strip():
        clauses.append(
            "EXISTS (SELECT 1 FROM cve_cwes w WHERE w.cve_id = c.cve_id AND w.cwe_id = ?)"
        )
        params.append(filters.cwe.strip().upper())

    if filters.ssvc.strip():
        clauses.append("LOWER(c.ssvc_decision) = ?")
        params.append(filters.ssvc.strip().lower())

    if filters.country.strip():
        clauses.append("LOWER(c.cna_country) = ?")
        params.append(filters.country.strip().lower())

    rem_status = filters.remediation_status.strip().lower()
    if rem_status:
        if rem_status == "unpatched":
            clauses.append("(c.remediation_status = '' OR LOWER(c.remediation_status) = 'unpatched')")
        elif rem_status == "patched_or_backported":
            clauses.append(
                "(c.remediation_status IN ('Fixed', 'Patched', 'Backported') "
                "OR EXISTS (SELECT 1 FROM cve_remediations r WHERE r.cve_id = c.cve_id AND r.fix_state IN ('Fixed', 'Backported')))"
            )
        else:
            clauses.append(
                "(LOWER(c.remediation_status) = ? "
                "OR EXISTS (SELECT 1 FROM cve_remediations r WHERE r.cve_id = c.cve_id AND LOWER(r.fix_state) = ?))"
            )
            params.extend([rem_status, rem_status])

    if filters.advisory_type.strip():
        clauses.append(
            "EXISTS (SELECT 1 FROM cve_remediations r WHERE r.cve_id = c.cve_id AND LOWER(r.advisory_type) = ?)"
        )
        params.append(filters.advisory_type.strip().lower())

    if filters.vendor_category.strip():
        clauses.append(
            "EXISTS (SELECT 1 FROM cve_remediations r WHERE r.cve_id = c.cve_id AND LOWER(r.vendor_category) = ?)"
        )
        params.append(filters.vendor_category.strip().lower())

    if filters.date_field == "modified":
        date_col = "c.modified_at"
    elif filters.date_field == "patched":
        date_col = "c.patched_at"
    else:
        date_col = "c.published_at"
    if filters.date_from.strip():
        clauses.append(f"{date_col} >= ?")
        params.append(filters.date_from.strip())
    if filters.date_to.strip():
        d_to = filters.date_to.strip()
        if len(d_to) == 10:
            d_to = f"{d_to}T23:59:59.999Z"
        clauses.append(f"({date_col} IS NOT NULL AND {date_col} != '' AND {date_col} <= ?)")
        params.append(d_to)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where_sql, params


_CORP_COMMA_RE = re.compile(
    r",\s*(?!\s*(?:Inc\.?|LLC|Ltd\.?|LTD\.?|Corp\.?|Co\.?|S\.A\.|GmbH|B\.V\.))",
    re.IGNORECASE,
)


def _split_cached_list(raw: str | None) -> list[str]:
    text = (raw or "").strip()
    if not text:
        return []
    if "|" in text:
        return [item.strip() for item in text.split("|") if item.strip()]
    return [item.strip() for item in _CORP_COMMA_RE.split(text) if item.strip()]


def _row_to_summary(row: sqlite3.Row) -> CveSummary:
    vendors = _split_cached_list(row["vendors_cache"])
    products = _split_cached_list(row["products_cache"])
    cwes = json_loads_safe(row["cwes_json"], [])
    row_keys = set(row.keys())
    advisories = [
        a.strip()
        for a in ((row["advisories_cache"] if "advisories_cache" in row_keys else "") or "").split(",")
        if a.strip()
    ]
    return CveSummary(
        cve_id=row["cve_id"],
        state=row["state"],
        source_origin=row["source_origin"],
        assigner=row["assigner"] or "",
        title=row["title"] or "",
        description=row["description"] or "",
        published_at=row["published_at"],
        modified_at=row["modified_at"],
        vuln_status=row["vuln_status"] or "",
        cvss_score=row["cvss_score"],
        cvss_version=row["cvss_version"],
        cvss_vector=row["cvss_vector"],
        severity=row["severity"] or "UNKNOWN",
        epss_score=row["epss_score"],
        epss_percentile=row["epss_percentile"],
        epss_date=row["epss_date"],
        is_kev=bool(row["is_kev"]),
        kev_date_added=row["kev_date_added"],
        kev_due_date=row["kev_due_date"],
        kev_ransomware=bool(row["kev_ransomware"]),
        has_poc=bool(row["has_poc"]),
        poc_count=int(row["poc_count"] or 0),
        has_nuclei=bool(row["has_nuclei"]),
        has_exploitdb=bool(row["has_exploitdb"]),
        has_metasploit=bool(row["has_metasploit"]),
        ssvc_decision=row["ssvc_decision"] if "ssvc_decision" in row_keys else "",
        ssvc_exploitation=row["ssvc_exploitation"] if "ssvc_exploitation" in row_keys else "",
        ssvc_automatable=row["ssvc_automatable"] if "ssvc_automatable" in row_keys else "",
        ssvc_technical_impact=row["ssvc_technical_impact"] if "ssvc_technical_impact" in row_keys else "",
        cwes=cwes,
        vendors=vendors,
        products=products,
        patched_at=row["patched_at"] if "patched_at" in row_keys else None,
        remediation_status=(row["remediation_status"] if "remediation_status" in row_keys else "") or "",
        advisory_count=int(row["advisory_count"] or 0) if "advisory_count" in row_keys else 0,
        advisories=advisories,
        cna_country=(row["cna_country"] if "cna_country" in row_keys else "") or "",
        cna_org=(row["cna_org"] if "cna_org" in row_keys else "") or "",
    )


def search_cves(conn: sqlite3.Connection, filters: CveFilterParams) -> CveListResponse:
    where_sql, params = build_where_clause(filters)
    order_sql = SORT_SQL_MAP.get(filters.sort, SORT_SQL_MAP["published_desc"])

    total = int(
        conn.execute(f"SELECT COUNT(*) AS cnt FROM cves c {where_sql}", params).fetchone()["cnt"]
    )
    page_size = min(max(filters.page_size, 1), 200)
    total_pages = max(1, math.ceil(total / page_size))
    page = min(max(filters.page, 1), total_pages)
    offset = (page - 1) * page_size

    rows = conn.execute(
        f"""
        SELECT c.*
        FROM cves c
        {where_sql}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        [*params, page_size, offset],
    ).fetchall()

    return CveListResponse(
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        items=[_row_to_summary(r) for r in rows],
    )


def get_cve_detail(conn: sqlite3.Connection, cve_id: str) -> CveDetail | None:
    row = conn.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id.upper(),)).fetchone()
    if not row:
        return None
    summary = _row_to_summary(row)

    affected_rows = conn.execute(
        "SELECT * FROM cve_affected WHERE cve_id = ? ORDER BY id ASC", (summary.cve_id,)
    ).fetchall()
    affected = [
        AffectedItem(
            source=r["source"],
            vendor=r["vendor"],
            product=r["product"],
            ecosystem=r["ecosystem"],
            package_name=r["package_name"],
            cpe_uri=r["cpe_uri"],
            version_summary=r["version_summary"],
            version_ranges=json_loads_safe(r["version_ranges_json"], []),
            vulnerable=bool(r["vulnerable"]),
        )
        for r in affected_rows
    ]

    cwe_rows = conn.execute(
        "SELECT cwe_id, cwe_name FROM cve_cwes WHERE cve_id = ? ORDER BY cwe_id ASC",
        (summary.cve_id,),
    ).fetchall()
    cwe_details = [CweItem(cwe_id=r["cwe_id"], cwe_name=r["cwe_name"]) for r in cwe_rows]

    epss_rows = conn.execute(
        "SELECT recorded_date, epss_score, epss_percentile FROM epss_history WHERE cve_id = ? ORDER BY recorded_date ASC",
        (summary.cve_id,),
    ).fetchall()
    epss_history = [
        EpssHistoryPoint(
            recorded_date=r["recorded_date"],
            epss_score=float(r["epss_score"]),
            epss_percentile=float(r["epss_percentile"]),
        )
        for r in epss_rows
    ]

    all_cvss_raw = json_loads_safe(row["all_cvss_json"], [])
    all_cvss = [CvssScoreItem(**item) for item in all_cvss_raw if isinstance(item, dict)]
    exploits_raw = json_loads_safe(row["exploits_json"], [])
    exploits = [ExploitItem(**item) for item in exploits_raw if isinstance(item, dict)]
    refs_raw = json_loads_safe(row["references_json"], [])
    refs = [ReferenceItem(**item) for item in refs_raw if isinstance(item, dict)]

    rem_rows = conn.execute(
        """
        SELECT * FROM cve_remediations
        WHERE cve_id = ?
        ORDER BY
            CASE WHEN release_date IS NOT NULL AND release_date != '' THEN 0 ELSE 1 END ASC,
            is_backport DESC,
            COALESCE(release_date, '') DESC,
            id ASC
        """,
        (summary.cve_id,),
    ).fetchall()
    remediations = [
        RemediationItem(
            vendor_category=r["vendor_category"],
            vendor_name=r["vendor_name"],
            advisory_type=r["advisory_type"],
            advisory_id=r["advisory_id"],
            advisory_url=r["advisory_url"],
            release_date=r["release_date"],
            product_or_component=r["product_or_component"],
            package_name=r["package_name"],
            fixed_version=r["fixed_version"],
            fix_state=r["fix_state"],
            is_backport=bool(r["is_backport"]),
            source=r["source"],
            summary=r["summary"],
        )
        for r in rem_rows
    ]

    rh_meta_row = conn.execute(
        "SELECT * FROM redhat_advisory_meta WHERE cve_id = ?", (summary.cve_id,)
    ).fetchone()
    redhat_meta = (
        RedhatMetaItem(
            rh_public_date=rh_meta_row["rh_public_date"],
            rh_threat_severity=rh_meta_row["rh_threat_severity"],
            rh_cvss3_score=rh_meta_row["rh_cvss3_score"],
            rh_cvss3_vector=rh_meta_row["rh_cvss3_vector"],
            rh_cvss3_status=rh_meta_row["rh_cvss3_status"],
            rh_bugzilla_id=rh_meta_row["rh_bugzilla_id"],
            rh_bugzilla_desc=rh_meta_row["rh_bugzilla_desc"],
            rh_statement=rh_meta_row["rh_statement"],
            rh_mitigation=rh_meta_row["rh_mitigation"],
            fetched_at=rh_meta_row["fetched_at"],
        )
        if rh_meta_row
        else None
    )

    return CveDetail(
        **summary.model_dump(),
        cvss_v4_score=row["cvss_v4_score"],
        cvss_v4_vector=row["cvss_v4_vector"],
        cvss_v4_severity=row["cvss_v4_severity"],
        cvss_v4_source=row["cvss_v4_source"],
        cvss_v3_score=row["cvss_v3_score"],
        cvss_v3_vector=row["cvss_v3_vector"],
        cvss_v3_severity=row["cvss_v3_severity"],
        cvss_v3_source=row["cvss_v3_source"],
        cvss_v2_score=row["cvss_v2_score"],
        cvss_v2_vector=row["cvss_v2_vector"],
        cvss_v2_severity=row["cvss_v2_severity"],
        cvss_v2_source=row["cvss_v2_source"],
        all_cvss=all_cvss,
        vector_breakdown=parse_vector_breakdown(row["cvss_vector"]),
        kev_ransomware_raw=row["kev_ransomware_raw"] or "",
        kev_required_action=row["kev_required_action"] or "",
        kev_vulnerability_name=row["kev_vulnerability_name"] or "",
        kev_notes=row["kev_notes"] or "",
        exploits=exploits,
        references=refs,
        affected=affected,
        cwe_details=cwe_details,
        epss_history=epss_history,
        ssvc_data=json_loads_safe(row["ssvc_json"] if "ssvc_json" in row.keys() else "{}", {}),
        remediations=remediations,
        redhat_meta=redhat_meta,
    )


def get_analytics(conn: sqlite3.Connection, filters: CveFilterParams) -> AnalyticsResponse:
    where_sql, params = build_where_clause(filters)
    now = datetime.now(timezone.utc)
    cutoff_7d = (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cutoff_30d = (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

    kpi_row = conn.execute(
        f"""
        SELECT
            COUNT(*) AS total_cves,
            COALESCE(SUM(CASE WHEN c.severity = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS critical_count,
            COALESCE(SUM(CASE WHEN c.severity = 'HIGH' THEN 1 ELSE 0 END), 0) AS high_count,
            COALESCE(SUM(CASE WHEN c.severity = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS medium_count,
            COALESCE(SUM(CASE WHEN c.severity = 'LOW' THEN 1 ELSE 0 END), 0) AS low_count,
            COALESCE(SUM(CASE WHEN c.severity IN ('UNKNOWN', 'NONE') THEN 1 ELSE 0 END), 0) AS unknown_count,
            COALESCE(SUM(CASE WHEN c.is_kev = 1 THEN 1 ELSE 0 END), 0) AS kev_count,
            COALESCE(SUM(CASE WHEN c.kev_ransomware = 1 THEN 1 ELSE 0 END), 0) AS ransomware_kev_count,
            COALESCE(SUM(CASE WHEN c.epss_score >= 0.5 THEN 1 ELSE 0 END), 0) AS high_epss_count,
            COALESCE(SUM(CASE WHEN c.has_poc = 1 THEN 1 ELSE 0 END), 0) AS poc_count,
            COALESCE(SUM(CASE WHEN c.has_nuclei = 1 THEN 1 ELSE 0 END), 0) AS nuclei_count,
            COALESCE(SUM(CASE WHEN c.published_at >= ? THEN 1 ELSE 0 END), 0) AS published_last_7d,
            COALESCE(SUM(CASE WHEN c.published_at >= ? THEN 1 ELSE 0 END), 0) AS published_last_30d,
            COALESCE(SUM(CASE WHEN c.patched_at IS NOT NULL AND c.patched_at != '' THEN 1 ELSE 0 END), 0) AS patched_count,
            COALESCE(SUM(CASE WHEN c.remediation_status = 'Backported' THEN 1 ELSE 0 END), 0) AS backported_count,
            COALESCE(SUM(CASE WHEN c.advisory_count > 0 THEN 1 ELSE 0 END), 0) AS advisory_count,
            COALESCE(SUM(CASE WHEN c.advisory_count = 0 THEN 1 ELSE 0 END), 0) AS unpatched_count
        FROM cves c
        {where_sql}
        """,
        [cutoff_7d, cutoff_30d, *params],
    ).fetchone()

    kpi = KpiStats(**dict(kpi_row))

    # Daily volume series (latest 45 active date buckets, ordered chronologically)
    vol_rows = conn.execute(
        f"""
        SELECT
            SUBSTR(c.published_at, 1, 10) AS bucket,
            SUM(CASE WHEN c.severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical,
            SUM(CASE WHEN c.severity = 'HIGH' THEN 1 ELSE 0 END) AS high,
            SUM(CASE WHEN c.severity = 'MEDIUM' THEN 1 ELSE 0 END) AS medium,
            SUM(CASE WHEN c.severity = 'LOW' THEN 1 ELSE 0 END) AS low,
            SUM(CASE WHEN c.severity IN ('UNKNOWN', 'NONE') THEN 1 ELSE 0 END) AS unknown,
            COUNT(*) AS total
        FROM cves c
        {where_sql}
        {"AND" if where_sql else "WHERE"} c.published_at IS NOT NULL AND LENGTH(c.published_at) >= 10
        GROUP BY bucket
        ORDER BY bucket DESC
        LIMIT 45
        """,
        params,
    ).fetchall()
    volume_series = [VolumeBucket(**dict(r)) for r in reversed(vol_rows)]

    # CVSS vs EPSS scatter (top 250 prioritized records with both scores)
    scatter_rows = conn.execute(
        f"""
        SELECT c.cve_id, c.cvss_score, c.epss_score, c.severity, c.is_kev, c.has_poc,
               COALESCE(NULLIF(c.title, ''), SUBSTR(c.description, 1, 240)) AS title
        FROM cves c
        {where_sql}
        {"AND" if where_sql else "WHERE"} c.cvss_score IS NOT NULL AND c.epss_score IS NOT NULL
        ORDER BY c.is_kev DESC, c.epss_score DESC, c.cvss_score DESC
        LIMIT 250
        """,
        params,
    ).fetchall()
    scatter = [
        ScatterPoint(
            cve_id=r["cve_id"],
            cvss_score=float(r["cvss_score"]),
            epss_score=float(r["epss_score"]),
            severity=r["severity"],
            is_kev=bool(r["is_kev"]),
            has_poc=bool(r["has_poc"]),
            title=r["title"] or "",
        )
        for r in scatter_rows
    ]

    # Top affected vendors within filtered set
    vendor_rows = conn.execute(
        f"""
        SELECT LOWER(a.vendor) AS name, COUNT(DISTINCT a.cve_id) AS count
        FROM cve_affected a
        JOIN cves c ON c.cve_id = a.cve_id
        {where_sql}
        {"AND" if where_sql else "WHERE"} a.vendor != ''
        GROUP BY LOWER(a.vendor)
        ORDER BY count DESC
        LIMIT 12
        """,
        params,
    ).fetchall()
    top_vendors = [FacetBucket(name=r["name"], count=int(r["count"])) for r in vendor_rows]

    # Top CWEs within filtered set
    cwe_rows = conn.execute(
        f"""
        SELECT w.cwe_id AS name, COUNT(DISTINCT w.cve_id) AS count
        FROM cve_cwes w
        JOIN cves c ON c.cve_id = w.cve_id
        {where_sql}
        GROUP BY w.cwe_id
        ORDER BY count DESC
        LIMIT 12
        """,
        params,
    ).fetchall()
    top_cwes = [FacetBucket(name=r["name"], count=int(r["count"])) for r in cwe_rows]

    # Geo distribution by official CVE.org / NVD CNA country
    geo_rows = conn.execute(
        f"""
        SELECT
            c.cna_country AS country,
            COUNT(*) AS count,
            COALESCE(SUM(CASE WHEN c.severity IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END), 0) AS critical_high_count,
            COALESCE(SUM(CASE WHEN c.is_kev = 1 THEN 1 ELSE 0 END), 0) AS kev_count
        FROM cves c
        {where_sql}
        {"AND" if where_sql else "WHERE"} c.cna_country != ''
        GROUP BY c.cna_country
        ORDER BY count DESC
        """,
        params,
    ).fetchall()

    org_rows = conn.execute(
        f"""
        SELECT c.cna_country AS country, c.cna_org AS org, COUNT(*) AS cnt
        FROM cves c
        {where_sql}
        {"AND" if where_sql else "WHERE"} c.cna_country != '' AND c.cna_org != ''
        GROUP BY c.cna_country, c.cna_org
        ORDER BY cnt DESC
        """,
        params,
    ).fetchall()
    top_orgs_by_country: dict[str, list[str]] = {}
    for orow in org_rows:
        co = orow["country"]
        lst = top_orgs_by_country.setdefault(co, [])
        if len(lst) < 3 and orow["org"] not in lst:
            lst.append(orow["org"])

    geo_distribution = [
        CountryMetric(
            country=r["country"],
            count=int(r["count"]),
            critical_high_count=int(r["critical_high_count"]),
            kev_count=int(r["kev_count"]),
            top_orgs=top_orgs_by_country.get(r["country"], []),
        )
        for r in geo_rows
    ]
    unattributed_geo = int(
        conn.execute(
            f"""
            SELECT COUNT(*) AS cnt
            FROM cves c
            {where_sql}
            {"AND" if where_sql else "WHERE"} c.cna_country = ''
            """,
            params,
        ).fetchone()["cnt"]
    )

    return AnalyticsResponse(
        kpi=kpi,
        volume_series=volume_series,
        cvss_epss_scatter=scatter,
        top_vendors=top_vendors,
        top_cwes=top_cwes,
        geo_distribution=geo_distribution,
        unattributed_geo_count=unattributed_geo,
    )


def get_facets(conn: sqlite3.Connection) -> FacetsResponse:
    vendors = [
        FacetBucket(name=r["name"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT name, COUNT(DISTINCT cve_id) AS cnt
            FROM (
                SELECT LOWER(vendor) AS name, cve_id FROM cve_affected WHERE vendor != ''
                UNION
                SELECT LOWER(vendor_name) AS name, cve_id FROM cve_remediations WHERE vendor_name != ''
            )
            GROUP BY name
            ORDER BY cnt DESC
            LIMIT 250
            """
        ).fetchall()
    ]
    products = [
        FacetBucket(name=r["name"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT LOWER(COALESCE(NULLIF(product, ''), package_name)) AS name, COUNT(DISTINCT cve_id) AS cnt
            FROM cve_affected
            WHERE product != '' OR package_name != ''
            GROUP BY name
            ORDER BY cnt DESC
            LIMIT 250
            """
        ).fetchall()
    ]
    cwes = [
        FacetBucket(name=r["cwe_id"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT cwe_id, COUNT(DISTINCT cve_id) AS cnt
            FROM cve_cwes
            GROUP BY cwe_id
            ORDER BY cnt DESC
            LIMIT 60
            """
        ).fetchall()
    ]
    ecosystems = [
        FacetBucket(name=r["name"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT MIN(ecosystem) AS name, COUNT(DISTINCT cve_id) AS cnt
            FROM cve_affected
            WHERE ecosystem != ''
            GROUP BY LOWER(ecosystem)
            ORDER BY cnt DESC
            LIMIT 30
            """
        ).fetchall()
    ]
    countries = [
        FacetBucket(name=r["country"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT cna_country AS country, COUNT(*) AS cnt
            FROM cves
            WHERE cna_country != '' AND state != 'REJECTED'
            GROUP BY cna_country
            ORDER BY cnt DESC
            LIMIT 50
            """
        ).fetchall()
    ]
    advisory_types = [
        FacetBucket(name=r["advisory_type"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT advisory_type, COUNT(DISTINCT cve_id) AS cnt
            FROM cve_remediations
            WHERE advisory_type != ''
            GROUP BY advisory_type
            ORDER BY cnt DESC
            LIMIT 30
            """
        ).fetchall()
    ]
    remediation_statuses = [
        FacetBucket(name=r["status"] or "Unpatched", count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT COALESCE(NULLIF(remediation_status, ''), 'Unpatched') AS status, COUNT(*) AS cnt
            FROM cves
            WHERE state != 'REJECTED'
            GROUP BY status
            ORDER BY cnt DESC
            """
        ).fetchall()
    ]
    fix_states = [
        FacetBucket(name=r["fix_state"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT fix_state, COUNT(DISTINCT cve_id) AS cnt
            FROM cve_remediations
            WHERE fix_state != ''
            GROUP BY fix_state
            ORDER BY cnt DESC
            """
        ).fetchall()
    ]
    return FacetsResponse(
        vendors=vendors,
        products=products,
        cwes=cwes,
        ecosystems=ecosystems,
        countries=countries,
        advisory_types=advisory_types,
        remediation_statuses=remediation_statuses,
        fix_states=fix_states,
    )


def get_remediation_overview(
    conn: sqlite3.Connection,
    vendor_category: str = "",
    vendor: str = "",
    advisory_type: str = "",
    fix_state: str = "",
    backport_only: bool = False,
    has_release_date: bool = False,
    q: str = "",
    sort: str = "release_date_desc",
    limit: int = 80,
) -> RemediationOverviewResponse:
    """Return bird's-eye all-vendor remediation metrics, statuses & evidence ledger."""
    totals = conn.execute(
        """
        SELECT
            COUNT(*) AS total_cves,
            COALESCE(SUM(CASE WHEN advisory_count > 0 THEN 1 ELSE 0 END), 0) AS total_rem_cves,
            COALESCE(SUM(CASE WHEN patched_at IS NOT NULL AND patched_at != '' THEN 1 ELSE 0 END), 0) AS patched_date_cves,
            COALESCE(SUM(CASE WHEN remediation_status = 'Backported' THEN 1 ELSE 0 END), 0) AS backported_cves
        FROM cves
        WHERE state != 'REJECTED'
        """
    ).fetchone()
    total_records = int(conn.execute("SELECT COUNT(*) FROM cve_remediations").fetchone()[0])
    vendor_count = int(
        conn.execute(
            "SELECT COUNT(DISTINCT LOWER(vendor_name)) FROM cve_remediations WHERE vendor_name != ''"
        ).fetchone()[0]
    )

    category_order = ("Red Hat", "OS", "HPE", "Dell", "Other")
    cat_stats_rows = {
        r["vendor_category"]: r
        for r in conn.execute(
            """
            SELECT
                vendor_category,
                COUNT(DISTINCT cve_id) AS cve_count,
                COUNT(*) AS record_count,
                COUNT(DISTINCT CASE WHEN release_date IS NOT NULL AND release_date != '' THEN cve_id END) AS patched_count,
                SUM(CASE WHEN is_backport = 1 THEN 1 ELSE 0 END) AS backport_count
            FROM cve_remediations
            GROUP BY vendor_category
            """
        ).fetchall()
    }
    type_rows = conn.execute(
        """
        SELECT vendor_category, advisory_type, COUNT(*) AS cnt
        FROM cve_remediations
        WHERE advisory_type != ''
        GROUP BY vendor_category, advisory_type
        ORDER BY cnt DESC
        """
    ).fetchall()
    types_by_cat: dict[str, list[FacetBucket]] = {}
    for tr in type_rows:
        types_by_cat.setdefault(tr["vendor_category"], []).append(
            FacetBucket(name=tr["advisory_type"], count=int(tr["cnt"]))
        )

    categories = []
    for cat in category_order:
        st = cat_stats_rows.get(cat)
        categories.append(
            VendorCategorySummary(
                category=cat,
                cve_count=int(st["cve_count"]) if st else 0,
                advisory_record_count=int(st["record_count"]) if st else 0,
                patched_with_date_count=int(st["patched_count"]) if st else 0,
                backport_count=int(st["backport_count"]) if st else 0,
                advisory_types=types_by_cat.get(cat, [])[:6],
            )
        )

    vendor_breakdown = [
        FacetBucket(name=r["vendor_name"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT vendor_name, COUNT(DISTINCT cve_id) AS cnt
            FROM cve_remediations
            WHERE vendor_name != ''
            GROUP BY vendor_name
            ORDER BY cnt DESC
            LIMIT 60
            """
        ).fetchall()
    ]
    status_breakdown = [
        FacetBucket(name=r["fix_state"], count=int(r["cnt"]))
        for r in conn.execute(
            """
            SELECT fix_state, COUNT(DISTINCT cve_id) AS cnt
            FROM cve_remediations
            WHERE fix_state != ''
            GROUP BY fix_state
            ORDER BY cnt DESC
            """
        ).fetchall()
    ]
    rh_breakdown = types_by_cat.get("Red Hat", [])

    clauses: list[str] = ["c.state != 'REJECTED'"]
    params: list[Any] = []
    if vendor_category.strip():
        clauses.append("LOWER(r.vendor_category) = ?")
        params.append(vendor_category.strip().lower())
    if vendor.strip():
        clauses.append("LOWER(r.vendor_name) LIKE ?")
        params.append(f"%{vendor.strip().lower()}%")
    if advisory_type.strip():
        clauses.append("LOWER(r.advisory_type) = ?")
        params.append(advisory_type.strip().lower())
    if fix_state.strip():
        clauses.append("LOWER(r.fix_state) = ?")
        params.append(fix_state.strip().lower())
    if backport_only:
        clauses.append("r.is_backport = 1")
    if has_release_date:
        clauses.append("r.release_date IS NOT NULL AND r.release_date != ''")
    cve_ids: list[str] = []
    q_stripped = q.strip()
    if q_stripped:
        cve_ids = extract_cve_ids(q_stripped)[:500]
        if len(cve_ids) == 1:
            clauses.append("r.cve_id = ?")
            params.append(cve_ids[0])
        elif len(cve_ids) > 1:
            ph = ",".join("?" for _ in cve_ids)
            clauses.append(f"r.cve_id IN ({ph})")
            params.extend(cve_ids)
        else:
            raw_terms = [t.strip(_SEARCH_STRIP_CHARS).lower() for t in q_stripped.split() if t.strip(_SEARCH_STRIP_CHARS)][:8]
            if not raw_terms:
                raw_terms = [q_stripped.lower()]
            for term in raw_terms:
                like = f"%{term}%"
                clauses.append(
                    "(LOWER(r.cve_id) LIKE ? OR LOWER(r.advisory_id) LIKE ? OR LOWER(r.vendor_category) LIKE ? "
                    "OR LOWER(r.vendor_name) LIKE ? OR LOWER(r.product_or_component) LIKE ? "
                    "OR LOWER(r.package_name) LIKE ? OR LOWER(r.fixed_version) LIKE ? OR LOWER(c.title) LIKE ?)"
                )
                params.extend([like] * 8)

    order_map = {
        "release_date_desc": (
            "CASE WHEN r.release_date IS NOT NULL AND r.release_date != '' THEN 0 ELSE 1 END ASC, "
            "r.is_backport DESC, c.is_kev DESC, COALESCE(r.release_date, '') DESC, COALESCE(c.cvss_score, -1) DESC"
        ),
        "cvss_desc": "COALESCE(c.cvss_score, -1) DESC, c.is_kev DESC, COALESCE(r.release_date, '') DESC",
        "status_asc": "r.fix_state ASC, COALESCE(c.cvss_score, -1) DESC, r.cve_id DESC",
        "vendor_asc": "LOWER(r.vendor_name) ASC, COALESCE(c.cvss_score, -1) DESC, r.cve_id DESC",
        "cve_desc": "r.cve_id DESC, r.id ASC",
    }
    outer_order_map = {
        "release_date_desc": (
            "CASE WHEN release_date IS NOT NULL AND release_date != '' THEN 0 ELSE 1 END ASC, "
            "is_backport DESC, is_kev DESC, COALESCE(release_date, '') DESC, COALESCE(cvss_score, -1) DESC"
        ),
        "cvss_desc": "COALESCE(cvss_score, -1) DESC, is_kev DESC, COALESCE(release_date, '') DESC",
        "status_asc": "fix_state ASC, COALESCE(cvss_score, -1) DESC, cve_id DESC",
        "vendor_asc": "LOWER(vendor_name) ASC, COALESCE(cvss_score, -1) DESC, cve_id DESC",
        "cve_desc": "cve_id DESC, id ASC",
    }
    order_clause = order_map.get(sort, order_map["release_date_desc"])
    outer_order_clause = outer_order_map.get(sort, outer_order_map["release_date_desc"])
    row_limit = min(max(limit, 1), 200)

    where_sql = "WHERE " + " AND ".join(clauses)
    if len(cve_ids) > 1:
        # Interleave evenly across searched CVE IDs so one CVE with many advisories does not hide others
        per_cve_cap = max(4, row_limit // len(cve_ids))
        ledger_rows = conn.execute(
            f"""
            WITH ranked AS (
                SELECT
                    r.*,
                    c.severity,
                    c.cvss_score,
                    c.is_kev,
                    COALESCE(NULLIF(c.title, ''), SUBSTR(c.description, 1, 140)) AS cve_title,
                    c.cna_country,
                    ROW_NUMBER() OVER (PARTITION BY r.cve_id ORDER BY {order_clause}) AS _rn
                FROM cve_remediations r
                JOIN cves c ON c.cve_id = r.cve_id
                {where_sql}
            )
            SELECT * FROM ranked
            WHERE _rn <= ?
            ORDER BY _rn ASC, {outer_order_clause}
            LIMIT ?
            """,
            [*params, per_cve_cap, max(row_limit, len(cve_ids) * per_cve_cap)],
        ).fetchall()
    else:
        order_prefix = ""
        order_params: list[Any] = []
        if q_stripped and not cve_ids and sort == "release_date_desc":
            q_first_like = f"%{q_stripped.lower()}%"
            order_prefix = (
                "CASE WHEN LOWER(r.vendor_name) LIKE ? OR LOWER(r.vendor_category) LIKE ? THEN 0 "
                "WHEN LOWER(r.advisory_id) LIKE ? OR LOWER(r.product_or_component) LIKE ? THEN 1 ELSE 2 END ASC, "
            )
            order_params = [q_first_like, q_first_like, q_first_like, q_first_like]
        ledger_rows = conn.execute(
            f"""
            SELECT
                r.*,
                c.severity,
                c.cvss_score,
                c.is_kev,
                COALESCE(NULLIF(c.title, ''), SUBSTR(c.description, 1, 140)) AS cve_title,
                c.cna_country
            FROM cve_remediations r
            JOIN cves c ON c.cve_id = r.cve_id
            {where_sql}
            ORDER BY {order_prefix}{order_clause}
            LIMIT ?
            """,
            [*params, *order_params, row_limit],
        ).fetchall()

    recent_remediations = [
        RemediationLedgerRow(
            cve_id=lr["cve_id"],
            vendor_category=lr["vendor_category"],
            vendor_name=lr["vendor_name"],
            advisory_type=lr["advisory_type"],
            advisory_id=lr["advisory_id"],
            advisory_url=lr["advisory_url"],
            release_date=lr["release_date"],
            product_or_component=lr["product_or_component"],
            package_name=lr["package_name"],
            fixed_version=lr["fixed_version"],
            fix_state=lr["fix_state"],
            is_backport=bool(lr["is_backport"]),
            source=lr["source"],
            summary=lr["summary"],
            severity=lr["severity"] or "UNKNOWN",
            cvss_score=lr["cvss_score"],
            is_kev=bool(lr["is_kev"]),
            title=lr["cve_title"] or "",
            cna_country=lr["cna_country"] or "",
        )
        for lr in ledger_rows
    ]

    total_cves = int(totals["total_cves"])
    rem_cves = int(totals["total_rem_cves"])
    return RemediationOverviewResponse(
        total_remediation_cves=rem_cves,
        total_advisory_records=total_records,
        patched_with_date_cves=int(totals["patched_date_cves"]),
        backported_cves=int(totals["backported_cves"]),
        unpatched_cves=max(0, total_cves - rem_cves),
        vendor_count=vendor_count,
        categories=categories,
        vendor_breakdown=vendor_breakdown,
        status_breakdown=status_breakdown,
        redhat_breakdown=rh_breakdown,
        recent_remediations=recent_remediations,
    )


def _normalize_rhel_token(raw: str) -> str:
    val = raw.strip().lower().removeprefix("rhel").strip()
    if val in ("openshift", "ocp"):
        return "OpenShift"
    if val.isdigit():
        return f"RHEL {val}"
    return raw.strip()


def _rhel_stream_sql_condition(tokens: list[str], alias: str = "r") -> tuple[str, list[Any]]:
    parts: list[str] = []
    params: list[Any] = []
    for tok in tokens:
        norm = _normalize_rhel_token(tok)
        m = re.match(r"^RHEL (\d+)$", norm)
        if m:
            n = m.group(1)
            parts.append(
                f"({alias}.product_or_component LIKE ? OR {alias}.product_or_component LIKE ? "
                f"OR {alias}.product_or_component LIKE ? OR {alias}.product_or_component LIKE ? OR {alias}.summary LIKE ?)"
            )
            params.extend(
                [
                    f"%Enterprise Linux {n}",
                    f"%Enterprise Linux {n}.%",
                    f"%Enterprise Linux {n} %",
                    f"%for RHEL {n}%",
                    f"%enterprise_linux:{n}%",
                ]
            )
        elif norm == "OpenShift":
            parts.append(
                f"(LOWER({alias}.product_or_component) LIKE '%openshift%' "
                f"AND {alias}.product_or_component != 'Red Hat Enterprise Linux / OpenShift')"
            )
    if not parts:
        return "", []
    return "(" + " OR ".join(parts) + ")", params


def get_redhat_scope(
    conn: sqlite3.Connection,
    rhel_versions: list[str] | None = None,
    fix_state: str = "",
    advisory_type: str = "",
    confirmed_only: bool = False,
    q: str = "",
    sort: str = "published_desc",
    page: int = 1,
    page_size: int = 20,
) -> RedhatScopeResponse:
    """Query dedicated Red Hat / RHEL CVE scope combining official Red Hat metadata and RHEL stream evidence."""
    norm_streams = [_normalize_rhel_token(t) for t in (rhel_versions or []) if t.strip()]

    clauses: list[str] = [
        "c.state != 'REJECTED'",
        "(m.cve_id IS NOT NULL OR EXISTS (SELECT 1 FROM cve_remediations r WHERE r.cve_id = c.cve_id AND r.vendor_name = 'Red Hat') OR LOWER(c.assigner) = 'secalert@redhat.com')",
    ]
    params: list[Any] = []

    if confirmed_only:
        clauses.append("m.cve_id IS NOT NULL")

    # Build correlated remediation subquery filter so stream + status + advisory type apply accurately per product
    sub_conds: list[str] = ["r.cve_id = c.cve_id", "r.vendor_name = 'Red Hat'"]
    sub_params: list[Any] = []
    if norm_streams:
        stream_sql, stream_p = _rhel_stream_sql_condition(norm_streams, alias="r")
        if stream_sql:
            sub_conds.append(stream_sql)
            sub_params.extend(stream_p)
    if fix_state.strip():
        sub_conds.append("LOWER(r.fix_state) = ?")
        sub_params.append(fix_state.strip().lower())
    if advisory_type.strip():
        sub_conds.append("LOWER(r.advisory_type) = ?")
        sub_params.append(advisory_type.strip().lower())

    if norm_streams or fix_state.strip() or advisory_type.strip():
        clauses.append(f"EXISTS (SELECT 1 FROM cve_remediations r WHERE {' AND '.join(sub_conds)})")
        params.extend(sub_params)

    q_clean = (q or "").strip()
    if q_clean:
        cve_ids = extract_cve_ids(q_clean)[:500]
        if len(cve_ids) == 1:
            clauses.append("c.cve_id = ?")
            params.append(cve_ids[0])
        elif len(cve_ids) > 1:
            ph = ",".join("?" for _ in cve_ids)
            clauses.append(f"c.cve_id IN ({ph})")
            params.extend(cve_ids)
        else:
            terms = [t.strip(_SEARCH_STRIP_CHARS).lower() for t in q_clean.split() if t.strip(_SEARCH_STRIP_CHARS)][:8] or [q_clean.lower()]
            for term in terms:
                tlike = f"%{term}%"
                clauses.append(
                    "(LOWER(c.cve_id) LIKE ? OR LOWER(c.title) LIKE ? OR LOWER(c.description) LIKE ? "
                    "OR LOWER(COALESCE(m.rh_statement, '')) LIKE ? OR EXISTS ("
                    "SELECT 1 FROM cve_remediations rq WHERE rq.cve_id = c.cve_id AND rq.vendor_name = 'Red Hat' "
                    "AND (LOWER(rq.advisory_id) LIKE ? OR LOWER(rq.package_name) LIKE ? "
                    "OR LOWER(rq.fixed_version) LIKE ? OR LOWER(rq.product_or_component) LIKE ?)))"
                )
                params.extend([tlike] * 8)

    where_sql = "WHERE " + " AND ".join(clauses)

    # Summary stats over base Red Hat query (without stream/status restriction so stream pills guide filtering)
    base_clauses = [
        "c.state != 'REJECTED'",
        "(m.cve_id IS NOT NULL OR EXISTS (SELECT 1 FROM cve_remediations r WHERE r.cve_id = c.cve_id AND r.vendor_name = 'Red Hat') OR LOWER(c.assigner) = 'secalert@redhat.com')",
    ]
    base_params: list[Any] = []
    if confirmed_only:
        base_clauses.append("m.cve_id IS NOT NULL")
    if q_clean:
        # Re-add q filter cleanly
        cve_ids_q = extract_cve_ids(q_clean)[:500]
        if len(cve_ids_q) == 1:
            base_clauses.append("c.cve_id = ?")
            base_params.append(cve_ids_q[0])
        elif len(cve_ids_q) > 1:
            ph = ",".join("?" for _ in cve_ids_q)
            base_clauses.append(f"c.cve_id IN ({ph})")
            base_params.extend(cve_ids_q)
        else:
            terms = [t.strip(_SEARCH_STRIP_CHARS).lower() for t in q_clean.split() if t.strip(_SEARCH_STRIP_CHARS)][:8] or [q_clean.lower()]
            for term in terms:
                tlike = f"%{term}%"
                base_clauses.append(
                    "(LOWER(c.cve_id) LIKE ? OR LOWER(c.title) LIKE ? OR LOWER(c.description) LIKE ? "
                    "OR LOWER(COALESCE(m.rh_statement, '')) LIKE ? OR EXISTS ("
                    "SELECT 1 FROM cve_remediations rq WHERE rq.cve_id = c.cve_id AND rq.vendor_name = 'Red Hat' "
                    "AND (LOWER(rq.advisory_id) LIKE ? OR LOWER(rq.package_name) LIKE ? "
                    "OR LOWER(rq.fixed_version) LIKE ? OR LOWER(rq.product_or_component) LIKE ?)))"
                )
                base_params.extend([tlike] * 8)
    base_where = "WHERE " + " AND ".join(base_clauses)

    s10_cond, s10_p = _rhel_stream_sql_condition(["10"], alias="rs")
    s9_cond, s9_p = _rhel_stream_sql_condition(["9"], alias="rs")
    s8_cond, s8_p = _rhel_stream_sql_condition(["8"], alias="rs")
    s7_cond, s7_p = _rhel_stream_sql_condition(["7"], alias="rs")
    socp_cond, socp_p = _rhel_stream_sql_condition(["openshift"], alias="rs")

    counts_row = conn.execute(
        f"""
        SELECT
            COUNT(*) AS base_total,
            COALESCE(SUM(CASE WHEN m.cve_id IS NOT NULL THEN 1 ELSE 0 END), 0) AS confirmed_cnt,
            COALESCE(SUM(CASE WHEN EXISTS (SELECT 1 FROM cve_remediations rs WHERE rs.cve_id = c.cve_id AND rs.vendor_name = 'Red Hat' AND {s10_cond}) THEN 1 ELSE 0 END), 0) AS cnt_10,
            COALESCE(SUM(CASE WHEN EXISTS (SELECT 1 FROM cve_remediations rs WHERE rs.cve_id = c.cve_id AND rs.vendor_name = 'Red Hat' AND {s9_cond}) THEN 1 ELSE 0 END), 0) AS cnt_9,
            COALESCE(SUM(CASE WHEN EXISTS (SELECT 1 FROM cve_remediations rs WHERE rs.cve_id = c.cve_id AND rs.vendor_name = 'Red Hat' AND {s8_cond}) THEN 1 ELSE 0 END), 0) AS cnt_8,
            COALESCE(SUM(CASE WHEN EXISTS (SELECT 1 FROM cve_remediations rs WHERE rs.cve_id = c.cve_id AND rs.vendor_name = 'Red Hat' AND {s7_cond}) THEN 1 ELSE 0 END), 0) AS cnt_7,
            COALESCE(SUM(CASE WHEN EXISTS (SELECT 1 FROM cve_remediations rs WHERE rs.cve_id = c.cve_id AND rs.vendor_name = 'Red Hat' AND {socp_cond}) THEN 1 ELSE 0 END), 0) AS cnt_ocp
        FROM cves c
        LEFT JOIN redhat_advisory_meta m ON m.cve_id = c.cve_id
        {base_where}
        """,
        [*s10_p, *s9_p, *s8_p, *s7_p, *socp_p, *base_params],
    ).fetchone()
    confirmed_count = int(counts_row["confirmed_cnt"])
    general_db_count = max(0, int(counts_row["base_total"]) - confirmed_count)

    # Stream breakdown across RHEL 10, 9, 8, 7, OpenShift
    stream_counts = [
        FacetBucket(name="RHEL 10", count=int(counts_row["cnt_10"])),
        FacetBucket(name="RHEL 9", count=int(counts_row["cnt_9"])),
        FacetBucket(name="RHEL 8", count=int(counts_row["cnt_8"])),
        FacetBucket(name="RHEL 7", count=int(counts_row["cnt_7"])),
        FacetBucket(name="OpenShift", count=int(counts_row["cnt_ocp"])),
    ]

    # Fix state breakdown within currently scoped stream / advisory filters
    st_join_conds = ["r.cve_id = c.cve_id", "r.vendor_name = 'Red Hat'"]
    st_join_params: list[Any] = []
    if norm_streams:
        st_stream_sql, st_stream_p = _rhel_stream_sql_condition(norm_streams, alias="r")
        if st_stream_sql:
            st_join_conds.append(st_stream_sql)
            st_join_params.extend(st_stream_p)
    if advisory_type.strip():
        st_join_conds.append("LOWER(r.advisory_type) = ?")
        st_join_params.append(advisory_type.strip().lower())

    st_rows = conn.execute(
        f"""
        SELECT r.fix_state, COUNT(DISTINCT c.cve_id) AS cnt
        FROM cves c
        LEFT JOIN redhat_advisory_meta m ON m.cve_id = c.cve_id
        JOIN cve_remediations r ON {' AND '.join(st_join_conds)}
        {base_where}
        GROUP BY r.fix_state
        ORDER BY cnt DESC
        """,
        [*st_join_params, *base_params],
    ).fetchall()
    status_counts = [FacetBucket(name=sr["fix_state"], count=int(sr["cnt"])) for sr in st_rows if sr["fix_state"]]

    if not (norm_streams or fix_state.strip() or advisory_type.strip()):
        total = int(counts_row["base_total"])
    else:
        total = int(
            conn.execute(
                f"""
                SELECT COUNT(*) AS cnt
                FROM cves c
                LEFT JOIN redhat_advisory_meta m ON m.cve_id = c.cve_id
                {where_sql}
                """,
                params,
            ).fetchone()["cnt"]
        )
    ps = min(max(page_size, 1), 100)
    total_pages = max(1, math.ceil(total / ps))
    pg = min(max(page, 1), total_pages)
    offset = (pg - 1) * ps

    order_map = {
        "published_desc": "COALESCE(m.rh_public_date, c.published_at, '') DESC, c.cve_id DESC",
        "patched_desc": "CASE WHEN c.patched_at IS NOT NULL AND c.patched_at != '' THEN 0 ELSE 1 END ASC, COALESCE(c.patched_at, '') DESC, c.cve_id DESC",
        "cvss_desc": "COALESCE(m.rh_cvss3_score, c.cvss_score, -1) DESC, COALESCE(c.epss_score, -1) DESC, c.cve_id DESC",
        "epss_desc": "COALESCE(c.epss_score, -1) DESC, COALESCE(m.rh_cvss3_score, c.cvss_score, -1) DESC",
        "kev_date_desc": "c.is_kev DESC, COALESCE(c.kev_date_added, '') DESC, COALESCE(m.rh_cvss3_score, c.cvss_score, -1) DESC",
    }
    order_sql = order_map.get(sort, order_map["published_desc"])

    cve_rows = conn.execute(
        f"""
        SELECT
            c.*,
            m.rh_public_date, m.rh_threat_severity, m.rh_cvss3_score,
            m.rh_cvss3_vector, m.rh_cvss3_status, m.rh_bugzilla_id,
            m.rh_bugzilla_desc, m.rh_statement, m.rh_mitigation,
            CASE WHEN m.cve_id IS NOT NULL THEN 1 ELSE 0 END AS is_rh_confirmed
        FROM cves c
        LEFT JOIN redhat_advisory_meta m ON m.cve_id = c.cve_id
        {where_sql}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        [*params, ps, offset],
    ).fetchall()

    page_cids = [r["cve_id"] for r in cve_rows]
    entries_by_cve: dict[str, list[RedhatProductEntry]] = {cid: [] for cid in page_cids}
    if page_cids:
        ph = ",".join("?" for _ in page_cids)
        rem_rows = conn.execute(
            f"""
            SELECT * FROM cve_remediations
            WHERE cve_id IN ({ph}) AND vendor_name = 'Red Hat'
            ORDER BY
                CASE WHEN source = 'redhat_api' THEN 0 ELSE 1 END ASC,
                CASE WHEN release_date IS NOT NULL AND release_date != '' THEN 0 ELSE 1 END ASC,
                is_backport DESC,
                COALESCE(release_date, '') DESC,
                product_or_component ASC
            """,
            page_cids,
        ).fetchall()

        norm_set = set(norm_streams)
        for rr in rem_rows:
            stream = detect_rhel_stream(rr["product_or_component"] or rr["summary"])
            if norm_set and stream not in norm_set:
                continue
            if fix_state.strip() and rr["fix_state"].lower() != fix_state.strip().lower():
                continue
            if advisory_type.strip() and rr["advisory_type"].lower() != advisory_type.strip().lower():
                continue
            entries_by_cve[rr["cve_id"]].append(
                RedhatProductEntry(
                    product_or_component=rr["product_or_component"] or "Red Hat",
                    rhel_stream=stream,
                    advisory_type=rr["advisory_type"],
                    advisory_id=rr["advisory_id"],
                    advisory_url=rr["advisory_url"],
                    release_date=rr["release_date"],
                    package_name=rr["package_name"],
                    fixed_version=rr["fixed_version"],
                    fix_state=rr["fix_state"],
                    is_backport=bool(rr["is_backport"]),
                    source=rr["source"],
                    data_authority="Red Hat Official" if rr["source"] == "redhat_api" else "General CVE DB",
                    summary=rr["summary"],
                )
            )

    items = [
        RedhatScopeCveItem(
            cve_id=r["cve_id"],
            title=r["title"] or "",
            description=r["description"] or "",
            published_at=r["published_at"],
            modified_at=r["modified_at"],
            patched_at=r["patched_at"],
            cvss_score=r["cvss_score"],
            cvss_version=r["cvss_version"],
            severity=r["severity"] or "UNKNOWN",
            epss_score=r["epss_score"],
            is_kev=bool(r["is_kev"]),
            remediation_status=r["remediation_status"] or "",
            is_redhat_confirmed=bool(r["is_rh_confirmed"]),
            rh_public_date=r["rh_public_date"],
            rh_threat_severity=r["rh_threat_severity"] or "",
            rh_cvss3_score=r["rh_cvss3_score"],
            rh_cvss3_vector=r["rh_cvss3_vector"] or "",
            rh_cvss3_status=r["rh_cvss3_status"] or "",
            rh_bugzilla_id=r["rh_bugzilla_id"] or "",
            rh_bugzilla_desc=r["rh_bugzilla_desc"] or "",
            rh_statement=r["rh_statement"] or "",
            rh_mitigation=r["rh_mitigation"] or "",
            entries=entries_by_cve.get(r["cve_id"], [])[:40],
        )
        for r in cve_rows
    ]

    return RedhatScopeResponse(
        total=total,
        page=pg,
        page_size=ps,
        total_pages=total_pages,
        confirmed_count=confirmed_count,
        general_db_count=general_db_count,
        stream_counts=stream_counts,
        status_counts=status_counts,
        items=items,
    )


def export_cves(
    conn: sqlite3.Connection, filters: CveFilterParams, fmt: str = "csv", max_rows: int = 5000
) -> tuple[str, str]:
    where_sql, params = build_where_clause(filters)
    order_sql = SORT_SQL_MAP.get(filters.sort, SORT_SQL_MAP["published_desc"])
    rows = conn.execute(
        f"SELECT c.* FROM cves c {where_sql} ORDER BY {order_sql} LIMIT ?",
        [*params, max_rows],
    ).fetchall()
    items = [_row_to_summary(r) for r in rows]

    if fmt == "json":
        payload = [item.model_dump() for item in items]
        return "application/json", json.dumps(payload, indent=2)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "cve_id",
            "severity",
            "cvss_score",
            "cvss_version",
            "epss_score",
            "epss_percentile",
            "is_kev",
            "kev_ransomware",
            "has_poc",
            "poc_count",
            "vendors",
            "products",
            "cwes",
            "published_at",
            "modified_at",
            "patched_at",
            "remediation_status",
            "advisories",
            "cna_country",
            "description",
        ]
    )
    for it in items:
        writer.writerow(
            [
                it.cve_id,
                it.severity,
                it.cvss_score if it.cvss_score is not None else "",
                it.cvss_version or "",
                f"{it.epss_score:.5f}" if it.epss_score is not None else "",
                f"{it.epss_percentile:.5f}" if it.epss_percentile is not None else "",
                it.is_kev,
                it.kev_ransomware,
                it.has_poc,
                it.poc_count,
                "; ".join(it.vendors),
                "; ".join(it.products),
                "; ".join(it.cwes),
                it.published_at or "",
                it.modified_at or "",
                it.patched_at or "",
                it.remediation_status or "",
                "; ".join(it.advisories),
                it.cna_country or "",
                it.description,
            ]
        )
    return "text/csv", buf.getvalue()
