"""Scanner export ingestion (CSV, JSON, SARIF 2.1.0) + live KEV/EPSS/PoC risk correlation."""

from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
from typing import Any

from app.db import utc_now_iso
from app.models import ScanFindingResult, ScanImportDetail, ScanImportSummary

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _compute_priority_score(
    cvss: float | None,
    epss: float | None,
    is_kev: bool,
    kev_ransomware: bool,
    has_poc: bool,
) -> float:
    """Deterministic 0..100 risk triage score prioritizing active exploitation and high EPSS."""
    score = 0.0
    if is_kev:
        score += 45.0
    if kev_ransomware:
        score += 10.0
    if epss is not None:
        score += epss * 30.0
    if cvss is not None:
        score += (cvss / 10.0) * 10.0
    if has_poc:
        score += 5.0
    return round(min(score, 100.0), 1)


def _parse_csv_findings(content: str) -> list[dict[str, str]]:
    clean_content = content.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(clean_content))
    findings: list[dict[str, str]] = []
    for row in reader:
        lower_row = {
            str(k).lstrip("\ufeff").strip().lower(): str(v or "").strip()
            for k, v in row.items()
            if k is not None
        }
        cve_candidate = (
            lower_row.get("cve_id")
            or lower_row.get("cve")
            or lower_row.get("vulnerability")
            or lower_row.get("vulnerabilityid")
            or lower_row.get("id")
            or ""
        )
        m = CVE_PATTERN.search(cve_candidate) or CVE_PATTERN.search(json.dumps(lower_row))
        if not m:
            continue
        findings.append(
            {
                "asset": lower_row.get("asset") or lower_row.get("host") or lower_row.get("target") or "default",
                "package_name": lower_row.get("package") or lower_row.get("pkgname") or lower_row.get("component") or lower_row.get("product") or "",
                "version": lower_row.get("version") or lower_row.get("installedversion") or "",
                "cve_id": m.group(0).upper(),
                "scanner_severity": (lower_row.get("severity") or "").upper(),
                "raw_json": json.dumps(lower_row),
            }
        )
    return findings


def _parse_sarif_findings(data: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for run in data.get("runs") or []:
        tool_name = str(((run.get("tool") or {}).get("driver") or {}).get("name") or "sarif")
        for res in run.get("results") or []:
            rule_id = str(res.get("ruleId") or "")
            msg = str((res.get("message") or {}).get("text") or "")
            m = CVE_PATTERN.search(rule_id) or CVE_PATTERN.search(msg)
            if not m:
                continue
            locs = res.get("locations") or []
            artifact_uri = ""
            if locs:
                artifact_uri = str(
                    ((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
                    or ""
                )
            findings.append(
                {
                    "asset": artifact_uri or tool_name,
                    "package_name": artifact_uri,
                    "version": "",
                    "cve_id": m.group(0).upper(),
                    "scanner_severity": str(res.get("level") or "").upper(),
                    "raw_json": json.dumps(res),
                }
            )
    return findings


def _parse_json_findings(content: str) -> tuple[str, list[dict[str, str]]]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON or SARIF payload: {exc.msg}") from exc
    if isinstance(data, dict) and ("runs" in data or "sarif" in str(data.get("$schema") or "").lower()):
        return "sarif", _parse_sarif_findings(data)

    findings: list[dict[str, str]] = []
    # Trivy JSON schema: {"Results": [{"Target": "...", "Vulnerabilities": [...]}]}
    if isinstance(data, dict) and isinstance(data.get("Results"), list):
        for res in data["Results"]:
            target = str(res.get("Target") or "trivy-target")
            for v in res.get("Vulnerabilities") or []:
                m = CVE_PATTERN.search(str(v.get("VulnerabilityID") or ""))
                if not m:
                    continue
                findings.append(
                    {
                        "asset": target,
                        "package_name": str(v.get("PkgName") or ""),
                        "version": str(v.get("InstalledVersion") or ""),
                        "cve_id": m.group(0).upper(),
                        "scanner_severity": str(v.get("Severity") or "").upper(),
                        "raw_json": json.dumps(v),
                    }
                )
        return "json", findings

    # Grype JSON schema: {"matches": [{"vulnerability": {"id": ...}, "artifact": {...}}]}
    if isinstance(data, dict) and isinstance(data.get("matches"), list):
        for match in data["matches"]:
            vuln = match.get("vulnerability") or {}
            art = match.get("artifact") or {}
            m = CVE_PATTERN.search(str(vuln.get("id") or ""))
            if not m:
                continue
            findings.append(
                {
                    "asset": str(art.get("name") or "grype-target"),
                    "package_name": str(art.get("name") or ""),
                    "version": str(art.get("version") or ""),
                    "cve_id": m.group(0).upper(),
                    "scanner_severity": str(vuln.get("severity") or "").upper(),
                    "raw_json": json.dumps(match),
                }
            )
        return "json", findings

    # Generic JSON array or {"findings": [...]}
    rows = data if isinstance(data, list) else (data.get("findings") or data.get("vulnerabilities") or [])
    if isinstance(rows, list):
        for item in rows:
            if not isinstance(item, dict):
                continue
            lower = {str(k).lower(): v for k, v in item.items()}
            raw_cve = str(lower.get("cve_id") or lower.get("cve") or lower.get("id") or "")
            m = CVE_PATTERN.search(raw_cve) or CVE_PATTERN.search(json.dumps(item))
            if not m:
                continue
            findings.append(
                {
                    "asset": str(lower.get("asset") or lower.get("host") or lower.get("target") or "default"),
                    "package_name": str(lower.get("package") or lower.get("package_name") or lower.get("product") or ""),
                    "version": str(lower.get("version") or ""),
                    "cve_id": m.group(0).upper(),
                    "scanner_severity": str(lower.get("severity") or "").upper(),
                    "raw_json": json.dumps(item),
                }
            )
    return "json", findings


def import_scan_findings(
    conn: sqlite3.Connection, name: str, fmt: str, content: str
) -> ScanImportDetail:
    detected_fmt = fmt
    parsed: list[dict[str, str]] = []
    stripped = content.lstrip("\ufeff").strip()
    if fmt == "auto":
        if stripped.startswith("{") or stripped.startswith("["):
            detected_fmt, parsed = _parse_json_findings(stripped)
        else:
            detected_fmt = "csv"
            parsed = _parse_csv_findings(stripped)
    elif fmt in ("json", "sarif"):
        detected_fmt, parsed = _parse_json_findings(stripped)
    else:
        parsed = _parse_csv_findings(stripped)

    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO scan_imports (name, format, total_rows, matched_cves, kev_hits, created_at)
        VALUES (?, ?, ?, 0, 0, ?)
        """,
        (name.strip(), detected_fmt, len(parsed), now),
    )
    scan_id = int(cur.lastrowid)

    for row in parsed:
        conn.execute(
            """
            INSERT INTO scan_findings (scan_id, asset, package_name, version, cve_id, scanner_severity, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                row["asset"],
                row["package_name"],
                row["version"],
                row["cve_id"],
                row["scanner_severity"],
                row["raw_json"],
            ),
        )

    detail = get_scan_import_detail(conn, scan_id)
    assert detail is not None
    conn.execute(
        "UPDATE scan_imports SET matched_cves = ?, kev_hits = ? WHERE id = ?",
        (detail.matched_cves, detail.kev_hits, scan_id),
    )
    return get_scan_import_detail(conn, scan_id)  # type: ignore[return-value]


def list_scan_imports(conn: sqlite3.Connection) -> list[ScanImportSummary]:
    rows = conn.execute("SELECT * FROM scan_imports ORDER BY id DESC LIMIT 50").fetchall()
    return [ScanImportSummary(**dict(r)) for r in rows]


def get_scan_import_detail(conn: sqlite3.Connection, scan_id: int) -> ScanImportDetail | None:
    imp = conn.execute("SELECT * FROM scan_imports WHERE id = ?", (scan_id,)).fetchone()
    if not imp:
        return None
    rows = conn.execute(
        """
        SELECT f.*, c.cve_id AS db_cve_id, c.severity AS db_severity, c.cvss_score,
               c.epss_score, c.is_kev, c.kev_ransomware, c.has_poc,
               COALESCE(NULLIF(c.title, ''), SUBSTR(c.description, 1, 140)) AS title
        FROM scan_findings f
        LEFT JOIN cves c ON c.cve_id = f.cve_id
        WHERE f.scan_id = ?
        """,
        (scan_id,),
    ).fetchall()

    results: list[ScanFindingResult] = []
    matched_cves = 0
    kev_hits = 0
    for r in rows:
        in_db = r["db_cve_id"] is not None
        if in_db:
            matched_cves += 1
        is_kev = bool(r["is_kev"])
        if is_kev:
            kev_hits += 1
        kev_rw = bool(r["kev_ransomware"])
        has_poc = bool(r["has_poc"])
        prio = _compute_priority_score(r["cvss_score"], r["epss_score"], is_kev, kev_rw, has_poc)
        results.append(
            ScanFindingResult(
                id=r["id"],
                asset=r["asset"],
                package_name=r["package_name"],
                version=r["version"],
                cve_id=r["cve_id"],
                scanner_severity=r["scanner_severity"],
                in_db=in_db,
                db_severity=r["db_severity"] or "UNKNOWN",
                cvss_score=r["cvss_score"],
                epss_score=r["epss_score"],
                is_kev=is_kev,
                kev_ransomware=kev_rw,
                has_poc=has_poc,
                priority_score=prio,
                title=r["title"] or "",
            )
        )

    results.sort(key=lambda x: x.priority_score, reverse=True)
    return ScanImportDetail(
        id=imp["id"],
        name=imp["name"],
        format=imp["format"],
        total_rows=imp["total_rows"],
        matched_cves=matched_cves,
        kev_hits=kev_hits,
        created_at=imp["created_at"],
        findings=results,
    )
