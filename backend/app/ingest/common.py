"""Shared merge & upsert helpers for upstream CVE ingesters."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from typing import Any

from app.db import json_loads_safe, refresh_affected_cache, utc_now_iso
from app.services.cvss import CvssEntry, normalize_severity, select_best_cvss

CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
CWE_ID_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def normalize_cve_id(raw: str) -> str:
    return raw.strip().upper()


def parse_cpe23(cpe_uri: str) -> tuple[str, str, str]:
    """Extract (ecosystem_part, vendor, product) from a CPE 2.3 formatted string."""
    parts = cpe_uri.split(":")
    if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
        part_code = parts[2]
        part_label = {"a": "app", "o": "os", "h": "hardware"}.get(part_code, part_code)
        vendor = parts[3].replace("\\", "")
        product = parts[4].replace("\\", "")
        return (part_label, "" if vendor == "*" else vendor, "" if product == "*" else product)
    return ("", "", "")


def format_cpe_version_summary(cpe_uri: str, match: dict[str, Any]) -> str:
    bounds: list[str] = []
    if match.get("versionStartIncluding"):
        bounds.append(f">= {match['versionStartIncluding']}")
    if match.get("versionStartExcluding"):
        bounds.append(f"> {match['versionStartExcluding']}")
    if match.get("versionEndIncluding"):
        bounds.append(f"<= {match['versionEndIncluding']}")
    if match.get("versionEndExcluding"):
        bounds.append(f"< {match['versionEndExcluding']}")
    if bounds:
        return ", ".join(bounds)
    parts = cpe_uri.split(":")
    if len(parts) >= 6 and parts[5] not in ("*", "-", ""):
        return parts[5]
    return "*"


def parse_cpe_applicability_nodes(source: str, containers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Parse NVD configurations or CVEListV5 cpeApplicability nodes into cve_affected rows."""
    affected_rows: list[dict[str, Any]] = []
    for config in containers or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                cpe_uri = str(match.get("criteria") or "").strip()
                if not cpe_uri:
                    continue
                part_label, vendor, product = parse_cpe23(cpe_uri)
                ver_summary = format_cpe_version_summary(cpe_uri, match)
                affected_rows.append(
                    {
                        "source": source,
                        "vendor": vendor,
                        "product": product,
                        "ecosystem": part_label,
                        "package_name": product,
                        "cpe_uri": cpe_uri,
                        "version_summary": ver_summary,
                        "version_ranges": [
                            {
                                k: match[k]
                                for k in (
                                    "versionStartIncluding",
                                    "versionStartExcluding",
                                    "versionEndIncluding",
                                    "versionEndExcluding",
                                )
                                if match.get(k)
                            }
                        ],
                        "vulnerable": bool(match.get("vulnerable", True)),
                    }
                )
    return affected_rows


def compute_ssvc_decision(exploitation: str, automatable: str, technical_impact: str) -> str:
    exp = exploitation.strip().lower()
    auto = automatable.strip().lower()
    tech = technical_impact.strip().lower()
    if not exp:
        return ""
    if exp == "active":
        return "Act" if (auto == "yes" or tech == "total") else "Attend"
    if exp == "poc":
        if auto == "yes" and tech == "total":
            return "Attend"
        if auto == "yes" or tech == "total":
            return "Track*"
        return "Track"
    if exp == "none":
        if auto == "yes" and tech == "total":
            return "Track*"
        return "Track"
    return ""


def normalize_ssvc_content(raw: dict[str, Any], source: str = "") -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    options = raw.get("options") or []
    exploitation = ""
    automatable = ""
    technical_impact = ""
    for opt in options:
        if not isinstance(opt, dict):
            continue
        for k, v in opt.items():
            kl = k.strip().lower().replace(" ", "")
            vl = str(v).strip().lower()
            if kl == "exploitation":
                exploitation = vl
            elif kl == "automatable":
                automatable = vl
            elif kl == "technicalimpact":
                technical_impact = vl
    if not (exploitation or automatable or technical_impact):
        return None
    decision = compute_ssvc_decision(exploitation, automatable, technical_impact)
    return {
        "decision": decision,
        "exploitation": exploitation,
        "automatable": automatable,
        "technical_impact": technical_impact,
        "role": str(raw.get("role") or "").strip(),
        "version": str(raw.get("version") or "").strip(),
        "timestamp": str(raw.get("timestamp") or "").strip(),
        "source": source,
    }


def upsert_ssvc(conn: sqlite3.Connection, cve_id: str, ssvc: dict[str, Any] | None) -> None:
    if not ssvc:
        return
    conn.execute(
        """
        UPDATE cves
        SET ssvc_decision = ?,
            ssvc_exploitation = ?,
            ssvc_automatable = ?,
            ssvc_technical_impact = ?,
            ssvc_json = ?,
            updated_at = ?
        WHERE cve_id = ?
        """,
        (
            ssvc["decision"],
            ssvc["exploitation"],
            ssvc["automatable"],
            ssvc["technical_impact"],
            json.dumps(ssvc),
            utc_now_iso(),
            cve_id,
        ),
    )


def make_affected_dedup_key(
    source: str,
    vendor: str,
    product: str,
    ecosystem: str,
    package_name: str,
    cpe_uri: str,
    version_summary: str,
) -> str:
    payload = "|".join(
        [
            source.lower(),
            vendor.lower(),
            product.lower(),
            ecosystem.lower(),
            package_name.lower(),
            cpe_uri.lower(),
            version_summary.lower(),
        ]
    )
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()


def merge_references(existing_json: str, incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    existing = json_loads_safe(existing_json, [])
    by_url: dict[str, dict[str, Any]] = {}
    for ref in existing:
        url = (ref.get("url") or "").strip()
        if not url:
            continue
        by_url[url] = {
            "url": url,
            "source": ref.get("source") or "",
            "tags": sorted(set(ref.get("tags") or [])),
        }
    for ref in incoming:
        url = (ref.get("url") or "").strip()
        if not url:
            continue
        prev = by_url.get(url)
        tags = sorted(set((prev["tags"] if prev else []) + list(ref.get("tags") or [])))
        source = (prev["source"] if prev and prev["source"] else "") or (ref.get("source") or "")
        by_url[url] = {"url": url, "source": source, "tags": tags}
    return list(by_url.values())


def merge_exploits(existing_json: str, incoming: list[dict[str, Any]]) -> list[dict[str, Any]]:
    existing = json_loads_safe(existing_json, [])
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for item in existing + incoming:
        src = (item.get("source") or "").strip()
        url = (item.get("url") or "").strip()
        eid = str(item.get("id") or "").strip()
        key = (src.lower(), url or eid)
        if not key[1]:
            continue
        by_key[key] = {
            "source": src,
            "id": eid,
            "title": (item.get("title") or "").strip(),
            "url": url,
            "verified": bool(item.get("verified", False)),
            "published_at": (item.get("published_at") or "").strip(),
        }
    return list(by_key.values())


def merge_cvss_entries(existing_json: str, incoming: list[CvssEntry]) -> dict[str, Any]:
    existing_raw = json_loads_safe(existing_json, [])
    entries: list[CvssEntry] = []
    for item in existing_raw:
        try:
            entries.append(
                CvssEntry(
                    version=str(item["version"]),
                    score=float(item["score"]),
                    severity=normalize_severity(item.get("severity"), float(item["score"]), str(item["version"])),
                    vector=str(item.get("vector") or ""),
                    source=str(item.get("source") or "unknown"),
                    entry_type=str(item.get("type") or "Secondary"),
                )
            )
        except (KeyError, TypeError, ValueError):
            continue
    entries.extend(incoming)
    return select_best_cvss(entries)


def upsert_affected_rows(
    conn: sqlite3.Connection,
    cve_id: str,
    rows: list[dict[str, Any]],
    refresh_cache: bool = True,
) -> None:
    for r in rows:
        source = (r.get("source") or "").strip()
        vendor = (r.get("vendor") or "").strip()
        product = (r.get("product") or "").strip()
        ecosystem = (r.get("ecosystem") or "").strip()
        package_name = (r.get("package_name") or "").strip()
        cpe_uri = (r.get("cpe_uri") or "").strip()
        version_summary = (r.get("version_summary") or "").strip()
        version_ranges_json = json.dumps(r.get("version_ranges") or [], ensure_ascii=False)
        vulnerable = 1 if r.get("vulnerable", True) else 0
        dedup = make_affected_dedup_key(
            source, vendor, product, ecosystem, package_name, cpe_uri, version_summary
        )
        conn.execute(
            """
            INSERT INTO cve_affected (
                cve_id, source, vendor, product, ecosystem, package_name,
                cpe_uri, version_summary, version_ranges_json, vulnerable, dedup_key
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id, dedup_key) DO UPDATE SET
                version_ranges_json = excluded.version_ranges_json,
                vulnerable = excluded.vulnerable
            """,
            (
                cve_id,
                source,
                vendor,
                product,
                ecosystem,
                package_name,
                cpe_uri,
                version_summary,
                version_ranges_json,
                vulnerable,
                dedup,
            ),
        )
    if refresh_cache:
        refresh_affected_cache(conn, [cve_id])


def upsert_cwes(conn: sqlite3.Connection, cve_id: str, cwes: list[tuple[str, str]]) -> list[str]:
    """Merge CWE IDs and optional names into cve_cwes and return sorted unique ID list."""
    for raw_id, name in cwes:
        cid = raw_id.strip().upper()
        if not CWE_ID_RE.fullmatch(cid):
            continue
        conn.execute(
            """
            INSERT INTO cve_cwes (cve_id, cwe_id, cwe_name)
            VALUES (?, ?, ?)
            ON CONFLICT(cve_id, cwe_id) DO UPDATE SET
                cwe_name = CASE WHEN excluded.cwe_name != '' THEN excluded.cwe_name ELSE cve_cwes.cwe_name END
            """,
            (cve_id, cid, (name or "").strip()),
        )
    all_rows = conn.execute(
        "SELECT cwe_id FROM cve_cwes WHERE cve_id = ? ORDER BY cwe_id", (cve_id,)
    ).fetchall()
    return [r["cwe_id"] for r in all_rows]


def sync_poc_flags(conn: sqlite3.Connection, cve_id: str) -> None:
    """Recompute has_poc / poc_count / source flags consistently from exploits_json + references."""
    row = conn.execute(
        "SELECT exploits_json, references_json FROM cves WHERE cve_id = ?", (cve_id,)
    ).fetchone()
    if not row:
        return
    exploits = json_loads_safe(row["exploits_json"], [])
    refs = json_loads_safe(row["references_json"], [])
    has_nuclei = any((e.get("source") or "").lower() == "nuclei" for e in exploits)
    has_exploitdb = any((e.get("source") or "").lower() == "exploit-db" for e in exploits)
    has_metasploit = any((e.get("source") or "").lower() == "metasploit" for e in exploits)

    ref_exploit_urls = {
        r["url"]
        for r in refs
        if any(t.lower() == "exploit" for t in (r.get("tags") or []))
    }
    exploit_urls = {e.get("url") for e in exploits if e.get("url")}
    extra_ref_count = len(ref_exploit_urls - exploit_urls)
    poc_count = len(exploits) + extra_ref_count
    has_poc = 1 if poc_count > 0 else 0

    conn.execute(
        """
        UPDATE cves
        SET has_poc = ?, poc_count = ?, has_nuclei = ?, has_exploitdb = ?, has_metasploit = ?, updated_at = ?
        WHERE cve_id = ?
        """,
        (
            has_poc,
            poc_count,
            1 if has_nuclei else 0,
            1 if has_exploitdb else 0,
            1 if has_metasploit else 0,
            utc_now_iso(),
            cve_id,
        ),
    )
