"""ZeroPulse SQLite (WAL + FTS5) database layer with schema initialization and safe helpers.

Author: @x4bhi (https://github.com/x4bhi)
Copyright (c) 2026 x4bhi. Retain original project attribution.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'PUBLISHED',
    source_origin TEXT NOT NULL DEFAULT 'unknown',
    assigner TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    published_at TEXT,
    modified_at TEXT,
    vuln_status TEXT NOT NULL DEFAULT '',
    cvss_score REAL,
    cvss_version TEXT,
    cvss_vector TEXT,
    severity TEXT NOT NULL DEFAULT 'UNKNOWN',
    cvss_v4_score REAL,
    cvss_v4_vector TEXT,
    cvss_v4_severity TEXT,
    cvss_v4_source TEXT,
    cvss_v3_score REAL,
    cvss_v3_vector TEXT,
    cvss_v3_severity TEXT,
    cvss_v3_source TEXT,
    cvss_v2_score REAL,
    cvss_v2_vector TEXT,
    cvss_v2_severity TEXT,
    cvss_v2_source TEXT,
    all_cvss_json TEXT NOT NULL DEFAULT '[]',
    epss_score REAL,
    epss_percentile REAL,
    epss_date TEXT,
    is_kev INTEGER NOT NULL DEFAULT 0,
    kev_date_added TEXT,
    kev_due_date TEXT,
    kev_ransomware INTEGER NOT NULL DEFAULT 0,
    kev_ransomware_raw TEXT NOT NULL DEFAULT '',
    kev_required_action TEXT NOT NULL DEFAULT '',
    kev_vulnerability_name TEXT NOT NULL DEFAULT '',
    kev_notes TEXT NOT NULL DEFAULT '',
    has_poc INTEGER NOT NULL DEFAULT 0,
    poc_count INTEGER NOT NULL DEFAULT 0,
    has_nuclei INTEGER NOT NULL DEFAULT 0,
    has_exploitdb INTEGER NOT NULL DEFAULT 0,
    has_metasploit INTEGER NOT NULL DEFAULT 0,
    exploits_json TEXT NOT NULL DEFAULT '[]',
    cwes_json TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]',
    vendors_cache TEXT NOT NULL DEFAULT '',
    products_cache TEXT NOT NULL DEFAULT '',
    ssvc_decision TEXT NOT NULL DEFAULT '',
    ssvc_exploitation TEXT NOT NULL DEFAULT '',
    ssvc_automatable TEXT NOT NULL DEFAULT '',
    ssvc_technical_impact TEXT NOT NULL DEFAULT '',
    ssvc_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cves_published_at ON cves(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_cves_modified_at ON cves(modified_at DESC);
CREATE INDEX IF NOT EXISTS idx_cves_cvss_score ON cves(cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_cves_epss_score ON cves(epss_score DESC);
CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(severity);
CREATE INDEX IF NOT EXISTS idx_cves_is_kev ON cves(is_kev, kev_date_added DESC);
CREATE INDEX IF NOT EXISTS idx_cves_has_poc ON cves(has_poc);
CREATE INDEX IF NOT EXISTS idx_cves_kev_ransomware ON cves(kev_ransomware);
CREATE INDEX IF NOT EXISTS idx_cves_state_pub ON cves(state, published_at DESC);

CREATE TABLE IF NOT EXISTS cve_affected (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT '',
    package_name TEXT NOT NULL DEFAULT '',
    cpe_uri TEXT NOT NULL DEFAULT '',
    version_summary TEXT NOT NULL DEFAULT '',
    version_ranges_json TEXT NOT NULL DEFAULT '[]',
    vulnerable INTEGER NOT NULL DEFAULT 1,
    dedup_key TEXT NOT NULL,
    UNIQUE(cve_id, dedup_key)
);

CREATE INDEX IF NOT EXISTS idx_affected_cve_id ON cve_affected(cve_id);
CREATE INDEX IF NOT EXISTS idx_affected_vendor ON cve_affected(vendor COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_affected_product ON cve_affected(product COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_affected_ecosystem ON cve_affected(ecosystem COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_affected_cpe ON cve_affected(cpe_uri COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS cve_cwes (
    cve_id TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    cwe_id TEXT NOT NULL,
    cwe_name TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, cwe_id)
);

CREATE INDEX IF NOT EXISTS idx_cwes_cwe_id ON cve_cwes(cwe_id);

CREATE TABLE IF NOT EXISTS epss_history (
    cve_id TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    recorded_date TEXT NOT NULL,
    epss_score REAL NOT NULL,
    epss_percentile REAL NOT NULL,
    PRIMARY KEY (cve_id, recorded_date)
);

CREATE VIRTUAL TABLE IF NOT EXISTS cves_fts USING fts5(
    cve_id,
    title,
    description,
    vendors_cache,
    products_cache,
    cwes_json,
    content='cves',
    content_rowid='rowid',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS cves_ai AFTER INSERT ON cves BEGIN
    INSERT INTO cves_fts(rowid, cve_id, title, description, vendors_cache, products_cache, cwes_json)
    VALUES (new.rowid, new.cve_id, new.title, new.description, new.vendors_cache, new.products_cache, new.cwes_json);
END;

CREATE TRIGGER IF NOT EXISTS cves_ad AFTER DELETE ON cves BEGIN
    INSERT INTO cves_fts(cves_fts, rowid, cve_id, title, description, vendors_cache, products_cache, cwes_json)
    VALUES ('delete', old.rowid, old.cve_id, old.title, old.description, old.vendors_cache, old.products_cache, old.cwes_json);
END;

CREATE TRIGGER IF NOT EXISTS cves_au AFTER UPDATE ON cves BEGIN
    INSERT INTO cves_fts(cves_fts, rowid, cve_id, title, description, vendors_cache, products_cache, cwes_json)
    VALUES ('delete', old.rowid, old.cve_id, old.title, old.description, old.vendors_cache, old.products_cache, old.cwes_json);
    INSERT INTO cves_fts(rowid, cve_id, title, description, vendors_cache, products_cache, cwes_json)
    VALUES (new.rowid, new.cve_id, new.title, new.description, new.vendors_cache, new.products_cache, new.cwes_json);
END;

CREATE TABLE IF NOT EXISTS sync_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    items_processed INTEGER NOT NULL DEFAULT 0,
    items_upserted INTEGER NOT NULL DEFAULT 0,
    cursor_value TEXT,
    details TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sync_runs_feed ON sync_runs(feed_name, id DESC);

CREATE TABLE IF NOT EXISTS sync_state (
    feed_name TEXT PRIMARY KEY,
    last_success_at TEXT,
    cursor_value TEXT,
    total_synced INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS watchlists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    cpe_prefix TEXT NOT NULL DEFAULT '',
    keyword TEXT NOT NULL DEFAULT '',
    min_cvss REAL,
    min_epss REAL,
    kev_only INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watchlist_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    watchlist_id INTEGER NOT NULL REFERENCES watchlists(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    match_reason TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(watchlist_id, cve_id)
);

CREATE INDEX IF NOT EXISTS idx_watchlist_alerts_ack ON watchlist_alerts(acknowledged, created_at DESC);

CREATE TABLE IF NOT EXISTS scan_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    format TEXT NOT NULL,
    total_rows INTEGER NOT NULL DEFAULT 0,
    matched_cves INTEGER NOT NULL DEFAULT 0,
    kev_hits INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scan_imports(id) ON DELETE CASCADE,
    asset TEXT NOT NULL DEFAULT '',
    package_name TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    cve_id TEXT NOT NULL DEFAULT '',
    scanner_severity TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_scan_id ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_cve_id ON scan_findings(cve_id);

CREATE TABLE IF NOT EXISTS cve_remediations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    vendor_category TEXT NOT NULL,
    vendor_name TEXT NOT NULL DEFAULT '',
    advisory_type TEXT NOT NULL DEFAULT '',
    advisory_id TEXT NOT NULL DEFAULT '',
    advisory_url TEXT NOT NULL DEFAULT '',
    release_date TEXT,
    product_or_component TEXT NOT NULL DEFAULT '',
    package_name TEXT NOT NULL DEFAULT '',
    fixed_version TEXT NOT NULL DEFAULT '',
    fix_state TEXT NOT NULL DEFAULT '',
    is_backport INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    dedup_key TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(cve_id, dedup_key)
);

CREATE INDEX IF NOT EXISTS idx_remediations_cve_id ON cve_remediations(cve_id);
CREATE INDEX IF NOT EXISTS idx_remediations_vendor_cat ON cve_remediations(vendor_category);
CREATE INDEX IF NOT EXISTS idx_remediations_vendor_name ON cve_remediations(vendor_name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_remediations_advisory_type ON cve_remediations(advisory_type);
CREATE INDEX IF NOT EXISTS idx_remediations_fix_state ON cve_remediations(fix_state);
CREATE INDEX IF NOT EXISTS idx_remediations_release_date ON cve_remediations(release_date DESC);
CREATE INDEX IF NOT EXISTS idx_remediations_vendor_cve ON cve_remediations(vendor_name, cve_id);
CREATE INDEX IF NOT EXISTS idx_remediations_cat_cve ON cve_remediations(vendor_category, cve_id);

CREATE VIRTUAL TABLE IF NOT EXISTS cve_remediations_fts USING fts5(
    cve_id,
    vendor_category,
    vendor_name,
    advisory_id,
    product_or_component,
    package_name,
    fixed_version,
    content='cve_remediations',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS cve_remediations_ai AFTER INSERT ON cve_remediations BEGIN
    INSERT INTO cve_remediations_fts(rowid, cve_id, vendor_category, vendor_name, advisory_id, product_or_component, package_name, fixed_version)
    VALUES (new.id, new.cve_id, new.vendor_category, new.vendor_name, new.advisory_id, new.product_or_component, new.package_name, new.fixed_version);
END;

CREATE TRIGGER IF NOT EXISTS cve_remediations_ad AFTER DELETE ON cve_remediations BEGIN
    INSERT INTO cve_remediations_fts(cve_remediations_fts, rowid, cve_id, vendor_category, vendor_name, advisory_id, product_or_component, package_name, fixed_version)
    VALUES ('delete', old.id, old.cve_id, old.vendor_category, old.vendor_name, old.advisory_id, old.product_or_component, old.package_name, old.fixed_version);
END;

CREATE TRIGGER IF NOT EXISTS cve_remediations_au AFTER UPDATE ON cve_remediations BEGIN
    INSERT INTO cve_remediations_fts(cve_remediations_fts, rowid, cve_id, vendor_category, vendor_name, advisory_id, product_or_component, package_name, fixed_version)
    VALUES ('delete', old.id, old.cve_id, old.vendor_category, old.vendor_name, old.advisory_id, old.product_or_component, old.package_name, old.fixed_version);
    INSERT INTO cve_remediations_fts(rowid, cve_id, vendor_category, vendor_name, advisory_id, product_or_component, package_name, fixed_version)
    VALUES (new.id, new.cve_id, new.vendor_category, new.vendor_name, new.advisory_id, new.product_or_component, new.package_name, new.fixed_version);
END;

CREATE TABLE IF NOT EXISTS cna_directory (
    assigner_key TEXT PRIMARY KEY,
    short_name TEXT NOT NULL DEFAULT '',
    organization_name TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS redhat_advisory_meta (
    cve_id TEXT PRIMARY KEY REFERENCES cves(cve_id) ON DELETE CASCADE,
    rh_public_date TEXT,
    rh_threat_severity TEXT NOT NULL DEFAULT '',
    rh_cvss3_score REAL,
    rh_cvss3_vector TEXT NOT NULL DEFAULT '',
    rh_cvss3_status TEXT NOT NULL DEFAULT '',
    rh_bugzilla_id TEXT NOT NULL DEFAULT '',
    rh_bugzilla_desc TEXT NOT NULL DEFAULT '',
    rh_statement TEXT NOT NULL DEFAULT '',
    rh_mitigation TEXT NOT NULL DEFAULT '',
    fetched_at TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def open_connection(db_path: Path | str) -> sqlite3.Connection:
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_str, check_same_thread=False, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA cache_size = -64000;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def init_db(db_path: Path | str) -> None:
    conn = open_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        existing_cols = {
            r["name"] for r in conn.execute("PRAGMA table_info(cves)").fetchall()
        }
        migrations = [
            ("ssvc_decision", "TEXT NOT NULL DEFAULT ''"),
            ("ssvc_exploitation", "TEXT NOT NULL DEFAULT ''"),
            ("ssvc_automatable", "TEXT NOT NULL DEFAULT ''"),
            ("ssvc_technical_impact", "TEXT NOT NULL DEFAULT ''"),
            ("ssvc_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("patched_at", "TEXT"),
            ("remediation_status", "TEXT NOT NULL DEFAULT ''"),
            ("advisory_count", "INTEGER NOT NULL DEFAULT 0"),
            ("advisories_cache", "TEXT NOT NULL DEFAULT ''"),
            ("cna_country", "TEXT NOT NULL DEFAULT ''"),
            ("cna_org", "TEXT NOT NULL DEFAULT ''"),
        ]
        for col_name, col_def in migrations:
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE cves ADD COLUMN {col_name} {col_def}")
        rem_count = conn.execute("SELECT COUNT(*) FROM cve_remediations").fetchone()[0]
        if rem_count > 0:
            rem_docsize = conn.execute("SELECT COUNT(*) FROM cve_remediations_fts_docsize").fetchone()[0]
            if rem_docsize != rem_count:
                conn.execute("INSERT INTO cve_remediations_fts(cve_remediations_fts) VALUES('rebuild')")
        conn.commit()
    finally:
        conn.close()


@contextmanager
def get_conn(db_path: Path | str) -> Iterator[sqlite3.Connection]:
    conn = open_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def json_loads_safe(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return fallback


def refresh_affected_cache(conn: sqlite3.Connection, cve_ids: list[str]) -> None:
    """Recompute cached vendor/product summaries on cves rows from cve_affected."""
    if not cve_ids:
        return
    placeholders = ",".join("?" for _ in cve_ids)
    rows = conn.execute(
        f"""
        SELECT cve_id, vendor, product, package_name
        FROM cve_affected
        WHERE cve_id IN ({placeholders})
        ORDER BY id ASC
        """,
        cve_ids,
    ).fetchall()

    grouped_vendors: dict[str, list[str]] = {cid: [] for cid in cve_ids}
    grouped_products: dict[str, list[str]] = {cid: [] for cid in cve_ids}

    for row in rows:
        cid = row["cve_id"]
        v = (row["vendor"] or "").strip()
        p = (row["product"] or row["package_name"] or "").strip()
        if v and v not in grouped_vendors[cid]:
            grouped_vendors[cid].append(v)
        if p and p not in grouped_products[cid]:
            grouped_products[cid].append(p)

    now = utc_now_iso()
    for cid in cve_ids:
        v_list = grouped_vendors[cid][:30]
        p_list = grouped_products[cid][:40]
        v_str = " | ".join(v_list) + (" |" if len(v_list) == 1 and "," in v_list[0] else "")
        p_str = " | ".join(p_list) + (" |" if len(p_list) == 1 and "," in p_list[0] else "")
        conn.execute(
            "UPDATE cves SET vendors_cache = ?, products_cache = ?, updated_at = ? WHERE cve_id = ?",
            (v_str, p_str, now, cid),
        )


def refresh_remediation_cache(conn: sqlite3.Connection, cve_ids: list[str]) -> None:
    """Recompute patched_at, remediation_status, advisory_count, and advisories_cache from cve_remediations."""
    if not cve_ids:
        return
    unique_ids = list(dict.fromkeys(cve_ids))
    now = utc_now_iso()
    for chunk_start in range(0, len(unique_ids), 400):
        chunk = unique_ids[chunk_start : chunk_start + 400]
        ph = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"""
            SELECT cve_id, advisory_id, advisory_type, release_date, fix_state, is_backport, fixed_version
            FROM cve_remediations
            WHERE cve_id IN ({ph})
            ORDER BY id ASC
            """,
            chunk,
        ).fetchall()

        by_cve: dict[str, list[sqlite3.Row]] = {cid: [] for cid in chunk}
        for r in rows:
            by_cve[r["cve_id"]].append(r)

        for cid in chunk:
            items = by_cve[cid]
            if not items:
                conn.execute(
                    """
                    UPDATE cves
                    SET patched_at = NULL,
                        remediation_status = 'Unpatched',
                        advisory_count = 0,
                        advisories_cache = '',
                        updated_at = ?
                    WHERE cve_id = ?
                    """,
                    (now, cid),
                )
                continue

            dates = sorted(
                str(it["release_date"]).strip()
                for it in items
                if it["release_date"] and str(it["release_date"]).strip()
            )
            patched_at = dates[0] if dates else None

            states = {str(it["fix_state"] or "").lower() for it in items}
            has_backport = any(bool(it["is_backport"]) for it in items)
            has_fixed = any(
                s in ("fixed", "backported", "patched", "fixed / patched")
                for s in states
            )
            has_diff_release = "fixed in a different release" in states
            if has_backport:
                rem_status = "Backported"
            elif has_fixed:
                rem_status = "Fixed"
            elif has_diff_release:
                rem_status = "Fixed in a Different Release"
            elif "advisory available" in states or any("mitigat" in s or "advis" in s or "workaround" in s for s in states):
                rem_status = "Advisory Available"
            elif any(s in ("will not fix", "fix deferred", "out of support scope") for s in states):
                rem_status = "Will Not Fix / Deferred"
            elif "under investigation" in states:
                rem_status = "Under Investigation"
            elif "affected" in states:
                rem_status = "Affected"
            elif states == {"not affected"}:
                rem_status = "Not Affected"
            else:
                rem_status = "Advisory Available"

            tags: list[str] = []
            for it in items:
                val = (it["advisory_id"] or it["advisory_type"] or "").strip()
                if val and val not in tags:
                    tags.append(val)

            conn.execute(
                """
                UPDATE cves
                SET patched_at = ?,
                    remediation_status = ?,
                    advisory_count = ?,
                    advisories_cache = ?,
                    updated_at = ?
                WHERE cve_id = ?
                """,
                (patched_at, rem_status, len(items), ", ".join(tags[:20]), now, cid),
            )
