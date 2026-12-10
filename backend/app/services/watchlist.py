"""Watchlist CRUD and automated rule evaluation against ingested CVEs."""

from __future__ import annotations

import sqlite3
from typing import Any

from app.db import utc_now_iso
from app.models import WatchlistAlertItem, WatchlistCreate, WatchlistItem
from app.services.query import CveFilterParams, build_where_clause


def list_watchlists(conn: sqlite3.Connection) -> list[WatchlistItem]:
    rows = conn.execute(
        """
        SELECT w.*,
               COUNT(a.id) AS match_count,
               COALESCE(SUM(CASE WHEN a.acknowledged = 0 THEN 1 ELSE 0 END), 0) AS unacknowledged_count
        FROM watchlists w
        LEFT JOIN watchlist_alerts a ON a.watchlist_id = w.id
        GROUP BY w.id
        ORDER BY w.id DESC
        """
    ).fetchall()
    return [
        WatchlistItem(
            id=r["id"],
            name=r["name"],
            vendor=r["vendor"],
            product=r["product"],
            cpe_prefix=r["cpe_prefix"],
            keyword=r["keyword"],
            min_cvss=r["min_cvss"],
            min_epss=r["min_epss"],
            kev_only=bool(r["kev_only"]),
            enabled=bool(r["enabled"]),
            created_at=r["created_at"],
            match_count=int(r["match_count"]),
            unacknowledged_count=int(r["unacknowledged_count"]),
        )
        for r in rows
    ]


def create_watchlist(conn: sqlite3.Connection, payload: WatchlistCreate) -> WatchlistItem:
    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO watchlists (
            name, vendor, product, cpe_prefix, keyword,
            min_cvss, min_epss, kev_only, enabled, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            payload.name.strip(),
            payload.vendor.strip(),
            payload.product.strip(),
            payload.cpe_prefix.strip(),
            payload.keyword.strip(),
            payload.min_cvss,
            payload.min_epss,
            1 if payload.kev_only else 0,
            1 if payload.enabled else 0,
            now,
        ),
    )
    wid = int(cur.lastrowid)
    evaluate_watchlist(conn, wid)
    items = [w for w in list_watchlists(conn) if w.id == wid]
    return items[0]


def delete_watchlist(conn: sqlite3.Connection, watchlist_id: int) -> bool:
    cur = conn.execute("DELETE FROM watchlists WHERE id = ?", (watchlist_id,))
    return cur.rowcount > 0


def evaluate_watchlist(conn: sqlite3.Connection, watchlist_id: int) -> int:
    w = conn.execute("SELECT * FROM watchlists WHERE id = ?", (watchlist_id,)).fetchone()
    if not w or not w["enabled"]:
        return 0

    filters = CveFilterParams(
        q=w["keyword"] or "",
        vendor=w["vendor"] or "",
        product=w["product"] or "",
        min_cvss=w["min_cvss"],
        min_epss=w["min_epss"],
        is_kev=True if w["kev_only"] else None,
    )
    where_sql, params = build_where_clause(filters)
    extra_clauses: list[str] = []
    if (w["cpe_prefix"] or "").strip():
        extra_clauses.append(
            "EXISTS (SELECT 1 FROM cve_affected a WHERE a.cve_id = c.cve_id AND LOWER(a.cpe_uri) LIKE ?)"
        )
        params.append(f"{w['cpe_prefix'].strip().lower()}%")

    if extra_clauses:
        joiner = " AND " if where_sql else "WHERE "
        where_sql = f"{where_sql}{joiner}{' AND '.join(extra_clauses)}"

    # Prevent matching entire DB if rule has zero criteria
    has_any_criteria = any(
        [
            (w["vendor"] or "").strip(),
            (w["product"] or "").strip(),
            (w["cpe_prefix"] or "").strip(),
            (w["keyword"] or "").strip(),
            w["min_cvss"] is not None,
            w["min_epss"] is not None,
            bool(w["kev_only"]),
        ]
    )
    if not has_any_criteria:
        return 0

    rows = conn.execute(
        f"SELECT c.cve_id FROM cves c {where_sql} ORDER BY c.is_kev DESC, COALESCE(c.epss_score, 0) DESC, COALESCE(c.published_at, '') DESC LIMIT 1000",
        params,
    ).fetchall()

    reason_parts = [
        p
        for p in [
            f"vendor={w['vendor']}" if w["vendor"] else "",
            f"product={w['product']}" if w["product"] else "",
            f"cpe={w['cpe_prefix']}" if w["cpe_prefix"] else "",
            f"keyword={w['keyword']}" if w["keyword"] else "",
            f"cvss>={w['min_cvss']}" if w["min_cvss"] is not None else "",
            f"epss>={w['min_epss']}" if w["min_epss"] is not None else "",
            "kev=true" if w["kev_only"] else "",
        ]
        if p
    ]
    reason = ", ".join(reason_parts)
    now = utc_now_iso()
    inserted = 0
    for r in rows:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO watchlist_alerts (watchlist_id, cve_id, match_reason, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (watchlist_id, r["cve_id"], reason, now),
        )
        inserted += cur.rowcount
    return inserted


def evaluate_all_watchlists(conn: sqlite3.Connection) -> int:
    rows = conn.execute("SELECT id FROM watchlists WHERE enabled = 1").fetchall()
    total = 0
    for r in rows:
        total += evaluate_watchlist(conn, int(r["id"]))
    return total


def list_watchlist_alerts(
    conn: sqlite3.Connection, only_unacknowledged: bool = False, limit: int = 200
) -> list[WatchlistAlertItem]:
    where = "WHERE a.acknowledged = 0" if only_unacknowledged else ""
    rows = conn.execute(
        f"""
        SELECT a.*, w.name AS watchlist_name, c.severity, c.cvss_score, c.epss_score, c.is_kev,
               COALESCE(NULLIF(c.title, ''), SUBSTR(c.description, 1, 140)) AS title
        FROM watchlist_alerts a
        JOIN watchlists w ON w.id = a.watchlist_id
        JOIN cves c ON c.cve_id = a.cve_id
        {where}
        ORDER BY a.acknowledged ASC, c.is_kev DESC, COALESCE(c.epss_score, 0) DESC, a.created_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [
        WatchlistAlertItem(
            id=r["id"],
            watchlist_id=r["watchlist_id"],
            watchlist_name=r["watchlist_name"],
            cve_id=r["cve_id"],
            match_reason=r["match_reason"],
            acknowledged=bool(r["acknowledged"]),
            created_at=r["created_at"],
            severity=r["severity"] or "UNKNOWN",
            cvss_score=r["cvss_score"],
            epss_score=r["epss_score"],
            is_kev=bool(r["is_kev"]),
            title=r["title"] or "",
        )
        for r in rows
    ]


def acknowledge_alert(conn: sqlite3.Connection, alert_id: int) -> bool:
    cur = conn.execute("UPDATE watchlist_alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
    return cur.rowcount > 0
