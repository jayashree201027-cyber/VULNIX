"""SQLite database persistence layer for VULNIX using strictly parameterized queries."""

from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from config import DB_PATH, IS_SERVERLESS

logger = logging.getLogger("vulnix.database")


class DatabaseError(Exception):
    """Sanitized database exception that never exposes raw SQL details to callers."""


def _resolve_db_path(db_path: Optional[Path | str] = None) -> Path:
    return Path(db_path) if db_path is not None else Path(DB_PATH)


@contextmanager
def get_connection(db_path: Optional[Path | str] = None) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with foreign keys and safe transaction handling."""
    path = _resolve_db_path(db_path)
    conn: Optional[sqlite3.Connection] = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        if not IS_SERVERLESS:
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
            except sqlite3.OperationalError:
                pass
        yield conn
        conn.commit()
    except (sqlite3.Error, OSError) as exc:
        if conn is not None:
            conn.rollback()
        logger.exception("SQLite operation failed")
        raise DatabaseError("A database error occurred while accessing scan records.") from exc
    finally:
        if conn is not None:
            conn.close()


def init_db(db_path: Optional[Path | str] = None) -> None:
    """Create database schema with relational constraints and indexes if not present."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                target_domain TEXT NOT NULL,
                resolved_ip TEXT NOT NULL DEFAULT '',
                scan_timestamp TEXT NOT NULL,
                scan_status TEXT NOT NULL,
                score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
                risk_level TEXT NOT NULL CHECK (
                    risk_level IN ('Excellent', 'Good', 'Needs Improvement', 'Poor', 'Critical')
                ),
                scan_duration REAL NOT NULL CHECK (scan_duration >= 0),
                passed_count INTEGER NOT NULL DEFAULT 0 CHECK (passed_count >= 0),
                warning_count INTEGER NOT NULL DEFAULT 0 CHECK (warning_count >= 0),
                failed_count INTEGER NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
                info_count INTEGER NOT NULL DEFAULT 0 CHECK (info_count >= 0),
                error_count INTEGER NOT NULL DEFAULT 0 CHECK (error_count >= 0),
                total_findings INTEGER NOT NULL DEFAULT 0 CHECK (total_findings >= 0),
                critical_count INTEGER NOT NULL DEFAULT 0 CHECK (critical_count >= 0),
                high_count INTEGER NOT NULL DEFAULT 0 CHECK (high_count >= 0),
                medium_count INTEGER NOT NULL DEFAULT 0 CHECK (medium_count >= 0),
                low_count INTEGER NOT NULL DEFAULT 0 CHECK (low_count >= 0)
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (
                    severity IN ('Critical', 'High', 'Medium', 'Low', 'Informational')
                ),
                status TEXT NOT NULL CHECK (
                    status IN ('PASS', 'FAIL', 'WARNING', 'INFORMATIONAL', 'ERROR')
                ),
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                evidence TEXT NOT NULL,
                risk TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS scan_metadata (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                meta_key TEXT NOT NULL,
                meta_value TEXT NOT NULL,
                UNIQUE(scan_id, meta_key),
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(id DESC);
            CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
            CREATE INDEX IF NOT EXISTS idx_metadata_scan_id ON scan_metadata(scan_id);
            """
        )


def save_scan(scan_result: Dict[str, Any], db_path: Optional[Path | str] = None) -> int:
    """Persist a completed scan, its findings, and metadata; return the new scan ID."""
    summary = scan_result["score_summary"]
    sev_counts = summary["severity_counts"]

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                target_url, target_domain, resolved_ip, scan_timestamp, scan_status,
                score, risk_level, scan_duration,
                passed_count, warning_count, failed_count, info_count, error_count,
                total_findings, critical_count, high_count, medium_count, low_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(scan_result["target_url"]),
                str(scan_result["target_domain"]),
                str(scan_result.get("resolved_ip", "")),
                str(scan_result["scan_timestamp"]),
                str(scan_result["scan_status"]),
                int(scan_result["score"]),
                str(scan_result["risk_level"]),
                float(scan_result["scan_duration"]),
                int(summary["passed_count"]),
                int(summary["warning_count"]),
                int(summary["failed_count"]),
                int(summary["info_count"]),
                int(summary["error_count"]),
                int(summary["total_findings"]),
                int(sev_counts.get("Critical", 0)),
                int(sev_counts.get("High", 0)),
                int(sev_counts.get("Medium", 0)),
                int(sev_counts.get("Low", 0)),
            ),
        )
        scan_id = int(cursor.lastrowid)

        findings = scan_result.get("findings", [])
        conn.executemany(
            """
            INSERT INTO findings (
                scan_id, name, severity, status, category,
                description, evidence, risk, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    scan_id,
                    str(f["name"]),
                    str(f["severity"]),
                    str(f["status"]),
                    str(f["category"]),
                    str(f["description"]),
                    str(f["evidence"]),
                    str(f["risk"]),
                    str(f["recommendation"]),
                )
                for f in findings
            ],
        )

        metadata = scan_result.get("metadata", {})
        meta_rows = [
            (scan_id, str(key), json.dumps(val) if not isinstance(val, str) else val)
            for key, val in metadata.items()
        ]
        if meta_rows:
            conn.executemany(
                """
                INSERT INTO scan_metadata (scan_id, meta_key, meta_value)
                VALUES (?, ?, ?)
                """,
                meta_rows,
            )

    return scan_id


def _deserialize_metadata(rows: List[sqlite3.Row]) -> Dict[str, Any]:
    """Decode JSON-encoded metadata entries safely."""
    meta: Dict[str, Any] = {}
    for row in rows:
        key = row["meta_key"]
        raw_val = row["meta_value"]
        try:
            if raw_val.startswith(("{", "[", "true", "false")) or raw_val.isdigit():
                meta[key] = json.loads(raw_val)
            else:
                meta[key] = raw_val
        except (ValueError, TypeError):
            meta[key] = raw_val
    return meta


def get_scan_by_id(scan_id: int, db_path: Optional[Path | str] = None) -> Optional[Dict[str, Any]]:
    """Retrieve a single scan with all findings and metadata, or None if not found."""
    with get_connection(db_path) as conn:
        scan_row = conn.execute(
            "SELECT * FROM scans WHERE id = ?",
            (int(scan_id),),
        ).fetchone()
        if scan_row is None:
            return None

        finding_rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC",
            (int(scan_id),),
        ).fetchall()
        meta_rows = conn.execute(
            "SELECT meta_key, meta_value FROM scan_metadata WHERE scan_id = ?",
            (int(scan_id),),
        ).fetchall()

    scan = dict(scan_row)
    scan["findings"] = [dict(r) for r in finding_rows]
    scan["metadata"] = _deserialize_metadata(meta_rows)
    return scan


def list_scans(
    search_query: str = "",
    risk_filter: str = "",
    limit: int = 100,
    db_path: Optional[Path | str] = None,
) -> List[Dict[str, Any]]:
    """List scan records with optional parameterized filtering by URL/domain and risk level."""
    clauses: List[str] = []
    params: List[Any] = []

    clean_q = search_query.strip()
    if clean_q:
        clauses.append("(target_url LIKE ? OR target_domain LIKE ?)")
        like_q = f"%{clean_q}%"
        params.extend([like_q, like_q])

    clean_risk = risk_filter.strip()
    if clean_risk and clean_risk in ("Excellent", "Good", "Needs Improvement", "Poor", "Critical"):
        clauses.append("risk_level = ?")
        params.append(clean_risk)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit), 500))
    params.append(safe_limit)

    query = f"SELECT * FROM scans {where_sql} ORDER BY id DESC LIMIT ?"

    with get_connection(db_path) as conn:
        rows = conn.execute(query, tuple(params)).fetchall()

    return [dict(r) for r in rows]


def get_dashboard_stats(db_path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Compute real aggregate metrics and chart series from stored scans."""
    with get_connection(db_path) as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(ROUND(AVG(score), 1), 0) AS average_score,
                COALESCE(SUM(total_findings), 0) AS total_findings,
                COALESCE(SUM(critical_count), 0) AS critical_findings,
                COALESCE(SUM(high_count), 0) AS high_findings,
                COALESCE(SUM(medium_count), 0) AS medium_findings,
                COALESCE(SUM(low_count), 0) AS low_findings,
                COALESCE(SUM(passed_count), 0) AS total_passed
            FROM scans
            """
        ).fetchone()

        recent_rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 12"
        ).fetchall()

    recent_scans = [dict(r) for r in recent_rows]
    # Reverse chronological order for left-to-right trend chart
    trend_scans = list(reversed(recent_scans))

    return {
        "total_scans": int(agg["total_scans"]),
        "average_score": float(agg["average_score"]),
        "total_findings": int(agg["total_findings"]),
        "critical_findings": int(agg["critical_findings"]),
        "high_findings": int(agg["high_findings"]),
        "medium_findings": int(agg["medium_findings"]),
        "low_findings": int(agg["low_findings"]),
        "total_passed": int(agg["total_passed"]),
        "recent_scans": recent_scans,
        "score_trend": [
            {
                "id": s["id"],
                "label": f"#{s['id']} {s['target_domain'][:18]}",
                "score": s["score"],
                "timestamp": s["scan_timestamp"],
            }
            for s in trend_scans
        ],
        "severity_distribution": {
            "Critical": int(agg["critical_findings"]),
            "High": int(agg["high_findings"]),
            "Medium": int(agg["medium_findings"]),
            "Low": int(agg["low_findings"]),
            "Passed": int(agg["total_passed"]),
        },
    }
