"""SQLite persistence layer for Zerra v2.

Provides durable storage for repositories, scan executions, security findings,
and integration events with automatic migrations.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional
from uuid import uuid4

from agent.scanner.models import Finding

logger = logging.getLogger("zerra.db")

DB_PATH = os.environ.get("ZERRA_DB_PATH", str(Path(__file__).parent.parent / "zerra.db"))


class ZerraDatabase:
    """Thread-safe SQLite database manager for Zerra."""

    def __init__(self, db_path: str = DB_PATH) -> None:
        self.db_path = db_path
        self._init_schema()

    @contextmanager
    def _get_conn(self) -> Iterator[sqlite3.Connection]:
        """Open a connection, commit on success, and always close it."""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        """Create tables and indices if not already present."""
        with self._get_conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS repositories (
                    id TEXT PRIMARY KEY,
                    url TEXT NOT NULL UNIQUE,
                    branch TEXT NOT NULL DEFAULT 'main',
                    auto_scan INTEGER NOT NULL DEFAULT 1,
                    scan_mode TEXT NOT NULL DEFAULT 'standard',
                    github_token TEXT,
                    status TEXT NOT NULL DEFAULT 'active',
                    last_scan_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    repo_url TEXT NOT NULL,
                    branch TEXT NOT NULL DEFAULT 'main',
                    commit_sha TEXT,
                    mode TEXT NOT NULL DEFAULT 'standard',
                    status TEXT NOT NULL DEFAULT 'completed',
                    security_score TEXT NOT NULL DEFAULT 'B',
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    critical_count INTEGER NOT NULL DEFAULT 0,
                    high_count INTEGER NOT NULL DEFAULT 0,
                    medium_count INTEGER NOT NULL DEFAULT 0,
                    low_count INTEGER NOT NULL DEFAULT 0,
                    info_count INTEGER NOT NULL DEFAULT 0,
                    duration_seconds REAL NOT NULL DEFAULT 0.0,
                    languages_json TEXT NOT NULL DEFAULT '[]',
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    raw_json TEXT
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    repo_url TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    vulnerability_type TEXT NOT NULL,
                    cwe_id TEXT,
                    cvss_score REAL,
                    owasp_category TEXT,
                    file_path TEXT,
                    line_start INTEGER,
                    line_end INTEGER,
                    code_snippet TEXT,
                    rule_id TEXT,
                    status TEXT NOT NULL DEFAULT 'open',
                    has_fix INTEGER NOT NULL DEFAULT 0,
                    fix_data_json TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS webhook_logs (
                    id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    repo_name TEXT NOT NULL,
                    commit_sha TEXT,
                    status TEXT NOT NULL,
                    scan_id TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scans_repo_url ON scans(repo_url);
                CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
                CREATE INDEX IF NOT EXISTS idx_findings_repo_url ON findings(repo_url);
            """)

    # ──────────────────────────────────────────────────────────
    # Repositories
    # ──────────────────────────────────────────────────────────

    def save_repo(self, repo: dict[str, Any]) -> dict[str, Any]:
        """Insert or update a repository record."""
        now = datetime.now(timezone.utc).isoformat()
        repo_id = repo.get("id") or uuid4().hex[:12]
        with self._get_conn() as conn:
            conn.execute("""
                INSERT INTO repositories (id, url, branch, auto_scan, scan_mode, github_token, status, last_scan_id, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    branch=excluded.branch,
                    auto_scan=excluded.auto_scan,
                    scan_mode=excluded.scan_mode,
                    github_token=COALESCE(excluded.github_token, repositories.github_token),
                    status=excluded.status,
                    last_scan_id=COALESCE(excluded.last_scan_id, repositories.last_scan_id),
                    updated_at=excluded.updated_at
            """, (
                repo_id,
                repo["url"],
                repo.get("branch", "main"),
                1 if repo.get("auto_scan", True) else 0,
                repo.get("scan_mode", "standard"),
                repo.get("github_token"),
                repo.get("status", "active"),
                repo.get("last_scan_id"),
                repo.get("created_at", now),
                now,
            ))
            row = conn.execute("SELECT * FROM repositories WHERE url = ?", (repo["url"],)).fetchone()
            return dict(row)

    def get_repo(self, repo_id: str) -> Optional[dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM repositories WHERE id = ?", (repo_id,)).fetchone()
            return dict(row) if row else None

    def get_repo_by_url(self, url: str) -> Optional[dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM repositories WHERE url = ?", (url,)).fetchone()
            return dict(row) if row else None

    def list_repos(self) -> list[dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT * FROM repositories ORDER BY created_at DESC").fetchall()
            return [dict(r) for r in rows]

    def delete_repo(self, repo_id: str) -> bool:
        with self._get_conn() as conn:
            cursor = conn.execute("DELETE FROM repositories WHERE id = ?", (repo_id,))
            return cursor.rowcount > 0

    def update_repo_last_scan(self, repo_id: str, scan_id: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                "UPDATE repositories SET last_scan_id = ?, updated_at = ? WHERE id = ?",
                (scan_id, now, repo_id),
            )

    # ──────────────────────────────────────────────────────────
    # Scans
    # ──────────────────────────────────────────────────────────

    def save_scan(self, scan_result: Any) -> None:
        """Save a ScanResult or scan dict and its findings into SQLite."""
        if hasattr(scan_result, "model_dump"):
            data = scan_result.model_dump(mode="json")
            # These are computed properties, so model_dump() leaves them out.
            for name in ("security_score", "critical_count", "high_count", "medium_count", "low_count"):
                data[name] = getattr(scan_result, name)
        elif isinstance(scan_result, dict):
            data = scan_result
        else:
            raise ValueError(f"Unsupported scan_result type: {type(scan_result)}")

        scan_id = data.get("id") or uuid4().hex[:12]
        started = data.get("started_at")
        if isinstance(started, datetime):
            started = started.isoformat()
        completed = data.get("completed_at")
        if isinstance(completed, datetime):
            completed = completed.isoformat()

        findings = data.get("findings", [])
        languages = json.dumps(data.get("languages_detected", []))

        with self._get_conn() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO scans (
                    id, repo_url, branch, commit_sha, mode, status,
                    security_score, findings_count, critical_count, high_count,
                    medium_count, low_count, info_count, duration_seconds,
                    languages_json, started_at, completed_at, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_id,
                data.get("repo_url", ""),
                data.get("branch", "main"),
                data.get("commit_sha"),
                str(data.get("mode", "standard")),
                str(data.get("status", "completed")),
                data.get("security_score", "B"),
                len(findings),
                data.get("critical_count", 0),
                data.get("high_count", 0),
                data.get("medium_count", 0),
                data.get("low_count", 0),
                data.get("info_count", 0),
                float(data.get("duration_seconds") or 0.0),
                languages,
                started or datetime.now(timezone.utc).isoformat(),
                completed,
                json.dumps(data),
            ))

            # Store findings
            for f in findings:
                f_id = f.get("id") or uuid4().hex[:12]
                conn.execute("""
                    INSERT OR REPLACE INTO findings (
                        id, scan_id, repo_url, title, description, severity,
                        vulnerability_type, cwe_id, cvss_score, owasp_category,
                        file_path, line_start, line_end, code_snippet, rule_id,
                        status, has_fix, fix_data_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f_id,
                    scan_id,
                    data.get("repo_url", ""),
                    f.get("title", "Finding"),
                    f.get("description", ""),
                    str(f.get("severity", "medium")),
                    str(f.get("vulnerability_type", "sast")),
                    f.get("cwe_id"),
                    f.get("cvss_score"),
                    f.get("owasp_category"),
                    f.get("file_path"),
                    f.get("line_start"),
                    f.get("line_end"),
                    f.get("code_snippet"),
                    f.get("rule_id"),
                    str(f.get("status", "open")),
                    1 if f.get("fix_suggestion") else 0,
                    json.dumps(f.get("fix_suggestion")) if f.get("fix_suggestion") else None,
                    datetime.now(timezone.utc).isoformat(),
                ))

            # Update repo's last_scan_id if repo exists
            conn.execute(
                "UPDATE repositories SET last_scan_id = ? WHERE url = ?",
                (scan_id, data.get("repo_url", "")),
            )

    def get_scan(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            res = dict(row)
            if res.get("raw_json"):
                try:
                    return json.loads(res["raw_json"])
                except Exception:
                    pass
            # Reconstruct from fields
            findings_rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
            res["findings"] = [dict(f) for f in findings_rows]
            res["languages_detected"] = json.loads(res.get("languages_json", "[]"))
            return res

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["languages"] = json.loads(d.get("languages_json", "[]"))
                d.pop("raw_json", None)
                result.append(d)
            return result

    # ──────────────────────────────────────────────────────────
    # Findings
    # ──────────────────────────────────────────────────────────

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        """Load one finding. ``metadata["repo_url"]`` holds its repository."""
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            return None
        data = {key: row[key] for key in row.keys() if key in Finding.model_fields and row[key] is not None}
        if row["fix_data_json"]:
            data["fix_suggestion"] = json.loads(row["fix_data_json"])
        data["metadata"] = {"repo_url": row["repo_url"], "scan_id": row["scan_id"]}
        return Finding.model_validate(data)

    def list_findings(
        self,
        severity: Optional[str] = None,
        repo_url: Optional[str] = None,
        scan_id: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM findings WHERE 1=1"
        params: list[Any] = []
        if severity:
            query += " AND LOWER(severity) = LOWER(?)"
            params.append(severity)
        if repo_url:
            query += " AND repo_url = ?"
            params.append(repo_url)
        if scan_id:
            query += " AND scan_id = ?"
            params.append(scan_id)

        query += " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, created_at DESC LIMIT ?"
        params.append(limit)

        with self._get_conn() as conn:
            rows = conn.execute(query, params).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                if item.get("fix_data_json"):
                    try:
                        item["fix_suggestion"] = json.loads(item["fix_data_json"])
                    except Exception:
                        item["fix_suggestion"] = None
                results.append(item)
            return results

    # ──────────────────────────────────────────────────────────
    # Dashboard Aggregations
    # ──────────────────────────────────────────────────────────

    def get_stats(self) -> dict[str, Any]:
        with self._get_conn() as conn:
            repo_count = conn.execute("SELECT COUNT(*) FROM repositories").fetchone()[0]
            scan_count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            finding_count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            crit_count = conn.execute("SELECT COUNT(*) FROM findings WHERE LOWER(severity) = 'critical'").fetchone()[0]
            high_count = conn.execute("SELECT COUNT(*) FROM findings WHERE LOWER(severity) = 'high'").fetchone()[0]
            med_count = conn.execute("SELECT COUNT(*) FROM findings WHERE LOWER(severity) = 'medium'").fetchone()[0]
            low_count = conn.execute("SELECT COUNT(*) FROM findings WHERE LOWER(severity) = 'low'").fetchone()[0]

            # Overall grade calculation
            weight = crit_count * 10 + high_count * 5 + med_count * 2
            if scan_count == 0:
                overall_grade = "A+"
            elif weight == 0:
                overall_grade = "A"
            elif weight <= 5:
                overall_grade = "B"
            elif weight <= 15:
                overall_grade = "C"
            elif weight <= 30:
                overall_grade = "D"
            else:
                overall_grade = "F"

            recent_scans = conn.execute(
                "SELECT id, repo_url, security_score, findings_count, completed_at FROM scans ORDER BY started_at DESC LIMIT 5"
            ).fetchall()

            return {
                "total_repos": repo_count,
                "total_scans": scan_count,
                "total_findings": finding_count,
                "total_critical": crit_count,
                "total_high": high_count,
                "total_medium": med_count,
                "total_low": low_count,
                "overall_grade": overall_grade,
                "recent_scans": [
                    {
                        "id": r["id"],
                        "repo_url": r["repo_url"],
                        "grade": r["security_score"],
                        "findings": r["findings_count"],
                        "completed_at": r["completed_at"],
                    }
                    for r in recent_scans
                ],
            }


# Global singleton instance
_db_instance: Optional[ZerraDatabase] = None


def get_db(db_path: str = DB_PATH) -> ZerraDatabase:
    """Return singleton instance of ZerraDatabase."""
    global _db_instance
    if _db_instance is None:
        _db_instance = ZerraDatabase(db_path)
    return _db_instance
