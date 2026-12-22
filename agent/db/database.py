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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Optional
from uuid import uuid4

from agent.scanner.models import Finding, FindingStatus, ScanResult, ScanStatus, Severity

logger = logging.getLogger("zerra.db")

DB_PATH = os.environ.get("ZERRA_DB_PATH", str(Path(__file__).parent.parent / "zerra.db"))


# The newest completed full scan of each repository.
_LATEST_SCANS = """
    SELECT id FROM (
        SELECT id, ROW_NUMBER() OVER (PARTITION BY repo_url ORDER BY started_at DESC) AS position
        FROM scans WHERE status = 'completed' AND pull_request IS NULL
    ) WHERE position = 1
"""

_LIST_FINDINGS = f"""
    SELECT * FROM findings
    WHERE (scan_id = :scan_id OR (:scan_id IS NULL AND scan_id IN ({_LATEST_SCANS})))
        AND (:severity IS NULL OR severity = :severity) AND (:repo_url IS NULL OR repo_url = :repo_url)
    ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
        WHEN 'low' THEN 3 ELSE 4 END, file_path, line_start LIMIT :limit
"""

# Columns added after the first release, so that older databases keep working.
_ADDED_COLUMNS = (
    ("scans", "pull_request", "ALTER TABLE scans ADD COLUMN pull_request INTEGER"),
    ("findings", "fingerprint", "ALTER TABLE findings ADD COLUMN fingerprint TEXT"),
    ("findings", "metadata_json", "ALTER TABLE findings ADD COLUMN metadata_json TEXT"),
    ("findings", "confidence", "ALTER TABLE findings ADD COLUMN confidence REAL"),
    ("findings", "references_json", "ALTER TABLE findings ADD COLUMN references_json TEXT"),
    ("findings", "package_name", "ALTER TABLE findings ADD COLUMN package_name TEXT"),
    ("findings", "package_version", "ALTER TABLE findings ADD COLUMN package_version TEXT"),
    ("findings", "fixed_version", "ALTER TABLE findings ADD COLUMN fixed_version TEXT"),
    ("findings", "cve_id", "ALTER TABLE findings ADD COLUMN cve_id TEXT"),
)


def _days(start: str, end: str) -> float:
    return max((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() / 86400, 0.0)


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

                CREATE TABLE IF NOT EXISTS dismissals (
                    repo_url TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    title TEXT NOT NULL,
                    file_path TEXT,
                    rule_id TEXT,
                    reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (repo_url, fingerprint)
                );

                CREATE TABLE IF NOT EXISTS records (
                    kind TEXT NOT NULL,
                    id TEXT NOT NULL,
                    data_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (kind, id)
                );

                CREATE INDEX IF NOT EXISTS idx_scans_repo_url ON scans(repo_url);
                CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
                CREATE INDEX IF NOT EXISTS idx_findings_repo_url ON findings(repo_url);
            """)
            for table, column, statement in _ADDED_COLUMNS:
                if not conn.execute("SELECT 1 FROM pragma_table_info(?) WHERE name = ?", (table, column)).fetchone():
                    conn.execute(statement)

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

    def save_scan(self, scan: ScanResult) -> None:
        """Store a scan and its findings, replacing an earlier copy."""
        data = scan.model_dump(mode="json")
        # These are computed properties, so model_dump() leaves them out.
        for name in ("security_score", "critical_count", "high_count", "medium_count", "low_count"):
            data[name] = getattr(scan, name)
        now = datetime.now(timezone.utc).isoformat()
        info = sum(1 for finding in scan.open_findings if finding.severity == Severity.INFO)
        with self._get_conn() as conn:
            conn.execute("""
                INSERT INTO scans (
                    id, repo_url, branch, commit_sha, mode, status, security_score, findings_count,
                    critical_count, high_count, medium_count, low_count, info_count, duration_seconds,
                    languages_json, started_at, completed_at, raw_json, pull_request
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status, security_score=excluded.security_score,
                    findings_count=excluded.findings_count, critical_count=excluded.critical_count,
                    high_count=excluded.high_count, medium_count=excluded.medium_count,
                    low_count=excluded.low_count, info_count=excluded.info_count, raw_json=excluded.raw_json
            """, (
                scan.id, scan.repo_url, scan.branch or "", scan.commit_sha, data["mode"], data["status"],
                scan.security_score, len(scan.open_findings), scan.critical_count, scan.high_count,
                scan.medium_count, scan.low_count, info, scan.duration_seconds or 0.0,
                json.dumps(scan.languages_detected), data["started_at"] or now, data["completed_at"],
                json.dumps(data), scan.pull_request,
            ))
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan.id,))
            conn.executemany("""
                INSERT INTO findings (
                    id, scan_id, repo_url, title, description, severity, vulnerability_type, cwe_id, cvss_score,
                    owasp_category, file_path, line_start, line_end, code_snippet, rule_id, status, has_fix,
                    fix_data_json, created_at, fingerprint, metadata_json, confidence, references_json,
                    package_name, package_version, fixed_version, cve_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, [(
                f.id, scan.id, scan.repo_url, f.title, f.description, f.severity.value, f.vulnerability_type.value,
                f.cwe_id, f.cvss_score, f.owasp_category, f.file_path, f.line_start, f.line_end, f.code_snippet,
                f.rule_id, f.status.value, int(bool(f.fix_suggestion and f.fix_suggestion.auto_applicable)),
                f.fix_suggestion.model_dump_json() if f.fix_suggestion else None, now, f.fingerprint,
                json.dumps(f.metadata), f.confidence, json.dumps(f.references), f.package_name, f.package_version,
                f.fixed_version, f.cve_id,
            ) for f in scan.findings])
            if scan.pull_request is None and scan.status == ScanStatus.COMPLETED:
                conn.execute("UPDATE repositories SET last_scan_id = ? WHERE url = ?", (scan.id, scan.repo_url))

    def get_scan(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT raw_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return json.loads(row["raw_json"]) if row and row["raw_json"] else None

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
        data["references"] = json.loads(row["references_json"] or "[]")
        data["metadata"] = {
            **json.loads(row["metadata_json"] or "{}"), "repo_url": row["repo_url"], "scan_id": row["scan_id"],
        }
        return Finding.model_validate(data)

    def list_findings(
        self,
        severity: Optional[str] = None,
        repo_url: Optional[str] = None,
        scan_id: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List findings, worst first.

        Without ``scan_id`` this covers the latest scan of each repository, so
        scanning twice does not list the same problem twice.
        """
        with self._get_conn() as conn:
            rows = conn.execute(_LIST_FINDINGS, {
                "scan_id": scan_id or None, "severity": severity.lower() if severity else None,
                "repo_url": repo_url or None, "limit": limit,
            }).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["fix_suggestion"] = json.loads(item.pop("fix_data_json") or "null")
            item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
            item["references"] = json.loads(item.pop("references_json") or "[]")
            item["has_fix"] = bool(item["has_fix"])
            results.append(item)
        return results

    # ──────────────────────────────────────────────────────────
    # Dismissals and baselines
    # ──────────────────────────────────────────────────────────

    def set_dismissed(self, finding_id: str, dismissed: bool, reason: str = "") -> Optional[Finding]:
        """Dismiss a finding as a false positive, or bring it back.

        The decision is stored by fingerprint, so it holds for later scans of
        the same repository but not for the same rule elsewhere.
        """
        finding = self.get_finding(finding_id)
        if finding is None:
            return None
        scan = ScanResult.model_validate(self.get_scan(finding.metadata["scan_id"]))
        stored = next(item for item in scan.findings if item.id == finding_id)
        with self._get_conn() as conn:
            if dismissed:
                conn.execute(
                    "INSERT OR REPLACE INTO dismissals VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (scan.repo_url, stored.fingerprint, stored.title, stored.file_path, stored.rule_id, reason,
                     datetime.now(timezone.utc).isoformat()),
                )
            else:
                conn.execute("DELETE FROM dismissals WHERE repo_url = ? AND fingerprint = ?",
                             (scan.repo_url, stored.fingerprint))
        status = FindingStatus.FALSE_POSITIVE if dismissed else FindingStatus.OPEN
        for item in scan.findings:
            if item.fingerprint == stored.fingerprint:
                item.status = status
        self.save_scan(scan)
        return self.get_finding(finding_id)

    def list_dismissals(self) -> list[dict[str, Any]]:
        with self._get_conn() as conn:
            return [dict(row) for row in conn.execute("SELECT * FROM dismissals ORDER BY created_at DESC")]

    def dismissed_fingerprints(self, repo_url: str) -> set[str]:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT fingerprint FROM dismissals WHERE repo_url = ?", (repo_url,)).fetchall()
        return {row["fingerprint"] for row in rows}

    def known_fingerprints(self, repo_url: str) -> Optional[set[str]]:
        """Fingerprints in the last full scan, or None when there is none yet."""
        with self._get_conn() as conn:
            scan = conn.execute(
                "SELECT id FROM scans WHERE repo_url = ? AND pull_request IS NULL AND status = 'completed' "
                "ORDER BY started_at DESC LIMIT 1", (repo_url,),
            ).fetchone()
            if scan is None:
                return None
            rows = conn.execute("SELECT fingerprint FROM findings WHERE scan_id = ?", (scan["id"],)).fetchall()
        return {row["fingerprint"] for row in rows}

    # ──────────────────────────────────────────────────────────
    # Records: JSON documents that must survive a restart
    # ──────────────────────────────────────────────────────────

    def save_record(self, kind: str, record_id: str, data: dict[str, Any], keep: int = 1000) -> None:
        """Store a document, keeping only the newest ``keep`` of its kind."""
        with self._get_conn() as conn:
            conn.execute(
                "INSERT INTO records VALUES (?, ?, ?, ?) "
                "ON CONFLICT(kind, id) DO UPDATE SET data_json = excluded.data_json",
                (kind, record_id, json.dumps(data), datetime.now(timezone.utc).isoformat()),
            )
            conn.execute(
                "DELETE FROM records WHERE kind = ? AND id NOT IN "
                "(SELECT id FROM records WHERE kind = ? ORDER BY created_at DESC LIMIT ?)", (kind, kind, keep),
            )

    def add_record_once(self, kind: str, record_id: str, keep: int = 5000) -> bool:
        """Claim an ID. Returns False when it was claimed before, even by another thread."""
        with self._get_conn() as conn:
            added = conn.execute(
                "INSERT OR IGNORE INTO records VALUES (?, ?, '{}', ?)",
                (kind, record_id, datetime.now(timezone.utc).isoformat()),
            ).rowcount
            conn.execute(
                "DELETE FROM records WHERE kind = ? AND id NOT IN "
                "(SELECT id FROM records WHERE kind = ? ORDER BY created_at DESC LIMIT ?)", (kind, kind, keep),
            )
        return added == 1

    def delete_record(self, kind: str, record_id: str) -> None:
        """Forget a document or a claimed ID."""
        with self._get_conn() as conn:
            conn.execute("DELETE FROM records WHERE kind = ? AND id = ?", (kind, record_id))

    def load_records(self, kind: str) -> list[dict[str, Any]]:
        """Load every document of a kind, oldest first."""
        with self._get_conn() as conn:
            rows = conn.execute("SELECT data_json FROM records WHERE kind = ? ORDER BY created_at", (kind,)).fetchall()
        return [json.loads(row["data_json"]) for row in rows]

    # ──────────────────────────────────────────────────────────
    # Dashboard Aggregations
    # ──────────────────────────────────────────────────────────

    def get_stats(self) -> dict[str, Any]:
        """Totals from the latest scan of each repository."""
        with self._get_conn() as conn:
            repos = conn.execute("SELECT COUNT(*) FROM repositories").fetchone()[0]
            scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            latest = conn.execute(f"SELECT * FROM scans WHERE id IN ({_LATEST_SCANS})").fetchall()
            recent = conn.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 5").fetchall()
        grades = ["A+", "A", "B", "C", "D", "F"]
        worst = max((row["security_score"] for row in latest if row["security_score"] in grades),
                    key=grades.index, default=None)
        return {
            "total_repos": repos,
            "total_scans": scans,
            "total_findings": sum(row["findings_count"] for row in latest),
            **{f"total_{name}": sum(row[f"{name}_count"] for row in latest)
               for name in ("critical", "high", "medium", "low")},
            # The lowest grade of any repository, or None before the first scan.
            "overall_grade": worst,
            "average_days_open": self.average_days_open(),
            "recent_scans": [{
                "id": row["id"], "repo_url": row["repo_url"], "grade": row["security_score"],
                "findings": row["findings_count"], "completed_at": row["completed_at"],
            } for row in recent],
        }

    def average_days_open(self) -> Optional[float]:
        """Average days from first seeing a problem until it was fixed or dismissed.

        None until one is closed. A problem that comes back starts again. Scans
        are compared only with others of the same branch and depth.
        """
        with self._get_conn() as conn:
            scans = conn.execute(
                "SELECT id, repo_url, branch, mode, started_at FROM scans "
                "WHERE status = 'completed' AND pull_request IS NULL ORDER BY started_at").fetchall()
            found: dict[str, dict[str, str]] = {}
            for row in conn.execute("SELECT scan_id, fingerprint, status FROM findings WHERE fingerprint IS NOT NULL"):
                found.setdefault(row["scan_id"], {})[row["fingerprint"]] = row["status"]
            dismissed_at = {(row["repo_url"], row["fingerprint"]): row["created_at"]
                            for row in conn.execute("SELECT repo_url, fingerprint, created_at FROM dismissals")}
        first_seen: dict[tuple, str] = {}
        closed: dict[tuple, float] = {}
        previous: dict[tuple, dict[str, str]] = {}
        for scan in scans:
            series = (scan["repo_url"], scan["branch"], scan["mode"])
            now = found.get(scan["id"], {})
            for name, status in previous.get(series, {}).items():
                if name not in now:
                    since = first_seen.pop((*series, name))
                    if status == FindingStatus.OPEN.value:
                        closed[(*series, name, scan["id"])] = _days(since, scan["started_at"])
            for name, status in now.items():
                since = first_seen.setdefault((*series, name), scan["started_at"])
                decided = dismissed_at.get((scan["repo_url"], name))
                if status != FindingStatus.OPEN.value and decided:
                    closed[(*series, name, "dismissed")] = _days(since, decided)
            previous[series] = now
        return round(sum(closed.values()) / len(closed), 1) if closed else None

    def get_trends(self, days: int = 30, repo_url: Optional[str] = None) -> list[dict[str, Any]]:
        """Findings by severity for each full scan in the period, oldest first."""
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        query = ("SELECT id, repo_url, started_at, security_score, critical_count, high_count, medium_count, "
                 "low_count FROM scans WHERE status = 'completed' AND pull_request IS NULL AND started_at >= ?")
        params: list[Any] = [since]
        if repo_url:
            query += " AND repo_url = ?"
            params.append(repo_url)
        with self._get_conn() as conn:
            return [dict(row) for row in conn.execute(query + " ORDER BY started_at", params)]


# Global singleton instance
_db_instance: Optional[ZerraDatabase] = None


def get_db(db_path: str = DB_PATH) -> ZerraDatabase:
    """Return singleton instance of ZerraDatabase."""
    global _db_instance
    if _db_instance is None:
        _db_instance = ZerraDatabase(db_path)
    return _db_instance
