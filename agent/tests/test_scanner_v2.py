"""Comprehensive test suite for Zerra v2 Scanner, Integrations, Notifications, and Database."""

import os
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from agent.scanner.models import Finding, Severity, VulnerabilityType, ScanConfig, ScanMode
from agent.scanner.languages import detect_languages
from agent.scanner.secrets import scan_file_for_secrets, scan_directory_for_secrets
from agent.scanner.sast import scan_directory_with_rules, load_all_rules
from agent.scanner.repo_scanner import RepoScanner
from agent.integrations.fix_generator import generate_fix
from agent.notifications.dispatcher import NotificationDispatcher
from agent.db.database import ZerraDatabase


def test_language_detection(tmp_path):
    (tmp_path / "main.py").write_text("print('hello')")
    (tmp_path / "service.go").write_text("package main")
    (tmp_path / "app.tsx").write_text("export default function App() {}")
    (tmp_path / "Cargo.toml").write_text("[package]\nname = 'test'")

    profile = detect_languages(tmp_path)
    langs = profile.language_list
    assert "python" in langs
    assert "go" in langs
    assert "typescript" in langs


def test_secret_detection(tmp_path):
    cfg_file = tmp_path / "config.py"
    cfg_file.write_text("""
AWS_ACCESS = "AKIAIOSFODNN7EXAMPLE"
STRIPE_KEY = "sk_test_51NABC1234567890abcdefghijklmnopqrstuvwxyz"
""")
    findings = scan_file_for_secrets(cfg_file, tmp_path)
    assert len(findings) >= 2
    rule_ids = [f.rule_id for f in findings]
    assert any("aws" in r.lower() for r in rule_ids)
    assert any("stripe" in r.lower() for r in rule_ids)


def test_sast_scanning_and_fix_generation(tmp_path):
    vuln_file = tmp_path / "models.py"
    vuln_file.write_text("""
def get_user(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
""")
    rules = load_all_rules()
    findings = scan_directory_with_rules(tmp_path, rules=rules)
    assert len(findings) > 0

    sqli = next((f for f in findings if "sql" in (f.rule_id or "").lower()), findings[0])
    fix = generate_fix(sqli)
    assert fix is not None
    assert fix.file_path == "models.py"


def test_end_to_end_repo_scanner(tmp_path):
    # Setup miniature test repo
    (tmp_path / "app.py").write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"\ndef test(): pass\n')
    (tmp_path / "requirements.txt").write_text("urllib3==1.26.5\n")

    scanner = RepoScanner()
    config = ScanConfig(repo_url=str(tmp_path), mode=ScanMode.QUICK)
    result = scanner.scan(config)

    assert result.status.value == "completed"
    assert len(result.findings) >= 1
    assert result.security_score in ["A", "B", "C", "D", "F"]
    assert "python" in [l.lower() for l in result.languages_detected]


def test_database_persistence_and_stats(tmp_path):
    db = ZerraDatabase(str(tmp_path / "zerra_test.db"))
    assert db.list_repos() == [] and db.list_scans() == []

    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text('import os\nos.system("ping " + host)\n')
    repo = db.save_repo({"id": "custom-123", "url": str(project), "branch": "main"})
    result = RepoScanner().scan(ScanConfig(repo_url=repo["url"], mode=ScanMode.QUICK))
    assert result.findings
    db.save_scan(result)

    # The stored scan must keep the grade and counts of the real one.
    stored = db.list_scans()[0]
    assert stored["security_score"] == result.security_score
    assert stored["critical_count"] == result.critical_count
    assert stored["high_count"] == result.high_count
    assert db.get_scan(result.id)["security_score"] == result.security_score
    assert db.get_repo("custom-123")["last_scan_id"] == result.id
    assert db.get_stats()["total_findings"] == len(result.findings)

    finding = db.get_finding(result.findings[0].id)
    assert finding.title == result.findings[0].title
    assert finding.metadata["repo_url"] == str(project)
    assert db.get_finding("missing") is None


def test_average_days_open(tmp_path):
    db = ZerraDatabase(str(tmp_path / "days.db"))
    today = datetime.now(timezone.utc)

    def scan(days_ago, *lines, branch="main"):
        project = tmp_path / uuid4().hex
        project.mkdir()
        (project / "app.py").write_text("import hashlib\n" + "\n".join(lines) + "\n")
        result = RepoScanner().scan(ScanConfig(repo_url="shop", branch=branch), project)
        result.started_at = today - timedelta(days=days_ago)
        db.save_scan(result)
        return result

    evaluated, hashed = "result = eval(input())", "hashlib.md5(b'x')"
    scan(10, evaluated, hashed)
    assert db.average_days_open() is None
    scan(9, branch="other")
    assert db.average_days_open() is None, "another branch does not count as a fix"
    latest = scan(6, hashed)
    assert db.average_days_open() == 4
    db.set_dismissed(latest.findings[0].id, True, "Used as a checksum")
    assert db.average_days_open() == 7, "4 days to a fix and 10 to a dismissal"
    scan(2, evaluated)
    scan(0)
    assert db.get_stats()["average_days_open"] == 5.3, "a problem that comes back is counted again"


def test_older_databases_gain_the_new_columns(tmp_path):
    path = str(tmp_path / "old.db")
    with sqlite3.connect(path) as old:
        old.execute("CREATE TABLE scans (id TEXT PRIMARY KEY, repo_url TEXT, started_at TEXT)")
    old.close()
    for _ in range(2):
        ZerraDatabase(path)
    with sqlite3.connect(path) as upgraded:
        columns = {row[1] for row in upgraded.execute("PRAGMA table_info(scans)")}
    upgraded.close()
    assert "pull_request" in columns


def test_findings_can_be_filtered(tmp_path):
    db = ZerraDatabase(str(tmp_path / "filters.db"))
    for name in ("one", "two"):
        project = tmp_path / name
        project.mkdir()
        (project / "app.py").write_text("import hashlib\nresult = eval(input())\nhashlib.md5(b'x')\n")
        db.save_scan(RepoScanner().scan(ScanConfig(repo_url=name), project))
    everything = db.list_findings()
    assert {item["repo_url"] for item in everything} == {"one", "two"}
    first = everything[0]
    assert {item["severity"] for item in db.list_findings(severity=first["severity"].upper())} == {first["severity"]}
    assert {item["repo_url"] for item in db.list_findings(repo_url="two")} == {"two"}
    assert {item["scan_id"] for item in db.list_findings(scan_id=first["scan_id"])} == {first["scan_id"]}
    assert db.list_findings(scan_id="none") == [] and len(db.list_findings(limit=1)) == 1


def test_notification_dispatcher():
    dispatcher = NotificationDispatcher()
    results = dispatcher.test_all_channels()
    assert isinstance(results, dict)
