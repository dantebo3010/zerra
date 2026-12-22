"""Fixes, pull requests, comments, dismissals and restarts, without a network."""

import subprocess
import time

import pytest
from fastapi.testclient import TestClient

from agent import pr_engine
from agent.api import app
from agent.core import state
from agent.core.scanning import PullRequestRef, execute_scan
from agent.db.database import get_db
from agent.integrations import git_auth, pr_feedback
from agent.pr_engine import PREngine
from agent.queue import JobStatus, ScanQueue
from agent.sandbox import TestOutcome, TestStatus
from agent.scanner.models import ScanConfig, ScanMode

VULNERABLE = '''import sqlite3


def find(cur, name):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    cur.execute(query)
    return cur.fetchall()
'''


class FakeGitHub:
    """Records calls instead of making them."""

    def __init__(self, token=""):
        self.pulls, self.issues, self.statuses, self.comments, self.sarif = [], [], [], {}, 0

    def branch_exists(self, _owner, _repo, branch):
        return any(pull["head_branch"] == branch for pull in self.pulls)

    def create_pull_request(self, _owner, _repo, **data):
        self.pulls.append(data)
        return {"number": len(self.pulls), "html_url": f"https://github.com/o/r/pull/{len(self.pulls)}"}

    def find_open_issue(self, _owner, _repo, marker):
        return next((issue for issue in self.issues if marker in issue["body"]), None)

    def create_issue(self, _owner, _repo, **data):
        self.issues.append({**data, "number": len(self.issues) + 1})
        return {"number": len(self.issues), "html_url": "https://github.com/o/r/issues/1"}

    def upsert_pr_comment(self, _owner, _repo, number, _marker, body):
        self.comments[number] = body

    def set_commit_status(self, _owner, _repo, sha, status, text):
        self.statuses.append((sha, status, text))

    def upload_sarif(self, *_args):
        raise RuntimeError("GitHub API error 403")


def git(folder, *arguments):
    done = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@localhost", *arguments],
                          cwd=folder, capture_output=True, text=True, check=True)
    return done.stdout.strip()


@pytest.fixture
def repository(tmp_path):
    """A clone with a bare remote standing in for GitHub."""
    remote, clone = tmp_path / "remote.git", tmp_path / "clone"
    git(tmp_path, "init", "--quiet", "--bare", "-b", "main", str(remote))
    git(tmp_path, "init", "--quiet", "-b", "main", str(clone))
    (clone / "app.py").write_text(VULNERABLE, newline="\n")
    (clone / "x.py").write_text("eval(data)\n", newline="\n")
    git(clone, "add", "-A")
    git(clone, "commit", "--quiet", "-m", "start")
    git(clone, "remote", "add", "origin", str(remote))
    git(clone, "push", "--quiet", "origin", "main")
    return clone, remote


@pytest.fixture
def engine(repository, monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr(pr_engine, "GitHubClient", lambda _token: fake)
    built = PREngine("secret-token", "https://github.com/o/r", repository[0], base_branch="main")
    built._remote = str(repository[1])
    return built, fake


def scan(folder):
    return execute_scan(ScanConfig(repo_url=str(folder), mode=ScanMode.QUICK))


def test_fix_reaches_a_pull_request_and_the_rest_become_issues(engine, repository, monkeypatch):
    built, fake = engine
    clone, remote = repository
    monkeypatch.setattr(pr_engine, "run_tests", lambda _folder: TestOutcome(TestStatus.NOT_RUN, "No tests were found"))
    (clone / "notes.txt").write_text("unsaved work")
    result = scan(clone)

    report = built.process(result)
    assert (len(report.prs_opened), len(report.issues_opened)) == (1, 1), (report.skipped, report.issues_opened)
    branch = fake.pulls[0]["head_branch"]
    pushed = git(remote, "show", f"{branch}:app.py")
    assert 'query = "SELECT * FROM users WHERE name = ?"' in pushed and "cur.execute(query, (name,))" in pushed
    assert "Tests were not run" in fake.pulls[0]["body"]
    # The developer's folder is untouched and the worktree is gone.
    assert (clone / "app.py").read_text() == VULNERABLE and (clone / "notes.txt").exists()
    assert git(clone, "worktree", "list").count("\n") == 0

    # A second run must not repeat anything.
    again = built.process(scan(clone))
    assert (len(again.prs_opened), len(again.issues_opened)) == (0, 0)
    assert all(item["reason"].startswith("Already") for item in again.skipped)


def test_fix_is_dropped_only_when_it_breaks_the_tests(engine, repository, monkeypatch):
    built, fake = engine
    broken = TestOutcome(TestStatus.FAILED, "boom")
    outcomes = iter([broken, TestOutcome(TestStatus.PASSED, "")])
    monkeypatch.setattr(pr_engine, "run_tests", lambda _folder: next(outcomes))
    built.process(scan(repository[0]))
    assert fake.pulls == []

    monkeypatch.setattr(pr_engine, "run_tests", lambda _folder: broken)
    built.process(scan(repository[0]))
    assert "also fail without this change" in fake.pulls[0]["body"]


def test_token_stays_out_of_git_arguments_and_errors(tmp_path, monkeypatch):
    seen = {}

    def fake_run(command, **options):
        seen.update(command=command, env=options["env"])
        return subprocess.CompletedProcess(command, 1, "", "fatal: https://x:tok-123@github.com/o/r denied tok-123")

    monkeypatch.setattr(git_auth.subprocess, "run", fake_run)
    result = git_auth.run_git(["push", "https://github.com/o/r"], tmp_path, token="tok-123")
    assert "tok-123" not in " ".join(seen["command"]) + result.stderr
    assert any(value.startswith("AUTHORIZATION: basic ") for value in seen["env"].values())


def test_dismissal_lasts_and_covers_only_that_finding(repository):
    clone, _ = repository
    client = TestClient(app)
    first = scan(clone)
    target = next(f for f in first.findings if f.file_path == "x.py")
    assert client.post(f"/v1/findings/{target.id}/dismiss", json={"reason": "  short    "}).status_code == 422
    assert client.post(f"/v1/findings/{target.id}/dismiss", json={"reason": "only test data"}).json()["status"] == "false_positive"

    # Lines may move and the same rule may match elsewhere.
    (clone / "x.py").write_text("\n\neval(data)\n")
    (clone / "y.py").write_text("eval(other)\n")
    second = scan(clone)
    status = {f.file_path: f.status.value for f in second.findings}
    assert (status["x.py"], status["y.py"]) == ("false_positive", "open")
    assert len(second.open_findings) == len(second.findings) - 1
    assert any(item["reason"] == "only test data" for item in client.get("/v1/dismissals").json())

    moved = next(f for f in second.findings if f.file_path == "x.py")
    assert client.post(f"/v1/findings/{moved.id}/restore").json()["status"] == "open"
    assert {f.file_path: f.status.value for f in scan(clone).findings}["x.py"] == "open"


def test_pull_request_comment_separates_new_findings(repository, monkeypatch):
    clone, _ = repository
    fake = FakeGitHub()
    monkeypatch.setattr(pr_feedback, "GitHubClient", lambda _token: fake)
    baseline = scan(clone)
    (clone / "new.py").write_text("exec(code)  # </summary> @everyone\n")
    pull = PullRequestRef(full_name="o/r", number=7, head_sha="abc")
    result = execute_scan(ScanConfig(repo_url=str(clone), mode=ScanMode.QUICK, github_token="t"), pull)

    body = fake.comments[7]
    assert body.startswith(pr_feedback.MARKER)
    assert f"**1 new** and {len(baseline.findings)} already" in body
    assert fake.statuses[0][:2] == ("abc", "failure")
    # Pull request scans must not replace the baseline.
    assert get_db().known_fingerprints(str(clone)) == {f.fingerprint for f in baseline.findings}
    assert get_db().get_scan(result.id)["pull_request"] == 7


def test_queue_runs_jobs_and_survives_a_restart(repository):
    client = TestClient(app)
    job = client.post("/v1/queue/scan", json={
        "repo_url": str(repository[0]), "mode": "quick", "github_token": "job-secret"}).json()
    for _ in range(100):
        job = client.get(f"/v1/queue/jobs/{job['id']}").json()
        if job["status"] in ("completed", "failed"):
            break
        time.sleep(0.1)
    assert job["status"] == "completed" and client.get(f"/v1/scans/{job['scan_id']}").status_code == 200
    assert not any("job-secret" in str(record) for record in get_db().load_records("scan_job"))

    get_db().save_record("scan_job", "job-stuck", {
        "id": "job-stuck", "config": {"repo_url": "x"}, "status": "running"})
    restarted = ScanQueue()
    assert restarted.get_job(job["id"]).status == JobStatus.COMPLETED
    assert "restarted" in restarted.get_job("job-stuck").error


def test_runtime_state_survives_a_restart():
    with TestClient(app) as client:
        client.post("/v1/attack-sim/run")
        for number in range(1, 9):
            client.get(f"/demo/invoices/inv-b-{number:03d}", headers={"Authorization": "Bearer demo-attacker-token"})
        client.post("/v1/identities/finance-agent/revoke")
        cards = client.get("/v1/risk-cards").json()
        assert cards
    state.risk_cards.clear()
    state.engine.registry.restore("finance-agent")
    with TestClient(app) as client:
        assert [c["id"] for c in client.get("/v1/risk-cards").json()] == [c["id"] for c in cards]
        revoked = {i["id"]: i["is_revoked"] for i in client.get("/v1/identities").json()}
        assert revoked["finance-agent"]
        client.post("/v1/identities/finance-agent/restore")


def test_trends_and_exports(repository):
    client = TestClient(app)
    result = scan(repository[0])
    trend = client.get("/v1/dashboard/trends", params={"repo_url": str(repository[0])}).json()
    assert trend[-1]["id"] == result.id and trend[-1]["high_count"] == result.high_count
    assert client.get(f"/v1/scans/{result.id}/sbom").json()["bomFormat"] == "CycloneDX"
    assert client.get(f"/v1/scans/{result.id}/sarif").json()["version"] == "2.1.0"


def test_app_token_is_signed_for_github():
    import base64
    import json

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    from agent.integrations.github_app import app_jwt, installation_token

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    signed, _, signature = app_jwt("123", pem.replace("\n", "\\n"), now=1000).rpartition(".")
    key.public_key().verify(base64.urlsafe_b64decode(signature + "=="), signed.encode(), padding.PKCS1v15(), hashes.SHA256())
    claims = json.loads(base64.urlsafe_b64decode(signed.split(".")[1] + "=="))
    assert claims == {"iat": 970, "exp": 1540, "iss": "123"}
    assert installation_token(5) is None


def test_webhook_queues_a_pull_request_once(monkeypatch):
    import hashlib
    import hmac
    import json

    from agent.routers import webhooks

    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "hook")
    queued = []

    async def enqueue(config, repo_id=None, pull_request=None):
        queued.append((config, pull_request))
        return type("Job", (), {"id": "job-1"})()

    monkeypatch.setattr(webhooks.scan_queue, "enqueue", enqueue)
    monkeypatch.setattr(webhooks.GitHubClient, "list_pr_files", lambda *_args: ["app.py"])
    client = TestClient(app)
    client.post("/v1/repos", json={"name": "hooked", "url": "https://github.com/o/hooked"})
    # A deleted fork leaves "repo" null.
    body = json.dumps({
        "action": "opened", "repository": {"full_name": "o/hooked", "clone_url": "https://github.com/o/hooked.git"},
        "pull_request": {"number": 9, "head": {"sha": "a" * 40, "ref": "x", "repo": None}, "base": {"ref": "main"}},
    }).encode()

    def send(delivery):
        return client.post("/v1/webhooks/github", content=body, headers={
            "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": delivery,
            "X-Hub-Signature-256": "sha256=" + hmac.new(b"hook", body, hashlib.sha256).hexdigest()}).json()

    # GitHub sends the same ID when someone redelivers a failed event.
    with monkeypatch.context() as broken:
        broken.setattr(webhooks, "_changed_files", lambda *_args: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            send("d-1")
    assert send("d-1")["processed"] == 1
    assert send("d-1") == {"event": "pull_request", "processed": 0, "results": [], "duplicate": True}
    config, pull = queued[0]
    assert (config.branch, config.target_paths, pull.number) == ("refs/pull/9/head", ["app.py"], 9)
    assert len(queued) == 1


def test_project_tests_never_see_credentials(tmp_path, monkeypatch):
    from agent import sandbox

    monkeypatch.setattr(sandbox, "docker_available", lambda: False)
    monkeypatch.setenv("GITHUB_TOKEN", "do-not-leak")
    (tmp_path / "test_env.py").write_text("import os\ndef test_env():\n    assert 'GITHUB_TOKEN' not in os.environ\n")
    assert sandbox.run_tests(tmp_path).status == TestStatus.NOT_RUN
    monkeypatch.setenv("ZERRA_RUN_TESTS_LOCALLY", "true")
    outcome = sandbox.run_tests(tmp_path)
    assert outcome.status == TestStatus.PASSED, outcome.detail
    (tmp_path / "test_env.py").write_text("def test_env():\n    assert False\n")
    assert sandbox.run_tests(tmp_path).status == TestStatus.FAILED
    (tmp_path / "test_env.py").unlink()
    assert sandbox.run_tests(tmp_path).detail == "No tests were found"


def test_one_finding_opens_one_pull_request_across_scans(tmp_path, monkeypatch):
    from agent.db.database import get_db
    from agent.routers import remediation

    (tmp_path / "app.py").write_text("import hashlib\nx = hashlib.md5(b'a').hexdigest()\n")

    class Remote(FakeGitHub):
        def get_default_branch(self, *_args):
            return "main"

        def get_file_content(self, *_args):
            return (tmp_path / "app.py").read_text(), "sha"

        def create_fix_pr(self, _owner, _repo, branch, _path, content, *_args, **_options):
            assert "sha256" in content
            return self.create_pull_request("o", "r", head_branch=branch)

    fake = Remote()
    monkeypatch.setattr(remediation, "GitHubClient", lambda _token: fake)
    client = TestClient(app)

    def open_pull_request(repo_url):
        result = scan(tmp_path)
        result.repo_url = repo_url
        get_db().save_scan(result)
        finding = next(item for item in result.findings if "md5" in item.code_snippet)
        return client.post(f"/v1/findings/{finding.id}/create-pr", json={"github_token": "t"})

    assert open_pull_request("https://github.com/o/r").json()["status"] == "created"
    again = open_pull_request("https://github.com/o/r")
    assert again.status_code == 409 and "already proposed" in again.json()["detail"]
    assert len(fake.pulls) == 1
    assert open_pull_request(str(tmp_path)).status_code == 422


def test_apply_fix_says_why_it_opened_nothing(engine, repository, monkeypatch):
    built, fake = engine
    from agent.routers import remediation

    monkeypatch.setattr(remediation, "PREngine", lambda **_options: built)
    monkeypatch.setattr(built, "_run_tests", False)
    client = TestClient(app)
    finding = next(item for item in scan(repository[0]).findings if item.fix_suggestion.auto_applicable)
    body = {"repo_path": str(repository[0]), "github_repo_url": "https://github.com/o/r", "github_token": "t"}
    assert client.post(f"/v1/apply-fix/{finding.id}", json=body).json()["success"] is True
    again = client.post(f"/v1/apply-fix/{finding.id}", json=body)
    assert again.status_code == 409 and "Already proposed" in again.json()["detail"]
    body["github_repo_url"] = "https://example.com/o/r"
    assert client.post(f"/v1/apply-fix/{finding.id}", json=body).status_code == 400


def test_analyzing_a_repository_that_cannot_be_fetched(monkeypatch):
    from agent.core.state import scanner

    def checkout(_config):
        raise RuntimeError("Could not fetch HEAD from the repository")

    monkeypatch.setattr(scanner, "checkout", checkout)
    response = TestClient(app).post("/v1/analyze", json={"target": "https://github.com/o/missing"})
    assert response.status_code == 502 and "Could not fetch" in response.json()["detail"]
