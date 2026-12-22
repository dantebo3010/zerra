"""Behaviour of the HTTP layer: routing order, target validation, webhooks."""

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from agent.api import app
from agent.db.database import get_db


@pytest.fixture
def client():
    return TestClient(app)


@pytest.mark.parametrize("kind", ["sarif", "report", "audit"])
def test_latest_pentest_exports_are_reachable(client, kind):
    assert client.get(f"/v1/pentest/latest/export/{kind}").status_code == 200


@pytest.mark.parametrize("path", ["/etc", "C:/Windows", "../../../../../../../.."])
def test_scan_folder_rejects_paths_outside_roots(client, path):
    assert client.post("/v1/scan-folder", json={"path": path}).status_code == 403


@pytest.mark.parametrize("target", [
    "ext::sh -c id", "file:///etc", "--upload-pack=touch /tmp/x", "git@github.com:o/r.git", "/etc",
])
def test_repository_targets_must_be_https_or_allowed_folders(client, target):
    assert client.post("/v1/repos", json={"url": target}).status_code in (400, 403)
    assert client.post("/v1/queue/scan", json={"repo_url": target, "mode": "quick"}).status_code in (400, 403)


def test_branch_cannot_be_a_git_option(client):
    body = {"url": "https://github.com/o/r", "branch": "--upload-pack=x"}
    assert client.post("/v1/repos", json=body).status_code == 400


def test_stored_token_is_never_returned(client):
    body = {"url": "https://github.com/o/private", "github_token": "not-a-real-token"}
    created = client.post("/v1/repos", json=body).json()
    assert "github_token" not in created
    assert "not-a-real-token" not in client.get("/v1/repos").text
    client.delete(f"/v1/repos/{created['id']}")


def test_untrusted_origin_gets_no_cors_headers(client):
    response = client.get("/health", headers={"Origin": "https://attacker.vercel.app"})
    assert "access-control-allow-origin" not in response.headers


def test_webhook_requires_a_secret_and_valid_signature(client, monkeypatch):
    payload = json.dumps({"ref": "refs/heads/main", "repository": {"full_name": "o/none"}}).encode()
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    assert client.post("/v1/webhooks/github", content=payload).status_code == 401

    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "test-secret")
    bad = {"X-Hub-Signature-256": "sha256=0", "X-GitHub-Event": "push"}
    assert client.post("/v1/webhooks/github", content=payload, headers=bad).status_code == 401
    digest = hmac.new(b"test-secret", payload, hashlib.sha256).hexdigest()
    good = {**bad, "X-Hub-Signature-256": f"sha256={digest}"}
    response = client.post("/v1/webhooks/github", content=payload, headers=good)
    assert response.status_code == 200 and response.json()["processed"] == 0


def test_create_pr_without_token_is_an_honest_preview(client, tmp_path):
    (tmp_path / "app.py").write_text("import hashlib\nx = hashlib.md5(b'a').hexdigest()\n")
    scan = client.post("/v1/scan", json={"repo_url": str(tmp_path), "mode": "quick"}).json()
    finding = next(f for f in scan["findings"] if "md5" in f["code_snippet"])
    body = client.post(f"/v1/findings/{finding['id']}/create-pr", json={}).json()
    assert body["status"] == "preview"
    assert "pr_url" not in body
    assert "sha256" in body["patch"]["fixed_code"]
    assert get_db().get_finding(finding["id"]) is not None
