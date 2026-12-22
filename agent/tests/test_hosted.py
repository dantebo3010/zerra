"""The public demo API: what it does, and above all what it refuses."""

import io
import tarfile

import pytest
from fastapi.testclient import TestClient

from agent import hosted

BASE = "/api/agent"


@pytest.fixture
def client():
    hosted._recent.clear()
    return TestClient(hosted.app)


def archive(files, extra=()):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            bundle.addfile(info, io.BytesIO(content))
        for info in extra:
            bundle.addfile(info)
    buffer.seek(0)
    return buffer


def test_pasted_code_is_scanned_and_nothing_is_kept(client):
    before = client.get(f"{BASE}/v1/scans").json()
    result = client.post(f"{BASE}/v1/demo/scan", json={"code": "import hashlib\nh = hashlib.md5(data)\n"}).json()
    assert result["repo_url"] == "app.py" and result["findings"][0]["line_start"] == 2
    assert result["findings"][0]["fix_suggestion"]["fixed_code"] == "h = hashlib.sha256(data)"
    assert client.get(f"{BASE}/v1/scans").json() == before
    assert not list(hosted._scratch.glob("scan-*"))


@pytest.mark.parametrize("body", [
    {}, {"code": "  "}, {"code": "x", "filename": "../../etc/passwd"}, {"code": "x", "filename": "a.exe"},
    {"code": "x" * (hosted.MAX_CODE + 1)}, {"repository": "https://gitlab.com/o/r"}, {"repository": "o/.."},
    {"repository": "https://github.com/o/r@evil.com"}, {"repository": "file:///etc"}, {"repository": "http://169.254.169.254/x"},
])
def test_bad_input_is_refused(client, body):
    assert client.post(f"{BASE}/v1/demo/scan", json=body).status_code == 422


@pytest.mark.parametrize(("method", "path"), [
    ("GET", "/v1/vault/keys"), ("POST", "/v1/vault/set"), ("POST", "/v1/repos"), ("POST", "/v1/scan-folder"),
    ("POST", "/v1/queue/scan"), ("GET", "/v1/queue/jobs"), ("POST", "/v1/findings/x/create-pr"),
    ("POST", "/v1/findings/x/dismiss"), ("POST", "/v1/webhooks/github"), ("POST", "/v1/orchestrate"),
    ("POST", "/v1/identities/x/revoke"), ("GET", "/openapi.json"), ("GET", "/docs"),
    ("GET", "/v1/scans/x/../../vault/keys"), ("GET", "/v1/findings/%2e%2e%2fvault"), ("DELETE", "/v1/repos/sample"),
])
def test_everything_else_is_closed(client, method, path):
    assert client.request(method, BASE + path).status_code in (403, 404)


def test_sample_dashboard_has_real_results(client):
    stats = client.get(f"{BASE}/v1/dashboard/stats").json()
    assert stats["total_repos"] >= 1 and stats["total_critical"] > 0
    findings = client.get(f"{BASE}/v1/findings", params={"scan_id": "sample"}).json()
    types = {item["vulnerability_type"] for item in findings}
    assert {"sast", "secret", "sca", "misconfig"} <= types
    assert client.get(f"{BASE}/v1/scans/sample/sarif").json()["version"] == "2.1.0"
    assert client.post(f"{BASE}/v1/policy/evaluate/sample").json()["policy_result"]["passed"] is False
    assert client.get(f"{BASE}/v1/risk-cards").json()


def test_attack_replay(client):
    attack = client.post(f"{BASE}/v1/demo/attack").json()
    assert attack["blocked"] + attack["stepped_up"] > 0
    normal = client.post(f"{BASE}/v1/demo/attack", params={"scenario": "normal"}).json()
    assert normal["allowed"] == normal["total_calls"]


def test_archives_cannot_escape_or_fill_the_disk(tmp_path, monkeypatch):
    link = tarfile.TarInfo("repo/link")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    folder = tmp_path / "out"
    folder.mkdir()
    hosted._unpack(archive({
        "repo/src/a.py": b"ok", "repo/../../escape.py": b"no", "/abs/../../escape2.py": b"no", "repo/C:\\x": b"no",
    }, [link]), folder)
    assert [p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()] == ["out/src/a.py"]

    monkeypatch.setattr(hosted, "MAX_FILES", 2)
    warnings = hosted._unpack(archive({f"r/{n}.py": b"x" for n in range(5)}), folder)
    assert "first 2 files" in warnings[0]


def test_scans_are_rate_limited(client):
    statuses = [client.post(f"{BASE}/v1/demo/scan", json={}).status_code for _ in range(hosted.SCANS_PER_MINUTE + 1)]
    assert statuses[-1] == 429 and set(statuses[:-1]) == {422}


@pytest.mark.network
def test_public_repository(client):
    result = client.post(f"{BASE}/v1/demo/scan", json={"repository": "https://github.com/pallets/itsdangerous"})
    assert result.status_code == 200 and result.json()["files_scanned"] > 10
    assert client.post(f"{BASE}/v1/demo/scan", json={"repository": "sjsreehari/does-not-exist"}).status_code == 404
