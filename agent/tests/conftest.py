"""Keep tests away from the developer's real database and settings."""

import os
import tempfile
from pathlib import Path

_scratch = Path(tempfile.mkdtemp(prefix="zerra-tests-"))
os.environ["ZERRA_DB_PATH"] = str(_scratch / "zerra.db")
os.environ["ZERRA_SCAN_ROOTS"] = tempfile.gettempdir()
os.environ["ZERRA_VAULT_PATH"] = str(_scratch / "vault" / "vault.enc")
os.environ["ZERRA_VAULT_SALT_PATH"] = str(_scratch / "keys" / "salt")
os.environ["ZERRA_VAULT_SECRET_PATH"] = str(_scratch / "keys" / "secret")
# Never touch the real operating system keychain. This backend always fails,
# so the vault falls back to its encrypted file.
os.environ["PYTHON_KEYRING_BACKEND"] = "keyring.backends.fail.Keyring"
for _name in ("GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET", "ZERRA_SLACK_WEBHOOK_URL", "SLACK_WEBHOOK_URL"):
    os.environ.pop(_name, None)

import pytest  # noqa: E402  (the settings above must come first)

from agent.scanner import sca  # noqa: E402

_ADVISORY = {
    "id": "GHSA-test-0001",
    "aliases": ["CVE-2099-0001"],
    "summary": "Prototype pollution in lodash",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-1321"]},
    "affected": [{
        "package": {"name": "lodash", "ecosystem": "npm"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.12"}]}],
    }],
}


@pytest.fixture(autouse=True)
def fake_osv(request, monkeypatch):
    """Answer vulnerability lookups locally: lodash is vulnerable, nothing else is."""
    if request.node.get_closest_marker("network"):
        return
    def answer(path, payload=None):
        if payload is None:
            return _ADVISORY
        return {"results": [
            {"vulns": [{"id": _ADVISORY["id"]}]} if query["package"]["name"] == "lodash" else {}
            for query in payload["queries"]
        ]}
    monkeypatch.setattr(sca, "_request", answer)
    sca._advisories.clear()
