"""The encrypted file vault, used when there is no system keychain."""

import pytest

from agent import vault as module
from agent.vault import VaultError, vault


def test_values_round_trip_and_are_encrypted():
    vault.set("round-trip", "plain-value")
    assert vault.get("round-trip") == "plain-value"
    assert b"plain-value" not in module._VAULT_FILE.read_bytes()
    vault.delete("round-trip")
    assert vault.get("round-trip") is None


def test_a_wrong_key_never_overwrites_the_vault(monkeypatch):
    vault.set("keep-me", "value")
    before = module._VAULT_FILE.read_bytes()
    monkeypatch.setenv("ZERRA_VAULT_KEY", "d3Jvbmcta2V5")
    with pytest.raises(VaultError):
        vault.set("other", "value")
    assert module._VAULT_FILE.read_bytes() == before
    monkeypatch.delenv("ZERRA_VAULT_KEY")
    assert vault.get("keep-me") == "value"
    vault.delete("keep-me")


def test_a_repository_uses_its_own_token_then_the_shared_one(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "from-environment")
    assert vault.get_github_token("https://github.com/O/Repo") == "from-environment"
    vault.set("GITHUB_TOKEN", "from-settings-page")
    assert vault.get_github_token("https://github.com/o/repo") == "from-settings-page"
    assert not vault.has_github_token("https://github.com/o/repo")

    vault.set_github_token("https://github.com/o/repo.git", "own")
    for address in ("https://github.com/O/Repo", "https://github.com/o/repo/", "https://github.com/o/repo.git"):
        assert vault.get_github_token(address) == "own" and vault.has_github_token(address)
    vault.delete_github_token("https://github.com/o/repo")
    assert not vault.has_github_token("https://github.com/o/repo.git")
    vault.delete("GITHUB_TOKEN")


def test_tokens_saved_by_older_versions_still_work():
    vault.set("github-token:github.com/o/old.git", "old")
    assert vault.get_github_token("https://github.com/o/old") == "old"
    vault.delete_github_token("https://github.com/o/old")
    assert not vault.has_github_token("https://github.com/o/old")
