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
