"""Credential vault. Values are never returned."""

from fastapi import APIRouter
from pydantic import BaseModel

from agent.vault import vault

router = APIRouter(tags=["vault"])


class VaultSetRequest(BaseModel):
    key: str
    value: str


class VaultGithubTokenRequest(BaseModel):
    repo_url: str
    token: str


@router.get("/v1/vault/keys")
def list_vault_keys():
    """List all stored credential keys (never returns values)."""
    return {"keys": vault.list_keys()}


@router.post("/v1/vault/set")
def vault_set(body: VaultSetRequest):
    """Store a credential in the vault."""
    vault.set(body.key, body.value)
    return {"status": "stored", "key": body.key}


@router.delete("/v1/vault/keys/{key}")
def vault_delete(key: str):
    """Delete a stored credential."""
    vault.delete(key)
    return {"status": "deleted", "key": key}


@router.post("/v1/vault/github-token")
def store_github_token(body: VaultGithubTokenRequest):
    """Store a GitHub token scoped to a repository URL."""
    vault.set_github_token(body.repo_url, body.token)
    return {"status": "stored", "repo_url": body.repo_url}


@router.get("/v1/vault/github-token")
def get_github_token(repo_url: str):
    """Check if a GitHub token is stored for a repo URL (returns boolean only)."""
    has_token = vault.has(f"github-token:{repo_url.rstrip('/').lower().replace('https://', '').replace('http://', '')}")
    return {"repo_url": repo_url, "has_token": has_token}
