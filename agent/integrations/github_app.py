"""Sign in to GitHub as an app installation instead of with a personal token."""

from __future__ import annotations

import base64
import json
import os
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from agent.integrations.github_client import GitHubClient

_tokens: dict[int, tuple[str, float]] = {}
_LIFETIME = 50 * 60  # GitHub's tokens last an hour


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def app_jwt(app_id: str, private_key: str, now: float | None = None) -> str:
    """Build the short-lived RS256 token that identifies the app."""
    issued = int(now or time.time())
    header = _encode(b'{"alg":"RS256","typ":"JWT"}')
    claims = _encode(json.dumps({"iat": issued - 30, "exp": issued + 540, "iss": app_id}).encode())
    key = serialization.load_pem_private_key(private_key.replace("\\n", "\n").encode(), password=None)
    signature = key.sign(f"{header}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{claims}.{_encode(signature)}"


def installation_token(installation_id: int | None) -> str | None:
    """Token for one installation, or None when no GitHub App is configured."""
    app_id, private_key = os.environ.get("GITHUB_APP_ID"), os.environ.get("GITHUB_APP_PRIVATE_KEY")
    if not (installation_id and app_id and private_key):
        return None
    token, created = _tokens.get(installation_id, ("", 0.0))
    if time.monotonic() - created > _LIFETIME or not token:
        client = GitHubClient(app_jwt(app_id, private_key))
        token = client._post(f"/app/installations/{int(installation_id)}/access_tokens", {})["token"]
        _tokens[installation_id] = (token, time.monotonic())
    return token
