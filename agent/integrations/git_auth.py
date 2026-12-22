"""Run git without exposing tokens or trusting repository settings."""

from __future__ import annotations

import base64
import os
import re
import subprocess
from pathlib import Path


def git_env(token: str | None = None) -> dict[str, str]:
    """Environment for git. The token travels in a header set through the
    environment, so it never appears in a URL, a process list or .git/config."""
    settings = {"core.hooksPath": os.devnull, "protocol.ext.allow": "never", "core.symlinks": "false"}
    if token:
        credentials = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        settings["http.https://github.com/.extraheader"] = f"AUTHORIZATION: basic {credentials}"
    environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
                   "GIT_CONFIG_COUNT": str(len(settings))}
    for index, (key, value) in enumerate(settings.items()):
        environment[f"GIT_CONFIG_KEY_{index}"] = key
        environment[f"GIT_CONFIG_VALUE_{index}"] = value
    return environment


def clean_output(text: str, token: str | None = None) -> str:
    """Remove credentials from git output before it is logged or returned."""
    if token:
        text = text.replace(token, "[redacted]")
        text = text.replace(base64.b64encode(f"x-access-token:{token}".encode()).decode(), "[redacted]")
    return re.sub(r"(https?://)[^/@\s]+@", r"\1", text).strip()[:500]


def run_git(
    args: list[str], cwd: str | Path, *, token: str | None = None, timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    """Run a git command and return its result with redacted output."""
    result = subprocess.run(
        ["git", *args], cwd=str(cwd), env=git_env(token), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout, check=False,
    )
    result.stderr = clean_output(result.stderr, token)
    return result
