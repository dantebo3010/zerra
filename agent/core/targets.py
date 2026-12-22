"""Validation for user-supplied scan targets.

A target is either an HTTPS Git URL or a local folder. Local folders must sit
inside an allowed root so the API cannot be used to read arbitrary files.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from fastapi import HTTPException

_GIT_URL = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._~/-]+$")
_GIT_REF = re.compile(r"^(?!-)(?!.*\.\.)[A-Za-z0-9._/-]{1,255}$")


def scan_roots() -> list[Path]:
    """Folders that may be scanned, from ``ZERRA_SCAN_ROOTS``.

    Defaults to the user's home folder and the current working directory.
    """
    configured = os.environ.get("ZERRA_SCAN_ROOTS", "")
    entries = [entry for entry in configured.split(os.pathsep) if entry.strip()]
    if not entries:
        entries = [str(Path.home()), os.getcwd()]
    return [Path(entry).expanduser().resolve() for entry in entries]


def resolve_local_folder(raw: str) -> Path:
    """Resolve a local folder, rejecting anything outside the allowed roots."""
    folder = Path(raw).expanduser().resolve()
    if not any(folder.is_relative_to(root) for root in scan_roots()):
        raise HTTPException(
            status_code=403,
            detail="Path is outside the allowed scan roots. Set ZERRA_SCAN_ROOTS to permit it.",
        )
    if not folder.is_dir():
        raise HTTPException(status_code=400, detail=f"Path is not a directory: {raw}")
    return folder


def validate_target(raw: str) -> str:
    """Return a safe scan target, or raise an HTTP error."""
    target = raw.strip()
    if _GIT_URL.match(target):
        return target.rstrip("/").removesuffix(".git")
    if "://" in target or target.startswith(("-", "git@")):
        raise HTTPException(status_code=400, detail="Repository URL must start with https://")
    return str(resolve_local_folder(target))


def validate_ref(raw: str | None) -> str | None:
    """Return a safe Git branch or tag name, or raise an HTTP error."""
    if raw and not _GIT_REF.match(raw):
        raise HTTPException(status_code=400, detail="Invalid branch name")
    return raw
