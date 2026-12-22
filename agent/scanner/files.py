"""Walk a project, honouring excluded folders and ``.zerraignore``."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import pathspec

DEFAULT_EXCLUDED_DIRS = (
    ".git", "node_modules", "vendor", "__pycache__", "dist", "build", ".next", "venv", ".venv",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
)
IGNORE_FILE = ".zerraignore"


@dataclass
class ProjectFiles:
    """The files a scan will look at, as ``(absolute path, relative posix path)``."""

    root: Path
    files: list[tuple[Path, str]] = field(default_factory=list)
    ignored: int = 0

    def __iter__(self) -> Iterator[tuple[Path, str]]:
        return iter(self.files)

    def __len__(self) -> int:
        return len(self.files)


def read_source(path: Path) -> str:
    """Read a text file as a scanner needs it: any line endings, with or without
    a byte order mark, and UTF-16, which PowerShell writes by default."""
    raw = path.read_bytes()
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return raw.decode(encoding, errors="ignore").replace("\r\n", "\n").replace("\r", "\n")


def _load_ignore(root: Path) -> pathspec.GitIgnoreSpec | None:
    ignore_file = root / IGNORE_FILE
    if ignore_file.is_symlink() or not ignore_file.is_file():
        return None
    lines = read_source(ignore_file).splitlines()
    return pathspec.GitIgnoreSpec.from_lines(lines)


def _in_targets(relative: str, targets: list[str]) -> bool:
    path = PurePosixPath(relative)
    return any(path == PurePosixPath(target) or path.is_relative_to(target) for target in targets)


def collect_files(
    root: str | Path,
    excluded_dirs: list[str] | None = None,
    *,
    use_ignore: bool = True,
    targets: list[str] | None = None,
) -> ProjectFiles:
    """List the files to scan.

    Symbolic links are never followed: a hostile repository could otherwise
    point one at files outside the checkout.
    """
    base = Path(root)
    excluded = set(DEFAULT_EXCLUDED_DIRS if excluded_dirs is None else excluded_dirs)
    ignore = _load_ignore(base) if use_ignore else None
    project = ProjectFiles(base)

    for folder, dirnames, filenames in os.walk(base, followlinks=False):
        here = Path(folder)
        prefix = here.relative_to(base).as_posix()
        prefix = "" if prefix == "." else f"{prefix}/"
        dirnames[:] = sorted(name for name in dirnames if name not in excluded)
        for name in sorted(filenames):
            path = here / name
            relative = f"{prefix}{name}"
            if path.is_symlink() or (targets and not _in_targets(relative, targets)):
                continue
            if ignore and ignore.match_file(relative):
                project.ignored += 1
                continue
            project.files.append((path, relative))
    return project
