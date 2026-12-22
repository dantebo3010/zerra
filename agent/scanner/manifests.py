"""Read dependencies from manifests and lockfiles."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ElementTree
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent.scanner.files import ProjectFiles

MAX_MANIFEST_BYTES = 10 * 1024 * 1024
_EXACT = re.compile(r"\d+(?:\.\d+)*(?:[-+.]?[0-9A-Za-z.+-]+)?")


@dataclass(frozen=True)
class Dependency:
    """One package. ``pinned`` is False when the version is only a lower bound."""

    name: str
    version: str
    ecosystem: str
    manifest: str
    pinned: bool = True
    line: int | None = None
    snippet: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _version(raw: Any) -> tuple[str, bool]:
    """Turn a version requirement into ``(version, pinned)``.

    ``^1.2.3`` and ``~=1.2`` resolve to their lower bound. Open ranges such as
    ``>=1.0`` say nothing about the installed version, so they return "".
    """
    text = str(raw or "").strip()
    if not text or re.search(r"[*|\s,]|^[<>!]", text):
        return "", False
    bare = text.lstrip("=~^v")
    pinned = not text.startswith(("^", "~"))
    return (bare, pinned) if _EXACT.fullmatch(bare) else ("", False)


def _json_lines(text: str, name: str, version: str) -> tuple[int | None, str | None]:
    pattern = re.compile(rf'"{re.escape(name)}"\s*:\s*"{re.escape(version)}"')
    for number, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            return number, line.strip()
    return None, None


def _package_json(text: str) -> Iterator[tuple]:
    data = json.loads(text)
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, raw in (data.get(section) or {}).items():
            yield (name, *_version(raw), "npm", *_json_lines(text, name, str(raw)))


def _package_lock(text: str) -> Iterator[tuple]:
    data = json.loads(text)
    if "packages" in data:
        for path, info in data["packages"].items():
            if path and "node_modules/" in path and not info.get("link"):
                yield info.get("name") or path.rsplit("node_modules/", 1)[1], info.get("version", ""), True, "npm"
        return
    pending = [data.get("dependencies") or {}]
    while pending:
        for name, info in pending.pop().items():
            yield name, info.get("version", ""), True, "npm"
            pending.append(info.get("dependencies") or {})


def _requirement(raw: str) -> tuple[str, str, bool] | None:
    match = re.match(r"^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)", raw)
    if not match:
        return None
    spec = match.group(2).strip()
    version, pinned = _version(spec) if spec.startswith(("==", "~=")) else ("", False)
    return match.group(1), version, pinned


def _requirements(text: str) -> Iterator[tuple]:
    for number, line in enumerate(text.splitlines(), start=1):
        if line.strip().startswith(("#", "-")):
            continue
        parsed = _requirement(line)
        if parsed:
            yield (*parsed, "PyPI", number, line.strip())


def _pyproject(text: str) -> Iterator[tuple]:
    data = tomllib.loads(text)
    project = data.get("project") or {}
    groups = [project.get("dependencies") or [], *(project.get("optional-dependencies") or {}).values()]
    for raw in (item for group in groups for item in group):
        parsed = _requirement(raw)
        if parsed:
            yield (*parsed, "PyPI")
    for name, raw in ((data.get("tool") or {}).get("poetry") or {}).get("dependencies", {}).items():
        if name != "python":
            yield (name, *_version(raw.get("version") if isinstance(raw, dict) else raw), "PyPI")


def _toml_lock(ecosystem: str) -> Callable[[str], Iterator[tuple]]:
    def parse(text: str) -> Iterator[tuple]:
        for package in tomllib.loads(text).get("package", []):
            source = package.get("source")
            is_local = (isinstance(source, dict) and not source.get("registry") and not source.get("url")
                        and ecosystem == "PyPI" and ("virtual" in source or "editable" in source))
            if ecosystem == "crates.io" and not source:
                is_local = True
            if not is_local:
                yield package["name"], package.get("version", ""), True, ecosystem
    return parse


def _cargo_toml(text: str) -> Iterator[tuple]:
    data = tomllib.loads(text)
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, raw in (data.get(section) or {}).items():
            requirement = raw.get("version") if isinstance(raw, dict) else raw
            version, _ = _version(requirement)
            # A bare "1.2.3" means "^1.2.3" to Cargo.
            yield name, version, str(requirement or "").startswith("="), "crates.io"


def _go_mod(text: str) -> Iterator[tuple]:
    in_block = False
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("//")[0].strip()
        if stripped.startswith("require ("):
            in_block = True
        elif stripped == ")":
            in_block = False
        elif in_block or stripped.startswith("require "):
            parts = stripped.removeprefix("require ").split()
            if len(parts) >= 2:
                yield parts[0], parts[1].removeprefix("v"), True, "Go", number, line.strip()


def _gemfile(text: str) -> Iterator[tuple]:
    for match in re.finditer(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""", text, re.M):
        raw = (match.group(2) or "").replace("~> ", "~").replace("= ", "=")
        yield (match.group(1), *_version(raw), "RubyGems")


def _gemfile_lock(text: str) -> Iterator[tuple]:
    for match in re.finditer(r"^ {4}(\S+) \(([^)]+)\)$", text, re.M):
        yield match.group(1), match.group(2), True, "RubyGems"


def _composer(text: str) -> Iterator[tuple]:
    data = json.loads(text)
    for section in ("require", "require-dev"):
        for name, raw in (data.get(section) or {}).items():
            if "/" in name:
                yield (name, *_version(raw), "Packagist")


def _composer_lock(text: str) -> Iterator[tuple]:
    data = json.loads(text)
    for package in (data.get("packages") or []) + (data.get("packages-dev") or []):
        yield package["name"], package.get("version", "").removeprefix("v"), True, "Packagist"


def _pom(text: str) -> Iterator[tuple]:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("XML with a DTD is not read")
    root = ElementTree.fromstring(text)
    space = root.tag.partition("}")[0] + "}" if root.tag.startswith("{") else ""
    properties = {
        node.tag.removeprefix(space): (node.text or "").strip()
        for node in (root.find(f"{space}properties") if root.find(f"{space}properties") is not None else [])
    }
    for node in root.iter(f"{space}dependency"):
        group, artifact, version = (
            (node.findtext(f"{space}{key}") or "").strip() for key in ("groupId", "artifactId", "version")
        )
        version = re.sub(r"\$\{([^}]+)\}", lambda m: properties.get(m.group(1), ""), version)
        if group and artifact:
            yield (f"{group}:{artifact}", *_version(version), "Maven")


_PARSERS: dict[str, Callable[[str], Iterator[tuple]]] = {
    "package.json": _package_json, "package-lock.json": _package_lock,
    "pyproject.toml": _pyproject, "poetry.lock": _toml_lock("PyPI"), "uv.lock": _toml_lock("PyPI"),
    "Cargo.toml": _cargo_toml, "Cargo.lock": _toml_lock("crates.io"),
    "go.mod": _go_mod, "Gemfile": _gemfile, "Gemfile.lock": _gemfile_lock,
    "composer.json": _composer, "composer.lock": _composer_lock, "pom.xml": _pom,
}
# A lockfile records what is really installed, so it replaces its manifest.
_LOCKED_BY = {
    "package.json": ("package-lock.json",), "pyproject.toml": ("poetry.lock", "uv.lock"),
    "Cargo.toml": ("Cargo.lock",), "Gemfile": ("Gemfile.lock",), "composer.json": ("composer.lock",),
}


def _parser_for(name: str) -> Callable[[str], Iterator[tuple]] | None:
    if re.fullmatch(r"requirements[\w.-]*\.txt", name):
        return _requirements
    return _PARSERS.get(name)


def is_manifest(relative: str) -> bool:
    """Whether a path is a manifest or lockfile Zerra can read."""
    return _parser_for(relative.rsplit("/", 1)[-1]) is not None


def collect_dependencies(project: ProjectFiles) -> tuple[list[Dependency], list[str]]:
    """Return ``(dependencies, warnings)`` for every manifest in a project."""
    present = {relative for _, relative in project}
    found: dict[tuple[str, str, str, str], Dependency] = {}
    warnings: list[str] = []
    for path, relative in project:
        folder, _, name = relative.rpartition("/")
        parser = _parser_for(name)
        prefix = f"{folder}/" if folder else ""
        if parser is None or any(prefix + lock in present for lock in _LOCKED_BY.get(name, ())):
            continue
        try:
            if path.stat().st_size > MAX_MANIFEST_BYTES:
                raise ValueError("file is too large")
            for package, version, pinned, ecosystem, *where in parser(Path(path).read_text(encoding="utf-8")):
                line, snippet = (where + [None, None])[:2]
                item = Dependency(package, version, ecosystem, relative, pinned, line, snippet)
                found.setdefault((ecosystem, package, version, relative), item)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, ElementTree.ParseError) as error:
            warnings.append(f"Could not read {relative}: {type(error).__name__}")
    return list(found.values()), warnings
