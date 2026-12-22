"""Public demo API behind the website's "Try it" page and sample dashboard.

It runs the real scanner on pasted code or a public GitHub repository, and keeps
nothing. Every other request is refused unless ``_ALLOWED`` lists it, so routes
added to the agent later stay private by default.
"""

from __future__ import annotations

import os
import re
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from pathlib import Path, PurePosixPath
from typing import IO, Any

_scratch = Path(tempfile.gettempdir()) / f"zerra-demo-{os.getpid()}"
_scratch.mkdir(exist_ok=True)
# Set before the agent is imported, because it reads these once.
os.environ["ZERRA_DB_PATH"] = str(_scratch / "demo.db")
os.environ["ZERRA_VAULT_PATH"] = str(_scratch / "vault.enc")

from fastapi import Depends, FastAPI, HTTPException, Request  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from agent import sample  # noqa: E402
from agent.attack_sim import AttackSimulator, fast_invoice_enumeration, normal_repeating_user_traffic  # noqa: E402
from agent.core.state import risk_cards  # noqa: E402
from agent.db.database import get_db  # noqa: E402
from agent.main import create_demo_engine  # noqa: E402
from agent.policy_engine import get_policy_engine  # noqa: E402
from agent.routers import ALL_ROUTERS  # noqa: E402
from agent.scanner.manifests import is_manifest  # noqa: E402
from agent.scanner.models import ScanConfig, ScanResult, ScanStatus  # noqa: E402
from agent.scanner.repo_scanner import RepoScanner, remove_tree  # noqa: E402
from agent.scanner.sast import language_of  # noqa: E402

MAX_CODE = 100_000
MAX_DOWNLOAD = 25 * 1024 * 1024
MAX_UNPACKED = 80 * 1024 * 1024
MAX_FILE = 1024 * 1024
MAX_FILES = 3000
MAX_FINDINGS = 200
SCANS_PER_MINUTE = 10

_REPOSITORY = re.compile(r"(?:https://github\.com/)?([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?")
_FILENAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,79}")
_ID = r"[A-Za-z0-9_-]{1,64}"
_ALLOWED = [(method, re.compile(path)) for method, path in (
    ("GET", r"/health"),
    ("GET", r"/v1/dashboard/(?:stats|trends)"),
    ("GET", rf"/v1/scans(?:/{_ID}(?:/findings|/sarif|/sbom)?)?"),
    ("GET", r"/v1/findings"),
    ("GET", r"/v1/repos"),
    ("GET", r"/v1/risk-cards"),
    ("GET", r"/v1/identities"),
    ("GET", r"/v1/policies"),
    ("GET", r"/v1/policy/config"),
    ("POST", rf"/v1/policy/evaluate/{_ID}"),
    ("POST", r"/v1/demo/(?:scan|attack)"),
)]


class DemoScan(BaseModel):
    """Either pasted code with a file name, or a public GitHub repository."""

    code: str | None = Field(None, max_length=MAX_CODE)
    filename: str = "app.py"
    repository: str | None = Field(None, max_length=200)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any) -> None:
        return None


def _unpack(archive: IO[bytes], folder: Path) -> list[str]:
    """Copy regular files out of a repository archive, within fixed limits.

    Links and special files are skipped and names are rebuilt, so nothing can be
    written outside ``folder``.
    """
    written = total = 0
    try:
        with tarfile.open(fileobj=archive, mode="r|gz") as bundle:
            for member in bundle:
                total += member.size
                parts = PurePosixPath(member.name).parts[1:]
                if total > MAX_UNPACKED or written >= MAX_FILES:
                    return [f"The repository is large, so only the first {written} files were scanned."]
                if not member.isfile() or member.size > MAX_FILE or not parts or ".." in parts:
                    continue
                if any("\\" in part or ":" in part or "\0" in part for part in parts):
                    continue
                source = bundle.extractfile(member)
                target = folder.joinpath(*parts)
                if source is None:
                    continue
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(source.read())
                    written += 1
                except OSError:
                    continue
    except (tarfile.TarError, EOFError, OSError) as error:
        raise HTTPException(422, "The repository archive could not be read.") from error
    return []


def _download(owner: str, repo: str, folder: Path) -> list[str]:
    """Download a public repository's default branch and unpack it."""
    request = urllib.request.Request(
        f"https://codeload.github.com/{owner}/{repo}/tar.gz/HEAD", headers={"User-Agent": "zerra-demo"},
    )
    deadline = time.monotonic() + 30
    with tempfile.TemporaryFile() as archive:
        try:
            with urllib.request.build_opener(_NoRedirects).open(request, timeout=15) as response:
                while chunk := response.read(256 * 1024):
                    archive.write(chunk)
                    if archive.tell() > MAX_DOWNLOAD:
                        raise HTTPException(413, "That repository is over 25 MB. Install Zerra to scan it.")
                    if time.monotonic() > deadline:
                        raise HTTPException(504, "GitHub took too long to send that repository.")
        except urllib.error.HTTPError as error:
            raise HTTPException(404, "No public GitHub repository has that name.") from error
        except (urllib.error.URLError, TimeoutError) as error:
            raise HTTPException(502, "GitHub could not be reached. Try again.") from error
        archive.seek(0)
        return _unpack(archive, folder)


def _present(result: ScanResult) -> dict[str, Any]:
    """The scan as JSON, small enough for one response."""
    data = result.model_dump(mode="json")
    data["security_score"] = result.security_score
    data["counts"] = {name: getattr(result, f"{name}_count") for name in ("critical", "high", "medium", "low")}
    data["total_findings"] = len(result.findings)
    data["findings"] = data["findings"][:MAX_FINDINGS]
    data["dependency_count"] = len(data.pop("dependencies"))
    data["policy"] = get_policy_engine().evaluate(result).to_dict()
    return data


def demo_scan(body: DemoScan) -> dict[str, Any]:
    """Scan pasted code or a public repository. Nothing is stored."""
    folder = Path(tempfile.mkdtemp(prefix="scan-", dir=_scratch))
    try:
        warnings: list[str] = []
        if body.repository:
            match = _REPOSITORY.fullmatch(body.repository.strip())
            if not match or match.group(2) in (".", ".."):
                raise HTTPException(422, "Enter a GitHub repository, such as https://github.com/owner/name.")
            target = f"https://github.com/{match.group(1)}/{match.group(2)}"
            warnings = _download(match.group(1), match.group(2), folder)
        elif body.code and body.code.strip():
            path = folder / body.filename
            if not _FILENAME.fullmatch(body.filename) or not (language_of(path) or is_manifest(body.filename)):
                raise HTTPException(422, "Use a file name with a supported extension, such as app.py or index.ts.")
            path.write_text(body.code, encoding="utf-8", newline="\n")
            target = body.filename
        else:
            raise HTTPException(422, "Paste some code or enter a GitHub repository.")
        result = RepoScanner().scan(ScanConfig(repo_url=target), folder)
        if result.status == ScanStatus.FAILED:
            raise HTTPException(500, "The scan did not finish.")
        result.warnings = warnings + result.warnings
        return _present(result)
    finally:
        remove_tree(folder)


def demo_attack(scenario: str = "attack") -> dict[str, Any]:
    """Replay traffic against a new decision engine and show each decision."""
    if scenario not in ("attack", "normal"):
        raise HTTPException(422, "The scenario must be attack or normal.")
    engine, metrics = create_demo_engine()
    traffic = fast_invoice_enumeration() if scenario == "attack" else normal_repeating_user_traffic()
    result = AttackSimulator().run(engine, traffic, metrics)
    return {
        "scenario": scenario, "total_calls": result.total_calls, "allowed": result.allowed,
        "stepped_up": result.stepped_up, "blocked": result.blocked, "first_flagged_call": result.first_flagged_call,
    }


_seed_lock = threading.Lock()
_seed_again_at = 0.0


def _seed() -> None:
    """Fill the sample dashboard by scanning the sample project.

    One scan is enough, unless the vulnerability database was unreachable.
    """
    global _seed_again_at
    with _seed_lock:
        if time.monotonic() < _seed_again_at:
            return
        folder = Path(tempfile.mkdtemp(prefix="sample-", dir=_scratch))
        try:
            for name, content in sample.FILES.items():
                path = folder / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8", newline="\n")
            result = RepoScanner().scan(ScanConfig(repo_url=sample.REPOSITORY), folder)
        finally:
            remove_tree(folder)
        # Each server process scans for itself, so IDs must not be random.
        result.id = "sample"
        for finding in result.findings:
            finding.id = finding.fingerprint
        get_db().save_repo({"id": "sample", "url": sample.REPOSITORY, "branch": ""})
        get_db().save_scan(result)

        _seed_again_at = time.monotonic() + 60 if result.warnings else float("inf")
        if risk_cards:
            return
        engine, _ = create_demo_engine()
        for item in fast_invoice_enumeration():
            decision = engine.evaluate(item.event)
            if decision.risk_card and not decision.allowed:
                risk_cards.append(decision.risk_card)


_recent: defaultdict[str, deque[float]] = defaultdict(deque)


def _too_many(address: str) -> bool:
    """A light limit for each server process. Not a security boundary."""
    now = time.monotonic()
    if len(_recent) > 5000:
        _recent.clear()
    times = _recent[address]
    while times and now - times[0] > 60:
        times.popleft()
    if len(times) >= SCANS_PER_MINUTE:
        return True
    times.append(now)
    return False


def create_demo_app() -> FastAPI:
    """Build the demo API without its public path prefix."""
    demo = FastAPI(title="Zerra demo API", docs_url=None, redoc_url=None, openapi_url=None)

    @demo.middleware("http")
    async def guard(request: Request, call_next: Any) -> Any:
        path = request.scope["path"].removeprefix(request.scope.get("root_path", ""))
        if not any(request.method == method and rule.fullmatch(path) for method, rule in _ALLOWED):
            return JSONResponse({"detail": "Not available in the hosted demo. Install Zerra to use it."}, 403)
        if path.startswith("/v1/demo/"):
            client = request.headers.get("x-real-ip") or (request.client.host if request.client else "")
            if _too_many(client):
                return JSONResponse({"detail": "Too many scans. Wait a minute and try again."}, 429)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @demo.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "demo"}

    demo.post("/v1/demo/scan")(demo_scan)
    demo.post("/v1/demo/attack")(demo_attack)

    for router in ALL_ROUTERS:
        demo.include_router(router, dependencies=[Depends(_seed)])
    return demo


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/api/agent", create_demo_app())
