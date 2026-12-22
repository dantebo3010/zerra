"""Fix generation, pull requests and the full scan-to-PR pipeline."""

import asyncio
import logging
import os
import urllib.request
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from agent.core.state import scanner
from agent.core.targets import resolve_local_folder, validate_ref, validate_target
from agent.db.database import get_db
from agent.integrations.fix_generator import generate_fix, generate_pr_body
from agent.integrations.github_client import GitHubClient
from agent.integrations.patching import PatchError, apply_fix_to_text
from agent.llm_fix import generate_fix_with_llm
from agent.orchestrator.analysis import AnalysisOrchestrator, OrchestrationConfig
from agent.pr_engine import PREngine, _parse_owner_repo
from agent.scanner.models import Finding, FixSuggestion, ScanConfig, ScanMode, ScanResult, ScanStatus
from agent.vault import vault

logger = logging.getLogger(__name__)
router = APIRouter(tags=["remediation"])


class CreatePRRequest(BaseModel):
    github_token: str | None = None
    base_branch: str | None = None


class LLMFixRequest(BaseModel):
    file_content: str | None = None


class ApplyFixRequest(BaseModel):
    repo_path: str = Field(..., description="Local clone to patch")
    github_repo_url: str = Field(..., description="Repository to open the pull request on")
    github_token: str = ""
    branch: str | None = None
    run_tests: bool = True


class ScanFolderRequest(BaseModel):
    path: str = Field(..., description="Local project folder")
    mode: ScanMode = ScanMode.STANDARD
    enable_sast: bool = True
    enable_secrets: bool = True
    enable_sca: bool = True


class AnalyzeRequest(BaseModel):
    target: str = Field(..., description="Local folder or GitHub repository URL")
    github_repo_url: str = Field("", description="Repository for PRs and issues")
    github_token: str = Field("", description="Uses the vault or GITHUB_TOKEN when empty")
    branch: str | None = None
    mode: ScanMode = ScanMode.STANDARD
    enable_sast: bool = True
    enable_secrets: bool = True
    enable_sca: bool = True
    max_prs: int = Field(10, ge=0, le=50)
    open_issues: bool = True
    run_tests: bool = True


def _require_finding(finding_id: str) -> Finding:
    finding = get_db().get_finding(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


def _resolve_token(explicit: str | None, repo_url: str) -> str:
    return explicit or vault.get_github_token(repo_url) or ""


def _fix_payload(fix: FixSuggestion) -> dict:
    return fix.model_dump(mode="json")


@router.post("/v1/findings/{finding_id}/create-pr")
def create_pr_for_finding(finding_id: str, body: CreatePRRequest | None = None):
    """Open a pull request with the fix, or preview it when no token is available."""
    finding = _require_finding(finding_id)
    repo_url = finding.metadata.get("repo_url", "")
    fix = generate_fix(finding)
    if fix is None:
        raise HTTPException(status_code=422, detail="Zerra has no automatic fix for this finding")

    title = f"fix(security): resolve {finding.title}"
    preview = {"patch": _fix_payload(fix), "title": title, "branch": f"zerra/fix-{finding.fingerprint}"}
    if not fix.auto_applicable:
        return {
            **preview,
            "status": "manual",
            "message": "This fix needs a human decision, so no pull request was opened.",
        }
    token = _resolve_token(body.github_token if body else None, repo_url)
    if not token:
        return {
            **preview,
            "status": "preview",
            "message": "No pull request was opened. Add a GitHub token to open one.",
        }

    try:
        owner, repo = _parse_owner_repo(repo_url)
    except ValueError as error:
        raise HTTPException(422, "This was a scan of a folder. Scan the GitHub repository to open a pull request.") from error
    try:
        client = GitHubClient(token)
        if client.branch_exists(owner, repo, preview["branch"]):
            raise HTTPException(409, f"A fix is already proposed on the branch {preview['branch']}.")
        base = (body.base_branch if body else None) or client.get_default_branch(owner, repo)
        content, _ = client.get_file_content(owner, repo, fix.file_path, base)
        finding.fix_suggestion = fix
        pull = client.create_fix_pr(
            owner, repo, preview["branch"], fix.file_path, apply_fix_to_text(content, fix),
            title, generate_pr_body([finding]), base_branch=base,
        )
    except PatchError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    except (RuntimeError, ValueError, KeyError) as error:
        logger.exception("Could not create pull request for finding %s", finding_id)
        raise HTTPException(status_code=502, detail="GitHub did not accept the pull request") from error
    return {**preview, "status": "created", "pr_url": pull.get("html_url"), "pr_number": pull.get("number")}


@router.post("/v1/apply-fix/{finding_id}")
async def apply_fix_and_pr(finding_id: str, body: ApplyFixRequest):
    """Patch a local clone in a throwaway worktree, test it, and open a pull request."""
    finding = _require_finding(finding_id)
    folder = resolve_local_folder(body.repo_path)
    validate_ref(body.branch)
    fix = generate_fix(finding)
    if fix is None or not fix.auto_applicable:
        raise HTTPException(status_code=422, detail="Zerra has no automatic fix for this finding")
    token = _resolve_token(body.github_token, body.github_repo_url)
    if not token:
        raise HTTPException(status_code=400, detail="A GitHub token is required")

    try:
        repository = "/".join(_parse_owner_repo(body.github_repo_url))
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    pr_engine = PREngine(
        github_token=token,
        repo_url=f"https://github.com/{repository}",
        repo_path=folder,
        base_branch=body.branch,
        max_prs=1,
        run_tests=body.run_tests,
        open_issues_for_unfixable=False,
    )
    scan = ScanResult(
        repo_url=str(folder), branch=body.branch, mode=ScanMode.STANDARD,
        status=ScanStatus.COMPLETED, started_at=datetime.now(timezone.utc), findings=[finding],
    )
    try:
        report = await asyncio.to_thread(pr_engine.process, scan)
    except RuntimeError as error:
        logger.exception("Could not open a pull request for finding %s", finding_id)
        raise HTTPException(status_code=502, detail="GitHub could not be reached or did not accept the token") from error
    if not report.prs_opened:
        reason = report.skipped[0]["reason"] if report.skipped else "This finding is dismissed"
        raise HTTPException(status_code=409, detail=reason)
    pull = report.prs_opened[0]
    return {
        "success": True, "pr_url": pull.pr_url, "pr_number": pull.pr_number,
        "branch": pull.branch, "finding_id": finding_id,
    }


@router.post("/v1/findings/{finding_id}/llm-fix")
async def generate_llm_fix(finding_id: str, body: LLMFixRequest | None = None):
    """Suggest a fix from rules first, then from a configured language model."""
    fix = await generate_fix_with_llm(_require_finding(finding_id), body.file_content if body else None)
    if fix is None:
        return {
            "finding_id": finding_id, "fix": None,
            "message": "No fix available. Configure Ollama or a cloud model key to enable model fixes.",
        }
    return {"finding_id": finding_id, "fix": _fix_payload(fix)}


@router.get("/v1/llm/backends")
def llm_backends_status():
    """Report which language model backends are configured."""
    ollama_url = (os.environ.get("OLLAMA_BASE_URL") or "http://localhost:11434")
    try:
        with urllib.request.urlopen(f"{ollama_url}/api/tags", timeout=2):
            ollama_ok = True
    except (OSError, ValueError):
        ollama_ok = False
    has_anthropic = bool(os.environ.get("ANTHROPIC_API_KEY"))
    has_openai = bool(os.environ.get("OPENAI_API_KEY"))
    return {"backends": [
        {"name": "ollama", "configured": True, "available": ollama_ok,
         "model": (os.environ.get("OLLAMA_MODEL") or "llama3.2")},
        {"name": "anthropic", "configured": has_anthropic, "available": has_anthropic,
         "model": os.environ.get("ANTHROPIC_MODEL")},
        {"name": "openai", "configured": has_openai, "available": has_openai,
         "model": os.environ.get("OPENAI_MODEL")},
    ]}


@router.post("/v1/analyze")
async def analyze_full(req: AnalyzeRequest):
    """Scan a target, open pull requests for safe fixes, and file issues for the rest."""
    target = validate_target(req.target)
    validate_ref(req.branch)
    repo_url = req.github_repo_url or (target if target.startswith("https://github.com/") else "")
    config = OrchestrationConfig(
        **req.model_dump(exclude={"target", "github_repo_url"}), target=target, github_repo_url=repo_url,
    )
    try:
        report = await asyncio.to_thread(AnalysisOrchestrator().run, config)
    except RuntimeError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error
    return report.to_dict()


def summarize_scan(result: ScanResult) -> dict:
    """Shape a scan for clients, with a suggested fix attached to each finding."""
    findings = []
    for finding in result.findings:
        fix = generate_fix(finding)
        findings.append({
            "id": finding.id,
            "title": finding.title,
            "severity": finding.severity.value,
            "type": finding.vulnerability_type.value,
            "file": finding.file_path,
            "line": finding.line_start,
            "code_snippet": finding.code_snippet,
            "description": finding.description,
            "cwe": finding.cwe_id,
            "owasp": finding.owasp_category,
            "rule_id": finding.rule_id,
            "references": finding.references,
            "has_auto_fix": bool(fix and fix.auto_applicable),
            "fix_explanation": fix.explanation if fix else None,
            "fix": _fix_payload(fix) if fix else None,
        })
    return {
        "scan_id": result.id,
        "status": result.status.value,
        "security_grade": result.security_score,
        "files_scanned": result.files_scanned,
        "languages": result.languages_detected,
        "duration_seconds": result.duration_seconds,
        "error": result.error_message,
        "summary": {
            "total": len(result.findings),
            "critical": result.critical_count,
            "high": result.high_count,
            "medium": result.medium_count,
            "low": result.low_count,
            "auto_fixable": sum(1 for item in findings if item["has_auto_fix"]),
        },
        "findings": findings,
    }


@router.post("/v1/scan-folder")
async def scan_local_folder(req: ScanFolderRequest):
    """Scan a local folder and return every finding."""
    folder = resolve_local_folder(req.path)
    result = await scanner.scan_async(ScanConfig(
        repo_url=str(folder), mode=req.mode, enable_sast=req.enable_sast,
        enable_secrets=req.enable_secrets, enable_sca=req.enable_sca,
    ))
    return {**summarize_scan(result), "path": req.path}
