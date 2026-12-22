"""Command line entry point: ``python -m agent scan .``"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from agent.scanner.models import ScanConfig, ScanMode, ScanResult, ScanStatus, Severity
from agent.scanner.repo_scanner import RepoScanner
from agent.scanner.sarif import scan_to_sarif
from agent.scanner.sbom import scan_to_cyclonedx


def _table(result: ScanResult) -> str:
    lines = [
        f"Grade {result.security_score}: {result.critical_count} critical, {result.high_count} high, "
        f"{result.medium_count} medium, {result.low_count} low "
        f"({result.files_scanned} files, {result.duration_seconds or 0:.1f}s)",
    ]
    for finding in result.findings:
        where = f"{finding.file_path}:{finding.line_start}" if finding.line_start else finding.file_path
        lines += ["", f"{finding.severity.value.upper():<9}{finding.title}", f"         {where}  {finding.cwe_id or ''}"]
        fix = finding.fix_suggestion
        advice = fix.explanation if fix else finding.metadata.get("fix_hint")
        if advice:
            lines.append(f"         Fix: {advice}")
    lines += [f"\nWarning: {warning}" for warning in result.warnings]
    if not result.findings:
        lines.append("\nNo findings.")
    return "\n".join(lines)


def render(result: ScanResult, output_format: str) -> str:
    """Turn a scan into the requested output format."""
    if output_format == "table":
        return _table(result)
    data = result.model_dump(mode="json")
    data["security_score"] = result.security_score
    converted = {"json": lambda d: d, "sarif": scan_to_sarif, "cyclonedx": scan_to_cyclonedx}[output_format](data)
    return json.dumps(converted, indent=2)


def scan(arguments: argparse.Namespace) -> int:
    """Run a scan. Exit code 0 is clean, 1 means findings at --fail-on, 2 means failure."""
    target = arguments.target
    is_url = target.startswith("https://")
    if not is_url and not Path(target).is_dir():
        print(f"Not a folder or an https:// repository URL: {target}", file=sys.stderr)
        return 2
    result = RepoScanner().scan(ScanConfig(
        repo_url=target if is_url else str(Path(target).resolve()),
        branch=arguments.branch, mode=ScanMode(arguments.mode), use_ignore_file=not arguments.no_ignore,
        enable_sca=not arguments.offline, github_token=os.environ.get("GITHUB_TOKEN"),
    ))
    if result.status == ScanStatus.FAILED:
        print(f"Scan failed: {result.error_message}", file=sys.stderr)
        return 2
    text = render(result, arguments.format)
    if arguments.output:
        Path(arguments.output).write_text(text + "\n", encoding="utf-8")
        print(f"Wrote {arguments.output}", file=sys.stderr)
    else:
        print(text)
    if arguments.fail_on == "none":
        return 0
    limit = Severity(arguments.fail_on).rank
    return int(any(finding.severity.rank <= limit for finding in result.open_findings))


def serve(arguments: argparse.Namespace) -> int:
    """Start the API server."""
    import uvicorn

    uvicorn.run("agent.api:app", host=arguments.host, port=arguments.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse the command line and run a command."""
    parser = argparse.ArgumentParser(prog="python -m agent", description="Zerra security scanner")
    commands = parser.add_subparsers(dest="command", required=True)

    scanning = commands.add_parser("scan", help="scan a folder or repository URL")
    scanning.add_argument("target", nargs="?", default=".")
    scanning.add_argument("-b", "--branch", help="branch or tag of a repository URL")
    scanning.add_argument("-m", "--mode", choices=["quick", "standard", "deep"], default="standard")
    scanning.add_argument("-f", "--format", choices=["table", "json", "sarif", "cyclonedx"], default="table")
    scanning.add_argument("-o", "--output", help="write to a file instead of the terminal")
    scanning.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="none",
                          help="exit with code 1 when a finding is at least this severe")
    scanning.add_argument("--no-ignore", action="store_true", help="also scan paths listed in .zerraignore")
    scanning.add_argument("--offline", action="store_true", help="skip the online dependency check")
    scanning.set_defaults(run=scan)

    serving = commands.add_parser("serve", help="start the API server")
    serving.add_argument("--host", default="127.0.0.1")
    serving.add_argument("--port", type=int, default=8000)
    serving.set_defaults(run=serve)

    arguments = parser.parse_args(argv)
    logging.basicConfig(level=(os.environ.get("LOG_LEVEL") or "warning").upper(), stream=sys.stderr)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    return arguments.run(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
