"""Slack notifications through an incoming webhook."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

from agent.scanner.models import Finding, ScanResult


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackChannel:
    """Posts scan results to Slack."""

    def __init__(self, webhook_url: str) -> None:
        self.webhook_url = webhook_url
        self._dashboard = os.environ.get("ZERRA_DASHBOARD_URL", "").rstrip("/")

    def _send(self, text: str, blocks: list[dict[str, Any]]) -> None:
        request = urllib.request.Request(
            self.webhook_url,
            data=json.dumps({"text": text, "blocks": blocks}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=10):
            pass

    @staticmethod
    def _section(text: str) -> dict[str, Any]:
        return {"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}

    def send_scan_alert(self, scan_result: ScanResult, findings: list[Finding]) -> None:
        repo = _escape(scan_result.repo_url.removeprefix("https://github.com/"))
        title = f"Zerra: {repo} is grade {scan_result.security_score}"
        counts = (f"{scan_result.critical_count} critical, {scan_result.high_count} high, "
                  f"{scan_result.medium_count} medium, {scan_result.low_count} low")
        subject = f"*{title}*\n{counts}"
        if scan_result.pull_request:
            subject += f"\n<{scan_result.repo_url.removesuffix('.git')}/pull/{scan_result.pull_request}|Pull request " \
                       f"#{scan_result.pull_request}>"
        worst = sorted(findings, key=lambda f: f.severity.rank)[:8]
        listing = "\n".join(
            f"• *{f.severity.value.upper()}* {_escape(f.title)}: `{_escape(f.file_path or '-')}:{f.line_start or '-'}`"
            for f in worst
        )
        blocks = [self._section(subject)]
        if listing:
            blocks.append(self._section(listing))
        if self._dashboard:
            blocks.append(self._section(f"<{self._dashboard}/dashboard/scans?id={scan_result.id}|Open the scan>"))
        self._send(title, blocks)

    def send_finding_alert(self, finding: Finding, repo_name: str = "") -> None:
        title = f"Zerra: {finding.severity.value} finding in {_escape(repo_name or 'a repository')}"
        self._send(title, [self._section(
            f"*{title}*\n{_escape(finding.title)}\n`{_escape(finding.file_path or '-')}:{finding.line_start or '-'}`"
        )])

    def send_test(self) -> None:
        self._send("Zerra can post to this channel.", [self._section("Zerra can post to this channel.")])
