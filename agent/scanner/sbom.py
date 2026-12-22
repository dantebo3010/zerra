"""CycloneDX 1.5 software bill of materials."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote
from uuid import uuid4

_PURL_TYPES = {
    "npm": "npm", "PyPI": "pypi", "Go": "golang", "crates.io": "cargo",
    "RubyGems": "gem", "Packagist": "composer", "Maven": "maven",
}


def package_url(ecosystem: str, name: str, version: str) -> str:
    """Build a package URL (https://github.com/package-url/purl-spec)."""
    if ecosystem == "PyPI":
        name = name.lower().replace("_", "-")
    if ecosystem == "Maven":
        name = name.replace(":", "/")
    if ecosystem == "Go" and version:
        version = f"v{version}"
    path = "/".join(quote(part, safe="") for part in name.split("/"))
    return f"pkg:{_PURL_TYPES[ecosystem]}/{path}" + (f"@{quote(version, safe='')}" if version else "")


def scan_to_cyclonedx(scan: dict[str, Any]) -> dict[str, Any]:
    """Describe a scan's dependencies and their known vulnerabilities."""
    components: dict[str, dict[str, Any]] = {}
    for item in scan.get("dependencies", []):
        reference = package_url(item["ecosystem"], item["name"], item["version"])
        component = {"type": "library", "bom-ref": reference, "name": item["name"], "purl": reference}
        if item["version"]:
            component["version"] = item["version"]
        components[reference] = component

    vulnerabilities: dict[str, dict[str, Any]] = {}
    for finding in scan.get("findings", []):
        for advisory in (finding.get("metadata") or {}).get("advisories", []):
            reference = package_url(
                finding["metadata"]["ecosystem"], finding["package_name"], finding["package_version"],
            )
            rating: dict[str, Any] = {"severity": advisory["severity"]}
            if advisory["cvss_score"] is not None:
                rating |= {"score": advisory["cvss_score"], "method": "CVSSv31"}
            entry = vulnerabilities.setdefault(advisory["id"], {
                "id": advisory["cve"] or advisory["id"],
                "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{advisory['id']}"},
                "ratings": [rating],
                "description": advisory["summary"],
                "affects": [],
            })
            if {"ref": reference} not in entry["affects"]:
                entry["affects"].append({"ref": reference})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "Zerra", "version": "0.3.0"}]},
            "component": {"type": "application", "bom-ref": "root", "name": scan.get("repo_url") or "project"},
        },
        "components": list(components.values()),
        "vulnerabilities": list(vulnerabilities.values()),
    }
