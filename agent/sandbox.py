"""Run a project's tests in a container.

Tests are the project's own code, so they only run directly on this machine when
ZERRA_RUN_TESTS_LOCALLY is set. Neither way passes Zerra's credentials to them. The folder passed in must be disposable: tests can write to it.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import uuid
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

logger = logging.getLogger(__name__)
TIMEOUT_SECONDS = 300
_LABEL = "zerra.sandbox=true"
_DEPS = ".zerra-deps"
_SAFE_ENVIRONMENT = (
    "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "TEMP", "TMP", "TMPDIR", "LANG", "DOCKER_HOST", "DOCKER_CONTEXT", "XDG_RUNTIME_DIR",
)


class TestStatus(str, Enum):
    __test__ = False  # not a pytest class

    PASSED = "passed"
    FAILED = "failed"
    NOT_RUN = "not_run"


@dataclass(frozen=True)
class TestOutcome:
    """What running the tests showed. ``detail`` explains the status."""

    __test__ = False

    status: TestStatus
    detail: str


@dataclass(frozen=True)
class TestPlan:
    """How to install and test one kind of project."""

    __test__ = False

    image: str
    install: list[str] | None
    test: list[str]


def docker_available() -> bool:
    """Whether a Docker daemon answers."""
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=10, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def local_tests_allowed() -> bool:
    """Whether tests may run on this machine without a container."""
    return os.environ.get("ZERRA_RUN_TESTS_LOCALLY", "").lower() in ("1", "true", "yes")


def plan_tests(folder: Path) -> TestPlan | None:
    """Work out how to test a project, or None when it has no known tests."""
    if (folder / "package.json").is_file():
        try:
            scripts = json.loads((folder / "package.json").read_text(encoding="utf-8")).get("scripts") or {}
        except (ValueError, AttributeError):
            scripts = {}
        if "test" in scripts and "no test specified" not in scripts["test"]:
            install = ["npm", "ci" if (folder / "package-lock.json").is_file() else "install", "--ignore-scripts"]
            return TestPlan("node:22-slim", install, ["npm", "test"])
    has_python_tests = next(folder.rglob("test_*.py"), None) or next(folder.rglob("*_test.py"), None)
    if has_python_tests:
        install = ["python", "-m", "pip", "install", "--quiet", "--target", _DEPS, "pytest"]
        if (folder / "requirements.txt").is_file():
            install += ["-r", "requirements.txt"]
        elif (folder / "pyproject.toml").is_file():
            install.append(".")
        return TestPlan("python:3.13-slim", install, ["python", "-m", "pytest", "-q", "--tb=short"])
    if (folder / "go.mod").is_file():
        return TestPlan("golang:1", ["go", "mod", "vendor"], ["go", "test", "./..."])
    return None


def _docker_command(plan: TestPlan, folder: Path, command: list[str], *, network: bool) -> list[str]:
    user = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    return [
        "docker", "run", "--rm", "--name", f"zerra-{uuid.uuid4().hex[:12]}", "--label", _LABEL,
        "--network", "bridge" if network else "none",
        "--memory", "1g", "--cpus", "2", "--pids-limit", "512",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        *user, "--env", "HOME=/tmp", "--env", f"PYTHONPATH=/workspace/{_DEPS}", "--env", "CI=true",
        "--volume", f"{folder.resolve()}:/workspace", "--workdir", "/workspace",
        plan.image, *command,
    ]


def _execute(command: list[str], folder: Path) -> TestOutcome:
    try:
        result = subprocess.run(
            command, cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=TIMEOUT_SECONDS, check=False, env={**{name: os.environ[name] for name in _SAFE_ENVIRONMENT if name in os.environ}, "CI": "true"},
        )
    except FileNotFoundError:
        return TestOutcome(TestStatus.NOT_RUN, f"{command[0]} is not installed")
    except subprocess.TimeoutExpired:
        if command[0] == "docker":
            subprocess.run(["docker", "kill", command[command.index("--name") + 1]], capture_output=True, check=False)
        return TestOutcome(TestStatus.NOT_RUN, f"The tests did not finish within {TIMEOUT_SECONDS} seconds")
    output = (result.stdout + result.stderr)[-2000:]
    return TestOutcome(TestStatus.PASSED if result.returncode == 0 else TestStatus.FAILED, output)


def run_tests(folder: Path) -> TestOutcome:
    """Run a project's tests. "Could not run" is never reported as a pass."""
    plan = plan_tests(folder)
    if plan is None:
        return TestOutcome(TestStatus.NOT_RUN, "No tests were found")

    if docker_available():
        if plan.install:
            installed = _execute(_docker_command(plan, folder, plan.install, network=True), folder)
            if installed.status != TestStatus.PASSED:
                return TestOutcome(TestStatus.NOT_RUN, "The project's dependencies could not be installed")
        outcome = _execute(_docker_command(plan, folder, plan.test, network=False), folder)
    elif not local_tests_allowed():
        return TestOutcome(TestStatus.NOT_RUN, "Docker is not available to run them safely")
    else:
        if plan.test[0] == "npm" and not (folder / "node_modules").is_dir():
            return TestOutcome(TestStatus.NOT_RUN, "Dependencies are not installed")
        command = [sys.executable, *plan.test[1:]] if plan.test[0] == "python" else plan.test
        if os.name == "nt" and command[0] == "npm":
            command = ["npm.cmd", *command[1:]]
        outcome = _execute(command, folder)
    if outcome.status == TestStatus.FAILED and "no tests ran" in outcome.detail:
        return TestOutcome(TestStatus.NOT_RUN, "No tests were found")
    return outcome


def cleanup_stale_containers() -> int:
    """Remove containers left behind by an interrupted run."""
    if not docker_available():
        return 0
    listed = subprocess.run(
        ["docker", "ps", "--all", "--quiet", "--filter", f"label={_LABEL}"], capture_output=True, text=True, check=False,
    )
    containers = listed.stdout.split()
    if containers:
        subprocess.run(["docker", "rm", "--force", *containers], capture_output=True, check=False)
    return len(containers)
