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
    __test__ = False  # not a pytest class

    status: TestStatus
    detail: str


@dataclass(frozen=True)
class TestPlan:
    __test__ = False  # not a pytest class

    image: str
    install: list[str] | None
    test: list[str]
    # Tool caches must live in the disposable folder: the install and test phases are
    # separate containers, so anything under the container's home directory is lost.
    # Values are paths relative to that folder.
    env: tuple[tuple[str, str], ...] = ()


def plan_tests(folder: Path) -> TestPlan | None:
    """How to run this project's tests, or None if we don't know."""
    if (folder / "package.json").is_file():
        try:
            package = json.loads((folder / "package.json").read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            package = {}
        if not isinstance(package, dict):
            package = {}
        scripts = package.get("scripts")
        test_script = scripts.get("test") if isinstance(scripts, dict) else None
        if isinstance(test_script, str) and "no test specified" not in test_script:
            return _node_plan(folder, package)
    if any((folder / name).is_file() for name in ("pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini")) or next(
        folder.rglob("test_*.py"), None
    ):
        return TestPlan(
            image=f"python:{sys.version_info.major}.{sys.version_info.minor}-slim",
            install=["pip", "install", "--target", _DEPS, "pytest"] if (folder / "pyproject.toml").is_file() else None,
            test=["python", "-m", "pytest", "-q"],
            env=(("PYTHONPATH", _DEPS),),
        )
    if (folder / "go.mod").is_file():
        return TestPlan("golang:1", ["go", "mod", "download"], ["go", "test", "./..."])
    if (folder / "Cargo.toml").is_file():
        fetch = ["cargo", "fetch"] + (["--locked"] if (folder / "Cargo.lock").is_file() else [])
        return TestPlan("rust:1-slim", fetch, ["cargo", "test", "--offline"], (("CARGO_HOME", f"{_DEPS}/cargo"),))
    if (folder / "pom.xml").is_file():
        maven = "./mvnw" if (folder / "mvnw").is_file() else "mvn"
        repo = f"-Dmaven.repo.local={_DEPS}/m2"
        return TestPlan(
            "maven:3-eclipse-temurin-21",
            [maven, "-q", repo, "dependency:go-offline"],
            [maven, "-o", repo, "test"],
        )
    if (folder / "build.gradle").is_file() or (folder / "build.gradle.kts").is_file():
        gradle = "./gradlew" if (folder / "gradlew").is_file() else "gradle"
        return TestPlan(
            "gradle:8-jdk21",
            [gradle, "testClasses"],
            [gradle, "--offline", "test"],
            (("GRADLE_USER_HOME", f"{_DEPS}/gradle"),),
        )
    return None


def _node_plan(folder: Path, package: dict) -> TestPlan:
    manager = str(package.get("packageManager", "")).split("@")[0]
    if manager not in ("npm", "pnpm", "yarn"):
        if (folder / "pnpm-lock.yaml").is_file():
            manager = "pnpm"
        elif (folder / "yarn.lock").is_file():
            manager = "yarn"
        else:
            manager = "npm"
    if manager == "npm":
        install = ["npm", "ci", "--ignore-scripts"] if (folder / "package-lock.json").is_file() else ["npm", "install", "--ignore-scripts"]
        return TestPlan("node:22-slim", install, ["npm", "test"])
    # Corepack ships with Node and honours the packageManager field; its cache goes in
    # the disposable folder so the offline test phase can still find the manager.
    env = (("COREPACK_HOME", f"{_DEPS}/corepack"),)
    if manager == "pnpm":
        install = ["corepack", "pnpm", "install", "--ignore-scripts"]
        if (folder / "pnpm-lock.yaml").is_file():
            install.append("--frozen-lockfile")
        return TestPlan("node:22-slim", install, ["corepack", "pnpm", "test"], env)
    if (folder / ".yarnrc.yml").is_file():  # Yarn Berry
        install = ["corepack", "yarn", "install", "--immutable", "--mode=skip-build"]
    else:  # Yarn Classic
        install = ["corepack", "yarn", "install", "--frozen-lockfile", "--ignore-scripts"]
    return TestPlan("node:22-slim", install, ["corepack", "yarn", "test"], env)


def docker_available() -> bool:
    try:
        result = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=15, check=False,
            env={name: os.environ[name] for name in _SAFE_ENVIRONMENT if name in os.environ},
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def local_tests_allowed() -> bool:
    return os.environ.get("ZERRA_RUN_TESTS_LOCALLY") == "1"


def _docker_command(plan: TestPlan, folder: Path, command: list[str], *, network: bool) -> list[str]:
    user = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    return [
        "docker", "run", "--rm", "--name", f"zerra-{uuid.uuid4().hex[:12]}", "--label", _LABEL,
        "--network", "bridge" if network else "none",
        "--memory", "1g", "--cpus", "2", "--pids-limit", "512",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        *user, "--env", "HOME=/tmp",
        *(arg for name, value in plan.env for arg in ("--env", f"{name}=/workspace/{value}")),
        "--env", "CI=true",
        "--volume", f"{folder.resolve()}:/workspace", "--workdir", "/workspace",
        plan.image, *command,
    ]


def _execute(command: list[str], folder: Path, extra_env: dict[str, str] | None = None) -> TestOutcome:
    try:
        result = subprocess.run(
            command, cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=TIMEOUT_SECONDS, check=False,
            env={**{name: os.environ[name] for name in _SAFE_ENVIRONMENT if name in os.environ}, "CI": "true", **(extra_env or {})},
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
        if plan.image.startswith("node:") and not (folder / "node_modules").is_dir():
            return TestOutcome(TestStatus.NOT_RUN, "Dependencies are not installed")
        command = [sys.executable, *plan.test[1:]] if plan.test[0] == "python" else plan.test
        if os.name == "nt":
            windows = {
                "npm": "npm.cmd", "corepack": "corepack.cmd", "mvn": "mvn.cmd",
                "./mvnw": "mvnw.cmd", "gradle": "gradle.bat", "./gradlew": "gradlew.bat",
            }
            command = [windows.get(command[0], command[0]), *command[1:]]
        outcome = _execute(command, folder, dict(plan.env))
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
