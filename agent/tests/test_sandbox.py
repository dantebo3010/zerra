import json

import pytest

from agent.sandbox import TestStatus, _docker_command, plan_tests, run_tests


def _write(folder, name, content=""):
    (folder / name).write_text(content, encoding="utf-8")


def _package(folder, manager=None):
    package = {"scripts": {"test": "vitest run"}}
    if manager:
        package["packageManager"] = manager
    _write(folder, "package.json", json.dumps(package))


def test_pnpm_plan_uses_corepack_and_frozen_lockfile(tmp_path):
    _package(tmp_path, "pnpm@9.0.0")
    _write(tmp_path, "pnpm-lock.yaml")
    plan = plan_tests(tmp_path)
    assert plan.install == ["corepack", "pnpm", "install", "--ignore-scripts", "--frozen-lockfile"]
    assert plan.test == ["corepack", "pnpm", "test"]
    assert plan.env == (("COREPACK_HOME", ".zerra-deps/corepack"),)


def test_yarn_lockfile_selects_yarn_classic(tmp_path):
    _package(tmp_path)
    _write(tmp_path, "yarn.lock")
    plan = plan_tests(tmp_path)
    assert plan.install == ["corepack", "yarn", "install", "--frozen-lockfile", "--ignore-scripts"]
    assert plan.test == ["corepack", "yarn", "test"]


def test_yarn_berry_plan(tmp_path):
    _package(tmp_path, "yarn@4.0.0")
    _write(tmp_path, "yarn.lock")
    _write(tmp_path, ".yarnrc.yml")
    plan = plan_tests(tmp_path)
    assert plan.install == ["corepack", "yarn", "install", "--immutable", "--mode=skip-build"]


def test_npm_plan_unchanged(tmp_path):
    _package(tmp_path)
    _write(tmp_path, "package-lock.json")
    plan = plan_tests(tmp_path)
    assert plan.install == ["npm", "ci", "--ignore-scripts"]
    assert plan.test == ["npm", "test"]
    assert plan.env == ()


def test_cargo_plan_fetches_then_tests_offline(tmp_path):
    _write(tmp_path, "Cargo.toml")
    _write(tmp_path, "Cargo.lock")
    plan = plan_tests(tmp_path)
    assert plan.image == "rust:1-slim"
    assert plan.install == ["cargo", "fetch", "--locked"]
    assert plan.test == ["cargo", "test", "--offline"]
    assert plan.env == (("CARGO_HOME", ".zerra-deps/cargo"),)


def test_maven_plan_prefers_wrapper_and_keeps_repo_in_folder(tmp_path):
    _write(tmp_path, "pom.xml")
    _write(tmp_path, "mvnw")
    plan = plan_tests(tmp_path)
    assert plan.image == "maven:3-eclipse-temurin-21"
    assert plan.install == ["./mvnw", "-q", "-Dmaven.repo.local=.zerra-deps/m2", "dependency:go-offline"]
    assert plan.test == ["./mvnw", "-o", "-Dmaven.repo.local=.zerra-deps/m2", "test"]


@pytest.mark.parametrize("build_file", ["build.gradle", "build.gradle.kts"])
def test_gradle_plan(tmp_path, build_file):
    _write(tmp_path, build_file)
    _write(tmp_path, "gradlew")
    plan = plan_tests(tmp_path)
    assert plan.image == "gradle:8-jdk21"
    assert plan.install == ["./gradlew", "testClasses"]
    assert plan.test == ["./gradlew", "--offline", "test"]
    assert plan.env == (("GRADLE_USER_HOME", ".zerra-deps/gradle"),)


def test_docker_test_phase_is_offline_and_cache_env_is_in_workspace(tmp_path):
    _write(tmp_path, "Cargo.toml")
    plan = plan_tests(tmp_path)
    command = _docker_command(plan, tmp_path, plan.test, network=False)
    assert command[command.index("--network") + 1] == "none"
    assert "CARGO_HOME=/workspace/.zerra-deps/cargo" in command


def test_local_pnpm_without_node_modules_is_not_run(tmp_path, monkeypatch):
    _package(tmp_path, "pnpm@9.0.0")
    monkeypatch.setattr("agent.sandbox.docker_available", lambda: False)
    monkeypatch.setattr("agent.sandbox.local_tests_allowed", lambda: True)
    outcome = run_tests(tmp_path)
    assert outcome.status is TestStatus.NOT_RUN
    assert outcome.detail == "Dependencies are not installed"

def test_python_and_go_plans_unchanged(tmp_path):
    _write(tmp_path, "test_example.py")
    _write(tmp_path, "requirements.txt")
    plan = plan_tests(tmp_path)
    assert plan.install[-2:] == ["-r", "requirements.txt"]
    assert plan.env == (("PYTHONPATH", ".zerra-deps"),)
    (tmp_path / "test_example.py").unlink()
    _write(tmp_path, "go.mod")
    plan = plan_tests(tmp_path)
    assert plan.install == ["go", "mod", "vendor"]
    assert plan.test == ["go", "test", "-mod=vendor", "./..."]
