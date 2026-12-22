"""Ignore files, configuration rules, secrets, dependencies and exports."""

import base64
import json
import uuid

import pytest

from agent.__main__ import main
from agent.integrations.fix_generator import generate_fix
from agent.integrations.patching import PatchError, apply_fix_to_text
from agent.scanner import sca
from agent.scanner.files import collect_files
from agent.scanner.manifests import collect_dependencies
from agent.scanner.models import Finding, ScanConfig, ScanStatus
from agent.scanner.repo_scanner import RepoScanner
from agent.scanner.sarif import scan_to_sarif
from agent.scanner.sbom import package_url, scan_to_cyclonedx


def write(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    return root


def scan(root, **options):
    result = RepoScanner().scan(ScanConfig(repo_url=str(root), **options))
    assert result.status == ScanStatus.COMPLETED, result.error_message
    return result


# ── .zerraignore ──────────────────────────────────────────────────────────────

def test_zerraignore_uses_gitignore_rules(tmp_path):
    write(tmp_path, {
        ".zerraignore": "generated/\n*.gen.py\n!keep.gen.py\nfixtures/**/bad_*\n",
        "app.py": "", "generated/a.py": "", "x.gen.py": "", "keep.gen.py": "", "fixtures/a/bad_1.py": "",
        "fixtures/a/good.py": "",
    })
    project = collect_files(tmp_path)
    assert {name for _, name in project} == {".zerraignore", "app.py", "keep.gen.py", "fixtures/a/good.py"}
    assert project.ignored == 3
    assert len(collect_files(tmp_path, use_ignore=False)) == 7


def test_scan_can_be_limited_to_changed_files(tmp_path):
    write(tmp_path, {"a.py": "eval(x)\n", "src/b.py": "eval(x)\n", "srcfoo.py": "eval(x)\n"})
    assert {f.file_path for f in scan(tmp_path, target_paths=["src"]).findings} == {"src/b.py"}


# ── Configuration rules ───────────────────────────────────────────────────────

@pytest.mark.parametrize(("name", "content", "rule"), [
    ("compose.yaml", "services:\n  a:\n    privileged: true\n", "privileged-container"),
    ("compose.yaml", "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n", "docker-socket-mount"),
    ("Dockerfile", "FROM python:3.13\nENV API_TOKEN=abc123\nUSER app\n", "dockerfile-secret"),
    ("Dockerfile", "FROM python:3.13\nRUN true\n", "dockerfile-root"),
    (".github/workflows/x.yml", "on:\n  pull_request_target:\n", "actions-pull-request-target"),
    (".github/workflows/x.yml", "      - run: echo ${{ github.event.issue.title }}\n", "actions-script-injection"),
])
def test_configuration_rules(tmp_path, name, content, rule):
    findings = scan(write(tmp_path, {name: content})).findings
    match = [f for f in findings if f.rule_id == f"zerra/generic/{rule}"]
    assert len(match) == 1 and match[0].vulnerability_type.value == "misconfig"


@pytest.mark.parametrize(("name", "line", "found"), [
    ("a.js", 'exec("ping -c 1 " + req.query.host, done);', True),
    ("a.ts", "const out = execSync(`ping ${host}`);", True),
    ("a.js", 'require("child_process").execSync(command);', True),
    ("a.js", 'exec("ls -la", done);', False),
    ("a.js", 'const match = /a+/.exec("text " + value);', False),
])
def test_javascript_command_injection(tmp_path, name, line, found):
    rules = [f.rule_id for f in scan(write(tmp_path, {name: line + "\n"})).findings]
    assert ("zerra/js/command-injection-exec" in rules) is found


@pytest.mark.parametrize(("name", "line", "rule", "found"), [
    ("a.yaml", "password: hunter2secret", "generic/yaml-password", True),
    ("a.yaml", "password: ${{ secrets.TOKEN }}", "generic/yaml-password", False),
    ("a.yaml", 'password: "${DB_PASSWORD}"', "generic/yaml-password", False),
    ("a.py", 'secret = "hunter2secret"', "python/hardcoded-password", True),
    ("a.py", 'SECRET = "secret"', "python/hardcoded-password", False),
    ("a.py", 'open(f"/data/{name}")', "python/path-traversal", True),
    ("a.py", 'urlopen(f"{base}/health")', "python/path-traversal", False),
    ("a.py", """db.execute(f"SELECT * FROM t WHERE id = '{value}'")""", "python/sql-injection-fstring", True),
    ("a.py", 'db.execute(f"SELECT * FROM t WHERE id IN ({_LATEST})")', "python/sql-injection-fstring", False),
    ("a.js", 'console.log("token", token);', "js/console-log-sensitive", True),
    ("a.js", 'console.log(keys.join(","));', "js/console-log-sensitive", False),
])
def test_rules_tell_risky_code_from_its_safe_form(tmp_path, name, line, rule, found):
    rules = [f.rule_id for f in scan(write(tmp_path, {name: line + "\n"})).findings]
    assert (f"zerra/{rule}" in rules) is found


@pytest.mark.parametrize(("line", "found"), [
    ("RUN curl https://example.com/setup.sh | sh", True),
    ("RUN curl https://example.com/file | sha256sum", False),
])
def test_piping_a_download_into_a_shell(tmp_path, line, found):
    content = f"FROM python:3.13\n{line}\nUSER app\n"
    rules = [f.rule_id for f in scan(write(tmp_path, {"Dockerfile": content})).findings]
    assert ("zerra/generic/shell-curl-pipe-bash" in rules) is found


def test_safe_configuration_is_quiet(tmp_path):
    write(tmp_path, {
        "Dockerfile": "FROM python:3.13\nARG API_TOKEN\nUSER 1000\n",
        ".github/workflows/x.yml": "env:\n  TITLE: ${{ github.event.issue.title }}\n",
        "config.yaml": "# privileged: true\nprivileged: false\n",
    })
    assert scan(tmp_path).findings == []


def test_unsafe_yaml_load_rule_works(tmp_path):
    write(tmp_path, {"a.py": "yaml.load(f)\nyaml.load(f, Loader=yaml.SafeLoader)\nyaml.safe_load(f)\n"})
    assert [f.line_start for f in scan(tmp_path).findings] == [1]


GO_HANDLER = """package x

func handler(w http.ResponseWriter, r *http.Request) {{
\ttarget := {source}
\t{line}
}}
"""


@pytest.mark.parametrize(("source", "line", "found"), [
    ('r.URL.Query().Get("url")', "resp, err := http.Get(target)", True),
    ('r.FormValue("url")', 'req, err := http.NewRequest("GET", target, nil)', True),
    ('"x"', 'resp, err := http.Get(r.URL.Query().Get("url"))', True),
    ('"https://internal.service/api"', "resp, err := http.Get(target)", False),
    ('r.FormValue("url")', "}\n\nfunc other(target string) {\n\tresp, err := http.Get(target)", False),
    ('r.FormValue("url")', 'target = "https://example.com"\n\tresp, err := http.Get(target)', False),
])
def test_go_ssrf_follows_request_values(tmp_path, source, line, found):
    write(tmp_path, {"h.go": GO_HANDLER.format(source=source, line=line)})
    rules = [f.rule_id for f in scan(tmp_path).findings]
    assert ("zerra/go/ssrf-user-controlled-url" in rules) is found


def test_python_ssrf_follows_values_through_variables(tmp_path):
    write(tmp_path, {"a.py": "def f():\n    raw = request.args.get('u')\n    url = raw.strip()\n    requests.get(url)\n"})
    assert [(f.cwe_id, f.line_start) for f in scan(tmp_path).findings] == [("CWE-918", 4)]


# ── Secrets ───────────────────────────────────────────────────────────────────

def test_results_never_contain_the_secret(tmp_path):
    secrets = ["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "hunter2hunter2", "AKIAIOSFODNN7EXAMPLE"]
    write(tmp_path, {
        "a.py": f'AWS_SECRET_KEY = "{secrets[0]}"\nDB_PASSWORD = "{secrets[1]}"\nk = "{secrets[2]}"\n',
        "b.yaml": f"password: {secrets[1]}\n",
    })
    result = scan(tmp_path)
    assert {(f.file_path, f.line_start) for f in result.findings} == {("a.py", 1), ("a.py", 2), ("a.py", 3), ("b.yaml", 1)}
    text = result.model_dump_json()
    assert not any(secret in text for secret in secrets)


def test_encoded_uuid_is_not_a_secret(tmp_path):
    value = uuid.UUID("7f3c2a9e-51b4-4d86-9e0a-c4d1f28b6a35")
    raw, text = base64.b64encode(value.bytes).decode(), base64.b64encode(str(value).encode()).decode()
    write(tmp_path, {"a.py": f'ref = "{raw}"\nother = "{text}"\n'})
    assert scan(tmp_path).findings == []
    write(tmp_path, {"a.py": f'signing_key = "{raw}"\n'})
    assert len(scan(tmp_path).findings) == 1


# ── Dependencies ──────────────────────────────────────────────────────────────

def test_every_manifest_format_is_read(tmp_path):
    write(tmp_path, {
        "npm/package.json": '{"dependencies": {"lodash": "^4.17.4", "open": ">=1"}}',
        "locked/package.json": '{"dependencies": {"lodash": "^4.0.0"}}',
        "locked/package-lock.json": '{"packages": {"": {}, "node_modules/a/node_modules/@s/b": {"version": "1.2.3"}}}',
        "py/requirements-dev.txt": "Django[argon2]==4.2.1 ; python_version > '3.8'\nflask>=2\n-r other.txt\n",
        "poetry/poetry.lock": '[[package]]\nname = "httpx"\nversion = "0.27.0"\n',
        "java/pom.xml": '<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><v>2.14.0</v></properties>'
                        "<dependencies><dependency><groupId>org.x</groupId><artifactId>core</artifactId>"
                        "<version>${v}</version></dependency></dependencies></project>",
        "rust/Cargo.toml": '[dependencies]\nserde = "1.0.100"\ntokio = { version = "=1.2.0" }\n',
        "go/go.mod": "module x\nrequire (\n\tgithub.com/a/b v1.2.3 // indirect\n)\n",
        "ruby/Gemfile.lock": "GEM\n  specs:\n    rails (7.0.1)\n      actionpack (= 7.0.1)\n",
        "php/composer.lock": '{"packages": [{"name": "a/b", "version": "v2.0.1"}]}',
        "bad/package.json": "{nope",
        "evil/pom.xml": '<!DOCTYPE x [<!ENTITY a "b">]><project/>',
    })
    dependencies, warnings = collect_dependencies(collect_files(tmp_path))
    assert {(d.ecosystem, d.name, d.version, d.pinned) for d in dependencies} == {
        ("npm", "lodash", "4.17.4", False), ("npm", "open", "", False), ("npm", "@s/b", "1.2.3", True),
        ("PyPI", "Django", "4.2.1", True), ("PyPI", "flask", "", False), ("PyPI", "httpx", "0.27.0", True),
        ("Maven", "org.x:core", "2.14.0", True), ("crates.io", "serde", "1.0.100", False),
        ("crates.io", "tokio", "1.2.0", True), ("Go", "github.com/a/b", "1.2.3", True),
        ("RubyGems", "rails", "7.0.1", True), ("Packagist", "a/b", "2.0.1", True),
    }
    assert len(warnings) == 2


@pytest.mark.parametrize(("vector", "score"), [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:4.0/AV:N", None),
])
def test_cvss_scores_match_the_specification(vector, score):
    assert sca.cvss3_score(vector) == score


def test_vulnerable_dependency_gets_an_upgrade(tmp_path):
    write(tmp_path, {"package.json": '{\n  "dependencies": {\n    "lodash": "4.17.4"\n  }\n}\n',
                     "index.js": 'const _ = require("lodash");\n'})
    finding = scan(tmp_path).findings[0]
    assert (finding.severity.value, finding.cvss_score, finding.fixed_version) == ("critical", 9.8, "4.17.12")
    assert finding.line_start == 3 and finding.is_reachable is True and finding.cve_id == "CVE-2099-0001"
    patched = apply_fix_to_text((tmp_path / "package.json").read_text(), finding.fix_suggestion)
    assert json.loads(patched)["dependencies"]["lodash"] == "4.17.12"


def test_offline_lookup_is_reported_not_hidden(tmp_path, monkeypatch):
    def fail(*_args):
        raise sca.OSVUnavailable("no network")
    monkeypatch.setattr(sca, "_request", fail)
    result = scan(write(tmp_path, {"package.json": '{"dependencies": {"lodash": "4.17.4"}}'}))
    assert result.findings == [] and "OSV.dev could not be reached" in result.warnings[0]
    assert len(result.dependencies) == 1


@pytest.mark.network
def test_live_osv_lookup():
    dependency = sca.Dependency("lodash", "4.17.4", "npm", "package.json")
    finding = sca.build_finding(dependency, sca.query_osv([dependency])[dependency])
    assert finding.severity.value == "critical"
    assert sca.version_key(finding.fixed_version) >= sca.version_key("4.17.21")
    assert "CVE-2019-10744" in {item["cve"] for item in finding.metadata["advisories"]}


# ── Fixes ─────────────────────────────────────────────────────────────────────

def sast(code, cwe, path="a.py"):
    return Finding(title="t", description="", severity="high", vulnerability_type="sast", cwe_id=cwe,
                   file_path=path, code_snippet=code)


@pytest.mark.parametrize(("code", "cwe", "header", "expected"), [
    ("cur.execute(f\"SELECT * FROM u WHERE id = '{uid}'\")", "CWE-89", "import sqlite3",
     'cur.execute("SELECT * FROM u WHERE id = ?", (uid,))'),
    ('db.execute("SELECT a FROM t WHERE x = %s AND y = %s" % (a, b))', "CWE-89", "import psycopg2",
     'db.execute("SELECT a FROM t WHERE x = %s AND y = %s", (a, b))'),
    ('subprocess.call("ping -c 1 " + host, shell=True)', "CWE-78", "", 'subprocess.call(["ping", "-c", "1", host])'),
    ("h = hashlib.md5(data)", "CWE-328", "", "h = hashlib.sha256(data)"),
])
def test_complete_fixes(code, cwe, header, expected):
    fix = generate_fix(sast(code, cwe), f"{header}\n{code}\n")
    assert fix.auto_applicable and fix.fixed_code == expected


@pytest.mark.parametrize(("code", "cwe"), [
    ('cur.execute(f"SELECT * FROM {table}")', "CWE-89"),
    ("cur.execute(f\"SELECT * FROM t WHERE n LIKE '%{x}%'\")", "CWE-89"),
    ("subprocess.run(command, shell=True)", "CWE-78"),
    ('os.system("cat " + name + " | wc -l")', "CWE-78"),
    ('subprocess.run(f"tar -f{name}", shell=True)', "CWE-78"),
    ("hashlib.md5(password.encode())", "CWE-328"),
])
def test_uncertain_fixes_are_guidance_only(code, cwe):
    content = f"import sqlite3\n{code}\n"
    fix = generate_fix(sast(code, cwe), content)
    assert fix.explanation and not fix.auto_applicable
    with pytest.raises(PatchError):
        apply_fix_to_text(content, fix)


def test_fix_adds_the_import_it_needs():
    code = 'os.system("ls " + folder)'
    content = f'"""Doc."""\nfrom __future__ import annotations\nimport os\n\n{code}\n'
    patched = apply_fix_to_text(content, generate_fix(sast(code, "CWE-78"), content))
    assert patched.startswith('"""Doc."""\nfrom __future__ import annotations\nimport subprocess\nimport os\n')
    compile(patched, "a.py", "exec")


def test_fix_keeps_windows_line_endings():
    code = "h = hashlib.md5(data)"
    patched = apply_fix_to_text(f"import hashlib\r\n{code}\r\n", generate_fix(sast(code, "CWE-328")))
    assert patched == "import hashlib\r\nh = hashlib.sha256(data)\r\n"


def test_ambiguous_match_is_refused():
    code = "h = hashlib.md5(data)"
    with pytest.raises(PatchError, match="2 times"):
        apply_fix_to_text(f"{code}\n{code}\n", generate_fix(sast(code, "CWE-328")))


# ── Exports and command line ──────────────────────────────────────────────────

def test_sarif_has_no_made_up_line_numbers(tmp_path):
    write(tmp_path, {"requirements.txt": "", "package-lock.json":
                     '{"packages": {"node_modules/lodash": {"version": "4.17.4"}}}', "a.py": "eval(x)\n"})
    results = scan_to_sarif(scan(tmp_path).model_dump(mode="json"))["runs"][0]["results"]
    regions = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]:
               r["locations"][0]["physicalLocation"].get("region") for r in results}
    assert regions == {"package-lock.json": None, "a.py": {"startLine": 1, "endLine": 1}}


def test_sbom_lists_components_and_vulnerabilities(tmp_path):
    write(tmp_path, {"package.json": '{"dependencies": {"lodash": "4.17.4", "@a/b": "1.0.0"}}'})
    bom = scan_to_cyclonedx(scan(tmp_path).model_dump(mode="json"))
    assert bom["specVersion"] == "1.5"
    assert {c["purl"] for c in bom["components"]} == {"pkg:npm/lodash@4.17.4", "pkg:npm/%40a/b@1.0.0"}
    assert bom["vulnerabilities"][0]["affects"] == [{"ref": "pkg:npm/lodash@4.17.4"}]
    assert package_url("Maven", "org.x:core", "1") == "pkg:maven/org.x/core@1"


def test_command_line_formats_and_exit_codes(tmp_path, capsys):
    project = write(tmp_path / "p", {"a.py": "eval(x)\n"})
    assert main(["scan", str(project)]) == 0
    assert "a.py:1" in capsys.readouterr().out
    assert main(["scan", str(project), "--fail-on", "low"]) == 1
    output = tmp_path / "out.sarif"
    assert main(["scan", str(project), "--format", "sarif", "--output", str(output)]) == 0
    assert json.loads(output.read_text())["version"] == "2.1.0"
    assert main(["scan", str(tmp_path / "missing")]) == 2


# ── Settings files ────────────────────────────────────────────────────────────

AWS_KEY = "AKIA" + "QWERTYUIOPASDF12"
GENERATED = "u8Zk3" + "QpL0vXw7RtY2nBc9DfG4"


@pytest.mark.parametrize(("line", "found"), [
    (f"AWS_ACCESS_KEY_ID={AWS_KEY}", True),
    (f"export SESSION_SECRET={GENERATED}", True),
    (f"SESSION_SECRET={GENERATED}", True),
    ("SESSION_SECRET=${SESSION_SECRET}", False),
    ("API_TOKEN=your-token-Goes-Here-2026-Abcdef", False),
    ("TOKEN_FILE=/run/Secrets/Api2/TokenForTheWorker", False),
    ("API_TOKEN=", False),
])
def test_unquoted_values_in_env_files(tmp_path, line, found):
    findings = scan(write(tmp_path, {".env": line + "\n"})).findings
    assert bool(findings) is found
    assert all(value not in finding.code_snippet for finding in findings for value in (AWS_KEY, GENERATED))


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16"])
def test_files_saved_by_windows_tools_are_read(tmp_path, encoding):
    (tmp_path / "requirements.txt").write_text("django==4.2.0\r\nflask==3.0.0\r\n", encoding=encoding, newline="")
    (tmp_path / "a.py").write_text("eval(x)\r\n", encoding=encoding, newline="")
    (tmp_path / "skipped.py").write_text("eval(x)\r\n", encoding=encoding, newline="")
    (tmp_path / ".zerraignore").write_text("skipped.py\r\n", encoding=encoding, newline="")
    dependencies, warnings = collect_dependencies(collect_files(tmp_path))
    assert [item.name for item in dependencies] == ["django", "flask"] and not warnings
    assert {finding.file_path for finding in scan(tmp_path).findings} == {"a.py"}
