"""Rule-based fixes.

A fix is marked ``auto_applicable`` only when the new code is complete and
keeps the program's behaviour. Everything else is guidance for a person.
"""

from __future__ import annotations

import ast
import re
import shlex
from collections.abc import Callable
from typing import Optional

from agent.scanner.models import Finding, FixSuggestion, VulnerabilityType

_SHELL_META = re.compile(r"[|&;<>$`*?~(){}\[\]\\\n#!]")
# A placeholder is only valid where SQL expects a value.
_VALUE_POSITION = re.compile(r"(?:[=<>]|\bLIKE|\bLIMIT|\bOFFSET|\bVALUES\s*\(|\bVALUES\s*\(.*,|\bIN\s*\(|\bIN\s*\(.*,)\s*$", re.I | re.S)

Part = str | ast.expr


def _suggest(finding: Finding, fixed: str, why: str, *, original: str | None = None,
             auto: bool = True, needs: str | None = None) -> FixSuggestion:
    source = original if original is not None else finding.code_snippet or ""
    return FixSuggestion(
        file_path=finding.file_path or "", original_code=source, fixed_code=fixed, explanation=why,
        auto_applicable=auto and fixed != source and "[redacted]" not in source, requires_import=needs,
    )


# ── Python expression helpers ────────────────────────────────────────────────

def _parse(source: str) -> ast.stmt | None:
    """Parse a one-line statement. Non-ASCII is skipped because AST columns count bytes."""
    if not source.isascii():
        return None
    try:
        body = ast.parse(source).body
    except SyntaxError:
        return None
    return body[0] if len(body) == 1 else None


def _string_parts(node: ast.expr) -> list[Part] | None:
    """Split a built string into literal text and the expressions inside it."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        parts: list[Part] = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(str(value.value))
            elif isinstance(value, ast.FormattedValue) and value.conversion == -1 and value.format_spec is None:
                parts.append(value.value)
            else:
                return None
        return parts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _string_parts(node.left), _string_parts(node.right)
        return left + right if left is not None and right is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
        text = str(node.left.value)
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        return _interleave(text, "%s", values) if "%%" not in text else None
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant) and not node.keywords):
        return _interleave(str(node.func.value.value), "{}", node.args)
    return [node]


def _interleave(text: str, marker: str, values: list[ast.expr]) -> list[Part] | None:
    pieces = text.split(marker)
    if len(pieces) != len(values) + 1 or (marker == "{}" and re.search(r"[{}]", "".join(pieces))):
        return None
    parts: list[Part] = [pieces[0]]
    for value, piece in zip(values, pieces[1:], strict=True):
        parts += [value, piece]
    return parts


def _quote(text: str) -> str:
    return f'"{text}"' if text.isprintable() and '"' not in text and "\\" not in text else repr(text)


# ── SQL injection ────────────────────────────────────────────────────────────

def _placeholder(content: str) -> str | None:
    """The placeholder style of the database driver a file imports."""
    styles = {
        mark for pattern, mark in (
            (r"^\s*(?:import|from)\s+(?:sqlite3|aiosqlite|pyodbc)\b", "?"),
            (r"^\s*(?:import|from)\s+(?:psycopg2?|pymysql|MySQLdb|mysql|django)\b", "%s"),
        ) if re.search(pattern, content, re.M)
    }
    return styles.pop() if len(styles) == 1 else None


def _parameterize(node: ast.expr, mark: str) -> tuple[str, str] | None:
    """Turn a built SQL string into ``(query, parameters)`` source text."""
    parts = _string_parts(node)
    if not parts or not any(isinstance(part, ast.expr) for part in parts):
        return None
    query, parameters = "", []
    strip_quote = ""
    for part in parts:
        if isinstance(part, str):
            if strip_quote:
                if not part.startswith(strip_quote):
                    return None
                part, strip_quote = part[1:], ""
            query += part.replace("%", "%%") if mark == "%s" else part
            continue
        if strip_quote:
            return None
        if query.endswith(("'", '"')):
            strip_quote, query = query[-1], query[:-1]
        if not _VALUE_POSITION.search(query):
            return None
        query += mark
        parameters.append(ast.unparse(part))
    if strip_quote:
        return None
    return _quote(query), "(" + ", ".join(parameters) + ("," if len(parameters) == 1 else "") + ")"


def _execute_call(statement: ast.stmt | None) -> ast.Call | None:
    if statement is None:
        return None
    return next((
        node for node in ast.walk(statement)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "execute" and len(node.args) == 1 and not node.keywords
    ), None)


def _fix_sql(finding: Finding, snippet: str, content: str) -> FixSuggestion:
    why = ("Use a parameterized query. The database then treats the value as data, "
           "so it cannot change the meaning of the statement.")
    known = _placeholder(content)
    mark = known or "?"
    statement = _parse(snippet)
    call = _execute_call(statement)
    if call and call.args[0].end_col_offset is not None:
        built = _parameterize(call.args[0], mark)
        if built:
            argument = call.args[0]
            fixed = f"{snippet[:argument.col_offset]}{built[0]}, {built[1]}{snippet[argument.end_col_offset:]}"
            note = "" if known else " Zerra could not tell which driver you use, so check the placeholder style."
            return _suggest(finding, fixed, why + note, auto=known is not None)

    if isinstance(statement, ast.Assign) and isinstance(statement.targets[0], ast.Name):
        name = statement.targets[0].id
        built = _parameterize(statement.value, mark)
        if built:
            fixed = f"{name} = {built[0]}"
            paired = re.search(
                rf"(?P<assign>{re.escape(snippet)})(?P<gap>\r?\n[ \t]*)(?P<head>[\w.]+\.execute\({name})\)", content,
            )
            if paired and known and len(re.findall(rf"\b{name}\b", content)) == 2:
                return _suggest(
                    finding, f"{fixed}{paired['gap']}{paired['head']}, {built[1]})", why, original=paired.group(0),
                )
            return _suggest(finding, f"{fixed}  # then: cursor.execute({name}, {built[1]})", why, auto=False)
    return _suggest(finding, "cursor.execute(query, (value,))", why, auto=False)


# ── Command injection ────────────────────────────────────────────────────────

def _argument_list(node: ast.expr) -> str | None:
    """Turn a shell command string into an argument list, when that is safe."""
    parts = _string_parts(node)
    if not parts:
        return None
    items: list[str] = []
    boundary = True
    for index, part in enumerate(parts):
        if isinstance(part, str):
            if _SHELL_META.search(part) or "'" in part or '"' in part or "=" in part.split(" ")[0]:
                return None
            if index and part and not part[0].isspace():
                return None
            items += [_quote(word) for word in shlex.split(part)]
            boundary = not part or part[-1].isspace()
        else:
            if not boundary:
                return None
            source = ast.unparse(part)
            items.append(source if isinstance(part, ast.Name | ast.Attribute | ast.Subscript) else f"str({source})")
            boundary = False
    return "[" + ", ".join(items) + "]" if items and isinstance(parts[0], str) and parts[0].strip() else None


def _fix_command(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    why = ("Pass the command as a list without a shell. Shell characters in the value then have no "
           "special meaning.")
    statement = _parse(snippet)
    for node in ast.walk(statement) if statement else ():
        if not isinstance(node, ast.Call) or not node.args or not isinstance(node.func, ast.Attribute):
            continue
        command = _argument_list(node.args[0])
        if command is None or not isinstance(node.func.value, ast.Name):
            continue
        before, after = snippet[:node.col_offset], snippet[node.end_col_offset:]
        if node.func.value.id == "subprocess":
            others = [ast.unparse(argument) for argument in node.args[1:]]
            others += [f"{k.arg}={ast.unparse(k.value)}" for k in node.keywords if k.arg and k.arg != "shell"]
            fixed = f"subprocess.{node.func.attr}({', '.join([command, *others])})"
            return _suggest(finding, before + fixed + after, why)
        if (node.func.value.id, node.func.attr) == ("os", "system"):
            unused = isinstance(statement, ast.Expr) and statement.value is node
            tail = "" if unused else ".returncode"
            return _suggest(finding, f"{before}subprocess.run({command}, check=False){tail}{after}", why,
                            needs="import subprocess")
    return _suggest(finding, 'subprocess.run(["command", argument], check=True)', why, auto=False)


# ── Simple replacements ──────────────────────────────────────────────────────

def _fix_weak_hash(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    fixed = re.sub(r"(hashlib\.\s*)(?:md5|sha1)\b", r"\1sha256", snippet)
    fixed = re.sub(r"""(createHash\s*\(\s*["'`])(?:md5|sha1)""", r"\1sha256", fixed, flags=re.I)
    fixed = re.sub(r"""(getInstance\s*\(\s*")(?:MD5|SHA-?1)(")""", r"\1SHA-256\2", fixed, flags=re.I)
    if fixed == snippet:
        fixed = re.sub(r"\b(?:md5|sha1)\.", "sha256.", snippet)
        return _suggest(finding, fixed, "Use SHA-256 and change the import to match.", auto=False)
    if re.search(r"passw|pwd", snippet, re.I):
        return _suggest(finding, fixed, "SHA-256 is still too fast for passwords. Use a password hash such as "
                        "argon2, scrypt or bcrypt, and plan how to migrate stored hashes.", auto=False)
    return _suggest(finding, fixed, "Use SHA-256, which has no known collisions. Hashes stored earlier will not "
                    "match the new ones.")


def _fix_pickle(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    fixed = re.sub(r"\b_?pickle\s*\.\s*(loads?)\b", r"json.\1", snippet)
    return _suggest(finding, fixed, "Unpickling untrusted data runs code from it. JSON only carries data. "
                    "Whatever writes this data must switch to JSON too.", auto=False, needs="import json")


def _fix_eval(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    if not (finding.file_path or "").endswith(".py"):
        return _suggest(finding, "JSON.parse(input)", "Parse the data instead of running it as code.", auto=False)
    return _suggest(finding, re.sub(r"\beval\s*\(", "ast.literal_eval(", snippet),
                    "ast.literal_eval() only accepts Python literals, so it cannot run code. Expressions such as "
                    "\"1 + 1\" will stop working.", auto=False, needs="import ast")


def _fix_debug(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    fixed = re.sub(r"\b(debug\s*=\s*)True\b", r'\1os.environ.get("DEBUG", "").lower() == "true"', snippet,
                   flags=re.I)
    return _suggest(finding, fixed, "Debug mode shows source code and can run commands from the browser. "
                    "Keep it off unless the environment turns it on.", needs="import os")


def _fix_yaml(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    fixed = re.sub(r"\byaml\.\s*load(_all)?\s*\(", r"yaml.safe_load\1(", snippet)
    fixed = re.sub(r",\s*(?:Loader\s*=\s*)?yaml\.\w*Loader\b", "", fixed)
    return _suggest(finding, fixed, "yaml.safe_load() builds plain data only, never arbitrary objects.")


def _fix_innerhtml(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    is_text = "<" not in snippet and re.search(r"\.innerHTML\s*=[^=]", snippet) is not None
    return _suggest(finding, re.sub(r"\.innerHTML\b", ".textContent", snippet),
                    "textContent shows the value as text, so markup in it cannot run. If you need HTML, "
                    "sanitize it with DOMPurify first.", auto=is_text)


def _fix_tls(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    return _suggest(finding, re.sub(r"(InsecureSkipVerify\s*:\s*)true", r"\1false", snippet),
                    "Check certificates again, so nobody can intercept the connection.")


def _fix_cors(finding: Finding, snippet: str, _content: str) -> FixSuggestion:
    return _suggest(finding, re.sub(r"""(["'])\*\1""", r"\1https://app.example.com\1", snippet),
                    "List the origins you trust. Replace the example address with your own.", auto=False)


def _fix_dependency(finding: Finding) -> FixSuggestion | None:
    if not finding.fixed_version or not finding.package_version:
        return None
    why = f"Upgrade {finding.package_name} from {finding.package_version} to {finding.fixed_version}."
    line = finding.code_snippet or ""
    if line.count(finding.package_version) == 1 and not (finding.file_path or "").endswith("go.mod"):
        return _suggest(finding, line.replace(finding.package_version, finding.fixed_version),
                        f"{why} Read the release notes: a major version may change behaviour.")
    return _suggest(finding, f"{finding.package_name} {finding.fixed_version}",
                    f"{why} Use your package manager, so the lockfile stays correct.",
                    original=line or f"{finding.package_name} {finding.package_version}", auto=False)


Fixer = Callable[[Finding, str, str], FixSuggestion]
_FIXERS: tuple[tuple[re.Pattern[str], str, Fixer], ...] = tuple(
    (re.compile(code, re.I), cwe, fixer) for code, cwe, fixer in (
        (r"\byaml\.\s*load", "CWE-502", _fix_yaml),
        (r"\b_?pickle\s*\.", "CWE-502", _fix_pickle),
        (r"hashlib\.\s*(?:md5|sha1)|createHash|MessageDigest|\b(?:md5|sha1)\.", "CWE-32[678]", _fix_weak_hash),
        (r"\beval\s*\(", "CWE-9[45]", _fix_eval),
        (r"debug\s*=\s*True", "CWE-489", _fix_debug),
        (r"\.innerHTML", "CWE-79", _fix_innerhtml),
        (r"InsecureSkipVerify", "CWE-295", _fix_tls),
        (r"""["']\*["']""", "CWE-942", _fix_cors),
    )
)


def generate_fix(finding: Finding, file_content: str | None = None) -> Optional[FixSuggestion]:
    """Suggest a fix, or return None when Zerra has nothing useful to offer.

    Pass ``file_content`` for better results: it shows which database driver is
    used and where a query runs.
    """
    if finding.fix_suggestion is not None and file_content is None:
        return finding.fix_suggestion
    if not finding.file_path:
        return None
    if finding.vulnerability_type == VulnerabilityType.SCA:
        return _fix_dependency(finding)
    snippet = finding.code_snippet
    if not snippet or finding.vulnerability_type == VulnerabilityType.SECRET:
        return None

    cwe = finding.cwe_id or ""
    content = file_content or ""
    if finding.file_path.endswith(".py"):
        if cwe == "CWE-89":
            return _fix_sql(finding, snippet, content)
        if cwe in ("CWE-77", "CWE-78"):
            return _fix_command(finding, snippet, content)
    for code, expected, fixer in _FIXERS:
        if code.search(snippet) and re.fullmatch(expected, cwe):
            return fixer(finding, snippet, content)
    return None


def generate_pr_body(findings: list[Finding]) -> str:
    """Write the description of a pull request opened through the GitHub API."""
    rows = "\n".join(
        f"| {f.severity.value} | {f.title} | {f.cwe_id or '-'} | `{f.file_path}` |" for f in findings
    )
    changes = "\n\n".join(
        f"**{f.title}** in `{f.file_path}`\n\n{f.fix_suggestion.explanation}" for f in findings if f.fix_suggestion
    )
    return (
        "## Zerra security fix\n\n"
        "| Severity | Finding | CWE | File |\n|---|---|---|---|\n"
        f"{rows}\n\n### What changed\n\n{changes}\n\n"
        "### Verification\n\nThis change was made through the GitHub API, so no tests were run. "
        "Check that your CI passes before merging.\n\n"
        "---\nOpened by [Zerra](https://github.com/sjsreehari/zerra)."
    )
