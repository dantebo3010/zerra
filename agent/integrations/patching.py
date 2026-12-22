"""Apply a fix suggestion to source text."""

from __future__ import annotations

import ast

from agent.scanner.models import FixSuggestion


class PatchError(ValueError):
    """The fix cannot be applied safely."""


def _add_python_import(content: str, statement: str) -> str:
    """Add an import after the module docstring and ``__future__`` imports."""
    lines = content.splitlines(keepends=True)
    if any(line.strip() == statement for line in lines):
        return content
    insert_at = 0
    try:
        body = ast.parse(content).body
    except SyntaxError as error:
        raise PatchError("The patched file is not valid Python") from error
    for index, node in enumerate(body):
        is_docstring = index == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        is_future = isinstance(node, ast.ImportFrom) and node.module == "__future__"
        if not (is_docstring or is_future):
            break
        insert_at = node.end_lineno or insert_at
    if insert_at == 0 and lines and lines[0].startswith("#!"):
        insert_at = 1
    lines.insert(insert_at, statement + "\n")
    return "".join(lines)


def apply_fix_to_text(content: str, fix: FixSuggestion) -> str:
    """Return ``content`` with the fix applied.

    The original snippet must occur exactly once. Anything else is refused, so
    a fix can never land on the wrong occurrence. Fixes are written with LF line
    endings, and a file that uses CRLF keeps them.
    """
    if "\r\n" in content:
        unix = content.replace("\r\n", "\n")
        if unix.replace("\n", "\r\n") != content:
            raise PatchError(f"{fix.file_path} mixes line endings")
        return apply_fix_to_text(unix, fix).replace("\n", "\r\n")
    if not fix.auto_applicable:
        raise PatchError("This fix needs manual review and cannot be applied automatically")
    if not fix.original_code:
        raise PatchError("The fix has no original code to replace")
    occurrences = content.count(fix.original_code)
    if occurrences == 0:
        raise PatchError(f"The vulnerable code was not found verbatim in {fix.file_path}")
    if occurrences > 1:
        raise PatchError(f"The vulnerable code appears {occurrences} times in {fix.file_path}")
    patched = content.replace(fix.original_code, fix.fixed_code, 1)
    if fix.requires_import and fix.file_path.endswith(".py"):
        patched = _add_python_import(patched, fix.requires_import)
    return patched
