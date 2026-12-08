"""Constraint 6 / A29: discovery must be unable to authenticate.

An AST walk is used instead of a string grep so that comments, docstrings, and
differently formatted calls cannot hide a violation.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DISCOVERY = ROOT / "sorp" / "discovery"

#: Calls that would establish or use an authenticated session (Q2 guardrail).
BANNED_CALLS = {"login", "kerberosLogin", "sendCredential", "sendSMB"}


def _call_names(tree: ast.AST) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            found.append((getattr(node, "lineno", 0), node.func.attr))
    return found


def test_no_authenticated_call_in_discovery() -> None:
    offenders: list[str] = []
    for path in sorted(DISCOVERY.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for lineno, name in _call_names(tree):
            if name in BANNED_CALLS:
                offenders.append(f"{path.relative_to(ROOT)}:{lineno}:{name}()")
    assert offenders == [], f"authenticated calls found: {offenders}"


def test_signing_module_only_negotiates() -> None:
    tree = ast.parse((DISCOVERY / "signing.py").read_text(encoding="utf-8"))
    attributes = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert "negotiateSession" in attributes
    assert "getDialect" in attributes
    assert attributes & BANNED_CALLS == set()
