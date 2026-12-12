# SPDX-License-Identifier: AGPL-3.0-or-later
"""The core stays pure: no I/O modules and no dependency on the rest of seal."""

import ast
from pathlib import Path

import pytest

import seal.core

CORE_FILES = sorted(Path(seal.core.__file__).parent.glob("**/*.py"))
ALLOWED_IMPORTS = {
    "blake3",
    "collections",
    "dataclasses",
    "datetime",
    "hashlib",
    "hmac",
    "json",
    "re",
    "rfc8785",
    "secrets",
    "typing",
}


def imported_modules(tree: ast.AST) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0, "core uses absolute imports only"
            modules.add(node.module or "")
    return modules


@pytest.mark.parametrize("path", CORE_FILES, ids=lambda path: path.name)
def test_core_imports_only_pure_modules(path: Path) -> None:
    for module in imported_modules(ast.parse(path.read_text(encoding="utf-8"))):
        assert module.startswith("seal.core.") or module.split(".")[0] in ALLOWED_IMPORTS, module


@pytest.mark.parametrize("path", CORE_FILES, ids=lambda path: path.name)
def test_core_never_opens_files_or_prints(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert names.isdisjoint({"open", "print", "input", "eval", "exec", "__import__"})
