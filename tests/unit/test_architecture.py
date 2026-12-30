# SPDX-License-Identifier: AGPL-3.0-or-later
"""The core stays pure: no I/O modules and no dependency on the rest of seal. Signers and
anchors depend on the core only: the log and the CLI receive them, never the reverse."""

import ast
from pathlib import Path

import pytest

import seal.anchors
import seal.api
import seal.core
import seal.signers

CORE_FILES = sorted(Path(seal.core.__file__).parent.glob("**/*.py"))
SIGNER_FILES = sorted(Path(seal.signers.__file__).parent.glob("**/*.py"))
ANCHOR_FILES = sorted(Path(seal.anchors.__file__).parent.glob("**/*.py"))
API_FILES = sorted(Path(seal.api.__file__).parent.glob("**/*.py"))
ALLOWED_IMPORTS = {
    "base64",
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


@pytest.mark.parametrize("path", SIGNER_FILES, ids=lambda path: path.name)
def test_signers_depend_on_the_core_only(path: Path) -> None:
    for module in imported_modules(ast.parse(path.read_text(encoding="utf-8"))):
        if module.split(".")[0] == "seal":
            assert module.startswith(("seal.core.", "seal.signers.")), module


@pytest.mark.parametrize("path", ANCHOR_FILES, ids=lambda path: path.name)
def test_anchors_depend_on_the_core_only(path: Path) -> None:
    for module in imported_modules(ast.parse(path.read_text(encoding="utf-8"))):
        if module.split(".")[0] == "seal":
            assert module.startswith(("seal.core.", "seal.anchors.")), module


@pytest.mark.parametrize("path", API_FILES, ids=lambda path: path.name)
def test_the_api_receives_its_signer(path: Path) -> None:
    """core and log only: signers are injected, and the server never touches anchors."""
    for module in imported_modules(ast.parse(path.read_text(encoding="utf-8"))):
        if module.split(".")[0] == "seal":
            assert module.startswith(("seal.core.", "seal.log.", "seal.api.")), module
