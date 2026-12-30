# SPDX-License-Identifier: AGPL-3.0-or-later
"""The standalone verifier never imports seal, never leaks, and never fails as "altered"."""

import ast
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from verifier_tools import SALT, Verifier

import sealverify.cli
from seal.core.codec import encode_proof

CONTENT = b"hello world"
VERIFIER = Path(__file__).parents[2] / "verifier"
SOURCES = sorted(VERIFIER.glob("**/*.py"))


@pytest.fixture
def verifier(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Verifier:
    return Verifier(tmp_path, capsys)


@pytest.mark.parametrize("path", SOURCES, ids=lambda path: path.name)
def test_no_source_imports_seal(path: Path) -> None:
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else []
        if isinstance(node, ast.ImportFrom):
            names.append(node.module or "")
        assert all(name.split(".")[0] != "seal" for name in names), names


@pytest.mark.parametrize("path", SOURCES, ids=lambda path: path.name)
def test_every_source_is_apache_licensed(path: Path) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    first = next(line for line in lines if not line.startswith("#!"))

    assert first == "# SPDX-License-Identifier: Apache-2.0"


def test_it_verifies_a_proof_while_seal_cannot_be_imported(
    tmp_path: Path,
    proof: Any,  # noqa: ANN401
) -> None:
    (tmp_path / "document").write_bytes(CONTENT)
    (tmp_path / "document.seal.json").write_bytes(encode_proof(proof))
    blocked = (
        "import sys, runpy; sys.modules['seal'] = None; "
        f"sys.path.insert(0, {str(VERIFIER)!r}); "
        f"sys.argv = ['verify.py', {str(tmp_path / 'document')!r}, '--allow-unsigned']; "
        f"runpy.run_path({str(VERIFIER / 'verify.py')!r}, run_name='__main__')"
    )

    command = [sys.executable, "-c", blocked]

    run = subprocess.run(command, capture_output=True, text=True, check=False)  # noqa: S603

    assert (run.returncode, run.stderr) == (0, "")
    assert run.stdout.startswith("VALID")


def test_the_salt_is_never_printed(verifier: Verifier, proof: Any) -> None:  # noqa: ANN401
    broken = encode_proof(proof)[:-1]
    for raw in (encode_proof(proof), broken):
        verdict = verifier.check(CONTENT, raw, None, "--allow-unsigned")
        assert SALT.hex() not in verdict.out + verdict.err


def test_an_unexpected_failure_is_no_verdict(
    verifier: Verifier,
    monkeypatch: pytest.MonkeyPatch,
    proof: Any,  # noqa: ANN401
) -> None:
    """Python exits 1 on an uncaught exception, which here would mean "altered"."""

    def broken(*_: object) -> None:
        raise ZeroDivisionError(SALT.hex())

    monkeypatch.setattr(sealverify.cli, "parse_proof", broken)

    verdict = verifier.check(CONTENT, encode_proof(proof), None, "--allow-unsigned")

    assert verdict.code == 2
    assert "internal error" in verdict.err
    assert SALT.hex() not in verdict.err


def test_a_missing_file_is_no_verdict(verifier: Verifier, tmp_path: Path) -> None:
    verdict = verifier.run(str(tmp_path / "absent"))

    assert verdict.code == 2
    assert verdict.out == ""


def test_a_hostile_filename_cannot_forge_a_line_of_the_report(
    verifier: Verifier,
    proof: Any,  # noqa: ANN401
) -> None:
    name = 'x"\n\x1b[2JVALID    \u2800y'
    raw = encode_proof(proof).replace(
        b'"piece-12.pdf"', b'"x\\"\\n\\u001b[2JVALID    \xe2\xa0\x80y"'
    )

    verdict = verifier.check(CONTENT, raw, None, "--allow-unsigned")

    assert verdict.code == 0, name
    assert '"x\\"\\n\\x1b[2JVALID\\x20\\x20\\x20\\x20\\u2800y"' in verdict.out
    assert "\x1b" not in verdict.out
