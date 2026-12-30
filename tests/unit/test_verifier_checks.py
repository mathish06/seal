# SPDX-License-Identifier: AGPL-3.0-or-later
"""One test for each refusal of the standalone verifier: remove the check, the test fails."""

import io
import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from verifier_tools import Verifier, as_document, signed_proof

import sealverify.signature
from seal.core.codec import encode_proof, encode_public_key
from seal.signers.slh_dsa import SlhDsaSigner
from sealverify import cli, report
from sealverify.errors import InvalidProofError, SetupError
from sealverify.files import read_bounded
from sealverify.merkle import leaf_hash, verify_inclusion

CONTENT = b"hello world"
VERIFIER = Path(__file__).parents[2] / "verifier"


@pytest.fixture(scope="module")
def signer() -> SlhDsaSigner:
    return SlhDsaSigner.generate()


@pytest.fixture(scope="module")
def signed(signer: SlhDsaSigner) -> dict[str, Any]:
    return as_document(signed_proof(CONTENT, signer, index=0, size=2))


@pytest.fixture
def key(signer: SlhDsaSigner) -> bytes:
    return encode_public_key(signer.public_key)


@pytest.fixture
def verifier(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Verifier:
    return Verifier(tmp_path, capsys)


def refused(verifier: Verifier, raw: bytes, key: bytes | None, reason: str) -> None:
    verdict = verifier.check(CONTENT, raw, key, "--allow-unsigned")

    assert (verdict.code, verdict.out) == (2, "")
    assert reason in verdict.err


def test_an_anchored_proof_is_refused(
    verifier: Verifier, signed: dict[str, Any], key: bytes
) -> None:
    forged = signed | {"anchors": [{"type": "rfc3161", "tsa": "freetsa.org", "token": "AAAA"}]}

    refused(verifier, json.dumps(forged).encode(), key, "anchors")


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"log_id": "0" * 64}, "log_id does not match"),
        ({"alg": "ed25519"}, "unknown signature algorithm"),
        ({"extra": 1}, "unknown field"),
        ({"format": "seal-proof"}, "format is not seal-public-key"),
        ({"version": 2}, "not supported"),
    ],
)
def test_a_wrong_public_key_file_is_refused(
    verifier: Verifier,
    signed: dict[str, Any],
    key: bytes,
    change: dict[str, Any],
    reason: str,
) -> None:
    wrong = json.dumps(json.loads(key) | change).encode()

    refused(verifier, json.dumps(signed).encode(), wrong, reason)


def test_a_huge_public_key_file_is_refused(
    verifier: Verifier, signed: dict[str, Any], key: bytes
) -> None:
    refused(verifier, json.dumps(signed).encode(), key + b" " * 4096, "too large")


def unsigned(signed: dict[str, Any]) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(json.dumps(signed))
    del document["log"]["log_id"]
    del document["log"]["tree_head"]["signature"]
    return document


def test_an_unsigned_tree_of_two_entries_is_refused(
    verifier: Verifier, signed: dict[str, Any]
) -> None:
    """leaf_index is 0 and the path holds: only the size of the tree is left to refuse."""
    refused(verifier, json.dumps(unsigned(signed)).encode(), None, "larger log")


def test_an_unsigned_proof_past_the_first_entry_is_refused(
    verifier: Verifier, signed: dict[str, Any]
) -> None:
    document = unsigned(signed)
    document["log"]["leaf_index"] = 1
    document["log"]["tree_head"]["tree_size"] = 1

    refused(verifier, json.dumps(document).encode(), None, "larger log")


@pytest.mark.parametrize("removed", ["log_id", "signature"])
def test_log_id_and_signature_go_together(
    verifier: Verifier, signed: dict[str, Any], removed: str
) -> None:
    document = json.loads(json.dumps(signed))
    target = document["log"] if removed == "log_id" else document["log"]["tree_head"]
    del target[removed]

    refused(verifier, json.dumps(document).encode(), None, "go together")


def test_a_path_of_65_elements_is_refused(
    verifier: Verifier, signed: dict[str, Any], key: bytes
) -> None:
    document = json.loads(json.dumps(signed))
    document["log"]["inclusion_path"] = ["0" * 64] * 65

    refused(verifier, json.dumps(document).encode(), key, "64 at most")


def test_a_proof_over_256_kib_is_refused(
    verifier: Verifier, signed: dict[str, Any], key: bytes
) -> None:
    refused(verifier, json.dumps(signed).encode() + b" " * 256 * 1024, key, "too large")


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_constants_that_are_not_json_are_refused(verifier: Verifier, constant: str) -> None:
    refused(verifier, f'{{"x": {constant}}}'.encode(), None, "not valid JSON")


def test_only_the_limit_and_one_byte_are_read(tmp_path: Path) -> None:
    (tmp_path / "big").write_bytes(b"x" * 100)

    assert read_bounded(tmp_path / "big", 10) == b"x" * 11


@pytest.mark.parametrize(("index", "size"), [(1, 1), (-1, 1), (0, 0)])
def test_an_index_outside_the_tree_is_refused(index: int, size: int) -> None:
    leaf = leaf_hash(b"data")

    with pytest.raises(InvalidProofError, match="outside the tree"):
        verify_inclusion(leaf, index, size, [], leaf)


@pytest.mark.parametrize("name", ["-h", "-host.pdf", "--help"])
def test_a_file_name_that_looks_like_help_never_exits_0(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.main([name])

    assert stopped.value.code == 2
    assert "VALID" not in capsys.readouterr().out


@pytest.fixture
def fresh_liboqs() -> Iterator[None]:
    """The module is cached once loaded: a test of the loading must start from nothing."""
    sealverify.signature._oqs.cache_clear()
    yield
    sealverify.signature._oqs.cache_clear()


@pytest.mark.usefixtures("fresh_liboqs")
def test_another_version_of_liboqs_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sealverify.signature, "_LIBOQS_VERSION", "0.0.0")

    with pytest.raises(SetupError):
        sealverify.signature._oqs()


@pytest.mark.usefixtures("fresh_liboqs", "no_oqs_import")
def test_without_the_library_oqs_is_never_imported(monkeypatch: pytest.MonkeyPatch) -> None:
    """Importing it would download and build liboqs."""
    monkeypatch.setattr(sealverify.signature, "_candidates", list)

    with pytest.raises(SetupError):
        sealverify.signature._oqs()


@pytest.mark.usefixtures("fresh_liboqs")
def test_an_import_that_exits_is_no_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    class Exiting:
        def find_spec(self, name: str, *_: object) -> None:
            if name == "oqs":
                raise SystemExit(1)

    monkeypatch.delitem(sys.modules, "oqs", raising=False)
    monkeypatch.setattr(sys, "meta_path", [Exiting(), *sys.meta_path])

    with pytest.raises(SetupError):
        sealverify.signature._oqs()


@pytest.mark.usefixtures("fresh_liboqs", "no_oqs_import")
@pytest.mark.parametrize("value", ["", "relative/path", "."])
def test_the_library_is_never_taken_from_the_current_folder(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("OQS_INSTALL_PATH", value)

    with pytest.raises(SetupError, match="OQS_INSTALL_PATH"):
        sealverify.signature._oqs()


@pytest.mark.parametrize(("system", "suffix"), [("Linux", ".so"), ("Darwin", ".dylib")])
def test_only_the_file_liboqs_python_would_load_counts(
    monkeypatch: pytest.MonkeyPatch, system: str, suffix: str
) -> None:
    """Were another file enough, oqs would be imported, find nothing and build liboqs."""
    monkeypatch.setattr(sealverify.signature.platform, "system", lambda: system)
    monkeypatch.setattr(sealverify.signature.ctypes.util, "find_library", lambda _: None)

    assert {Path(path).suffix for path in sealverify.signature._candidates()} == {suffix}


@pytest.mark.usefixtures("fresh_liboqs", "no_oqs_import")
def test_windows_is_refused_before_any_import(monkeypatch: pytest.MonkeyPatch) -> None:
    """liboqs-python looks for other files there: a pre-check of ours would mislead."""
    monkeypatch.setattr(sealverify.signature.platform, "system", lambda: "Windows")

    with pytest.raises(SetupError, match="Windows"):
        sealverify.signature._oqs()


@pytest.mark.usefixtures("fresh_liboqs", "no_oqs_import")
def test_on_macos_a_library_of_the_current_folder_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """There, find_library looks for the bare file name in the current folder first."""
    monkeypatch.delenv("OQS_INSTALL_PATH", raising=False)
    monkeypatch.setattr(sealverify.signature.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(sealverify.signature.ctypes.util, "find_library", lambda _: "liboqs.dylib")

    with pytest.raises(SetupError, match="current folder"):
        sealverify.signature._oqs()


def test_a_signed_proof_keeps_the_verdict_first_on_standard_output(
    tmp_path: Path, signed: dict[str, Any], key: bytes
) -> None:
    """liboqs-python prints a line when imported: it must not reach the output."""
    (tmp_path / "document").write_bytes(CONTENT)
    (tmp_path / "document.seal.json").write_bytes(json.dumps(signed).encode())
    (tmp_path / "log.pub").write_bytes(key)

    run = run_script(tmp_path, str(tmp_path / "document"), "--key", str(tmp_path / "log.pub"))

    assert (run.returncode, run.stderr) == (0, b"")
    assert run.stdout.startswith(b"VALID")


def run_script(
    directory: Path,
    *arguments: str,
    **options: Any,  # noqa: ANN401
) -> "subprocess.CompletedProcess[bytes]":
    command = [sys.executable, str(VERIFIER / "verify.py"), *arguments]
    options.setdefault("capture_output", True)
    return subprocess.run(command, cwd=directory, check=False, **options)  # noqa: S603


def test_a_missing_dependency_is_no_verdict(tmp_path: Path) -> None:
    """Python exits 1 on a failed import, which here would mean "altered"."""
    broken = (
        "import sys, runpy; sys.modules['rfc8785'] = None; "
        f"sys.path.insert(0, {str(VERIFIER)!r}); "
        f"runpy.run_path({str(VERIFIER / 'verify.py')!r}, run_name='__main__')"
    )
    command = [sys.executable, "-c", broken]

    run = subprocess.run(command, capture_output=True, check=False, cwd=tmp_path)  # noqa: S603

    assert run.returncode == 2
    assert b"no verdict" in run.stderr


@pytest.mark.parametrize("descriptor", ["closed pipe", "no descriptor"])
def test_a_verdict_that_cannot_be_written_is_no_verdict(
    tmp_path: Path,
    proof: Any,  # noqa: ANN401
    descriptor: str,
) -> None:
    (tmp_path / "document").write_bytes(CONTENT)
    (tmp_path / "document.seal.json").write_bytes(encode_proof(proof))
    arguments = [sys.executable, str(VERIFIER / "verify.py"), "document", "--allow-unsigned"]
    if descriptor == "no descriptor":
        arguments = ["/bin/sh", "-c", '"$@" >&-', "sh", *arguments]
    process = subprocess.Popen(  # noqa: S603
        arguments, cwd=tmp_path, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    assert process.stdout is not None
    process.stdout.close()  # before the verdict is written
    _, errors = process.communicate()

    assert process.returncode == 2, errors


def test_a_character_the_terminal_cannot_encode_keeps_the_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii")

    assert cli._write(stream, ["filename é"])
    assert raw.getvalue() == b"filename \\xe9\n"


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("a \u034fb", "a \\u034fb"),
        ("a \u034f \ufe0f", "a \\u034f \\ufe0f"),
        ("\u0301a", "\\u0301a"),
        ("e\u0301t\u00e9", "e\u0301t\u00e9"),
    ],
)
def test_marks_that_follow_a_blank_are_made_visible(name: str, shown: str) -> None:
    assert report._quoted(name) == shown
