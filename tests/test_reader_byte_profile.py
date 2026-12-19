"""The Python rail of corpusreaders/testdata/reader-byte-probes.json.

The parser profile (``strictjson.loads_profiled``) accepts or refuses each document of the
table, and the owner-checks and identity-binding reference readers give each probe the
outcome the table states, through their functions and through their command lines.
corpusreaders/byteprofile_test.go holds the Go readers to the same table, so the two rails
cannot part on these bytes.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packaging"))

import run_vectors  # noqa: E402, F401  (the identity-binding reader borrows its Ed25519)
from agent_evidence_vectors import (  # noqa: E402
    ed25519key,
    identitybinding,
    regularfile,
    strictjson,
)

TABLE = json.loads((REPO / "corpusreaders" / "testdata" / "reader-byte-probes.json")
                   .read_text(encoding="utf-8"))
CORPUS = {"owner-checks/v1": "vectors-owner-checks",
          "agent-did-identity-binding/v1": "vectors-identity-binding"}


def _owner_checks() -> ModuleType:
    path = REPO / "corpora" / "vectors-owner-checks" / "check_vectors.py"
    spec = importlib.util.spec_from_file_location("owner_checks_byte_profile", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


OWNER = _owner_checks()


def segments(parts: list[Any]) -> bytes:
    """The bytes a list of table segments names."""
    out = bytearray()
    for part in parts:
        if isinstance(part, str):
            out += part.encode("utf-8")
        elif "hex" in part:
            out += bytes.fromhex(part["hex"])
        elif "repeat" in part:
            out += (part["repeat"] * part["times"]).encode("utf-8")
        elif "nest" in part:
            out += b"[" * part["nest"] + b"]" * part["nest"]
        else:
            raise AssertionError(f"segment {part!r} names no kind")
    return bytes(out)


def _payload_member(body: bytes, new: bytes) -> bytes:
    key = b'"payload": "'
    start = body.index(key) + len(key)
    end = body.index(b'"', start)
    payload = base64.b64decode(body[start:end], validate=True)
    at = payload.index(b"{") + 1
    edited = payload[:at] + new + b"," + payload[at:]
    return body[:start] + base64.b64encode(edited) + body[end:]


def apply(probe: dict[str, Any], work: Path) -> Path:
    """Copy the probe's base case into ``work`` and apply its edits; return case.json."""
    src = REPO / "corpora" / CORPUS[probe["suite"]] / "cases" / probe["base"]
    shutil.copytree(src, work, dirs_exist_ok=True)
    for edit in probe["edits"]:
        op = edit["op"]
        path = work / edit.get("file", "case.json")
        if op == "replace":
            body, old = path.read_bytes(), edit["old"].encode("utf-8")
            assert old in body, f"{probe['name']}: {edit['old']!r} is not in {edit['file']}"
            path.write_bytes(body.replace(old, segments(edit["new"]), 1))
        elif op == "prepend":
            path.write_bytes(segments(edit["new"]) + path.read_bytes())
        elif op == "append":
            path.write_bytes(path.read_bytes() + segments(edit["new"]))
        elif op == "member":
            body = path.read_bytes()
            at = body.index(b"{") + 1
            path.write_bytes(body[:at] + segments(edit["new"]) + b"," + body[at:])
        elif op == "utf16le":
            text = path.read_bytes().decode("utf-8")
            path.write_bytes((b"\xff\xfe" if edit["bom"] else b"") + text.encode("utf-16-le"))
        elif op == "payload-member":
            path.write_bytes(_payload_member(path.read_bytes(), segments(edit["new"])))
        elif op == "repin":
            old = hashlib.sha256((src / "owner-block.json").read_bytes()).hexdigest()
            new = hashlib.sha256((work / "owner-block.json").read_bytes()).hexdigest()
            case = work / "case.json"
            case.write_bytes(case.read_bytes().replace(old.encode(), new.encode(), 1))
        else:
            raise AssertionError(f"{probe['name']}: unknown op {op!r}")
    return work / "case.json"


def outcome(suite: str, case: Path) -> str:
    """The Python reader's decision/reason for one probe, or ``invalid``."""
    try:
        if suite == "owner-checks/v1":
            answer = OWNER.judge(case)
        else:
            answer = identitybinding.report(case)
    except identitybinding.InvalidCase:
        return "invalid"
    return f"{answer['decision']}/{answer['reason']}"


def cli(suite: str, case: Path) -> tuple[int, str]:
    """The reader's command line on one case: its exit code and stdout."""
    main = OWNER.main if suite == "owner-checks/v1" else identitybinding.main
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main([str(case), "--json"])
    return code, stdout.getvalue()


def test_the_table_states_the_profile_the_parser_holds() -> None:
    assert TABLE["profile"] == {"maxDepth": strictjson.MAX_NESTING_DEPTH,
                                "maxIntegerDigits": strictjson.MAX_INTEGER_DIGITS}


@pytest.mark.parametrize("doc", TABLE["documents"], ids=lambda d: d["name"])
def test_the_profile_accepts_what_the_table_states(doc: dict[str, Any]) -> None:
    data = segments(doc["bytes"])
    if doc["accept"]:
        strictjson.loads_profiled(data)
    else:
        with pytest.raises(strictjson.NotStrictJson):
            strictjson.loads_profiled(data)


@pytest.mark.parametrize("probe", TABLE["probes"], ids=lambda p: p["name"])
def test_each_probe_has_the_outcome_the_table_states(
        probe: dict[str, Any], tmp_path: Path) -> None:
    assert outcome(probe["suite"], apply(probe, tmp_path / "case")) == probe["expect"]


@pytest.mark.parametrize("probe", TABLE["probes"], ids=lambda p: p["name"])
def test_each_probe_exits_with_the_code_of_its_outcome(
        probe: dict[str, Any], tmp_path: Path) -> None:
    """Ruling 1: one exit code per verdict. A decision prints its JSON and exits with its
    code; input with no decision exits 2 and prints nothing, never 1."""
    code, stdout = cli(probe["suite"], apply(probe, tmp_path / "case"))
    if probe["expect"] == "invalid":
        assert (code, stdout) == (2, "")
    else:
        decision = json.loads(stdout)["decision"]
        assert f"{decision}/{json.loads(stdout)['reason']}" == probe["expect"]
        assert code == {"supported": 0, "verified": 0, "contradicted": 1, "rejected": 1,
                        "not_established": 2}[decision]


@pytest.mark.parametrize("suite", sorted(CORPUS))
def test_an_unexpected_error_exits_two_with_no_decision(
        suite: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A reader fault is no decision: exit 2 with nothing on stdout, never the code of a
    refutation."""
    def broken(*_: object, **__: object) -> dict[str, Any]:
        raise RecursionError("a fault the reader did not foresee")

    if suite == "owner-checks/v1":
        monkeypatch.setattr(OWNER, "judge", broken)
    else:
        monkeypatch.setattr(identitybinding, "report", broken)
    base = "all-in-force" if suite == "owner-checks/v1" else "web-verified"
    case = apply({"name": "unchanged", "suite": suite, "base": base, "edits": []},
                 tmp_path / "case")
    assert cli(suite, case) == (2, "")


EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _cap_memory() -> None:
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))


def test_every_section_of_the_table_holds_rows() -> None:
    """A section that is missing or empty would hold the readers to nothing."""
    for section in ("documents", "probes", "instants", "ed25519Keys", "jwkKeys"):
        assert TABLE[section], section
    assert TABLE["instantPattern"]


def test_the_instant_pattern_is_the_one_the_table_states() -> None:
    """One string on both rails: the Go test asserts ibInstant compiles it too."""
    assert identitybinding.INSTANT_PATTERN == TABLE["instantPattern"]
    assert identitybinding._INSTANT.pattern == TABLE["instantPattern"]


@pytest.mark.parametrize("row", TABLE["instants"], ids=lambda r: repr(r["text"]))
def test_each_instant_parses_as_the_table_states(row: dict[str, Any]) -> None:
    if not row["accept"]:
        with pytest.raises(identitybinding.InvalidCase):
            identitybinding.instant(row["text"], "instant")
        return
    parsed = identitybinding.instant(row["text"], "instant")
    assert (parsed - EPOCH) // timedelta(microseconds=1) == row["utcMicros"]


@pytest.mark.parametrize("row", TABLE["ed25519Keys"], ids=lambda r: r["name"])
def test_each_key_is_accepted_as_the_table_states(row: dict[str, Any]) -> None:
    assert ed25519key.acceptable(bytes.fromhex(row["hex"])) is row["accept"]


@pytest.mark.parametrize("row", TABLE["jwkKeys"], ids=lambda r: r["name"])
def test_each_jwk_names_a_key_as_the_table_states(row: dict[str, Any]) -> None:
    """A JWK x is a JSON string: any other value names no key, on both rails."""
    assert (identitybinding.public_key(row["method"]) is not None) is row["accept"]


@pytest.mark.parametrize("kid", [1, 1.5, True, ["a"], {"a": 1}])
def test_a_receipt_key_set_kid_that_is_not_a_string_is_refused(
        kid: object, tmp_path: Path) -> None:
    """The key-set reader never turns a kid into text, as the Go reader refuses it."""
    from agent_evidence_vectors import receiptsignature
    body = json.dumps({"keys": [{"kid": kid, "x": "AA"}]}).encode()
    (tmp_path / "keys.json").write_bytes(body)
    corpus = receiptsignature._Corpus(str(tmp_path), {})
    keys = corpus._load_keys(
        {"file": "keys.json", "sha256": hashlib.sha256(body).hexdigest()}, "windowed")
    assert keys == {}
    assert any("does not parse" in f for f in corpus.findings), corpus.findings


def test_a_regular_file_and_a_link_to_one_are_read(tmp_path: Path) -> None:
    (tmp_path / "regular").write_bytes(b"{}\n")
    os.symlink("regular", tmp_path / "link")
    assert regularfile.read_regular(tmp_path / "regular") == b"{}\n"
    assert regularfile.read_regular(tmp_path / "link") == b"{}\n"


@pytest.mark.parametrize("shape", ["directory", "devnull", "devzero", "fifo"])
def test_anything_but_a_regular_file_is_refused_without_blocking(
        shape: str, tmp_path: Path) -> None:
    """Run in a child with a deadline, so a regression fails here instead of hanging the
    suite (a FIFO) or exhausting its memory (/dev/zero)."""
    target = tmp_path / shape
    if shape == "directory":
        target.mkdir()
    elif shape == "fifo":
        os.mkfifo(target)
    else:
        os.symlink("/dev/null" if shape == "devnull" else "/dev/zero", target)
    code = ("import sys\n"
            f"sys.path.insert(0, {str(REPO / 'packaging')!r})\n"
            "from agent_evidence_vectors import regularfile\n"
            "try:\n"
            "    regularfile.read_regular(sys.argv[1])\n"
            "except regularfile.NotRegularFile:\n"
            "    print('refused')\n")
    result = subprocess.run([sys.executable, "-I", "-c", code, str(target)],
                            capture_output=True, text=True, timeout=20, check=False,
                            preexec_fn=_cap_memory)
    assert result.stdout.strip() == "refused", result.stderr


def test_a_missing_file_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        regularfile.read_regular(tmp_path / "absent")
