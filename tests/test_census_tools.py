"""The census tools: the canonical value form, the cross-language join and the diff rules.

scripts/census/census.py and cmd/census write a census of every reading both languages make
of the tree; census_join.py holds the two languages to one reading and census_diff.py holds a
reader change to its acceptance rules. These tests hold the tools to small censuses written
here, so a tool that stops seeing a difference fails here before it passes a proof.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packaging"))
sys.path.insert(0, str(REPO / "scripts" / "census"))
import census_diff  # noqa: E402
import census_join  # noqa: E402
from agent_evidence_vectors import strictjson  # noqa: E402


@pytest.mark.parametrize(
    ("text", "form"),
    [
        (b"null", "n"),
        (b"true", "t"),
        (b"false", "f"),
        (b'"ab"', "s:6162"),
        (b'"\\u00e9"', "s:c3a9"),
        (b"-0", "i:0"),
        (b"9007199254740993", "i:9007199254740993"),
        (b"1.0", "d:3ff0000000000000"),
        (b"-0.0", "d:8000000000000000"),
        (b"1e2", "d:4059000000000000"),
        (b"[1,1.0]", "[i:1,d:3ff0000000000000]"),
        (b'{"b":1,"a":[]}', "{s:61=[],s:62=i:1}"),
        (b'{"\\u00e9":1,"z":2}', "{s:7a=i:2,s:c3a9=i:1}"),
    ],
)
def test_canonical_form(text: bytes, form: str) -> None:
    assert strictjson.canonical(strictjson.loads(text)) == form


def test_canonical_refuses_a_value_json_never_yields() -> None:
    with pytest.raises(TypeError):
        strictjson.canonical(object())


def _census(tmp_path: Path, name: str, lines: list[str]) -> Path:
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


AGREE = [
    "PYTHON 3.11",
    "PARSE a.json OK",
    "PYVALUE a.json abc",
    "PARSE b.json ERR",
    "GOPARSE a.json OK",
    "GOVALUE a.json abc",
    "GOPARSE b.json ERR",
    "READER verificationfee m1 accepted/verification_fee_holds",
    "GOREADER corpora/x m1 accept ok",
    "PAYLOAD verifier/C0 accepted/verification_fee_holds",
    "GOPAYLOAD verifier/C0 accepted/verification_fee_holds",
    "NETWORK s:6261 x402 eip155:8453",
    "GONETWORK s:6261 x402 eip155:8453",
]


def test_join_agrees_on_one_reading(tmp_path: Path) -> None:
    assert census_join.join(_census(tmp_path, "c.txt", AGREE)) == []
    assert census_join.main([str(tmp_path / "c.txt")]) == 0


@pytest.mark.parametrize(
    "line",
    [
        "GOVALUE a.json abd",
        "GOPARSE b.json OK",
        "GOPAYLOAD verifier/C0 rejected/record_malformed",
        "GONETWORK s:6261 x402 None",
    ],
)
def test_join_names_every_disagreement(tmp_path: Path, line: str) -> None:
    kind, key = line.split(" ")[0], line.split(" ")[1]
    lines = [entry for entry in AGREE if not entry.startswith(f"{kind} {key} ")] + [line]
    red = census_join.join(_census(tmp_path, "c.txt", lines))
    assert len(red) == 1 and key in red[0]
    assert census_join.main([str(tmp_path / "c.txt")]) == 1


def test_join_reads_a_value_only_where_both_admit(tmp_path: Path) -> None:
    lines = [*AGREE, "PYVALUE only-python.json abc"]
    assert census_join.join(_census(tmp_path, "c.txt", lines)) == []


def test_diff_rules_hold_for_new_lines_only(tmp_path: Path) -> None:
    base = _census(tmp_path, "base.txt", AGREE)
    after = _census(
        tmp_path,
        "after.txt",
        [
            *AGREE,
            "READER verificationfee m2 rejected/record_malformed",
            "NETWORK s:6261 evm eip155:8453",
            "GONETWORK s:6261 evm eip155:8453",
        ],
    )
    assert census_diff.rules(census_diff.load(base), census_diff.load(after)) == []
    assert census_diff.main([str(base), str(after), "--rules"]) == 0


@pytest.mark.parametrize(
    ("old", "new", "rule"),
    [
        ("PARSE b.json ERR", "PARSE b.json OK", "rule 1"),
        (
            "READER verificationfee m1 accepted/verification_fee_holds",
            "READER verificationfee m1 x/y",
            "rule 3",
        ),
        ("NETWORK s:6261 x402 eip155:8453", "NETWORK s:6261 x402 None", "rule 6"),
    ],
)
def test_diff_rules_refuse_a_changed_reading(tmp_path: Path, old: str, new: str, rule: str) -> None:
    base = _census(tmp_path, "base.txt", AGREE)
    after = _census(tmp_path, "after.txt", [new if entry == old else entry for entry in AGREE])
    red = census_diff.rules(census_diff.load(base), census_diff.load(after))
    assert any(line.startswith(rule) for line in red), red
    assert census_diff.main([str(base), str(after), "--rules"]) == 1


def test_diff_without_rules_only_lists(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = _census(tmp_path, "base.txt", AGREE)
    after = _census(tmp_path, "after.txt", [*AGREE[:-1], "GONETWORK s:6261 x402 None"])
    assert census_diff.main([str(base), str(after)]) == 0
    assert "GONETWORK s:6261 x402 : eip155:8453 -> None" in capsys.readouterr().out
    assert census_diff.main([str(base)]) == 2


def test_the_verifier_payloads_are_the_committed_bytes() -> None:
    directory = REPO / "scripts" / "census" / "verifier-payloads"
    sums = (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    assert len(sums) == 70
    named = set()
    for line in sums:
        digest, name = line.split("  ", 1)
        assert hashlib.sha256((directory / name).read_bytes()).hexdigest() == digest, name
        named.add(name)
    assert named == {path.name for path in directory.glob("*.json")}
