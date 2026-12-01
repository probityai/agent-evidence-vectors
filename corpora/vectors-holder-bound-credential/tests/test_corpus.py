"""The corpus regenerates, forces every check in order, and refuses a verifier that accepts a
proof a stranger could have made."""

from __future__ import annotations

import ast
import importlib.util
import json
import shutil
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("holder_bound_corpus", ROOT / "check_vectors.py")
generator = _load("holder_bound_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import holderbound as reader  # noqa: E402

CHECKS = reader.CHECKS
REJECTED = {c[0]: c[3] for c in generator.cases() if c[2] == "reject"}
ACCEPTED = [c[0] for c in generator.cases() if c[2] == "accept"]


def _record(name: str) -> dict[str, Any]:
    record: dict[str, Any] = json.loads(
        (ROOT / "cases" / name / "record.json").read_text(encoding="utf-8")
    )
    return record


def test_regeneration_is_byte_identical(tmp_path: Path) -> None:
    generator.generate(tmp_path)
    committed = {
        p.relative_to(ROOT): p.read_bytes()
        for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
        if p.is_file()
    }
    regenerated = {
        p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
    }
    assert regenerated == committed


def _digest_module() -> ModuleType:
    return _load("holder_bound_digest_under_test", ROOT / "digest.py")


def test_the_digest_routine_is_the_one_the_generator_publishes() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    digest = _digest_module()
    assert digest.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]
    assert generator.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]


def test_the_digest_module_imports_only_the_standard_library() -> None:
    """Verifying a release runs for somebody who installed nothing: the check loads digest.py."""
    tree = ast.parse((ROOT / "digest.py").read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module
            imported.add(node.module.split(".")[0])
    assert imported <= set(sys.stdlib_module_names), sorted(imported - set(sys.stdlib_module_names))


@pytest.mark.parametrize("edit", ["alter-member", "add-member-file", "remove-member-file"])
def test_the_digest_refuses_a_tree_that_no_longer_matches_its_manifest(
    tmp_path: Path, edit: str
) -> None:
    shutil.copytree(ROOT / "cases", tmp_path / "cases")
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    first = tmp_path / manifest["vectors"][0]["path"]
    if edit == "alter-member":
        (first / "record.json").write_bytes((first / "record.json").read_bytes() + b" ")
    elif edit == "add-member-file":
        (first / "extra.json").write_bytes(b"{}")
    else:
        (first / "record.json").unlink()
    with pytest.raises(ValueError):
        _digest_module().corpus_digest(manifest, str(tmp_path))


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = corpus.check()
    assert errors == []
    assert answered == len(generator.cases())


def test_every_check_has_its_own_member() -> None:
    assert set(REJECTED.values()) == set(CHECKS)
    assert len(ACCEPTED) >= 4


@pytest.mark.parametrize("name", sorted(REJECTED))
def test_each_refusal_fails_exactly_its_named_check(name: str) -> None:
    record, reason = _record(name), REJECTED[name]
    assert reader._first_failure(record) == reason
    assert reader._first_failure(record, frozenset(CHECKS[CHECKS.index(reason) :])) is None


@pytest.mark.parametrize("name", CHECKS)
def test_skipping_a_check_lets_its_member_through_to_a_later_one(name: str) -> None:
    members = [n for n, r in REJECTED.items() if r == name]
    for member in members:
        later = reader._first_failure(_record(member), frozenset({name}))
        assert later != name


def test_the_two_boundaries_of_the_validity_window_are_half_open() -> None:
    assert reader.judge(_record("accept-request-at-credential-start"))["decision"] == "accept"
    assert reader.judge(_record("used-at-expiry")) == {
        "decision": "reject",
        "reason": "credential_expired",
    }


def test_a_proof_signed_by_another_key_with_a_valid_signature_is_still_refused() -> None:
    record = _record("proof-signed-by-other-key")
    assert reader.judge(record, frozenset({"proof_key_not_bound"}))["decision"] == "accept"
    assert reader.judge(record)["reason"] == "proof_key_not_bound"


def test_the_corpus_refuses_a_verifier_that_accepts_everything(tmp_path: Path) -> None:
    script = tmp_path / "yes.py"
    script.write_text(
        "import json,sys\nprint(json.dumps({'decision':'accept','reason':'holder_bound'}))\n",
        encoding="utf-8",
    )
    answered, errors = corpus.check(f"{sys.executable} {script}")
    assert answered == len(generator.cases())
    assert len(errors) == len(REJECTED)


def test_the_corpus_refuses_a_verifier_with_the_wrong_exit_status(tmp_path: Path) -> None:
    script = tmp_path / "bad_exit.py"
    script.write_text(
        "import json,sys\nprint(json.dumps({'decision':'reject','reason':'x'}))\nsys.exit(0)\n",
        encoding="utf-8",
    )
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert errors and all("disagrees" in e or "expected" in e for e in errors)


def test_a_malformed_record_file_is_a_refusal_never_a_crash(tmp_path: Path) -> None:
    for text in ("{", "[]", '{"a": 1, "a": 2}', ""):
        path = tmp_path / "record.json"
        path.write_text(text, encoding="utf-8")
        assert reader.verify(path) == {"decision": "reject", "reason": "record_malformed"}


def test_no_case_carries_a_private_key_member_except_the_one_that_must() -> None:
    leaks = []
    for case in (ROOT / "cases").iterdir():
        text = (case / "record.json").read_text(encoding="utf-8")
        record = json.loads(text)
        for item in record.get("presentations", []):
            head = json.loads(reader.unb64url(item["proof"]["protected"]) or b"{}")
            if "d" in head.get("jwk", {}):
                leaks.append(case.name)
    assert leaks == ["proof-jwk-has-private-member"]


def _small_order_keys() -> list[bytes]:
    import run_vectors as rail

    found = []
    for y in [*range(2), rail._P - 1]:
        for sign in (0, 1):
            raw = bytearray(y.to_bytes(32, "little"))
            raw[31] |= sign << 7
            point = rail._pt_decompress(bytes(raw))
            if point is not None and rail._pt_eq(rail._pt_mul(8, point), (0, 1, 1, 0)):
                found.append(bytes(raw))
    return found


def test_every_small_order_key_is_refused_though_a_plain_check_accepts_its_forgery() -> None:
    import run_vectors as rail

    identity = (1).to_bytes(32, "little")
    forgery = identity + bytes(32)
    keys = _small_order_keys()
    assert len(keys) >= 3
    for public in keys:
        try:
            record = generator._weak_key_record(public, lambda m: forgery, public.hex())
        except SystemExit:
            continue  # no message in the search range lets this key's forgery verify
        proof = record["presentations"][0]["proof"]
        signed = f"{proof['protected']}.{proof['payload']}"
        assert rail.ed25519_verify(public, signed.encode(), forgery)
        assert reader.judge(record) == {"decision": "reject", "reason": "proof_key_invalid"}


def test_an_honest_key_is_in_the_prime_order_subgroup() -> None:
    honest = reader.unb64url(generator.jwk("holder")["x"]) or b""
    assert reader._prime_order(honest)
    assert not reader._prime_order((1).to_bytes(32, "little"))


@pytest.mark.parametrize(
    "text",
    [
        '{"a":1e999}',
        '{"a":-1e999}',
        '{"a":[1,{"b":1E400}]}',
        '{"\\ud800":1,"\\ud801":2}',
        '{"a":"\\ud800"}',
        '{"a":"\\udc00"}',
        '{"a":"\\ud800x"}',
        '{"a":"\\ud800\\ud800"}',
    ],
)
def test_a_number_that_overflows_or_a_lone_surrogate_is_record_malformed(
    tmp_path: Path, text: str
) -> None:
    path = tmp_path / "record.json"
    path.write_text(text, encoding="utf-8")
    assert reader.verify(path) == {"decision": "reject", "reason": "record_malformed"}


def test_a_surrogate_pair_and_a_tiny_number_are_still_read(tmp_path: Path) -> None:
    path = tmp_path / "record.json"
    path.write_text('{"a":"\\ud83d\\ude00","b":1e-999,"c":"\\\\ud800"}', encoding="utf-8")
    assert reader.verify(path)["reason"] == "contract_id_missing"


@pytest.mark.parametrize("alg", ["hß", "Hß256", "hſ256", "HS256", "hs512", "None"])
def test_alg_names_fold_case_over_ascii_only(alg: str) -> None:
    ascii_mac = alg.lower().startswith("hs") and alg.isascii()
    assert (reader._ascii_fold(alg).startswith("hs")) is ascii_mac
