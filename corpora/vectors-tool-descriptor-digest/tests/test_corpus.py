"""The corpus regenerates, forces every check in order, and refuses a verifier that compares
digest strings without their profiles, hashes more or less than the profile covers, or
canonicalizes by code point instead of UTF-16 code unit."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("descriptor_digest_corpus", ROOT / "check_vectors.py")
generator = _load("descriptor_digest_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import descriptordigest as reader  # noqa: E402

CHECKS = reader.CHECKS
REFUSED = {c[0]: c[3] for c in generator.cases() if c[2] == "refused"}
GAPS = {c[0]: c[3] for c in generator.cases() if c[2] == "gap"}
MATCHES = [c[0] for c in generator.cases() if c[2] == "match"]
CONTRADICTED = [c[0] for c in generator.cases() if c[2] == "contradicted"]


def _records() -> dict[str, dict]:  # type: ignore[type-arg]
    return {
        p.parent.name: json.loads(p.read_text(encoding="utf-8"))
        for p in (ROOT / "cases").glob("*/record.json")
    }


def _failed(errors: list[str]) -> set[str]:
    """Names with a wrong decision; a declared-fields mismatch is a separate error."""
    return {e.split(":", 1)[0] for e in errors if "declared retained" not in e}


def _script(tmp_path: Path, body: str) -> str:
    script = tmp_path / "verifier.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from agent_evidence_vectors import descriptordigest as r\n"
        "record = json.load(open(sys.argv[1]))\n" + body,
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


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


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = corpus.check()
    assert errors == []
    assert answered == len(generator.cases())


def test_counts_come_from_the_manifest() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["counts"] == {
        "contradicted": len(CONTRADICTED),
        "gap": len(GAPS),
        "match": len(MATCHES),
        "refused": len(REFUSED),
    }
    assert manifest["profiles"] == list(reader.PROFILES)


def test_every_member_names_its_source_and_its_sentence() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    for entry in manifest["vectors"]:
        assert entry["source"] and entry["rule"] and entry["anchor"]["quote"], entry["id"]


def test_recorded_members_carry_the_declarations_unedited() -> None:
    source = json.loads(generator.SOURCE_FILE.read_text(encoding="utf-8"))
    before = {t["name"]: t for t in source["toolsets"]["before"]["tools"]}
    after = {t["name"]: t for t in source["toolsets"]["after"]["tools"]}
    records = _records()
    rewrite = records["contradicted-recorded-description-rewrite"]
    twin = records["match-recorded-tool-unchanged"]
    assert rewrite["pin"]["descriptor"] == before["get_shop_services"]
    assert rewrite["observation"]["descriptor"] == after["get_shop_services"]
    assert twin["pin"]["descriptor"] == twin["observation"]["descriptor"]
    modified = sorted(n for n in before if before[n] != after[n])
    assert modified == ["get_shop_services", "search_availability", "search_shops", "start_booking"]


def test_set_digest_recipe_reproduces_the_recorded_digests() -> None:
    source = json.loads(generator.SOURCE_FILE.read_text(encoding="utf-8"))
    import base64
    import hashlib

    for which in ("before", "after"):
        listed = source["toolsets"][which]
        raw = hashlib.sha256(reader.jcs(listed["tools"])).digest()
        assert "sha256-" + base64.b64encode(raw).decode("ascii") == listed["digest"]
    assert source["change"]["fromToolSetDigest"] == source["toolsets"]["before"]["digest"]
    assert source["change"]["toToolSetDigest"] == source["toolsets"]["after"]["digest"]


def test_rfc8785_key_order_is_by_utf16_code_unit() -> None:
    # The sorting example of RFC 8785 section 3.2.3.
    value = {
        "€": "Euro Sign",
        "\r": "Carriage Return",
        "דּ": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "ö": "Latin Small Letter O With Diaeresis",
    }
    keys = list(json.loads(reader.jcs(value).decode("utf-8")))
    assert keys == ["\r", "1", "\u0080", "ö", "€", "\U0001f600", "דּ"]


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_each_refusal_fails_exactly_its_named_check(name: str) -> None:
    record, reason = _records()[name], REFUSED[name]
    assert reader._first_failure(record, frozenset()) == reason
    assert reader._first_failure(record, frozenset(CHECKS[CHECKS.index(reason) :])) is None


@pytest.mark.parametrize("name", CHECKS)
def test_every_check_is_forced_by_some_case(name: str) -> None:
    _, errors = corpus.check(skip=frozenset({name}))
    assert errors, f"switching off {name} changed no verdict"


def test_verifier_that_compares_digest_strings_without_profiles_fails_every_gap(
    tmp_path: Path,
) -> None:
    body = (
        "same = record['pin']['digest'] == record['observation']['digest']\n"
        "word, code = ('match', 0) if same else ('contradicted', 1)\n"
        "print(json.dumps({'decision': word, 'reason': 'x'}))\nsys.exit(code)\n"
    )
    _, errors = corpus.check(_script(tmp_path, body))
    assert set(GAPS) <= _failed(errors)


def test_verifier_that_ignores_profile_equality_fails_the_profile_gaps(tmp_path: Path) -> None:
    body = (
        "pin, obs = record['pin'], record['observation']\n"
        "ok = r._first_failure(record, frozenset()) is None\n"
        "if not ok:\n"
        "    print(json.dumps(r.judge(record)))\n    sys.exit(3)\n"
        "same = pin['digest'] == obs['digest']\n"
        "word, code = ('match', 0) if same else ('contradicted', 1)\n"
        "print(json.dumps({'decision': word, 'reason': 'x'}))\nsys.exit(code)\n"
    )
    _, errors = corpus.check(_script(tmp_path, body))
    assert {
        "gap-same-descriptor-two-profiles",
        "gap-absent-description-two-rules",
        "gap-profiles-differ-digests-coincide",
        "gap-pin-without-profile",
    } <= _failed(errors)


def test_verifier_that_hashes_the_whole_descriptor_fails_the_coverage_controls(
    tmp_path: Path,
) -> None:
    body = (
        "pin, obs = record['pin'], record['observation']\n"
        "same = r.digest(pin['descriptor'], r.WHOLE) == r.digest(obs['descriptor'], r.WHOLE)\n"
        "word, code = ('match', 0) if same else ('contradicted', 1)\n"
        "print(json.dumps({'decision': word, 'reason': 'x'}))\nsys.exit(code)\n"
    )
    _, errors = corpus.check(_script(tmp_path, body))
    assert "match-annotation-change-outside-the-profile" in _failed(errors)


def test_canonicalizer_that_sorts_by_code_point_fails_the_utf16_control(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json as _json

    def by_code_point(node):  # type: ignore[no-untyped-def]
        if isinstance(node, dict):
            members = sorted(node.items(), key=lambda pair: pair[0])
            body = ",".join(
                f"{_json.dumps(k, ensure_ascii=False)}:{by_code_point(v)}" for k, v in members
            )
            return "{" + body + "}"
        if isinstance(node, list):
            return "[" + ",".join(by_code_point(i) for i in node) + "]"
        return _json.dumps(node, ensure_ascii=False, separators=(",", ":"))

    monkeypatch.setattr(reader, "jcs", lambda node: by_code_point(reader._admitted(node)).encode())
    _, errors = corpus.check()
    assert "match-utf16-key-order" in _failed(errors)


def test_verifier_that_refuses_everything_fails_the_controls(tmp_path: Path) -> None:
    script = tmp_path / "refuse.py"
    script.write_text(
        'import json, sys\nprint(json.dumps({"decision": "refused", '
        '"reason": "contract_id_missing"}))\nsys.exit(3)\n',
        encoding="ascii",
    )
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert (set(MATCHES) | set(CONTRADICTED) | set(GAPS)) <= _failed(errors)


def test_verifier_that_accepts_everything_fails_the_rest(tmp_path: Path) -> None:
    script = tmp_path / "accept.py"
    script.write_text(
        'import json, sys\nprint(json.dumps({"decision": "match", '
        '"reason": "descriptor_unchanged"}))\n',
        encoding="ascii",
    )
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert (set(CONTRADICTED) | set(GAPS) | set(REFUSED)) <= _failed(errors)


def test_missing_verifier_does_not_count_as_answered(tmp_path: Path) -> None:
    answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
    assert answered == 0 and errors


def _staged(tmp_path: Path) -> tuple[Path, dict]:  # type: ignore[type-arg]
    copied = tmp_path / "corpus"
    shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
    return copied, json.loads((copied / "MANIFEST.json").read_text(encoding="utf-8"))


def _write_manifest(root: Path, manifest: dict) -> None:  # type: ignore[type-arg]
    manifest["corpusDigest"] = generator._sha(generator._json(manifest["vectors"]))
    (root / "MANIFEST.json").write_bytes(generator._json(manifest))


@pytest.mark.parametrize("field", ["digestsEqual", "observation", "pin"])
def test_a_manifest_row_its_record_does_not_give_is_an_error(tmp_path: Path, field: str) -> None:
    root, manifest = _staged(tmp_path)
    entry = manifest["vectors"][0]
    entry["retained"] = {**entry["retained"], field: "something-else"}
    _write_manifest(root, manifest)
    answered, errors = corpus.check(root=root)
    assert errors == [f"{entry['id']}: declared retained fields do not hold"]
    assert answered == len(manifest["vectors"])


def _record_text(**sides: str) -> str:
    """A matching record, with any of its members replaced by raw JSON text."""
    record = _records()["match-descriptor-unchanged"]
    parts = {key: json.dumps(value) for key, value in record.items()}
    parts.update(sides)
    return "{" + ",".join(f"{json.dumps(k)}:{v}" for k, v in parts.items()) + "}"


UNREADABLE = {
    "not JSON": b"{",
    "trailing text": b"{} {}",
    "a byte order mark": "\ufeff{}".encode(),
    "bytes that are not UTF-8": b'{"contractId": "\xff"}',
    "a repeated member": b'{"pin": 1, "pin": 2}',
    "NaN": b'{"pin": NaN}',
    "a number past a double": b'{"pin": 1e400}',
    "an integer past a double": b'{"pin": 1' + b"0" * 5000 + b"}",
    "an integer past a double within the digit limit": b'{"pin": 1' + b"0" * 400 + b"}",
    "nesting past the bound": b"[" * 129 + b"]" * 129,
    "nesting past the interpreter's stack": b"[" * 200000,
}


@pytest.mark.parametrize("name", sorted(UNREADABLE))
def test_bytes_that_hold_no_record_get_no_decision(
    tmp_path: Path, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "record.json"
    path.write_bytes(UNREADABLE[name])
    assert reader.main([str(path), "--json"]) == reader.NO_DECISION
    assert reader.NO_DECISION not in reader.EXIT_FOR.values()
    assert capsys.readouterr().out == ""


def test_a_record_that_is_not_there_gets_no_decision(tmp_path: Path) -> None:
    assert reader.main([str(tmp_path / "absent.json"), "--json"]) == reader.NO_DECISION


def test_a_fault_inside_the_reader_is_not_a_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "record.json"
    path.write_text(_record_text(), encoding="utf-8")
    monkeypatch.setattr(reader, "judge", lambda *a, **k: 1 / 0)
    assert reader.main([str(path), "--json"]) == reader.NO_DECISION


def test_nesting_at_the_bound_is_read(tmp_path: Path) -> None:
    path = tmp_path / "record.json"
    path.write_text(_record_text(extra="[" * 127 + "]" * 127), encoding="utf-8")
    assert reader.verify(path)["decision"] == "match"


def test_an_unreadable_member_does_not_end_the_corpus_run(tmp_path: Path) -> None:
    root, manifest = _staged(tmp_path)
    entry = manifest["vectors"][0]
    (root / entry["path"] / "record.json").write_bytes(b"{")
    entry["files"] = {"record.json": generator._sha(b"{")}
    _write_manifest(root, manifest)
    answered, errors = corpus.check(root=root)
    assert answered == len(manifest["vectors"]) - 1
    assert len(errors) == 1 and errors[0].startswith(f"{entry['id']}: record cannot be read")


@pytest.mark.parametrize(
    ("token", "admitted"),
    [
        ("100", True),
        ("100.0", True),
        ("1e2", True),
        ("1E+2", True),
        ("-0.0", True),
        # The decimal exponent (written exponent less fraction digits) is bounded
        # at 1,000,000 either way, zero included, as aee.checkSafeInteger bounds it.
        ("0e1000000", True),
        ("0e-1000000", True),
        ("0.0e1000001", True),
        ("1" + "0" * 1_000_000 + "e-1000000", True),
        ("1." + "0" * 1_000_000, True),
        ("0e1000001", False),
        ("0e-1000001", False),
        ("0e2000000", False),
        ("0e1000000000000000000", False),
        ("0e-1000000000000000000", False),
        ("0e99999999999999999999", False),
        ("1" + "0" * 1_000_001 + "e-1000001", False),
        ("1." + "0" * 1_000_001, False),
        ("9007199254740991", True),
        ("9007199254740991.0", True),
        ("-9007199254740991", True),
        ("9007199254740992", False),
        ("-9007199254740992", False),
        ("9007199254740991.4", False),
        ("1.0000000000000000001", False),
        ("0.5", False),
        ("1e-400", False),
        ("1e-2000000", False),
        ("1e308", False),
    ],
)
def test_a_covered_number_is_judged_by_its_exact_value(token: str, admitted: bool) -> None:
    parsed = reader.parse_record('{"maximum": ' + token + "}")
    if admitted:
        assert reader.jcs(parsed) == b'{"maximum":%d}' % int(float(token))
    else:
        with pytest.raises(reader.NotCanonicalizable):
            reader.jcs(parsed)


@pytest.mark.parametrize(
    "text",
    [
        '{"a": "\\ud800"}',
        '{"\\udc00": 1}',
        '{"a": ["\\ufdd0"]}',
        '{"a": "\\uffff"}',
        '{"a": "\\ud83f\\udffe"}',
        '{"\\ud800": 1, "\\udc00": 2}',
        '{"a": "\\ud800", "a": "x"}',
        # A faulty member name spelled twice: the string rule outranks the
        # repeated-member rule only if the walk reads member names.
        '{"\\ufdd0": 1, "\\ufdd0": 2}',
        '{"\\ud800": 1, "\\ud800": 2}',
        '{"a": {"\\uffff": 1, "\\uffff": 1}}',
    ],
)
def test_a_string_that_is_not_ijson_is_refused_wherever_it_sits(text: str) -> None:
    record = reader.parse_record(text)
    assert reader.judge(record) == {"decision": "refused", "reason": "record_not_ijson"}


@pytest.mark.parametrize("value", ["﷐", "\ud800", {"￿": 1}, ["\U0001fffe"]])
def test_the_encoder_refuses_a_string_that_is_not_ijson(value: object) -> None:
    with pytest.raises(reader.NotCanonicalizable):
        reader.jcs(value)


# A stated profile, or a digest, that is not I-JSON text has no value two readers hold
# alike: Go's decoder reads a lone surrogate as U+FFFD. The profile is kept as one token,
# and such digests are never equal.
NOT_IJSON_STRINGS = ['"\\ud800"', '"\\udc00x"', '"\\ud800\\ud800"', '"\ufdd0"', '"\\ufdd0"',
                     '"\\ud83f\\udffe"', '"\U0001fffe"', '"\\uffff"']


def _with_side_member(member: str, pin: str, observation: str) -> str:
    record = json.loads((ROOT / "cases" / "match-descriptor-unchanged" / "record.json").read_text())
    record["pin"][member] = "PIN-SLOT"
    record["observation"][member] = "OBSERVATION-SLOT"
    return json.dumps(record).replace('"PIN-SLOT"', pin).replace('"OBSERVATION-SLOT"', observation)


@pytest.mark.parametrize("literal", NOT_IJSON_STRINGS)
def test_a_profile_that_is_not_ijson_is_retained_as_one_token(literal: str) -> None:
    record = reader.parse_record(_with_side_member("profile", literal, '"x"'))
    assert reader.judge(record) == {"decision": "refused", "reason": "record_not_ijson"}
    assert reader.retained(record)["pin"] == "not-ijson"
    assert reader.retained(record)["observation"] == "x"


@pytest.mark.parametrize(
    ("pin", "observation"),
    [('"\\ud800"', '"\\udc00"'), ('"\\ud800"', '"\\ud800"'), ('"\\ud800"', '"\\ufffd"'),
     ('"\\ufdd0"', '"\\ufdd0"')],
)
def test_digests_that_are_not_ijson_are_never_equal(pin: str, observation: str) -> None:
    record = reader.parse_record(_with_side_member("digest", pin, observation))
    assert reader.retained(record)["digestsEqual"] == "false"
