"""The DNS-AID RRset corpus regenerates, the oracle holds every member, and the old reading fails.

uv run --extra dev pytest corpora/vectors-dns-aid-rrset-v01/tests -q
"""

from __future__ import annotations

import hashlib
import importlib.util
import itertools
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, TypeGuard

import pytest

HERE = Path(__file__).resolve().parents[1]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"rrset_{name}", HERE / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen = _load("gen_vectors")
oracle = _load("check_vectors")
MANIFEST = json.loads((HERE / "MANIFEST.json").read_text(encoding="utf-8"))


def _tree(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file() and p.suffix in (".json", ".md") and "tests" not in p.parts
    }


def _case(entry: dict) -> object:
    return oracle.load_case((HERE / entry["file"]).read_bytes())


def test_regenerates_byte_for_byte(tmp_path: Path) -> None:
    gen.generate(tmp_path)
    assert _tree(tmp_path) == _tree(HERE)


def test_the_oracle_holds_every_member() -> None:
    for entry in MANIFEST["vectors"]:
        got = oracle.report(_case(entry))
        assert got == {k: entry["expected"][k] for k in ("codes", "verdict")}, entry["id"]


def test_both_drafts_examples_pass() -> None:
    controls = {"draft-02-example-rrset", "draft-newer-00-example-rrset", "two-records-bare-alpn"}
    kinds = {e["id"]: e["kind"] for e in MANIFEST["vectors"]}
    assert all(kinds[c] == "accept" for c in controls)


def test_reading_raw_alpn_as_the_protocol_set_fails_the_controls() -> None:
    """The earlier oracle compared sorted alpn strings with the published protocols."""

    def old(case: dict) -> bool:
        return sorted(r["params"]["alpn"] for r in case["rrset"]) == sorted(case["published"])

    def readable(case: object) -> TypeGuard[dict[str, Any]]:
        return isinstance(case, dict) and all(
            isinstance(r, dict) and isinstance(r["params"].get("alpn"), str) for r in case["rrset"]
        )

    wrong: list[str] = []
    for e in MANIFEST["vectors"]:
        c = _case(e)
        if readable(c) and old(c) != (e["kind"] == "accept"):
            wrong.append(e["id"])
    assert {"draft-02-example-rrset", "draft-newer-00-example-rrset"} <= set(wrong)


def test_every_shape_defect_is_a_verdict_never_a_crash() -> None:
    """The first oracle raised on a record that is not an object and read a string as a set."""
    for case in (
        {"rrset": ["mcp"]},
        {"rrset": [{"params": []}]},
        {"rrset": [], "published": "mcp"},
        {"rrset": [], "published": [1]},
        {"rrset": [{"params": {"alpn": {"x": 1}}}]},
        {"rrset": [{"params": {"proto": None}}]},
    ):
        assert oracle.report(case) == {"codes": ["rrset-malformed"], "verdict": "invalid"}, case
    for raw in (b'{"rrset":[],"rrset":[]}', b'{"rrset":NaN}', b"[" * 100000, b"\xff"):
        assert oracle.report(oracle.load_case(raw))["codes"] == ["rrset-malformed"], raw[:20]


def test_a_present_empty_proto_does_not_fall_back_to_alpn() -> None:
    case = {"published": ["mcp"], "rrset": [{"params": {"alpn": "mcp", "proto": ""}}]}
    assert "record-names-no-protocol" in oracle.report(case)["codes"]


def test_the_member_file_is_read_strictly() -> None:
    raw = (HERE / "cases" / "member-duplicate-alpn.json").read_bytes()
    assert oracle.report(json.loads(raw))["verdict"] == "valid"  # what a last-wins reader concludes
    assert oracle.report(oracle.load_case(raw))["codes"] == ["rrset-malformed"]
    # a name repeated in another letter case: a case-folding last-wins reader (a Go struct
    # decode) reads the second, this reader the exact name, so the file is refused
    folded = raw.replace(b'    "alpn": "mcp",\n', b'    "alpn": "mcp",\n    "ALPN": "h2",\n', 1)
    assert folded != raw
    assert oracle.report(oracle.load_case(folded))["codes"] == ["rrset-malformed"]
    long_s = b'{"case":"x","publi\xc5\xbfhed":["a2a"],"published":["mcp"],"rrset":[]}'
    assert oracle.report(oracle.load_case(long_s))["codes"] == ["rrset-malformed"]


# ---------------------------------------------------------------------------------------
# The attack tests of the contract: the token grammar, repeats, one defect per reject, the
# CLI as a second reader and the lenient reading each new reject names.
# ---------------------------------------------------------------------------------------

rec = gen.rec
BOTH = gen.BOTH
VALID: dict[str, Any] = {"codes": [], "verdict": "valid"}
MALFORMED: dict[str, Any] = {"codes": ["rrset-malformed"], "verdict": "invalid"}

#: (published, rrset, the codes the scope text says they read as)
GRAMMAR: dict[str, tuple[Any, list[Any], list[str]]] = {
    # commas are the only separator, and a space stays part of the token: " h2" is no transport
    "alpn 'mcp, h2'": (["mcp"], [rec("mcp, h2")], ["record-names-two-protocols"]),
    "alpn 'mcp,h2'": (["mcp"], [rec("mcp,h2")], []),
    # tokens compare exactly: H2 is not the transport h2, MCP is not mcp
    "alpn 'mcp,H2'": (["mcp"], [rec("mcp,H2")], ["record-names-two-protocols"]),
    "alpn 'MCP' published mcp": (
        ["mcp"],
        [rec("MCP")],
        ["protocol-record-missing", "protocol-record-unexpected"],
    ),
    # an empty token names nothing
    "alpn 'mcp,,h2'": (["mcp"], [rec("mcp,,h2")], []),
    "alpn 'mcp,' trailing comma": (["mcp"], [rec("mcp,")], []),
    "alpn ',mcp' leading comma": (["mcp"], [rec(",mcp")], []),
    "alpn ['mcp', '']": (["mcp"], [rec(["mcp", ""])], []),
    "proto 'a2a,' beside alpn h2": (["a2a"], [rec("h2", "a2a,")], []),
    "proto [] beside alpn mcp": (
        ["mcp"],
        [rec("mcp", [])],
        ["protocol-record-missing", "record-names-no-protocol"],
    ),
}


def test_alpn_and_proto_tokens_split_on_commas_only_as_the_scope_states() -> None:
    for name, (published, rrset, want) in GRAMMAR.items():
        got = oracle.report({"published": published, "rrset": rrset})
        assert got["codes"] == want, name
    assert oracle.tokens("mcp, h2") == ["mcp", " h2"]
    assert oracle.tokens("a,,b,") == ["a", "b"]


def test_a_repeated_protocol_in_one_record_or_in_published_reads_one_stated_way() -> None:
    two = ["record-names-two-protocols"]
    assert oracle.report({"published": ["mcp"], "rrset": [rec("mcp,mcp")]})["codes"] == two
    assert oracle.report({"published": ["mcp"], "rrset": [rec(["mcp", "mcp"])]})["codes"] == two
    assert oracle.report({"published": ["mcp", "mcp"], "rrset": [rec("mcp")]}) == VALID
    for entry in MANIFEST["vectors"]:
        case = _case(entry)
        if not isinstance(case, dict) or not isinstance(case.get("rrset"), list):
            continue
        for order in itertools.permutations(case["rrset"]):
            got = oracle.report({**case, "rrset": list(order)})
            assert got["codes"] == entry["expected"]["codes"], entry["id"]


def test_each_member_gets_its_declared_verdict_from_the_library_and_the_cli() -> None:
    for entry in MANIFEST["vectors"]:
        want = {k: entry["expected"][k] for k in ("codes", "verdict")}
        assert oracle.report(_case(entry)) == want, entry["id"]
        done = subprocess.run(
            [sys.executable, str(HERE / "check_vectors.py"), str(HERE / entry["file"])],
            capture_output=True,
            text=True,
        )
        assert json.loads(done.stdout.strip().splitlines()[-1]) == want, entry["id"]
        assert done.returncode == (0 if entry["kind"] == "accept" else 1), entry["id"]
    whole = subprocess.run(
        [sys.executable, str(HERE / "check_vectors.py")], capture_output=True, text=True
    )
    assert whole.returncode == 0, whole.stdout


#: Each reject with its one named defect removed.
TWINS: dict[str, dict[str, Any]] = {
    "one-record-after-overwrite": {"published": BOTH, "rrset": [rec("mcp"), rec("a2a")]},
    "two-protocols-one-alpn": {"published": BOTH, "rrset": [rec("mcp"), rec("a2a")]},
    "two-protocols-one-proto": {
        "published": BOTH,
        "rrset": [rec("h2,h3", "a2a"), rec("h2,h3", "mcp")],
    },
    "transport-only-record": {"published": BOTH, "rrset": [rec("mcp"), rec("a2a")]},
    "duplicate-protocol-record": {"published": BOTH, "rrset": [rec("mcp"), rec("a2a")]},
    "unpublished-protocol-record": {"published": BOTH, "rrset": [rec("mcp"), rec("a2a")]},
    "after-delete-sibling-lost": {"published": ["a2a"], "rrset": [rec("a2a")]},
    "proto-empty": {"published": ["mcp"], "rrset": [rec("mcp")]},
    "record-not-object": {"published": ["mcp"], "rrset": [rec("mcp")]},
    "published-as-string": {"published": ["mcp"], "rrset": [rec("mcp")]},
    "alpn-not-a-string": {"published": ["mcp"], "rrset": [rec(["mcp"])]},
    "alpn-malformed-beside-proto": {"published": ["mcp"], "rrset": [rec("h2", "mcp")]},
    "member-duplicate-alpn": {"published": BOTH, "rrset": [rec("mcp"), rec("a2a")]},
}
#: What changes between each reject and its twin, beside the named defect: nothing.
ONE_DEFECT = {
    "record-not-object": lambda c: {
        **c,
        "rrset": [rec(r) if isinstance(r, str) else r for r in c["rrset"]],
    },
    "published-as-string": lambda c: {**c, "published": [c["published"]]},
    "alpn-not-a-string": lambda c: {**c, "rrset": [rec(["mcp"])]},
    "alpn-malformed-beside-proto": lambda c: {**c, "rrset": [rec("h2", "mcp")]},
    "proto-empty": lambda c: {**c, "rrset": [rec("mcp")]},
}


def test_each_reject_differs_from_an_accept_by_its_one_named_defect() -> None:
    entries = {e["id"]: e for e in MANIFEST["vectors"]}
    assert {i for i, e in entries.items() if e["kind"] == "reject"} == set(TWINS)
    for member, twin in TWINS.items():
        assert oracle.report(twin) == VALID, member
    for member, remove in ONE_DEFECT.items():
        case = _case(entries[member])
        assert isinstance(case, dict)
        assert remove(case) == {"case": member, **TWINS[member]}, member


BASE_IDS = set(
    """two-records-bare-alpn draft-02-example-rrset draft-newer-00-example-rrset
    one-record-after-overwrite two-protocols-one-alpn two-protocols-one-proto
    transport-only-record duplicate-protocol-record unpublished-protocol-record
    after-delete-sibling-kept after-delete-sibling-lost""".split()
)
BASE_BLOB = "225d1772bfe95e9da35740c155aa39bb4557bd42"
_BASE_SPEC = importlib.util.spec_from_file_location(
    "rrset_base_reader", HERE / "tests" / "base_reader_0a3889e5.py"
)
assert _BASE_SPEC and _BASE_SPEC.loader
BASE = importlib.util.module_from_spec(_BASE_SPEC)
_BASE_SPEC.loader.exec_module(BASE)


def _lenient_tokens(value: Any) -> list[str]:
    """A string, or the strings of a list with every other id dropped."""
    if isinstance(value, list):
        return [p for p in value if isinstance(p, str) and p]
    return [p for p in str(value).split(",") if p]


def _protocols(params: dict[str, Any], proto_counts: bool) -> list[str]:
    if proto_counts:
        return list(oracle.tokens(params["proto"]))
    return [p for p in oracle.tokens(params.get("alpn", "")) if p not in oracle.TRANSPORTS]


def _falsy_proto_absent(record: Any) -> list[str]:
    return _protocols(record["params"], bool(record["params"].get("proto")))


def _alpn_unread_beside_proto(record: Any) -> list[str]:
    return _protocols(record["params"], "proto" in record["params"])


def test_every_new_reject_is_admitted_by_the_lenient_reading_it_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frozen = (HERE / "tests" / "base_reader_0a3889e5.py").read_bytes()
    assert hashlib.sha1(b"blob %d\0" % len(frozen) + frozen).hexdigest() == BASE_BLOB
    entries = {e["id"]: e for e in MANIFEST["vectors"]}
    new = {i for i, e in entries.items() if e["kind"] == "reject"} - BASE_IDS
    cases: dict[str, Any] = {i: _case(entries[i]) for i in new}
    assert set(cases) == set(ONE_DEFECT) | {"member-duplicate-alpn"}
    assert all(oracle.report(c)["verdict"] == "invalid" for c in cases.values())
    raw = (HERE / "cases" / "member-duplicate-alpn.json").read_bytes()
    assert oracle.report(json.loads(raw)) == VALID  # last-wins member parsing
    assert oracle.report(ONE_DEFECT["record-not-object"](cases["record-not-object"])) == VALID
    assert oracle.report(ONE_DEFECT["published-as-string"](cases["published-as-string"])) == VALID
    # the reading the member names, a published string as the set of its characters, reads it
    # as a set of other protocols rather than as malformed
    chars = {**cases["published-as-string"], "published": sorted("mcp")}
    assert oracle.report(chars)["codes"] == [
        "protocol-record-missing",
        "protocol-record-unexpected",
    ]
    for attribute, value, member in (
        ("tokens", _lenient_tokens, "alpn-not-a-string"),
        ("agent_protocols", _falsy_proto_absent, "proto-empty"),
        ("agent_protocols", _alpn_unread_beside_proto, "alpn-malformed-beside-proto"),
    ):
        with monkeypatch.context() as patched:
            patched.setattr(oracle, attribute, value)
            assert oracle.report(cases[member]) == VALID, member
    # the base reader (0a3889e5): proto-empty and a malformed alpn beside proto were valid there
    assert BASE.report(cases["proto-empty"]) == VALID
    assert BASE.report(cases["alpn-malformed-beside-proto"]) == VALID


def test_a_malformed_alpn_beside_a_proto_is_rrset_malformed() -> None:
    refused: tuple[Any, ...] = (5, {"x": 1}, None, True, [1], ["h2", None])
    for alpn in refused:
        case = {"published": ["mcp"], "rrset": [rec(alpn, "mcp")]}
        assert oracle.report(case) == MALFORMED, alpn
    admitted: tuple[Any, ...] = ("h2,h3", ["h2", "h3"], "", [])
    for alpn in admitted:
        assert oracle.report({"published": ["mcp"], "rrset": [rec(alpn, "mcp")]}) == VALID, alpn
    absent = {"owner": gen.OWNER, "params": {"proto": "mcp", "port": 443}, "target": "t"}
    assert oracle.report({"published": ["mcp"], "rrset": [absent]}) == VALID
    entry = next(e for e in MANIFEST["vectors"] if e["id"] == "alpn-malformed-beside-proto")
    assert entry["expected"]["codes"] == ["rrset-malformed"]


#: Ruling 3: both readers fold names the way Go's strings.EqualFold does (simple folding,
#: measured with go1.26.8). Each pair is (first, second): a repeat, or two names.
FOLD_REPEATS = {
    "case and Case": ("case", "Case"),
    "case and the long s spelling": ("case", "ca\u017fe"),
    "s and the long s": ("s", "\u017f"),
    "k and the Kelvin sign": ("k", "\u212a"),
    "the sharp s and the capital sharp s": ("\u00df", "\u1e9e"),
    "sigma and final sigma": ("\u03c3", "\u03c2"),
}
FOLD_DISTINCT = {
    "ss and the sharp s": ("ss", "\u00df"),
    "ss and the capital sharp s": ("ss", "\u1e9e"),
    "fi and the fi ligature": ("fi", "\ufb01"),
    "i and the dotless i": ("i", "\u0131"),
    "i and the I with dot": ("i", "\u0130"),
}
GOOD_MEMBER = (HERE / "cases" / "two-records-bare-alpn.json").read_bytes()


def _with_pair(first: str, second: str, raw: bytes = GOOD_MEMBER) -> bytes:
    """The good member file with two names added at its top, every non-ASCII code point
    escaped as JSON text."""
    pair = json.dumps("z" + first) + ": 1, " + json.dumps("z" + second) + ": 2,"
    edited = raw.replace(b"{\n", b"{\n " + pair.encode() + b"\n", 1)
    assert edited != raw
    return edited


def _read(raw: bytes) -> dict[str, Any]:
    return dict(oracle.report(oracle.load_case(raw)))


def test_a_long_s_name_repeat_is_refused_in_the_member_file() -> None:
    for first, second in (("s", "\u017f"), ("case", "ca\u017fe"), ("published", "publi\u017fhed")):
        assert _read(_with_pair(first, second)) == MALFORMED, (first, second)
    # the real field published, named again with the long s
    long_s = GOOD_MEMBER.replace(b'"published": [', b'"publi\\u017fhed": [],\n "published": [', 1)
    assert long_s != GOOD_MEMBER
    assert _read(long_s) == MALFORMED


def test_a_kelvin_sign_name_repeat_is_refused_in_the_member_file() -> None:
    assert _read(_with_pair("k", "\u212a")) == MALFORMED
    assert _read(_with_pair("kid", "\u212aid")) == MALFORMED


def test_a_sharp_s_beside_ss_is_no_repeat_in_the_member_file() -> None:
    without = _read(GOOD_MEMBER)
    assert without == VALID
    for name, (first, second) in FOLD_DISTINCT.items():
        assert _read(_with_pair(first, second)) == without, name


def test_a_capital_sharp_s_repeats_a_sharp_s_in_the_member_file() -> None:
    assert _read(_with_pair("\u00df", "\u1e9e")) == MALFORMED
    assert _read(_with_pair("\u03c3", "\u03c2")) == MALFORMED
    for name, (first, second) in FOLD_REPEATS.items():
        assert _read(_with_pair(first, second)) == MALFORMED, name


def test_simple_fold_partitions_every_code_point_as_the_go_table_does() -> None:
    """The reader folds every code point to the least of its Go simple fold orbit, whatever
    Unicode version this interpreter carries (the table is written by Go)."""
    sys.path.insert(0, str(HERE.parents[1] / "packaging"))
    from agent_evidence_vectors import simplefold_go  # noqa: PLC0415

    least = simplefold_go.LEAST
    assert simplefold_go.UNICODE_VERSION == "15.0.0"  # Go 1.26; a Go upgrade moves this pin
    wrong = [
        c
        for c in range(0x110000)
        if not 0xD800 <= c <= 0xDFFF and oracle.simple_fold(chr(c)) != chr(least.get(c, c))
    ]
    assert wrong == [], [f"U+{c:04X}" for c in wrong[:20]]
    # Unicode 16 joins these; Go 1.26 (Unicode 15.0.0) keeps them apart, so both readers do
    for first, second in (("\u0264", "\ua7cb"), ("\u019b", "\ua7dc"), ("\U00010d50", "\U00010d70")):
        assert _read(_with_pair(first, second)) == VALID, (first, second)


def test_the_scope_text_states_the_simple_folding_rule_for_repeated_names() -> None:
    scope = " ".join(MANIFEST["specification"]["scope"].split())
    doc = " ".join((oracle.__doc__ or "").split())
    for phrase in (
        "Unicode simple case folding",
        "strings.EqualFold",
        "Go's unicode.SimpleFold",
        "the long s and the Kelvin sign fold",
        "the sharp s is never ss",
        "a lone surrogate or a noncharacter",
        "rrset-malformed",
    ):
        assert phrase in scope, phrase
        assert phrase in doc, phrase
    assert _read(_with_pair("s", "\u017f")) == MALFORMED
    assert _read(_with_pair("ss", "\u00df")) == VALID


#: Ruling 2: the triples of 0e44121d, as literals, and each member with its one defect removed.
OLDER_REJECTS: dict[str, tuple[dict[str, Any], Any]] = {
    "record-not-object": (
        {"codes": ["rrset-malformed"], "verdict": "invalid"},
        lambda c: {**c, "rrset": [rec("mcp")]},
    ),
    "alpn-not-a-string": (
        {"codes": ["rrset-malformed"], "verdict": "invalid"},
        lambda c: {**c, "rrset": [rec(["mcp"])]},
    ),
}


def test_the_older_rejects_cut_to_one_defect_keep_their_id_verdict_and_code() -> None:
    entries = {e["id"]: e for e in MANIFEST["vectors"]}
    for member, (expected, remove) in OLDER_REJECTS.items():
        entry = entries[member]
        assert entry["kind"] == "reject", member
        assert entry["expected"] == expected, member
        case = _case(entry)
        assert isinstance(case, dict)
        assert oracle.report(case) == expected, member
        fixed = remove(case)
        assert oracle.report(fixed) == VALID, member
        # no second defect: the published set matches the one record, the record is an object
        # and its alpn one string or a list of strings, apart from the one defect
        assert fixed["published"] == ["mcp"] and len(case["rrset"]) == 1, member
        assert {k for k in fixed if fixed[k] != case[k]} == {"rrset"}, member
    bad = entries["alpn-not-a-string"]
    record = _case(bad)["rrset"][0]  # type: ignore[index]
    assert record == rec(["mcp", 5]), record


def test_a_lone_surrogate_in_a_name_or_value_is_rrset_malformed() -> None:
    # Go's encoding/json reads each lone surrogate escape as U+FFFD, so these two names are one
    # name twice there; the reader refuses the text, as the sig reader does (RFC 7493 2.1)
    for first, second in (("\ud800", "\udc00"), ("\ufffd", "\ud800")):
        assert _read(_with_pair(first, second)) == MALFORMED, (first, second)
    for fragment in (b'"z": "\\ud800",', b'"z": "\\udc00\\ud800",', b'"\\ud800": 1,'):
        raw = GOOD_MEMBER.replace(b"{\n", b"{\n " + fragment + b"\n", 1)
        assert _read(raw) == MALFORMED, fragment
    for text in ("\ufdd0", "\ufffe", "\U0010ffff"):
        assert _read(_with_pair("a", "b" + text)) == MALFORMED, text
    published = GOOD_MEMBER.replace(b'"mcp"\n ],', b'"mcp\\ud800"\n ],', 1)
    assert published != GOOD_MEMBER
    assert _read(published) == MALFORMED
    # a valid pair and U+FFFD are text
    assert _read(_with_pair("\U0001f600", "\ufffd")) == VALID


def test_an_integer_literal_that_overflows_a_double_is_rrset_malformed() -> None:
    for number in (b"1" + b"0" * 400, b"-1" + b"0" * 400, b"2" + b"0" * 308, b"1" + b"0" * 4400):
        raw = GOOD_MEMBER.replace(b"{\n", b'{\n "z": ' + number + b",\n", 1)
        assert _read(raw) == MALFORMED, number[:5]
    raw = GOOD_MEMBER.replace(b"{\n", b'{\n "z": 1' + b"0" * 308 + b",\n", 1)
    assert _read(raw) == VALID


def test_an_empty_published_name_is_rrset_malformed() -> None:
    for published in ([""], ["mcp", ""], ["", "a2a", "mcp"]):
        case = {"published": published, "rrset": [rec("mcp")]}
        assert oracle.report(case) == MALFORMED, published
    scope = " ".join(MANIFEST["specification"]["scope"].split())
    assert "a published name that is empty" in scope


def test_the_cli_exits_2_on_an_unreadable_path(tmp_path: Path) -> None:
    for path in (tmp_path / "absent.json", tmp_path):
        done = subprocess.run(
            [sys.executable, str(HERE / "check_vectors.py"), str(path)],
            capture_output=True,
            text=True,
        )
        assert done.returncode == 2, (path, done.stdout, done.stderr)
        assert "Traceback" not in done.stderr
        assert "cannot read" in done.stderr
        assert done.stdout == ""


SCOPE_PHRASES = (
    "split on commas only",
    'so "mcp, h2" names mcp and " h2", two protocols',
    '"MCP" is not mcp',
    '"mcp,mcp" and ["mcp", "mcp"] name two protocols',
    'a published ["mcp", "mcp"] is the one protocol mcp',
    "alpn is read whenever it is present",
)


def test_the_scope_text_states_how_spaced_cased_and_repeated_protocols_are_read() -> None:
    scope = MANIFEST["specification"]["scope"]
    doc = " ".join((oracle.__doc__ or "").split())
    for phrase in SCOPE_PHRASES:
        assert phrase in scope, phrase
        assert phrase in doc, phrase
    assert oracle.report({"published": ["mcp"], "rrset": [rec("mcp, h2")]})["codes"] == [
        "record-names-two-protocols"
    ]
    assert oracle.report({"published": ["mcp"], "rrset": [rec("MCP")]})["verdict"] == "invalid"
    assert oracle.report({"published": ["mcp", "mcp"], "rrset": [rec("mcp")]}) == VALID
