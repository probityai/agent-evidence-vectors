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


#: Ruling 3: both readers fold names the way Go's strings.EqualFold does (simple folding).
FOLD_PAIRS = {
    "case and Case": ("case", "Case", True),
    "case and the long s spelling": ("case", "ca\u017fe", True),
    "k and the Kelvin sign": ("k", "\u212a", True),
    "ss and the sharp s": ("ss", "\u00df", False),
    "the sharp s and the capital sharp s": ("\u00df", "\u1e9e", True),
}


def test_names_fold_by_go_simple_folding_in_the_member_file() -> None:
    for name, (first, second, repeat) in FOLD_PAIRS.items():
        raw = f'{{"case":"x","published":["mcp"],"rrset":[],"z{first}":1,"z{second}":2}}'.encode()
        want = MALFORMED if repeat else {"codes": ["protocol-record-missing"], "verdict": "invalid"}
        assert oracle.report(oracle.load_case(raw)) == want, name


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
