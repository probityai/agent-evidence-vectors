"""Every reader refuses a record that only a lenient JSON parser can read.

Python's ``json`` module admits ``NaN``, ``Infinity`` and ``-Infinity``, turns ``1e999`` into
``inf``, and keeps the last of two members with one name. Each is a record that two readers
can read two ways: ``NaN > cap`` is ``False``, so a ``NaN`` amount passes every cap; and a
reader that keeps the first repeated member judges a record the one that keeps the last never
saw. A reader refuses all of them, so no hostile spelling of an accepted case is accepted.

The reader tests take every accepted member of every corpus whose reader judges one case file,
and change one thing at a time in a copy of it: a member repeated ahead of the original (a
keep-the-last reader sees the original unchanged), a non-finite constant added beside the
members, and the first number in the file made ``NaN``. Each copy must not be accepted.
"""

from __future__ import annotations

import ast
import importlib
import json
import re
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packaging"))
import run_vectors  # noqa: E402
from agent_evidence_vectors import strictjson  # noqa: E402

# Readers whose ``verify(path)`` judges one member file of a corpus with a manifest of
# ``{"id", "path", "files", "expected"}`` entries. The other readers are covered below by
# their own entry point.
CASE_READERS = (
    "agenticprocess", "aggregateaccounting", "anchoredchain", "approvalbinding",
    "authoritydispatch", "badgevc", "changeadmission", "chunkedexport",
    "completionconfirmation", "connectorscope", "containmentjournal", "convertedargs",
    "credreach", "decisionclient", "delegatorright", "dispatchfence", "evidencecell",
    "evidencestate",
    "gradefloor", "identitybinding", "monitorcoverage", "openweight", "paymentmandate",
    "propagationstep", "receiptchainend", "refusalreason", "signaturecoverage",
    "actormarker", "statusreceipt", "traceanchor", "uncertaineffect",
)
ACCEPTING = {"accepted", "allow", "verified", "supported", "anchored", "conformant", "exempt"}
HOSTILE = ("repeated-member", "non-finite-member", "first-number-nan")


def _accepting(module: ModuleType) -> set[str]:
    exits = getattr(module, "EXIT_FOR", None)
    if isinstance(exits, dict):
        return {decision for decision, code in exits.items() if code == 0}
    return ACCEPTING


def _answer(module: ModuleType, path: Path) -> dict:
    """What the reader says of one file, or nothing when this file is not the kind it reads."""
    try:
        answer = module.verify(path)
    except Exception:  # noqa: BLE001 -- not the file this reader is handed
        return {}
    return answer if isinstance(answer, dict) else {}


def _accepted_member(module: ModuleType) -> tuple[Path, str]:
    """The first accepted member's directory and the file the reader is handed."""
    manifest = json.loads((Path(module.ROOT) / "MANIFEST.json").read_text(encoding="utf-8"))
    accepting = _accepting(module)
    for entry in manifest["vectors"]:
        if entry.get("expected", {}).get("decision") not in accepting:
            continue
        directory = Path(module.ROOT) / entry["path"]
        for name in sorted(entry.get("files") or {}):
            if not name.endswith(".json"):
                continue
            answer = _answer(module, directory / name)
            if {key: answer.get(key) for key in entry["expected"]} == entry["expected"]:
                return directory, name
    raise AssertionError(f"{module.__name__}: no accepted member found")


def _first_key(text: str) -> str:
    match = re.match(r'\s*\{\s*("(?:[^"\\]|\\.)*")\s*:', text)
    assert match, "member file is not a JSON object"
    return match.group(1)


def _hostile(text: str, kind: str) -> str | None:
    """One hostile spelling of a member file, or None where the shape has no place in it."""
    brace = text.index("{") + 1
    if kind == "repeated-member":
        return f"{text[:brace]}{_first_key(text)}: null, {text[brace:]}"
    if kind == "non-finite-member":
        return f'{text[:brace]}"strictJsonProbe": NaN, {text[brace:]}'
    number = re.search(r'(?<=[:\[,])\s*-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?=\s*[,}\]])', text)
    if number is None:
        return None
    return f"{text[: number.start()]} NaN{text[number.end():]}"


def _judged(module: ModuleType, path: Path) -> str:
    try:
        answer = module.verify(path)
    except ValueError as exc:  # NotStrictJson is a ValueError
        return f"refused ({type(exc).__name__})"
    return str(answer.get("decision"))


@pytest.mark.parametrize("kind", HOSTILE)
@pytest.mark.parametrize("name", CASE_READERS)
def test_a_case_reader_accepts_no_lenient_spelling(name: str, kind: str, tmp_path: Path) -> None:
    module = importlib.import_module(f"agent_evidence_vectors.{name}")
    directory, handed = _accepted_member(module)
    root = Path(module.ROOT)
    copy = tmp_path / "corpus" / directory.relative_to(root)
    shutil.copytree(directory, copy)
    for top in root.iterdir():  # a reader may look for TRUST.json beside the manifest
        if top.is_file():
            shutil.copy2(top, tmp_path / "corpus" / top.name)
    assert _judged(module, copy / handed) in _accepting(module), "control copy not accepted"
    accepted = []
    for member in sorted(copy.rglob("*.json")):
        original = member.read_text(encoding="utf-8")
        if not original.lstrip().startswith("{"):
            continue
        hostile = _hostile(original, kind)
        if hostile is None:
            continue
        member.write_text(hostile, encoding="utf-8")
        decision = _judged(module, copy / handed)
        member.write_text(original, encoding="utf-8")
        if decision in _accepting(module):
            accepted.append(member.relative_to(copy).as_posix())
    assert accepted == [], f"{name} accepted a {kind} spelling of {accepted}"


@pytest.mark.parametrize(
    "text",
    ['{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}', '{"a": 1e999}', '[-1e999]',
     '{"a": 1, "a": 2}', '{"a": {"b": 1, "b": 1}}', '[{"x": [], "x": []}]', '{"a": 1} x'],
)
def test_strictjson_refuses_what_json_lets_through(text: str) -> None:
    with pytest.raises(strictjson.NotStrictJson):
        strictjson.loads(text)
    with pytest.raises(json.JSONDecodeError):  # every existing malformed handler catches it
        strictjson.loads(text.encode())


def test_strictjson_reads_strict_json_as_json_does() -> None:
    text = '{"a": [1, 2.5, -0.0, 1e300, "NaN", true, null], "b": {"a": 1}}'
    assert strictjson.loads(text) == json.loads(text)


@pytest.mark.parametrize(
    "raw",
    [b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}', b'{"a": 1, "a": 2}'],
)
def test_the_rail_parser_refuses_non_finite_and_repeated_members(raw: bytes) -> None:
    with pytest.raises(run_vectors.IJsonError):
        run_vectors.parse_json_value(raw)


def _module_sources() -> list[Path]:
    return sorted((REPO / "corpora").glob("*/check_vectors.py"))


# A json.loads in a corpus checker is strict when it passes both refusal hooks; the
# packaging readers are held to the stricter rule of tests/test_strict_decode_lint.py. These
# checkers do not pass both, and each says why.
OWN_PROFILE = {
    # A forcing check: it reads each case with the plain json module on purpose, to show the
    # case is credited by a reader without the strict loader and refused by the strict one.
    ("corpora/vectors-agent-registration-classification/check_vectors.py", "lenient"),
}


def _is_json_parse(node: ast.AST) -> bool:
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "json"
            and node.func.attr in ("load", "loads"))


def _lenient_calls(source: Path) -> list[str]:
    tree = ast.parse(source.read_text(encoding="utf-8"))
    rel = source.relative_to(REPO).as_posix()
    owner: dict[ast.AST, str] = {}
    functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    for function in sorted(functions, key=lambda f: f.end_lineno - f.lineno, reverse=True):
        for node in ast.walk(function):  # innermost function written last, so it wins
            owner[node] = function.name
    found = []
    for node in ast.walk(tree):
        if not _is_json_parse(node):
            continue
        assert isinstance(node, ast.Call)
        if node.args and ast.unparse(node.args[0]).startswith("json.dumps("):
            continue  # a deep copy of our own value
        name = owner.get(node, "<module>")
        hooks = {k.arg for k in node.keywords}
        if {"object_pairs_hook", "parse_constant"} <= hooks or (rel, name) in OWN_PROFILE:
            continue
        found.append(f"{rel}:{node.lineno} in {name}")
    return found


def test_no_reader_parses_with_the_lenient_json_module() -> None:
    found = [site for source in _module_sources() for site in _lenient_calls(source)]
    assert found == [], "\n".join(found)


PROFILE = json.loads(
    (REPO / "corpusreaders" / "testdata" / "strict-json-profile.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", PROFILE["cases"], ids=[c["name"] for c in PROFILE["cases"]])
def test_strictjson_admits_exactly_the_profile_table(case: dict) -> None:
    """The table corpusreaders/strictjson_profile_internal_test.go holds the Go rail to."""
    data = bytes.fromhex(case["hex"])
    try:
        strictjson.loads(data)
        admitted = True
    except strictjson.NotStrictJson:
        admitted = False
    assert admitted is case["accepted"]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return
    try:
        strictjson.loads(text)
        admitted_text = True
    except strictjson.NotStrictJson:
        admitted_text = False
    assert admitted_text is case["accepted"], "the str and bytes forms of one text differ"


@pytest.mark.parametrize("case", PROFILE["cases"], ids=[c["name"] for c in PROFILE["cases"]])
def test_strictjson_waives_the_depth_bound_alone(case: dict) -> None:
    """The depth_waived_accepted column, which strictDecodeDepth(..., strictWaivedMaxDepth) is
    held to in Go: the waived bound admits nesting to 512 and keeps every other refusal."""
    try:
        strictjson.loads(bytes.fromhex(case["hex"]), max_depth=strictjson.WAIVED_MAX_DEPTH)
        admitted = True
    except strictjson.NotStrictJson:
        admitted = False
    assert admitted is case["depth_waived_accepted"]


@pytest.mark.parametrize("bound", [0, 127, 129, 511, 513, 10000])
def test_strictjson_admits_two_depth_bounds(bound: int) -> None:
    with pytest.raises(ValueError, match="depth bound"):
        strictjson.loads("[]", max_depth=bound)


def test_load_path_refuses_bytes_that_are_not_utf8(tmp_path: Path) -> None:
    for name, data in (("invalid", b'{"a": "\xff"}'), ("utf16", '{"a": 1}'.encode("utf-16")),
                       ("bom", b"\xef\xbb\xbf{}")):
        path = tmp_path / f"{name}.json"
        path.write_bytes(data)
        with pytest.raises(strictjson.NotStrictJson):
            strictjson.load_path(path)
    good = tmp_path / "good.json"
    good.write_bytes('{"a": "\u00e9"}'.encode())
    assert strictjson.load_path(good) == {"a": "\u00e9"}


def test_the_profile_holds_under_any_integer_digit_limit() -> None:
    """The integer bound is checked before conversion, so the interpreter's own limit,
    which an environment variable sets, never decides a verdict."""
    before = sys.get_int_max_str_digits()
    try:
        for limit in (640, 0, 4300):
            sys.set_int_max_str_digits(limit)
            assert strictjson.loads("[" + "9" * 640 + "]")[0] == int("9" * 640)
            with pytest.raises(strictjson.NotStrictJson):
                strictjson.loads("[" + "9" * 641 + "]")
    finally:
        sys.set_int_max_str_digits(before)


def test_a_reader_number_hook_does_not_lift_the_profile() -> None:
    from decimal import Decimal

    with pytest.raises(strictjson.NotStrictJson):
        strictjson.loads("[1e400]", parse_float=Decimal)
    with pytest.raises(strictjson.NotStrictJson):
        strictjson.loads("[" + "1" * 641 + "]", parse_int=Decimal)
    assert strictjson.loads("[1e-400, 2]", parse_float=Decimal, parse_int=Decimal) == [
        Decimal("1e-400"), Decimal(2)]


class _OwnRefusal(Exception):
    pass


def _own_repeat(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise _OwnRefusal(key)
        out[key] = value
    return out


def test_a_reader_object_hook_names_its_own_repeat_after_the_profile_held() -> None:
    # The reader's own refusal of a repeat reaches it unchanged, as teStrictObject's does in Go.
    with pytest.raises(_OwnRefusal):
        strictjson.loads('{"a": {"b": 1, "b": 2}}', object_pairs_hook=_own_repeat)
    # Every other refusal of the profile comes first, wherever it sits in the text, as Go's
    # strictProfile scans the whole text before the reader's parser reads a token.
    deep = "[" * 129 + "]" * 129
    for text in ('{"a": 1, "a": 2, "s": "\\ud800"}', '{"a": 1, "a": 2, "d": ' + deep + "}",
                 '{"a": 1, "a": 2, "n": ' + "9" * 641 + "}", '{"a": 1, "a": 2, "f": 1e400}'):
        with pytest.raises(strictjson.NotStrictJson):
            strictjson.loads(text, object_pairs_hook=_own_repeat)
    # A hook that lets a repeat through does not lift the profile's refusal of it.
    with pytest.raises(strictjson.NotStrictJson):
        strictjson.loads('[{"a": 1, "a": 2}]', object_pairs_hook=dict)
    # Objects are built innermost first, in document order, as json calls the hook.
    seen: list[list[str]] = []

    def record(pairs: list[tuple[str, object]]) -> dict[str, object]:
        seen.append([key for key, _ in pairs])
        return dict(pairs)

    nested = '{"x": {"p": 1}, "y": [{"q": {"r": 2}}, {"s": 3}]}'
    assert strictjson.loads(nested, object_pairs_hook=record) == {
        "x": {"p": 1}, "y": [{"q": {"r": 2}}, {"s": 3}]}
    assert seen == [["p"], ["r"], ["q"], ["s"], ["x", "y"]]
    assert seen == _json_hook_order(nested)


def test_an_exempt_member_leaves_its_repeats_to_the_reader_hook() -> None:
    # Go's strictDecodeExcept and strictDecodeExempt: inside the exempt top-level member, at any
    # depth, a repeat is the hook's to judge (last one kept here); everywhere else it is refused,
    # and every other refusal of the profile holds inside the member too.
    text = '{"payload": {"a": 1, "a": 2, "b": [{"c": 1, "c": 3}]}, "signature": {"k": 1}}'
    assert strictjson.loads(text, object_pairs_hook=dict, exempt="payload") == {
        "payload": {"a": 2, "b": [{"c": 3}]}, "signature": {"k": 1}}
    with pytest.raises(strictjson.NotStrictJson):
        strictjson.loads(text, object_pairs_hook=dict)
    for refused in ('{"payload": {}, "payload": {}}',
                    '{"payload": {}, "signature": {"k": 1, "k": 1}}',
                    '{"payload": {"a": 1e400}}', '{"payload": {"a": "\\ud800"}}',
                    '{"payload": {"a": ' + "9" * 641 + "}}"):
        with pytest.raises(strictjson.NotStrictJson):
            strictjson.loads(refused, object_pairs_hook=dict, exempt="payload")
    with pytest.raises(ValueError, match="object_pairs_hook"):
        strictjson.loads(text, exempt="payload")


def _json_hook_order(text: str) -> list[list[str]]:
    seen: list[list[str]] = []
    def hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        seen.append([k for k, _ in pairs])
        return dict(pairs)

    json.loads(text, object_pairs_hook=hook)
    return seen


def test_telemetry_reads_a_lone_surrogate_as_record_shape_as_go_does() -> None:
    from agent_evidence_vectors import telemetryevidence

    with pytest.raises(telemetryevidence.Refused) as caught:
        telemetryevidence._strict('{"a": "\\udc00"}')
    assert caught.value.code == "record_shape"
    with pytest.raises(telemetryevidence.Refused) as caught:
        telemetryevidence._strict('{"a": 1, "a": 2}')
    assert caught.value.code == "no_duplicate_member"
    with pytest.raises(telemetryevidence.Refused) as caught:
        telemetryevidence._strict('{"a": 1, "a": 2, "b": "\\udc00"}')
    assert caught.value.code == "record_shape"


# Each lone form is lone whatever follows it, so two drawn in a row never make a pair.
_LONE = st.sampled_from(["\\ud800a", "\\udfff", "\\udc00\\ud800a", "\\ud800\\u0041"])
_UNIT = st.sampled_from(["a", "\\n", "\\\\", '\\"', "\\u00e9", "\u00e9", "\\ud83d\\ude00",
                         "\\\\ud800", "[", "{", "1e400"])


class _Grammar:
    """Draws one JSON text from the profile's grammar and records, apart from the parser,
    whether the profile admits it: depth at most MAX_DEPTH, integers of at most
    MAX_INTEGER_DIGITS digits, finite floats, no lone surrogate escape."""

    def __init__(self, draw: st.DrawFn) -> None:
        self.draw, self.depth, self.bad, self.names = draw, 0, False, 0

    def container(self, depth: int) -> str:
        if self.draw(st.integers(0, 4)) == 0:
            n = self.draw(st.integers(90, 160))
            self.depth = max(self.depth, depth + n)
            return "[" * n + "]" * n
        self.depth = max(self.depth, depth + 1)
        items = [self.value(depth + 1) for _ in range(self.draw(st.integers(0, 2)))]
        if self.draw(st.booleans()):
            return "[" + ",".join(items) + "]"
        members = []
        for item in items:
            self.names += 1
            members.append(f'"k{self.names}":{item}')
        return "{" + ",".join(members) + "}"

    def string(self) -> str:
        parts = []
        for _ in range(self.draw(st.integers(0, 4))):
            lone = self.draw(st.integers(0, 11)) == 0
            self.bad |= lone
            parts.append(self.draw(_LONE if lone else _UNIT))
        return '"' + "".join(parts) + '"'

    def number(self, kind: int) -> str:
        if kind < 7:
            digits = self.draw(st.integers(600, 680))
            self.bad |= digits > strictjson.MAX_INTEGER_DIGITS
            return self.draw(st.sampled_from(["", "-"])) + "4" * digits
        exponent = self.draw(st.integers(300, 320))
        self.bad |= exponent > 308
        return f"1e{exponent}"

    def value(self, depth: int) -> str:
        kind = self.draw(st.integers(0, 9))
        if kind < 3 and depth < 160:
            return self.container(depth)
        if kind < 5:
            return self.string()
        if kind < 8:
            return self.number(kind)
        return self.draw(st.sampled_from(["true", "false", "null", "0", "-0.5e-400", "12"]))


@st.composite
def _documents(draw: st.DrawFn) -> tuple[str, bool]:
    grammar = _Grammar(draw)
    text = grammar.value(0)
    return text, not grammar.bad and grammar.depth <= strictjson.MAX_DEPTH


@settings(max_examples=1500, deadline=None)
@given(_documents())
def test_strictjson_admits_exactly_the_profile_grammar(document: tuple[str, bool]) -> None:
    text, admitted = document
    try:
        strictjson.loads(text.encode("utf-8"))
        got = True
    except strictjson.NotStrictJson:
        got = False
    assert got is admitted, text[:300]


@pytest.mark.parametrize("case", [c for c in PROFILE["cases"] if c["accepted"]],
                         ids=[c["name"] for c in PROFILE["cases"] if c["accepted"]])
def test_strictjson_reads_the_value_the_profile_table_writes(case: dict) -> None:
    """The Go readers are held to the same ``value`` (corpusreaders/strictjson_profile_internal_test.go)."""
    assert strictjson.canonical(strictjson.loads(bytes.fromhex(case["hex"]))) == case["value"]


def test_the_fuzz_file_is_what_the_interpreter_reads() -> None:
    """3000 seeded texts: refused (null) or the canonical value strictjson.loads reads."""
    import gzip

    path = REPO / "corpusreaders" / "testdata" / "strict-json-fuzz.jsonl.gz"
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        lines = [json.loads(line) for line in handle]
    assert len(lines) == 3000
    for number, line in enumerate(lines, 1):
        data = bytes.fromhex(line["hex"])
        try:
            value = strictjson.canonical(strictjson.loads(data))
        except strictjson.NotStrictJson:
            value = None
        assert value == line["value"], f"line {number}: {data[:80]!r}"


def _generator_module() -> ModuleType:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "gen_strict_profile_table", REPO / "scripts" / "gen_strict_profile_table.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_fuzz_check_reads_lines_not_the_gzip_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CPython before 3.14 writes OS byte 3 in a gzip header, 3.14 writes 255: same lines."""
    import gzip

    generator = _generator_module()
    lines = generator._fuzz_text()
    for os_byte in (3, 255):
        blob = bytearray(gzip.compress(lines, mtime=0))
        blob[9] = os_byte
        path = tmp_path / f"fuzz-{os_byte}.jsonl.gz"
        path.write_bytes(bytes(blob))
        monkeypatch.setattr(generator, "FUZZ", path)
        assert generator._fuzz_is_current(), f"OS byte {os_byte} read as stale"
    stale = tmp_path / "stale.jsonl.gz"
    stale.write_bytes(gzip.compress(lines + b"{}\n", mtime=0))
    monkeypatch.setattr(generator, "FUZZ", stale)
    assert not generator._fuzz_is_current()
    stale.write_bytes(b"not gzip")
    assert not generator._fuzz_is_current()
    monkeypatch.setattr(generator, "FUZZ", tmp_path / "missing.jsonl.gz")
    assert not generator._fuzz_is_current()
    assert generator._fuzz_bytes()[9] == 255
