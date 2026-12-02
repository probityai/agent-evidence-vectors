"""No Python reader decodes JSON except through ``strictjson``.

An ``ast`` walk over ``packaging/`` refuses a call of ``json.loads``, ``json.load`` or
``json.JSONDecoder`` and a call of ``.raw_decode``, however the module is named or imported,
outside ``strictjson.py``. One call is not a decode of untrusted text and is admitted: the
argument is a ``json.dumps(...)`` call, a deep copy of a value this code made.

A reader that keeps a call must say why in ``OWN_DECODER``. Each entry names a function and
the reason, and the test fails on an entry that no longer matches a call, so the list cannot
outlive the call it excuses. Fixtures under ``tests/data/strict-decode-lint/`` break each rule
and the test shows the lint refuses them.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "data" / "strict-decode-lint"

#: (file, function) -> why the call stays on the plain ``json`` module. Each is a parser of
#: its own: the Go twin reads the same bytes with a parser of its own too, and a move onto
#: ``strictjson.loads`` changes a committed verdict or breaks a test that owns the refusal.
OWN_DECODER = {
    ("packaging/agent_evidence_vectors/a2ajcs.py", "parse"): (
        "The A2A JCS corpus reads NaN and Infinity and refuses them at canonicalization, under "
        "the reason its number-serialization vectors (A5-REJECT-016 to 018) expect, and "
        "refuses numbers as a2ajcs.Refusal, which scripts/jcs-drift-vectors-test.py catches."
    ),
    ("packaging/agent_evidence_vectors/catalogtrust.py", "strict_loads"): (
        "The catalog's own parser, nested at 64 and with its own codes: it keeps a lone "
        "surrogate so the RFC 8785 writer refuses it as no_canonical_form, which the committed "
        "member reject-lone-surrogate expects, as its Go twin ctParse does."
    ),
    ("packaging/agent_evidence_vectors/containmentjournal.py", "_strict_load"): (
        "A flag-and-continue read: a repeat, a float or a constant marks the record and the "
        "judge still needs the parsed record to name contract_id_missing ahead of "
        "record_not_canonical, as Go's cjStrict does."
    ),
    ("packaging/run_vectors.py", "_statement_strict_fault"): (
        "Reports whether the statement repeats a member and promotes only what the Go rail's "
        "aee/types.go promotes; number faults are deliberately not promoted there."
    ),
}


def _is_json_module(node: ast.expr, aliases: set[str]) -> bool:
    return isinstance(node, ast.Name) and node.id in aliases


def lint_source(text: str, rel: str) -> tuple[list[str], set[tuple[str, str]]]:
    """The refused calls of one source as ``path:line in function``, and the (file,
    function) pairs of every call the allowlist could excuse."""
    tree = ast.parse(text)
    module_names: set[str] = set()
    function_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            module_names |= {a.asname or a.name for a in node.names if a.name == "json"}
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            function_names |= {
                a.asname or a.name for a in node.names if a.name in ("load", "loads", "JSONDecoder")
            }
    owner: dict[ast.AST, str] = {}
    functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    for function in sorted(functions, key=lambda f: (f.end_lineno or 0) - f.lineno, reverse=True):
        for node in ast.walk(function):  # innermost function written last, so it wins
            owner[node] = function.name
    refused: list[str] = []
    calls: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        decode = (
            isinstance(func, ast.Attribute)
            and (
                (_is_json_module(func.value, module_names) and func.attr in (
                    "load", "loads", "JSONDecoder"))
                or func.attr == "raw_decode"
            )
        ) or (isinstance(func, ast.Name) and func.id in function_names)
        if not decode:
            continue
        if node.args and ast.unparse(node.args[0]).startswith("json.dumps("):
            continue  # a deep copy of our own value
        name = owner.get(node, "<module>")
        calls.add((rel, name))
        if (rel, name) not in OWN_DECODER:
            refused.append(f"{rel}:{node.lineno} in {name}")
    return refused, calls


def _package_sources() -> list[Path]:
    package = REPO / "packaging"
    return sorted(p for p in package.rglob("*.py") if p.name != "strictjson.py")


def test_no_reader_decodes_json_outside_strictjson() -> None:
    found: list[str] = []
    for source in _package_sources():
        rel = source.relative_to(REPO).as_posix()
        refused, _ = lint_source(source.read_text(encoding="utf-8"), rel)
        found += refused
    assert found == [], "\n".join(found)


def test_every_allowlist_entry_still_names_a_call() -> None:
    live: set[tuple[str, str]] = set()
    for source in _package_sources():
        rel = source.relative_to(REPO).as_posix()
        live |= lint_source(source.read_text(encoding="utf-8"), rel)[1]
    stale = sorted(set(OWN_DECODER) - live)
    assert stale == [], f"allowlist entries that name no call: {stale}"


@pytest.mark.parametrize(
    "fixture",
    ["bare_loads", "bare_load", "raw_decode", "from_import", "aliased", "hooks_are_not_enough"],
)
def test_the_lint_refuses_each_fixture(fixture: str) -> None:
    path = FIXTURES / f"{fixture}.py"
    refused, _ = lint_source(path.read_text(encoding="utf-8"), f"fixtures/{fixture}.py")
    assert len(refused) == 1, refused


def test_the_lint_admits_a_deep_copy_of_our_own_value() -> None:
    path = FIXTURES / "deep_copy_ok.py"
    assert lint_source(path.read_text(encoding="utf-8"), "fixtures/deep_copy_ok.py")[0] == []
