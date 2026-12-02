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


def _is_decode(func: ast.expr, module_names: set[str], function_names: set[str]) -> bool:
    """Whether a call's callee decodes JSON: a ``json`` function, ``.raw_decode``, or a name
    imported from ``json``."""
    if isinstance(func, ast.Attribute):
        if func.attr == "raw_decode":
            return True
        return _is_json_module(func.value, module_names) and func.attr in (
            "load",
            "loads",
            "JSONDecoder",
        )
    return isinstance(func, ast.Name) and func.id in function_names


def _is_covered(call: ast.Call, module_names: set[str], function_names: set[str]) -> bool:
    """A decode call that is not a site of its own: the outer ``.raw_decode`` of
    ``json.JSONDecoder().raw_decode(x)`` (its constructor call is the one site), or a deep copy
    of a value this code made, ``json.loads(json.dumps(...))``."""
    func = call.func
    if (
        isinstance(func, ast.Attribute)
        and func.attr == "raw_decode"
        and isinstance(func.value, ast.Call)
        and _is_decode(func.value.func, module_names, function_names)
    ):
        return True
    return bool(call.args) and ast.unparse(call.args[0]).startswith("json.dumps(")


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
        if not isinstance(node, ast.Call) or not _is_decode(
            node.func, module_names, function_names
        ):
            continue
        if _is_covered(node, module_names, function_names):
            continue
        name = owner.get(node, "<module>")
        calls.add((rel, name))
        if (rel, name) not in OWN_DECODER:
            refused.append(f"{rel}:{node.lineno}:{node.col_offset} in {name}")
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


@pytest.mark.parametrize(
    "fixture",
    sorted(p.stem for p in FIXTURES.glob("*.py")),
)
def test_no_fixture_reports_a_site_twice(fixture: str) -> None:
    path = FIXTURES / f"{fixture}.py"
    refused, _ = lint_source(path.read_text(encoding="utf-8"), f"fixtures/{fixture}.py")
    assert len(refused) == len(set(refused)), refused


def test_the_real_package_reports_no_site_twice() -> None:
    found: list[str] = []
    for source in _package_sources():
        rel = source.relative_to(REPO).as_posix()
        found += lint_source(source.read_text(encoding="utf-8"), rel)[0]
    assert len(found) == len(set(found)), found


def test_a_decoder_built_then_called_is_two_sites_and_nested_decodes_are_two() -> None:
    source = (
        "import json\n"
        "d = json.JSONDecoder()\n"
        "def f(t):\n"
        "    return d.raw_decode(t)\n"
        "def g(t):\n"
        "    return json.loads(json.loads(t))\n"
    )
    refused, _ = lint_source(source, "x.py")
    assert len(refused) == len(set(refused)) == 4, refused


def test_the_lint_admits_a_deep_copy_of_our_own_value() -> None:
    path = FIXTURES / "deep_copy_ok.py"
    assert lint_source(path.read_text(encoding="utf-8"), "fixtures/deep_copy_ok.py")[0] == []
