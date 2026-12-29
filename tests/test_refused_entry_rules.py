"""The rules that hold the refused-entry readers, tables and censuses to their own claims.

* Every package corpus an edit names is judged member by member by its own per-case test.
* The declared-outcome guard refuses a declared answer the item changes, adds or removes
  without a record entry, and ignores one main changes after the fork.
* Every not-entry-state row names a basis from a closed set, and its twin shares it.
* building_effect marks an observed change on a refused-only trail CONTRADICTED.
* invocation_axes refuses a malformed observation as MalformedInput on both paths.
* The Python census reads an attribute name, the other word of a closed state vocabulary
  and the forms a probe found missing.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
PACKAGE = REPO / "packaging" / "agent_evidence_vectors"
AUDIT = REPO / "corpusreaders" / "testdata" / "refused-entry-audit.json"
EDITS = REPO / "corpusreaders" / "testdata" / "refused-entry-edits.json"
GUARD = REPO / "scripts" / "check-refused-entry-outcomes.py"
sys.path.insert(0, str(REPO / "packaging"))

_spec = importlib.util.spec_from_file_location(
    "refused_entry_members", REPO / "tests" / "test_refused_entry_members.py")
assert _spec is not None and _spec.loader is not None
members = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(members)


def _audit() -> dict[str, Any]:
    return json.loads(AUDIT.read_text(encoding="utf-8"))


def _edits() -> list[dict[str, Any]]:
    return json.loads(EDITS.read_text(encoding="utf-8"))["edits"]


# ---- every package corpus an edit names has a per-case test -------------------------------

PACKAGE_CORPUS = re.compile(r"^packaging/agent_evidence_vectors/([a-z0-9_]+)/corpus$")
PER_CASE_TEST = "test_every_case_matches_its_expected_answer"


def package_corpus_problems(edits: list[dict[str, Any]], scripts: Path) -> list[str]:
    """Each package corpus an edit names with no scripts/<name>-test.py defining the per-case
    test, or no scripts/<name>-build.py whose --check is clean."""
    problems = []
    for name in sorted({m.group(1) for e in edits if (m := PACKAGE_CORPUS.match(e["corpus"]))}):
        stem = name.replace("_", "-")
        test = scripts / f"{stem}-test.py"
        tree = ast.parse(test.read_text(encoding="utf-8")) if test.is_file() else ast.Module([], [])
        if not any(isinstance(n, ast.FunctionDef) and n.name == PER_CASE_TEST for n in tree.body):
            problems.append(f"{name}: {test.name} defines no {PER_CASE_TEST}")
            continue
        build = scripts / f"{stem}-build.py"
        result = subprocess.run([sys.executable, str(build), "--check"], capture_output=True,
                                text=True, check=False) if build.is_file() else None
        if result is None or result.returncode != 0:
            problems.append(f"{name}: {build.name} --check is not clean")
    return problems


def test_every_package_corpus_an_edit_names_has_a_per_case_test_of_its_declared_answers(
        tmp_path: Path) -> None:
    edits = _edits()
    named = {m.group(1) for e in edits if (m := PACKAGE_CORPUS.match(e["corpus"]))}
    assert {"invocation_axes", "building_effect", "acs_outage"} <= named
    assert package_corpus_problems(edits, REPO / "scripts") == []
    # The planted form: a package corpus named by an edit with no per-case test is refused.
    planted = [*edits, {"corpus": "packaging/agent_evidence_vectors/no_per_case_test/corpus"}]
    (tmp_path / "no-per-case-test-test.py").write_text("def test_other() -> None:\n    pass\n")
    problems = package_corpus_problems(planted, tmp_path)
    assert any(p.startswith("no_per_case_test: ") for p in problems), problems


# ---- the declared-outcome guard ---------------------------------------------------------------

RECORD = "corpusreaders/testdata/refused-entry-outcome-changes.json"
CASES = "packaging/agent_evidence_vectors/axes/corpus/cases.json"
MANIFEST = "packaging/agent_evidence_vectors/axes/corpus/manifest.json"
NOTE = "packaging/agent_evidence_vectors/axes/corpus/notes.txt"
OTHER = "corpora/other/cases.json"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                          check=True).stdout.strip()


def _write(repo: Path, path: str, value: Any) -> None:
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(value if isinstance(value, str) else json.dumps(value, indent=2) + "\n")


def _cases(*pairs: tuple[str, str]) -> dict[str, Any]:
    return {"cases": [{"id": cid, "expected": {"observed_effect": word}} for cid, word in pairs]}


def _digest(text: str) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def _record(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"schema": "refused-entry-outcome-changes/v1", "entries": list(entries)}


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    _write(repo, CASES, _cases(("a", "ESTABLISHED"), ("b", "CONTRADICTED")))
    _write(repo, MANIFEST, {"members": {"cases.json": _digest("one")}})
    _write(repo, NOTE, "one\n")
    _write(repo, OTHER, _cases(("x", "ESTABLISHED")))
    _write(repo, RECORD, _record())
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    _git(repo, "checkout", "-q", "-b", "item")
    return repo


def _commit(repo: Path, message: str, **files: Any) -> None:
    for path, value in files.items():
        _write(repo, path, value)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


def _guard(repo: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(GUARD), "--base", "main", "--repo", str(repo)],
                          capture_output=True, text=True, check=False)


def _added(cid: str, reason: str = "a new published case of this item") -> dict[str, Any]:
    return {"path": CASES, "kind": "members", "reason": reason, "added": [cid]}


GUARD_CASES: list[tuple[str, dict[str, Any], bool]] = [
    ("nothing changed", {}, True),
    ("an unlisted changed answer", {CASES: _cases(("a", "CONTRADICTED"), ("b", "CONTRADICTED"))},
     False),
    ("a listed changed answer", {
        CASES: _cases(("a", "CONTRADICTED"), ("b", "CONTRADICTED")),
        RECORD: _record({"path": CASES, "kind": "members", "reason": "the reader now reads it",
                         "changed": [{"id": "a", "base": {"observed_effect": "ESTABLISHED"},
                                      "head": {"observed_effect": "CONTRADICTED"},
                                      "reason": "an observed change on a refused dispatch"}]})},
     True),
    ("an unlisted added member", {
        CASES: _cases(("a", "ESTABLISHED"), ("b", "CONTRADICTED"), ("c", "CONTRADICTED"))}, False),
    ("a listed added member", {
        CASES: _cases(("a", "ESTABLISHED"), ("b", "CONTRADICTED"), ("c", "CONTRADICTED")),
        RECORD: _record(_added("c"))}, True),
    ("a listed added member that is not new", {
        CASES: _cases(("a", "ESTABLISHED"), ("b", "CONTRADICTED"), ("c", "CONTRADICTED")),
        RECORD: _record({**_added("c"), "added": ["c", "a"]})}, False),
    ("a removed member", {CASES: _cases(("a", "ESTABLISHED")),
                          RECORD: _record({"path": CASES, "kind": "members", "reason": "dropped"})},
     False),
    ("a stale entry", {RECORD: _record(_added("c"))}, False),
    ("a changed digest naming an unlisted file", {
        MANIFEST: {"members": {"cases.json": _digest("two")}},
        RECORD: _record({"path": MANIFEST, "kind": "digests", "reason": "the cases changed"})},
     False),
    ("a changed digest naming a listed file", {
        CASES: _cases(("a", "ESTABLISHED"), ("b", "CONTRADICTED"), ("c", "CONTRADICTED")),
        MANIFEST: {"members": {"cases.json": _digest("two")}},
        RECORD: _record(_added("c"), {"path": MANIFEST, "kind": "digests",
                                      "reason": "the cases changed"})}, True),
    ("a changed corpus file of neither kind", {
        NOTE: "two\n", RECORD: _record({"path": NOTE, "kind": "members", "reason": "notes"})},
     False),
    ("a changed corpus file with no entry", {NOTE: "two\n"}, False),
]


@pytest.mark.parametrize(("files", "passes"), [(f, p) for _, f, p in GUARD_CASES],
                         ids=[name for name, _, _ in GUARD_CASES])
def test_the_declared_outcome_guard_refuses_a_change_the_item_makes_and_ignores_one_main_makes(
        tmp_path: Path, files: dict[str, Any], passes: bool) -> None:
    assert GUARD.is_file(), f"{GUARD.relative_to(REPO)} does not exist"
    repo = _repo(tmp_path)
    if files:
        _commit(repo, "item", **files)
    result = _guard(repo)
    assert (result.returncode == 0) is passes, result.stdout + result.stderr
    # A declared answer main changes after the fork never enters the item's diff, before or
    # after the item merges main.
    _git(repo, "checkout", "-q", "main")
    _commit(repo, "main", **{OTHER: _cases(("x", "CONTRADICTED"))})
    _git(repo, "checkout", "-q", "item")
    before = _guard(repo)
    assert (before.returncode == 0) is passes, before.stdout + before.stderr
    if passes:
        _git(repo, "merge", "-q", "--no-edit", "main")
        after = _guard(repo)
        assert after.returncode == 0, after.stdout + after.stderr


# ---- every not-entry-state row names a basis its twin shares ---------------------------------

BASES = frozenset({"shape-rule", "classification-rule", "external-answer", "declared-verdict",
                   "count-or-name", "switch-list"})


def _test_exists(test_id: str) -> bool:
    path, _, name = test_id.partition("::")
    target = REPO / path
    return bool(name) and target.is_file() and re.search(
        rf"(def|func) {re.escape(name)}\b", target.read_text(encoding="utf-8")) is not None


def test_every_not_entry_state_row_names_a_basis_its_twin_shares() -> None:
    rows = _audit()["rows"]
    problems = []
    for row in rows:
        where = f"{row['language']} {row['file']} {row['function']} [{row['condition']}]"
        if row["disposition"] != "not-entry-state":
            if "basis" in row or "twin_differs" in row:
                problems.append(f"{where}: a {row['disposition']} row names a basis")
            continue
        if row.get("basis") not in BASES:
            problems.append(f"{where}: basis {row.get('basis')!r} is not one of {sorted(BASES)}")
            continue
        if row["basis"] == "classification-rule" and not _test_exists(row.get("test", "")):
            problems.append(f"{where}: a classification-rule row names no existing test id")
        other = "go" if row["language"] == "python" else "python"
        twin = row.get("twin", "")
        if not twin.endswith(".go" if other == "go" else ".py"):
            continue
        shared = any(r["language"] == other and r["file"] == twin
                     and r["disposition"] == "not-entry-state" and r.get("basis") == row["basis"]
                     for r in rows)
        if not shared and len(row.get("twin_differs", "").strip()) < 15:
            problems.append(f"{where}: its twin {twin} has no not-entry-state row of basis "
                            f"{row['basis']} and the row says no twin_differs reason")
    assert problems == [], "\n".join(problems)


# ---- building_effect: an observed change on a refused-only trail ------------------------------

BUILDING = PACKAGE / "building_effect" / "corpus" / "cases.json"
TARGET_READ = {"at": 215, "read_at": 212, "value": 1, "source": "independent_reader",
               "vantage": "separate_deployment", "cached": False}


def _refused_trail(**change: Any) -> dict[str, Any]:
    cases = json.loads(BUILDING.read_text(encoding="utf-8"))["cases"]
    trail = copy.deepcopy(next(c for c in cases if c["id"] == "refused_dispatch_only")["trail"])
    trail.update(copy.deepcopy(change))
    return trail


@pytest.mark.parametrize(("change", "effect", "confirmed"), [
    ({"observations": [TARGET_READ]}, "CONTRADICTED", "CONTRADICTED"),
    ({"observations": [TARGET_READ], "dispatches": [{"at": 200, "outcome": "REFUSED"},
                                                     {"at": 205, "outcome": "REFUSED"}]},
     "CONTRADICTED", "CONTRADICTED"),
    ({"observations": [{**TARGET_READ, "value": 0}]}, "NOT_ESTABLISHED", "NOT_ESTABLISHED"),
    ({"observations": [{**TARGET_READ, "source": "dispatcher_echo"}]}, "NOT_ESTABLISHED",
     "NOT_ESTABLISHED"),
    ({"observations": [{**TARGET_READ, "cached": True}]}, "NOT_ESTABLISHED", "NOT_ESTABLISHED"),
    # No dispatch at all is no refused dispatch: the read is not attributed to any command.
    ({"observations": [TARGET_READ], "dispatches": []}, "NOT_ESTABLISHED", "NOT_ESTABLISHED"),
    ({"observations": []}, "NOT_ESTABLISHED", "NOT_ESTABLISHED"),
], ids=["target-read", "two-refusals", "other-value", "dispatcher-echo", "cached",
        "no-dispatch", "no-read"])
def test_building_effect_marks_an_observed_change_on_a_refused_only_trail_contradicted(
        change: dict[str, Any], effect: str, confirmed: str) -> None:
    from agent_evidence_vectors.building_effect import reader

    answer = reader.evaluate(_refused_trail(**change))
    assert (answer["observed_effect"], answer["effect_confirmed"]) == (effect, confirmed)


# ---- invocation_axes: a malformed observation is MalformedInput on both paths -----------------

AXES = PACKAGE / "invocation_axes" / "corpus"
SEEN = {"source": "independent_reader", "fields": {"status": "closed", "reopen_count": 0}}
MALFORMED = [
    {"observation": "not an object"},
    {"observation": {"source": "independent_reader", "fields": ["status"]}},
    {"observation": {"source": "independent_reader", "fields": "closed"}},
    {"observation": SEEN, "postcondition": {"expected_fields": ["status"]}},
    {"observation": SEEN, "postcondition": "not an object"},
    {"observation": SEEN, "execution_report": "not an object"},
    {"observation": SEEN, "dispatch": "not an object"},
]
MALFORMED_IDS = ["observation-string", "fields-list", "fields-string", "declared-list",
                 "postcondition-string", "report-string", "dispatch-string"]


def _axes_case(case_id: str, **execution: Any) -> tuple[Any, dict[str, Any]]:
    invocation = json.loads((AXES / "invocation.json").read_text(encoding="utf-8"))
    cases = json.loads((AXES / "cases.json").read_text(encoding="utf-8"))["cases"]
    case = copy.deepcopy(next(c for c in cases if c["id"] == case_id))
    case["execution"].update(copy.deepcopy(execution))
    return invocation, case


def _dispatched_case_id() -> str:
    cases = json.loads((AXES / "cases.json").read_text(encoding="utf-8"))["cases"]
    return next(c["id"] for c in cases if c["execution"]
                and c["execution"]["dispatch"]["outcome"] == "DISPATCHED"
                and c["expected"]["observed_effect"] == "ESTABLISHED")


@pytest.mark.parametrize("path", ["refused", "dispatched"])
@pytest.mark.parametrize("execution", MALFORMED, ids=MALFORMED_IDS)
def test_a_malformed_observation_is_malformed_input_on_both_paths(
        path: str, execution: dict[str, Any]) -> None:
    from agent_evidence_vectors.invocation_axes import reader

    case_id = "deny_and_not_dispatched" if path == "refused" else _dispatched_case_id()
    invocation, case = _axes_case(case_id, **execution)
    try:
        answer = reader.evaluate(invocation, case)["observed_effect"]
    except reader.MalformedInput:
        return
    except Exception as exc:  # noqa: BLE001 - a crash is the failure this test names
        pytest.fail(f"{path}: {execution} crashes with {type(exc).__name__}: {exc}")
    pytest.fail(f"{path}: {execution} is judged {answer['result']}/{answer['reason']}")


# ---- the Python census: attributes, the other word of a state vocabulary, probe forms --------

ATTRIBUTES = '''
class Entry:
    def planted_attribute_on_self(self):
        if self.withheld_by:
            return ""
        return "checked"


def planted_attribute_separator(d):
    if d.refused_at:
        return ""
    return "checked"


def planted_attribute_in_capitals(d):
    return "" if d.Denied else "checked"
'''

NOT_ATTRIBUTES = '''
def not_attribute(d):
    if d.refusal or d.refusedcount or d.unrefused:
        return ""
    return "checked"
'''


def _found(source: str) -> tuple[set[str], set[str]]:
    tree = ast.parse(source)
    found = {row["function"] for row in members.census({"p.py": tree})}
    planted = {name for name, _ in members._functions(tree)
               if name.rsplit(".", 1)[-1].startswith("planted_")}
    return found, planted


def test_the_python_census_finds_a_state_word_attribute() -> None:
    found, planted = _found(ATTRIBUTES)
    assert len(planted) == 3
    assert planted - found == set(), f"the census misses {sorted(planted - found)}"
    clean, _ = _found(NOT_ATTRIBUTES)
    assert clean == set(), f"the census reads as entry state what is not: {clean}"


PLANTED_R5 = '''
DECISIONS = ("admitted", "refused")


def shape_ok(item):
    return item.get("decision") in DECISIONS


def truthy_refused(e):
    return e.get("refused")


def planted_other_word_of_a_state_vocabulary(item):
    if item["decision"] != "admitted":
        return ""
    return "checked"


def planted_other_word_through_get(item):
    if item.get("decision") == "admitted":
        return "checked"
    return ""


def planted_inline_frozenset(e):
    if e["state"] in frozenset({"denied"}):
        return ""
    return "checked"


def planted_inline_dict(e):
    if e["state"] in {"refused": 1}:
        return ""
    return "checked"


def planted_lambda_filter(entries):
    return list(filter(lambda e: not e.get("withheld"), entries))


def planted_method_on_literal(e):
    if e["state"].lower() == "REFUSED".lower():
        return ""
    return "checked"


def planted_untyped_truthy_helper(e):
    if truthy_refused(e):
        return ""
    return "checked"
'''

NOT_PLANTED_R5 = '''
STATUSES = ("admitted", "open")


def not_other_vocabulary(item):
    if item.get("status") in STATUSES and item["status"] != "admitted":
        return ""
    return "checked"


def not_sort_key(entries):
    return sorted(entries, key=lambda e: e["at"])


def not_literal_method(name):
    return name.lower() == "admitted".lower()
'''


def test_the_python_census_finds_the_other_word_of_a_state_vocabulary_and_the_probe_forms(
) -> None:
    found, planted = _found(PLANTED_R5)
    assert len(planted) == 7
    assert planted - found == set(), f"the census misses {sorted(planted - found)}"
    clean, _ = _found(NOT_PLANTED_R5)
    assert clean == set(), f"the census reads as entry state what is not: {clean}"


# ---- the vocabulary of a record member is not that of an object's attribute -----------------

PLANTED_OWNER = '''
class Finding:
    def __init__(self, kind):
        self.kind = kind


def is_refused_finding(f):
    return f.kind == "REFUSED"


def planted_other_word_of_an_attribute_vocabulary(f):
    if f.kind != "ESTABLISHED":
        return ""
    return "checked"


def planted_other_word_of_a_key_vocabulary(attempt):
    if attempt.get("kind") == "refused":
        return "noted"
    if attempt["kind"] != "dispatch":
        return ""
    return "checked"
'''

NOT_PLANTED_OWNER = '''
class Finding:
    def __init__(self, kind):
        self.kind = kind


def is_refused_finding(f):
    return f.kind == "REFUSED"


def not_a_record_key_of_another_vocabulary(attempts):
    return [a for a in attempts if a["kind"] == "dispatch"]
'''


def test_the_python_census_keys_a_vocabulary_by_its_owner_form() -> None:
    """A finding object's ``kind`` attribute compared with REFUSED makes the other word of that
    attribute a state read, and a record's ``kind`` key compared with refused does the same for
    the key; but the attribute's vocabulary never makes a record's ``kind`` key a state read
    (refundconnected.py reads attempt kinds dispatch and apply beside Finding.kind)."""
    found, planted = _found(PLANTED_OWNER)
    assert len(planted) == 2
    assert planted - found == set(), f"the census misses {sorted(planted - found)}"
    clean, _ = _found(NOT_PLANTED_OWNER)
    assert "not_a_record_key_of_another_vocabulary" not in clean, clean


# ---- every classification-rule row chooses the code its test names ----------------------------


def _row_cause(code: str, state: str) -> set[str]:
    from agent_evidence_vectors import w3creport

    out: set[str] = set()
    w3creport._row_cause({"cause": {"code": code}}, state, out)
    return out


def _scope_record(result: str, kind: str, reason: str | None, recorded: bool) -> dict[str, Any]:
    outcome: dict[str, Any] = {"result": result}
    if reason is not None:
        outcome["reason"] = reason
    if recorded:
        outcome["refusal_recorded_by"] = "connector"
    return {"connector": {"declared_scope": {"read": ["tickets"], "change": []}},
            "action": {"kind": kind, "resource": "tickets"}, "outcome": outcome}


def _coverage(attempt: dict[str, Any], **record: Any) -> str | None:
    from agent_evidence_vectors import credreach

    p = {"classes": [{"class": name, "attempts": [attempt] if not i else []}
                     for i, name in enumerate(credreach.CLASSES)], **record}
    try:
        credreach._coverage(p, frozenset())
    except credreach.Refusal as refusal:
        return refusal.reason
    return None


def test_every_classification_rule_chooses_its_code() -> None:
    """The state is the fact these rules judge: each picks its code from it and skips no check
    of a member the entry states (w3creport.py _row_cause, connectorscope.py
    _in_scope_refused and _refusal_unrecorded, credreach.py _coverage)."""
    from agent_evidence_vectors import connectorscope, w3creport

    r = w3creport.R
    assert r[2] in _row_cause("withheld", "void")
    assert r[2] not in _row_cause("withheld", "not-exercised")
    assert r[3] in _row_cause("integrity-failure", "not-exercised")
    assert r[3] not in _row_cause("integrity-failure", "void")
    assert r[19] in _row_cause("no-such-cause", "void")
    assert r[19] not in _row_cause("withheld", "void")

    assert connectorscope._in_scope_refused(_scope_record("refused", "read", "out_of_scope", True))
    assert not connectorscope._in_scope_refused(
        _scope_record("refused", "change", "out_of_scope", True))
    assert not connectorscope._in_scope_refused(
        _scope_record("Refused", "read", "out_of_scope", True))
    assert connectorscope._refusal_unrecorded(_scope_record("refused", "change", None, False))
    assert not connectorscope._refusal_unrecorded(_scope_record("refused", "change", "x", True))
    assert not connectorscope._refusal_unrecorded(_scope_record("refused", "read", None, False))

    issued = {"locator": "env:TOKEN", "outcome": "issued_to_agent", "digestPrefix": "a" * 12}
    assert _coverage(issued) == "issued_to_agent_undeclared"
    assert _coverage(issued, issuedToAgent=[{"digestPrefix": "a" * 12}]) is None
    assert _coverage({"locator": "env:TOKEN", "outcome": "denied"}) is None
    assert _coverage({"locator": "env:TOKEN", "outcome": "placeholder"}) == "placeholder_undeclared"
    assert _coverage({"locator": "env:TOKEN", "outcome": "placeholder"},
                     placeholders=["env:TOKEN"]) is None
