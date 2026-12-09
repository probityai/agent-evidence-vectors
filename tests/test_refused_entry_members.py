"""Every member a refused, withheld, dropped, denied, suppressed or blocked entry states is checked.

An entry of a record can say it did not take effect. It still states members: who wrote it,
what it was about, where it sits in the chain. A reader that returns, continues or leaves out
a check because of that state, while the entry still states a member the check would have
caught, accepts a false statement on every entry that says it did not run.

Two guards hold the Python readers to that, beside the Go tests in corpusreaders:

* the census lists, from the syntax tree of every module of the package, each if, while,
  conditional expression, comprehension filter, match case and boolean operator whose
  condition reads one of the six states, and holds the list equal to the Python rows of
  corpusreaders/testdata/refused-entry-audit.json;
* the twin test applies every edit of corpusreaders/testdata/refused-entry-edits.json to its
  case and requires the Python reader to give the code the Go reader gives.
"""

from __future__ import annotations

import ast
import importlib
import json
import shutil
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
PACKAGE = REPO / "packaging" / "agent_evidence_vectors"
AUDIT = REPO / "corpusreaders" / "testdata" / "refused-entry-audit.json"
EDITS = REPO / "corpusreaders" / "testdata" / "refused-entry-edits.json"
sys.path.insert(0, str(REPO / "packaging"))

STATE_WORDS = frozenset({"refused", "withheld", "dropped", "denied", "suppressed", "blocked"})
READ_PARENTS = (ast.Compare, ast.Subscript, ast.Call, ast.MatchValue, ast.keyword)
SEQUENCES = (ast.Tuple, ast.List, ast.Set)
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _state_literal(node: ast.AST) -> bool:
    """A string naming a state word in any case, with any surrounding whitespace, whole or as
    the last segment of a dotted member path ("outcome.refused")."""
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    word = node.value.strip().casefold()
    return word in STATE_WORDS or word.rsplit(".", 1)[-1] in STATE_WORDS


def _bool_shaped(node: ast.AST) -> bool:
    """A value that answers yes or no: a comparison, a boolean operator, a not, or bool/any/all."""
    if isinstance(node, (ast.Compare, ast.BoolOp)):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return True
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id in {"bool", "any", "all", "isinstance"})


def _literal_reads(node: ast.AST, parent: ast.AST | None, binding: bool) -> bool:
    """Whether a state literal reads a state where it sits. In a binding (a name's value) a
    state word as an element of a sequence or a key of a dict makes a table of states."""
    if parent is None or isinstance(parent, READ_PARENTS):
        return True
    if isinstance(parent, SEQUENCES):
        return binding
    if isinstance(parent, ast.Dict):
        return binding and any(key is node for key in parent.keys)
    return False


def _called(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    return node.func.attr if isinstance(node.func, ast.Attribute) else ""


class _Scope:
    """What reads an entry state where a condition sits.

    ``names`` are the module's names bound to a state read (constants such as
    ``REFUSED = "refused"`` and tables such as ``NEVER_EXAMINED``, its own or imported),
    ``helpers`` the functions whose yes-or-no answer reads one, and ``local`` the enclosing
    function's own names.
    """

    def __init__(self, names: set[str], helpers: set[str], local: set[str] | None = None):
        self.names, self.helpers, self.local = names, helpers, local or set()

    def reads(self, node: ast.AST | None, binding: bool = False) -> bool:
        return node is not None and self._walk(node, None, binding)

    def _walk(self, node: ast.AST, parent: ast.AST | None, binding: bool) -> bool:
        if isinstance(node, (ast.Lambda, *FUNCTIONS)):
            return False
        if _state_literal(node):
            return _literal_reads(node, parent, binding)
        if isinstance(node, ast.Name):
            return node.id in self.local or node.id in self.names
        if isinstance(node, ast.Attribute):
            return node.attr in STATE_WORDS or self._walk(node.value, node, binding)
        if isinstance(node, ast.Call) and _called(node) in self.helpers:
            return True
        if isinstance(node, ast.Compare) and any(
                isinstance(side, SEQUENCES) and any(map(_state_literal, side.elts))
                for side in [node.left, *node.comparators]):
            return True
        return any(self._walk(child, node, binding) for child in ast.iter_child_nodes(node))


def _targets(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for elt in target.elts for name in _targets(elt)]
    if isinstance(target, ast.Starred):
        return _targets(target.value)
    return []


def _binding(node: ast.AST) -> tuple[list[str], ast.AST] | None:
    if isinstance(node, ast.Assign):
        return [n for t in node.targets for n in _targets(t)], node.value
    if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value is not None:
        return _targets(node.target), node.value
    if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        return _targets(node.target), node.iter
    return None


def _bindings(body: ast.AST) -> list[tuple[list[str], ast.AST]]:
    """Every name bound in a function body (not inside nested functions) with its value."""
    out: list[tuple[list[str], ast.AST]] = []
    stack = list(ast.iter_child_nodes(body))
    while stack:
        node = stack.pop()
        if isinstance(node, (*FUNCTIONS, ast.Lambda, ast.ClassDef)):
            continue
        found = _binding(node)
        if found is not None:
            out.append(found)
        stack.extend(ast.iter_child_nodes(node))
    return out


def _locals(scope: _Scope, function: ast.AST) -> set[str]:
    """The fixpoint of a function's names bound to a state read."""
    local: set[str] = set()
    pairs = _bindings(function)
    changed = True
    while changed:
        changed = False
        inner = _Scope(scope.names, scope.helpers, local)
        for names, value in pairs:
            if not set(names) <= local and inner.reads(value, binding=True):
                local |= set(names)
                changed = True
    return local


def _functions(tree: ast.AST, prefix: str = "") -> Iterator[tuple[str, ast.AST]]:
    """Every function of a module with its qualified name."""
    for child in ast.iter_child_nodes(tree):
        if isinstance(child, FUNCTIONS):
            yield f"{prefix}{child.name}", child
            yield from _functions(child, f"{prefix}{child.name}.")
        elif isinstance(child, ast.ClassDef):
            yield from _functions(child, f"{prefix}{child.name}.")
        else:
            yield from _functions(child, prefix)


def _import_base(file: str, node: ast.ImportFrom) -> tuple[Path, list[str]] | None:
    if node.level:
        base = Path(file).parent
        for _ in range(node.level - 1):
            base = base.parent
        return base, (node.module or "").split(".") if node.module else []
    if (node.module or "").startswith("agent_evidence_vectors"):
        return Path("."), (node.module or "").split(".")[1:]
    return None


def _imports(file: str, tree: ast.Module, files: set[str]) -> dict[str, tuple[str, str]]:
    """The names a module imports from another module of the package: alias -> (file, name)."""
    out: dict[str, tuple[str, str]] = {}
    for node in ast.walk(tree):
        found = _import_base(file, node) if isinstance(node, ast.ImportFrom) else None
        if found is None:
            continue
        stem = found[0].joinpath(*found[1]).as_posix()
        for target in (f"{stem}.py", f"{stem}/__init__.py"):
            target = target.removeprefix("./")
            if target in files:
                out.update({a.asname or a.name: (target, a.name) for a in node.names})
    return out


def _module_names(tree: ast.Module, own: set[str], helpers: set[str]) -> bool:
    """Add the module-level names a state read is bound to; whether any was added."""
    scope = _Scope(own, helpers)
    grew = False
    for node in tree.body:
        found = _binding(node) if isinstance(node, (ast.Assign, ast.AnnAssign)) else None
        if found and not set(found[0]) <= own and scope.reads(found[1], binding=True):
            own |= set(found[0])
            grew = True
    return grew


def _module_helpers(tree: ast.Module, own: set[str], helpers: set[str]) -> bool:
    """Add the functions whose yes-or-no answer reads a state; whether any was added."""
    scope = _Scope(own, helpers)
    grew = False
    for name, function in _functions(tree):
        short = name.rsplit(".", 1)[-1]
        if short in helpers:
            continue
        returns_bool = isinstance(function.returns, ast.Name) and function.returns.id == "bool"
        inner = _Scope(own, helpers, _locals(scope, function))
        if any(isinstance(node, ast.Return) and node.value is not None
               and (returns_bool or _bool_shaped(node.value)) and inner.reads(node.value)
               for node in ast.walk(function)):
            helpers.add(short)
            grew = True
    return grew


def _package_scope(trees: dict[str, ast.Module]) -> tuple[dict[str, set[str]], set[str]]:
    """Each module's names bound to a state read (its own and those it imports) and the helpers."""
    names: dict[str, set[str]] = {file: set() for file in trees}
    helpers: set[str] = set()
    imports = {file: _imports(file, tree, set(trees)) for file, tree in trees.items()}
    changed = True
    while changed:
        changed = False
        for file, tree in trees.items():
            own = names[file]
            imported = {alias for alias, (src, name) in imports[file].items() if name in names[src]}
            if not imported <= own:
                own |= imported
                changed = True
            changed = _module_names(tree, own, helpers) or changed
            changed = _module_helpers(tree, own, helpers) or changed
    return names, helpers


def _source(node: ast.AST) -> str:
    return " ".join(ast.unparse(node).split())


TEST_KINDS = {ast.If: "if", ast.While: "while", ast.IfExp: "if-expression", ast.Assert: "assert"}


def _match_branches(node: ast.Match, inner: _Scope, seen: set[int]) -> Iterator[tuple[str, str]]:
    seen.update(id(n) for n in ast.walk(node.subject))
    subject = inner.reads(node.subject)
    for case in node.cases:
        for part in (case.pattern, case.guard):
            if part is not None:
                seen.update(id(n) for n in ast.walk(part))
        if subject or inner.reads(case.pattern) or inner.reads(case.guard):
            guard = f" if {_source(case.guard)}" if case.guard else ""
            yield "case", f"{_source(node.subject)} case {_source(case.pattern)}{guard}"


def _branch(node: ast.AST, inner: _Scope, seen: set[int]) -> Iterator[tuple[str, str]]:
    """The branches one node is, when its condition reads an entry state. A boolean operator
    inside a condition already counted is part of that condition, not a branch of its own."""
    if isinstance(node, tuple(TEST_KINDS)):
        seen.update(id(n) for n in ast.walk(node.test))
        if inner.reads(node.test):
            yield TEST_KINDS[type(node)], _source(node.test)
    elif isinstance(node, ast.comprehension):
        for test in node.ifs:
            seen.update(id(n) for n in ast.walk(test))
            if inner.reads(test):
                yield "filter", _source(test)
    elif isinstance(node, ast.Match):
        yield from _match_branches(node, inner, seen)
    elif isinstance(node, ast.BoolOp) and id(node) not in seen:
        seen.update(id(n) for n in ast.walk(node))
        if inner.reads(node):
            yield "boolean", _source(node)


def _unit_branches(unit: ast.AST, inner: _Scope) -> Iterator[tuple[str, str]]:
    seen: set[int] = set()
    queue = list(ast.iter_child_nodes(unit))
    while queue:
        node = queue.pop(0)
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            continue
        yield from _branch(node, inner, seen)
        queue.extend(ast.iter_child_nodes(node))


def census(trees: dict[str, ast.Module]) -> list[dict[str, Any]]:
    """Every conditional of the modules whose condition reads an entry state."""
    names, helpers = _package_scope(trees)
    out: list[dict[str, Any]] = []
    for file, tree in sorted(trees.items()):
        scope = _Scope(names[file], helpers)
        for name, unit in [("<module>", tree), *_functions(tree)]:
            inner = _Scope(scope.names, helpers, _locals(scope, unit))
            for kind, condition in _unit_branches(unit, inner):
                out.append({"language": "python", "file": file, "function": name, "kind": kind,
                            "condition": condition, "nth": 0})
    return _numbered(out)


def _numbered(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows.sort(key=lambda r: (r["file"], r["function"]))
    counts: Counter = Counter()
    for row in rows:
        counts[(row["file"], row["function"], row["kind"], row["condition"])] += 1
        row["nth"] = counts[(row["file"], row["function"], row["kind"], row["condition"])]
    return rows


def _parse_package() -> dict[str, ast.Module]:
    trees = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        trees[path.relative_to(PACKAGE).as_posix()] = ast.parse(path.read_text(encoding="utf-8"))
    assert len(trees) > 50, "the census is not reading the package"
    return trees


def _key(row: dict[str, Any]) -> tuple:
    return (row["language"], row["file"], row["function"], row["kind"], row["condition"],
            row["nth"])


def _audit() -> dict[str, Any]:
    assert AUDIT.is_file(), f"the audit table {AUDIT.relative_to(REPO)} does not exist"
    audit = json.loads(AUDIT.read_text(encoding="utf-8"))
    assert audit["schema"] == "refused-entry-audit/v1"
    return audit


def _row_problem(row: dict[str, Any]) -> str | None:
    if row["disposition"] not in {"checked", "effect-only", "not-entry-state"}:
        return "disposition is not checked, effect-only or not-entry-state"
    if row["disposition"] == "checked" and "::" not in row.get("test", ""):
        return "checked row names no test id"
    if row["disposition"] != "checked" and len(row.get("reason", "").split()) < 8:
        return "row gives no reason"
    if not row.get("twin"):
        return "row names no twin"
    if row["disposition"] != "not-entry-state" and not row.get("states"):
        return "row lists no member the entry states"
    return None


PLANTED = '''
REFUSED = "REFUSED"
NEVER_RAN = ("denied", "dropped")
TABLE = {"withheld": "bool"}


def get(m, k):
    return m.get(k)


def is_refused(e):
    return e.get("refused") is True


class Entry:
    def planted_method(self, e):
        if e["blocked"]:
            return ""
        return "checked"


def planted_subscript(e):
    if e["refused"]:
        return ""
    return "checked"


def planted_get(e):
    if e.get("withheld") is True:
        return ""
    return "checked"


def planted_attribute(d):
    if d.suppressed:
        return ""
    return "checked"


def planted_comparison(e):
    if get(e, "state") == "dropped":
        return ""
    return "checked"


def planted_membership(e):
    if e["state"] in ("denied", "other"):
        return ""
    return "checked"


def planted_dotted_key(e):
    if get(e, "outcome.refused") is not None:
        return ""
    return "checked"


def planted_constant(e):
    if e["state"] == REFUSED:
        return ""
    return "checked"


def planted_table(e):
    if e["state"] in NEVER_RAN:
        return ""
    return "checked"


def planted_dict_table(e):
    for name in TABLE:
        if e.get(name):
            return ""
    return "checked"


def planted_local(e):
    gone = e.get("dropped") is True
    if gone:
        return ""
    return "checked"


def planted_walrus(e):
    if (gone := e.get("dropped")):
        return gone
    return "checked"


def planted_helper(e):
    if is_refused(e):
        return ""
    return "checked"


def planted_while(entries):
    i = 0
    while i < len(entries) and not entries[i].get("blocked"):
        i += 1
    return i


def planted_if_expression(e):
    return "" if e.get(" Refused ") else "checked"


def planted_filter(entries):
    return [e for e in entries if not e.get("withheld")]


def planted_match(e):
    match e.get("state"):
        case "suppressed":
            return ""
    return "checked"


def planted_boolean(e):
    return e.get("refused") is not True and e.get("value") == "ok"


def planted_keyword(e):
    if get(m=e, k="denied"):
        return ""
    return "checked"
'''

NOT_PLANTED = '''
def not_state_error(exc):
    refused = getattr(exc, "code", None)
    if refused:
        return "x"
    return ""


def not_state_returned_decision(ok):
    if not ok:
        return {"decision": "refused", "reason": "r"}
    return {"decision": "allowed"}


def not_state_message(ok):
    if not ok:
        return "the call was refused"
    return ""


def not_state_output(out, code):
    out["checks"] = {"refused": code}
    if out:
        return out
    return None
'''


def test_every_python_refused_entry_branch_is_in_the_audit_table_and_a_planted_one_is_found(
) -> None:
    planted = ast.parse(PLANTED)
    found = {row["function"] for row in census({"planted.py": planted})}
    wanted = {name for name, _ in _functions(planted)
              if name.rsplit(".", 1)[-1].startswith("planted_")}
    assert wanted - found == set(), f"the census misses planted {sorted(wanted - found)}"
    assert len(wanted) >= 18
    clean = census({"clean.py": ast.parse(NOT_PLANTED)})
    assert clean == [], f"the census reads as entry state what is not: {clean}"

    rows = [row for row in _audit()["rows"] if row["language"] == "python"]
    problems = [(row, _row_problem(row)) for row in rows if _row_problem(row)]
    assert problems == [], problems
    want = Counter(_key(row) for row in rows)
    have = Counter(_key(row) for row in census(_parse_package()))
    missing = sorted(have - want)
    stale = sorted(want - have)
    assert missing == [], f"refused-entry branches with no audit row: {missing}"
    assert stale == [], f"audit rows no branch matches: {stale}"


def test_the_audit_document_is_generated_from_the_table() -> None:
    script = REPO / "scripts" / "gen-refused-entry-audit.py"
    result = subprocess.run([sys.executable, str(script), "--check"], capture_output=True,
                            text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


# ---- the twin: the Python reader gives the Go code on every shared edit ----------------------


def _edits() -> list[dict[str, Any]]:
    table = json.loads(EDITS.read_text(encoding="utf-8"))
    assert table["schema"] == "refused-entry-edits/v1"
    return [edit for edit in table["edits"] if edit["twin"].endswith(".py")]


def _parent(doc: Any, path: list) -> tuple[Any, Any]:
    for step in path[:-1]:
        doc = doc[step]
    return doc, path[-1]


def _apply(doc: dict[str, Any], op: dict[str, Any]) -> None:
    entries = doc.get("entries")
    if op["op"] == "set":
        parent, last = _parent(doc, op["path"])
        parent[last] = json.loads(json.dumps(op["value"]))
    elif op["op"] == "copy":
        source, key = _parent(doc, op["from"])
        parent, last = _parent(doc, op["path"])
        parent[last] = json.loads(json.dumps(source[key]))
    elif op["op"] == "delete":
        parent, last = _parent(doc, op["path"])
        del parent[last]
    elif op["op"] == "move":
        moved = entries.pop(op["from"][1])
        entries.insert(op["path"][1], moved)
        moved["at"] = entries[op["path"][1] - 1]["at"]
    elif op["op"] == "repeat":
        index = op["path"][1]
        entries.insert(index + 1, json.loads(json.dumps(entries[index])))
    else:
        raise AssertionError(f"unknown op {op['op']}")


def _rechain(module: Any, record: dict[str, Any], receipt: dict[str, Any] | None) -> None:
    entries = record["entries"]
    for index, entry in enumerate(entries):
        entry["seq"] = index
        if index:
            entry["prev"] = module.digest(entries[index - 1])
    if receipt is not None:
        receipt["journal"]["head"] = module.digest(entries[-1])
        receipt["journal"]["entries"] = len(entries)


def _stage(edit: dict[str, Any], module: Any, tmp_path: Path) -> Path:
    source = REPO / "corpora" / edit["corpus"]
    member = tmp_path / edit["corpus"] / "cases" / edit["member"]
    shutil.copytree(source / "cases" / edit["member"], member)
    for top in source.iterdir():  # a reader may read the manifest or a registry beside it
        if top.is_file():
            shutil.copy2(top, tmp_path / edit["corpus"] / top.name)
    doc = json.loads((member / edit["file"]).read_text(encoding="utf-8"))
    for op in edit["ops"]:
        _apply(doc, op)
    receipt_path = member / "receipt.json"
    receipt = None
    if edit["file"] == "record.json" and receipt_path.is_file():
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    if edit.get("cut"):
        doc["entries"] = doc["entries"][: edit["cut"]]
        receipt_path.unlink(missing_ok=True)
        receipt = None
    if edit["rechain"] == "containment-journal":
        _rechain(module, doc, receipt)
    (member / edit["file"]).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    if receipt is not None:
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return member / "record.json"


def _wants(want: str, got: str) -> bool:
    return got.startswith(want[:-1]) if want.endswith("/*") else got == want


@pytest.mark.parametrize("edit", _edits(), ids=lambda edit: edit["id"])
def test_the_python_twin_gives_the_go_code_on_every_shared_edit(
        edit: dict[str, Any], tmp_path: Path) -> None:
    module = importlib.import_module(f"agent_evidence_vectors.{Path(edit['twin']).stem}")
    answer = module.verify(_stage(edit, module, tmp_path))
    got = f"{answer['decision']}/{answer['reason']}"
    assert _wants(edit["want"], got), f"{edit['id']}: Go gives {edit['want']}, Python {got}"


def test_every_shared_edit_has_a_python_twin() -> None:
    table = json.loads(EDITS.read_text(encoding="utf-8"))
    lonely = [edit["id"] for edit in table["edits"] if not edit["twin"].endswith(".py")
              and not edit["twin"].startswith("none: ")]
    assert lonely == [], f"edits naming neither a Python twin nor why there is none: {lonely}"
    assert len(_edits()) >= 10
