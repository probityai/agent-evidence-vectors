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
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
PACKAGE = REPO / "packaging" / "agent_evidence_vectors"
AUDIT = REPO / "corpusreaders" / "testdata" / "refused-entry-audit.json"
EDITS = REPO / "corpusreaders" / "testdata" / "refused-entry-edits.json"
sys.path.insert(0, str(REPO / "packaging"))

STATE_WORDS = frozenset({"refused", "withheld", "dropped", "denied", "suppressed", "blocked"})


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


class _Scope:
    """What reads an entry state where a condition sits.

    ``names`` are the package's module-level names bound to a state read (constants such as
    ``REFUSED = "refused"`` and tables such as ``NEVER_EXAMINED``), ``helpers`` the functions
    whose yes-or-no answer reads one, and ``local`` the enclosing function's own names.
    """

    def __init__(self, names: set[str], helpers: set[str], local: set[str] | None = None):
        self.names, self.helpers, self.local = names, helpers, local or set()

    def reads(self, node: ast.AST | None, binding: bool = False) -> bool:
        if node is None:
            return False
        return self._walk(node, None, binding)

    def _walk(self, node: ast.AST, parent: ast.AST | None, binding: bool) -> bool:
        if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        if _state_literal(node):
            if parent is None or isinstance(parent, (ast.Compare, ast.Subscript, ast.Call,
                                                     ast.MatchValue, ast.keyword)):
                return True
            if isinstance(parent, (ast.Tuple, ast.List, ast.Set)):
                return binding
            if isinstance(parent, ast.Dict):
                return binding and any(k is node for k in parent.keys)
            return False
        if isinstance(node, ast.Name):
            return node.id in self.local or node.id in self.names
        if isinstance(node, ast.Attribute):
            if node.attr in STATE_WORDS:
                return True
            return self._walk(node.value, node, binding)
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            if name in self.helpers:
                return True
        if isinstance(node, ast.Compare):
            for side in [node.left, *node.comparators]:
                if isinstance(side, (ast.Tuple, ast.List, ast.Set)) and any(map(_state_literal, side.elts)):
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


def _bindings(body: ast.AST) -> list[tuple[list[str], ast.AST]]:
    """Every name bound in a function body (not inside nested functions) with its value."""
    out: list[tuple[list[str], ast.AST]] = []
    stack = list(ast.iter_child_nodes(body))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(node, ast.Assign):
            out.append(([n for t in node.targets for n in _targets(t)], node.value))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
            out.append((_targets(node.target), node.value))
        elif isinstance(node, ast.NamedExpr):
            out.append((_targets(node.target), node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            out.append((_targets(node.target), node.iter))
        stack.extend(ast.iter_child_nodes(node))
    return out


def _locals(scope: _Scope, function: ast.AST) -> set[str]:
    local: set[str] = set()
    pairs = _bindings(function)
    changed = True
    while changed:
        changed = False
        inner = _Scope(scope.names, scope.helpers, local)
        for names, value in pairs:
            if inner.reads(value, binding=True) and not set(names) <= local:
                local |= set(names)
                changed = True
    return local


def _functions(tree: ast.AST):
    """Every function of a module with its qualified name."""
    def visit(node: ast.AST, prefix: str):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{child.name}"
                yield name, child
                yield from visit(child, f"{name}.")
            elif isinstance(child, ast.ClassDef):
                yield from visit(child, f"{prefix}{child.name}.")
            else:
                yield from visit(child, prefix)
    yield from visit(tree, "")


def _imports(file: str, tree: ast.Module, files: set[str]) -> dict[str, tuple[str, str]]:
    """The names a module imports from another module of the package: alias -> (file, name)."""
    out: dict[str, tuple[str, str]] = {}
    here = Path(file).parent
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        if node.level:
            base = here
            for _ in range(node.level - 1):
                base = base.parent
            parts = (node.module or "").split(".") if node.module else []
        elif (node.module or "").startswith("agent_evidence_vectors"):
            base, parts = Path("."), (node.module or "").split(".")[1:]
        else:
            continue
        stem = base.joinpath(*parts) if parts else base
        for candidate in (f"{stem.as_posix()}.py", f"{stem.as_posix()}/__init__.py"):
            target = candidate[2:] if candidate.startswith("./") else candidate
            if target in files:
                for alias in node.names:
                    out[alias.asname or alias.name] = (target, alias.name)
    return out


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
            for alias, (source, name) in imports[file].items():
                if name in names[source] and alias not in own:
                    own.add(alias)
                    changed = True
            scope = _Scope(own, helpers)
            for node in tree.body:
                targets: list[str] = []
                value = None
                if isinstance(node, ast.Assign):
                    targets, value = [n for t in node.targets for n in _targets(t)], node.value
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    targets, value = _targets(node.target), node.value
                if value is not None and not set(targets) <= own and scope.reads(value, binding=True):
                    own |= set(targets)
                    changed = True
            for name, function in _functions(tree):
                short = name.rsplit(".", 1)[-1]
                if short in helpers:
                    continue
                returns_bool = isinstance(function.returns, ast.Name) and function.returns.id == "bool"
                inner = _Scope(own, helpers, _locals(scope, function))
                for node in ast.walk(function):
                    if (isinstance(node, ast.Return) and node.value is not None
                            and (returns_bool or _bool_shaped(node.value)) and inner.reads(node.value)):
                        helpers.add(short)
                        changed = True
                        break
    return names, helpers


def _source(node: ast.AST) -> str:
    return " ".join(ast.unparse(node).split())


def census(trees: dict[str, ast.Module]) -> list[dict[str, Any]]:
    """Every conditional of the modules whose condition reads an entry state."""
    names, helpers = _package_scope(trees)
    out: list[dict[str, Any]] = []
    for file, tree in sorted(trees.items()):
        scope = _Scope(names[file], helpers)
        units: list[tuple[str, ast.AST]] = [("<module>", tree), *_functions(tree)]
        for name, unit in units:
            inner = _Scope(scope.names, scope.helpers, _locals(scope, unit))
            seen: set[int] = set()

            def add(kind: str, condition: str) -> None:
                out.append({"language": "python", "file": file, "function": name, "kind": kind,
                            "condition": condition, "nth": 0})

            def mark(node: ast.AST | None) -> None:
                if node is not None:
                    seen.update(id(n) for n in ast.walk(node))

            stack = list(ast.iter_child_nodes(unit))
            while stack:
                node = stack.pop(0)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(node, (ast.If, ast.While, ast.IfExp, ast.Assert)):
                    mark(node.test)
                    if inner.reads(node.test):
                        kind = {ast.If: "if", ast.While: "while", ast.IfExp: "if-expression",
                                ast.Assert: "assert"}[type(node)]
                        add(kind, _source(node.test))
                elif isinstance(node, ast.comprehension):
                    for test in node.ifs:
                        mark(test)
                        if inner.reads(test):
                            add("filter", _source(test))
                elif isinstance(node, ast.Match):
                    mark(node.subject)
                    subject = inner.reads(node.subject)
                    for case in node.cases:
                        mark(case.pattern)
                        mark(case.guard)
                        if subject or inner.reads(case.pattern) or inner.reads(case.guard):
                            guard = f" if {_source(case.guard)}" if case.guard else ""
                            add("case", f"{_source(node.subject)} case {_source(case.pattern)}{guard}")
                elif isinstance(node, ast.BoolOp) and id(node) not in seen:
                    mark(node)
                    if inner.reads(node):
                        add("boolean", _source(node))
                stack.extend(ast.iter_child_nodes(node))
    return _numbered(out)


def _numbered(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows.sort(key=lambda r: (r["file"], r["function"]))
    counts: Counter = Counter()
    for row in rows:
        key = (row["language"], row["file"], row["function"], row["kind"], row["condition"])
        counts[key] += 1
        row["nth"] = counts[key]
    return rows


def _parse_package() -> dict[str, ast.Module]:
    trees = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        trees[path.relative_to(PACKAGE).as_posix()] = ast.parse(path.read_text(encoding="utf-8"))
    assert len(trees) > 50, "the census is not reading the package"
    return trees


def _key(row: dict[str, Any]) -> tuple:
    return (row["language"], row["file"], row["function"], row["kind"], row["condition"], row["nth"])


def _audit() -> dict[str, Any]:
    assert AUDIT.is_file(), f"the audit table {AUDIT.relative_to(REPO)} does not exist"
    audit = json.loads(AUDIT.read_text(encoding="utf-8"))
    assert audit["schema"] == "refused-entry-audit/v1"
    return audit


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
    return "" if e.get("refused") else "checked"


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


def test_every_python_refused_entry_branch_is_in_the_audit_table_and_a_planted_one_is_found() -> None:
    planted = ast.parse(PLANTED)
    found = {row["function"] for row in census({"planted.py": planted})}
    wanted = {name for name, _ in _functions(planted) if name.rsplit(".", 1)[-1].startswith("planted_")}
    assert wanted - found == set(), f"the census does not find the planted branches of {sorted(wanted - found)}"
    assert len(wanted) >= 18
    clean = census({"clean.py": ast.parse(NOT_PLANTED)})
    assert clean == [], f"the census reads as entry state what is not: {clean}"

    rows = [row for row in _audit()["rows"] if row["language"] == "python"]
    for row in rows:
        assert row["disposition"] in {"checked", "effect-only", "not-entry-state"}, row
        if row["disposition"] == "checked":
            assert "::" in row.get("test", ""), f"checked row names no test id: {row}"
        else:
            assert len(row.get("reason", "").split()) >= 8, f"row gives no reason: {row}"
        assert row.get("twin"), f"row names no twin: {row}"
    want = Counter(_key(row) for row in rows)
    have = Counter(_key(row) for row in census(_parse_package()))
    missing = sorted(have - want)
    stale = sorted(want - have)
    assert missing == [], f"refused-entry branches with no audit row: {missing}"
    assert stale == [], f"audit rows no branch matches: {stale}"


def test_the_audit_document_is_generated_from_the_table() -> None:
    script = REPO / "scripts" / "gen-refused-entry-audit.py"
    result = subprocess.run([sys.executable, str(script), "--check"], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
