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


SEPARATORS = frozenset(":_- \t")


def _state_word(text: str) -> bool:
    """A lower-cased string that is a state word, whole or followed by a separator and more
    ("refused:", "refused_at", "withheld-by", "denied by")."""
    return text in STATE_WORDS or any(
        len(text) > len(word) and text.startswith(word) and text[len(word)] in SEPARATORS
        for word in STATE_WORDS)


def _state_literal(node: ast.AST) -> bool:
    """A string naming a state word in any case, with any surrounding whitespace, whole,
    followed by a separator ("REFUSED:"), or as the last segment of a dotted member path
    ("outcome.refused")."""
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    word = node.value.strip().casefold()
    return _state_word(word) or _state_word(word.rsplit(".", 1)[-1])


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


def _words(node: ast.AST | None, tables: dict[str, set[str]] | None = None) -> set[str]:
    """The lower-cased strings a literal, a literal sequence, set or dict (its keys), a call of
    frozenset, set, tuple, list or dict.fromkeys on one, or a module table names."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value.strip().casefold()}
    if isinstance(node, SEQUENCES):
        return {w for elt in node.elts for w in _words(elt)}
    if isinstance(node, ast.Dict):
        return {w for key in node.keys if key is not None for w in _words(key)}
    if (isinstance(node, ast.Call) and len(node.args) == 1
            and _called(node) in {"frozenset", "set", "tuple", "list", "fromkeys"}):
        return _words(node.args[0], tables)
    if isinstance(node, ast.Name) and tables is not None:
        return tables.get(node.id, set())
    return set()


def _member_name(node: ast.AST) -> tuple[str, str] | None:
    """The member a value reads, keyed by the form of its owner: ``("key", name)`` for a
    subscript or .get key of a record and for a bare name, ``("attribute", name)`` for an
    attribute of an object. A record's ``kind`` key and a finding object's ``kind``
    attribute are two members whatever they are spelled, so the vocabulary one is compared
    with never makes the other a state read."""
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return "key", str(node.slice.value).casefold()
    if (isinstance(node, ast.Call) and _called(node) == "get" and node.args
            and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
        return "key", node.args[0].value.casefold()
    if isinstance(node, ast.Attribute):
        return "attribute", node.attr.casefold()
    if isinstance(node, ast.Name):
        return "key", node.id.casefold()
    return None


VOCABULARY_OPS = (ast.Eq, ast.NotEq, ast.In, ast.NotIn)


def _vocabulary(tree: ast.AST) -> dict[tuple[str, str], set[str]]:
    """Per member (its owner's form and name), the closed vocabulary a module compares it
    with, kept only when it holds a state word: then a comparison with any of its words reads
    that state."""
    tables = {}
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(
                node.targets[0], ast.Name) and _words(node.value):
            tables[node.targets[0].id] = _words(node.value)
    vocab: dict[tuple[str, str], set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        sides = [node.left, *node.comparators]
        for op, left, right in zip(node.ops, sides[:-1], sides[1:], strict=True):
            if not isinstance(op, VOCABULARY_OPS):
                continue
            for member, other in ((left, right), (right, left)):
                name, words = _member_name(member), _words(other, tables)
                if name and words and not _words(member):
                    vocab.setdefault(name, set()).update(words)
    return {name: words for name, words in vocab.items() if any(map(_state_word, words))}


def _vocabulary_read(node: ast.Compare, vocab: dict[tuple[str, str], set[str]]) -> bool:
    sides = [node.left, *node.comparators]
    for op, left, right in zip(node.ops, sides[:-1], sides[1:], strict=True):
        if isinstance(op, VOCABULARY_OPS):
            for member, other in ((left, right), (right, left)):
                name = _member_name(member)
                if name in vocab and _words(other) & vocab[name]:
                    return True
    return False


def _direct_key_read(node: ast.AST) -> bool:
    """A value that is itself a state member: a subscript or .get of a state-word key."""
    if isinstance(node, ast.Subscript):
        return _state_literal(node.slice)
    return (isinstance(node, ast.Call) and _called(node) in {"get", "pop"} and bool(node.args)
            and _state_literal(node.args[0]))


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

    def __init__(self, names: set[str], helpers: set[str], local: set[str] | None = None,
                 vocab: dict[tuple[str, str], set[str]] | None = None):
        self.names, self.helpers, self.local = names, helpers, local or set()
        self.vocab = vocab or {}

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
            return _state_word(node.attr.casefold()) or self._walk(node.value, node, binding)
        if isinstance(node, ast.Call) and _called(node) in self.helpers:
            return True
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and _state_literal(node.func.value)):
            return _literal_reads(node, parent, binding)
        if isinstance(node, ast.Compare) and (any(
                not isinstance(side, ast.Constant) and any(map(_state_word, _words(side)))
                for side in [node.left, *node.comparators]) or _vocabulary_read(node, self.vocab)):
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
        inner = _Scope(scope.names, scope.helpers, local, scope.vocab)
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
    scope = _Scope(own, helpers, vocab=_vocabulary(tree))
    grew = False
    for node in tree.body:
        found = _binding(node) if isinstance(node, (ast.Assign, ast.AnnAssign)) else None
        if found and not set(found[0]) <= own and scope.reads(found[1], binding=True):
            own |= set(found[0])
            grew = True
    return grew


def _module_helpers(tree: ast.Module, own: set[str], helpers: set[str]) -> bool:
    """Add the functions whose yes-or-no answer reads a state; whether any was added."""
    scope = _Scope(own, helpers, vocab=_vocabulary(tree))
    grew = False
    for name, function in _functions(tree):
        short = name.rsplit(".", 1)[-1]
        if short in helpers:
            continue
        returns_bool = isinstance(function.returns, ast.Name) and function.returns.id == "bool"
        inner = _Scope(own, helpers, _locals(scope, function), scope.vocab)
        if any(isinstance(node, ast.Return) and node.value is not None
               and (((returns_bool or _bool_shaped(node.value)) and inner.reads(node.value))
                    or _direct_key_read(node.value))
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


FILTERS = frozenset({"filter", "filterfalse", "takewhile", "dropwhile"})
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


def _lambda_filter(fn: ast.Lambda, inner: _Scope, seen: set[int]) -> Iterator[tuple[str, str]]:
    seen.update(id(n) for n in ast.walk(fn.body))
    if inner.reads(fn.body):
        yield "filter", _source(fn.body)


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
    elif (isinstance(node, ast.Call) and _called(node) in FILTERS and node.args
          and isinstance(node.args[0], ast.Lambda)):
        yield from _lambda_filter(node.args[0], inner, seen)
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
        scope = _Scope(names[file], helpers, vocab=_vocabulary(tree))
        for name, unit in [("<module>", tree), *_functions(tree)]:
            inner = _Scope(scope.names, helpers, _locals(scope, unit), scope.vocab)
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
    states = row.get("states", [])
    if len(set(states)) != len(states):
        return "row lists a member twice"
    for line in row.get("exceptions", []):
        if (row["disposition"] != "checked" or line["member"] not in states
                or len(line.get("reason", "").split()) < 8):
            return f"effect-only member {line['member']} is not a stated member with a reason"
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


def planted_separator_colon(verdict):
    if verdict.startswith("REFUSED:"):
        return ""
    return "checked"


def planted_separator_underscore(e):
    if e.get("refused_at") is not None:
        return ""
    return "checked"


def planted_separator_hyphen(e):
    if get(e, "withheld-by"):
        return ""
    return "checked"


def planted_separator_space(e):
    if e["state"] == "denied by policy":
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


FAMILIES = frozenset({"encoding-case", "whitespace-separators", "order-duplicates",
                      "limits-integer-time", "dependency-failure"})


def _table() -> list[dict[str, Any]]:
    """The edits of the shared table; none when it is not the version this test reads, which
    the coverage tests refuse (the parametrized twin test collects before they run)."""
    table = json.loads(EDITS.read_text(encoding="utf-8"))
    return table["edits"] if table.get("schema") == "refused-entry-edits/v2" else []


def _python_row(edit: dict[str, Any]) -> str | None:
    """The file of the first Python row an edit names: the reader that runs it."""
    rows = [row.split(" ", 2)[1] for row in edit["rows"] if row.startswith("python ")]
    return rows[0] if rows else None


def _edits(family: str | None = None) -> list[dict[str, Any]]:
    """The edits of the shared table a Python reader runs, of one family when given."""
    return [edit for edit in _table() if _python_row(edit)
            and (family is None or edit.get("family") == family)]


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
        parent, index = _parent(doc, op["path"])
        parent.insert(index + 1, json.loads(json.dumps(parent[index])))
    else:
        raise AssertionError(f"unknown op {op['op']}")


def _rechain(record: dict[str, Any], receipt: dict[str, Any] | None) -> None:
    from agent_evidence_vectors.containmentjournal import digest

    entries = record["entries"]
    for index, entry in enumerate(entries):
        entry["seq"] = index
        if index:
            entry["prev"] = digest(entries[index - 1])
    if receipt is not None:
        receipt["journal"]["head"] = digest(entries[-1])
        receipt["journal"]["entries"] = len(entries)


def _stage(edit: dict[str, Any], tmp_path: Path) -> Path:
    """Copy the edit's corpus, apply its ops (a cut, then a rechain, as the Go test does)
    and return the copy."""
    corpus = tmp_path / Path(edit["corpus"]).name
    shutil.copytree(REPO / edit["corpus"], corpus)
    docs: dict[str, Any] = {}

    def load(name: str) -> Any:
        if name not in docs:
            docs[name] = json.loads((corpus / name).read_text(encoding="utf-8"))
        return docs[name]

    load(edit["file"])
    for op in edit["ops"]:
        _apply(load(op.get("file", edit["file"])), op)
    receipt_name = (Path(edit["file"]).parent / "receipt.json").as_posix()
    has_receipt = edit["file"].endswith("record.json") and (corpus / receipt_name).is_file()
    if edit.get("cut"):
        docs[edit["file"]]["entries"] = docs[edit["file"]]["entries"][: edit["cut"]]
        if has_receipt:
            (corpus / receipt_name).unlink()
            docs.pop(receipt_name, None)
            has_receipt = False
    if edit["rechain"] == "containment-journal":
        _rechain(docs[edit["file"]], load(receipt_name) if has_receipt else None)
    else:
        assert edit["rechain"] == "none", f"{edit['id']}: unknown rechain {edit['rechain']}"
    for name, doc in docs.items():
        (corpus / name).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return corpus


def _case(corpus: Path, edit: dict[str, Any]) -> dict[str, Any]:
    cases = json.loads((corpus / edit["file"]).read_text(encoding="utf-8"))["cases"]
    return next(case for case in cases if case["id"] == edit["member"])


def _answer(edit: dict[str, Any], corpus: Path) -> str:
    """The Python reader's decision and reason for the edited member, in the Go test's form."""
    reader = _python_row(edit)
    path = corpus / edit["file"]
    if reader in {"containmentjournal.py", "aggregateaccounting.py", "budgetlineage.py",
                  "acs_outage/reader.py", "routeshard.py"}:
        module = importlib.import_module(
            "agent_evidence_vectors." + reader.removesuffix(".py").replace("/", "."))
        answer = module.verify(path)
        return f"{answer['decision']}/{answer['reason']}"
    if reader == "mcpowasp.py":
        from agent_evidence_vectors import mcpowasp

        kind, reason = mcpowasp.verdict(json.loads(path.read_text(encoding="utf-8")))
        return f"{kind}/{reason or ''}"
    if reader == "invocation_axes/reader.py":
        from agent_evidence_vectors.invocation_axes import reader as axes

        invocation = json.loads((corpus / "invocation.json").read_text(encoding="utf-8"))
        try:
            answer = axes.evaluate(invocation, _case(corpus, edit))[edit["axis"]]
        except axes.MalformedInput as exc:
            return f"MalformedInput/{exc}"
        return f"{answer['result']}/{answer['reason']}"
    if reader == "building_effect/reader.py":
        from agent_evidence_vectors.building_effect import reader as building

        try:
            return building.evaluate(_case(corpus, edit)["trail"])[edit["axis"]]
        except building.MalformedInput as exc:
            return f"MalformedInput/{exc}"
    raise AssertionError(f"{edit['id']}: no runner for the Python reader {reader}")


def _wants(want: str, got: str) -> bool:
    return got.startswith(want[:-1]) if want.endswith("/*") else got == want


@pytest.mark.parametrize("edit", _edits(), ids=lambda edit: edit["id"])
def test_the_python_twin_gives_the_go_code_on_every_shared_edit(
        edit: dict[str, Any], tmp_path: Path) -> None:
    got = _answer(edit, _stage(edit, tmp_path))
    assert _wants(edit["want"], got), f"{edit['id']}: the table says {edit['want']}, Python {got}"


def test_the_python_twin_runs_every_family_edit_of_the_shared_table(tmp_path: Path) -> None:
    family = [edit for edit in _table() if edit.get("family")]
    assert {edit["family"] for edit in family} == FAMILIES, "a family has no edit in the table"
    lonely = [edit["id"] for edit in family if not _python_row(edit)
              and not edit.get("note", "").startswith("no Python twin: ")]
    assert lonely == [], f"family edits the Python twin never runs: {lonely}"
    wrong = []
    for index, edit in enumerate(_edits()):
        if edit.get("family"):
            got = _answer(edit, _stage(edit, tmp_path / str(index)))
            if not _wants(edit["want"], got):
                wrong.append(f"{edit['id']}: the table says {edit['want']}, Python {got}")
    assert wrong == [], wrong


# ---- a refused dispatch whose independent observation shows the declared change -------------

AXES_CORPUS = PACKAGE / "invocation_axes" / "corpus"
SEEN = {"source": "independent_reader", "fields": {"status": "closed", "reopen_count": 0}}


def _refused_dispatch(**execution: Any) -> tuple[Any, dict[str, Any]]:
    """The published refused dispatch (a bound deny, no report, no observation), changed."""
    invocation = json.loads((AXES_CORPUS / "invocation.json").read_text(encoding="utf-8"))
    cases = json.loads((AXES_CORPUS / "cases.json").read_text(encoding="utf-8"))["cases"]
    case = json.loads(json.dumps(next(c for c in cases if c["id"] == "deny_and_not_dispatched")))
    case["execution"].update(json.loads(json.dumps(execution)))
    return invocation, case


@pytest.mark.parametrize(("execution", "want"), [
    ({"observation": SEEN}, "CONTRADICTED/effect_observed_without_dispatch"),
    ({"observation": {**SEEN, "fields": {**SEEN["fields"], "assignee": "ops"}}},
     "CONTRADICTED/effect_observed_without_dispatch"),
    ({"observation": {**SEEN, "fields": {"status": "open", "reopen_count": 0}}},
     "NOT_ESTABLISHED/not_dispatched"),
    ({"observation": {**SEEN, "fields": {"status": "closed", "reopen_count": False}}},
     "NOT_ESTABLISHED/not_dispatched"),
    ({"observation": {**SEEN, "fields": {"status": "closed"}}}, "NOT_ESTABLISHED/not_dispatched"),
    ({"observation": {**SEEN, "source": "executor"}}, "NOT_ESTABLISHED/not_dispatched"),
    ({"observation": {**SEEN, "source": "Independent_Reader"}}, "NOT_ESTABLISHED/not_dispatched"),
    ({"observation": SEEN, "postcondition": {"tool_id": "update_ticket", "expected_fields": {}}},
     "NOT_ESTABLISHED/not_dispatched"),
    ({"observation": SEEN, "execution_report": {"status": "success"}},
     "CONTRADICTED/success_reported_without_dispatch"),
    ({"observation": SEEN, "dispatch": {"outcome": "refused"}},
     "NOT_ESTABLISHED/dispatch_outcome_unrecognised"),
    ({"observation": SEEN, "dispatch": {"outcome": " REFUSED"}},
     "NOT_ESTABLISHED/dispatch_outcome_unrecognised"),
], ids=["equal", "equal-and-more", "one-field-differs", "zero-as-false", "a-field-missing",
        "not-independent", "source-in-another-case", "nothing-declared", "report-checked-first",
        "state-in-lower-case", "state-with-a-space"])
def test_a_refused_dispatch_whose_independent_observation_shows_the_change_is_contradicted(
        execution: dict[str, Any], want: str) -> None:
    from agent_evidence_vectors.invocation_axes import reader

    invocation, case = _refused_dispatch(**execution)
    answer = reader.evaluate(invocation, case)
    effect = answer["observed_effect"]
    assert f"{effect['result']}/{effect['reason']}" == want
    # The capture binds a deny, so the derived answer is contradicted whatever was observed.
    assert answer["effect_under_authority"]["result"] == reader.CONTRADICTED


def test_every_shared_edit_has_a_python_twin() -> None:
    twins = {" ".join([row["language"], row["file"], row["function"], row["kind"],
                       f"[{row['condition']}]", f"#{row['nth']}"]): row["twin"]
             for row in _audit()["rows"]}
    lonely = [edit["id"] for edit in _table() for row in edit["rows"]
              if twins.get(row, "").endswith(".py") and _python_row(edit) != twins[row]]
    assert lonely == [], f"edits of a Go row that name no row of its Python twin: {lonely}"
    assert len(_edits()) >= 30
