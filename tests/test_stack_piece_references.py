"""A test names only modules and files its own tree holds.

A change stacked in pieces can leave a test in one piece that names a module or a file a later piece
adds: the piece is then red alone, and a reader of the stack tip never sees it. Both checks below are
static, so they read the same at every piece tip and after the stack lands. They parse the tests with
``ast`` and never match text.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
READERS = REPO / "packaging" / "agent_evidence_vectors"
CORPUS_TESTS = sorted(REPO.glob("corpora/*/tests/*.py"))


def _case_readers() -> tuple[str, ...]:
    """The literal tuple CASE_READERS of the strict-JSON reader test."""
    tree = ast.parse((REPO / "tests" / "test_strict_json_readers.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "CASE_READERS" for t in node.targets):
            return tuple(ast.literal_eval(node.value))
    raise AssertionError("CASE_READERS is not a literal assignment of tests/test_strict_json_readers.py")


def _corpus_root_depth(tree: ast.Module) -> int | None:
    """N when the test binds ``ROOT = Path(__file__).resolve().parents[N]``, else None."""
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ROOT" for t in node.targets)):
            continue
        value = node.value
        if (isinstance(value, ast.Subscript) and isinstance(value.value, ast.Attribute) and value.value.attr == "parents"
                and isinstance(value.slice, ast.Constant) and isinstance(value.slice.value, int)
                and ast.unparse(value.value.value) == "Path(__file__).resolve()"):
            return value.slice.value
    return None


def _root_literals(tree: ast.Module) -> list[str]:
    """Every ``ROOT / "<name>"`` of the module, which includes each ``_load(<name>, ROOT / "<file>")`` argument."""
    found = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and isinstance(node.left, ast.Name)
                and node.left.id == "ROOT" and isinstance(node.right, ast.Constant) and isinstance(node.right.value, str)):
            found.append(node.right.value)
    return found


def test_a_case_reader_names_a_module_its_own_tree_holds() -> None:
    names = _case_readers()
    assert names, "CASE_READERS is empty: the scan is broken"
    missing = [n for n in names if not (READERS / f"{n}.py").is_file()]
    assert not missing, f"CASE_READERS names readers with no packaging/agent_evidence_vectors/<name>.py: {missing}"


def test_a_test_names_only_modules_and_files_its_own_tree_holds() -> None:
    assert CORPUS_TESTS, "no corpus test file found: the scan is broken"
    scanned = 0
    missing = []
    for test in CORPUS_TESTS:
        tree = ast.parse(test.read_text(encoding="utf-8"))
        depth = _corpus_root_depth(tree)
        if depth is None:
            continue
        root = test.resolve().parents[depth]
        for name in _root_literals(tree):
            scanned += 1
            if not (root / name).exists():
                missing.append(f"{test.relative_to(REPO).as_posix()}: ROOT / {name!r}")
    assert scanned, "no ROOT / <name> reference found in any corpus test: the scan is broken"
    assert not missing, f"corpus tests name files their own tree does not hold: {missing}"


def test_the_scan_sees_the_reference_that_broke_a_piece() -> None:
    """The parse finds `_load(name, ROOT / file)` in the shape the verification-fee test uses."""
    source = (
        "from pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        'mutation = _load("verificationfee_mutation", ROOT / "mutation_check.py")\n'
        'data = (ROOT / "MANIFEST.json").read_text()\n'
    )
    tree = ast.parse(source)
    assert _corpus_root_depth(tree) == 1
    assert _root_literals(tree) == ["mutation_check.py", "MANIFEST.json"]
