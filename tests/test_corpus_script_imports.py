"""A corpus script imports the packaged readers only after it puts them on the path.

Every script beside a corpus (checker, generator, mutation sweep) is run from a
bare checkout as ``python corpora/<corpus>/<script>.py``. Nothing installs the
packaged readers there, so a script that reaches ``agent_evidence_vectors`` must
first insert ``packaging/`` into ``sys.path`` itself. CI installs the checkout's
wheel before it runs these scripts, which hides an import placed above that
insert: the agent-audit-record checker carried one from #691 until a proof that
ran without the wheel failed on it. This scan reads every corpus script's
module body in order and refuses an import of the package that comes first.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "agent_evidence_vectors"


def _imports_package(node: ast.stmt) -> bool:
    if isinstance(node, ast.Import):
        return any(a.name == PACKAGE or a.name.startswith(PACKAGE + ".") for a in node.names)
    if isinstance(node, ast.ImportFrom):
        mod = node.module or ""
        return node.level == 0 and (mod == PACKAGE or mod.startswith(PACKAGE + "."))
    return False


def _mentions(node: ast.AST, names: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) \
                and "packaging" in sub.value:
            return True
        if isinstance(sub, ast.Name) and sub.id in names:
            return True
    return False


def _inserts_packaging(node: ast.stmt, names: set[str]) -> bool:
    for sub in ast.walk(node):
        if not (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)):
            continue
        target = sub.func.value
        if (sub.func.attr in {"insert", "append"} and isinstance(target, ast.Attribute)
                and target.attr == "path" and isinstance(target.value, ast.Name)
                and target.value.id == "sys" and any(_mentions(a, names) for a in sub.args)):
            return True
    return False


def _local_modules(node: ast.stmt) -> list[str]:
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        return [node.module]
    return []


def _inserts_at_module_level(source: str) -> bool:
    names: set[str] = set()
    for node in ast.parse(source).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None \
                and _mentions(node.value, names):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names.update(t.id for t in targets if isinstance(t, ast.Name))
        if _inserts_packaging(node, names):
            return True
    return False


def _corpus_helper_sets_path(module: str) -> bool:
    """True when a corpus helper module of this name puts packaging/ on the path.

    Several generators import a shared helper (the done family's bundle_lib) whose
    own module body inserts packaging/; importing it first is a path insert.
    """
    return any(_inserts_at_module_level(p.read_text(encoding="utf-8"))
               for p in (ROOT / "corpora").glob(f"*/{module}.py"))


def early_imports(source: str) -> list[int]:
    """Line numbers of module-level package imports that precede the path insert."""
    tree = ast.parse(source)
    names: set[str] = set()
    inserted = False
    found: list[int] = []
    for node in tree.body:
        nested = isinstance(node, (ast.If, ast.Try, ast.With))
        for sub in ast.walk(node) if nested else [node]:
            if isinstance(sub, ast.stmt) and _imports_package(sub) and not inserted:
                found.append(sub.lineno)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None \
                and _mentions(node.value, names):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names.update(t.id for t in targets if isinstance(t, ast.Name))
        if _inserts_packaging(node, names) or any(
                _corpus_helper_sets_path(m) for m in _local_modules(node)
                if not m.startswith(PACKAGE) and "." not in m):
            inserted = True
    return found


def _corpus_scripts() -> list[Path]:
    return sorted(p for p in (ROOT / "corpora").glob("*/*.py"))


@pytest.mark.parametrize("script", _corpus_scripts(), ids=lambda p: str(p.relative_to(ROOT)))
def test_a_corpus_script_puts_the_package_on_its_path_before_importing_it(script: Path) -> None:
    lines = early_imports(script.read_text(encoding="utf-8"))
    assert not lines, f"{script.relative_to(ROOT)} imports {PACKAGE} at lines {lines} " \
                      "before it inserts packaging/ into sys.path"


def test_the_scan_reads_corpus_scripts() -> None:
    assert len(_corpus_scripts()) > 100


@pytest.mark.parametrize("source", [
    (
        "import sys\nfrom agent_evidence_vectors import strictjson\n"
        "sys.path.insert(0, 'packaging')\n"
    ),
    "import agent_evidence_vectors.strictjson\nimport sys\nsys.path.insert(0, 'packaging')\n",
    (
        "import sys\ntry:\n    from agent_evidence_vectors import x\nexcept ImportError:\n    pass\n"
        "sys.path.insert(0, 'packaging')\n"
    ),
    "import sys\nsys.path.insert(0, 'elsewhere')\nfrom agent_evidence_vectors import x\n",
    "from agent_evidence_vectors import x\n",
    "import json\nfrom agent_evidence_vectors import x\nimport bundle_lib\n",
])
def test_an_import_above_the_insert_is_refused(source: str) -> None:
    assert early_imports(source)


@pytest.mark.parametrize("source", [
    (
        "import os, sys\nREPO = os.path.dirname(__file__)\n"
        "sys.path.insert(0, os.path.join(REPO, 'packaging'))\n"
        "from agent_evidence_vectors import x  # noqa: E402\n"
    ),
    (
        "import sys\nfrom pathlib import Path\nPKG = Path(__file__).parents[2] / 'packaging'\n"
        "sys.path.insert(0, str(PKG))\nfrom agent_evidence_vectors import x\n"
    ),
    "import sys\n",
    "from .agent_evidence_vectors import x\n",
    "import sys\nimport bundle_lib as lib\nfrom agent_evidence_vectors import donerun\n",
])
def test_an_import_below_the_insert_is_admitted(source: str) -> None:
    assert not early_imports(source)
