"""A corpus script puts the packaged readers on its own path, proved by running it.

A script beside a corpus is started from a bare checkout as
``python corpora/<corpus>/<script>.py``. Nothing installs the readers there, so any
route to ``agent_evidence_vectors`` that runs before the script has inserted
``packaging/`` into ``sys.path`` fails for a reader without the wheel. CI installs
the wheel, which hides exactly that, so this test hides it again: every script's
module body is run in a fresh interpreter whose import system refuses
``agent_evidence_vectors`` wherever it is installed and admits it only where the
script itself put it on ``sys.path``.

A source scan reads import statements in order and so misses every route that is
not a top-level statement: an import inside a loop, a match arm or a class body,
``importlib.import_module``, a call at module level that imports inside its
function, and a helper module of the same name in another corpus whose insert the
scan credits to this one. Running the body sees all of them. The module body is
run under another ``__name__`` than ``__main__``, so a script's command line is
not started. A script that fails before the import for another reason is not
flagged here, because the probe cannot see past its failure.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "agent_evidence_vectors"
REFUSAL = f"No module named '{PACKAGE}'"
TIMEOUT_SECONDS = 90

# Run in the probe interpreter. The finder sits first on sys.meta_path, so it also
# answers before an editable install's finder. It looks for the top-level package
# on sys.path minus every installed location, which is what a bare checkout has.
PROBE = textwrap.dedent(
    f"""
    import importlib.abc, importlib.machinery, os, runpy, sys, sysconfig

    installed = {{os.path.realpath(sysconfig.get_paths()[k]) for k in ("purelib", "platlib")}}


    def is_installed(entry):
        real = os.path.realpath(entry or os.getcwd())
        return real in installed or "site-packages" in real or "dist-packages" in real


    class Hide(importlib.abc.MetaPathFinder):
        def find_spec(self, name, path=None, target=None):
            if name != "{PACKAGE}":
                return None
            kept = [entry for entry in sys.path if not is_installed(entry)]
            spec = importlib.machinery.PathFinder.find_spec(name, kept)
            if spec is None:
                raise ModuleNotFoundError("{REFUSAL}", name="{PACKAGE}")
            return spec


    sys.meta_path.insert(0, Hide())
    script = sys.argv[1]
    sys.argv = [script, "--help"]
    sys.path[0] = os.path.dirname(os.path.abspath(script))
    runpy.run_path(script, run_name="__probe__")
    """
)


def probe(
    script: Path, cwd: Path, extra_path: tuple[Path, ...] = ()
) -> subprocess.CompletedProcess[str]:
    """Run one script's module body with no installed package and no PYTHONPATH."""
    extend = f"sys.path.extend({[str(p) for p in extra_path]!r})\nsys.meta_path.insert"
    body = PROBE.replace("sys.meta_path.insert", extend, 1)
    return subprocess.run(
        [sys.executable, "-E", "-s", "-c", body, str(script)],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )


def refused(result: subprocess.CompletedProcess[str]) -> bool:
    return REFUSAL in result.stderr


def corpus_scripts() -> list[Path]:
    return sorted(
        path
        for path in (ROOT / "corpora").rglob("*.py")
        if "tests" not in path.relative_to(ROOT).parts
    )


@pytest.mark.parametrize("script", corpus_scripts(), ids=lambda p: str(p.relative_to(ROOT)))
def test_a_corpus_script_reaches_the_package_only_through_its_own_path_insert(
    script: Path, tmp_path: Path
) -> None:
    result = probe(script, tmp_path)
    assert not refused(result), (
        f"{script.relative_to(ROOT)} imported {PACKAGE} before it put packaging/ on "
        f"sys.path, or by a route that never does:\n{result.stderr[-1500:]}"
    )


def test_the_probe_reads_corpus_scripts() -> None:
    assert len(corpus_scripts()) > 100


# --- the probe itself: each source below is a tree of one corpus script -------------------

INSERT = (
    "import os, sys\n"
    "HERE = os.path.dirname(os.path.abspath(__file__))\n"
    "sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(HERE)), 'packaging'))\n"
)

BAD = {
    "an import in a for loop above the insert": (
        "import sys\nfor _ in range(1):\n    import agent_evidence_vectors\n" + INSERT
    ),
    "an import in a match arm above the insert": (
        "import sys\nmatch 1:\n    case 1:\n"
        "        from agent_evidence_vectors import marker\n" + INSERT
    ),
    "an import in a class body above the insert": (
        "import sys\nclass Holder:\n    import agent_evidence_vectors\n" + INSERT
    ),
    "importlib.import_module above the insert": (
        "import importlib\nimportlib.import_module('agent_evidence_vectors')\n" + INSERT
    ),
    "a call above the insert that imports inside its function": (
        "def load():\n    import agent_evidence_vectors\n\nload()\n" + INSERT
    ),
    "an import and no insert at all": "import agent_evidence_vectors\n",
}

GOOD = {
    "the insert first": INSERT + "import agent_evidence_vectors\n",
    "the insert first, the import in a function": (
        INSERT + "def load():\n    import agent_evidence_vectors\n\nload()\n"
    ),
    "no use of the package": "import json\n",
}


def build_tree(tmp_path: Path, files: dict[str, str]) -> Path:
    """A repository of one corpus script, plus a stub package at packaging/."""
    package = tmp_path / "packaging" / PACKAGE
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("marker = 1\n", encoding="utf-8")
    for name, text in files.items():
        target = tmp_path / "corpora" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return tmp_path


def fake_installed(tmp_path: Path) -> Path:
    """A site-packages directory holding a package the probe must refuse to see."""
    site = tmp_path / "fake" / "site-packages"
    (site / PACKAGE).mkdir(parents=True)
    (site / PACKAGE / "__init__.py").write_text("marker = 2\n", encoding="utf-8")
    return site


@pytest.mark.parametrize("name", sorted(BAD))
def test_a_route_to_the_package_before_the_insert_is_refused(name: str, tmp_path: Path) -> None:
    tree = build_tree(tmp_path, {"vectors-x/gen.py": BAD[name]})
    result = probe(tree / "corpora" / "vectors-x" / "gen.py", tmp_path, (fake_installed(tmp_path),))
    assert refused(result), f"{name} was not refused:\n{result.stderr}"


@pytest.mark.parametrize("name", sorted(GOOD))
def test_the_insert_before_the_import_is_admitted(name: str, tmp_path: Path) -> None:
    tree = build_tree(tmp_path, {"vectors-x/gen.py": GOOD[name]})
    result = probe(tree / "corpora" / "vectors-x" / "gen.py", tmp_path, (fake_installed(tmp_path),))
    assert result.returncode == 0, f"{name} was refused:\n{result.stderr}"


def test_a_helper_that_inserts_in_another_corpus_does_not_cover_this_one(tmp_path: Path) -> None:
    """The helper name is shared; only the copy beside the script is the one imported."""
    tree = build_tree(
        tmp_path,
        {
            "vectors-a/gen.py": "import bundle_lib\nimport agent_evidence_vectors\n",
            "vectors-a/bundle_lib.py": "VALUE = 1\n",
            "vectors-b/bundle_lib.py": INSERT,
        },
    )
    result = probe(tree / "corpora" / "vectors-a" / "gen.py", tmp_path, (fake_installed(tmp_path),))
    assert refused(result), f"a helper in another corpus covered this one:\n{result.stderr}"


def test_a_helper_beside_the_script_that_inserts_covers_it(tmp_path: Path) -> None:
    tree = build_tree(
        tmp_path,
        {
            "vectors-a/gen.py": "import bundle_lib\nimport agent_evidence_vectors\n",
            "vectors-a/bundle_lib.py": INSERT,
        },
    )
    result = probe(tree / "corpora" / "vectors-a" / "gen.py", tmp_path, (fake_installed(tmp_path),))
    assert result.returncode == 0, result.stderr


def test_an_installed_copy_does_not_satisfy_the_probe(tmp_path: Path) -> None:
    """The control that gives the others meaning: the fake installed package is on sys.path."""
    tree = build_tree(tmp_path, {"vectors-x/gen.py": "import agent_evidence_vectors\n"})
    script = tree / "corpora" / "vectors-x" / "gen.py"
    shown = probe(script, tmp_path, (fake_installed(tmp_path),))
    assert refused(shown)
