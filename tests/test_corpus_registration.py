"""A corpus is registered in every place that makes something judge it.

Adding a corpus once meant a spec, a reader, a manifest, a digest and a coverage entry, and
still failed the batch: the Go reader had no reader for the suite, the intake generator had
no checker for it, and the installed-wheel replay and the CI step that runs its own checker
were missed and found only by comparing sibling corpora by hand. Nothing named the places.

This test names them, for every ``[[corpus]]`` row of ``corpora/REGISTRY.toml``:

* the corpus is judged by a Go reader (its manifest ``suite`` is a string the
  ``corpusreaders`` package holds outside its tests), or its id is in ``PYTHON_CHECKERS`` of
  ``scripts/gen-intake-records.py``;
* a corpus in ``PYTHON_CHECKERS`` has a branch for it in ``scripts/installed-wheel-replay.sh``
  and a step of ``.github/workflows/ci.yml`` that runs its ``check_vectors.py``;
* a packaged reader that judges one case file of a corpus (``verify(path)`` over a manifest
  of ``{"id", "path", "files", "expected"}`` entries) is in ``CASE_READERS`` of
  ``tests/test_strict_json_readers.py``, or is named in ``STRICT_JSON_NOT_YET`` below.

The Go check is a necessary condition, not the whole proof: the batch step "one harness
judges every corpus" builds the binary and runs it. This test is the cheap part, so a missed
registration fails on the pull request and not in the queue.

Every rule is a function of a repository root, so each refusal is also driven against a
small copy of the tree with one registration removed.
"""

from __future__ import annotations

import ast
import importlib
import json
import re
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]

#: The one corpus with no MANIFEST.json: the reference rail's own vectors, judged by
#: ``packaging/run_vectors.py --self-test`` and not by a suite reader.
RAIL_CORPUS = "vectors"

#: Packaged readers that judge a case-shaped corpus and are not yet in the strict-JSON list.
#: Each is debt, not an exemption: the name leaves this list when the reader is added to
#: ``CASE_READERS``, and the test refuses a name that is already there.
#: agentidentity: the harness finds no accepted member it can hand the reader.
STRICT_JSON_NOT_YET: frozenset[str] = frozenset({"agentidentity"})


def corpus_rows(root: Path) -> list[dict[str, str]]:
    registry = tomllib.loads((root / "corpora" / "REGISTRY.toml").read_text(encoding="utf-8"))
    rows: list[dict[str, str]] = registry["corpus"]
    return rows


def manifest_suite(root: Path, row: dict[str, str]) -> str | None:
    """The ``suite`` a corpus's manifest declares, or None for a corpus with no manifest."""
    path = root / row["path"] / "MANIFEST.json"
    if not path.is_file():
        return None
    suite = json.loads(path.read_text(encoding="utf-8")).get("suite")
    return suite if isinstance(suite, str) and suite else ""


def go_literals(root: Path) -> str:
    """The text of every non-test Go file of the reader package, one string."""
    files = sorted((root / "corpusreaders").glob("*.go"))
    sources = [f for f in files if not f.name.endswith("_test.go")]
    return "\n".join(f.read_text(encoding="utf-8") for f in sources)


def python_checkers(root: Path) -> set[str]:
    """The corpus ids ``PYTHON_CHECKERS`` names in the intake generator, read without running it."""
    tree = ast.parse((root / "scripts" / "gen-intake-records.py").read_text(encoding="utf-8"))
    constants: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name) and isinstance(node.value.value, str):
                    constants[target.id] = node.value.value
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "PYTHON_CHECKERS" for t in node.targets
        ):
            assert isinstance(node.value, (ast.Tuple, ast.List))
            return {
                constants[e.id] if isinstance(e, ast.Name) else ast.literal_eval(e)
                for e in node.value.elts
            }
    raise AssertionError("scripts/gen-intake-records.py declares no PYTHON_CHECKERS")


def replay_branches(root: Path) -> set[str]:
    """The corpus ids the installed-wheel replay gives its own branch."""
    text = (root / "scripts" / "installed-wheel-replay.sh").read_text(encoding="utf-8")
    return set(re.findall(r'"\$corpus" = ([\w.-]+)', text))


def workflow_commands(root: Path) -> str:
    """Every ``run`` text of every job of ci.yml, joined."""
    document = yaml.safe_load((root / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    runs = [
        str(step["run"])
        for job in document["jobs"].values()
        for step in job.get("steps", [])
        if "run" in step
    ]
    return "\n".join(runs)


def python_checked_findings(
    root: Path, row: dict[str, str], branches: set[str], commands: str
) -> list[str]:
    """What a corpus judged by its own checker lacks: a replay branch and a CI step."""
    corpus, script = row["id"], f"{row['path']}/check_vectors.py"
    found: list[str] = []
    if corpus not in branches:
        found.append(
            f"{corpus}: is in PYTHON_CHECKERS but scripts/installed-wheel-replay.sh "
            "has no branch for it"
        )
    if not (root / script).is_file():
        found.append(f"{corpus}: is in PYTHON_CHECKERS but {script} does not exist")
    elif script not in commands:
        found.append(f"{corpus}: no step of .github/workflows/ci.yml runs {script}")
    return found


def registration_findings(root: Path) -> list[str]:
    """What each corpus lacks of the places that make something judge it."""
    rows = corpus_rows(root)
    ids = {row["id"] for row in rows}
    go = go_literals(root)
    checkers = python_checkers(root)
    branches = replay_branches(root)
    commands = workflow_commands(root)
    found = [
        f"PYTHON_CHECKERS names {name}, which corpora/REGISTRY.toml does not list"
        for name in sorted(checkers - ids)
    ]
    for row in rows:
        corpus, path = row["id"], row["path"]
        suite = manifest_suite(root, row)
        if suite is None:
            if corpus != RAIL_CORPUS:
                found.append(f"{corpus}: {path}/MANIFEST.json is missing, so no reader selects it")
            continue
        if not (suite and f'"{suite}"' in go) and corpus not in checkers:
            found.append(
                f"{corpus}: suite {suite!r} has no Go reader in corpusreaders and the corpus "
                "is not in PYTHON_CHECKERS of scripts/gen-intake-records.py: judged by nothing"
            )
        if corpus in checkers:
            found += python_checked_findings(root, row, branches, commands)
    found += [
        f"scripts/installed-wheel-replay.sh branches on {name}, which is no registered corpus"
        for name in sorted(branches - ids)
    ]
    return found


def strict_case_readers(root: Path) -> set[str]:
    """``CASE_READERS`` of the strict-JSON test, read from its source."""
    tree = ast.parse((root / "tests" / "test_strict_json_readers.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "CASE_READERS" for t in node.targets
        ):
            return set(ast.literal_eval(node.value))
    raise AssertionError("tests/test_strict_json_readers.py declares no CASE_READERS")


def is_case_manifest(manifest: object) -> bool:
    entries = manifest.get("vectors") if isinstance(manifest, dict) else None
    return isinstance(entries, list) and bool(entries) and all(
        isinstance(e, dict)
        and "path" in e
        and isinstance(e.get("files"), dict)
        and isinstance(e.get("expected"), dict)
        and "decision" in e["expected"]
        for e in entries
    )


def case_readers(root: Path) -> set[str]:
    """Packaged modules whose ``verify`` judges one case file of a case-shaped corpus."""
    sys.path.insert(0, str(root / "packaging"))
    found: set[str] = set()
    try:
        for source in sorted((root / "packaging" / "agent_evidence_vectors").glob("*.py")):
            tree = ast.parse(source.read_text(encoding="utf-8"))
            if "verify" not in {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}:
                continue
            module = importlib.import_module(f"agent_evidence_vectors.{source.stem}")
            corpus_root = getattr(module, "ROOT", None)
            manifest = Path(corpus_root) / "MANIFEST.json" if corpus_root else None
            if manifest is not None and manifest.is_file():
                if is_case_manifest(json.loads(manifest.read_text(encoding="utf-8"))):
                    found.add(source.stem)
    finally:
        sys.path.remove(str(root / "packaging"))
    return found


def strict_findings(listed: set[str], readers: set[str], not_yet: frozenset[str]) -> list[str]:
    found = [
        f"{name}: a packaged case reader that tests/test_strict_json_readers.py does not list in "
        "CASE_READERS (add it there; STRICT_JSON_NOT_YET is for debt that already exists)"
        for name in sorted(readers - listed - not_yet)
    ]
    found += [
        f"{name}: is in CASE_READERS, so it leaves STRICT_JSON_NOT_YET"
        for name in sorted(not_yet & listed)
    ]
    found += [
        f"{name}: STRICT_JSON_NOT_YET names a module that is no packaged case reader"
        for name in sorted(not_yet - readers)
    ]
    return found


def test_every_registered_corpus_is_judged_where_it_must_be() -> None:
    assert registration_findings(REPO) == []


def test_every_packaged_case_reader_is_in_the_strict_json_list() -> None:
    found = strict_findings(strict_case_readers(REPO), case_readers(REPO), STRICT_JSON_NOT_YET)
    assert found == []


# --- the refusals, one registration removed from a copy of the tree ----------------------

ROW = '[[corpus]]\nid = "{id}"\npath = "corpora/{id}"\n'


def make_tree(
    root: Path, *, go: str, checkers: str, replay: str, ci: str, with_script: bool
) -> None:
    corpus = root / "corpora" / "vectors-new"
    corpus.mkdir(parents=True)
    (corpus / "MANIFEST.json").write_text('{"suite": "new-suite/v1"}', encoding="utf-8")
    if with_script:
        (corpus / "check_vectors.py").write_text("", encoding="utf-8")
    (root / "corpora" / "REGISTRY.toml").write_text(ROW.format(id="vectors-new"), encoding="utf-8")
    (root / "corpusreaders").mkdir()
    (root / "corpusreaders" / "new.go").write_text(go, encoding="utf-8")
    (root / "scripts").mkdir()
    (root / "scripts" / "gen-intake-records.py").write_text(
        f'NEW = "vectors-new"\nPYTHON_CHECKERS = ({checkers})\n', encoding="utf-8"
    )
    (root / "scripts" / "installed-wheel-replay.sh").write_text(replay, encoding="utf-8")
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text(
        f"jobs:\n  j:\n    steps:\n      - run: {ci}\n", encoding="utf-8"
    )


GO_READER = 'const suite = "new-suite/v1"\nfunc init() { register(r{}) }\n'
BRANCH = '    if [ "$corpus" = vectors-new ] && [ "$rc" = 2 ]; then echo ok; fi\n'
STEP = "uv run python corpora/vectors-new/check_vectors.py"


def test_a_corpus_with_a_go_reader_is_complete(tmp_path: Path) -> None:
    make_tree(tmp_path, go=GO_READER, checkers="", replay="", ci="true", with_script=False)
    assert registration_findings(tmp_path) == []


def test_a_corpus_judged_by_nothing_is_refused(tmp_path: Path) -> None:
    make_tree(tmp_path, go="package x\n", checkers="", replay="", ci="true", with_script=False)
    assert any("judged by nothing" in f for f in registration_findings(tmp_path))


def test_a_python_checked_corpus_with_every_registration_is_complete(tmp_path: Path) -> None:
    make_tree(tmp_path, go="", checkers="NEW,", replay=BRANCH, ci=STEP, with_script=True)
    assert registration_findings(tmp_path) == []


@pytest.mark.parametrize(
    "replay,ci,with_script,needle",
    [
        ("", STEP, True, "installed-wheel-replay.sh has no branch"),
        (BRANCH, "true", True, "no step of .github/workflows/ci.yml runs"),
        (BRANCH, STEP, False, "does not exist"),
    ],
)
def test_a_python_checked_corpus_missing_one_registration_is_refused(
    tmp_path: Path, replay: str, ci: str, with_script: bool, needle: str
) -> None:
    make_tree(tmp_path, go="", checkers="NEW,", replay=replay, ci=ci, with_script=with_script)
    assert any(needle in f for f in registration_findings(tmp_path))


def test_a_corpus_with_no_manifest_is_refused_except_the_rail(tmp_path: Path) -> None:
    make_tree(tmp_path, go=GO_READER, checkers="", replay="", ci="true", with_script=False)
    (tmp_path / "corpora" / "vectors-new" / "MANIFEST.json").unlink()
    assert any("MANIFEST.json is missing" in f for f in registration_findings(tmp_path))


def test_a_stale_checker_or_branch_names_a_corpus_the_registry_lacks(tmp_path: Path) -> None:
    make_tree(
        tmp_path, go=GO_READER, checkers="NEW, 'vectors-gone'",
        replay=BRANCH + '    if [ "$corpus" = vectors-old ]; then echo ok; fi\n',
        ci="true", with_script=True,
    )
    found = registration_findings(tmp_path)
    assert any("vectors-gone" in f for f in found)
    assert any("vectors-old" in f for f in found)


def test_a_case_reader_missing_from_the_strict_list_is_refused() -> None:
    assert strict_findings({"a"}, {"a", "b"}, frozenset()) != []
    assert strict_findings({"a"}, {"a", "b"}, frozenset({"b"})) == []
    assert strict_findings({"a", "b"}, {"a", "b"}, frozenset({"b"})) != []
    assert strict_findings({"a"}, {"a"}, frozenset({"zzz"})) != []


@pytest.mark.parametrize(
    "manifest,expected",
    [
        ({"vectors": [{"path": "p", "files": {}, "expected": {"decision": "x"}}]}, True),
        ({"vectors": [{"path": "p", "files": {}, "expected": {}}]}, False),
        ({"vectors": []}, False),
        ({"cases": []}, False),
        ([], False),
    ],
)
def test_a_case_manifest_is_told_from_other_shapes(manifest: object, expected: bool) -> None:
    assert is_case_manifest(manifest) is expected
