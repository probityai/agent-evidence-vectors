"""Each guard of the reference reader is forced: a copy of the reader with one guard
changed disagrees with the committed corpus, or with the unit rule that names it.

A mutant is the reader's own source with one textual edit, loaded as a separate module
and run over the corpus. A mutant that still agrees with every member names a guard
no member forces.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT.parents[1] / "packaging"
SOURCE = PACKAGING / "agent_evidence_vectors" / "identitybinding.py"

# (name, the text replaced, its replacement). Every original text occurs exactly once.
MUTANTS = [
    ("unavailable decides before failed",
     "    for check in CHECKS:\n        if checks[check.name] == CHECK_FAILED:",
     "    for check in ():\n        if checks[check.name] == CHECK_FAILED:"),
    ("missing resolution reads as resolved",
     '"resolution": lambda: CHECK_VERIFIED if resolved else CHECK_UNAVAILABLE,',
     '"resolution": lambda: CHECK_VERIFIED,'),
    ("missing provenAt reads as proven",
     "    if c.proven_at is None:\n        return CHECK_UNAVAILABLE\n",
     "    if c.proven_at is None:\n        return CHECK_VERIFIED\n"),
    ("signing time equal to proof refuted",
     "CHECK_FAILED if c.signed_at > c.proven_at else CHECK_VERIFIED",
     "CHECK_FAILED if c.signed_at >= c.proven_at else CHECK_VERIFIED"),
    ("observation at proof counted stale",
     "if c.observed_at is None or c.observed_at < c.proven_at:",
     "if c.observed_at is None or c.observed_at <= c.proven_at:"),
    ("unstated observation trusted",
     "if c.observed_at is None or c.observed_at < c.proven_at:",
     "if c.observed_at is not None and c.observed_at < c.proven_at:"),
    ("document checks run without a document",
     "        elif check.name in needs_document and not resolved:",
     "        elif False:"),
    ("unproven key span reads as held",
     "    return CHECK_NOT_CHECKED if c.proven_at is None else CHECK_VERIFIED",
     "    return CHECK_VERIFIED"),
    ("could-not-check reads as rejected",
     '            return {"decision": NOT_ESTABLISHED, "reason": str(check.unavailable)}',
     '            return {"decision": REJECTED, "reason": str(check.unavailable)}'),
    ("versions after the proof name the signing key",
     "            if self.proven_at is not None and version.updated > self.proven_at:",
     "            if False:"),
    ("an older key stands in for an absent or malformed one",
     "            method = _methods(version.doc).get(self.keyid)\n"
     "            if method is not None:\n                return method",
     "            method = _methods(version.doc).get(self.keyid)\n"
     "            if method is not None and public_key(method) is not None:\n"
     "                return method"),
    ("one code for both signing-time outcomes",
     'Check("signing_time", "signed_after_proven", "signing_time_unproven"),',
     'Check("signing_time", "signing_time_unproven", "signing_time_unproven"),'),
]

# Mutants of rules the corpus members do not reach. Each test below runs the probe the
# reader's own unit tests run, and asserts the mutant answers it differently.
UNIT_MUTANTS = [
    ("not_established exits 3", "EXIT_FOR = {VERIFIED: 0, REJECTED: 1, NOT_ESTABLISHED: 2}",
     "EXIT_FOR = {VERIFIED: 0, REJECTED: 1, NOT_ESTABLISHED: 3}"),
    ("instant profile loosened", 'r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}',
     'r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}'),
    ("file names may leave the case",
     '''    if name in ("", ".", "..") or "/" in name or "\\\\" in name'''
     ''' or "\\x00" in name:''',
     '''    if name in ("", ".", ".."):'''),
]


def _mutant(name: str, old: str, new: str) -> ModuleType:
    source = SOURCE.read_text(encoding="utf-8")
    assert source.count(old) == 1, f"{name}: the original text must occur once"
    sys.path.insert(0, str(PACKAGING))
    import run_vectors  # noqa: F401
    spec = importlib.util.spec_from_loader(f"agent_evidence_vectors._mutant_{abs(hash(name))}",
                                           loader=None)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "agent_evidence_vectors"
    module.__file__ = str(SOURCE)
    sys.modules[spec.name] = module
    exec(compile(source.replace(old, new), str(SOURCE), "exec"), module.__dict__)  # noqa: S102
    return module


def test_the_unmutated_copy_agrees_with_the_corpus() -> None:
    module = _mutant("none", "SUITE = ", "SUITE = ")
    assert module.check(root=ROOT)[1] == []


@pytest.mark.parametrize("name,old,new", MUTANTS, ids=[m[0] for m in MUTANTS])
def test_every_guard_is_forced_by_the_corpus(name: str, old: str, new: str) -> None:
    _, errors = _mutant(name, old, new).check(root=ROOT)
    assert errors, f"the mutant '{name}' agrees with every member"


def test_exit_status_of_not_established_is_held() -> None:
    module = _mutant(*UNIT_MUTANTS[0])
    assert module.main([str(ROOT / "cases" / "did-unresolvable" / "case.json")]) != 2


def test_instant_profile_is_held() -> None:
    module = _mutant(*UNIT_MUTANTS[1])
    assert module.instant("2026-01-01 00:00:00Z", "t").year == 2026


def test_file_name_confinement_is_held() -> None:
    module = _mutant(*UNIT_MUTANTS[2])
    assert module._file_name("../x.json", "t") == "../x.json"
