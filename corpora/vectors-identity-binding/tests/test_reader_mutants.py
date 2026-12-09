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
    # The r4 rules (key encoding at decode, history order, key material).
    ("key rule skipped at decode",
     "    return raw if raw is not None and ed25519key.acceptable(raw) else None",
     "    return raw"),
    ("versions read in list order",
     "    ordered = sorted(out, key=lambda v: v.updated)",
     "    ordered = list(out)"),
    ("versions sorted newest first",
     "    ordered = sorted(out, key=lambda v: v.updated)",
     "    ordered = sorted(out, key=lambda v: v.updated, reverse=True)"),
    ("an unsorted history refused instead of sorted",
     "    ordered = sorted(out, key=lambda v: v.updated)",
     "    ordered = sorted(out, key=lambda v: v.updated)\n"
     "    if ordered != out:\n        raise InvalidCase('unsorted')"),
    ("key_held compares key ids only",
     "               or _material(v, c.keyid) != held\n", ""),
    ("key material compared as written",
     "    return public_key(method) if method is not None else None",
     "    return json.dumps([method.get('publicKeyJwk'), method.get('publicKeyMultibase')]"
     ").encode() if method is not None else None"),
    ("a version at provenAt left out of the span",
     "if self.signed_at < v.updated <= self.proven_at]",
     "if self.signed_at < v.updated < self.proven_at]"),
    ("the signing key read at signing instead of at proof",
     "        for version in reversed(self.versions or ()):\n"
     "            if self.proven_at is not None and version.updated > self.proven_at:",
     "        for version in reversed(self.reached()):\n"
     "            if self.proven_at is not None and version.updated > self.proven_at:"),
    ("one code for both signing-time outcomes",
     'Check("signing_time", "signed_after_proven", "signing_time_unproven"),',
     'Check("signing_time", "signing_time_unproven", "signing_time_unproven"),'),
]

# Mutants of rules the corpus members do not reach. Each test below runs the probe the
# reader's own unit tests run, and asserts the mutant answers it differently.
UNIT_MUTANTS = [
    ("not_established exits 3", "EXIT_FOR = {VERIFIED: 0, REJECTED: 1, NOT_ESTABLISHED: 2}",
     "EXIT_FOR = {VERIFIED: 0, REJECTED: 1, NOT_ESTABLISHED: 3}"),
    ("instant profile loosened", 'r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:',
     'r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ](?:'),
    ("file names may leave the case",
     '''    if name in ("", ".", "..") or "/" in name or "\\\\" in name'''
     ''' or "\\x00" in name:''',
     '''    if name in ("", ".", ".."):'''),
]


# Two-edit mutants: the key rule moved from decode into the signature check only. The
# fingerprint then still binds a did:wba path DID to the identity point.
SIGNATURE_ONLY_KEY_RULE = [
    ("    return raw if raw is not None and ed25519key.acceptable(raw) else None",
     "    return raw"),
    ("    key = public_key(method) if method else None\n    if key is None:",
     "    key = public_key(method) if method else None\n"
     "    if key is None or not ed25519key.acceptable(key):"),
]

# Mutants of the r4 rules the corpus members cannot reach, because the table probes
# carry the input (each named probe must move).
PROBE_MUTANTS = [
    ("a tie found on the written string", "        if earlier.updated == later.updated:",
     '        if earlier.meta.get("updated") == later.meta.get("updated"):',
     "history: two versions at one instant written in two offsets"),
    ("a method id defined twice is read", "                if full in seen:",
     "                if False:",
     "document: one method id defined twice, embedded under authentication"),
    ("offset minutes 60 to 99 read", "(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$",
     "(?:Z|[+-][0-9]{2}:[0-9]{2})$", "instant: provenAt with offset minutes 60"),
]

# Mutants of the shared key rule (agent_evidence_vectors/ed25519key.py). Python's own
# Ed25519 primitive refuses a non-canonical key, so the corpus cannot tell these apart;
# the table's ed25519Keys rows do.
KEY_SOURCE = PACKAGING / "agent_evidence_vectors" / "ed25519key.py"
KEY_MUTANTS = [
    ("no small-order blocklist", "    return raw not in SMALL_ORDER", "    return True"),
    ("no canonical y check", "    if y >= P:\n        return False",
     "    if False:\n        return False"),
    ("no x = 0 sign check", "    if raw[31] >> 7 and y in (1, P - 1):", "    if False:"),
]


def _mutant(name: str, old: str, new: str) -> ModuleType:
    return _mutant_edits(name, [(old, new)])


def _mutant_edits(name: str, edits: list[tuple[str, str]]) -> ModuleType:
    source = SOURCE.read_text(encoding="utf-8")
    for old, new in edits:
        assert source.count(old) == 1, f"{name}: the original text must occur once"
        source = source.replace(old, new)
    sys.path.insert(0, str(PACKAGING))
    import run_vectors  # noqa: F401
    spec = importlib.util.spec_from_loader(f"agent_evidence_vectors._mutant_{abs(hash(name))}",
                                           loader=None)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "agent_evidence_vectors"
    module.__file__ = str(SOURCE)
    sys.modules[spec.name] = module
    exec(compile(source, str(SOURCE), "exec"), module.__dict__)  # noqa: S102
    return module


def _table() -> tuple[ModuleType, dict]:  # type: ignore[type-arg]
    path = ROOT.parents[1] / "tests" / "test_reader_byte_profile.py"
    spec = importlib.util.spec_from_file_location("identity_binding_mutant_probes", path)
    assert spec is not None and spec.loader is not None
    probes = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = probes
    spec.loader.exec_module(probes)
    return probes, probes.TABLE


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


def test_the_key_rule_in_the_signature_alone_is_refused() -> None:
    """The rule belongs to the key: applied only to the signature, a did:wba path DID
    whose e1_ segment is the identity point's thumbprint still passes its fingerprint."""
    _, errors = _mutant_edits("signature-only key rule", SIGNATURE_ONLY_KEY_RULE).check(root=ROOT)
    assert any(e.startswith("wba-key-identity-point:") for e in errors), errors


@pytest.mark.parametrize("name,old,new,probe", PROBE_MUTANTS, ids=[m[0] for m in PROBE_MUTANTS])
def test_every_probe_guard_is_forced_by_its_probe(
        name: str, old: str, new: str, probe: str, tmp_path: Path) -> None:
    probes, table = _table()
    row = next(p for p in table["probes"] if p["name"] == probe)
    module = _mutant(name, old, new)
    case = probes.apply(row, tmp_path / "case")
    try:
        answer = module.report(case)
        got = f"{answer['decision']}/{answer['reason']}"
    except module.InvalidCase:
        got = "invalid"
    assert got != row["expect"], f"the mutant '{name}' still gives {got} on {probe}"


@pytest.mark.parametrize("name,old,new", KEY_MUTANTS, ids=[m[0] for m in KEY_MUTANTS])
def test_every_key_rule_guard_is_forced_by_the_table(name: str, old: str, new: str) -> None:
    source = KEY_SOURCE.read_text(encoding="utf-8")
    assert source.count(old) == 1, f"{name}: the original text must occur once"
    namespace: dict = {"__name__": f"ed25519key_mutant_{abs(hash(name))}"}  # type: ignore[type-arg]
    exec(compile(source.replace(old, new), str(KEY_SOURCE), "exec"), namespace)  # noqa: S102
    _, table = _table()
    moved = [row["name"] for row in table["ed25519Keys"]
             if namespace["acceptable"](bytes.fromhex(row["hex"])) is not row["accept"]]
    assert moved, f"the mutant '{name}' agrees with every key row"
