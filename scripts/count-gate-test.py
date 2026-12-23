#!/usr/bin/env python3
"""Tests for scripts/count-gate.py.

Almost every case below asserts a REFUSAL, and that is the point. This
repository has a documented history of checks that ran green while enforcing
nothing -- a shipped verifier that scored zero against the whole corpus while its
own unit test passed, a drop count that was a hardcoded literal, a conformance
oracle that recorded a crashed evaluation as a denial, and a ground-truth
comparison that agreed with itself because both sides shared a blind spot. A
count gate that could not go red would be the next one, and it would be worse
than the others, because the thing it exists to catch is precisely a number that
looks right.

Every case runs against a STAGED COPY of this repository rather than fixtures,
and never against the repository itself. Fixtures would prove the decision
functions and nothing about whether the gate is pointed at anything: the claims
are declared against real prose in real files, so a fixture tree would fail every
one of them for the wrong reason and a green fixture run would say nothing. The
copy is a real git checkout of the tracked files, one file in it is broken in
exactly one way, and the gate is asked.

The accepting cases are there to show the refusals are not a gate that
refuses everything, and one of them is the case that matters most: a NEW count,
written today, with its revision attributed in the prose, is accepted. If that
failed, the only way to satisfy this gate would be to never write a number, and
a gate nobody can satisfy gets deleted.

Usage: python3 scripts/count-gate-test.py
Exit 0 when every case holds; 1 on the first summary of failures.
"""

from __future__ import annotations

import ast
import bisect
import dataclasses
import functools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unicodedata
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / "scripts" / "count-gate.py"
CACHE_ENV = "COUNT_CENSUS_CACHE"

Mutation = Callable[[Path], None]
Expect = Callable[[str, str, list[str]], None]
Digits = Callable[[str], list[str]]
Case = tuple[str, Mutation, tuple[str, ...]]


def stage(destination: Path) -> None:
    """Copy the tracked tree into a fresh git checkout.

    The gate enumerates what it reads with `git ls-files`, which is deliberate --
    a census that walked the filesystem would scan build output and a stale
    working copy and report a coverage it never had. So the copy has to be a git
    repository too, and staging it is what makes the copy's file list the same
    list the real gate would see.
    """
    listed = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    for rel in listed.stdout.split():
        source = REPO_ROOT / rel
        if not source.is_file():
            continue
        target = destination / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    for command in (
        ["git", "init", "-q"],
        ["git", "add", "-A"],
    ):
        subprocess.run(command, cwd=destination, check=True, capture_output=True)


def run(root: Path) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout + proc.stderr


def edit(root: Path, rel: str, old: str, new: str) -> None:
    """Replace exactly one occurrence, or refuse to run a case that asserts nothing.

    A mutation that silently matched nothing would leave the copy correct, the
    gate green, and the case recorded as a passing refusal test. That is the
    shape this whole file exists to keep out of the repository.
    """
    path = root / rel
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise SystemExit(
            f"test setup: {rel} carries {text.count(old)} copies of {old[:48]!r}, so "
            "this case would assert nothing. Fix the case, never the gate."
        )
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def retype(root: Path, rel: str, pattern: str) -> None:
    """Add one to the number `pattern` captures, so the claim states a wrong figure.

    A case that names the RIGHT value in order to replace it restates a measured
    number in a second place, and goes stale the moment the measurement moves.
    Two of the cases below did, one when the campaign gained a site and one when
    a rule stopped being recorded as forced, and a rig that no longer matches
    stops the run instead of proving anything. Perturbing whatever the claim
    currently carries keeps the case pinned to the shape it is testing.

    A second match is refused for the reason a missing one is: the case would
    still run, and it would be asserting something about whichever site the
    pattern happened to reach first.
    """
    path = root / rel
    text = path.read_text(encoding="utf-8")
    found = list(re.finditer(pattern, text))
    if len(found) != 1:
        raise SystemExit(
            f"test setup: {len(found)} site(s) in {rel} match {pattern!r}, so this "
            "case would assert nothing. Fix the case, never the gate."
        )
    start, end = found[0].span(1)
    path.write_text(text[:start] + str(int(found[0].group(1)) + 1) + text[end:], encoding="utf-8")


def reword(root: Path, rel: str, pattern: str, replacement: str) -> None:
    """Rewrite the one span `pattern` matches, without restating what it says now.

    A span the gate locates by regex has to be broken by regex too. Anchoring the
    mutation on the span's current text copies the figure inside it into this
    file, where nothing re-measures it: the case named a corpus size the report
    had already moved past by the time the consumer rails re-vendored, and a rig
    that no longer matches stops the run instead of proving anything. The
    replacement carries no figure either, so the only thing the gate can object
    to is the span having gone missing.
    """
    path = root / rel
    text = path.read_text(encoding="utf-8")
    found = list(re.finditer(pattern, text))
    if len(found) != 1:
        raise SystemExit(
            f"test setup: {len(found)} span(s) in {rel} match {pattern!r}, so this "
            "case would assert nothing. Fix the case, never the gate."
        )
    start, end = found[0].span()
    path.write_text(text[:start] + replacement + text[end:], encoding="utf-8")


def forcing_figure(root: Path, key: str) -> int:
    """One live figure out of the staged forcing baseline.

    Two cases below plant prose carrying a number that IS a published count, so
    the census has something to object to. Typing that number is what made them
    rot: both named a figure the campaign had since moved past, and an integer
    equal to nothing is exactly the case they were meant to distinguish.
    """
    loaded = json.loads((root / "docs" / "FORCING-BASELINE.json").read_text(encoding="utf-8"))
    if key == "annotations":
        return len(loaded["annotations"])
    return len(loaded["sites"]) if key == "sites" else int(loaded["counts"][key])


def corpus_figure(root: Path, key: str) -> int:
    """One live figure out of the staged manifest, for the same reason.

    The corpus grows, and every case that named a size in order to break it or to
    plant it had to be re-typed on the revision that moved it. The manifest is
    where the gate reads these figures from, so it is where the cases read them
    from too.
    """
    loaded = json.loads((root / "vectors" / "MANIFEST.json").read_text(encoding="utf-8"))
    return len(loaded["vectors"]) if key == "total" else int(loaded["counts"][key])


def agent_action_figure(root: Path, key: str) -> int:
    """The same, for the second corpus.

    A sibling rather than a parameter on `corpus_figure`, because the two corpora
    are independent artifacts that happen to share a manifest shape: they carry
    different predicates, move on different schedules, and a case that reads the
    wrong one must fail to compile rather than quietly assert about the other.
    """
    loaded = json.loads(
        (root / "corpora" / "vectors-ai-agent-action" / "MANIFEST.json").read_text(encoding="utf-8")
    )
    return len(loaded["vectors"]) if key == "total" else int(loaded["counts"][key])


def manifest_predicate_version(root: Path, corpus: str) -> str:
    """The version a corpus manifest declares, read the way the gate reads it.

    Read rather than named, for the reason `corpus_figure` gives about sizes: a
    case that hard-codes `0.7` in order to break it restates a measured value in
    a second place and goes stale the moment the predicate moves, which is the
    exact event this case exists to catch.
    """
    loaded = json.loads((root / corpus / "MANIFEST.json").read_text(encoding="utf-8"))
    return str(loaded["predicateType"]).rsplit("/v", 1)[-1]


def revise(root: Path, rel: str, edit: Callable[[str], str]) -> None:
    """Rewrite a SOURCE, so a claim that no longer matches it is the finding.

    `retype` perturbs a claim site and asks whether the gate notices the prose is
    wrong. This asks the opposite and more important question: the source moves,
    nobody touches the prose, and the prose is now stale while still looking
    authoritative. That is the direction a version number actually rots in.

    A no-op edit is refused for the same reason `retype` refuses a missing match:
    the case would still run and would be asserting nothing.
    """
    path = root / rel
    before = path.read_text(encoding="utf-8")
    after = edit(before)
    if after == before:
        raise SystemExit(
            f"test setup: revising {rel} changed nothing, so this case would "
            "assert nothing. Fix the case, never the gate."
        )
    path.write_text(after, encoding="utf-8")


def head_row(root: Path) -> None:
    """Add one to the total on the changelog's NEWEST row, whichever row that is.

    Naming the row in full is what kept breaking here: the anchor had to carry
    the trailing clause as well as the three counts, because revisions that
    change nothing share a count triple with the one before them, and it had to
    be re-anchored on every revision that landed. The newest revision is read
    from the headings instead, so the case follows the ledger rather than
    restating one of its rows.
    """
    path = root / "vectors" / "CHANGES.md"
    text = path.read_text(encoding="utf-8")
    revisions = [int(n) for n in re.findall(r"^## suiteRevision (\d+)\b", text, re.M)]
    if not revisions:
        raise SystemExit(
            "test setup: vectors/CHANGES.md declares no revision, so this case would "
            "assert nothing. Fix the case, never the gate."
        )
    heading = re.search(rf"^## suiteRevision {max(revisions)}\b", text, re.M)
    if heading is None:
        raise SystemExit(
            f"test setup: vectors/CHANGES.md has no heading for suiteRevision "
            f"{max(revisions)}, so this case would assert nothing. Fix the case, "
            "never the gate."
        )
    row = re.compile(r"Corpus:\s*\*{0,2}(\d+) vectors").search(text, heading.end())
    if row is None:
        raise SystemExit(
            f"test setup: suiteRevision {max(revisions)} declares no corpus size in "
            "vectors/CHANGES.md, so this case would assert nothing. Fix the case, "
            "never the gate."
        )
    start, end = row.span(1)
    path.write_text(text[:start] + str(int(row.group(1)) + 1) + text[end:], encoding="utf-8")


def append(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")


def create(root: Path, rel: str, text: str) -> None:
    """Write a file that was not there, refusing to overwrite one that was.

    A case that creates a path the corpus already carries changes no count, the
    gate passes, and the case records a refusal nobody made. The identifier this
    is called with is a fixed one rather than a real digest precisely so it
    cannot collide -- and a guard is cheaper than the assumption.
    """
    path = root / rel
    if path.exists():
        raise SystemExit(
            f"test setup: {rel} is already in the staged tree, so creating it "
            "changes nothing and this case would assert nothing. Fix the case, "
            "never the gate."
        )
    path.write_text(text, encoding="utf-8")


def scitt_unclassified_member(root: Path, kind: object) -> None:
    """Keep the declared breakdown and prose consistent while hiding one member.

    The gate must reject an unclassified member even when its declared kind
    counts match the partial tally. Otherwise the total counts a member none
    of the claimed categories covers.
    """
    path = root / "corpora/vectors-scitt-cose/MANIFEST.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    entry = next(row for row in manifest["vectors"] if row["kind"] == "reject")
    if kind is None:
        del entry["kind"]
    else:
        entry["kind"] = kind
    manifest["counts"]["reject"] -= 1
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    reword(
        root,
        "profiles/scitt-cose.md",
        r"\d+ reject and",
        f"{manifest['counts']['reject']} reject and",
    )


def scitt_float_count(root: Path) -> None:
    """Change the count's JSON type without changing its numeric value."""
    path = root / "corpora/vectors-scitt-cose/MANIFEST.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["counts"]["accept"] = float(manifest["counts"]["accept"])
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def scitt_boolean_count(root: Path) -> None:
    """Use one real accepting member so True can masquerade as its count."""
    path = root / "corpora/vectors-scitt-cose/MANIFEST.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    accepts = [row for row in manifest["vectors"] if row["kind"] == "accept"]
    for entry in accepts[1:]:
        entry["kind"] = "reject"
    counts = {
        kind: sum(row["kind"] == kind for row in manifest["vectors"])
        for kind in ("accept", "reject", "indeterminate")
    }
    reword(root, "profiles/scitt-cose.md", r"\d+ accept,", f"{counts['accept']} accept,")
    reword(root, "profiles/scitt-cose.md", r"\d+ reject and", f"{counts['reject']} reject and")
    manifest["counts"] = {**counts, "accept": True}
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def remove_first_statement(root: Path) -> None:
    """Delete the statement file the staged manifest's first entry points at.

    The file is chosen from the manifest rather than named here, so the case
    keeps deleting a real vector after the corpus is regenerated and every
    identifier changes. A name typed in here would stop matching, the deletion
    would be a no-op, and the case would record a refusal nobody made -- which is
    exactly what the two cases it replaces did.
    """
    manifest = json.loads((root / "vectors" / "MANIFEST.json").read_text(encoding="utf-8"))
    target = root / "vectors" / str(manifest["vectors"][0]["file"])
    if not target.is_file():
        raise SystemExit(
            f"test setup: {target} is not a file, so this case would assert "
            "nothing. Fix the case, never the gate."
        )
    target.unlink()


def flip_w3c_selected_accept(root: Path) -> None:
    """Relabel one accept member of the w3c-report section 10 selection as reject.

    This is the shape of the v0.18.0 change in reverse: the selection keeps its
    size and its split moves. The README sentence has to fail when the manifest
    moves under it, not only when somebody retypes the sentence.
    """
    rel = "corpora/vectors-w3c-report/MANIFEST.json"

    def flip(text: str) -> str:
        manifest = json.loads(text)
        agreed = {row["id"] for row in manifest["requirements"] if row.get("status") == "agreed"}
        for entry in manifest["vectors"]:
            if (
                entry["subjectType"] == "report"
                and entry["kind"] == "accept"
                and all(req in agreed for req in entry["requirements"])
            ):
                entry["kind"] = "reject"
                # Keep the manifest's own tally true, so the integrity check
                # passes and the claim check is what has to refuse.
                manifest["counts"]["accept"] -= 1
                manifest["counts"]["reject"] += 1
                return json.dumps(manifest, indent=2)
        raise SystemExit(
            f"test setup: {rel} has no selected accept member, so this case would "
            "assert nothing. Fix the case, never the gate."
        )

    revise(root, rel, flip)


# The sentences a case expects back name figures too, and one that quotes the
# right figure rots exactly as fast as a mutation that quotes it. These are read
# from the manifest the staged copy is copied from, so they are the same figures
# the gate will have measured, and a case that says which number it expects to
# see refused keeps saying it after the corpus moves.
TOTAL = corpus_figure(REPO_ROOT, "total")
AGENT_ACTION_TOTAL = agent_action_figure(REPO_ROOT, "total")
PREDICATE_VERSION = manifest_predicate_version(REPO_ROOT, "vectors")
ACCEPT = corpus_figure(REPO_ROOT, "accept")
REJECT = corpus_figure(REPO_ROOT, "reject")
INDETERMINATE = corpus_figure(REPO_ROOT, "indeterminate")


# A per-kind count of a registered corpus, read from its own manifest. The
# census treats it as count-shaped only beside a count noun, and these cases
# hold both sides of that line. That is true only of a value the gate holds
# NOUN-BOUND (no other source publishes it) and at or above SMALL_VALUE (below
# it, only the small-value vocabulary fires). The cases used the observed-effect
# reject count until it reached 63 and met the headline accept count: the bare
# use beside "pairs" was then refused for the headline collision rather than
# accepted for the reason it was written to test. So the figure is chosen by
# the gate's own rule, from the registered corpora in order, and a tree where no
# per-kind count qualifies stops the suite rather than testing the wrong thing.
def _registered_figure() -> tuple[str, str, int]:
    import importlib.util

    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("count_gate_figure", GATE)
    if spec is None or spec.loader is None:
        raise SystemExit(f"test setup: {GATE} cannot be loaded as a module.")
    gate: Any = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = gate
    spec.loader.exec_module(gate)
    bound = gate.load_sources().noun_bound()
    for directory in ("corpora/vectors-observed-effect", *gate.EXTRA_CORPORA):
        counts = json.loads((REPO_ROOT / directory / "MANIFEST.json").read_text(encoding="utf-8"))[
            "counts"
        ]
        for kind in ("reject", "accept"):
            value = int(counts[kind])
            if value >= gate.SMALL_VALUE and value in bound:
                return directory, kind, value
    raise SystemExit(
        "count-gate-test: no registered corpus has a per-kind count the census holds "
        "noun-bound at or above SMALL_VALUE, so no case can isolate that rule"
    )


REGISTERED_CORPUS, REGISTERED_KIND, REGISTERED_COUNT = _registered_figure()


# --------------------------------------------------------------------------
# Half one: a published count drifts, is reworded, or is duplicated
# --------------------------------------------------------------------------

CLAIM_CASES: list[Case] = [
    (
        "the Gemara live case count is retyped",
        lambda root: retype(
            root,
            "interop/gemara-method-link/README.md",
            r"The (\d+) cases use complete",
        ),
        ("the Gemara profile case count says",),
    ),
    (
        "the Gemara manifest grows without its live prose count",
        lambda root: revise(
            root,
            "interop/gemara-method-link/MANIFEST.json",
            lambda text: json.dumps(
                {**json.loads(text), "cases": json.loads(text)["cases"] + [{}]}
            ),
        ),
        ("the Gemara profile case count says",),
    ),
    (
        "the w3c-report README's section 10 reject figure is retyped",
        lambda root: retype(
            root,
            "corpora/vectors-w3c-report/README.md",
            r"The section 10 selection is \d+ members, (\d+) to reject",
        ),
        ("the section 10 selection and its split says",),
    ),
    (
        "the w3c-report selection split moves and the README does not",
        flip_w3c_selected_accept,
        ("the section 10 selection and its split says",),
    ),
    (
        "the w3c-report README says the split stays when it moved",
        lambda root: reword(
            root,
            "corpora/vectors-w3c-report/README.md",
            r"The section 10 selection is \d+ members,",
            "The section 10 selection stays the same size,",
        ),
        ("the section 10 selection and its split", "was found 0 time(s)"),
    ),
    (
        "the w3c-report split before v0.18.0 is made to track the manifest",
        lambda root: retype(
            root,
            "corpora/vectors-w3c-report/README.md",
            r"but (\d+) to reject and \d+ to accept, at",
        ),
        ("the section 10 split before v0.18.0",),
    ),
    (
        "the Gemara historic author result is retyped",
        lambda root: retype(
            root, "interop/gemara-method-link/RUN.md", r"Bundled reader: (\d+)/\d+"
        ),
        ("the Gemara author reader result", "was found 0 time(s)"),
    ),
    (
        "the Gemara historic author result disappears",
        lambda root: reword(
            root,
            "interop/gemara-method-link/RUN.md",
            r"Bundled reader: \d+/\d+ matching answers\.",
            "Bundled reader: historic result removed.",
        ),
        ("the Gemara author reader result", "was found 0 time(s)"),
    ),
    (
        "a published count drifts from the corpus",
        lambda root: retype(
            root,
            "docs/research/corpus-measurements.md",
            r"the suite still reports (\d+) of \d+",
        ),
        (f"says '{TOTAL + 1} of {TOTAL}' where the sources say '{TOTAL} of {TOTAL}'",),
    ),
    (
        "an unregistered count for the second corpus appears in the corpus guide",
        lambda root: append(
            root,
            "docs/guides/corpora.md",
            f"\nThe AI Agent Action corpus holds {AGENT_ACTION_TOTAL} vectors.\n",
        ),
        ("docs/guides/corpora.md:", "an integer counting vectors"),
    ),
    (
        # A predicate version rots exactly like a count: written into prose, the
        # specification moves, and the prose keeps its old number while looking
        # authoritative. This is the case the operator reported -- a README
        # reading v0.7 beside a v0.8.0 release, with nothing able to say whether
        # that was drift or two different axes.
        "a predicate version drifts from the manifest that declares it",
        lambda root: revise(
            root,
            "vectors/MANIFEST.json",
            lambda text: text.replace(
                f"adversarial-execution-evidence/v{PREDICATE_VERSION}",
                "adversarial-execution-evidence/v99.0",
            ),
        ),
        (
            f"the AEE predicate version, in the opening sentence says "
            f"'{PREDICATE_VERSION}' where the sources say '99.0'",
        ),
    ),
    (
        "a forcing count drifts from the baseline",
        lambda root: retype(
            root,
            "docs/research/corpus-measurements.md",
            r"ratchet: \*\*(\d+) rules forced",
        ),
        ("the four forcing outcomes says",),
    ),
    (
        "a claim is reworded, so the check would silently stop running",
        # No number here on purpose: this case is about the WORDING the claim is
        # anchored on, and naming the figure beside it is what made the case rot.
        lambda root: edit(root, "docs/research/corpus-measurements.md", "sweeps all ", "covers "),
        ("the nightly sweep's size was found 0 time(s), expected 1",),
    ),
    (
        "a claim is duplicated into a second paragraph that will rot on its own",
        # The duplicate carries the figure the claim carries, because a second
        # paragraph that agrees with the first today is the thing this case is
        # about: it is right until the corpus moves, and then nothing corrects it.
        lambda root: append(
            root,
            "docs/IMPLEMENTATION-REPORT.md",
            f"\nNor does agreement on {corpus_figure(root, 'total')} vectors say "
            "anything about tomorrow.\n",
        ),
        ("the scoping paragraph on what agreement does not say was found 2 time(s), expected 1",),
    ),
    (
        "a delegated span is reworded, leaving it owned by nobody",
        # Matched the way the gate declares the span, and replaced by prose that
        # states no figure at all: the case is about the span disappearing, and
        # a number on either side of the edit is a copy of a measurement.
        lambda root: reword(
            root,
            "docs/IMPLEMENTATION-REPORT.md",
            r"and replays the full \d+\.",
            "and replays every vector in that set.",
        ),
        ("is delegated to scripts/consumer-lag-gate.py and no longer appears",),
    ),
    (
        "a frozen incident figure is quietly made to track the corpus",
        lambda root: edit(
            root,
            "docs/reference/verifier-contract.md",
            "it scored 0 of 186.",
            "it scored 0 of 190.",
        ),
        (
            "the frozen figure \"the external-rail contract, the shipped CLI's "
            'score" was found 0 time(s)',
        ),
    ),
    (
        "a moved predicate version drifts in the corpus guide",
        lambda root: retype(
            root,
            "docs/guides/corpora.md",
            r"\*\*Adversarial Execution Evidence\*\*, predicate version (\d+)\.\d+",
        ),
        (
            "docs/guides/corpora.md:",
            "the AEE predicate version, in the opening sentence says",
        ),
    ),
    (
        "a moved independent run figure changes",
        lambda root: retype(
            root,
            "docs/research/external-records.md",
            r"scores (\d+)/\d+ on suiteRevision",
        ),
        (
            'the frozen figure "the independent Rust verifier\'s score, as posted" '
            "was found 0 time(s)",
        ),
    ),
    (
        "a moved historic condition figure changes",
        lambda root: retype(
            root,
            "docs/research/corpus-measurements.md",
            r"so (\d+) ids cited by accept vectors",
        ),
        (
            'the frozen figure "the condition-registry section\'s account of the unresolvable ids" '
            "was found 0 time(s)",
        ),
    ),
    (
        "a moved word-spelled annotation count is rewritten",
        lambda root: reword(
            root,
            "docs/research/corpus-measurements.md",
            r"The baseline annotates \w+ sites as",
            f"The baseline annotates {forcing_figure(root, 'annotations') + 1} sites as",
        ),
        ("how many forcing sites carry an annotation says",),
    ),
    (
        "a moved independence delegation disappears",
        lambda root: reword(
            root,
            "docs/research/independence.md",
            r"It\s+has\s+not\s+been\s+run\s+against\s+suiteRevision\s+[\d,\s]*(?:and|or)\s+\d+,",
            "Its later-revision run status is omitted,",
        ),
        ("the independence section's scoping sentence", "no longer appears"),
    ),
    (
        "a moved action-retention declaration disappears",
        lambda root: reword(
            root,
            "docs/guides/runner.md",
            r"uploaded report \(default: `\d+`\)",
            "uploaded report (default omitted)",
        ),
        ("the action's report retention default in days", "no longer appears"),
    ),
]

# --------------------------------------------------------------------------
# Half two: a NEW hand-written count appears where nothing declared one
# --------------------------------------------------------------------------

CENSUS_CASES: list[Case] = [
    (
        "a count that follows a list of pull requests is still read",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nAfter pull requests 3 and 4, {REGISTERED_COUNT} vectors pass.\n",
        ),
        ("nothing accounts for it",),
    ),
    (
        "a new paragraph states today's corpus size",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe corpus holds {corpus_figure(root, 'total')} files as this is written.\n",
        ),
        (f"'{TOTAL}' is an integer equal to the corpus total",),
    ),
    (
        "a new paragraph states today's accept count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nOf those, {corpus_figure(root, 'accept')} are statements a verifier accepts.\n",
        ),
        (f"'{ACCEPT}' is an integer equal to the accept count",),
    ),
    (
        "a new paragraph counts vectors at a size the corpus has never had",
        lambda root: append(root, "BUILD-NOTES.md", "\nThe suite ships 192 vectors in total.\n"),
        ("'192' is an integer counting vectors",),
    ),
    (
        "a new paragraph states a score",
        lambda root: append(
            root, "BUILD-NOTES.md", "\nAn outside rail scored 200/200 against it.\n"
        ),
        ("'200/200' is a ratio",),
    ),
    (
        "a small forcing count is written next to the word it counts",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe ratchet records {forcing_figure(root, 'SILENT')} rules as tolerated.\n",
        ),
        ("is an integer equal to the count of seen-but-tolerated rules",),
    ),
    (
        "a count is attributed to a revision whose ledger row does not carry it",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            "\nThe corpus of suiteRevision 3 held 231 vectors.\n",
        ),
        ("'231' is an integer counting vectors",),
    ),
    (
        "a count appears in a Go comment",
        lambda root: append(
            root,
            "cmd/mutgen/main.go",
            "\n// The corpus this walks holds 231 vectors.\n",
        ),
        ("cmd/mutgen/main.go:", "'231' is an integer counting vectors"),
    ),
    (
        "a count appears in a Python docstring",
        lambda root: append(
            root,
            "scripts/coverage-gate.py",
            '\ndef _note() -> None:\n    """It is replayed over 231 vectors."""\n',
        ),
        ("scripts/coverage-gate.py:", "'231' is an integer counting vectors"),
    ),
    (
        "a count appears in a CI step name",
        lambda root: append(
            root,
            ".github/workflows/ci.yml",
            f"\n# A later note: the nightly sweep covers {forcing_figure(root, 'sites')} sites.\n",
        ),
        ("is an integer equal to the count of mutation sites",),
    ),
    (
        "a changelog entry cites a size the corpus did not have by then",
        lambda root: edit(
            root,
            "vectors/CHANGES.md",
            "## suiteRevision 1 (first public release)",
            "## suiteRevision 1 (first public release)\n\n- A note added later: 231 vectors.",
        ),
        ("'231' is an integer counting vectors",),
    ),
]

# --------------------------------------------------------------------------
# The sources themselves
# --------------------------------------------------------------------------

SOURCE_CASES: list[Case] = [
    (
        "a SCITT member has an unknown kind despite a matching partial breakdown",
        lambda root: scitt_unclassified_member(root, "unclassified"),
        ("unsupported kind 'unclassified'",),
    ),
    (
        "a SCITT member omits its kind despite a matching partial breakdown",
        lambda root: scitt_unclassified_member(root, None),
        ("unsupported kind None",),
    ),
    (
        "a SCITT member has a non-string kind despite a matching partial breakdown",
        lambda root: scitt_unclassified_member(root, ["reject"]),
        ("unsupported kind ['reject']",),
    ),
    (
        "a SCITT count uses True for one real accepting member",
        scitt_boolean_count,
        ("boolean values are not counts",),
    ),
    (
        "the manifest's declared count disagrees with the entries it carries",
        lambda root: retype(root, "vectors/MANIFEST.json", r'"accept": (\d+)'),
        (f"it declares {ACCEPT + 1} accept vector(s) and carries {ACCEPT} accept entr(ies)",),
    ),
    (
        # Aimed at vectors/statements/, because that is where a vector file is.
        # It used to create one in vectors/accept/, and when the corpus flattened
        # into one content-addressed directory that path stopped being a place a
        # vector could be: the case went on writing a file nothing reads, the gate
        # went on passing, and a case asserting a refusal recorded a refusal that
        # was never made.
        "a vector file is added without the manifest hearing about it",
        lambda root: create(root, "vectors/statements/v0000000000000999.json", "{}\n"),
        (f"carries {TOTAL} entr(ies) and vectors/statements/ holds {TOTAL + 1} file(s)",),
    ),
    (
        "the changelog's newest row drifts from the manifest",
        # The row is found through the revision numbering rather than by its own
        # text. Two revisions can carry the same three counts, so the row text
        # never identified which row was being edited on its own, and every
        # revision that landed left the anchor naming a row that was no longer
        # the newest.
        head_row,
        (
            f"declares {TOTAL + 1} vectors ({ACCEPT} accept, {REJECT} reject, "
            f"{INDETERMINATE} indeterminate)",
        ),
    ),
    (
        "a vector index heading drifts from the corpus",
        lambda root: retype(root, "vectors/reject/INDEX.md", r"## Vectors \((\d+)\)"),
        (
            f"the vector-table heading says {REJECT + 1} and vectors/MANIFEST.json "
            f"carries {REJECT} reject vector(s)",
        ),
    ),
    (
        # The third family gets the same closure, in both directions, because a
        # bucket whose table nothing reconciles against the manifest is exactly
        # how five vectors once sat in a directory with no row behind them.
        "the indeterminate index heading drifts from the corpus",
        lambda root: retype(root, "vectors/indeterminate/INDEX.md", r"## Vectors \((\d+)\)"),
        (
            f"the vector-table heading says {INDETERMINATE + 1} and "
            f"vectors/MANIFEST.json carries {INDETERMINATE} indeterminate vector(s)",
        ),
    ),
    (
        # The other direction. One flat directory cannot be split by verdict, so
        # the per-family variant of the case above no longer says anything the
        # case above does not; a file that DISAPPEARS does, and it is the half a
        # generator that only ever adds rows would never exercise.
        "a vector file disappears without the manifest hearing about it",
        remove_first_statement,
        (f"carries {TOTAL} entr(ies) and vectors/statements/ holds {TOTAL - 1} file(s)",),
    ),
    # The case the old heading check could not make. Its two sides lived in one
    # file, so a table short of the corpus and a heading agreeing with that short
    # table passed, which is what five vectors did until the manifest generator
    # refused to run. Deleting a row now leaves the heading untouched and fails
    # anyway, because the row is compared with the corpus and not with the
    # heading above it.
    (
        "an index table loses a row while its heading still agrees with it",
        lambda root: edit(
            root,
            "vectors/reject/INDEX.md",
            "| `v03547f8918e0d7dc` |",
            "| skipped-v03547f8918e0d7dc |",
        ),
        ("the corpus carries ['v03547f8918e0d7dc'] and this table has no row for them",),
    ),
    (
        # The extra row names a WELL-FORMED identifier the corpus does not carry.
        # It used to name `ok-902-invented`, a slug from the naming scheme the
        # corpus retired, and once identifiers became digests the gate's row scan
        # no longer recognised that cell as a row at all -- so the case that
        # asserted the gate refuses an extra row was passing an input the gate
        # could not see. A case about an extra row has to state a row.
        "an index table carries a row for a vector the corpus does not have",
        lambda root: edit(
            root,
            "vectors/accept/INDEX.md",
            "| v18bdbadef67b38f4 |",
            "| v18bdbadef67b38f4 |\n| v0000000000000902 | fail | aee-c-1 | none |",
        ),
        ("['v0000000000000902'] have a row here and no entry",),
    ),
    (
        # And the input the case above used to carry, asserted for what it
        # actually is. A row inside the vector table whose first cell names no
        # identifier is the sixth silent dropper: it is not a row to any reader,
        # so the table is one vector shorter and every count derived from it
        # still agrees with every other.
        "a vector table row names no identifier, so no reader counts it",
        lambda root: edit(
            root,
            "vectors/accept/INDEX.md",
            "| v18bdbadef67b38f4 |",
            "| v18bdbadef67b38f4 |\n| ok-902-invented | fail | aee-c-1 | none |",
        ),
        ("['ok-902-invented'] sit in the vector table and name no identifier",),
    ),
    (
        "one vector is given two index rows, which are then free to disagree",
        lambda root: edit(
            root,
            "vectors/accept/INDEX.md",
            "| v18bdbadef67b38f4 |",
            "| v18bdbadef67b38f4 | fail | aee-c-1 | a second row |\n| v18bdbadef67b38f4 |",
        ),
        ("['v18bdbadef67b38f4'] each carry more than one row",),
    ),
]

CENSUS_CASES.append(
    (
        "a heading number with no section dot is still read as a count",
        lambda root: append(root, "BUILD-NOTES.md", f"\n## {TOTAL} vectors in the corpus\n"),
        (f"'{TOTAL}'",),
    )
)

CENSUS_CASES.append(
    (
        "a two-term ratio beside a slash chain is still a ratio",
        lambda root: append(
            root, "BUILD-NOTES.md", "\nThe rail scored 200/200 on records 1/3/4.\n"
        ),
        ("'200/200' is a ratio",),
    )
)

CENSUS_CASES.append(
    (
        "a registered corpus's per-kind count typed beside a count noun",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe sweep records {REGISTERED_COUNT} unforced rules today.\n",
        ),
        # Not "equal to the reject count of ...": when another published count
        # shares the value the refusal names every source it equals, and this
        # case asks only that the chosen per-kind count is among them.
        (f"the {REGISTERED_KIND} count of {REGISTERED_CORPUS}",),
    )
)

CENSUS_CASES.append(
    (
        "a number standing alone after a publication identifier is still a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nNIST SP 800-53 is cited by a report of {TOTAL} vectors.\n",
        ),
        ("is an integer counting vectors",),
    )
)

CENSUS_CASES.append(
    (
        "a count beside a span of days is still a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nIt took 3 days to write {REGISTERED_COUNT} vectors.\n",
        ),
        ("is an integer counting vectors",),
    )
)

# --------------------------------------------------------------------------
# A measurement is not a count, and no count is read as a measurement
# --------------------------------------------------------------------------

# A registered corpus's total, read from its manifest. It is the value that
# walked onto 104 digest lengths and bit widths when the audit record corpus
# reached 64 members, so the cases below plant whatever that total is today.
AUDIT_RECORD_TOTAL = len(
    json.loads(
        (REPO_ROOT / "corpora/vectors-agent-audit-record/MANIFEST.json").read_text(encoding="utf-8")
    )["vectors"]
)


# The scores the independent-runs ledger posts, spelled as posted.
POSTED = frozenset(
    str(figure["figure"])
    for run in json.loads(
        (REPO_ROOT / "docs" / "INDEPENDENT-RUNS.json").read_text(encoding="utf-8")
    )["runs"]
    for figure in run.get("figures", [])
)


def claim_forms(value: int) -> list[str]:
    """Every shape in which this repository states a total, carrying ``value``.

    Read off the census of the tree as it stood before measurements were told
    apart: the declared claims and the counted prose state a total in these
    shapes and no others. Each is one sentence with no other digit in it, so the
    census can object to exactly one integer per sentence. The last two are the
    cases that matter most: a bare integer whose context says nothing, which must
    still be refused, and a count noun reached through a hyphen after a unit
    word, which must not be mistaken for a measurement.
    """
    return [
        f"Form A: the suite replays {value} members as this is written",
        f"Form B: it cleared all {value} strict passes",
        f"Form C: the verifier exits cleanly over {value} members",
        f"Form D: it prints `members: {value}` on success",
        f"Form E: a gate demanding {value} would go red",
        f"Form F: it stays silent about the {value} that already disagree",
        f"Form G: this is a {value}-member corpus",
        f"Form H: the profile runs {value} cases",
        f"Form I: the ledger carries {value} entries",
        f"Form J: the census reads {value} records",
        f"Form K: the corpus stands at {value} statements",
        f"Form L: it reports {value} single-site weakenings",
        f"Form M: the suite holds {value} vectors",
        *(
            # A ratio the independent-runs ledger posts verbatim is accounted
            # for by that ledger, so planting one would test the ledger rather
            # than this rule. Only those are left out, and only for that value.
            [
                f"Form N: the reader agreed on {value} of {value}",
                f"Form O: the score is {value}/{value}",
            ]
            if f"{value}/{value}" not in POSTED
            else []
        ),
        f"Form P: the export carries the full {value}",
        f"Form Q: the suite ships {value} hex-encoded vectors",
    ]


def measure_forms(value: int) -> list[tuple[str, str]]:
    """Each measurement shape, with the same sentence stripped of what measures.

    The first of each pair must pass and the second must be refused. Holding both
    is what makes the pair mean something: a measure form that passed only
    because its value was not live would pass stripped as well, and the stripped
    sentences are the fail-closed half, an integer whose context no longer says
    what it is.
    """
    return [
        (f"A digest is {value} hex characters", f"A digest is {value} long"),
        (f"Each id is {value} lowercase hex characters", f"Each id is {value} lowercase"),
        (f"The field is a {value}-bit integer", f"The field is a {value} integer"),
        (f"The key carries {value} bits", f"The key carries {value} in all"),
        (f"The buffer is {value} bytes", f"The buffer is {value} wide"),
        (f"The id has {value} digits", f"The id has {value} parts"),
        (
            f"The sentinel is `NOT-{value}-HEX` on purpose",
            f"The sentinel is `NOT-{value}` on purpose",
        ),
        (f"The pattern is `[0-9a-f]{{{value}}}`", f"The pattern is `{{{value}}}`"),
        (f"The check is `len(s) != {value}`", f"The check is `s != {value}`"),
        (f"The prefix is `digest[:{value}]`", f"The prefix is `digest {value}`"),
        (f"A sha256 is <{value} lowercase hex>", f"A sha256 is <{value}>"),
        (f"The digest is {value}\nlowercase hex", f"The digest is {value}\nlowercase"),
    ]


def plant(root: Path, sentences: list[str]) -> None:
    """Append each sentence as its own paragraph, so each is its own sentence."""
    append(root, "BUILD-NOTES.md", "".join(f"\n\n{sentence}.\n" for sentence in sentences))


def claim_form_case(value: int, what: str) -> Case:
    forms = claim_forms(value)
    return (
        f"every claim form states {what} by hand",
        lambda root: plant(root, forms),
        (
            f"FAIL: {len(forms)} count claim(s) do not hold",
            *(f"In: '{form}'" for form in forms),
        ),
    )


def measure_case(value: int, stripped: bool) -> Case:
    pairs = measure_forms(value)
    sentences = [pair[1] if stripped else pair[0] for pair in pairs]
    if stripped:
        return (
            "the measure sentences with their measuring context removed",
            lambda root: plant(root, sentences),
            (f"FAIL: {len(sentences)} count claim(s) do not hold",),
        )
    return (
        "a live corpus total used as a size, a width, a length and an index",
        lambda root: plant(root, sentences),
        ("are accounted for",),
    )


def retype_every_claim(root: Path) -> None:
    """Give every declared claim a wrong value at once, in its own sentence.

    The claims are read from the gate itself, against the staged tree, so the
    case covers every claim form the gate declares today and every one it gains
    later, and names none of their values.
    """
    gate = load_gate(root)
    import countcensus

    by_path: dict[str, list[tuple[int, int, str]]] = {}
    for claim in gate.claims(gate.load_sources()):
        text = (root / claim.path).read_text(encoding="utf-8")
        for hit in countcensus.claim_pattern(claim.opens, claim.closes).finditer(text):
            value = hit.group(1)
            wrong = (
                re.sub(r"\d+", lambda m: str(int(m.group(0)) + 1), value, count=1)
                if re.search(r"\d", value)
                else "9999"
            )
            by_path.setdefault(claim.path, []).append((hit.start(1), hit.end(1), wrong))
    for rel, edits in by_path.items():
        path = root / rel
        text = path.read_text(encoding="utf-8")
        for start, end, wrong in sorted(set(edits), reverse=True):
            text = text[:start] + wrong + text[end:]
        path.write_text(text, encoding="utf-8")


def load_gate(root: Path) -> Any:
    """The gate module, pointed at ``root``, for cases that need its declarations."""
    import importlib.util

    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("count_gate_under_test", GATE)
    if spec is None or spec.loader is None:
        raise SystemExit(f"test setup: {GATE} cannot be loaded as a module.")
    module: Any = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    module.REPO_ROOT = root
    return module


def every_claim_label() -> tuple[str, ...]:
    gate = load_gate(REPO_ROOT)
    return tuple(sorted({claim.label for claim in gate.claims(gate.load_sources())}))


def octal_escape_failures() -> list[str]:
    """A POSIX octal escape is masked whole, and the same digits bare are not.

    In process, against the census masks, so it holds whatever the live totals
    are: `\\303\\251` must leave no digit for the census to read, and `303 251`
    must leave both integers, or the mask is hiding counts it was not written for.
    """
    gate = load_gate(REPO_ROOT)
    import countcensus as cc

    failures: list[str] = []
    escaped = "U+007F is `\\177` and U+00E9 is `\\303\\251`"
    left = re.findall(r"\d+", cc.mask(gate.CENSUS, escaped))
    if left:
        failures.append(f"octal escapes: the census still reads {left} in {escaped!r}")
    bare = "the run killed 303 and kept 251"
    kept = re.findall(r"\d+", cc.mask(gate.CENSUS, bare))
    if kept != ["303", "251"]:
        failures.append(f"octal escapes: the mask took bare integers, leaving {kept} of {bare!r}")
    return failures


def date_and_encoding_failures() -> list[str]:
    """Dates and encoding names are masked; the same digits written bare are not.

    In process, against the census masks, so it holds whatever the live totals
    are: the staged case above only shows the gate quiet, which it also is on a
    day when no figure equals 29, 32 or 16. Here the dates and encoding names
    must leave no digit for the census to read, and the same integers written as
    counts must all stay.
    """
    gate = load_gate(REPO_ROOT)
    import countcensus as cc

    failures: list[str] = []
    shaped = "Measured 29 Nov 2026 and 1 December 2026; it refuses UTF-32, UTF8 and utf-16-le."
    left = re.findall(r"\d+", cc.mask(gate.CENSUS, shaped))
    if left:
        failures.append(f"dates and encodings: the census still reads {left} in {shaped!r}")
    bare = "the run kept 29 of 32 cases and 16 of 8 readers"
    kept = re.findall(r"\d+", cc.mask(gate.CENSUS, bare))
    if kept != ["29", "32", "16", "8"]:
        failures.append(
            f"dates and encodings: the mask took bare integers, leaving {kept} of {bare!r}"
        )
    return failures


def a_thousands_grouped_figure_is_one_integer_and_never_its_groups() -> list[str]:
    """A figure written with thousands separators is one integer, not its groups.

    In process, against the census masks: "56,269 fail" must not leave the 269 for a corpus
    total of 269 to collide with, in any spelling of the separator, and a real claim written
    "269 vectors" must still be read as 269.
    """
    gate = load_gate(REPO_ROOT)
    import countcensus as cc

    failures: list[str] = []

    def digits(text: str) -> list[str]:
        return re.findall(r"\d+", cc.mask(gate.CENSUS, text))

    for text, want in (
        ("56,269 fail", ["56269"]),
        # A plain space is outside the accepted joins: the figure is flagged, its runs separate.
        ("56 269 fail", ["56", "269"]),
        ("56\u2009269 fail", ["56269"]),
        ("56\u202f269 fail", ["56269"]),
        ("56\u00a0269 fail", ["56269"]),
        ("56_269 fail", ["56269"]),
        ("1,234,567 fail", ["1234567"]),
        ("1,234 vectors", ["1234"]),
        ("269 vectors", ["269"]),
        ("the 56 and 269 cases", ["56", "269"]),
        ("56, 269 and 2,69", ["56", "269", "2", "69"]),
        ("56,2699 and 1,2345", ["56", "2699", "1", "2345"]),
    ):
        got = digits(text)
        if got != want:
            failures.append(f"grouped figure: {text!r} leaves {got}, wanted {want}")
    flagged = [(f.text, f.reading) for f in cc.mask_and_figures(gate.CENSUS, "56 269 fail")[1]]
    if flagged != [("56 269", cc.FLAGGED)]:
        failures.append(f"grouped figure: '56 269 fail' is settled as {flagged}, wanted flagged")
    text = "56,269 vectors; 269 vectors"
    claims = [m.group(1) for m in gate.NOUN.finditer(cc.mask(gate.CENSUS, text))]
    if claims != ["269"]:
        failures.append(f"grouped figure: {text!r} reads as the claims {claims}, wanted ['269']")
    return failures


# --------------------------------------------------------------------------
# The grouped-figure rows (scripts/countcensus.py GROUPED, settle; the gate's
# COUNT_SPLIT_FIGURE notice). Each function below is one row of the item's spec
# and main() calls it; every input runs through the gate's own readers.
# --------------------------------------------------------------------------

#: Every test id the item's spec names in this file (its [[attack]] rows, the [accepted_inputs]
#: membership test and the [proof] differential and census tests). The id test below holds each
#: one defined at the top level of this file and called by main().
SPEC_TEST_IDS = (
    "a_grouped_figure_in_any_decimal_digit_script_is_one_integer",
    "only_the_five_accepted_joins_make_one_integer_and_a_lookalike_join_is_flagged",
    "a_mixed_join_figure_is_flagged_and_no_grouped_figure_hides_a_claim_beside_it",
    "group_widths_signs_and_neighbours_decide_one_integer_or_its_runs",
    "grouped_reading_changes_no_per_file_verdict_but_the_groups_it_joins",
    "a_thousands_grouped_figure_is_one_integer_and_never_its_groups",
    "generated_figures_match_their_construction_labels",
    "a_corpus_member_added_without_the_readme_counts_fails_and_names_the_file",
    "a_stale_claim_after_a_plain_space_join_is_still_refused",
    "a_stale_claim_inside_a_mixed_join_figure_is_still_refused",
    "every_figure_outside_the_accepted_set_prints_count_split_figure_and_the_summary_counts_it",
    "every_test_id_the_spec_names_is_defined_and_called_by_main",
    "the_cannot_catch_section_names_every_residue_the_reader_accepts",
    "a_grouped_figure_in_a_ratio_never_loses_the_ratio_token_silently",
    "no_mask_splits_a_candidate_figure_silently_or_reads_a_cut_prefix_whole",
    "a_cached_mask_is_never_reused_after_the_figure_reading_changes",
)

#: The accepted joins (A) and the joins outside them (J minus A), spelled out here rather than
#: read from the reader, so a change to the reader's sets fails these rows.
ACCEPTED = (",", "_", " ", " ", " ")
LOOKALIKE = (" ", "'", "’", "٬", "，")
#: The eight digit scripts of the round-4 probe.
SCRIPTS = {
    "ascii": 0x30,
    "arabic-indic": 0x660,
    "extended arabic-indic": 0x6F0,
    "devanagari": 0x966,
    "fullwidth": 0xFF10,
    "bengali": 0x9E6,
    "thai": 0xE50,
    "mathematical bold": 0x1D7CE,
}
DIGIT_RUN = re.compile(r"\d+")


@functools.cache
def _figure_gate() -> Any:
    """The gate module for the in-process figure rows, loaded once."""
    return load_gate(REPO_ROOT)


def _cc() -> Any:
    _figure_gate()
    import countcensus

    return countcensus


def _spell(ascii_digits: str, zero: int) -> str:
    """``ascii_digits`` with every ASCII digit moved to the script whose zero is ``zero``."""
    return "".join(chr(zero + int(ch)) if ch.isdigit() else ch for ch in ascii_digits)


def _read(text: str, census: Any = None) -> tuple[str, tuple[Any, ...]]:
    gate = _figure_gate()
    reading: tuple[str, tuple[Any, ...]] = _cc().mask_and_figures(census or gate.CENSUS, text)
    return reading


def _runs(text: str, census: Any = None) -> list[str]:
    return DIGIT_RUN.findall(_read(text, census)[0])


def _off_runs(text: str) -> list[str]:
    """The runs the masks alone leave: the reading before grouped figures existed."""
    gate = _figure_gate()
    return _runs(text, dataclasses.replace(gate.CENSUS, read_figures=False))


def _figures(text: str) -> list[tuple[str, str]]:
    return [(figure.text, figure.reading) for figure in _read(text)[1]]


def _tokens(text: str, live: dict[int, str]) -> list[str]:
    gate = _figure_gate()
    cc = _cc()
    masked = _read(text)[0]
    found = cc.count_tokens(gate.CENSUS, cc.Quantities(current=live), masked, [(0, len(text))])
    return [token.figure for token in found]


def _claims(text: str) -> list[tuple[int, str]]:
    """The NOUN tokens of ``text`` (no value live): (offset, figure)."""
    gate = _figure_gate()
    cc = _cc()
    masked = _read(text)[0]
    found = cc.count_tokens(gate.CENSUS, cc.Quantities(current={}), masked, [(0, len(text))])
    return [(token.start, token.figure) for token in found]


def _one_integer(text: str, figure: str, failures: list[str], row: str) -> None:
    """``figure`` in ``text`` is read whole: one run, equal to int() of its digits, no flag."""
    cc = _cc()
    want = "".join(DIGIT_RUN.findall(figure))
    masked, found = _read(text)
    start = text.index(figure)
    span_runs = DIGIT_RUN.findall(masked[start : start + len(figure)])
    readings = [(f.text, f.reading) for f in found]
    if span_runs != [want] or int(span_runs[0]) != int(want):
        failures.append(f"{row}: {text!r} leaves {span_runs} over {figure!r}, wanted [{want!r}]")
    if readings != [(figure, cc.WHOLE)]:
        failures.append(f"{row}: {text!r} is settled as {readings}, wanted it read whole")


def _flagged(text: str, figure: str, failures: list[str], row: str) -> None:
    """``figure`` is flagged once and every run stays as the masks alone leave it."""
    cc = _cc()
    readings = _figures(text)
    if readings != [(figure, cc.FLAGGED)]:
        failures.append(f"{row}: {text!r} is settled as {readings}, wanted {figure!r} flagged")
    if _runs(text) != _off_runs(text):
        failures.append(f"{row}: {text!r} leaves {_runs(text)}, not its runs {_off_runs(text)}")


def _not_a_figure(text: str, failures: list[str], row: str) -> None:
    """No candidate: the runs are the masks' alone and nothing is flagged."""
    if _figures(text):
        failures.append(f"{row}: {text!r} holds the candidates {_figures(text)}, wanted none")
    if _runs(text) != _off_runs(text):
        failures.append(f"{row}: {text!r} leaves {_runs(text)}, wanted {_off_runs(text)}")


def _nd_zeros() -> list[int]:
    """The zero of every Unicode decimal digit block (category Nd), by code point."""
    return [
        code
        for code in range(0x110000)
        if unicodedata.category(chr(code)) == "Nd" and unicodedata.digit(chr(code)) == 0
    ]


def a_grouped_figure_in_any_decimal_digit_script_is_one_integer() -> list[str]:
    """Every decimal digit script, each join of A and head widths 1 to 3: one integer.

    Every Nd block is drawn by name, not only the four the generator samples; a figure whose
    digits mix two scripts is one integer too, and a claim in Arabic-Indic digits is a claim.
    """
    row = "encoding-case"
    failures: list[str] = []
    zeros = _nd_zeros()
    if len(zeros) < 60:
        failures.append(f"{row}: only {len(zeros)} decimal digit blocks found; the walk is broken")
    for zero in zeros:
        for join in ACCEPTED:
            for head in ("5", "56", "562"):
                figure = _spell(f"{head}{join}269", zero)
                _one_integer(f"the run had {figure} fail", figure, failures, row)
    # Mixed scripts: Arabic-Indic with ASCII, ASCII-Devanagari head with a Thai-ASCII-Thai tail
    # (56 269), fullwidth inside an ASCII group. Every one is checked; none is skipped.
    for figure in ("\u0665\u0666,2\u0666\u0669", "5\u096c\u2009\u0e526\u0e59", "1,2\uff133"):
        _one_integer(f"the run had {figure} fail", figure, failures, row)
    # A tail of four mixed-script digits is no grouped figure (the lookahead refuses a digit after
    # J and three digits), in any script.
    _not_a_figure("the run had 5\u096c\u2009\u0e52\u0e566\u0e59 fail", failures, row)
    claim = "٢٦٩ vectors"
    if [figure for _, figure in _claims(claim)] != ["٢٦٩"]:
        failures.append(f"{row}: {claim!r} is not the claim 269: {_claims(claim)}")
    return failures


def only_the_five_accepted_joins_make_one_integer_and_a_lookalike_join_is_flagged() -> list[str]:
    """Each join of A makes one integer; each join of J minus A is flagged with its runs.

    A comma and a space, a line break, a tab and a period never join and are not flagged; and
    "56 269 vectors" keeps the claim 269.
    """
    row = "whitespace-separators"
    failures: list[str] = []
    for join in ACCEPTED:
        _one_integer(f"the run had 56{join}269 fail", f"56{join}269", failures, row)
    for join in LOOKALIKE:
        _flagged(f"the run had 56{join}269 fail", f"56{join}269", failures, row)
    for join in (", ", "\n", "\t", "."):
        _not_a_figure(f"the run had 56{join}269 fail", failures, row)
    text = "56 269 vectors"
    if [figure for _, figure in _claims(text)] != ["269"]:
        failures.append(f"{row}: {text!r} reads as the claims {_claims(text)}, wanted ['269']")
    return failures


def a_mixed_join_figure_is_flagged_and_no_grouped_figure_hides_a_claim_beside_it() -> list[str]:
    """Two different joins make one maximal candidate, flagged; a claim beside a figure stays."""
    row = "order-duplicates"
    failures: list[str] = []
    for figure in ("1,234_567", "1,234 567", "1 234,567"):
        _flagged(f"a run of {figure} fail", figure, failures, row)
        if _runs(f"a run of {figure} fail") != ["1", "234", "567"]:
            failures.append(f"{row}: {figure!r} is not kept as its runs 1, 234 and 567")
    for text in (
        "269 vectors (56,269 fail)",
        "56,269 fail; 269 vectors",
        "1,234,567 and 269 vectors",
    ):
        want = [(text.index("269 vectors"), "269")]
        if _claims(text) != want:
            failures.append(f"{row}: {text!r} reads as the claims {_claims(text)}, wanted {want}")
    text = "269 vectors; 56,269 fail; 269 vectors"
    want = [(0, "269"), (text.rindex("269 vectors"), "269")]
    if _claims(text) != want:
        failures.append(f"{row}: {text!r} reads as the claims {_claims(text)}, wanted {want}")
    return failures


def group_widths_signs_and_neighbours_decide_one_integer_or_its_runs() -> list[str]:
    """Head and group widths, signs and neighbours: one integer, or the runs as before."""
    row = "limits-integer-time"
    cc = _cc()
    failures: list[str] = []
    for head in ("5", "56", "562"):
        _one_integer(f"had {head},269 fail", f"{head},269", failures, row)
    for text in ("had 2026,269 fail", "had 1,23,456 fail", "had 56,2699 fail"):
        _not_a_figure(text, failures, row)
    if [figure for _, figure in _claims("1,234 vectors")] != ["1234"]:
        failures.append(f"{row}: '1,234 vectors' is not the claim 1234: {_claims('1,234 vectors')}")
    if _claims("12,345 vectors"):
        failures.append(f"{row}: '12,345 vectors' yields {_claims('12,345 vectors')}, wanted none")
    _one_integer("had 0,269 fail", "0,269", failures, row)
    if [int(run) for run in _runs("had 0,269 fail")] != [269]:
        failures.append(f"{row}: '0,269' is not the integer 269: {_runs('had 0,269 fail')}")
    for text in ("had 1,234.5 fail", "had 1,000-2,000 fail", "had -56,269 fail", "had /56,269 x"):
        _not_a_figure(text, failures, row)
    _one_integer("had −56,269 fail", "56,269", failures, row)
    for text in ("on 9 Dec 2026 we", "at 10:00:30 we"):
        if _runs(text) or _figures(text):
            failures.append(f"{row}: {text!r} leaves {_runs(text)} and {_figures(text)}")
    if _figures("80,438 bytes") != [("80,438", cc.INSIDE)] or _runs("80,438 bytes"):
        failures.append(f"{row}: '80,438 bytes' is {_figures('80,438 bytes')}, not masked")
    return failures


# The tree of pull request 950 (lane/gruszka-null-records-cases-1209), which carries the FAILURE 4
# figure "56,269 fail"; the census reads it beside origin/main.
PR950_TREE = "8c827f3fde5801f209425b7f4ec432a91306605d"


def _git_out(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(REPO_ROOT), *args], capture_output=True, text=True, check=False
    )


def _census_ref(ref: str) -> str | None:
    """The commit ``ref`` names, fetched from origin when it is a full id absent here."""
    found = _git_out("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    if found.returncode == 0:
        return found.stdout.strip()
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        _git_out("fetch", "--quiet", "--no-tags", "origin", ref)
        found = _git_out("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
        if found.returncode == 0:
            return found.stdout.strip()
    return None


def _census_texts(commit: str) -> tuple[dict[str, str], list[str]]:
    """Every READ_SUFFIXES file of ``commit`` read from its blob, exempt files included.

    The gate's three SELF files are left out (they hold the shapes on purpose). Returns the
    texts and the paths that are not UTF-8, which the gate could not read either.
    """
    gate = _figure_gate()
    cc = _cc()
    self_files = ("scripts/count-gate.py", "scripts/count-gate-test.py", "scripts/countcensus.py")
    modes = cc.tracked_modes(REPO_ROOT, commit)
    chosen = {
        rel: blob
        for rel, (mode, blob) in modes.items()
        if Path(rel).suffix in gate.READ_SUFFIXES
        and mode in ("100644", "100755")
        and rel not in self_files
    }
    texts: dict[str, str] = {}
    unreadable: list[str] = []
    for rel, raw in cc.read_blobs(REPO_ROOT, chosen).items():
        try:
            texts[rel] = raw.decode("utf-8")
        except UnicodeDecodeError:
            unreadable.append(rel)
    return texts, unreadable


def _census_differences(
    where: str,
    starts: list[int],
    off: dict[tuple[int, int, str], bool],
    on: dict[tuple[int, int, str], bool],
    whole: list[Any],
    whole_or_unit: list[Any],
    failures: list[str],
) -> int:
    """Count the tokens that differ between the two readings; refuse each no figure explains.

    A token new with figures on must lie in a figure read whole; a token gone must lie in one
    read whole or masked with its unit; a ratio may cross such a figure. A token present in
    both readings with another verdict is never explained.
    """
    differences = 0
    for key in sorted(set(off) | set(on)):
        start, end, shown = key
        if off.get(key) == on.get(key):
            continue
        differences += 1
        allowed = whole if key not in off else whole_or_unit
        inside = any(f.start <= start and end <= f.end for f in allowed)
        ratio = "/" in shown and any(f.start < end and start < f.end for f in allowed)
        if (key in off and key in on) or not (inside or ratio):
            line = bisect.bisect_right(starts, start)
            side = "new" if key not in off else ("gone" if key not in on else "changed")
            failures.append(f"{where}:{line} {side} token {shown!r} meets no figure")
    return differences


def _census_of(label: str, commit: str, failures: list[str]) -> dict[str, int]:
    """One tree of the census: per-file tokens and verdicts with figures read off and on."""
    gate = _figure_gate()
    cc = _cc()
    row = f"real-corpus-census {label}"
    texts, unreadable = _census_texts(commit)
    src = gate.load_sources()
    quantities = gate.quantities(src)
    _claim_out, covered = cc.check_claims(gate.claims(src), texts)
    cc.check_declarations(gate.DELEGATED, gate.FROZEN, texts, covered)
    gate.index_failures(texts, covered)
    off_census = dataclasses.replace(gate.CENSUS, read_figures=False)
    tally = {reading: 0 for reading in cc.READINGS}
    files = candidates = differences = 0
    for rel, text in sorted(texts.items()):
        try:
            regions = cc.prose_regions(rel, text)
        except SystemExit:
            unreadable.append(rel)
            continue
        files += 1
        masked_off, spans = cc.blank_masks(gate.CENSUS.masks, text)
        masked_on, found = cc.settle_figures(gate.CENSUS, text, masked_off, spans)
        if cc.settle_figures(off_census, text, masked_off, spans) != (masked_off, ()):
            failures.append(f"{row}: the off switch still reads a figure in {rel}")
        hits = [hit.span() for hit in cc.GROUPED.finditer(text)]
        if [(figure.start, figure.end) for figure in found] != hits:
            failures.append(f"{row}: {rel} settles {len(found)} figures of {len(hits)} candidates")
        starts = cc.line_starts(text)
        prose = [
            figure
            for figure in found
            if any(low < figure.end and figure.start < high for low, high in regions)
        ]
        for figure in prose:
            candidates += 1
            if figure.reading not in tally:
                failures.append(f"{row}: {rel} figure {figure.text!r} is in no bucket")
                continue
            tally[figure.reading] += 1
        whole = [f for f in prose if f.reading in (cc.WHOLE, cc.WHOLE_OVER_ZERO)]
        whole_or_unit = [*whole, *[f for f in prose if f.reading == cc.UNIT]]
        verdicts = []
        for masked in (masked_off, masked_on):
            tokens = cc.count_tokens(gate.CENSUS, quantities, masked, regions)
            verdicts.append(
                {
                    (token.start, token.end, token.figure): cc.accounted(
                        gate.CENSUS, quantities, rel, text, token, covered.get(rel, [])
                    )
                    is not None
                    for token in tokens
                }
            )
        off, on = verdicts
        differences += _census_differences(
            f"{row}: {rel}", starts, off, on, whole, whole_or_unit, failures
        )
    flagged = tally[cc.FLAGGED]
    print(
        f"census {label} {commit[:12]}: files={files} unreadable={len(unreadable)} "
        f"candidates={candidates} "
        + " ".join(f"{reading.replace(' ', '_')}={n}" for reading, n in tally.items())
        + f" token_differences={differences}"
    )
    if candidates < 60:
        failures.append(f"{row}: {candidates} candidates, under census_min_inputs 60")
    if candidates and flagged / candidates > 0.05:
        failures.append(f"{row}: {flagged} of {candidates} flagged, over outside_max_share 0.05")
    return {"candidates": candidates, **tally}


def grouped_reading_changes_no_per_file_verdict_but_the_groups_it_joins() -> list[str]:
    """The census: origin/main and the PR 950 tree, per file, with figures read off and on.

    Every tracked READ_SUFFIXES file, exempt ones included, the gate's SELF files excluded. A
    token new with figures on must lie in an accepted figure read whole (a ratio may cross one);
    a token gone must lie in one read whole or masked with its unit. Each candidate is in
    exactly one bucket, at least 60 are read, and at most 5 percent are flagged.
    """
    failures: list[str] = []
    for label, ref in (("origin/main", "origin/main"), ("pr950", PR950_TREE)):
        commit = _census_ref(ref)
        if commit is None:
            failures.append(f"real-corpus-census: {ref} is not readable here, so it was not read")
            continue
        _census_of(label, commit, failures)
    return failures


# The generator's parts (the [proof] differential). Neighbours no census mask takes.
GEN_LEFT_OK = ("", " ", "(", "= ", ": ", "−", "7/")
GEN_LEFT_BAD = ("x", ".", ",", "+", "-", "a/")
GEN_RIGHT_OK = ("", " ", ")", ". ", ", ", ";", " and")
GEN_RIGHT_BAD = ("x", ".5", ",5", "-5")
GEN_NOT_JOINS = (", ", "\n", ".", "\t")
GEN_ZEROS = (0x30, 0x660, 0x6F0, 0x966, 0xFF10)
ONE, FLAG, NOT = "ONE-INTEGER", "FLAGGED", "NOT-A-FIGURE"


def _gen_label(head: int, widths: list[int], joins: list[str], left: str, right: str) -> str:
    """The label of a generated figure, from its parts alone."""
    shape = 1 <= head <= 3 and all(w == 3 for w in widths) and all(j in J_ALL for j in joins)
    if not (shape and left in GEN_LEFT_OK and right in GEN_RIGHT_OK):
        return NOT
    return ONE if len(set(joins)) == 1 and joins[0] in ACCEPTED else FLAG


J_ALL = ACCEPTED + LOOKALIKE


def _gen_parts(rng: random.Random, target: str) -> tuple[int, list[int], list[str], str, str]:
    """Parts built for ``target``; a NOT-A-FIGURE input carries one defect no sub-run escapes."""
    groups = rng.randint(1, 3)
    head, widths = rng.randint(1, 3), [3] * groups
    left, right = rng.choice(GEN_LEFT_OK), rng.choice(GEN_RIGHT_OK)
    if target == ONE:
        joins = [rng.choice(ACCEPTED)] * groups
    elif target == FLAG:
        if groups > 1 and rng.random() < 0.5:
            joins = [rng.choice(J_ALL) for _ in range(groups)]
            while len(set(joins)) == 1:
                joins = [rng.choice(J_ALL) for _ in range(groups)]
        else:
            joins = [rng.choice(LOOKALIKE)] * groups
    else:
        defect = rng.choice(("join", "head", "width", "left", "right"))
        joins = [rng.choice((",", "_")) for _ in range(groups)]
        if defect == "join":
            joins = [rng.choice(GEN_NOT_JOINS) for _ in range(groups)]
        elif defect == "head":
            head = 4
        elif defect == "width":
            widths[rng.randrange(groups)] = rng.choice((2, 4))
        elif defect == "left":
            left = rng.choice(GEN_LEFT_BAD)
        else:
            joins = [rng.choice(J_ALL) for _ in range(groups)]
            right = rng.choice(GEN_RIGHT_BAD)
    return head, widths, joins, left, right


def _gen_digits(rng: random.Random, width: int, zeros: tuple[int, ...]) -> str:
    """A run of ``width`` digits, its first one non-zero, each from one of ``zeros``' scripts."""
    values = [rng.randint(1, 9)] + [rng.randint(0, 9) for _ in range(width - 1)]
    return "".join(chr(rng.choice(zeros) + value) for value in values)


def _generated_reading(label: str, text: str, start: int, figure: str, digits: str) -> list[str]:
    """What the reader made of one generated sentence, against its label."""
    gate = _figure_gate()
    cc = _cc()
    masked, found = _read(text)
    readings = [(f.start, f.end, f.reading) for f in found]
    off = _read(text, dataclasses.replace(gate.CENSUS, read_figures=False))[0]
    end = start + len(figure)
    if label == ONE:
        got = DIGIT_RUN.findall(masked[start:end])
        if readings != [(start, end, cc.WHOLE)] or got != [digits] or int(got[0]) != int(digits):
            return [f"generator {label}: {text!r} reads {got} as {readings}"]
        return []
    if label == FLAG:
        notices, _ = gate.figure_report([("generated.md", 1, f) for f in found])
        if readings != [(start, end, cc.FLAGGED)] or masked != off:
            return [f"generator {label}: {text!r} reads {masked!r} as {readings}"]
        if len(notices) != 1 or not notices[0].startswith("COUNT_SPLIT_FIGURE "):
            return [f"generator {label}: {text!r} met no COUNT_SPLIT_FIGURE: {notices}"]
        return []
    if found or masked != off:
        return [f"generator {label}: {text!r} reads {masked!r} as {readings}"]
    return []


def generated_figures_match_their_construction_labels() -> list[str]:
    """The differential: seeded figures built from D8's parts, labelled from the parts alone.

    ONE-INTEGER: one digit run over the figure, equal to int() of its digits. FLAGGED: the
    figure settled as flagged, its runs as the masks alone leave them, and one
    COUNT_SPLIT_FIGURE notice from the gate's own report. NOT-A-FIGURE: no candidate and the
    masks' reading unchanged. At least 200 of each label.
    """
    failures: list[str] = []
    rng = random.Random(20261209)
    seen = {ONE: 0, FLAG: 0, NOT: 0}
    for index in range(900):
        target = (ONE, FLAG, NOT)[index % 3]
        head, widths, joins, left, right = _gen_parts(rng, target)
        zeros = (rng.choice(GEN_ZEROS),) if rng.random() < 0.7 else tuple(rng.sample(GEN_ZEROS, 2))
        runs = [_gen_digits(rng, head, zeros)] + [_gen_digits(rng, w, zeros) for w in widths]
        figure = runs[0] + "".join(join + run for join, run in zip(joins, runs[1:], strict=True))
        label = _gen_label(head, widths, joins, left, right)
        if label != target:
            failures.append(f"generator: parts built for {target} label as {label}: {figure!r}")
        seen[label] += 1
        text = f"the run had {left}{figure}{right} done"
        start = len(f"the run had {left}")
        failures.extend(_generated_reading(label, text, start, figure, "".join(runs)))
    short = [label for label, n in seen.items() if n < 200]
    if short:
        failures.append(f"generator: under 200 inputs for {short}: {seen}")
    return failures


def _gate_output(root: Path, cache: str | None) -> tuple[int, str]:
    """The gate on ``root`` with COUNT_CENSUS_CACHE set to ``cache``, or unset."""
    env = {key: value for key, value in os.environ.items() if key != CACHE_ENV}
    if cache is not None:
        env[CACHE_ENV] = cache
    proc = subprocess.run(
        [sys.executable, str(GATE), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    return proc.returncode, proc.stdout + proc.stderr


def a_corpus_member_added_without_the_readme_counts_fails_and_names_the_file(
    template: Path, cache: str
) -> list[str]:
    """textCounts.published raised by three: the README and INDEX places are each named."""
    row = "x-corpus-change-leaves-stated-counts"
    corpus = "corpora/vectors-agent-audit-record"
    old = json.loads((template / corpus / "MANIFEST.json").read_text(encoding="utf-8"))
    was = int(old["textCounts"]["published"])
    now = was + 3
    places = (
        (f"{corpus}/README.md", f"split: {was} published and", f"split: {now} published and"),
        (
            f"{corpus}/README.md",
            f"| all {was} members: every member",
            f"| all {now} members: every member",
        ),
        (
            f"{corpus}/INDEX.md",
            f"{was} members test rules a published",
            f"{now} members test rules a published",
        ),
    )
    labels = (
        "the audit-record published-text count the README states",
        "the audit-record members the current release tests",
        "the audit-record published-text count the index states",
    )
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        for updated in (0, 1, 3):
            root = Path(raw) / f"tree{updated}"
            copy_staged(template, root)
            edit(root, f"{corpus}/MANIFEST.json", f'"published": {was}', f'"published": {now}')
            for rel, before, after in places[:updated]:
                edit(root, rel, before, after)
            code, output = _gate_output(root, cache)
            stale = [
                f"{place[0]}: {label} says '{was}'"
                for place, label in zip(places[updated:], labels[updated:], strict=True)
            ]
            missing = [phrase for phrase in stale if phrase not in output]
            if updated < 3 and (code != 1 or missing):
                failures.append(
                    f"{row}: {updated} place(s) updated, the gate exits {code} and does not name "
                    f"{missing}:\n{output}"
                )
            if updated == 3 and code != 0:
                failures.append(f"{row}: every place updated and the gate exits {code}:\n{output}")
    return failures


def a_stale_claim_after_a_plain_space_join_is_still_refused(
    template: Path, cache: str
) -> list[str]:
    """A plain-space pair keeps both runs: the stale claim 269 is refused, never read as 12269."""
    row = "whitespace-separators F1"
    failures: list[str] = []
    live = {269: "a live total"}
    for text, head in (
        ("step 12 269 vectors pass", "12"),
        ("Table 2 269 vectors pass", "2"),
        ("56 269 fail", "56"),
    ):
        _flagged(text, f"{head} 269", failures, row)
        if "269" not in _tokens(text, live):
            failures.append(f"{row}: {text!r} lost the token 269: {_tokens(text, live)}")
    for name, zero in SCRIPTS.items():
        for head in ("1", "12", "123"):
            figure = _spell(f"{head} 269", zero)
            text = f"step {figure} vectors pass"
            _flagged(text, figure, failures, row)
            tail = _spell("269", zero)
            if [shown for _, shown in _claims(text)] != [tail]:
                failures.append(f"{row} {name}: {text!r} reads the claims {_claims(text)}")
    _flagged("had 1 234 567 fail", "1 234 567", failures, row)
    sentence = "step 12 269 vectors pass"
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw) / "tree"
        copy_staged(template, root)
        lines = (root / "BUILD-NOTES.md").read_text(encoding="utf-8").count("\n")
        append(root, "BUILD-NOTES.md", f"\n{sentence}\n")
        code, output = _gate_output(root, cache)
    notice = f"COUNT_SPLIT_FIGURE BUILD-NOTES.md:{lines + 2} '12 269' read as its runs"
    if code != 1 or "BUILD-NOTES.md" not in output or "'269'" not in output:
        failures.append(f"{row}: the staged {sentence!r} exits {code}, unrefused:\n{output}")
    if output.count(notice) != 1:
        failures.append(f"{row}: the staged {sentence!r} does not print {notice!r}:\n{output}")
    return failures


def a_stale_claim_inside_a_mixed_join_figure_is_still_refused() -> list[str]:
    """Two join characters make one flagged candidate, every run kept, never one integer."""
    row = "order-duplicates F2"
    failures: list[str] = []
    for figure in ("1,234 567", "1,234_567", "1 234,567", "1_234 567"):
        _flagged(f"a run of {figure} vectors", figure, failures, row)
    if [shown for _, shown in _claims("1,234 567 vectors")] != ["567"]:
        failures.append(
            f"{row}: '1,234 567 vectors' lost the claim 567: {_claims('1,234 567 vectors')}"
        )
    text = "56,269 123 vectors"
    _flagged(text, "56,269 123", failures, row)
    if _runs(text) != ["56", "269", "123"]:
        failures.append(f"{row}: {text!r} leaves {_runs(text)}, wanted 56, 269 and 123")
    if [shown for _, shown in _claims(text)] != ["123"]:
        failures.append(f"{row}: {text!r} reads the claims {_claims(text)}, wanted ['123']")
    return failures


SUMMARY = re.compile(
    r"Grouped figures: (\d+) read whole, (\d+) flagged \(COUNT_SPLIT_FIGURE\), "
    r"(\d+) split by a mask, (\d+) masked with a unit\."
)


def _figure_lines(output: str) -> tuple[list[str], tuple[int, ...] | None]:
    notices = [line for line in output.splitlines() if line.startswith("COUNT_SPLIT_FIGURE ")]
    found = SUMMARY.search(output)
    return notices, (tuple(int(n) for n in found.groups()) if found else None)


def every_figure_outside_the_accepted_set_prints_count_split_figure_and_the_summary_counts_it(
    template: Path, cache: str
) -> list[str]:
    """One COUNT_SPLIT_FIGURE line per flagged figure, the four counts, and the same from cache.

    The fixture holds every join of J minus A in the eight scripts, a mixed join and a flagged
    figure a mask touches, plus one candidate of each reading of an accepted figure. The
    summary counts move by exactly the fixture's buckets; a run with the cache unset, one that
    fills the cache and one served from it print the same lines and counts.
    """
    row = "x-outside-figure-passes-silently"
    failures: list[str] = []
    flagged = [_spell(f"7{join}731", zero) for zero in SCRIPTS.values() for join in LOOKALIKE]
    flagged += ["7,731_913", "#7 731"]
    buckets = (
        ("the fixture had 7,731 apples", (1, 0, 0, 0)),
        ("the fixture had 7,005 pears", (1, 0, 0, 0)),
        ("see base.py:731,913 there", (0, 0, 1, 0)),
        ("the fixture took 3,317 seconds", (0, 0, 0, 1)),
        ("the fixture took 7,913 bytes", (0, 0, 0, 0)),
    )
    body = "".join(f"the fixture had {figure} plums\n" for figure in flagged)
    body += "".join(f"{text}\n" for text, _ in buckets)
    want_delta = tuple(sum(counts[i] for _, counts in buckets) for i in range(4))
    want_delta = (want_delta[0], len(flagged), want_delta[2], want_delta[3])
    rel = "docs/figure-fixture.md"
    with tempfile.TemporaryDirectory() as raw:
        _base_code, base = _gate_output(template, cache)
        root = Path(raw) / "tree"
        copy_staged(template, root)
        create(root, rel, body)
        subprocess.run(["git", "add", rel], cwd=root, check=True, capture_output=True)
        outputs = [
            _gate_output(root, None)[1],
            _gate_output(root, cache)[1],
            _gate_output(root, cache)[1],
        ]
    base_notices, base_counts = _figure_lines(base)
    if base_counts is None:
        return [f"{row}: the staged tree's output carries no figure summary:\n{base}"]
    readings = [_figure_lines(output) for output in outputs]
    notices, counts = readings[0]
    if any(reading != readings[0] for reading in readings[1:]):
        failures.append(f"{row}: the cache changed the figure lines or counts: {readings}")
    if counts is None:
        return [*failures, f"{row}: the fixture's output carries no figure summary"]
    new = [line for line in notices if line not in base_notices]
    want = [
        f"COUNT_SPLIT_FIGURE {rel}:{line} '{figure.removeprefix('#')}' read as its runs"
        for line, figure in enumerate(flagged, start=1)
    ]
    if new != want:
        failures.append(f"{row}: the fixture's notices are {new}, wanted {want}")
    delta = tuple(after - before for after, before in zip(counts, base_counts, strict=True))
    if delta != want_delta:
        failures.append(f"{row}: the summary counts moved by {delta}, wanted {want_delta}")
    if counts[1] != len(notices):
        failures.append(f"{row}: {counts[1]} flagged on the summary, {len(notices)} notice lines")
    return failures


def _id_findings(source: str, ids: tuple[str, ...]) -> list[str]:
    """Each id that is not a top-level function main() calls, and each public function unwired.

    A public top-level function is wired when main() calls it or other code of the file names
    it (a helper); one named nowhere but its own definition is a written test nobody runs.
    """
    tree = ast.parse(source)
    defined = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    main = defined.get("main")
    called = {
        node.func.id
        for node in (ast.walk(main) if main is not None else ())
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    named: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name not in ("main",):
            inner = [n for stmt in node.body for n in ast.walk(stmt)]
        else:
            inner = list(ast.walk(node))
        named |= {n.id for n in inner if isinstance(n, ast.Name)}
    findings = [f"{name} is not a top-level function" for name in ids if name not in defined]
    findings += [
        f"{name} is not called by main()" for name in ids if name in defined and name not in called
    ]
    findings += [
        f"{name} is a public top-level function nothing calls"
        for name in defined
        if not name.startswith("_") and name != "main" and name not in called and name not in named
    ]
    return findings


def every_test_id_the_spec_names_is_defined_and_called_by_main() -> list[str]:
    """Every id the spec names is a top-level function main() calls; no public test is unwired.

    Its self-check: a fixture with one id missing and one defined but not called fails naming both.
    """
    row = "x-spec-test-id-missing-at-head"
    failures = [
        f"{row}: {finding}"
        for finding in _id_findings(Path(__file__).read_text(encoding="utf-8"), SPEC_TEST_IDS)
    ]
    fixture = (
        "def kept():\n    return []\n\ndef idle():\n    return []\n\ndef main():\n    kept()\n"
    )
    got = _id_findings(fixture, ("kept", "gone", "idle"))
    want = [
        "gone is not a top-level function",
        "idle is not called by main()",
        "idle is a public top-level function nothing calls",
    ]
    if got != want:
        failures.append(f"{row}: the self-check found {got}, wanted {want}")
    return failures


RESIDUE = re.compile(r'"([^"\n]+)" reads as (nothing|\d+(?: and \d+)*)')


def the_cannot_catch_section_names_every_residue_the_reader_accepts() -> list[str]:
    """The gate's "What this cannot catch" section names each residue, and the code agrees."""
    row = "x-residue-unnamed-in-gate-text"
    doc = ast.get_docstring(ast.parse(GATE.read_text(encoding="utf-8"))) or ""
    head = "What this cannot catch\n----------------------"
    if head not in doc:
        return [f"{row}: count-gate.py has no 'What this cannot catch' section"]
    section = doc.split(head, 1)[1].split("Where the mechanism lives", 1)[0]
    stated = {example: reading for example, reading in RESIDUE.findall(" ".join(section.split()))}
    failures: list[str] = []
    for example in ("602,627", "[140,129]", "base.py:531,555", "269,322 lines"):
        if example not in stated:
            failures.append(f"{row}: the section does not state how {example!r} reads")
    for example, reading in stated.items():
        want = [] if reading == "nothing" else reading.split(" and ")
        if _runs(example) != want:
            failures.append(
                f"{row}: the section says {example!r} reads as {want}; it reads {_runs(example)}"
            )
    return failures


def a_grouped_figure_in_a_ratio_never_loses_the_ratio_token_silently() -> list[str]:
    """A figure read whole keeps the ratio and noun triggers its digits had (padding, D10)."""
    row = "x-read-whole-figure-loses-its-trigger"
    gate = _figure_gate()
    cc = _cc()
    failures: list[str] = []
    for text, want in (
        ("1,234 of 1,500 pass", ["1234/1500"]),
        ("1,234 / 1,500 pass", ["1234/1500"]),
        ("1,234 of 1500 pass", ["1234/1500"]),
        ("1234 of 1,500 pass", ["1234/1500"]),
        ("269 of 1,500 pass", ["269/1500"]),
        ("1,234/1,500 pass", ["1234/1500"]),
        ("(1,234 of 1,500)", ["1234/1500"]),
        ("93,731/150,006 pass", []),
    ):
        if _tokens(text, {}) != want:
            failures.append(f"{row}: {text!r} carries {_tokens(text, {})}, wanted {want}")
    if _runs("a/1,500 x") != ["1", "500"] or _figures("a/1,500 x"):
        failures.append(f"{row}: 'a/1,500 x' reads {_runs('a/1,500 x')} {_figures('a/1,500 x')}")
    for pattern, _trigger in gate.CENSUS.nouns:
        text = "all 1,234 vectors pass"
        hits = [hit.group(1) for hit in pattern.finditer(_read(text)[0])]
        if hits != ["1234"]:
            failures.append(f"{row}: {pattern.pattern!r} reads {hits} in {text!r}")
    before = re.compile(r"\bout\s+of\s+(\d{1,4})\s+cases\b")
    census = dataclasses.replace(gate.CENSUS, nouns=((before, "cases"),))
    text = "passed out of 1,234 cases"
    found = cc.count_tokens(census, cc.Quantities(current={}), _read(text)[0], [(0, len(text))])
    if [token.figure for token in found] != ["1234"]:
        failures.append(f"{row}: a noun with text before its group lost {text!r}: {found}")
    measured: list[tuple[int, int]] = []
    text = "a 1,234 hex characters key"
    cc.count_tokens(
        gate.CENSUS, cc.Quantities(current={1234: "t"}), _read(text)[0], [(0, len(text))], measured
    )
    if len(measured) != 1:
        failures.append(f"{row}: {text!r} is not read as a measure once: {measured}")
    return failures


def _tokens_in_blanked_spans(row: str) -> list[str]:
    """No token the gate reports at the head lies where a mask blanked, but a zero-run figure."""
    gate = _figure_gate()
    cc = _cc()
    failures: list[str] = []
    src = gate.load_sources()
    quantities = gate.quantities(src)
    texts = cc.read_tracked(REPO_ROOT, gate.READ_SUFFIXES, gate.EXEMPT, gate.EXEMPT_PREFIXES)
    for rel, body in sorted(texts.items()):
        if rel in gate.CENSUS.self_files:
            continue
        regions = cc.prose_regions(rel, body)
        masked_off, spans = cc.blank_masks(gate.CENSUS.masks, body)
        masked_on, found = cc.settle_figures(gate.CENSUS, body, masked_off, spans)
        zero = [f for f in found if f.reading == cc.WHOLE_OVER_ZERO]
        for token in cc.count_tokens(gate.CENSUS, quantities, masked_on, regions):
            blanked = [i for i in range(token.start, token.end) if masked_off[i] == "░" != body[i]]
            if blanked and not any(f.start <= token.start and token.end <= f.end for f in zero):
                failures.append(
                    f"{row}: {rel} token {token.figure!r} lies in a span a mask blanked"
                )
    return failures


def no_mask_splits_a_candidate_figure_silently_or_reads_a_cut_prefix_whole() -> list[str]:
    """No census mask splits an accepted figure into a count, nor leaves a cut prefix read whole."""
    row = "x-mask-splits-a-figure"
    cc = _cc()
    failures: list[str] = []
    live = {56: "t", 150: "t", 1234: "t", 2: "t", 239: "t"}
    for text in (
        "56,069 fail",
        "a run of 56,001 checks",
        "150,006 checks, 93,731 pass, 56,269 fail",
        "1,034,567 fail",
        "56,269,000 x",
        "2,000 decisions",
    ):
        if _tokens(text, live):
            failures.append(f"{row}: {text!r} yields {_tokens(text, live)}, wanted no token")
        if any(reading not in (cc.WHOLE, cc.WHOLE_OVER_ZERO) for _, reading in _figures(text)):
            failures.append(f"{row}: {text!r} is not read whole: {_figures(text)}")
    text = "1,234,567-8"
    if _figures(text) or _runs(text) != ["1", "234"] or "1234" in _tokens(text, live):
        failures.append(
            f"{row}: {text!r} reads {_runs(text)} {_figures(text)} {_tokens(text, live)}"
        )
    for text, reading, runs in (
        ("2,322 lines", cc.UNIT, []),
        ("3,792 seconds", cc.UNIT, []),
        ("base.py:531,555", cc.SPLIT, ["555"]),
        ("#1,234", cc.SPLIT, ["234"]),
        ("80,438 bytes", cc.INSIDE, []),
    ):
        if [r for _, r in _figures(text)] != [reading] or _runs(text) != runs:
            failures.append(f"{row}: {text!r} is {_figures(text)} leaving {_runs(text)}")
    failures.extend(_tokens_in_blanked_spans(row))
    return failures


def _filler_reader(figure: str) -> str:
    """The 85cdfe61b reader: a figure padded on its left with the census filler."""
    digits = "".join(DIGIT_RUN.findall(figure))
    return "░" * (len(figure) - len(digits)) + digits


def a_cached_mask_is_never_reused_after_the_figure_reading_changes() -> list[str]:
    """A cache warmed by another rule's reading is never served to this one.

    The other rules: the 85cdfe61b filler reader, figures off, A short of one member, and the
    unit-mask tuple short of the line mask. Each warms one cache directory; the head's reading
    served from it equals its reading with no cache, for every mask, figure, token and notice.
    """
    row = "x-cache-reuses-a-reading-of-another-rule"
    gate = _figure_gate()
    cc = _cc()
    inputs = ("1,234 of 1,500 pass", "56,269 fail", "2,322 lines", "56 269 fail", "1_234 vectors")
    lines = cc.re.compile(r"\b\d+\s+lines?\b")
    narrow_a = re.compile(r"\d{1,3}([_   ])\d{3}(?:\1\d{3})*")
    variants: list[tuple[str, Callable[[], None], Callable[[], None], Any]] = [
        (
            "filler reader",
            lambda: setattr(cc, "read_whole", _filler_reader),
            lambda: None,
            gate.CENSUS,
        ),
        (
            "figures off",
            lambda: None,
            lambda: None,
            dataclasses.replace(gate.CENSUS, read_figures=False),
        ),
        (
            "A short of the comma",
            lambda: setattr(cc, "ACCEPTED_FIGURE", narrow_a),
            lambda: None,
            gate.CENSUS,
        ),
        (
            "unit masks short of lines",
            lambda: None,
            lambda: None,
            dataclasses.replace(
                gate.CENSUS, unit_masks=tuple(m for m in gate.CENSUS.unit_masks if m != lines)
            ),
        ),
    ]
    saved = (cc.read_whole, cc.ACCEPTED_FIGURE, os.environ.get(CACHE_ENV))

    def head_reading(text: str) -> tuple[Any, ...]:
        masked, found = cc.mask_and_figures(gate.CENSUS, text)
        tokens = cc.count_tokens(
            gate.CENSUS, cc.Quantities(current={269: "t"}), masked, [(0, len(text))]
        )
        notices, counts = gate.figure_report([("x.md", 1, f) for f in found])
        return masked, found, [(t.start, t.end, t.figure) for t in tokens], notices, counts

    failures: list[str] = []
    os.environ.pop(CACHE_ENV, None)
    want = {text: head_reading(text) for text in inputs}
    try:
        for name, apply, _undo, census in variants:
            with tempfile.TemporaryDirectory() as raw:
                os.environ[CACHE_ENV] = raw
                apply()
                other = {text: cc.mask_and_figures(census, text) for text in inputs}
                cc.read_whole, cc.ACCEPTED_FIGURE = saved[0], saved[1]
                if all(other[text] == want[text][:2] for text in inputs):
                    failures.append(f"{row}: the rule {name!r} reads every input as the head does")
                for text in inputs:
                    got = head_reading(text)
                    if got != want[text]:
                        failures.append(
                            f"{row}: a cache warmed by {name!r} served {text!r} as {got}"
                        )
    finally:
        cc.read_whole, cc.ACCEPTED_FIGURE = saved[0], saved[1]
        if saved[2] is None:
            os.environ.pop(CACHE_ENV, None)
        else:
            os.environ[CACHE_ENV] = saved[2]
    return failures


def _attack_expect(failures: list[str], digits: Digits) -> Expect:
    """Return the checker every attack family shares: digits left must equal the wanted ones."""

    def expect(family: str, text: str, want: list[str]) -> None:
        got = digits(text)
        if got != want:
            failures.append(f"attack {family}: {text!r} leaves {got}, wanted {want}")

    return expect


def _attack_encoding_case(expect: Expect) -> None:
    """Any case of an encoding name, with or without the hyphen, is masked.

    The mask's stated rule is that the digit in an encoding name is a width or a
    version of a name and never a quantity, so UTF-1 and UTF-7 are masked like
    UTF-8, in either case. A width the mask does not know is read as a count,
    which fails closed.
    """
    for text in ("UTF-32", "utf-32", "Utf-16-LE", "UTF8", "uTf-8", "UTF-16-be"):
        expect("encoding-case", text, [])
    for text in ("UTF-1", "utf-1", "UTF-7", "utf-7", "Utf-7", "UTF7", "utf7", "UTF-8", "utf-8"):
        expect("encoding-case", text, [])
    expect("encoding-case", "utf-2", ["2"])


def _attack_whitespace_separators(expect: Expect) -> None:
    """Tab, no-break space and newlines between date fields are the same date.

    A space inside the encoding name is not the name, and a zero-width space
    inside a date is not the date.
    """
    for text in ("29\tNov\t2026", "29 Nov 2026", "29 \n Nov 2026", "29\xa0Nov 2026"):
        expect("whitespace-separators", text, [])
    expect("whitespace-separators", "UTF - 32", ["32"])
    expect("whitespace-separators", "UTF - 7", ["7"])
    expect("whitespace-separators", "29 Nov\u200b 2026", ["29", "2026"])


def _attack_order_duplicates(expect: Expect) -> None:
    """Repeated names mask each, and a bare integer after a masked form still counts.

    The reversed date order is not the masked shape.
    """
    expect("order-duplicates", "UTF-8 UTF-8 UTF-16", [])
    expect("order-duplicates", "UTF-7 UTF-7 utf-7", [])
    expect("order-duplicates", "29 Nov 2026 29", ["29"])
    expect("order-duplicates", "UTF-32-32", ["32"])
    expect("order-duplicates", "Nov 29 2026", ["29", "2026"])


def _attack_limits_integer_time(expect: Expect, gate: Any, failures: list[str]) -> None:
    """The day is one or two digits and the year is four.

    A third day digit, a fifth year digit or a longer integer is not a date, so
    the date mask on its own never takes a longer integer. In the census as a
    whole an integer of seven or more digits is taken by the digest mask (a run
    of hex digits, which a long decimal run cannot be told from); it is never a
    corpus count, and the six-digit case below shows the date mask leaves it be.
    """
    expect("limits-integer-time", "100 Nov 2026", ["100", "2026"])
    expect("limits-integer-time", "999999 Nov 2026", ["999999", "2026"])
    expect("limits-integer-time", "29 Nov 20266", ["29", "20266"])
    expect("limits-integer-time", "99 Nov 2026", [])
    expect("limits-integer-time", "1 Nov 2026", [])
    date_masks = [p for p in gate.CENSUS.masks if "Jan|Feb" in p.pattern]
    if len(date_masks) != 1:
        failures.append(f"attack limits-integer-time: {len(date_masks)} date masks, wanted 1")
        return
    for run in ("9" * 3, "9" * 7, "9" * 40):
        taken = date_masks[0].search(f"{run} Nov 2026")
        if taken is not None:
            failures.append(f"attack limits-integer-time: the date mask took {taken.group(0)!r}")
    expect("limits-integer-time", "9" * 7 + " Nov 2026", ["2026"])
    expect("limits-integer-time", "9" * 40 + " Nov 2026", ["2026"])


def _attack_concurrency_crash(cc: Any, gate: Any, digits: Digits, failures: list[str]) -> None:
    """The mask is a pure function of its text.

    Eight threads over one text agree with a single call, and an empty text, a
    lone surrogate and a long text neither raise nor leak a digit.
    """
    sample = "Measured 29 Nov 2026 and UTF-32; kept 251."
    want = cc.mask(gate.CENSUS, sample)
    seen: list[str] = []
    workers = [
        threading.Thread(target=lambda: seen.append(cc.mask(gate.CENSUS, sample))) for _ in range(8)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    if seen != [want] * 8:
        failures.append("attack concurrency-crash: the mask differs between threads")
    for text in ("", "\ud800 29 Nov 2026", "29 Nov 2026 " * 8000):
        try:
            if digits(text):
                failures.append(f"attack concurrency-crash: digits left in {text[:30]!r}")
        except Exception as error:  # a crash is the finding
            failures.append(f"attack concurrency-crash: {type(error).__name__} on {text[:30]!r}")


def _attack_second_reader(digits: Digits, failures: list[str]) -> None:
    """The gate run end to end, a second reader of the same masks, takes the sentence."""
    sentence = "Measured 29 Nov 2026, the reader refuses UTF-32, utf-16-le and utf-7."
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "tree"
        root.mkdir()
        stage(root)
        append(root, "BUILD-NOTES.md", f"\n{sentence}\n")
        code, output = run(root)
    if digits(sentence) or code != 0:
        failures.append(
            f"attack second-reader: the mask leaves {digits(sentence)} and the gate "
            f"exits {code} on {sentence!r}:\n{output}"
        )


def date_and_encoding_attack_failures() -> list[str]:
    """Attack the date and encoding masks, one family per helper.

    Every family checks the direction that would hide a count (a mask that takes a
    bare integer) as well as the one that would raise a false alarm. A shape the
    mask leaves alone is read as a count and reported, which fails closed.
    """
    gate = load_gate(REPO_ROOT)
    import countcensus as cc

    failures: list[str] = []

    def digits(text: str) -> list[str]:
        return re.findall(r"\d+", cc.mask(gate.CENSUS, text))

    expect = _attack_expect(failures, digits)
    _attack_encoding_case(expect)
    _attack_whitespace_separators(expect)
    _attack_order_duplicates(expect)
    _attack_limits_integer_time(expect, gate, failures)
    _attack_concurrency_crash(cc, gate, digits, failures)
    _attack_second_reader(digits, failures)
    return failures


def measure_scope_failures() -> list[str]:
    """On the tree as it stands, a measure context takes out no counted integer.

    Run in process over the real tree, read only. Every integer the measure rule
    removes from the census is checked against the routes that account for an
    integer AS A COUNT -- a declared claim, a revision attribution, the changelog
    scope -- and any hit is a measurement pattern swallowing a real count.
    """
    import dataclasses

    gate = load_gate(REPO_ROOT)
    import countcensus as cc

    src = gate.load_sources()
    quantities = gate.quantities(src)
    texts = cc.read_tracked(REPO_ROOT, gate.READ_SUFFIXES, gate.EXEMPT, gate.EXEMPT_PREFIXES)
    _, covered = cc.check_claims(gate.claims(src), texts)
    bare = dataclasses.replace(gate.CENSUS, measures=())
    failures: list[str] = []
    for rel, text in sorted(texts.items()):
        if rel in gate.CENSUS.self_files:
            continue
        masked = cc.mask(gate.CENSUS, text)
        regions = cc.prose_regions(rel, text)
        kept = {(t.start, t.end) for t in cc.count_tokens(gate.CENSUS, quantities, masked, regions)}
        for token in cc.count_tokens(bare, quantities, masked, regions):
            if (token.start, token.end) in kept:
                continue
            why = cc.accounted(bare, quantities, rel, text, token, covered.get(rel, [])) or ""
            if (
                why.startswith("the declared claim")
                or why == gate.CENSUS.attribution_why
                or why.startswith("a size the corpus had")
            ):
                line = text.count("\n", 0, token.start) + 1
                failures.append(
                    f"{rel}:{line}: {token.figure!r} is accounted for as a count ({why}) "
                    "and a measure context took it out of the census."
                )
    return failures


MEASURE_CASES: list[Case] = [
    claim_form_case(TOTAL, "the corpus total"),
    claim_form_case(AUDIT_RECORD_TOTAL, "the audit record corpus total"),
    measure_case(AUDIT_RECORD_TOTAL, stripped=True),
    measure_case(TOTAL, stripped=True),
    (
        "every declared claim is retyped to a wrong value",
        retype_every_claim,
        every_claim_label(),
    ),
]

MEASURE_ACCEPT_CASES: list[Case] = [
    measure_case(AUDIT_RECORD_TOTAL, stripped=False),
    measure_case(TOTAL, stripped=False),
]

# --------------------------------------------------------------------------
# The accepting cases
# --------------------------------------------------------------------------

ACCEPT_CASES: list[Case] = [
    (
        "an integer-valued SCITT JSON number preserves the existing numeric contract",
        scitt_float_count,
        ("are accounted for",),
    ),
    (
        "the repository as it stands",
        lambda root: None,
        ("are accounted for",),
    ),
    (
        "a new count whose revision is attributed in the prose",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            "\nThe checker cleared all 140 vectors of suiteRevision 3.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a registered corpus's per-kind count used bare for something else",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe other project publishes {REGISTERED_COUNT} one-field pairs.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a protocol constant that equals a registered corpus total is not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            "\nJSON nesting depth is bounded at 128 and the shell reports 128 plus the signal.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a numbered rule is an identifier, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nRule {REGISTERED_COUNT} of the report table reads the control.\n",
        ),
        ("are accounted for",),
    ),
    (
        "an ordered-list marker numbering a named check is a position, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\n{REGISTERED_COUNT}. `attestation_digest_mismatch`: the vectors disagree.\n",
        ),
        ("are accounted for",),
    ),
    (
        "an issue number in a GitHub URL is an identifier, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            "\nThe report is at https://github.com/probityai/agent-evidence-vectors/"
            f"issues/{REGISTERED_COUNT}#issuecomment-1 and nowhere else.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a pull request number written as words is an identifier, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nUpstream pull request {REGISTERED_COUNT} reworded the sentence.\n",
        ),
        ("are accounted for",),
    ),
    (
        "every number in a list of pull requests is an identifier, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe heads of pull requests 3 (`f2304bf`) and {REGISTERED_COUNT}\n(`7d9b7ff`), "
            f"then pull requests 3, 4 and {REGISTERED_COUNT}, and issue 5.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a pull request number split across two string literals is an identifier",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f'\n"the caption before pull request "\n"{REGISTERED_COUNT}; the class follows."\n',
        ),
        ("are accounted for",),
    ),
    (
        "a source key named after a pull request is an identifier, not a count",
        lambda root: append(root, "BUILD-NOTES.md", f'\n"pr-{REGISTERED_COUNT}": {{\n'),
        ("are accounted for",),
    ),
    (
        "a slash chain of three integers is a list of positions, not a ratio",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe sample digest covers records 1/{TOTAL}/4 of the log.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a length in code points is a measurement, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe title is exactly {TOTAL} code points long.\n",
        ),
        ("are accounted for",),
    ),
    (
        "the number of a numbered section in a heading is a position, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\n## {TOTAL}. Members that change verdict\n",
        ),
        ("are accounted for",),
    ),
    (
        "a numbered article of a law is a provision, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nArticle {REGISTERED_COUNT}(2) sets the duty.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a publication identifier is a document name, not a count",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nSee NIST SP 800-{TOTAL}, SP 800-{TOTAL}A, NIST SP 800-{TOTAL}r1, "
            f"ISO/IEC 27001:{TOTAL}, ISO 8601-{TOTAL}, FIPS 186-{TOTAL}, RFC {TOTAL}, "
            f"BCP {TOTAL}, CVE-2026-{TOTAL:04d}, "
            f"CWE-{TOTAL} and draft-ietf-example-name-{TOTAL % 100:02d} for the background.\n",
        ),
        ("are accounted for",),
    ),
    (
        "ordinary numbers that stand for nothing about the corpus",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            "\nThe timeout is 900 seconds and the read buffer is 4096 bytes.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a percentage, an option value, an address port and a grouped byte size count nothing",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe floor is {TOTAL}% under --threshold {TOTAL}, the probe dials "
            f"10.0.0.1:{TOTAL}, and the log holds 1,{TOTAL:03d} bytes.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a run of hex octets and a percent-encoded octet count nothing",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            "\nCESU-8 writes the surrogate as ED A0 80, and the URL carries it as %ED%A0%80.\n",
        ),
        ("are accounted for",),
    ),
    (
        "a day of the month and a text-encoding width count nothing",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            "\nMeasured 29 Nov 2026, the reader refuses UTF-32 and utf-16-le.\n",
        ),
        ("are accounted for",),
    ),
    (
        "an exponent and a span of days count nothing",
        lambda root: append(
            root,
            "BUILD-NOTES.md",
            f"\nThe double is 2**{REGISTERED_COUNT}, its slug two-to-the-"
            f"{REGISTERED_COUNT}, and the thread ran {REGISTERED_COUNT} days.\n",
        ),
        ("are accounted for",),
    ),
]


def copy_staged(template: Path, destination: Path) -> None:
    """Give one case its own copy of the staged checkout.

    Staging hashes every tracked file into a fresh index, which cost about five
    seconds a case, forty-four times a run. The template is staged once and each
    case gets a byte copy of it, `.git` included: the same index entries, the
    same objects and the same files, so `git ls-files` and every blob read see
    what a fresh stage would have given them. The case then edits only its own
    copy, so no case can see another's mutation.
    """
    shutil.copytree(template, destination, symlinks=True)


def workers() -> int:
    """How many cases run at once: COUNT_GATE_TEST_WORKERS, else up to four.

    Each case is one single-threaded gate process, so this pool is the only layer
    here that owns parallelism and the number is the number of processes. The
    default never exceeds the processors this process may use, and never exceeds
    four, so a run on a loaded workstation adds at most four busy processes.
    """
    raw = os.environ.get("COUNT_GATE_TEST_WORKERS", "")
    if raw:
        if not raw.isdigit() or int(raw) < 1:
            raise SystemExit(
                f"COUNT_GATE_TEST_WORKERS={raw!r} is not a positive integer; refusing "
                "to guess a worker count."
            )
        return int(raw)
    return max(1, min(4, len(os.sched_getaffinity(0))))


def sparse_checkout_failures(full_output: str) -> list[str]:
    """The gate, run in a sparse checkout, says what it says in a full one.

    A lane worktree is sparse: only the paths it edits are on disk, and every
    other tracked file is in the index and absent from the working tree. The
    gate once imported a module from the working tree, so it died on its first
    line in every such checkout and a lane could not run it where it worked. The
    staged cases above cannot see that, because each is a complete copy. This
    one clones the repository without a checkout, materialises only scripts/,
    and runs the clone's own gate. It fails when the run exits nonzero, when the
    tree is not sparse after all (a test that proved nothing), or when the
    output differs from the complete tree's: the same integers, the same files.
    The working tree's scripts/ are laid over the clone, so an edit not yet
    committed is the code under test.
    """
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    with tempfile.TemporaryDirectory() as raw:
        clone = Path(raw) / "sparse"
        for command in (
            ["git", "clone", "--quiet", "--no-checkout", "--local", str(REPO_ROOT), str(clone)],
            ["git", "-C", str(clone), "sparse-checkout", "set", "--no-cone", "/scripts/"],
            ["git", "-C", str(clone), "checkout", "--quiet", "HEAD"],
        ):
            proc = subprocess.run(command, capture_output=True, text=True, check=False, env=env)
            if proc.returncode != 0:
                shown = " ".join(command[:4])
                return [f"sparse: `{shown}` exited {proc.returncode}: {proc.stderr}"]
        listed = subprocess.run(
            ["git", "-C", str(clone), "ls-files", "scripts"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        ).stdout.split()
        for rel in listed:
            if (REPO_ROOT / rel).is_file():
                shutil.copyfile(REPO_ROOT / rel, clone / rel)
        tracked = subprocess.run(
            ["git", "-C", str(clone), "ls-files", "vectors/gen_manifest.py"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        ).stdout.split()
        owner = clone / "vectors" / "gen_manifest.py"
        if tracked != ["vectors/gen_manifest.py"] or owner.exists():
            return ["sparse: the clone is not sparse (gen_manifest.py is on disk or untracked)"]
        proc = subprocess.run(
            [sys.executable, str(clone / "scripts" / "count-gate.py")],
            capture_output=True,
            text=True,
            check=False,
            cwd=clone,
            env=env,
        )
        output = proc.stdout + proc.stderr
        if proc.returncode != 0:
            return [f"sparse: the gate exited {proc.returncode} in a sparse checkout:\n{output}"]
        if output != full_output:
            return [
                "sparse: the gate's report differs between a sparse checkout and the complete "
                f"tree.\nsparse:   {output!r}\ncomplete: {full_output!r}"
            ]
    return []


def judge(case: Case, want_refusal: bool, root: Path, template: Path) -> str | None:
    """Run one case in its own copy and return its failure, or None if it holds."""
    name, mutate, phrases = case
    # Keep only the active workers' checkouts, not a full tree per completed case.
    with tempfile.TemporaryDirectory(dir=root.parent) as workspace:
        checkout = Path(workspace) / root.name
        copy_staged(template, checkout)
        mutate(checkout)
        code, output = run(checkout)
    if want_refusal and code == 0:
        return f"{name}: the gate accepted it"
    if not want_refusal and code != 0:
        return f"{name}: the gate refused it:\n{output}"
    missing = [phrase for phrase in phrases if phrase not in output]
    if missing:
        return (
            f"{name}: the right exit status, and the output does not carry "
            f"{missing!r}. A refusal that names the wrong thing sends the next "
            f"person to the wrong file.\n{output}"
        )
    return None


def main() -> int:
    groups = (
        ("claim", CLAIM_CASES, True),
        ("census", CENSUS_CASES, True),
        ("source", SOURCE_CASES, True),
        ("accept", ACCEPT_CASES, False),
        ("measure", MEASURE_CASES, True),
        ("measured", MEASURE_ACCEPT_CASES, False),
    )
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        template = tmp / "template"
        template.mkdir()
        stage(template)
        # Every case reads a tree that differs from the template in one file, and masking and
        # tokenizing the rest was most of a case's 22 seconds. The census keeps what it computes
        # from a file's bytes in this directory (scripts/countcensus.py, CACHE_ENV, named by the
        # bytes and the masks, so an edited file is never served a stale result); one run on the
        # template fills it before the cases start, so no two of them fill it at once.
        os.environ[CACHE_ENV] = str(tmp / "census-cache")
        primed, output = run(template)
        if primed != 0:
            raise SystemExit(f"the gate refuses the staged tree it is about to mutate:\n{output}")
        # Every case is submitted, and every result is collected in submission
        # order, so the report reads the same as the serial run did. A case that
        # raises (a rig that no longer matches its file) re-raises here when its
        # result is read, exactly as it stopped the serial run.
        with ThreadPoolExecutor(max_workers=workers()) as pool:
            futures = [
                pool.submit(judge, case, want_refusal, tmp / f"{group}{index}", template)
                for group, cases, want_refusal in groups
                for index, case in enumerate(cases)
            ]
            for future in futures:
                failure = future.result()
                if failure is not None:
                    failures.append(failure)
        # The figure rows that run the gate on a staged copy reuse the template and its cache.
        cache = os.environ[CACHE_ENV]
        staged_rows = (
            a_corpus_member_added_without_the_readme_counts_fails_and_names_the_file,
            a_stale_claim_after_a_plain_space_join_is_still_refused,
            every_figure_outside_the_accepted_set_prints_count_split_figure_and_the_summary_counts_it,
        )
        failures.extend(
            a_corpus_member_added_without_the_readme_counts_fails_and_names_the_file(
                template, cache
            )
        )
        failures.extend(a_stale_claim_after_a_plain_space_join_is_still_refused(template, cache))
        failures.extend(
            every_figure_outside_the_accepted_set_prints_count_split_figure_and_the_summary_counts_it(
                template, cache
            )
        )
    # The cache directory is gone with the template; the in-process rows below read uncached.
    os.environ.pop(CACHE_ENV, None)
    staged = sum(len(cases) for _, cases, _ in groups)
    if len(futures) != staged:
        raise SystemExit(f"judged {len(futures)} case(s) of {staged}; refusing to report a pass")
    # The one case that reads the real tree rather than a staged copy: no integer
    # a measure context removes is one the tree accounts for as a count.
    failures.extend(measure_scope_failures())
    failures.extend(octal_escape_failures())
    failures.extend(sparse_checkout_failures(output))
    failures.extend(date_and_encoding_failures())
    failures.extend(a_thousands_grouped_figure_is_one_integer_and_never_its_groups())
    failures.extend(date_and_encoding_attack_failures())
    in_process_rows = (
        a_grouped_figure_in_any_decimal_digit_script_is_one_integer,
        only_the_five_accepted_joins_make_one_integer_and_a_lookalike_join_is_flagged,
        a_mixed_join_figure_is_flagged_and_no_grouped_figure_hides_a_claim_beside_it,
        group_widths_signs_and_neighbours_decide_one_integer_or_its_runs,
        generated_figures_match_their_construction_labels,
        a_stale_claim_inside_a_mixed_join_figure_is_still_refused,
        every_test_id_the_spec_names_is_defined_and_called_by_main,
        the_cannot_catch_section_names_every_residue_the_reader_accepts,
        a_grouped_figure_in_a_ratio_never_loses_the_ratio_token_silently,
        no_mask_splits_a_candidate_figure_silently_or_reads_a_cut_prefix_whole,
        a_cached_mask_is_never_reused_after_the_figure_reading_changes,
        grouped_reading_changes_no_per_file_verdict_but_the_groups_it_joins,
    )
    failures.extend(a_grouped_figure_in_any_decimal_digit_script_is_one_integer())
    failures.extend(only_the_five_accepted_joins_make_one_integer_and_a_lookalike_join_is_flagged())
    failures.extend(a_mixed_join_figure_is_flagged_and_no_grouped_figure_hides_a_claim_beside_it())
    failures.extend(group_widths_signs_and_neighbours_decide_one_integer_or_its_runs())
    failures.extend(generated_figures_match_their_construction_labels())
    failures.extend(a_stale_claim_inside_a_mixed_join_figure_is_still_refused())
    failures.extend(every_test_id_the_spec_names_is_defined_and_called_by_main())
    failures.extend(the_cannot_catch_section_names_every_residue_the_reader_accepts())
    failures.extend(a_grouped_figure_in_a_ratio_never_loses_the_ratio_token_silently())
    failures.extend(no_mask_splits_a_candidate_figure_silently_or_reads_a_cut_prefix_whole())
    failures.extend(a_cached_mask_is_never_reused_after_the_figure_reading_changes())
    failures.extend(grouped_reading_changes_no_per_file_verdict_but_the_groups_it_joins())
    accepting = sum(len(cases) for _, cases, want_refusal in groups if not want_refusal)
    total = staged + 6 + len(staged_rows) + len(in_process_rows)
    if failures:
        print(f"FAIL: {len(failures)} of {total} case(s) do not hold:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    refusals = total - accepting
    print(
        f"OK: {total} case(s), of which {refusals} assert a refusal the gate makes "
        "and name the sentence it makes it about."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
