#!/usr/bin/env python3
"""Tests for the identity rules three guards share, and for the encoded-carrier
scan in pre-push-identity-scan.py.

WHY THIS FILE EXISTS. This repository is public. What it must never carry is a
name on the private list, in any spelling or encoding, an absolute home path or a
private dossier name. What it may carry is its own organisation's name, the
verifier's name and the bare word both are built on, in any form -- a clone URL,
a schema string, an environment variable, a sentence. A guard that refuses those
refuses the wrong thing, and teaches people to route around it.

A loosening that goes unnoticed is indistinguishable from the control working,
and so is a tightening that refuses legitimate work. So every case below asserts
a direction: the permitted shapes prove the push is possible at all, and the
refused ones prove a listed name still cannot get through, in every carrier.

THREE guards rule on these strings and every one of them is exercised below,
against the same two populations: `pre-push-identity-scan.py` on pushed history,
`forbidden-word-scan.py` on tracked content, and `.githooks/commit-msg` on
commit messages. They read ONE permit, `.githooks/commit-msg.permitted-paths`,
because they did not always: the two scanners each held a hand-copied regex and
the hook held none, so the hook refused a Go module path the scanners explicitly
permitted, and the commit that renamed the module path could not name the path
it was renaming. A disagreement between guards is invisible from inside any one
of them, which is what this file is for.

NO LINE OF THIS FILE HOLDS A NAME ON THE PRIVATE LIST, in any form. The refused
cases are about STAND-IN words, made up for this file. A word table holding every
committed entry and the stand-ins is written to a temporary directory when the
file loads, and each guard is run on that table through an argument of its own
functions. So every permitted shape is judged by the committed list as well, and
a refusal is a refusal by the same code over a word that means nothing.

THE SECOND HALF OF THIS FILE IS ABOUT ENCODINGS, and it is a different kind of
case. The permit cases above ask what a pattern matches. These ask what the
scanner can SEE AT ALL: a signed statement carries its payload base64-encoded,
signed statements are the product, and a guard that matches text reads straight
past a forbidden string inside a payload. That was measured on a real range --
31 statement files whose signed payloads each held a listed word produced 31
findings, 20 naming plain-text files and none naming a statement -- so each case
below is run END TO END through the scanner's own command line over a throwaway
repository's history, not through its matching helpers. A helper can be made to
agree with itself; only the real range proves the push would be refused.

The control matters as much as the refusals. A base64 payload that decodes to
text with no forbidden term must still PASS, or the fix is merely a guard that
refuses everything, and a large base64 blob must not make the scan cost more
than it is worth.

The encoded fixtures are built here by encoding the stand-in words, and never by
pasting a payload.

Usage: python3 scripts/pre-push-identity-scan-test.py [CASE ...]
Each CASE is the name of one case function below; with none, every case runs.
Exit 0 when every case holds; 1 on a summary of the failures.
"""

from __future__ import annotations

import base64
import codecs
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from unittest import mock

# The scanner only imports `views`, `GUARD_SPANS` and `GUARD_MATERIAL` from
# `_decoding`; `_descend` and `Budget` are reached here directly, for the
# nested-document cases below that assert the cycle guard at the mechanism
# and not only through the scanner's own surface. This resolves because
# Python puts this file's own directory -- `scripts/` -- at the front of
# `sys.path` when the file is run directly, which is the only way this suite
# is ever invoked (see the module docstring's Usage line).
import _decoding as decoding

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("scan", HERE / "pre-push-identity-scan.py")
assert _spec is not None and _spec.loader is not None
scan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scan)


def _hex(value: str) -> str:
    return bytes.fromhex(value).decode("ascii")


# The organisation's public names, which the guards permit.
OWNER = _hex("70726f626974796169")
BASE_WORD = _hex("70726f62697479")
# The stand-ins are made up here and say nothing about the entries of the private
# list. In some lines below a stand-in partly overlaps a permitted name, on its left
# or on its right, because a permit drops a hit only when it covers all of it.
LEAD = "quux"
TRAIL = ".quux"
LISTED = LEAD + BASE_WORD[:3] + ".sample"
OTHER = "frobnicator"
VARIANT_PARTS = ("zig", "zag", "zug")
VARIANTS = tuple(f"zig{one}zag{two}zug" for one in "-_ " for two in "-_ ")
STAND_INS = {
    word: f"stand-in {number}"
    for number, word in enumerate(
        (LISTED.split(".")[0], LISTED[len(LEAD):], OTHER, "json" + TRAIL, *VARIANTS))
}
ORG_NAME = BASE_WORD.title() + " AI"
VERIFIER_NAME = BASE_WORD.title() + " Verify"
VERIFIER_REPO = BASE_WORD + "-verify"
VERIFIER_ENV = BASE_WORD.upper() + "_VERIFY_COMMAND"
REPORT_NAME = BASE_WORD + "-source-coverage.json"
POLICY_SCHEMA = BASE_WORD + "-policy/v1"
CASE_SCHEMA = BASE_WORD + "-case/v1"
PINNED = "0123456789abcdef0123456789abcdef01234567"
JSON_ESCAPED = f"\\u{ord(LISTED[0]):04x}" + LISTED[1:]
HTML_ESCAPED = f"&#{ord(LISTED[0])};" + LISTED[1:]
# Joined from parts so that no line of this file is itself a hit: the history
# scanner reads every line this file adds, and the tree scan in CI greps for
# the joined shape.
HOME_PATH = "/".join(("", "home", "someone", "notes.txt"))
CI_HOME_PATHS = tuple(
    "/".join(("", "home", user, "work", "out.json")) for user in ("runner", "gate", "default")
)
DOSSIER_PATH = "/".join(("research", "123-private-dossier"))


def _table_with(words: dict[str, str]) -> str:
    """The committed word table with `words` added as case-insensitive entries under its salt."""
    salt, nocase, cased, table = scan.load(scan.SIDECAR)
    nocase = sorted({*nocase, *map(len, words)})
    return _table_text(salt, nocase, cased, {
        **table, **{hashlib.sha256((salt + word).encode()).hexdigest(): label
                    for word, label in words.items()}})


def _table_text(salt: str, nocase: list[int], cased: list[int], table: dict[str, str]) -> str:
    """A word table as the generator writes one, with the pin the scanners require."""
    head = [f"# salt: {salt}"]
    head += [f"# lengths-{kind}: {','.join(map(str, widths))}"
             for kind, widths in (("i", nocase), ("s", cased)) if widths]
    head.append(f"# pin: {scan.table_pin(salt, nocase, cased, table)}")
    return "\n".join([*head, *(f"{digest}\t{label}" for digest, label in table.items())]) + "\n"


# Removed when the process ends.
_TABLES = tempfile.TemporaryDirectory(prefix="identity-scan-words-")
WORDS = Path(_TABLES.name) / "commit-msg.forbidden-words"
WORDS.write_text(_table_with(STAND_INS), encoding="utf-8")

_sidecar = scan.Sidecar(WORDS)

# `views`, `GUARD_SPANS` and `GUARD_MATERIAL` are reached through the scanner
# module and not imported again here, so these cases exercise the objects
# the scanner actually runs with and cannot drift onto a second copy.


def refused(line: str) -> bool:
    """Whether the scanner would report this as an added line, read by its own functions."""
    return bool(scan.rule_labels("+" + line, scan.RULES) or _sidecar.labels(line))


PERMITTED = (
    ("an owner-qualified path", f"{OWNER}/agent-evidence-vectors"),
    ("a web URL", f"https://github.com/{OWNER}/agent-evidence-vocabulary/blob/main/README.md"),
    ("an ssh URL", f"git@github.com:{OWNER}/agent-evidence-admission.git"),
    ("a package source URL", f"git+https://github.com/{OWNER}/agent-evidence-vectors@v0.11.1"),
    ("an action reference", f"uses: {OWNER}/agent-evidence-vectors@v0.11.1"),
    (
        "a predicate type URI on the organisation's pages host",
        f"https://{OWNER}.github.io/agent-evidence-vectors/predicate/v1/observed-effect",
    ),
    ("a crate repository URL", f"https://github.com/{OWNER}/jcs-admit"),
    ("the organization name", f"Both are maintained by {ORG_NAME}."),
    ("the verifier name", f"Run {VERIFIER_NAME} against the corpus."),
    ("the verifier CLI", f"uv run {VERIFIER_REPO} --json"),
    ("the verifier repository", f"https://github.com/{OWNER}/{VERIFIER_REPO}"),
    ("the verifier pinned by commit", f"git+https://github.com/{OWNER}/{VERIFIER_REPO}@{PINNED}"),
    ("the verifier report", f"--report .build/{REPORT_NAME}"),
    # Every shape below was refused until the bare word stopped being a rule.
    # None of them is a name on the list, so none of them is a finding.
    ("the bare word alone", f"built by {BASE_WORD} in 2026"),
    ("the bare word capitalised", f"{BASE_WORD.title()} evidence tooling"),
    ("the bare word beside a repository path",
     f"{OWNER}/agent-evidence-vectors run by {BASE_WORD}"),
    ("the verifier command variable", f"{VERIFIER_ENV}: uv run {VERIFIER_REPO}"),
    ("a policy schema string", f'"schema": "{POLICY_SCHEMA}"'),
    ("a case schema string", f'"schema": "{CASE_SCHEMA}"'),
    ("the organisation handle alone", f"maintainer of the {OWNER} organisation"),
    ("the handle ending a sentence", f"the owner is {OWNER}."),
    ("the organisation page", f"https://github.com/{OWNER}"),
    ("a repository the permit does not list", f"https://github.com/{OWNER}/some-future-repo"),
    ("a name that extends the verifier's", f"the {VERIFIER_REPO}-review branch"),
    *((f"a CI home directory {path.split('/')[2]}", f"ran in {path}") for path in CI_HOME_PATHS),
)

REFUSED = (
    ("a listed word in a sentence", f"see {LISTED} for more"),
    ("a listed word inside a link", f"[docs](https://{LISTED}/predicate/v1/)"),
    ("a listed word bare", LISTED),
    ("a listed word in capitals", LISTED.upper()),
    ("a listed word after a dot", f"https://docs.{LISTED}/start"),
    ("a shorter listed word", f"@{LISTED.split('.')[0]} on social media"),
    ("a listed word beside a repository path", f"{OWNER}/agent-evidence-vectors, see {LISTED}"),
    ("a listed word beside the bare word", f"{BASE_WORD.title()} docs live at {LISTED}"),
    ("a listed word overlapping the organization name", f"{LEAD.title()}{ORG_NAME} maintains this"),
    # One letter written as an escape no decoder here resolves.
    ("a listed word beside a JSON escape", f"https://{JSON_ESCAPED}/x"),
    ("a listed word beside an HTML entity", f"see {HTML_ESCAPED}"),
    ("a single listed word", f"the {OTHER} runtime"),
    ("a single listed word as an identifier", f"{OTHER.upper()}_EOF"),
    # A permit names a span of text that is not a finding. It never makes the text
    # BESIDE it a finding or not, so a hit that a permitted span covers only in part
    # is still a hit. Appended, never inserted: the census names each row by its place
    # in this table.
    *(("a listed word overlapping " + what, line) for what, line in (
        ("the verifier report", f"see {LEAD}{REPORT_NAME} for the run"),
        ("an owner-qualified verifier path", f"{LEAD}{OWNER}/{VERIFIER_REPO}"),
        ("an owner-qualified crate path", f"{LEAD}{OWNER}/jcs-admit"),
        ("the other crate path", f"{LEAD}{OWNER}/dsse"),
        ("an owner-qualified vectors path", f"{LEAD}{OWNER}/agent-evidence-vectors"),
        ("the pages host", f"https://{LEAD}{OWNER}.github.io/agent-evidence-vectors/x"),
        ("the verifier CLI", f"uv run {LEAD}{VERIFIER_REPO}"),
    )),
)
OVERLAPPING = REFUSED[-7:]

# Lines the census does not number.
VARIANTS_REFUSED = (
    *((f"stand-in variant {number}", f"the {word} runner")
      for number, word in enumerate(VARIANTS)),
    ("a listed word overlapping the end of the verifier report", f"see {REPORT_NAME}{TRAIL}"),
)

# The private-path rules live in the history scanner alone. The content scanner
# and the commit-message gate rule on the salted words, and the tree scan in CI
# greps for home paths itself, so these are asserted where they are enforced.
HISTORY_REFUSED = (
    ("an absolute home path", f"see {HOME_PATH}"),
    ("a private dossier name", f"see {DOSSIER_PATH}/notes.md"),
    ("a stand-in variant", f"the {VARIANTS[0]} runner"),
    # A home directory whose user is the organisation's account, followed by a
    # permitted repository name: the permit covers the tail, never the home part.
    *(("a home path under the organisation's account" + what, line) for what, line in (
        ("", "/".join(("", "home", OWNER, VERIFIER_REPO, "out.log"))),
        (" on macOS", "/".join(("", "Users", OWNER, "agent-evidence-vectors", "notes.md"))),
    )),
)
ORG_HOMES = HISTORY_REFUSED[-2:]


def _pattern_cases() -> tuple[int, list[str]]:
    """Every entry of the word table decides at least one case on its own.

    A line is refused when any rule fires, so a case run through the whole scanner
    cannot tell which entry caught it. These cases read the word table alone, and
    then drop each stand-in entry in turn: some case must pass without it, or the
    cases above would not notice that entry being lost.
    """
    bad: list[str] = []
    ran = 0
    names = [
        *REFUSED,
        *(row for row in HISTORY_REFUSED if VARIANTS[0] in row[1]),
        *VARIANTS_REFUSED,
    ]
    committed = scan.Sidecar()
    for what, line in names:
        ran += 1
        fired = _sidecar.labels(line)
        if not set(fired) & set(STAND_INS.values()):
            bad.append(f"{what} (the word table alone): PASSED, the table lost a word")
        elif committed.labels(line):
            bad.append(f"{what}: the committed table refuses it, so the stand-in proves nothing")
        else:
            print(f"ok   refused    {what} (the word table alone)")
    for what, line in PERMITTED:
        ran += 1
        if _sidecar.labels(line):
            bad.append(f"{what} (the word table alone): refused, but this shape is not a finding")
        else:
            print(f"ok   permitted  {what} (the word table alone)")
    for dropped, label in STAND_INS.items():
        ran += 1
        kept = {word: text for word, text in STAND_INS.items() if word != dropped}
        table = Path(_TABLES.name) / "one-dropped"
        table.write_text(_table_with(kept), encoding="utf-8")
        without = scan.Sidecar(table)
        if all(without.labels(line) for _what, line in names):
            bad.append(f"{label}: every case is still refused without it")
        else:
            print(f"ok   needed     {label}")
    return ran, bad


# A stand-in for a marker: an entry matched as written, in a length of its own, so that
# no case-insensitive window of that length exists to catch another spelling.
MARKER = "Zigzag handover plan:"


def a_marker_entry_is_matched_as_written_by_all_three_guards() -> tuple[int, list[str]]:
    """A case-sensitive entry fires on its exact text, encoded or not, and on no other case."""
    bad: list[str] = []
    salt, nocase, cased, entries = scan.load(scan.SIDECAR)
    text = _table_text(salt, nocase, sorted({*cased, len(MARKER)}), {
        **entries, hashlib.sha256((salt + MARKER).encode()).hexdigest(): "stand-in marker"})
    with tempfile.TemporaryDirectory() as raw:
        table = Path(raw) / "commit-msg.forbidden-words"
        table.write_text(text, encoding="utf-8")
        shutil.copy(HOOK, raw)
        probe, said = Path(raw) / "probe.txt", io.StringIO()
        words, content = scan.Sidecar(table), _content_scanner()
        encoded = json.dumps({"payload": base64.b64encode(f"{MARKER} x".encode()).decode()})
        cases = (("as written", f"- {MARKER} x", 1), ("in lower case", f"- {MARKER.lower()} x", 0),
                 ("in upper case", f"- {MARKER.upper()} x", 0), ("in base64", encoded, 1))
        for what, line, wanted in cases:
            probe.write_text(f"{HOOK_SUBJECT}\n\n{line}\n", encoding="utf-8")
            with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
                in_content = content.main([CONTENT_SCANNER.name, str(probe)], table)
            in_history = bool(
                scan._bare_hits("x", line, words) + scan._decoded_hits("x", line, words))
            verdicts = {"history scanner": int(in_history), "content scanner": in_content}
            if what != "in base64":  # the hook reads a message as text and decodes nothing
                verdicts["commit-message gate"] = subprocess.run(
                    [sys.executable, str(Path(raw) / HOOK.name), str(probe)], capture_output=True,
                    check=False, timeout=180).returncode
            for guard, got in verdicts.items():
                if got == wanted:
                    print(f"ok   marker     {what} ({guard})")
                else:
                    bad.append(f"a marker {what} ({guard}): answered {got}, expected {wanted}")
    return 11, bad


def every_character_folds_the_way_a_case_insensitive_pattern_reads_it() -> tuple[int, list[str]]:
    """A letter's twins, as `re.IGNORECASE` pairs them, are that letter to the word table."""
    bad: list[str] = []
    every = "".join(chr(code) for code in range(sys.maxunicode + 1) if not 0xD800 <= code < 0xE000)
    folded = scan._fold(every)
    if len(folded) != len(every):
        return 1, [f"folding changed the length from {len(every)} to {len(folded)}"]
    letters = "abcdefghijklmnopqrstuvwxyz0123456789-_. "
    for letter in letters:
        pattern = {m.start() for m in re.finditer(re.escape(letter), every, re.IGNORECASE)}
        fold = {m.start() for m in re.finditer(re.escape(letter), folded)}
        if pattern != fold:
            bad.append(f"{letter!r}: the pattern and the folding differ on "
                       f"{[hex(ord(every[n])) for n in sorted(pattern ^ fold)]}")
    line = f"the {OTHER.replace('i', chr(0x131))} runtime"
    if not _sidecar.labels(line):
        bad.append("a listed word spelled with a dotless i passed")
    if not bad:
        print(f"ok   folding    {len(letters)} characters read as a pattern reads them")
    return len(letters) + 1, bad


# The sibling scanner. `forbidden-word-scan.py` reads tracked CONTENT where the
# hook above reads pushed HISTORY, and the two share one rule file, so they need
# the same permit or the repository passes one guard and fails the other. It is
# exercised through a file because that is its only input. Where a repository
# does not carry it, these cases report as skipped and never as passed.
CONTENT_SCANNER = HERE / "forbidden-word-scan.py"


def _content_scanner():
    spec = importlib.util.spec_from_file_location("content_scan", CONTENT_SCANNER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def content_refuses(line: str) -> bool:
    """Whether the content scanner refuses a file containing `line`."""
    with tempfile.TemporaryDirectory() as raw:
        probe = Path(raw) / "probe.txt"
        probe.write_text(line + "\n", encoding="utf-8")
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            status = _content_scanner().main([CONTENT_SCANNER.name, str(probe)], WORDS)
    if status not in (0, 1):
        raise AssertionError(f"the content scanner did not scan: {said.getvalue()[-300:]}")
    return status == 1


# The commit-message gate, the third reader of the same permit. It is exercised
# through a message file because that is its contract with git, and every case
# rides in the BODY under a fixed clean subject: the subject-length rule would
# otherwise refuse the longer URLs for a reason that has nothing to do with the
# permit, and a refusal counted for the wrong reason is a case that proves
# nothing. The hook reads its rules from the directory it sits in, so it is copied
# beside the temporary table and run there. `_hook_control` asserts that fixed
# message passes on its own, so any refusal below is attributable to the line
# under test and not to the harness.
HOOK = HERE.parent / ".githooks" / "commit-msg"
HOOK_SUBJECT = "chore: probe the identity permit"


def _hook_beside_the_table() -> Path:
    """A copy of the hook whose word table is the temporary one and whose permits are real."""
    copy = WORDS.parent / HOOK.name
    if not copy.exists():
        shutil.copy(HOOK.parent / "commit-msg.permitted-paths", copy.parent)
        shutil.copy(HOOK, copy)
    return copy


def _hook(body: str) -> int:
    with tempfile.TemporaryDirectory() as raw:
        message = Path(raw) / "COMMIT_EDITMSG"
        message.write_text(f"{HOOK_SUBJECT}\n\n{body}\n", encoding="utf-8")
        done = subprocess.run(
            [sys.executable, str(_hook_beside_the_table()), str(message)],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        return done.returncode


def hook_refuses(line: str) -> bool:
    """Whether the commit-message gate refuses a message whose body is `line`."""
    return _hook(line) != 0


def _hook_control() -> list[str]:
    """The harness itself must pass a message that names nothing."""
    if _hook("a body that names nothing at all") != 0:
        return [
            "the commit-message harness failed its own control: a message naming "
            "nothing was refused, so every hook case below would be meaningless"
        ]
    return []


def _run_cases(
    refuses: Callable[[str], bool],
    permitted: Sequence[tuple[str, str]],
    refused_cases: Sequence[tuple[str, str]],
    label: str,
) -> tuple[int, list[str]]:
    """Run one scanner over both populations, and return its count and failures.

    The count is of cases that RAN, never of the list handed in: a skipped
    loop must not report full coverage, which is what an earlier version did
    when a mutation emptied the loop and it still printed every case held.

    Both scanners are checked against the same cases, so the loop was written
    twice and `main` went over the complexity ceiling. The bodies were already
    identical apart from which scanner was called and what the line said.
    """
    bad: list[str] = []
    ran = 0
    for what, line in permitted:
        ran += 1
        if refuses(line):
            bad.append(f"{what}{label}: refused, but this shape is not a finding")
        else:
            print(f"ok   permitted  {what}{label}")
    for what, line in refused_cases:
        ran += 1
        if refuses(line):
            print(f"ok   refused    {what}{label}")
        else:
            bad.append(f"{what}{label}: PASSED, so the guard no longer refuses it")
    return ran, bad


# ---------------------------------------------------------------------------
# The encoded-carrier cases. Each runs the scanner over one commit of a
# throwaway repository, because the question is whether a PUSH would be refused.
# ---------------------------------------------------------------------------
SCANNER = HERE / "pre-push-identity-scan.py"
# The scanner's own entry point, in a process of its own, over the temporary table. The
# table is an argument of the Python function; the command line has no way to name one.
DRIVER = (
    "import importlib.util, sys\n"
    "from pathlib import Path\n"
    "spec = importlib.util.spec_from_file_location('scan', sys.argv[1])\n"
    "module = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(module)\n"
    "raise SystemExit(module.entry(['scan', *sys.argv[3:]], Path(sys.argv[2])))\n"
)


def _command(scanner: Path, *args: str) -> list[str]:
    return [sys.executable, "-P", "-c", DRIVER, str(scanner), str(WORDS), *args]


FORBIDDEN_URI = f"https://{LISTED}/predicate/v1/observed-effect"
HARMLESS_URI = "https://in-toto.io/attestation/link/v0.3"


def _statement(uri: str) -> str:
    """An in-toto statement whose predicate type is `uri`."""
    return json.dumps(
        {"_type": "https://in-toto.io/Statement/v1", "predicateType": uri, "subject": []}
    )


def _envelope(payload: str, *, urlsafe: bool = False, padded: bool = True) -> str:
    """A DSSE envelope carrying `payload` base64-encoded, pretty-printed.

    Pretty-printed on purpose: a diff line of a pretty-printed file is not
    parseable JSON on its own, which is the shape the scanner actually meets and
    the shape a whole-document parser would miss.
    """
    alphabet = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    encoded = alphabet(payload.encode("utf-8")).decode("ascii")
    if not padded:
        encoded = encoded.rstrip("=")
    body = {"payloadType": "application/vnd.in-toto+json", "payload": encoded, "signatures": []}
    return json.dumps(body, indent=2)


def _bundle(envelope: str) -> str:
    """A bundle carrying an envelope base64-encoded: two layers, not one."""
    encoded = base64.b64encode(envelope.encode("utf-8")).decode("ascii")
    body = {"mediaType": "application/vnd.dev.sigstore.bundle+json", "dsseEnvelope": encoded}
    return json.dumps(body, indent=2)


def _corpus(*members: str) -> str:
    """A corpus holding each member as a JSON STRING, the way a vector set does.

    This is the carrier the decoder used to see and refuse to follow: a member
    is a whole JSON document held inside another JSON document, so no decode
    applies to it and the walk stopped with the candidate offered and discarded.
    """
    return json.dumps(
        [{"name": f"vector-{n}", "bundle": member}
         for n, member in enumerate(members, 1)], indent=2)


def _blob(lines: int) -> str:
    """A large base64 text blob, the shape a certificate or an image takes."""
    chunk = base64.b64encode(os.urandom(57)).decode("ascii")
    return "\n".join(chunk for _ in range(lines))


def history_status(contents: str) -> int:
    """The scanner's exit status over a one-commit range adding `contents`.

    Three-valued, like the scanner: 0 clean, 1 a hit, 2 it could not look. The
    status is returned, never turned into a boolean here, so a case that
    never ran can never read as a case that passed.
    """
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}

    def git(*args: str, cwd: Path) -> None:
        subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)

    with tempfile.TemporaryDirectory() as raw:
        repo = Path(raw) / "repo"
        repo.mkdir()
        git("init", "-q", cwd=repo)
        git("config", "user.email", "encoding-test@invalid", cwd=repo)
        git("config", "user.name", "Encoding Test", cwd=repo)
        git("config", "commit.gpgsign", "false", cwd=repo)
        (repo / "base.txt").write_text("base\n", encoding="utf-8")
        git("add", "-A", cwd=repo)
        git("commit", "-q", "-m", "add a base commit", cwd=repo)
        (repo / "fixture.json").write_text(contents + "\n", encoding="utf-8")
        git("add", "-A", cwd=repo)
        git("commit", "-q", "-m", "add a fixture", cwd=repo)
        done = subprocess.run(
            _command(SCANNER, "--range", "HEAD~1..HEAD"),
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    if done.returncode == 2:
        print(done.stderr.strip(), file=sys.stderr)
    return done.returncode


ENCODED_REFUSED = (
    ("plain text, the case that already worked", _statement(FORBIDDEN_URI)),
    ("base64, standard alphabet, padded", _envelope(_statement(FORBIDDEN_URI))),
    ("base64, URL-safe alphabet", _envelope(_statement(FORBIDDEN_URI), urlsafe=True)),
    ("base64, unpadded", _envelope(_statement(FORBIDDEN_URI), padded=False)),
    (
        "base64, URL-safe and unpadded",
        _envelope(_statement(FORBIDDEN_URI), urlsafe=True, padded=False),
    ),
    ("base64 nested two layers deep", _bundle(_envelope(_statement(FORBIDDEN_URI)))),
    ("hex, the encoding this repository's own guards use", json.dumps(
        {"note": FORBIDDEN_URI.encode("utf-8").hex()}, indent=2)),
    ("percent-encoding", json.dumps({"href": f"https%3A%2F%2F{LISTED}%2Fdocs"}, indent=2)),
    ("an envelope embedded as a JSON string in a corpus", _corpus(
        _envelope(_statement(FORBIDDEN_URI)))),
    ("one envelope among several corpus members", _corpus(
        _envelope(_statement(HARMLESS_URI)),
        _envelope(_statement(FORBIDDEN_URI)),
        _envelope(_statement(HARMLESS_URI)))),
    ("a corpus of bundles, a JSON layer over two base64 ones", _corpus(
        _bundle(_envelope(_statement(FORBIDDEN_URI))))),
    ("a corpus nested inside another corpus", json.dumps(
        {"sets": _corpus(_envelope(_statement(FORBIDDEN_URI)))}, indent=2)),
    ("a listed word beside a JSON escape, inside a payload", _envelope(_statement(
        f"https://{JSON_ESCAPED}/predicate/v1/observed-effect"))),
    ("a single listed word inside a payload", _envelope(_statement(
        f"https://example.invalid/{OTHER}/v1"))),
    ("an absolute home path inside a payload", _envelope(_statement(f"file://{HOME_PATH}"))),
)

# THE PERMIT MUST BE THE SAME ON BOTH SIDES OF A DECODE, and these cases are
# generated from the permitted shapes above and never written out, so they
# cannot drift apart from them. A decoding step with a narrower permit than the
# text step is a guard that refuses a legitimate clone URL, a badge target or a
# predicate type URI the moment it travels inside a signed payload -- which is
# where every one of them ends up, because the payload is the product. Writing
# the cases by hand would mean every future widening of the permit has to be
# remembered twice; derived, a shape admitted in prose is admitted encoded on
# the same day, including the organisation's Pages host once that lands.
ENCODED_PERMITTED = (
    ("a payload that decodes to a harmless statement", _envelope(_statement(HARMLESS_URI))),
    (
        "a nested payload that decodes to a harmless statement",
        _bundle(_envelope(_statement(HARMLESS_URI))),
    ),
    (
        "a corpus whose every member is harmless",
        _corpus(_envelope(_statement(HARMLESS_URI)), _envelope(_statement(HARMLESS_URI))),
    ),
    *(
        (f"a payload carrying {what}", _envelope(_statement(line)))
        for what, line in PERMITTED
    ),
    # A percent escape that is not valid UTF-8. This is here because it CRASHED
    # the first full-tree run -- the scan died after 1.6 seconds and printed
    # nothing, which is indistinguishable from a clean tree.
    ("a percent span that decodes to bytes that are not text", json.dumps(
        {"opaque": "%d1%80%d0%ff%fe%fd%fc%fb%fa%f9"}, indent=2)),
)


CENSUS = HERE / "scan-census-1208.tsv"
CENSUS_REASONS = HERE / "scan-census-reasons.toml"
CENSUS_HEADER = ["case", "kind", "root", "vocabulary", "admission", "reason"]
# The attack words of scripts/scan-census-1208.py, each run in every carrier.
CENSUS_ATTACK_WORDS = ("host", "product", "home", "dossier", "glued-path", "glued-report",
                       "org-home")
VERDICTS = {"pass", "refuse", "error"}


def _census_row_findings(row: list[str], known: dict, used: set[str], bad: list[str]) -> int:
    """One census row: 1 when a retired scanner refused what the root passed, else 0."""
    case, _kind, root, vocabulary, admission, reason = row
    if root == "error":
        bad.append(f"{case}: the root scanner could not read it")
    if "refuse" in (vocabulary, admission) and root != "refuse":
        if reason not in known:
            bad.append(
                f"{case}: a retired scanner refused it, the root passed it, and "
                f"{reason!r} is no reason in {CENSUS_REASONS.name}"
            )
        else:
            used.add(reason)
        return 1
    if reason:
        bad.append(f"{case}: carries reason {reason!r} though no retired scanner refused alone")
    return 0


def census_every_package_refusal_is_a_root_refusal_or_has_a_written_reason(
) -> tuple[int, list[str]]:
    """Every case a retired package scanner refused is refused by the root, or has a reason line."""
    bad: list[str] = []
    for needed in (CENSUS, CENSUS_REASONS):
        if not needed.is_file():
            return 1, [f"{needed.name} is not committed, so nothing was compared"]
    import csv
    import tomllib

    with CENSUS.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle, delimiter="\t"))
    reasons = tomllib.loads(CENSUS_REASONS.read_text(encoding="utf-8"))
    known = reasons.get("reason", {})
    if rows[:1] != [CENSUS_HEADER]:
        return 1, [f"the census header is {rows[:1]}, expected {CENSUS_HEADER}"]
    used: set[str] = set()
    pairs = 0
    for number, row in enumerate(rows[1:], start=2):
        if len(row) != len(CENSUS_HEADER) or not set(row[2:5]) <= VERDICTS:
            bad.append(f"census line {number} is not a row of verdicts: {row}")
            continue
        pairs += _census_row_findings(row, known, used, bad)
    stale = sorted(set(known) - used)
    if stale:
        bad.append(f"reasons no row uses: {stale}")
    # The census must hold every case the tables and the attack words name today: a row
    # added to a table after the census was built is a case nobody compared.
    held = {row[0] for row in rows[1:]}
    wanted = {f"table-{kind}-{number:02d}"
              for kind, table in (("permitted", PERMITTED), ("refused", REFUSED),
                                  ("history-refused", HISTORY_REFUSED),
                                  ("encoded-refused", ENCODED_REFUSED),
                                  ("encoded-permitted", ENCODED_PERMITTED))
              for number in range(len(table))}
    wanted |= {f"attack-{word}-plain-line" for word in CENSUS_ATTACK_WORDS}
    absent = sorted(wanted - held)
    if absent:
        bad.append(f"the census lacks {len(absent)} case(s) the tables name, first {absent[:3]}; "
                   "rebuild it with scripts/scan-census-1208.sh build")
    for name, entry in known.items():
        if len(str(entry.get("text", ""))) < 40:
            bad.append(f"reason {name!r} does not say why in a sentence")
    before = reasons.get("before", {})
    wasted = before.get("retired_refuse_root_pass")
    print(
        f"ok   census     {len(rows) - 1} cases; {pairs} refused by a retired scanner and passed "
        f"by the root, each with a reason; before this change: {wasted}"
    )
    return len(rows), bad


# --- The nested-document layer, measured at the decoder and not the gate ---


def _material_cases() -> tuple[int, list[str]]:
    """The rule-material exemption covers the declared spans and nothing beside.

    An exemption on a refusal is the change that can only ever loosen, so both
    directions are asserted: every declared span is skipped, and a span that
    decodes to the SAME forbidden term while differing by case is still
    reported. The second case is the one that matters -- it is the difference
    between exempting a literal and exempting a word. That no declared span is a
    private name is the last case of this file.
    """
    bad: list[str] = []
    ran = 0
    for span in scan.GUARD_SPANS:
        ran += 1
        if scan.views(json.dumps({"rule": span}), scan.GUARD_MATERIAL):
            bad.append("a declared rule span was decoded; the guard refuses its own source")
        else:
            print("ok   exempt     a declared rule span")
    ran += 1
    variant = json.dumps({"rule": scan.GUARD_SPANS[1].upper()})
    if scan.views(variant, scan.GUARD_MATERIAL):
        print("ok   decoded    the same term spelled in upper-case hex is not exempt")
    else:
        bad.append("an upper-case spelling of a declared span was exempt; that is a word permit")
    ran += 1
    declared = {scan.OWNER_SPAN}
    if declared <= set(scan.GUARD_SPANS):
        print("ok   declared   the span this scanner holds is in the shared list")
    else:
        bad.append("a rule span is undeclared; the sibling scan would refuse this file")
    ran += 1
    permit_prefixes = {
        line.split("\t", 1)[0]
        for line in scan.PERMIT_SIDECAR.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    }
    if permit_prefixes <= set(scan.GUARD_SPANS):
        print("ok   declared   every permit prefix is in the shared rule material")
    else:
        bad.append("a permit prefix is undeclared; the sibling scan would refuse it")
    return ran, bad


# --- The nested-document layer, measured at the decoder and not the gate ---
#
# WHY THESE ARE SEPARATE FROM THE GATE CASES ABOVE. A gate case in
# ENCODED_REFUSED proves the whole chain refuses; it cannot say WHY, so it
# passes equally well if the word is found by the plain-text matcher for an
# unrelated reason. These call `scan.views` directly, so each one names the
# layer it needs and would fail if the nested document stopped being followed
# even while a gate case stayed green for some other cause.


def _nested_document_control() -> str | None:
    """The control that makes the repro mean something.

    Without this, a corpus case failing to find the word is indistinguishable
    from a decoder that never worked on an envelope at all.
    """
    alone = scan.views(_envelope(_statement(FORBIDDEN_URI)))
    if any(LISTED in dec for _, dec in alone):
        return None
    return "an envelope alone found nothing; the control itself is broken"


def _nested_document_repro() -> tuple[str | None, str]:
    """THE REPRO. Same envelope, one JSON string layer added, word still found.

    Measured before the fix: the envelope alone yielded one view and found the
    word; embedded as `$[0].bundle` in a corpus array it yielded ZERO views,
    with that exact candidate offered to the decoder and discarded because it
    is not base64, not hex and not percent-encoded. Returns the failure (or
    None) and the corpus text, which the caller reuses for the double-nesting
    case below.
    """
    corpus = _corpus(_envelope(_statement(FORBIDDEN_URI)))
    layers = scan.views(corpus)
    hits = [lay for lay, dec in layers if LISTED in dec]
    if not layers:
        return "a corpus carrying an envelope yielded no views at all", corpus
    if not hits:
        return f"the word was missed in {len(layers)} views: {[lay for lay, _ in layers]}", corpus
    if not any("json" in lay and "base64" in lay for lay in hits):
        return f"the word was found but not through the nested document: {hits}", corpus
    if LISTED in corpus:
        return "the fixture leaks the word in plain text; this would pass unconditionally", corpus
    return None, corpus


def _nested_document_double(corpus: str) -> str | None:
    """Two JSON string layers over a base64 one, over the repro's own corpus.

    One level of recursion is not enough to reach the payload, so the depth
    cap must allow three.
    """
    outer = json.dumps({"sets": corpus}, indent=2)
    hits = [lay for lay, dec in scan.views(outer) if LISTED in dec]
    if hits and any(lay.count("json") >= 2 for lay in hits):
        return None
    return f"the word was missed two documents deep: {hits}"


def _nested_document_every_member() -> str | None:
    """A walk that stops after the first member reports one word and looks fine.

    70 is not arbitrary: it caps decodes per input, a nested member costs TWO
    of them, so 70 members need 140 and the cap this module shipped with was
    128 -- a cap sized against one envelope per input silently becomes a cap
    on MEMBERS the moment the same bytes are repacked as a corpus. Under the
    old cap this reaches 64 of 70 and fails.
    """
    n = 70
    many = _corpus(*(_envelope(_statement(FORBIDDEN_URI)) for _ in range(n)))
    found = sum(1 for _, dec in scan.views(many) if LISTED in dec)
    if found == n:
        return None
    return f"reached {found} of {n} corpus members"


def _nested_document_not_a_document() -> str | None:
    """Prose, a path and a bare number are not documents.

    A branch that walked every long string value would parse ordinary text
    as JSON.
    """
    plain = json.dumps({
        "note": "this is an ordinary sentence and not a document at all",
        "path": "scripts/pre-push-identity-scan-test.py",
        "brace": "{ this starts like one but does not parse as one",
        "number": "1234567890123456",
    }, indent=2)
    if [lay for lay, _ in scan.views(plain) if "json" in lay] == []:
        return None
    return "an ordinary string was parsed and walked as a document"


def _nested_document_cases() -> tuple[int, list[str]]:
    """Assert the nested-JSON-string branch of `_decoding._walk`, directly.

    WHY THESE ARE SEPARATE FROM THE GATE CASES ABOVE. A gate case in
    ENCODED_REFUSED proves the whole chain refuses; it cannot say WHY, so it
    passes equally well if the word is found by the plain-text matcher for an
    unrelated reason. These call `scan.views` directly, so each one names the
    layer it needs and would fail if the nested document stopped being
    followed even while a gate case stayed green for some other cause.
    """
    bad: list[str] = []
    labels = (
        "an envelope alone is seen through",
        "an envelope inside a corpus is seen through",
        "a document nested twice is walked twice",
        "every member of a 70-item corpus is reached",
        "a string that is not a document is not walked",
    )
    control = _nested_document_control()
    repro, corpus = _nested_document_repro()
    failures = (
        control,
        repro,
        _nested_document_double(corpus),
        _nested_document_every_member(),
        _nested_document_not_a_document(),
    )
    for label, failure in zip(labels, failures, strict=True):
        if failure is None:
            print(f"ok   nested     {label}")
        else:
            bad.append(failure)
    return len(labels), bad


def _cycle_guard_cases() -> tuple[int, list[str]]:
    """Assert the cycle guard: a self-referring document, and its mechanism."""
    bad: list[str] = []
    ran = 0

    # The cycle guard, asserted by the one thing a loop cannot do: return. A
    # document whose member is the document itself cannot be built in one
    # pass, so it is built by fixed point: wrap, then substitute the wrapper
    # back in. The depth cap alone would also stop this, which is why the
    # assertion is on the layer list and not only on returning.
    ran += 1
    seed = _envelope(_statement(FORBIDDEN_URI))
    self_embedding = json.dumps({"self": seed, "member": seed})
    started = time.monotonic()
    layers = scan.views(self_embedding)
    elapsed = time.monotonic() - started
    if elapsed >= 5:
        bad.append("a self-referring document did not settle within 5s")
    elif not any(LISTED in dec for _, dec in layers):
        bad.append("a self-referring document settled but found nothing")
    else:
        print(f"ok   nested     a self-embedding document terminates ({elapsed:.2f}s)")

    # The cycle guard itself, asserted at the mechanism and not at the
    # fixture above, which the termination case does NOT cover: a
    # self-embedding payload cannot be built by hand (every carrier is longer
    # than what it carries), and the depth cap would stop a loop anyway. Hand
    # `_descend` a text whose digest is already on the path and it must record
    # the layer and stop; it must not walk the same subtree again.
    ran += 1
    nested = _corpus(_envelope(_statement(FORBIDDEN_URI)))
    digest = hashlib.sha256(nested.encode("utf-8")).hexdigest()
    fresh: list[tuple[str, str]] = []
    decoding._descend("$.x -> json", nested, 0, fresh, decoding.Budget(), frozenset(), frozenset())
    looped: list[tuple[str, str]] = []
    decoding._descend(
        "$.x -> json", nested, 0, looped, decoding.Budget(), frozenset(), frozenset({digest}))
    if len(looped) == 1 and looped[0][0] == "$.x -> json" and len(fresh) > 1:
        print("ok   nested     an ancestor already on the path is recorded but not rewalked")
    else:
        bad.append(f"the cycle guard did not hold: fresh={len(fresh)} looped={len(looped)}")

    # A document nested hundreds of levels deep parses, and walking it used to
    # run out of Python frames, which crashed the scan of the whole push range
    # (a corpus vector of that depth did exactly this in CI). The word sits at
    # the bottom, so a walk that gave up early would miss it.
    ran += 1
    depth = 700
    deep = "[" * depth + json.dumps(_envelope(_statement(FORBIDDEN_URI))) + "]" * depth
    try:
        layers = scan.views(deep)
    except RecursionError:
        bad.append(f"a document nested {depth} levels deep crashed the scan")
    else:
        if any(LISTED in dec for _, dec in layers):
            print(f"ok   nested     a document nested {depth} levels deep is walked to its bottom")
        else:
            bad.append(f"a document nested {depth} levels deep was walked but the word was missed")

    # The corpus vector that stopped the queue: a keyid of 100000 nested arrays
    # inside a base64 envelope. Too deep for the JSON parser itself, so the
    # decoded text is read as text; the scan must finish, never raise.
    ran += 1
    keyid = "[" * 100_000 + "]" * 100_000
    hostile = json.dumps({"payloadType": "x", "signatures": [{"keyid": keyid, "sig": ""}]})
    try:
        scan.views(base64.b64encode(hostile.encode()).decode())
    except RecursionError:
        bad.append("a base64 document nested 100000 levels deep crashed the scan")
    else:
        print("ok   nested     a base64 document nested 100000 levels deep is read, not raised")

    return ran, bad


# NOTHING ELSE MAY HOLD A DECODER. packages/vocabulary and packages/admission each
# kept their own copy of _decoding.py; the copies drifted (the recursive JSON walk
# and the quadratic percent pattern were fixed here only), and a 100000-deep vector
# stopped a merge-queue run in the package copy with a RecursionError. The package
# scanners are gone now (one scanner, scripts/pre-push-identity-scan.py), so the
# check is that no tracked file other than this decoder defines its walk or its
# guard list.
DECODER = HERE / "_decoding.py"
DECODER_MARKS = (r"^def _json_strings\b", r"^def views\b", r"^GUARD_SPANS\b")


def _one_decoder_cases() -> tuple[int, list[str]]:
    bad: list[str] = []
    top = HERE.parent
    listed = subprocess.run(
        ["git", "grep", "-l", "-E", "|".join(DECODER_MARKS), "--", "*.py"],
        cwd=top, capture_output=True, text=True, check=False,
    )
    # git grep exits 1 when nothing matches; this decoder always matches, so 1 is a failure too.
    if listed.returncode != 0:
        return 1, [f"could not list the decoders (git grep exit {listed.returncode})"]
    holders = sorted(set(listed.stdout.split()))
    if holders == ["scripts/_decoding.py"]:
        print("ok   decoder    scripts/_decoding.py is the only file that defines the decoder")
    else:
        bad.append(f"decoder defined outside scripts/_decoding.py: {holders}")
    return 1, bad


def _encoding_cases() -> tuple[int, list[str]]:
    """Run every encoded-carrier case, and the runtime bound with them."""
    bad: list[str] = []
    ran = 0
    for what, contents in ENCODED_REFUSED:
        ran += 1
        status = history_status(contents)
        if status == 1:
            print(f"ok   refused    {what}")
        elif status == 0:
            bad.append(f"{what}: the scan PASSED a forbidden string it could not decode")
        else:
            bad.append(f"{what}: the scan did not run (exit {status}); nothing was verified")
    for what, contents in ENCODED_PERMITTED:
        ran += 1
        status = history_status(contents)
        if status == 0:
            print(f"ok   permitted  {what}")
        elif status == 1:
            bad.append(f"{what}: refused, so the decoding step refuses harmless payloads")
        else:
            bad.append(f"{what}: the scan did not run (exit {status}); nothing was verified")
    ran += 1
    started = time.monotonic()
    blob = json.dumps({"certificate": "REPLACED"}).replace("REPLACED", _blob(4000))
    status = history_status(blob)
    elapsed = time.monotonic() - started
    if status != 0:
        bad.append(f"a large base64 blob: exit {status}, expected a clean 0")
    elif elapsed > 120:
        bad.append(f"a large base64 blob: {elapsed:.0f}s, over the 120s bound")
    else:
        print(f"ok   bounded    a large base64 blob scanned in {elapsed:.0f}s")
    return ran, bad


def _long_line_cases() -> tuple[int, list[str]]:
    """A single very long line costs time linear in its length, not its square.

    A size-limit vector holds a file of exactly the limit, one million characters
    of filler on one line. The percent-encoding pattern used to re-read the rest
    of the run from every start position, so that line outlasted the 900 s push
    gate. The first case runs the real scanner over such a line; the second holds
    the pattern equal to the one it replaced on strings where the two could differ.
    """
    bad: list[str] = []
    ran = 2
    started = time.monotonic()
    status = history_status(json.dumps({"filler": "x" * (1 << 20)}))
    elapsed = time.monotonic() - started
    if status != 0:
        bad.append(f"a one-million-character line: exit {status}, expected a clean 0")
    elif elapsed > 60:
        bad.append(f"a one-million-character line: {elapsed:.0f}s, over the 60s bound")
    else:
        print(f"ok   linear     a one-million-character line scanned in {elapsed:.1f}s")
    import _decoding

    before = re.compile(r"(?:[A-Za-z0-9._~/:-]*%[0-9a-fA-F]{2})+[A-Za-z0-9._~/:-]*")
    strings = ("a%41b", "%41", "%%41", "%4", "x%zz y%41z", "ab%41%42cd ef%43", "a/b%2Fc:d",
               "%41%4", "-%41-", "  %41", "q" * 40 + "%41" + "r" * 40, "no escape here", "")
    differing = [t for t in strings
                 if [m.group(0) for m in before.finditer(t)]
                 != [m.group(0) for m in _decoding.PERCENT_SPAN.finditer(t)]]
    if differing:
        bad.append(f"the percent-encoding pattern changed its matches on {differing!r}")
    else:
        print("ok   linear     the percent-encoding pattern matches what it matched before")
    return ran, bad


def _import_exemption_cases() -> tuple[int, list[str]]:
    """The import exemption covers only commits reachable from the pinned tip.

    A throwaway history holds an "imported" commit and a "new" commit, both
    carrying an absolute home path. With the pin set to the imported commit the
    scan must exempt it and still refuse the new one; with the pin unreachable
    from the range it must refuse both. The pin is a module constant, so the
    cases load the scanner and set it per run.
    """
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    driver = (
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('scan', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "mod.IMPORT_TIP = sys.argv[2]\n"
        "import io, subprocess\n"
        "head = subprocess.run(['git', 'rev-parse', 'HEAD'],\n"
        "                      capture_output=True, text=True).stdout.strip()\n"
        "sys.stdin = io.StringIO(f'refs/heads/x {head} refs/heads/x {\"0\" * 40}\\n')\n"
        "raise SystemExit(mod.main(['scan']))\n"
    )

    def git(repo: Path, *args: str) -> str:
        done = subprocess.run(["git", *args], cwd=repo, env=env, check=True,
                              capture_output=True, text=True)
        return done.stdout.strip()

    def scan(repo: Path, tip: str, rev: str = "HEAD") -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-c", driver, str(SCANNER), tip],
                              cwd=repo, env=env, capture_output=True, text=True,
                              timeout=600, check=False)

    bad: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        repo = Path(raw) / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        git(repo, "config", "user.email", "import-test@invalid")
        git(repo, "config", "user.name", "Import Test")
        git(repo, "config", "commit.gpgsign", "false")
        (repo / "imported.txt").write_text(f"{HOME_PATH}\n", encoding="utf-8")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "add an imported file")
        imported = git(repo, "rev-parse", "HEAD")
        only = scan(repo, imported, "HEAD")
        (repo / "new.txt").write_text(f"{HOME_PATH}\n", encoding="utf-8")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "add a new file")
        mixed = scan(repo, imported, "HEAD")
        stranger = git(repo, "commit-tree", "-m", "an unrelated commit",
                       git(repo, "hash-object", "-t", "tree", "-w", "--stdin"
                           ) if False else "4b825dc642cb6eb9a060e54bf8d69288fbee4904")
        unpinned = scan(repo, stranger, "HEAD")
    checks = (
        ("an exempt commit alone is clean", only.returncode == 0
         and "1 imported commit" in only.stdout),
        ("a new commit with a home path is still refused", mixed.returncode == 1
         and "new.txt" in mixed.stdout and "imported.txt" not in mixed.stdout),
        ("the exempt count is printed", "1 imported commit" in mixed.stdout),
        ("a pin that does not cover the range exempts nothing", unpinned.returncode == 1
         and "imported.txt" in unpinned.stdout),
    )
    for what, held in checks:
        if held:
            print(f"ok   import     {what}")
        else:
            bad.append(f"{what} (exit {mixed.returncode}/{only.returncode}/{unpinned.returncode})")
    return len(checks), bad


#: Every character `str.splitlines` ends a line at besides "\n". Git ends a diff
#: line at "\n" alone, so to git each of these sits inside an added line.
LINE_BREAKS = ("\x0b", "\x0c", "\r", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")


def _line_break_cases() -> tuple[int, list[str]]:
    """A listed word after a line-breaking character in an added line is still read.

    The scan cut `git log -p` with `str.splitlines`, so `+ok<FF><word>` came out as
    two lines, and the second, which does not begin with "+", was skipped unscanned.
    Each case commits one such line to a throwaway repository and runs the real
    scanner over it. The control commits the same line with a harmless one, which
    must stay clean, or the fix is only a scan that refuses every such character.
    """
    bad: list[str] = []
    ran = 0
    for char in LINE_BREAKS:
        shown = f"U+{ord(char):04X}"
        for word, expected in ((LISTED, 1), ("example.invalid", 0)):
            ran += 1
            status = history_status(f"ok{char}https://{word}/docs")
            if status != expected:
                bad.append(f"a word after {shown} in an added line: exit {status}, "
                           f"expected {expected}")
            else:
                print(f"ok   line-break {shown} {'refused' if expected else 'clean control'}")
    return ran, bad


# ---------------------------------------------------------------------------
# ONE SCANNER FOR THE WHOLE REPOSITORY.
#
# The identity scan, the content scan and the push-range resolver used to exist
# three times: here, and under packages/vocabulary and packages/admission. The
# copies drifted in both directions (one lacked the decoder fix, one lacked the
# pull-request arm of the resolver, one exempted any merge named like an import),
# so a push passed one and failed another for no reason a reader could name. They
# are one set of files now, and the cases below attack that single owner. Each
# runs over EVERY scanner the tree holds, so a copy that comes back is judged by
# the same cases as the owner and refused by the no-copy case.
# ---------------------------------------------------------------------------
TOP = HERE.parent
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
CLASS_NAMES = (
    "pre-push-identity-scan",
    "pre-push-identity-scan-test",
    "forbidden-word-scan",
    "push-scan-range",
    "history-identity-audit",
)
RESOLVER = HERE / "push-scan-range.py"


def _scanners() -> list[Path]:
    """The root scanner and every package copy of it the tree still holds."""
    return [SCANNER, *sorted(TOP.glob("packages/*/scripts/pre-push-identity-scan.py"))]


def _label(scanner: Path) -> str:
    if scanner == SCANNER:
        return "root scanner"
    return f"copy under {scanner.relative_to(TOP).parts[1]}"


def _git_out(repo: Path, *args: str) -> str:
    done = subprocess.run(["git", *args], cwd=repo, env=GIT_ENV, check=True,
                          capture_output=True, text=True)
    return done.stdout.strip()


def _new_repo(raw: str, name: str = "repo") -> Path:
    repo = Path(raw) / name
    repo.mkdir()
    _git_out(repo, "init", "-q", "-b", "main")
    _git_out(repo, "config", "user.email", "scan-test@invalid")
    _git_out(repo, "config", "user.name", "Scan Test")
    _git_out(repo, "config", "commit.gpgsign", "false")
    return repo


def _commit(repo: Path, files: dict[str, str | bytes], message: str) -> str:
    for name, body in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            target.write_bytes(body)
        else:
            target.write_text(body, encoding="utf-8")
    _git_out(repo, "add", "-A")
    _git_out(repo, "commit", "-q", "--allow-empty", "-m", message)
    return _git_out(repo, "rev-parse", "HEAD")


def _run(scanner: Path, repo: Path, *args: str, env: dict[str, str] | None = None,
         timeout: int = 600) -> subprocess.CompletedProcess[str]:
    """The scanner over the temporary table that also holds the stand-ins."""
    return subprocess.run(_command(scanner, *args), cwd=repo, env=env or GIT_ENV,
                          capture_output=True, text=True, timeout=timeout, check=False)


def _run_as_the_hook_does(scanner: Path, repo: Path, *args: str,
                          env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """The scanner's command line, which reads the committed table beside it."""
    return subprocess.run([sys.executable, str(scanner), *args], cwd=repo, env=env or GIT_ENV,
                          capture_output=True, text=True, timeout=600, check=False)


def _one_commit(scanner: Path, files: dict[str, str | bytes], message: str = "add a fixture",
                ) -> subprocess.CompletedProcess[str]:
    """The scanner over one commit of a throwaway repository."""
    with tempfile.TemporaryDirectory() as raw:
        repo = _new_repo(raw)
        _commit(repo, {"base.txt": "base\n"}, "add a base commit")
        _commit(repo, files, message)
        return _run(scanner, repo, "--range", "HEAD~1..HEAD")


def _expect(bad: list[str], scanner: Path, what: str, done: subprocess.CompletedProcess[str],
            wanted: int) -> None:
    where = f"{what} ({_label(scanner)})"
    if done.returncode == wanted:
        print(f"ok   attack     {where}")
    else:
        tail = done.stderr.strip()[-200:]
        bad.append(f"{where}: exit {done.returncode}, expected {wanted}: {tail}")


def _forms(text: str) -> list[tuple[str, str]]:
    """The same text in every carrier a decoder is asked to read."""
    raw = text.encode("utf-8")
    standard = base64.b64encode(raw).decode("ascii")
    return [
        ("plain", text),
        ("upper-case", text.upper()),
        ("base64", standard),
        ("base64 unpadded", standard.rstrip("=")),
        ("base64 url-safe", base64.urlsafe_b64encode(raw).decode("ascii")),
        ("base64 of upper case", base64.b64encode(text.upper().encode("utf-8")).decode("ascii")),
        ("hex", raw.hex()),
        ("upper-case hex", raw.hex().upper()),
        ("percent-encoding", "".join(f"%{byte:02x}" for byte in raw)),
        ("base64 nested twice", base64.b64encode(standard.encode("ascii")).decode("ascii")),
        ("hex of base64", standard.encode("ascii").hex()),
    ]


def encoded_identity_forms_are_each_refused_by_the_one_scanner() -> tuple[int, list[str]]:
    """Every encoding of the word is refused, in a line, a message and a payload."""
    bad: list[str] = []
    ran = 0
    for scanner in _scanners():
        for name, form in _forms(f"see {LISTED} for more"):
            cases: tuple[tuple[str, dict[str, str | bytes], str], ...] = (
                ("an added line", {"fixture.json": json.dumps({"note": form}) + "\n"},
                 "add a fixture"),
                (
                    "a commit message",
                    {"fixture.txt": "harmless\n"},
                    f"add a fixture\n\nnote: {form}",
                ),
            )
            for where, files, message in cases:
                ran += 1
                _expect(bad, scanner, f"{name} in {where}", _one_commit(scanner, files, message), 1)
        for name, payload in (("an envelope payload", _envelope(_statement(FORBIDDEN_URI.upper()))),
                              ("a nested bundle", _bundle(_envelope(_statement(FORBIDDEN_URI))))):
            ran += 1
            _expect(bad, scanner, name, _one_commit(scanner, {"statement.json": payload + "\n"}), 1)
    return ran, bad


SEPARATORS = (" ", "\t", "\x00", "\x0b", "\x0c", "\r", " ", " ", "​", "﻿")


def permit_shapes_with_whitespace_and_separator_variants_stay_refused() -> tuple[int, list[str]]:
    """The owner permit blanks one shape; a separator around it hides nothing beside it."""
    bad: list[str] = []
    ran = 0
    path = f"{OWNER}/agent-evidence-vectors"
    for scanner in _scanners():
        for sep in SEPARATORS:
            shown = f"U+{ord(sep):04X}"
            for what, line, wanted in (
                (f"the word after a permitted path, {shown} between", f"{path}{sep}{LISTED}", 1),
                (f"the word before a permitted path, {shown} between", f"{LISTED}{sep}{path}", 1),
                (f"the word inside the permitted path, {shown} after the owner",
                 f"{OWNER}{sep}/agent-evidence-vectors {LISTED}", 1),
                (f"a permitted path with a trailing {shown}", f"{path}{sep}", 0),
            ):
                ran += 1
                done = _one_commit(scanner, {"fixture.txt": line + "\n"})
                _expect(bad, scanner, what, done, wanted)
    return ran, bad


def _json_pair(first: str, second: str, key: str = "k") -> str:
    """A JSON object holding `key` twice, as text, in the order given."""
    return "{" + f'"{key}": {json.dumps(first)}, "{key}": {json.dumps(second)}' + "}"


def duplicate_json_keys_are_each_read_in_either_order() -> tuple[int, list[str]]:
    """A repeated JSON key hides nothing: the parser keeps only one of the two values."""
    bad: list[str] = []
    ran = 0
    word = base64.b64encode(LISTED.encode("utf-8")).decode("ascii")
    clean = base64.b64encode(b"a harmless sentence of text").decode("ascii")
    payloads = {
        "word first": _json_pair(word, clean),
        "word second": _json_pair(clean, word),
        "word in the first of two nested objects":
            "{" + f'"a": {_json_pair(word, clean)}, "a": {_json_pair(clean, clean)}' + "}",
        "word in the last of two nested objects":
            "{" + f'"a": {_json_pair(clean, clean)}, "a": {_json_pair(clean, word)}' + "}",
    }
    for scanner in _scanners():
        for what, document in payloads.items():
            ran += 1
            _expect(bad, scanner, f"duplicate keys, {what}",
                    _one_commit(scanner, {"fixture.json": document + "\n"}), 1)
            ran += 1
            wrapped = json.dumps({"payload": base64.b64encode(document.encode()).decode()})
            _expect(bad, scanner, f"duplicate keys inside a base64 payload, {what}",
                    _one_commit(scanner, {"fixture.json": wrapped + "\n"}), 1)
        ran += 1
        _expect(bad, scanner, "duplicate keys with two harmless values",
                _one_commit(scanner, {"fixture.json": _json_pair(clean, clean) + "\n"}), 0)
    return ran, bad


def _carriers(line: str) -> list[tuple[str, dict[str, str | bytes], str]]:
    """(where, files, message): `line` in a file, in a message, and base64 in each."""
    encoded = base64.b64encode(line.encode("utf-8")).decode("ascii")
    return [
        ("a file line", {"fixture.txt": line + "\n"}, "add a fixture"),
        ("a commit message", {"fixture.txt": "harmless\n"}, f"add a fixture\n\nnote: {line}"),
        ("a base64 payload in a file",
         {"statement.json": json.dumps({"payload": encoded}) + "\n"}, "add a fixture"),
        ("a base64 payload in a commit message", {"fixture.txt": "harmless\n"},
         f"add a fixture\n\nnote: {encoded}"),
    ]


def _straddle_cases() -> tuple[int, list[str]]:
    """The permit rule in one process: a hit is dropped only when one permit covers all of it."""
    bad: list[str] = []
    rule = re.compile("widget")
    cases = (
        ("a hit wholly inside the permitted span", "acme/widget-repo", [(0, 16)], False),
        ("a hit that starts left of the permitted span", "widget/thing", [(3, 12)], True),
        ("a hit that ends right of the permitted span", "acme/widget", [(0, 8)], True),
        ("a hit that only touches the end of the span", "acme/widget", [(0, 5)], True),
        ("a hit covered by two spans together and by neither alone", "widget", [(0, 3), (3, 6)],
         True),
        ("a covered hit and an uncovered one on the same line", "acme/widget widget",
         [(0, 11)], True),
        ("a hit overlapping a covered one", "widgetwidget", [(0, 6)], True),
    )
    for what, text, spans, wanted in cases:
        got = scan.uncovered(rule, text, spans)
        if got == wanted:
            print(f"ok   permit     {what}")
        else:
            bad.append(f"{what}: answered {got}, expected {wanted}")
    return len(cases), bad


def a_permitted_name_never_blanks_a_listed_word_it_overlaps() -> tuple[int, list[str]]:
    """A hit a permit covers only in part refuses in every carrier and every reader."""
    ran, bad = _straddle_cases()
    for scanner in _scanners():
        for what, line in OVERLAPPING:
            for where, files, message in _carriers(line):
                ran += 1
                _expect(
                    bad, scanner, f"{what}, in {where}", _one_commit(scanner, files, message), 1
                )
    if CONTENT_SCANNER.exists():
        for what, line in OVERLAPPING:
            encoded = json.dumps({"payload": base64.b64encode(line.encode()).decode()})
            ran += 1
            if content_refuses(encoded):
                print(f"ok   refused    {what}, base64 (content scanner)")
            else:
                bad.append(f"{what}, base64 (content scanner): PASSED")
    return ran, bad


def a_home_path_under_the_org_account_refuses_though_its_tail_is_permitted(
) -> tuple[int, list[str]]:
    """A permit covering a path's tail does not hide the home directory the path sits in."""
    bad: list[str] = []
    ran = 0
    controls = (
        ("the same repository path outside a home directory",
         f"see https://github.com/{OWNER}/{VERIFIER_REPO}/blob/main/x"),
        ("the same repository path under a CI home directory",
         "/".join(("", "home", "runner", "work", OWNER, VERIFIER_REPO, "out.log"))),
    )
    for scanner in _scanners():
        for what, line in ORG_HOMES:
            for where, files, message in _carriers(line):
                ran += 1
                _expect(
                    bad, scanner, f"{what}, in {where}", _one_commit(scanner, files, message), 1
                )
        for what, line in controls:
            for where, files, message in _carriers(line):
                ran += 1
                _expect(
                    bad, scanner, f"{what}, in {where}", _one_commit(scanner, files, message), 0
                )
    return ran, bad


# Joined from parts for the reason HOME_PATH is: no line of this file is itself a hit.
TILDE_PATHS = tuple("/".join(("~", folder, "notes.txt"))
                    for folder in ("Documents", ".claude"))
TILDE_HARMLESS = (
    "/".join(("~", ".cache", "notes.txt")),
    "/".join(("~", ".config", "tool", "config.toml")),
    "/".join(("~", "DocumentsArchive", "notes.txt")),
    "/".join(("$HOME", "notes.txt")),
    "about ~40 documents/day",
)


def a_tilde_home_path_is_refused_in_a_push_and_in_the_tracked_tree() -> tuple[int, list[str]]:
    """The history scanner refuses a tilde path in every carrier; the CI step finds the same."""
    bad: list[str] = []
    ran = 0
    for wanted, paths in ((1, TILDE_PATHS), (0, TILDE_HARMLESS)):
        for path in paths:
            for where, files, message in _carriers(f"see {path} for more"):
                ran += 1
                what = "a tilde path" if wanted else "a harmless path"
                _expect(bad, SCANNER, f"{what} in {where}",
                        _one_commit(SCANNER, files, message), wanted)
    workflow = (TOP / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    found = re.findall(r"git grep -nIE '(\[~\]/[^']+)' -- \.", workflow)
    if len(found) != 1:
        return ran + 1, [*bad, f"ci.yml holds {len(found)} tilde-path scans, expected 1"]
    with tempfile.TemporaryDirectory() as raw:
        repo = _new_repo(raw)
        names = [f"hit-{n}.yml" for n in range(len(TILDE_PATHS))]
        _commit(repo, {**{name: path + "\n" for name, path in zip(names, TILDE_PATHS, strict=True)},
                       "harmless.txt": "\n".join(TILDE_HARMLESS) + "\n"}, "add paths")
        for what, where, status, held in (("a tree of two paths", repo, 0, names),
                                          ("this tree", TOP, 1, [])):
            ran += 1
            done = subprocess.run(["git", "grep", "-lIE", found[0], "--", "."], cwd=where,
                                  capture_output=True, text=True, check=False)
            if done.returncode == status and done.stdout.split() == held:
                print(f"ok   tilde      the CI step over {what}")
            else:
                bad.append(f"the CI step over {what}: exit {done.returncode}, {done.stdout}")
    return ran, bad


def _commit_verbatim(repo: Path, message: bytes) -> None:
    """Commit with `message` stored byte for byte, as `commit --cleanup=verbatim -F` keeps it."""
    (repo / "fixture.txt").write_text("harmless\n", encoding="utf-8")
    (repo / ".message").write_bytes(message)
    _git_out(repo, "add", "fixture.txt")
    _git_out(repo, "commit", "-q", "--cleanup=verbatim", "-F", ".message")


# The bytes a reader of `git log` output has used to cut records and fields apart.
SEPARATOR_BYTES = ("\x01", "\x02", "\x1e", "\x1f")


def a_message_holding_a_record_separator_hides_nothing_from_the_scanner() -> tuple[int, list[str]]:
    """A commit message that holds a separator byte, or a forged record, is read in full."""
    bad: list[str] = []
    ran = 0
    forged = "0" * 40
    for scanner in _scanners():
        for sep in SEPARATOR_BYTES:
            shown = f"U+{ord(sep):04X}"
            for what, body in (
                (f"{shown} before the word", f"subject\n\nx{sep}see {LISTED}\n"),
                (f"{shown} and a forged commit id before the word",
                 f"subject\n\n{sep}{forged}{sep}see {LISTED}\n"),
            ):
                ran += 1
                with tempfile.TemporaryDirectory() as raw:
                    repo = _new_repo(raw)
                    _commit(repo, {"base.txt": "base\n"}, "add a base commit")
                    _commit_verbatim(repo, body.encode("utf-8"))
                    _expect(bad, scanner, f"a message with {what}",
                            _run(scanner, repo, "--range", "HEAD~1..HEAD"), 1)
    return ran, bad


def deep_nesting_and_a_million_character_line_finish_within_the_bound() -> tuple[int, list[str]]:
    """Hostile sizes finish inside a stated time and never raise."""
    bad: list[str] = []
    ran = 0
    word = base64.b64encode(LISTED.encode("utf-8")).decode("ascii")
    cases = (
        ("a document nested 100000 levels deep holding the word",
         "[" * 100_000 + json.dumps(word) + "]" * 100_000, 1, 120),
        ("a line of one million characters", "x" * (1 << 20), 0, 120),
        ("a million equal windows", "ab" * 500_000, 0, 120),
        ("a million-character line ending in the word", "x" * (1 << 20) + LISTED, 1, 120),
    )
    for scanner in _scanners():
        for what, line, wanted, bound in cases:
            ran += 1
            started = time.monotonic()
            done = _one_commit(scanner, {"fixture.json": line + "\n"})
            elapsed = time.monotonic() - started
            if elapsed > bound:
                bad.append(f"{what} ({_label(scanner)}): {elapsed:.0f}s, over the {bound}s bound")
            else:
                _expect(bad, scanner, f"{what}, {elapsed:.0f}s", done, wanted)
        # A push of many commits: each adds one line, and the last adds the word.
        ran += 1
        started = time.monotonic()
        with tempfile.TemporaryDirectory() as raw:
            repo = _new_repo(raw)
            _commit(repo, {"log.txt": "base\n"}, "add a base commit")
            for number in range(200):
                _commit(repo, {"log.txt": f"base\nline {number}\n"}, f"add line {number}")
            _commit(repo, {"log.txt": f"base\nsee {LISTED}\n"}, "add the last line")
            done = _run(scanner, repo, "--range", "HEAD~201..HEAD")
        elapsed = time.monotonic() - started
        if elapsed > 300:
            bad.append(f"a push of 201 commits ({_label(scanner)}): {elapsed:.0f}s, over 300s")
        else:
            _expect(bad, scanner, f"a push of 201 commits, {elapsed:.0f}s", done, 1)
    return ran, bad


def _shim(raw: Path, body: str) -> dict[str, str]:
    """An environment whose `git` runs `body` for the diff read (the call that passes `-p`)."""
    real = shutil.which("git")
    assert real is not None
    folder = raw / "shim"
    folder.mkdir(exist_ok=True)
    program = folder / "git"
    program.write_text(f'#!/bin/sh\ncase " $* " in\n  *" -p "*) {body} ;;\nesac\n'
                       f'exec {real} "$@"\n', encoding="utf-8")
    program.chmod(0o755)
    return {**GIT_ENV, "PATH": f"{folder}{os.pathsep}{os.environ.get('PATH', '')}"}


def git_failing_mid_range_exits_two_never_zero() -> tuple[int, list[str]]:
    """A read of git that dies, is killed or cannot start is exit 2: never clean, never a hit."""
    bad: list[str] = []
    ran = 0
    for scanner in _scanners():
        with tempfile.TemporaryDirectory() as raw:
            repo = _new_repo(raw)
            _commit(repo, {"base.txt": "base\n"}, "add a base commit")
            _commit(repo, {"fixture.txt": "harmless\n"}, "add a fixture")
            empty = Path(raw) / "no-git"
            empty.mkdir()
            runs = (
                ("the diff read exits 128 in the middle of the range",
                 _run(scanner, repo, "--range", "HEAD~1..HEAD",
                      env=_shim(Path(raw), "echo 'fatal: simulated' >&2; exit 128"))),
                ("the diff read is killed", _run(scanner, repo, "--range", "HEAD~1..HEAD",
                                                 env=_shim(Path(raw), "kill -9 $$"))),
                ("git is absent", _run(scanner, repo, "--range", "HEAD~1..HEAD",
                                       env={**GIT_ENV, "PATH": str(empty)})),
                ("the range names a revision this clone does not hold",
                 _run(scanner, repo, "--range", f"{'0' * 39}1..HEAD")),
            )
            for what, done in runs:
                ran += 1
                _expect(bad, scanner, what, done, 2)
    return ran, bad


def a_missing_or_malformed_sidecar_exits_two() -> tuple[int, list[str]]:
    """Every rule file and the decoder, absent or broken, stops the scan with exit 2."""
    bad: list[str] = []
    ran = 0
    words = TOP / ".githooks" / "commit-msg.forbidden-words"
    permits = TOP / ".githooks" / "commit-msg.permitted-paths"
    real = words.read_text(encoding="utf-8")
    digest = next(line for line in real.splitlines() if line and not line.startswith("#"))
    decoder_text = DECODER.read_text(encoding="utf-8")
    raising = "\n\ndef views(*args, **kwargs):\n    raise RuntimeError('x')\n"
    breakages: dict[str, Callable[[Path], object]] = {
        "the word sidecar is missing": lambda tree: (tree / ".githooks" / words.name).unlink(),
        "the word sidecar is empty": lambda tree: (tree / ".githooks" / words.name).write_text(""),
        "a digest line has no label separator": lambda tree: (tree / ".githooks" / words.name
            ).write_text(real + digest.split("\t")[0] + "\n"),
        "a digest is not sha-256 hex": lambda tree: (tree / ".githooks" / words.name
            ).write_text(real + "nothex\tlabel\n"),
        "a lengths line is malformed": lambda tree: (tree / ".githooks" / words.name
            ).write_text(real + "# lengths-i: 3,x\n"),
        "the permit sidecar is missing": lambda tree: (tree / ".githooks" / permits.name).unlink(),
        "the permit sidecar carries no permit": lambda tree: (tree / ".githooks" / permits.name
            ).write_text("# nothing\n"),
        "a permit line has three fields": lambda tree: (tree / ".githooks" / permits.name
            ).write_text("61\tx\ty\n"),
        "a permit pattern does not compile": lambda tree: (tree / ".githooks" / permits.name
            ).write_text("61\t(\n"),
        "the decoder file is missing": lambda tree: (tree / "scripts" / "_decoding.py").unlink(),
        "the decoder raises when it is called": lambda tree: (
            tree / "scripts" / "_decoding.py"
        ).write_text(decoder_text + raising),
    }
    for what, break_it in breakages.items():
        with tempfile.TemporaryDirectory() as raw:
            tree = Path(raw) / "tree"
            (tree / "scripts").mkdir(parents=True)
            (tree / ".githooks").mkdir()
            shutil.copy(SCANNER, tree / "scripts" / SCANNER.name)
            shutil.copy(DECODER, tree / "scripts" / DECODER.name)
            shutil.copy(words, tree / ".githooks" / words.name)
            shutil.copy(permits, tree / ".githooks" / permits.name)
            break_it(tree)
            repo = _new_repo(raw, "work")
            _commit(repo, {"base.txt": "base\n"}, "add a base commit")
            _commit(repo, {"fixture.json": json.dumps({"note": "a" * 40}) + "\n"}, "add a fixture")
            ran += 1
            _expect(bad, SCANNER, what,
                    _run_as_the_hook_does(tree / "scripts" / SCANNER.name, repo,
                                          "--range", "HEAD~1..HEAD"), 2)
    return ran, bad


def _edit(pattern: str, replacement: str | Callable[[re.Match[str]], str]):
    def change(table: Path) -> None:
        before = table.read_text(encoding="utf-8")
        after = re.sub(pattern, replacement, before, flags=re.MULTILINE)
        if after == before:
            raise AssertionError(f"{pattern} changed nothing, so this state was not tested")
        table.write_text(after, encoding="utf-8")
    return change


def _keep_digests(wanted: Callable[[int], bool]) -> Callable[[Path], object]:
    def change(table: Path) -> None:
        lines, seen = [], 0
        for line in table.read_text(encoding="utf-8").splitlines():
            if re.match(r"[0-9a-f]{64}\t", line):
                seen += 1
                if not wanted(seen):
                    continue
            lines.append(line)
        table.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return change


def _flip(match: re.Match[str]) -> str:
    return match.group(1) + ("1" if match.group(2) == "0" else "0")


def _plain_salt(table: Path) -> None:
    _salt, nocase, cased, entries = scan.load(table)
    table.write_text(_table_text("zzzz", nocase, cased, entries), encoding="utf-8")


def _table_damage() -> dict[str, Callable[[Path], object]]:
    """Ways a word table can be damaged and still look like a word table."""
    return {
        "a salt that is not hex, under a pin made for it": _plain_salt,
        "one salt digit changed": _edit(r"^(# salt: )([0-9a-f])", _flip),
        "a salt that is not hex": _edit(r"^# salt: .*$", "# salt: zzzz"),
        "a second salt line": _edit(r"^(# salt: .*)$", r"\1\n# salt: " + "0" * 32),
        "every digest after the first removed": _keep_digests(lambda number: number == 1),
        "one digest removed": _keep_digests(lambda number: number != 18),
        "one digest digit changed": _edit(r"\A((?:#.*\n)*)([0-9a-f])", _flip),
        "the case-insensitive lengths removed": _edit(r"^# lengths-i: .*\n", ""),
        "the case-sensitive lengths removed": _edit(r"^# lengths-s: .*\n", ""),
        "the last case-insensitive length dropped": _edit(r"^(# lengths-i: .*),\d+$", r"\1"),
        "the last case-sensitive length dropped": _edit(r"^(# lengths-s: .*),\d+$", r"\1"),
        "the pin line removed": _edit(r"^# pin: .*\n", ""),
        "a pin that is another table's": _edit(r"^(# pin: )([0-9a-f])", _flip),
        "two pin lines": _edit(r"^(# pin: .*)$", r"\1\n\1"),
        "not UTF-8": lambda table: table.write_bytes(b"\xff\xfe" + table.read_bytes()),
        "a directory": lambda table: (table.unlink(), table.mkdir()),
    }


def _make_the_decoder_raise(table: Path) -> None:
    decoder = table.parent.parent / "scripts" / DECODER.name
    decoder.write_text(
        decoder.read_text(encoding="utf-8")
        + "\n\ndef views(*args, **kwargs):\n    raise RuntimeError('x')\n", encoding="utf-8")


def a_damaged_word_table_is_never_read_as_clean() -> tuple[int, list[str]]:
    """Both scanners answer 2, did not scan, for every damaged state of the committed table."""
    bad: list[str] = []
    ran = 0
    names = ("commit-msg.forbidden-words", "commit-msg.permitted-paths")
    states: dict[str, tuple[str, Callable[[Path], object], int]] = {
        "intact": (names[0], lambda table: None, 0),
        **{what: (names[0], change, 2) for what, change in _table_damage().items()},
        "permits that are not UTF-8": (
            names[1], lambda table: table.write_bytes(b"\xff\xfe" + table.read_bytes()), 2),
        "no decoder": (
            names[0], lambda table: (table.parent.parent / "scripts" / DECODER.name).unlink(), 2),
        "a decoder that raises": (names[0], _make_the_decoder_raise, 2),
    }
    with tempfile.TemporaryDirectory() as raw:
        repo = _new_repo(raw, "work")
        _commit(repo, {"base.txt": "base\n"}, "add a base commit")
        _commit(repo, {"fixture.txt": "harmless\n"}, "add a fixture")
        for number, (what, (name, change, wanted)) in enumerate(states.items()):
            tree = Path(raw) / f"tree-{number}"
            (tree / "scripts").mkdir(parents=True)
            (tree / ".githooks").mkdir()
            for script in (SCANNER, CONTENT_SCANNER, DECODER):
                shutil.copy(script, tree / "scripts")
            for table in names:
                shutil.copy(TOP / ".githooks" / table, tree / ".githooks")
            try:
                change(tree / ".githooks" / name)
            except AssertionError as exc:
                ran += 1
                bad.append(f"{what}: {exc}")
                continue
            for script, args in ((SCANNER, ("--range", "HEAD~1..HEAD")),
                                 (CONTENT_SCANNER, ("fixture.txt",))):
                ran += 1
                done = _run_as_the_hook_does(tree / "scripts" / script.name, repo, *args)
                said_clean = "clean" in done.stdout + done.stderr
                if done.returncode == wanted and said_clean == (wanted == 0):
                    print(f"ok   damage     {what} ({script.stem})")
                else:
                    bad.append(f"a word table, {what} ({script.stem}): exit {done.returncode}, "
                               f"expected {wanted}{', and it said clean' if said_clean else ''}")
    return ran, bad


def a_generated_table_is_one_both_scanners_accept() -> tuple[int, list[str]]:
    """What the generator prints loads in both scanners, and its two copies are one file."""
    bad: list[str] = []
    generators = [TOP / name for name in _tracked("*gen-forbidden-words.py")]
    with tempfile.TemporaryDirectory() as raw:
        words, table = Path(raw) / "words.txt", Path(raw) / "table"
        for what, listed in (("both kinds", f"{OTHER}\n{MARKER}\ts\n"), ("one kind", f"{OTHER}\n"),
                             ("the same word twice", f"{OTHER}\n{OTHER.upper()}\n")):
            words.write_text(listed, encoding="utf-8")
            done = subprocess.run([sys.executable, str(generators[-1]), str(words)], check=True,
                                  capture_output=True, text=True, timeout=120)
            table.write_text(done.stdout, encoding="utf-8")
            try:
                held = (scan.Sidecar(table).labels(f"the {OTHER} runtime")
                        and _content_scanner().load(table) == scan.load(table))
            except SystemExit:
                held = False
            if held:
                print(f"ok   generated  a table of {what}")
            else:
                bad.append(f"a generated table of {what} was refused or misread")
    if len({path.read_bytes() for path in generators}) == 1 and len(generators) == 2:
        print("ok   generated  the two generators are one file")
    else:
        bad.append(f"the generators differ or are not two: {generators}")
    return 4, bad


def the_command_line_reads_the_committed_table_and_cannot_be_given_another(
) -> tuple[int, list[str]]:
    """Only a Python caller can pass a table: a stand-in passes the command line, and an
    option or a second argument that names a table is refused, not read."""
    bad: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        repo = _new_repo(raw)
        _commit(repo, {"base.txt": "base\n"}, "add a base commit")
        _commit(repo, {"fixture.txt": f"see {LISTED} and {OTHER}\n"}, "add a fixture")
        reach = ("--range", "HEAD~1..HEAD")
        _expect(bad, SCANNER, "a stand-in under the temporary table",
                _run(SCANNER, repo, *reach), 1)
        _expect(bad, SCANNER, "the same stand-in under the committed table",
                _run_as_the_hook_does(SCANNER, repo, *reach), 0)
        _expect(bad, SCANNER, "a table named by an option",
                _run_as_the_hook_does(SCANNER, repo, *reach, "--words", str(WORDS)), 2)
        _expect(bad, SCANNER, "a table named by an argument",
                _run_as_the_hook_does(SCANNER, repo, *reach, str(WORDS)), 2)
        gone = subprocess.run(
            [*_command(SCANNER)[:-1], str(Path(raw) / "no-table"), *reach], cwd=repo, env=GIT_ENV,
            capture_output=True, text=True, timeout=600, check=False)
        _expect(bad, SCANNER, "a table that is not there", gone, 2)
    return 5, bad


def _tracked(*patterns: str) -> list[str]:
    done = subprocess.run(["git", "ls-files", "-z", "--", *patterns], cwd=TOP, capture_output=True,
                          check=False)
    if done.returncode != 0:
        raise SystemExit(f"git ls-files failed: {done.stderr.decode('utf-8', 'replace')}")
    return [name for name in done.stdout.decode("utf-8").split("\0") if name]


SCANNER_REFERENCE = re.compile(
    r"(?<![\w.-])((?:\.{1,2}/|[\w.-]+/)*)(" + "|".join(CLASS_NAMES) + r")\.py"
)


def _workflow_references(text: str) -> list[tuple[str, str]]:
    """Every (working directory, scanner path as written) a workflow's run text names.

    The directory is the step's own `working-directory`, else its job's, else the
    file's `defaults`. A step is read as the text between two list items that open
    a step, so a reference is judged from the directory its command runs in.
    """
    file_default = re.search(r"(?m)^defaults:\s*\n\s+run:\s*\n\s+working-directory:\s*(\S+)", text)
    found: list[tuple[str, str]] = []
    jobs = re.split(r"(?m)^  (?=[A-Za-z0-9_-]+:\s*$)", text.split("\njobs:", 1)[-1])
    for job in jobs:
        head, _, body = job.partition("steps:")
        job_default = re.search(r"working-directory:\s*(\S+)", head)
        default_match = job_default or file_default
        default = default_match.group(1) if default_match else "."
        step_start = r"(?m)^\s*- (?=(?:name|uses|run|id|if|env|with|shell|working-directory):)"
        for step in re.split(step_start, body):
            own = re.search(r"(?m)^\s*(?:- )?working-directory:\s*(\S+)", step)
            directory = own.group(1) if own else default
            for match in SCANNER_REFERENCE.finditer(step):
                found.append((directory, match.group(0)))
    return found


def no_package_holds_a_scanner_copy_and_no_workflow_runs_one() -> tuple[int, list[str]]:
    """No file under packages/ shares a root scanner's name; every workflow reference resolves."""
    bad: list[str] = []
    ran = 1
    copies = [name for name in _tracked("packages/")
              if Path(name).stem in CLASS_NAMES and name.endswith(".py")]
    if copies:
        bad.append(f"scanner copies under packages/: {copies}")
    else:
        print("ok   one-owner  no package holds a copy of a root scanner file")
    tracked = set(_tracked())
    for workflow in sorted((TOP / ".github" / "workflows").glob("*.yml")):
        for directory, written in _workflow_references(workflow.read_text(encoding="utf-8")):
            ran += 1
            target = posixpath.normpath(posixpath.join(directory, written))
            if target.startswith("packages/"):
                bad.append(f"{workflow.name} runs {written} from {directory}, which is {target}")
            elif target not in tracked:
                bad.append(
                    f"{workflow.name} names {written} from {directory}: {target} is not tracked"
                )
            else:
                print(f"ok   one-owner  {workflow.name} runs {target}")
    for name in (
        "pre-push-identity-scan.py",
        "pre-push-identity-scan-test.py",
        "forbidden-word-scan.py",
        "push-scan-range.py",
    ):
        ran += 1
        if _tracked(f"scripts/{name}") != [f"scripts/{name}"]:
            bad.append(f"the root owner scripts/{name} is not tracked")
    return ran, bad


def the_range_resolver_has_one_copy_and_a_pull_request_scans_what_it_adds_to_its_target_tip(
) -> tuple[int, list[str]]:
    """One resolver exists, and a pull request is read from its target's CURRENT tip."""
    bad: list[str] = []
    ran = 1
    holders = [name for name in _tracked("*push-scan-range.py")]
    if holders == ["scripts/push-scan-range.py"]:
        print("ok   resolver   scripts/push-scan-range.py is the only resolver")
    else:
        bad.append(f"the resolver is held by {holders}")
    ran += 1
    done = subprocess.run([sys.executable, str(RESOLVER), "--selftest"], capture_output=True,
                          text=True, cwd=TOP, check=False, timeout=300)
    if done.returncode == 0:
        print("ok   resolver   its own selftest holds")
    else:
        bad.append(f"the resolver's selftest failed: {done.stderr.strip()[-300:]}")
    with tempfile.TemporaryDirectory() as raw:
        repo = _new_repo(raw)
        old_base = _commit(repo, {"base.txt": "base\n"}, "add a base commit")
        _git_out(repo, "checkout", "-q", "-b", "feature")
        _commit(repo, {"feature.txt": "feature\n"}, "add a feature")
        _git_out(repo, "checkout", "-q", "main")
        target_tip = _commit(repo, {"later.txt": "later\n"}, "add a later commit on the target")
        _git_out(repo, "update-ref", "refs/remotes/origin/main", target_tip)
        _git_out(repo, "checkout", "-q", "-b", "merged", "feature")
        _git_out(repo, "merge", "-q", "--no-ff", "-m", "merge the target", "main")
        env = {**GIT_ENV, "PR_BASE": old_base, "PR_BASE_REF": "main", "PUSH_BEFORE": "",
               "DEFAULT_BRANCH": "main"}
        for what, extra, wanted in (
            ("a pull request is read from its target's current tip",
             {}, ["--range", f"{target_tip}..HEAD"]),
            ("a pull request whose target cannot be read is read from its base",
             {"PR_BASE_REF": "no-such-branch"}, ["--range", f"{old_base}..HEAD"]),
        ):
            ran += 1
            done = subprocess.run([sys.executable, str(RESOLVER)], cwd=repo, env={**env, **extra},
                                  capture_output=True, text=True, check=False, timeout=120)
            if done.returncode == 0 and done.stdout.split() == wanted:
                print(f"ok   resolver   {what}")
            else:
                bad.append(f"{what}: exit {done.returncode}, printed {done.stdout.split()}, "
                           f"wanted {wanted}")
    return ran, bad


def a_merge_named_like_an_import_hides_nothing() -> tuple[int, list[str]]:
    """A side history merged under an import-style subject is read and refused for a listed word."""
    bad: list[str] = []
    ran = 0
    subjects = (
        "chore(site): import example/source with its history",
        "chore(repo): import probityai/agent-evidence with its history",
        "Merge branch 'side'",
    )
    for scanner in _scanners():
        for subject in subjects:
            for what, body, wanted in (
                ("a side history carrying the word", f"see {LISTED}\n", 1),
                ("a side history carrying nothing", "a harmless line\n", 0),
            ):
                ran += 1
                with tempfile.TemporaryDirectory() as raw:
                    repo = _new_repo(raw)
                    _commit(repo, {"base.txt": "base\n"}, "add a base commit")
                    _git_out(repo, "checkout", "-q", "--orphan", "side")
                    _git_out(repo, "rm", "-rq", "--cached", ".")
                    _commit(repo, {"imported.txt": body}, "add an imported file")
                    _git_out(repo, "checkout", "-q", "-f", "-b", "importing", "main")
                    _git_out(repo, "merge", "-q", "--allow-unrelated-histories", "--no-ff", "-m",
                             subject, "side")
                    done = _run(scanner, repo, "--range", "main..HEAD")
                _expect(bad, scanner, f"{what} under {subject!r}", done, wanted)
    return ran, bad


def the_window_memo_answers_only_the_line_and_table_it_was_built_for() -> tuple[int, list[str]]:
    """Two tables in one process never share an answer; a hit prints at each place it occurs."""
    bad: list[str] = []
    ran = 0
    salt = "0123456789abcdef"
    word = "zzzzzz"
    digest = hashlib.sha256((salt + word).encode("utf-8")).hexdigest()
    with tempfile.TemporaryDirectory() as raw:
        tree = Path(raw) / "tree"
        (tree / "scripts").mkdir(parents=True)
        (tree / ".githooks").mkdir()
        shutil.copy(SCANNER, tree / "scripts" / SCANNER.name)
        shutil.copy(DECODER, tree / "scripts" / DECODER.name)
        shutil.copy(TOP / ".githooks" / "commit-msg.permitted-paths", tree / ".githooks")
        holding_table = tree / ".githooks" / "commit-msg.forbidden-words"
        holding_table.write_text(
            _table_text(salt, [], [len(word)], {digest: "a memo label"}), encoding="utf-8")
        other_table = Path(raw) / "other-table"
        other_table.write_text(
            _table_text(salt, [], [len(word)], {"0" * 64: "another label"}), encoding="utf-8")
        spec = importlib.util.spec_from_file_location("memo_tree", tree / "scripts" / SCANNER.name)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # Both tables in ONE module, so a memo kept at module or class scope, which two
        # separately loaded modules would each hold apart, is shared here and caught.
        holding = module.Sidecar()
        module.__dict__["SIDECAR"] = other_table
        other = module.Sidecar()
        module.__dict__["SIDECAR"] = holding_table
        line = f"see {word} here"
        order = (("the table that holds the word", holding, ["a memo label"]),
                 ("the table that does not", other, []),
                 ("the first table again", holding, ["a memo label"]),
                 ("the other table again", other, []),
                 ("the same word, upper case, in the cased table", holding, []))
        for what, sidecar, wanted in order:
            ran += 1
            got = sidecar.labels(line.upper() if "upper" in what else line)
            if got == wanted:
                print(f"ok   memo       {what}")
            else:
                bad.append(f"{what}: answered {got}, expected {wanted}")
        # The memo answers the sidecar words, so the two-place check uses one: the same
        # line in two files must print at both places, not once from the memo.
        repo = _new_repo(raw, "work")
        _commit(repo, {"base.txt": "base\n"}, "add a base commit")
        _commit(repo, {"one.txt": f"see {word} here\n", "two.txt": f"see {word} here\n"},
                "add two files")
        ran += 1
        done = _run_as_the_hook_does(tree / "scripts" / SCANNER.name, repo,
                                     "--range", "HEAD~1..HEAD")
        printed = [text for text in done.stdout.splitlines() if "a memo label" in text]
        if done.returncode == 1 and len(printed) == 2:
            print("ok   memo       the same line in two files is printed at both places")
        else:
            bad.append(f"the same line in two files: exit {done.returncode}, {len(printed)} hits")
    return ran, bad


# ---------------------------------------------------------------------------
# THE PRIVATE LIST IS HELD AS DIGESTS AND NOWHERE ELSE. A guard that keeps its
# list in an encoding anyone can undo publishes the list, so the guards' own
# sources are read here with nothing exempt, and the lines that carry a span the
# tree scan exempts are read the same way wherever they sit. Every other line of
# the tree is read by scripts/forbidden-word-scan.py, which needs no help here.
# ---------------------------------------------------------------------------
GUARD_FILES = (
    "scripts/_decoding.py",
    "scripts/*identity*.py",
    "scripts/forbidden-word-scan.py",
    "scripts/gen-forbidden-words.py",
    "scripts/commit-msg-*.py",
    "scripts/pre*push*",
    "scripts/scan-census*",
    ".githooks/*",
    ".github/workflows/ci.yml",
    "packages/*/.githooks/*",
    "packages/*/scripts/*gate*.py",
    "packages/*/scripts/gen-forbidden-words.py",
)
QUOTED = re.compile(r"""(["'])((?:(?!\1).)*)\1""")
HEX_PAIRS = re.compile(r"(?:[0-9a-fA-F]{2})+")


def _joined_literals(line: str) -> str:
    """The quoted literals of one source line, decoded where they are hex, run together."""
    parts = []
    for match in QUOTED.finditer(line):
        text = match.group(2)
        if HEX_PAIRS.fullmatch(text):
            text = bytes.fromhex(text).decode("latin-1")
        parts.append(text)
    return "".join(parts)


def _readings(line: str) -> list[str]:
    """`line`, its decoded views with no exemption, and each as the text a pattern spells."""
    found = [line, _joined_literals(line), *(text for _, text in scan.views(line))]
    found += [
        re.sub(r"\\(.)", r"\1", re.sub(r"\[([^\]])[^\]]*\]", r"\1", text)) for text in found
    ]
    return [*found, *(text[::-1] for text in found), *(codecs.encode(t, "rot13") for t in found)]


# Two literals with nothing between them but punctuation, spaces or line breaks can be one
# value, whether they are concatenated, listed, joined or only adjacent. A comment
# between them changes nothing.
SOURCE_FILES = tuple(f"*.{suffix}" for suffix in (
    "py", "sh", "bash", "js", "mjs", "cjs", "ts", "tsx", "go", "rs", "toml", "yml", "yaml",
    "json5", "rego", "cue", "c", "h", "java", "rb", "lua", "ps1")) + (
    "*Makefile", "*Dockerfile", ".githooks/*", "packages/*/.githooks/*")
LITERAL = re.compile(r"""(["'`])((?:\\.|(?!\1)[^\\\n])*)\1""")
GLUE_TEXT = re.compile(
    r"(?:[\s+,()\[\]{}.&;|\\%]|#[^\n]*\n|//[^\n]*\n|concat\()*(?:[rbufRBUF]{1,2})?")
INSIDE_QUOTES = re.compile(r"(?<=\w)[\"']+(?=\w)")
JOINERS = ("", "-", "_", " ", ".", "/")


def _literal_runs(text: str) -> list[list[str]]:
    """The quoted literals of a source file, grouped where nothing but glue sits between them."""
    runs: list[list[str]] = []
    end = -1
    for match in LITERAL.finditer(text):
        if runs and GLUE_TEXT.fullmatch(text, end, match.start()):
            runs[-1].append(match.group(2))
        else:
            runs.append([match.group(2)])
        end = match.end()
    return [run for run in runs if len(run) > 1]


def _seams(run: list[str], joiner: str, width: int) -> str:
    """The joined run with the middle of each long literal cut out: the tree scan reads those."""
    keep = width - 1
    return joiner.join(
        part if len(part) <= 2 * keep else f"{part[:keep]}\0{part[-keep:]}" for part in run)


def _joined_readings(text: str, width: int) -> set[str]:
    """What the literals and the quoted words of a source file spell when they are put together."""
    found = set()
    for run in _literal_runs(text):
        found |= {_seams(run, joiner, width) for joiner in JOINERS}
        whole = "".join(run)
        if any(len(part) > 3 and HEX_PAIRS.fullmatch(part) for part in run):
            found.add(_seams([bytes.fromhex(part).decode("latin-1")
                              if HEX_PAIRS.fullmatch(part) else part for part in run], "", width))
        if len(whole) <= 4096:  # base64, or hex, cut anywhere into literals
            found.update(text for _, text in scan.views(whole))
    for match in INSIDE_QUOTES.finditer(text):
        near = text[max(0, match.start() - 2 * width):match.end() + 2 * width]
        found.add(INSIDE_QUOTES.sub("", near))
    return found


def _sources_that_spell_a_name(files: dict[str, str], words: Any) -> list[str]:
    """The files whose literals, put together, hold an entry of `words`; never which entry."""
    width = max(*words.nocase, *words.cased)
    salt = words.salt.encode()
    held = []
    for name, text in files.items():
        readings = _joined_readings(text, width)
        # The joiners repeat most of each run, so a window is hashed once per file, and the
        # scanner's own reading decides only where one of them is an entry.
        windows: set[bytes] = set()
        for reading in readings:
            for haystack, lengths in ((scan._fold(reading), words.nocase), (reading, words.cased)):
                for length in lengths:
                    windows.update(scan._windows(haystack, length))
        if any(hashlib.sha256(salt + window).hexdigest() in words.table for window in windows) \
                and any(words.labels(reading) for reading in readings):
            held.append(name)
    return held


def no_source_file_spells_a_private_name_across_its_literals() -> tuple[int, list[str]]:
    """Adjacent, concatenated and joined literals are read as one value in every source file."""
    bad: list[str] = []
    a, b, c = OTHER[:4], OTHER[4:8], OTHER[8:]
    one, two, three = VARIANT_PARTS
    encoded = base64.b64encode(f"{OTHER} runtime".encode()).decode()
    planted = {
        "adjacent": f'x = "{a}" "{b}{c}"', "concatenated": f"x = '{a}' + \"{b}\" + '{c}'",
        "over lines": f'x = (\n    "{a}"\n    "{b}"\n    "{c}"\n)',
        "a joined list": f'x = "".join(["{a}", "{b}" + "{c}"])',
        "joined with a dash": f'x = "-".join(("{one}", "{two}", "{three}"))',
        "a list with its joiner elsewhere": f'PARTS = ["{one}", "{two}", "{three}"]',
        "inside one shell word": f'x={a}"{b}"{c}',
        "in three shell quotes": f"x=\"{a}\"'{b}'\"{c}\"",
        "a continued shell line": f'x="{a}"\\\n"{b}{c}"',
        "template literals": f"x = `{a}` + `{b}{c}`",
        "hex in two literals": f'x = "{a.encode().hex()}" + "{(b + c).encode().hex()}"',
        "hex cut inside a byte": f'x = "{OTHER.encode().hex()[:7]}" "{OTHER.encode().hex()[7:]}"',
        "hex beside text": f'x = fromhex("{a.encode().hex()}") + "{b}{c}"',
        "base64 in two literals": f'x = "{encoded[:9]}" + "{encoded[9:]}"',
        "a comment between": f'x = (\n    "{a}"  # one\n    "{b}{c}"\n)',
        "a line comment between": f'x = "{a}" + // one\n  "{b}{c}"',
        "a format string": f'x = "%s%s" % ("{a}", "{b}{c}")',
        "a concat call": f'x = "{a}".concat("{b}{c}")',
        "after a long literal": f'x = "{"z" * 400}{a}" "{b}{c}"',
    }
    harmless = {
        "the parts in two statements": f'x = "{a}"\ny = "{b}{c}"',
        "one part missing": f'x = "{a}" + "{c}"',
    }
    for what, text in planted.items():
        if _sources_that_spell_a_name({"x": text}, _sidecar):
            print(f"ok   literals   {what}")
        else:
            bad.append(f"a stand-in spelled across literals, {what}: not seen")
    for what, text in harmless.items():
        if _sources_that_spell_a_name({"x": text}, _sidecar):
            bad.append(f"{what}: read as a listed word")
        else:
            print(f"ok   literals   {what} is not a listed word")
    files = {}
    for name in _tracked(*SOURCE_FILES):
        if not (TOP / name).is_symlink():
            files[name] = (TOP / name).read_text(encoding="utf-8", errors="replace")
    places = _sources_that_spell_a_name(files, scan.Sidecar())
    if places or len(files) < 100:
        bad.append(f"{len(files)} source files read; a private name is spelled across the "
                   f"literals of: {', '.join(places) or 'none'}")
    else:
        print(f"ok   literals   {len(files)} source files spell no private name")
    return len(planted) + len(harmless) + 1, bad


def _private_names_in(lines: list[tuple[str, str]]) -> list[str]:
    """Where a (place, line) pair holds an entry of the production list, never which entry."""
    words = scan.Sidecar()
    return [
        place for place, line in lines if any(words.labels(reading) for reading in _readings(line))
    ]


def no_tracked_file_holds_a_private_name_in_a_form_that_decodes() -> tuple[int, list[str]]:
    """The guards' own files, and every line a declared span exempts, hold no private name."""
    bad: list[str] = []
    guards = [
        (f"{name}:{number}", line)
        for name in _tracked(*GUARD_FILES)
        for number, line in enumerate(
            (TOP / name).read_text(encoding="utf-8", errors="replace").splitlines(), start=1)
    ]
    wanted = [flag for span in scan.GUARD_SPANS for flag in ("-e", span)]
    listed = subprocess.run(["git", "grep", "-nIF", *wanted], cwd=TOP, capture_output=True,
                            check=False)
    if listed.returncode not in (0, 1):
        return 2, [f"git grep exit {listed.returncode}: the exempt lines were not read"]
    exempt = []
    for hit in listed.stdout.decode("utf-8", "replace").split("\n"):
        if hit:
            name, number, line = hit.split(":", 2)
            exempt.append((f"{name}:{number}", line))
    for what, lines in (("the guard files", guards), ("the lines an exempt span sits in", exempt)):
        places = _private_names_in(lines)
        if not lines:
            bad.append(f"{what}: nothing was read")
        elif places:
            bad.append(f"{what}: {len(places)} line(s) hold a private name: {', '.join(places)}")
        else:
            print(f"ok   private    {what} hold no private name ({len(lines)} lines read)")
    return 2, bad


# A PLAIN DIGEST OF A SHORT NAME IS THE NAME, to anyone with a lookup table. So the
# digests themselves are refused: each row below is the first 16 characters of the
# SHA-256 of the root table's salt and one plain digest (SHA-256, SHA-1 or MD5, in
# lower-case hex) of one private name in lower case.
PLAIN_DIGESTS = frozenset("""
    029891aca2ffc240 038bfca5861ed3ae 05db6d007791c484 08f1de54eb4d9bfa 0bc8774545670f49
    17d5f6d12da29f16 1822226bd110eb00 1a731bd774ab1ec2 1c1ec478838226f9 2107cdd86705994c
    21df05b9d347d58f 2575b16e921bb6d2 27c7e8f83c2f94ad 2ebb61bbb30debd5 2fc8a940acc5d0ba
    323515bb12819b92 3a401a54e7f4d2af 3ef0a37d68f6b867 416a79d4c872b5d5 41d7f6448ff2c87f
    4597722a492e1399 4602f52ee2d877a7 49356644e5d83335 4bc24cc51b8f16fa 59bc1c375fb35eda
    5a0763059e3afe84 68f59a05d8147cb3 6b4e9a5bea2af390 6b94ed29e7b6e819 72cf4f3235c18fd1
    7c9f469ab772dffd 86d34b3e3ae1577d 87d231cca8a04546 8f17767c74a045c2 932a88996a7ad808
    94492abe0fa2ed64 947f1800c6d82dc6 962b6707615591de 988bbda3243108ce a47764323e088e2a
    ad408a4275fd7d9b afda69c198eb74e9 b7099282460cac73 b81e436ddb094939 bfc511101aae6220
    c509d1aa06970fb7 c7cd016b18775ab4 cb01c49c1195f545 cbc176775a042c49 cc247de6c96da8d6
    d13216b5d8582fe0 dab77b0fa00d45c6 db3468aca7a8cee7 e20e770e6f81033e e2207b255566b9cc
    e2cbad043316a814 e44d04099c657283
""".split())
HEX_RUN = re.compile(
    rb"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})(?![0-9A-Fa-f])")
# The lengths base64 gives the bytes of those digests, and their hex, without padding.
BASE64_RUNS = tuple(
    re.compile(rb"(?<![A-Za-z0-9%s])(?:[A-Za-z0-9%s]{22}|[A-Za-z0-9%s]{27}|[A-Za-z0-9%s]{43}|"
               rb"[A-Za-z0-9%s]{54}|[A-Za-z0-9%s]{86})(?![A-Za-z0-9%s])" % ((more,) * 7))
    for more in (rb"+/", rb"_-"))


def _digest_runs(data: bytes) -> set[str]:
    """Every run in `data` with the shape of a SHA-256, SHA-1 or MD5 digest, as lower-case hex."""
    found = {run.decode("ascii").lower() for run in HEX_RUN.findall(data)}
    for pattern in BASE64_RUNS:
        for run in set(pattern.findall(data)):
            raw = base64.urlsafe_b64decode(run.translate(bytes.maketrans(b"+/", b"-_")) + b"==")
            if len(raw) in (16, 20, 32) and not HEX_RUN.fullmatch(raw):
                found.add(raw.hex())
            elif HEX_RUN.fullmatch(raw):
                found.add(raw.decode("ascii").lower())
    return found


def _plain_digests_in(data: bytes, table: frozenset[str]) -> int:
    """How many plain digests `table` knows occur in `data`."""
    salt = scan.load(scan.SIDECAR)[0]
    return sum(hashlib.sha256((salt + run).encode()).hexdigest()[:16] in table
               for run in _digest_runs(data))


def no_tracked_file_holds_an_unsalted_digest_of_a_private_name() -> tuple[int, list[str]]:
    """No tracked file holds a plain digest of a private name, in hex or in base64."""
    bad: list[str] = []
    salt = scan.load(scan.SIDECAR)[0]
    ran = 0
    for kind in ("sha256", "sha1", "md5"):
        made = hashlib.new(kind, OTHER.encode(), usedforsecurity=False)
        raw, text = made.digest(), made.hexdigest()
        table = frozenset({hashlib.sha256((salt + text).encode()).hexdigest()[:16]})
        forms = {
            "hex": text.encode(), "upper-case hex": text.upper().encode(),
            "base64": base64.b64encode(raw), "unpadded base64": base64.b64encode(raw).rstrip(b"="),
            "url-safe base64": base64.urlsafe_b64encode(raw),
            "base64 of the hex": base64.b64encode(text.encode()),
        }
        for what, form in forms.items():
            ran += 1
            if _plain_digests_in(b'x = "' + form + b'",\n', table) == 1:
                print(f"ok   digest     {kind} of a stand-in word, {what}")
            else:
                bad.append(f"{kind} of a stand-in word, {what}: not seen")
    read: dict[bytes, str] = {}
    files = _tracked()
    for name in files:
        path = TOP / name
        data = os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
        for run in _digest_runs(data):
            read.setdefault(run.encode(), name)
    held = sorted({name for run, name in read.items()
                   if hashlib.sha256(salt.encode() + run).hexdigest()[:16] in PLAIN_DIGESTS})
    ran += 1
    if held:
        bad.append(f"a plain digest of a private name is in {', '.join(held)}")
    else:
        print(f"ok   digest     {len(files)} tracked files hold no plain digest of a private name")
    return ran, bad


def _sidecar_shape(path: Path) -> tuple[dict[str, list[int]], dict[str, int]]:
    """The declared lengths per kind and the count of entries per label in one word table."""
    lengths: dict[str, list[int]] = {"i": [], "s": []}
    labels: dict[str, int] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        for kind in ("i", "s"):
            marker = f"# lengths-{kind}:"
            if line.startswith(marker):
                lengths[kind] = [int(part) for part in line[len(marker):].split(",")]
        if line and not line.startswith("#") and "\t" in line:
            label = line.partition("\t")[2].strip()
            labels[label] = labels.get(label, 0) + 1
    return lengths, labels


def the_root_sidecar_covers_every_length_and_label_a_retired_table_declared(
) -> tuple[int, list[str]]:
    """The root word table declares every length and as many entries per label as a retired one."""
    bad: list[str] = []
    ran = 0
    root_lengths, root_labels = _sidecar_shape(TOP / ".githooks" / "commit-msg.forbidden-words")
    for retired in sorted(TOP.glob("packages/*/.githooks/commit-msg.forbidden-words")):
        lengths, labels = _sidecar_shape(retired)
        for kind in ("i", "s"):
            ran += 1
            missing = sorted(set(lengths[kind]) - set(root_lengths[kind]))
            where = f"{retired.relative_to(TOP).parts[1]} lengths-{kind}"
            if missing:
                bad.append(f"{where}: the root table does not declare {missing}")
            else:
                print(f"ok   coverage   the root table declares every {where}")
        for label, count in sorted(labels.items()):
            ran += 1
            if root_labels.get(label, 0) < count:
                bad.append(f"{retired.relative_to(TOP).parts[1]}: {count} entries labelled "
                           f"{label!r}, the root table holds {root_labels.get(label, 0)}")
            else:
                print(f"ok   coverage   the root table holds {count} or more entries of {label!r}")
    if ran == 0:
        print("ok   coverage   no retired word table remains to compare")
    return ran, bad


# The shape of each committed word table. A table is digests, so a test cannot say
# which words it holds; it can say that no digest was dropped or mistyped, that no
# length lost its window and that the salt the digests were made with is still the
# one declared. The pin is the one the table states, and a changed table needs it here too.
TABLE_LENGTHS = {"i": [9, 10, 11, 16], "s": [8, 10, 12, 13, 14, 15, 22, 26]}
TABLE_LABELS = {
    "internal-only marker that belongs in the private research tree": 9,
    "name on the private list": 12,
}
ROOT_TABLE = (
    "56bef233dffe3b867a26c9fb69be5b25",
    "3681639798cc77c4eb077a9b1c2da341d03d695d553b52f68c7d453bccf00437",
)
PACKAGE_TABLE = (
    "ee361784f5cb073a63f48d6669d05804",
    "36a1eece20d764f90329095663a5477b27e1236e1b83836b1541932aa3ac6852",
)
TABLES = {
    ".githooks/commit-msg.forbidden-words": ROOT_TABLE,
    "packages/admission/.githooks/commit-msg.forbidden-words": PACKAGE_TABLE,
    "packages/vocabulary/.githooks/commit-msg.forbidden-words": PACKAGE_TABLE,
}


def every_word_table_keeps_its_salt_its_lengths_and_its_entry_count() -> tuple[int, list[str]]:
    """Each committed table declares the expected salt and lengths and has lost no entry."""
    bad: list[str] = []
    ran = 1
    tables = _tracked("*commit-msg.forbidden-words")
    if tables != sorted(TABLES):
        bad.append(f"the word tables in the tree are {tables}")
    for name, (salt, pin) in TABLES.items():
        text = (TOP / name).read_text(encoding="utf-8")
        lengths, labels = _sidecar_shape(TOP / name)
        digests = re.findall(r"(?m)^([0-9a-f]{64})\t", text)
        for what, got, wanted in (
            ("salt", re.findall(r"(?m)^# salt: (\S+)$", text), [salt]),
            ("lengths", lengths, TABLE_LENGTHS),
            ("entries per label", labels, TABLE_LABELS),
("pin", scan.table_pin(scan.load(TOP / name)[0], *lengths.values(), digests), pin),
        ):
            ran += 1
            if got == wanted:
                print(f"ok   table      {name}: {what}")
            else:
                bad.append(f"{name}: {what} {got}, expected {wanted}")
    return ran, bad


def a_scan_that_raised_answers_two_and_never_a_hit() -> tuple[int, list[str]]:
    """An exception out of the scan is exit 2 (did not scan), never the 1 that means a hit."""
    from unittest import mock

    def raising(*_args: object) -> object:
        raise RecursionError("a walk that ran out of stack")

    bad: list[str] = []
    with mock.patch.object(scan, "scan_range", raising):
        status = scan.entry(["scan", "--range", "HEAD~1..HEAD"])
    if status != 2:
        bad.append(f"a scan that raised: exit {status}, expected 2 (did not scan), never a hit")
    else:
        print("ok   raised     a scan that raised answers 2, did not scan")
    return 1, bad


def _deep_document_cases() -> tuple[int, list[str]]:
    """A document nested past the recursion limit is scanned, never a crash.

    A reader corpus commits payloads nested 2000 and 20000 deep to hold its
    readers' depth refusal. The string walk recursed once per level, so with
    the decoding layers above it on the stack such a payload raised
    RecursionError and the push was refused as if it carried a forbidden name.
    The walk is held here directly, in order, and through the real scanner:
    a deep clean payload is clean, and a forbidden URI at the bottom of a deep
    document is still found.
    """
    import _decoding

    bad: list[str] = []
    leaf: object = "bottom"
    for _ in range(50_000):
        leaf = [leaf]
    walked = list(_decoding._json_strings(
        _decoding._Members([("a", "first"), ("b", leaf), ("c", ["last"])]), "$"))
    deepest = "$.b" + "[0]" * 50_000
    if [v for _, v in walked] != ["first", "bottom", "last"] or walked[1][0] != deepest:
        bad.append("the string walk over a 50000-deep document lost a string or its order")
    else:
        print("ok   deep       the string walk reaches a 50000-deep string in document order")
    for depth in (900, 2000, 20_000):
        status = history_status("[" * depth + '"deep"' + "]" * depth)
        if status != 0:
            bad.append(f"a clean document nested {depth} deep: exit {status}, expected a clean 0")
        else:
            print(f"ok   deep       a clean document nested {depth} deep is clean")
    hidden = json.dumps({"x": [[[{"href": FORBIDDEN_URI}]]]})
    for depth in (900, 20_000):
        status = history_status("[" * depth + hidden + "]" * depth)
        if status != 1:
            bad.append(f"a forbidden URI under {depth} levels: exit {status}, expected a hit (1)")
        else:
            print(f"ok   deep       a forbidden URI under {depth} levels is found")
    def raising(*_args: object) -> object:
        raise RecursionError("a walk that ran out of stack")

    with mock.patch.object(scan, "scan_range", raising):
        status = scan.entry(["scan", "--range", "HEAD~1..HEAD"])
    if status != 2:
        bad.append(f"a scan that raised: exit {status}, expected 2 (did not scan), never a hit")
    else:
        print("ok   deep       a scan that raised answers 2, did not scan")
    return 7, bad


def _decoder_users(top: Path) -> list[str]:
    """The tracked package scripts that load the root decoder, read from the tree every run."""
    listed = subprocess.run(
        ["git", "-C", str(top), "ls-files", "-z", "--", "packages/*/scripts/*.py"],
                            capture_output=True, check=True, env=GIT_ENV).stdout.decode()
    return sorted(path for path in listed.split("\0") if path and not path.endswith("-test.py")
                  and (top / path).is_file()
                  and "_decoding.py" in (top / path).read_text(encoding="utf-8"))


# The decoder a user module resolves: a scanner shape holds it as `decoding`, a gate
# loads it on demand through `decoder()`.
DECODER_PROBE = (
    "import importlib.util, sys\n"
    "spec = importlib.util.spec_from_file_location('user', sys.argv[1])\n"
    "module = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(module)\n"
    "found = getattr(module, 'decoding', None) or module.decoder()\n"
    "print(found.__file__)\n"
)


def decoder_users_are_read_from_the_tree_so_a_deleted_copy_is_never_named() -> (
    tuple[int, list[str]]
):
    """A deleted package script is never named; a new one that loads the decoder is found."""
    bad: list[str] = []
    users = _decoder_users(TOP)
    for user in users:
        path = TOP / user
        done = subprocess.run([sys.executable, "-I", "-c", DECODER_PROBE, str(path)],
                              cwd=path.parent.parent, capture_output=True, text=True, check=False,
                              timeout=120)
        resolved = done.stdout.strip()
        if done.returncode == 0 and resolved and Path(resolved).resolve() == DECODER:
            print(f"ok   decoder    {user} decodes with scripts/_decoding.py")
        else:
            bad.append(f"{user} did not load scripts/_decoding.py: exit {done.returncode}, "
                       f"{resolved or done.stderr.strip()[-300:]}")
    raw = Path(tempfile.mkdtemp(prefix="decoder-users-"))
    try:
        repo = _new_repo(str(raw))
        loads = 'DECODER = HERE.parent.parent / "scripts" / "_decoding.py"\n'
        _commit(repo, {"packages/a/scripts/keep.py": loads, "packages/b/scripts/gone.py": loads,
                       "packages/a/scripts/plain.py": "print('no decoder')\n"}, "add users")
        subprocess.run(["git", "-C", str(repo), "rm", "-q", "packages/b/scripts/gone.py"],
                       check=True, capture_output=True, env=GIT_ENV)
        found = _decoder_users(repo)
        if found != ["packages/a/scripts/keep.py"]:
            bad.append(f"decoder users of a tree with one copy deleted: {found}")
    finally:
        shutil.rmtree(raw, ignore_errors=True)
    if not bad:
        print(
            f"ok   decoder    {len(users)} decoder user(s) read from the tree, "
            "a deleted copy unnamed"
        )
    return 1 + len(users), bad


def _one_by_one(names: list[str]) -> int:
    """Run only the named case functions; a name that is no case is exit 2, nothing ran."""
    total = 0
    failures: list[str] = []
    for name in names:
        case: Any = globals().get(name)
        if not callable(case):
            print(f"no case is named {name}; nothing ran", file=sys.stderr)
            return 2
        outcome: Any = case()
        more, bad = outcome
        total += more
        failures += bad
    for line in failures:
        print(f"FAIL {line}", file=sys.stderr)
    print(f"{total - len(failures)}/{total} cases held")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    if argv[1:]:
        return _one_by_one(argv[1:])
    total, failures = _run_cases(refused, PERMITTED, REFUSED + HISTORY_REFUSED, "")
    more, bad = _pattern_cases()
    total += more
    failures += bad
    if CONTENT_SCANNER.exists():
        more, bad = _run_cases(content_refuses, PERMITTED, REFUSED + VARIANTS_REFUSED,
                               " (content scanner)")
        total += more
        failures += bad
    else:
        print("skip content scanner: this repository does not carry one")
    for cases in (_material_cases, _nested_document_cases, _cycle_guard_cases, _encoding_cases,
                  _long_line_cases, _import_exemption_cases, _one_decoder_cases,
                  _line_break_cases,
                  encoded_identity_forms_are_each_refused_by_the_one_scanner,
                  permit_shapes_with_whitespace_and_separator_variants_stay_refused,
                  duplicate_json_keys_are_each_read_in_either_order,
                  a_permitted_name_never_blanks_a_listed_word_it_overlaps,
                  a_home_path_under_the_org_account_refuses_though_its_tail_is_permitted,
                  a_tilde_home_path_is_refused_in_a_push_and_in_the_tracked_tree,
                  a_message_holding_a_record_separator_hides_nothing_from_the_scanner,
                  deep_nesting_and_a_million_character_line_finish_within_the_bound,
                  git_failing_mid_range_exits_two_never_zero,
                  a_scan_that_raised_answers_two_and_never_a_hit,
                  _deep_document_cases,
                  decoder_users_are_read_from_the_tree_so_a_deleted_copy_is_never_named,
                  a_missing_or_malformed_sidecar_exits_two,
                  a_damaged_word_table_is_never_read_as_clean,
                  a_generated_table_is_one_both_scanners_accept,
                  the_command_line_reads_the_committed_table_and_cannot_be_given_another,
                  every_character_folds_the_way_a_case_insensitive_pattern_reads_it,
                  a_marker_entry_is_matched_as_written_by_all_three_guards,
                  no_package_holds_a_scanner_copy_and_no_workflow_runs_one,
                  the_range_resolver_has_one_copy_and_a_pull_request_scans_what_it_adds_to_its_target_tip,
                  a_merge_named_like_an_import_hides_nothing,
                  the_window_memo_answers_only_the_line_and_table_it_was_built_for,
                  the_root_sidecar_covers_every_length_and_label_a_retired_table_declared,
                  every_word_table_keeps_its_salt_its_lengths_and_its_entry_count,
                  no_tracked_file_holds_an_unsalted_digest_of_a_private_name,
                  no_source_file_spells_a_private_name_across_its_literals,
                  no_tracked_file_holds_a_private_name_in_a_form_that_decodes):
        # A case that raises is a failure of that case, and the cases after it still run.
        try:
            more, bad = cases()
        except Exception as exc:  # noqa: BLE001 - reported as a failure, never swallowed
            more, bad = 1, [f"{cases.__name__} raised {type(exc).__name__}: {exc}"]
        total += more
        failures += bad
    more, bad = census_every_package_refusal_is_a_root_refusal_or_has_a_written_reason()
    total += more
    failures += bad
    if HOOK.exists():
        control = _hook_control()
        failures += control
        if not control:
            # The hook rules on the same salted words as the content scanner,
            # so it gets the same two populations.
            more, bad = _run_cases(hook_refuses, PERMITTED, REFUSED + VARIANTS_REFUSED,
                                   " (commit-message gate)")
            total += more
            failures += bad
    else:
        print("skip commit-message gate: this repository does not carry one")
    for line in failures:
        print(f"FAIL {line}", file=sys.stderr)
    print(f"{total - len(failures)}/{total} cases held")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
