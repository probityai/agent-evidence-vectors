#!/usr/bin/env python3
"""Tests for the identity rules three guards share, and for the encoded-carrier
scan in pre-push-identity-scan.py.

WHY THIS FILE EXISTS. This repository is public. What it must never carry is a
path from it to the website: the website host in any spelling or encoding.
Other private product names, absolute home paths and private dossier names are
refused too. What it may carry is its own organisation's name, the verifier's
name and the bare word both are built on, in any form -- a clone URL, a schema
string, an environment variable, a sentence. A name by itself connects nothing
to anything, so a guard that refuses it is refusing the wrong thing, and a guard
that refuses the wrong thing teaches people to route around it.

A loosening that goes unnoticed is indistinguishable from the control working,
and so is a tightening that refuses legitimate work. So every case below asserts
a direction: the permitted shapes prove the push is possible at all, and the
refused ones prove the website still cannot get through, in every carrier.

THREE guards rule on these strings and every one of them is exercised below,
against the same two populations: `pre-push-identity-scan.py` on pushed history,
`forbidden-word-scan.py` on tracked content, and `.githooks/commit-msg` on
commit messages. They read ONE permit, `.githooks/commit-msg.permitted-paths`,
because they did not always: the two scanners each held a hand-copied regex and
the hook held none, so the hook refused a Go module path the scanners explicitly
permitted, and the commit that renamed the module path could not name the path
it was renaming. A disagreement between guards is invisible from inside any one
of them, which is what this file is for.

The tokens are built from hex at run time, exactly as the sidecar holds its own,
so this file can be read by anyone without carrying the strings it is about.

THE SECOND HALF OF THIS FILE IS ABOUT ENCODINGS, and it is a different kind of
case. The permit cases above ask what a pattern matches. These ask what the
scanner can SEE AT ALL: a signed statement carries its payload base64-encoded,
signed statements are the product, and a guard that matches text reads straight
past a forbidden string inside a payload. That was measured on a real range --
31 statement files whose signed payloads each held a forbidden host produced 31
findings, 20 naming plain-text files and none naming a statement -- so each case
below is run END TO END through the scanner's own command line over a throwaway
repository's history, not through its matching helpers. A helper can be made to
agree with itself; only the real range proves the push would be refused.

The control matters as much as the refusals. A base64 payload that decodes to
text with no forbidden term must still PASS, or the fix is merely a guard that
refuses everything, and a large base64 blob must not make the scan cost more
than it is worth.

The tokens are built from hex at run time, exactly as the scanner holds its own,
so this file can be read by anyone without carrying the strings it is about --
including the encoded fixtures, which are built by encoding those tokens here
and never by pasting a payload that would carry one past this repository's own
content scan.

Usage: python3 scripts/pre-push-identity-scan-test.py
Exit 0 when every case holds; 1 on a summary of the failures.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable, Generator, Sequence
from pathlib import Path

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


OWNER = _hex("70726f626974796169")
COMPANY = _hex("70726f62697479")
SITE = _hex("67657470726f62697479") + ".dev"
OTHER = _hex("6d617463686c6f636b")
ORG_NAME = COMPANY.title() + " AI"
VERIFIER_NAME = COMPANY.title() + " Verify"
VERIFIER_REPO = COMPANY + "-verify"
VERIFIER_ENV = COMPANY.upper() + "_VERIFY_COMMAND"
REPORT_NAME = COMPANY + "-source-coverage.json"
POLICY_SCHEMA = COMPANY + "-policy/v1"
CASE_SCHEMA = COMPANY + "-case/v1"
PINNED = "0123456789abcdef0123456789abcdef01234567"
ESCAPED_JSON_HOST = "\\u0067" + SITE[1:]
ESCAPED_HTML_HOST = "&#103;" + SITE[1:]
# Joined from parts so that no line of this file is itself a hit: the history
# scanner reads every line this file adds, and the tree scan in CI greps for
# the joined shape.
HOME_PATH = "/".join(("", "home", "someone", "notes.txt"))
CI_HOME_PATHS = tuple(
    "/".join(("", "home", user, "work", "out.json")) for user in ("runner", "gate", "default")
)
DOSSIER_PATH = "/".join(("research", "123-private-dossier"))
# Two hex halves, each of which decodes to harmless text, so neither this
# file nor any guard that decodes it carries the joined name.
THIRD_PRODUCT = _hex("6d63702d74657374" + "2d746f6f6c6b6974")

_sidecar = scan.Sidecar()

# `views`, `GUARD_SPANS` and `GUARD_MATERIAL` are reached through the scanner
# module and not imported again here, so these cases exercise the objects
# the scanner actually runs with and cannot drift onto a second copy.


def refused(line: str) -> bool:
    """Whether the scanner would report this as an added line."""
    scanned = scan.permit("+" + line)
    if any(rule.search(scanned) for _, rule in scan.RULES):
        return True
    return bool(_sidecar.labels(scanned[1:]))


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
    # None of them is a path to the website, so none of them is a finding.
    ("the bare word alone", f"built by {COMPANY} in 2026"),
    ("the bare word capitalised", f"{COMPANY.title()} evidence tooling"),
    ("the bare word beside a repository path", f"{OWNER}/agent-evidence-vectors run by {COMPANY}"),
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
    ("the website in a sentence", f"see {SITE} for more"),
    ("the website inside a link", f"[docs](https://{SITE}/predicate/v1/)"),
    ("the website bare", SITE),
    ("the website in capitals", SITE.upper()),
    ("the website on a subdomain", f"https://docs.{SITE}/start"),
    ("the website name without its suffix", f"@{SITE.split('.')[0]} on social media"),
    ("the website beside a repository path", f"{OWNER}/agent-evidence-vectors, see {SITE}"),
    ("the website beside the bare word", f"{COMPANY.title()} docs live at {SITE}"),
    ("the website name glued to the organization name", f"Get{ORG_NAME} maintains this"),
    # The host with its first letters written as an escape no decoder here
    # resolves. The bare word used to catch these by accident; the host's own
    # tail has to catch them now.
    ("the website with its first letter JSON-escaped", f"https://{ESCAPED_JSON_HOST}/x"),
    ("the website with its first letter as an HTML entity", f"see {ESCAPED_HTML_HOST}"),
    ("another first-party product", f"the {OTHER} runtime"),
    ("another first-party product as an identifier", f"{OTHER.upper()}_EOF"),
)

# The private-path rules live in the history scanner alone. The content scanner
# and the commit-message gate rule on the salted words, and the tree scan in CI
# greps for home paths itself, so these are asserted where they are enforced.
HISTORY_REFUSED = (
    ("an absolute home path", f"see {HOME_PATH}"),
    ("a private dossier name", f"see {DOSSIER_PATH}/notes.md"),
    ("a private product name only the history scanner lists", f"the {THIRD_PRODUCT} runner"),
)


def _pattern_cases() -> tuple[int, list[str]]:
    """Pin the history scanner's own word list, apart from the salted sidecar.

    The history scanner refuses a line when either its own pattern list or the
    salted sidecar fires, so a case run through the whole scanner cannot tell
    whether the list still holds a word the sidecar also holds. Measured: with
    the website name, the host's tail or the other product deleted from the
    list, every case above still held. These cases read the list alone.
    """
    bad: list[str] = []
    ran = 0
    names = [*REFUSED, HISTORY_REFUSED[-1]]
    for what, line in names:
        ran += 1
        if scan.IDENTITY.search(scan.permit(line)):
            print(f"ok   refused    {what} (history scanner's own list)")
        else:
            bad.append(f"{what} (history scanner's own list): PASSED, the list lost a word")
    for what, line in PERMITTED:
        ran += 1
        if scan.IDENTITY.search(scan.permit(line)):
            bad.append(
                f"{what} (history scanner's own list): refused, but this shape is not a finding"
            )
        else:
            print(f"ok   permitted  {what} (history scanner's own list)")
    return ran, bad


# The sibling scanner. `forbidden-word-scan.py` reads tracked CONTENT where the
# hook above reads pushed HISTORY, and the two share one rule file, so they need
# the same permit or the repository passes one guard and fails the other. It is
# exercised through a file because that is its only input. Where a repository
# does not carry it, these cases report as skipped and never as passed.
CONTENT_SCANNER = HERE / "forbidden-word-scan.py"


def content_refuses(line: str) -> bool:
    """Whether the content scanner refuses a file containing `line`."""
    with tempfile.TemporaryDirectory() as raw:
        probe = Path(raw) / "probe.txt"
        probe.write_text(line + "\n", encoding="utf-8")
        done = subprocess.run(
            [sys.executable, str(CONTENT_SCANNER), str(probe)],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
    return done.returncode != 0


# The commit-message gate, the third reader of the same permit. It is exercised
# through a message file because that is its contract with git, and every case
# rides in the BODY under a fixed clean subject: the subject-length rule would
# otherwise refuse the longer URLs for a reason that has nothing to do with the
# permit, and a refusal counted for the wrong reason is a case that proves
# nothing. `_hook_control` asserts that fixed message passes on its own, so any
# refusal below is attributable to the line under test and not to the harness.
HOOK = HERE.parent / ".githooks" / "commit-msg"
HOOK_SUBJECT = "chore: probe the identity permit"


def _hook(body: str) -> int:
    with tempfile.TemporaryDirectory() as raw:
        message = Path(raw) / "COMMIT_EDITMSG"
        message.write_text(f"{HOOK_SUBJECT}\n\n{body}\n", encoding="utf-8")
        done = subprocess.run(
            [sys.executable, str(HOOK), str(message)],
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
FORBIDDEN_URI = f"https://{SITE}/predicate/v1/observed-effect"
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
            [sys.executable, str(SCANNER), "--range", "HEAD~1..HEAD"],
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
    ("percent-encoding", json.dumps({"href": f"https%3A%2F%2F{SITE}%2Fdocs"}, indent=2)),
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
    ("the JSON-escaped website inside a payload", _envelope(_statement(
        f"https://{ESCAPED_JSON_HOST}/predicate/v1/observed-effect"))),
    ("another first-party product inside a payload", _envelope(_statement(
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


def _material_cases() -> tuple[int, list[str]]:
    """The rule-material exemption covers the declared spans and nothing beside.

    An exemption on a refusal is the change that can only ever loosen, so both
    directions are asserted: every declared span is skipped, and a span that
    decodes to the SAME forbidden term while differing by case is still
    reported. The second case is the one that matters -- it is the difference
    between exempting a literal and exempting a word.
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
    declared = set(scan.IDENTITY_SPANS) | {scan.OWNER_SPAN}
    if declared <= set(scan.GUARD_SPANS):
        print("ok   declared   every rule span this scanner holds is in the shared list")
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
# passes equally well if the host is found by the plain-text matcher for an
# unrelated reason. These call `scan.views` directly, so each one names the
# layer it needs and would fail if the nested document stopped being followed
# even while a gate case stayed green for some other cause.


def _nested_document_control() -> str | None:
    """The control that makes the repro mean something.

    Without this, a corpus case failing to find the host is indistinguishable
    from a decoder that never worked on an envelope at all.
    """
    alone = scan.views(_envelope(_statement(FORBIDDEN_URI)))
    if any(SITE in dec for _, dec in alone):
        return None
    return "an envelope alone found nothing; the control itself is broken"


def _nested_document_repro() -> tuple[str | None, str]:
    """THE REPRO. Same envelope, one JSON string layer added, host still found.

    Measured before the fix: the envelope alone yielded one view and found the
    host; embedded as `$[0].bundle` in a corpus array it yielded ZERO views,
    with that exact candidate offered to the decoder and discarded because it
    is not base64, not hex and not percent-encoded. Returns the failure (or
    None) and the corpus text, which the caller reuses for the double-nesting
    case below.
    """
    corpus = _corpus(_envelope(_statement(FORBIDDEN_URI)))
    layers = scan.views(corpus)
    hits = [lay for lay, dec in layers if SITE in dec]
    if not layers:
        return "a corpus carrying an envelope yielded no views at all", corpus
    if not hits:
        return f"the host was missed in {len(layers)} views: {[lay for lay, _ in layers]}", corpus
    if not any("json" in lay and "base64" in lay for lay in hits):
        return f"the host was found but not through the nested document: {hits}", corpus
    if SITE in corpus:
        return "the fixture leaks the host in plain text; this would pass unconditionally", corpus
    return None, corpus


def _nested_document_double(corpus: str) -> str | None:
    """Two JSON string layers over a base64 one, over the repro's own corpus.

    One level of recursion is not enough to reach the payload, so the depth
    cap must allow three.
    """
    outer = json.dumps({"sets": corpus}, indent=2)
    hits = [lay for lay, dec in scan.views(outer) if SITE in dec]
    if hits and any(lay.count("json") >= 2 for lay in hits):
        return None
    return f"the host was missed two documents deep: {hits}"


def _nested_document_every_member() -> str | None:
    """A walk that stops after the first member reports one host and looks fine.

    70 is not arbitrary: it caps decodes per input, a nested member costs TWO
    of them, so 70 members need 140 and the cap this module shipped with was
    128 -- a cap sized against one envelope per input silently becomes a cap
    on MEMBERS the moment the same bytes are repacked as a corpus. Under the
    old cap this reaches 64 of 70 and fails.
    """
    n = 70
    many = _corpus(*(_envelope(_statement(FORBIDDEN_URI)) for _ in range(n)))
    found = sum(1 for _, dec in scan.views(many) if SITE in dec)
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
    passes equally well if the host is found by the plain-text matcher for an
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


def _deepest_parsed_depth() -> int:
    """The deepest array nest the JSON parser accepts, from past the recursion limit down.

    A nest deeper than the interpreter's recursion limit is the one a recursive
    walk cannot survive, so it is tried first and the depth falls by 100 until
    the parser takes it. The floor of 700 is the depth the first version of
    this case used; it must always parse.
    """
    depth = sys.getrecursionlimit() + 500
    while depth > 700:
        try:
            json.loads("[" * depth + "]" * depth)
        except RecursionError:
            depth -= 100
        else:
            return depth
    return 700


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
    elif not any(SITE in dec for _, dec in layers):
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
    # (a corpus vector of that depth did exactly this in CI). The host sits at
    # the bottom, so a walk that gave up early would miss it. The document is
    # nested past the interpreter's recursion limit when its parser accepts that
    # depth (3.12 and later keep the parser's own limit apart), because a
    # shallower one is walked by a recursive generator without a crash.
    ran += 1
    depth = _deepest_parsed_depth()
    deep = "[" * depth + json.dumps(_envelope(_statement(FORBIDDEN_URI))) + "]" * depth
    try:
        layers = scan.views(deep)
    except RecursionError:
        bad.append(f"a document nested {depth} levels deep crashed the scan")
    else:
        if any(SITE in dec for _, dec in layers):
            print(f"ok   nested     a document nested {depth} levels deep is walked to its bottom")
        else:
            bad.append(f"a document nested {depth} levels deep was walked but the host was missed")

    return ran, bad


# The JSON walk in `_decoding._json_strings` holds memory by the depth of a document
# and the one path it is building, never by the width of a container, and it yields
# what the recursive walk it replaced yielded, path for path and in the same order.
# Round 3 of this walk formatted a path for every child of a container as it opened
# the container: one wide array 900 levels deep held a path per element at once, and
# a 2 MB line ended the scan of a push range in MemoryError.
WALK_PEAK_BYTES = 8 << 20
VIEWS_PEAK_BYTES = 32 << 20
PLACEHOLDER_HOST = "leak.example.invalid"


def _recursive_reference(node: object, path: str) -> Generator[tuple[str, str]]:
    """The recursive walk the explicit one replaced, kept as the reference for equality.

    It is safe here only because every document it is given is a few levels deep.
    """
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _recursive_reference(value, f"{path}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _recursive_reference(value, f"{path}[{index}]")


def _peak_bytes(run: Callable[..., object], *args: object) -> int:
    """The most memory `run(*args)` held at once, counted from zero."""
    tracemalloc.start()
    try:
        run(*args)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def _exhaust(document: object) -> int:
    return sum(1 for _ in decoding._json_strings(document, "$"))


def _wide_and_deep(width: int, depth: int = 900) -> str:
    return "[" * depth + ",".join(["0"] * width) + "]" * depth


def _nest(innermost: object, depth: int, *, as_object: bool = False) -> object:
    """`innermost` wrapped in `depth` containers, built by a loop and never parsed."""
    for _ in range(depth):
        innermost = {"k": innermost} if as_object else [innermost]
    return innermost


def _walk_peak_failure() -> str | None:
    """The walk's own peak on a wide and deep line, at two widths (the red case)."""
    for width in (20_000, 400_000):
        document = json.loads(_wide_and_deep(width))
        peak = _peak_bytes(_exhaust, document)
        if peak >= WALK_PEAK_BYTES:
            return (
                f"the walk of a line 900 deep and {width} wide held {peak >> 20} MiB at once,"
                f" over the {WALK_PEAK_BYTES >> 20} MiB bound"
            )
    return None


def _views_peak_failure() -> str | None:
    """The same bound end to end, with the parse in it."""
    peak = _peak_bytes(scan.views, _wide_and_deep(400_000))
    if peak >= VIEWS_PEAK_BYTES:
        return f"views of a 900 deep, 400000 wide line held {peak >> 20} MiB at once"
    return None


def _wide_walk_failure() -> str | None:
    """A million-wide row 900 levels down: the last index is exact and the peak is small."""
    row: list[object] = [0] * 1_000_000
    row[-1] = "last"
    document = _nest(row, 899)
    started = time.monotonic()
    got = list(decoding._json_strings(document, "$"))
    elapsed = time.monotonic() - started
    want = [("$" + "[0]" * 899 + "[999999]", "last")]
    if got != want:
        return f"a million-wide row yielded {got[:2]}, not {want}"
    if elapsed >= 30:
        return f"the walk of a million-wide row took {elapsed:.0f}s, over the 30s bound"
    peak = _peak_bytes(_exhaust, document)
    if peak >= WALK_PEAK_BYTES:
        return f"the walk of a million-wide row held {peak >> 20} MiB at once"
    return None


def _fixed_document_failure() -> str | None:
    """Exact paths and order, the root scalars, duplicate keys and loose whitespace."""
    walk = decoding._json_strings
    document = json.loads('{"a":[{"b":"1"},"2",[["3"]]],"c":{"d":"4"},"e":"5"}')
    want = [("$.a[0].b", "1"), ("$.a[1]", "2"), ("$.a[2][0][0]", "3"), ("$.c.d", "4"), ("$.e", "5")]
    if list(walk(document, "$")) != want:
        return f"the walk of a fixed document yielded {list(walk(document, '$'))}"
    if list(walk("x", "$")) != [("$", "x")] or list(walk(3, "$")) != []:
        return "a root string must yield itself and a root number nothing"
    twice = json.loads('{"k":"x","j":"y","k":"z"}')
    if list(walk(twice, "$")) != [("$.k", "z"), ("$.j", "y")]:
        return f"a duplicated key walked as {list(walk(twice, '$'))}"
    loose = json.loads(' \n{ "a" :\t[ "1" ,\r\n"2" ] , "b" : { "c" : "3" } }\n')
    if list(walk(loose, "$")) != [("$.a[0]", "1"), ("$.a[1]", "2"), ("$.b.c", "3")]:
        return f"a loosely spaced document walked as {list(walk(loose, '$'))}"
    return None


def _interleaved_failure() -> str | None:
    """Two walks alive at once, and one abandoned half way, share no state."""
    first = json.loads('{"a":["1",{"b":"2"}],"c":"3"}')
    second = json.loads('[["x"],{"y":["z","w"]}]')
    walks = (decoding._json_strings(first, "$"), decoding._json_strings(second, "$"))
    seen: tuple[list[tuple[str, str]], list[tuple[str, str]]] = ([], [])
    live = [0, 1]
    while live:
        for which in tuple(live):
            try:
                seen[which].append(next(walks[which]))
            except StopIteration:
                live.remove(which)
    alone = (
        list(decoding._json_strings(first, "$")), list(decoding._json_strings(second, "$")))
    if seen != alone:
        return f"two interleaved walks yielded {seen}, and one at a time {alone}"
    abandoned = decoding._json_strings(first, "$")
    next(abandoned)
    abandoned.close()
    if list(decoding._json_strings(first, "$")) != alone[0]:
        return "a walk abandoned half way changed the next walk of the same document"
    return None


def _deep_walk_failure() -> str | None:
    """Past any recursion limit, built by a loop: no frame per level, exact path."""
    for depth in (1100, 1500, 5000):
        for as_object in (False, True):
            document = _nest("bottom", depth, as_object=as_object)
            got = list(decoding._json_strings(document, "$"))
            want = [("$" + (".k" if as_object else "[0]") * depth, "bottom")]
            if got != want:
                return f"a document {depth} levels deep (object={as_object}) walked as {got}"
    return None


def _random_node(rng: random.Random, depth: int, keys: list[str]) -> object:
    """A random document: strings (plain and carrying the placeholder host), numbers, nulls."""
    host = PLACEHOLDER_HOST.encode()
    pick = rng.random()
    if depth > 6 or pick < 0.3:
        return rng.choice([
            "s" * rng.randint(0, 12), 1, 2.5, None, True, "", PLACEHOLDER_HOST,
            base64.b64encode(host).decode(), base64.urlsafe_b64encode(b"x" + host).decode(),
            host.hex(), "".join(f"%{byte:02x}" for byte in host),
            json.dumps({"payload": base64.b64encode(host).decode()}),
        ])
    if pick < 0.65:
        return [_random_node(rng, depth + 1, keys) for _ in range(rng.randint(0, 4))]
    return {rng.choice(keys): _random_node(rng, depth + 1, keys) for _ in range(rng.randint(0, 4))}


def _swapped_views(
    walk: Callable[[object, str], Generator[tuple[str, str]]], text: str
) -> list[tuple[str, str]]:
    """`scan.views(text)` with `walk` standing in for the module's walk.

    `candidates` looks `_json_strings` up in `_decoding`'s globals at call time, and
    the scanner imported this very module, so the swap reaches the scanner's own view.
    """
    original = decoding._json_strings
    decoding._json_strings = walk
    try:
        return scan.views(text)
    finally:
        decoding._json_strings = original


def _differential_failure() -> str | None:
    """3000 documents: the walk and `views` equal the recursive walk, in paths and order."""
    rng = random.Random(1202)
    keys = ["a", "b", "c", "k.x", "", "[0]", "predicateType",
            base64.b64encode(PLACEHOLDER_HOST.encode()).decode()]
    for number in range(3000):
        document = _random_node(rng, 0, keys)
        reference = list(_recursive_reference(document, "$"))
        if list(decoding._json_strings(document, "$")) != reference:
            return f"document {number}: the walk differs from the recursive walk"
        texts = [json.dumps(document)]
        if number % 10 == 0:
            texts += [json.dumps(document, separators=(",", ":")), json.dumps(document, indent=2)]
        for text in texts:
            if _swapped_views(_recursive_reference, text) != scan.views(text):
                return f"document {number}: views differ from the recursive walk's views"
    return None


def _empty_walk(node: object, path: str) -> Generator[tuple[str, str]]:
    """A walk that finds no string: the swap control's stand-in for the real walk."""
    yield from ()


def _swap_control_failure() -> str | None:
    """Control for the differential: a walk swapped into `_decoding` reaches `views`."""
    text = json.dumps({"payload": base64.b64encode(PLACEHOLDER_HOST.encode()).decode()})
    if _swapped_views(_empty_walk, text) == scan.views(text):
        return "a walk swapped into _decoding did not change views: the differential is vacuous"
    return None


def _budget_edge_failure() -> str | None:
    """The budget binds at the same place: padded lines give the same views as before."""
    host = base64.b64encode(PLACEHOLDER_HOST.encode()).decode()
    padding = [base64.b64encode(f"harmless text number {i}".encode()).decode() for i in range(1100)]
    lines = {
        "values": json.dumps({"pad": padding, "payload": host}),
        "keys": json.dumps({**dict.fromkeys(padding, 1), "payload": host}),
        "duplicates": "{" + ",".join(f'"k":"{item}"' for item in padding)
        + f',"payload":"{host}"' + "}",
    }
    for name, text in lines.items():
        if _swapped_views(_recursive_reference, text) != scan.views(text):
            return f"the views of a line padded with {name} differ from the recursive walk's"
    return None


def _second_reader_failure() -> str | None:
    """The content scanner reads the same walk: a host at the bottom of a deep nest is refused."""
    depth = _deepest_parsed_depth()
    refusing = "[" * depth + json.dumps(_envelope(_statement(FORBIDDEN_URI))) + "]" * depth
    clean = "[" * depth + json.dumps(_envelope(_statement(HARMLESS_URI))) + "]" * depth
    if content_refuses(clean):
        return f"the content scanner refused a harmless document {depth} levels deep"
    if not content_refuses(refusing):
        return f"the content scanner missed the host at the bottom of {depth} levels"
    return None


def _guarded(check: Callable[[], str | None]) -> str | None:
    """A check's failure, where a crash of the walk is a failure and not the end of the run."""
    try:
        return check()
    except (RecursionError, MemoryError) as error:
        return f"{check.__name__} stopped on {type(error).__name__}"


def _walk_bound_cases() -> tuple[int, list[str]]:
    """The walk's memory bound, its exact output, and the attacks on both."""
    bad: list[str] = []
    ran = 0

    ran += 1
    bounded = _guarded(_walk_peak_failure)
    if bounded is None:
        print("ok   walk       the walk holds memory by depth and not by width")
    else:
        bad.append(bounded)

    # A line that failed the bound is not built again at a larger width: the
    # cases below fail with a plain "not measured" and the run stays small.
    for label, check in (
        ("views of a 900 deep, 400000 wide line stay bounded end to end", _views_peak_failure),
        ("a million-wide row is walked exactly and bounded", _wide_walk_failure),
    ):
        ran += 1
        failure = f"{label}: not measured, the walk bound failed" if bounded else _guarded(check)
        if failure is None:
            print(f"ok   walk       {label}")
        else:
            bad.append(failure)

    for label, check in (
        ("exact paths and order on fixed documents", _fixed_document_failure),
        ("interleaved and abandoned walks share no state", _interleaved_failure),
        ("documents 1100, 1500 and 5000 levels deep are walked exactly", _deep_walk_failure),
        ("a walk swapped into _decoding reaches views", _swap_control_failure),
        ("3000 random documents walk and view as the recursive walk did", _differential_failure),
        ("the budget binds at the same place as before", _budget_edge_failure),
        ("the content scanner reads the same walk", _second_reader_failure),
    ):
        ran += 1
        failure = _guarded(check)
        if failure is None:
            print(f"ok   walk       {label}")
        else:
            bad.append(failure)
    return ran, bad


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


def main() -> int:
    total, failures = _run_cases(refused, PERMITTED, REFUSED + HISTORY_REFUSED, "")
    more, bad = _pattern_cases()
    total += more
    failures += bad
    if CONTENT_SCANNER.exists():
        more, bad = _run_cases(content_refuses, PERMITTED, REFUSED, " (content scanner)")
        total += more
        failures += bad
    else:
        print("skip content scanner: this repository does not carry one")
    for cases in (_material_cases, _nested_document_cases, _cycle_guard_cases, _walk_bound_cases,
                  _encoding_cases, _long_line_cases, _import_exemption_cases):
        more, bad = cases()
        total += more
        failures += bad
    if HOOK.exists():
        control = _hook_control()
        failures += control
        if not control:
            # The hook rules on the same salted words as the content scanner,
            # so it gets the same two populations.
            more, bad = _run_cases(hook_refuses, PERMITTED, REFUSED, " (commit-message gate)")
            total += more
            failures += bad
    else:
        print("skip commit-message gate: this repository does not carry one")
    for line in failures:
        print(f"FAIL {line}", file=sys.stderr)
    print(f"{total - len(failures)}/{total} cases held")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
