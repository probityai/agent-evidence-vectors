#!/usr/bin/env python3
"""Refuse a push whose HISTORY carries a private path or a name on the private list.

The tree scans beside this one (`forbidden-word-scan.py`, the tool-state and
home-path steps in CI) read the tree at one revision. A string that one commit
adds and a later commit removes is invisible to every one of them, and that is
exactly how four commits carrying a home directory and two private names reached
a public repository in 2026-09: the tip was clean, the history was not. This scans
EVERY commit in the range being pushed, added lines and commit messages both.

Invocation, as a pre-push hook (git writes one line per ref on stdin):

    <local ref> <local sha> <remote ref> <remote sha>

or by hand / from CI:

    scripts/pre-push-identity-scan.py --range <old>..<new>
    scripts/pre-push-identity-scan.py --recent 50      # the last 50 commits of HEAD

Exit codes are three-valued on purpose, because "found nothing" and "could not
look" must never print the same way:

    0  scanned, nothing found (the scanned-commit count is printed)
    1  scanned, at least one hit (commit, file and line are printed)
    2  did not scan -- malformed stdin, a remote sha this clone does not hold,
       a missing rule sidecar, or git failing

What is matched, and where each rule comes from:

  * THE PRIVATE LIST -- every name in the salted-digest sidecar
    `.githooks/commit-msg.forbidden-words`, in any letter case and glued inside
    a longer identifier. The list is held as digests and nowhere else: this file
    is public, and a scanner that carries what it forbids in an encoding anyone
    can undo publishes it. The organisation's own name and the bare word it is
    built on are not on the list. The sidecar is loaded exactly as
    `scripts/forbidden-word-scan.py` loads it (that function is copied here
    verbatim, never imported, so this hook has no import path to break when it
    runs from a detached worktree).
  * ABSOLUTE_HOME -- an absolute home directory on either desktop OS.
  * TILDE_HOME -- the same directory written with a tilde, in front of a folder
    that holds a person's own work.
  * DOSSIER -- the private research tree's numbered dossier directories.
  * EVERY DECODED VIEW of an added line or a commit message, not only its text.
    Signed statements are the product and a signed statement carries its payload
    base64-encoded, so a forbidden string inside a payload used to sit in a file
    we publish while every rule above read past it. Measured, not argued: a range
    carrying 31 statement files whose signed payloads each held a listed name
    produced 31 findings, 20 naming plain-text files and NONE naming anything
    under `statements/`; the push was refused only because a plain-text copy
    happened to sit in the generator beside the encoded ones. `_decoding.views`
    decodes base64 (both alphabets, padded or not), hex and percent-encoding,
    follows nesting, and every rule above is applied to what comes back. A
    finding names the layers crossed and the JSON key path, so a reader learns
    where the string sits, and not only which file held it.

Nothing matched is ever echoed. Printing it would reproduce the string into a
CI log or terminal scrollback, committing in the failure report the leak the
rule exists to prevent.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import secrets
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

# A sibling module in this directory, resolved from this file and never from
# the caller's path, so the hook still imports it when git runs it from a
# detached worktree. The same insert-then-import is how scripts/forcing-gate.py
# reaches scripts/_lockfile.py. The sidecar loader below is still copied rather
# than imported, for the reason its own comment gives.
sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    from _decoding import GUARD_MATERIAL, GUARD_SPANS, views  # noqa: E402
except ImportError as exc:
    # An import failure ends a Python process with status 1, which this scanner
    # uses for "found a hit". A scanner that cannot load its decoder has looked
    # at nothing, so it says so with the status that means exactly that.
    print(f"identity-scan: the decoder next to this file did not load: {exc}", file=sys.stderr)
    raise SystemExit(2) from exc

HOOK_DIR = Path(__file__).resolve().parent.parent / ".githooks"
SIDECAR = HOOK_DIR / "commit-msg.forbidden-words"
ZERO_SHA = re.compile(r"^0+$")


# The home directories of a hosted CI runner, a gate box and a sandbox default user name
# no person (the same three `scripts/record_paths.py` exempts), so a recorded run that
# prints one is not a leak.
_CI_HOMES = r"(?!(?:runner|gate|default)/)"
ABSOLUTE_HOME = re.compile(rf"^\+.*(/home/{_CI_HOMES}[a-z]+/|/Users/[A-Za-z]+/)")
DOSSIER = re.compile(r"research/[0-9]{3}-[a-z0-9-]+")

# The same directory written with a tilde, in front of a folder that holds a person's
# own work. The `no_internal_drafts` job of ci.yml holds the tracked tree to it.
TILDE_HOME = re.compile(r"~/(?:Documents|\.claude)/")

RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("absolute home directory", ABSOLUTE_HOME),
    ("path under a home directory", TILDE_HOME),
    ("private dossier name", DOSSIER),
)

# The same rules over text that carries no diff marker: a commit message,
# and the decoded view of an added line. `ABSOLUTE_HOME` is anchored to the `+`
# of a diff line, so it is restated here unanchored, not reused, and the
# order matches the one the message scan has always printed in.
HOME_ANYWHERE = re.compile(rf"(/home/{_CI_HOMES}[a-z]+/|/Users/[A-Za-z]+/)")
BARE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private dossier name", DOSSIER),
    ("absolute home directory", HOME_ANYWHERE),
    ("path under a home directory", TILDE_HOME),
)


# The organisation that owns these repositories is named in their own URLs, and a
# URL cannot avoid naming its owner. The span is held hex-encoded because this
# file is itself scanned by the guards it belongs to, and it is kept here rather
# than only in the sidecar because the declared-spans self-check below must know
# that this name is ruled on deliberately rather than by omission.
OWNER_SPAN = "70726f626974796169"

# The permit that lets this repository name its own URLs is held in ONE place,
# `.githooks/commit-msg.permitted-paths`, and read by the three guards that rule
# on the same strings: this scanner (pushed history), scripts/forbidden-word-scan.py
# (tracked content) and .githooks/commit-msg (commit messages). Until 2026-09 the
# two scanners each held a hand-copied regex and the hook held none, so the hook
# refused a Go module path the scanners explicitly permitted and a module-path
# rename could not describe itself. A permit is the one rule shape that can only
# ever loosen, so it gets one definition, and the loader below is small enough
# that copying IT costs nothing while copying the PATTERN cost a day.
#
# An absent or malformed sidecar is exit 2, never a silent run without the
# permit: "the rule surface failed to load" and "the rule surface says no" must
# not print the same way. The sidecar carries its own format and argument.
PERMIT_SIDECAR = HOOK_DIR / "commit-msg.permitted-paths"


def load_permits() -> list[re.Pattern[str]]:
    """Compile every permit in the sidecar, or refuse to run."""
    if not PERMIT_SIDECAR.is_file():
        print(f"identity-scan: no permit sidecar at {PERMIT_SIDECAR}", file=sys.stderr)
        raise SystemExit(2)
    try:
        text = PERMIT_SIDECAR.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"{PERMIT_SIDECAR}: cannot be read, nothing was scanned: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    permits: list[re.Pattern[str]] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        fields = raw.split("\t")
        if len(fields) != 2:
            print(
                f"{PERMIT_SIDECAR}:{number}: expected '<hex><TAB><regex>'",
                file=sys.stderr,
            )
            raise SystemExit(2)
        encoded, expression = fields[0].strip(), fields[1].strip()
        if not re.fullmatch(r"(?:[0-9a-f]{2})+", encoded) or not expression:
            print(
                f"{PERMIT_SIDECAR}:{number}: first field must be lowercase hex pairs "
                "and the pattern must not be empty",
                file=sys.stderr,
            )
            raise SystemExit(2)
        try:
            permits.append(
                re.compile(
                    bytes.fromhex(encoded).decode("ascii") + expression, re.IGNORECASE
                )
            )
        except (UnicodeDecodeError, re.error) as exc:
            print(f"{PERMIT_SIDECAR}:{number}: unusable permit: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
    if not permits:
        print(f"{PERMIT_SIDECAR}: carries no permit", file=sys.stderr)
        raise SystemExit(2)
    return permits


PERMITS = load_permits()

# The span above is the hex form of a PUBLIC name. `_decoding.material` explains
# why such a span is exempt as a literal and never by path, and
# `_decoding.GUARD_SPANS` holds the one list of them. This check keeps that list
# honest: a span used here and not declared there stops the guard.
UNDECLARED = {OWNER_SPAN} - set(GUARD_SPANS)
if UNDECLARED:
    print(
        f"identity-scan: {len(UNDECLARED)} rule span(s) are not declared in "
        "_decoding.GUARD_SPANS; add them there so every guard exempts them alike",
        file=sys.stderr,
    )
    raise SystemExit(2)


# HOW A PERMIT APPLIES. The rules read the text as written, and a permit drops a
# hit only when ONE permitted span covers all of it. The permits used to blank
# their spans before the rules ran, and blanking changes what the text beside a
# span says: a hit that a span covered only in part was no longer found, and a home
# directory under the organisation's account lost the name the home rule needs. A
# permit names text that is not a finding; it never decides anything about the text
# next to it.
def permitted_spans(text: str) -> list[tuple[int, int]]:
    """The (start, end) of every permit match in `text`, one span per match."""
    return [
        match.span() for pattern in PERMITS for match in pattern.finditer(text)
        if match.end() > match.start()
    ]


def _covered(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(low <= start and end <= high for low, high in spans)


def uncovered(rule: re.Pattern[str], text: str, spans: list[tuple[int, int]]) -> bool:
    """Whether `rule` matches `text` anywhere no single permitted span covers.

    The search restarts one character after each covered match, so a match that
    overlaps a covered one is still found.
    """
    position = 0
    while position <= len(text):
        match = rule.search(text, position)
        if match is None:
            return False
        if not _covered(match.start(), match.end(), spans):
            return True
        position = match.start() + 1
    return False


def rule_labels(text: str, rules: tuple[tuple[str, re.Pattern[str]], ...]) -> list[str]:
    """The label of every rule that finds a hit in `text` outside the permits."""
    spans = permitted_spans(text)
    return [label for label, rule in rules if uncovered(rule, text, spans)]


# ---------------------------------------------------------------------------
# Salted-digest sidecar. `_lengths`, `_digest`, `table_pin`,
# `_parse` and `load` are copied VERBATIM
# from scripts/forbidden-word-scan.py in this repository so the two scanners
# read one rule file the same way and cannot drift apart.
# ---------------------------------------------------------------------------
def _lengths(sidecar: Path, marker: str, line: str, number: int) -> list[int]:
    """Parse one `# lengths-*:` header, or refuse."""
    field = line[len(marker) :].strip()
    if not re.fullmatch(r"\d+(,\d+)*", field):
        print(f"{sidecar}:{number}: malformed {marker}", file=sys.stderr)
        raise SystemExit(2)
    return sorted({int(n) for n in field.split(",")})


def _digest(sidecar: Path, raw: str, number: int) -> tuple[str, str]:
    """Parse one `<sha256hex><TAB><label>` line, or refuse."""
    if "\t" not in raw:
        print(f"{sidecar}:{number}: expected '<digest><TAB><label>'", file=sys.stderr)
        raise SystemExit(2)
    digest, _, label = raw.partition("\t")
    digest = digest.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        print(f"{sidecar}:{number}: not a sha256 digest", file=sys.stderr)
        raise SystemExit(2)
    return digest, label.strip() or "forbidden token"


def table_pin(salt: str, nocase: list[int], cased: list[int], digests: Iterable[str]) -> str:
    """The digest a word table states over everything that decides what it matches."""
    lines = [f"salt {salt}", *(f"{kind} {','.join(map(str, widths))}"
                               for kind, widths in (("i", nocase), ("s", cased)))]
    return hashlib.sha256("\n".join([*lines, *sorted(digests)]).encode("utf-8")).hexdigest()


def _parse(
    sidecar: Path,
) -> tuple[list[str], list[str], dict[str, list[int]], dict[str, str]]:
    """Every salt and pin the file states, its lengths and its digests, or refuse."""
    if not sidecar.is_file():
        print(f"forbidden-word-scan: no sidecar at {sidecar}", file=sys.stderr)
        raise SystemExit(2)
    try:
        text = sidecar.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"{sidecar}: cannot be read, nothing was scanned: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    salts: list[str] = []
    pins: list[str] = []
    widths: dict[str, list[int]] = {"i": [], "s": []}
    table: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("# salt:"):
                salts.append(line[len("# salt:") :].strip())
            if line.startswith("# pin:"):
                pins.append(line[len("# pin:") :].strip())
            for kind, marker in (("i", "# lengths-i:"), ("s", "# lengths-s:")):
                if line.startswith(marker):
                    widths[kind] = _lengths(sidecar, marker, line, number)
            continue
        digest, label = _digest(sidecar, raw, number)
        table[digest] = label
    return salts, pins, widths, table


def load(sidecar: Path) -> tuple[str, list[int], list[int], dict[str, str]]:
    """The word table, or exit 2 when it is absent, malformed or not what its pin states."""
    salts, pins, widths, table = _parse(sidecar)
    if len(salts) != 1 or not table or not (widths["i"] or widths["s"]):
        print(
            f"{sidecar}: needs one '# salt:' line, at least one '# lengths-*:' "
            "line and at least one digest; nothing was scanned",
            file=sys.stderr,
        )
        raise SystemExit(2)
    salt = salts[0]
    if not re.fullmatch(r"[0-9a-f]{16,}", salt):
        print(f"{sidecar}: the salt is not 16 or more lowercase hex digits; nothing was scanned",
              file=sys.stderr)
        raise SystemExit(2)
    # A table whose salt, lengths or digests changed still parses and matches less, or
    # nothing, which would print as a clean scan.
    if pins != [table_pin(salt, widths["i"], widths["s"], table)]:
        print(f"{sidecar}: the '# pin:' line is absent or does not match the salt, the lengths "
              "and the digests, so the table is damaged; nothing was scanned", file=sys.stderr)
        raise SystemExit(2)
    return salt, widths["i"], widths["s"], table


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------
def _windows(haystack: str, width: int) -> list[bytes]:
    """The UTF-8 bytes of every `width`-character window of `haystack`, in order.

    An ASCII line is one byte per character, so its windows are slices of one
    encoding; any other line is encoded window by window. Both give exactly the
    bytes `haystack[start:start + width].encode()` gives.
    """
    if haystack.isascii():
        encoded = haystack.encode("ascii")
        return [encoded[start : start + width] for start in range(0, len(encoded) - width + 1)]
    return [
        haystack[start : start + width].encode("utf-8")
        for start in range(0, len(haystack) - width + 1)
    ]


def _outside_permits(haystack: str, width: int, window: bytes,
                     spans: list[tuple[int, int]]) -> bool:
    """Whether one place `window` occurs in `haystack` is not covered by a permitted span.

    Only a window that hit is located, so the distinct-window pass above keeps its bound.
    """
    if haystack.isascii():
        encoded = haystack.encode("ascii")
        start = encoded.find(window)
        while start != -1:
            if not _covered(start, start + width, spans):
                return True
            start = encoded.find(window, start + 1)
        return False
    return any(
        haystack[start : start + width].encode("utf-8") == window
        and not _covered(start, start + width, spans)
        for start in range(0, len(haystack) - width + 1)
    )


# `re.IGNORECASE` reads these three characters as the letter beside them, and
# `str.lower` does not: it leaves two of them alone and turns the third into two
# characters. The names were matched by a pattern before they were digests, so
# the folding below keeps the pattern's reading of every character.
_LETTER_TWINS = {0x130: "i", 0x131: "i", 0x17F: "s"}


def _fold(line: str) -> str:
    """`line` in lower case, one character for each character, as `re.IGNORECASE` pairs them."""
    if line.isascii():
        return line.lower()
    lowered = "".join(low if len(low := ch.lower()) == 1 else ch for ch in line)
    return lowered.translate(_LETTER_TWINS)


class Sidecar:
    """The private list, read from `words`: the committed sidecar unless a caller names another."""

    def __init__(self, words: Path | None = None) -> None:
        self.salt, self.nocase, self.cased, self.table = load(words or SIDECAR)
        self._salt_bytes = self.salt.encode("utf-8")
        self._raw = {bytes.fromhex(digest): label for digest, label in self.table.items()}
        # One answer per distinct line. The rules are fixed when this object is
        # built, so a line met again is answered from the first reading. Most
        # added lines in this repository's history repeat a line already read
        # (the commit that added this memo records the measurement).
        self._known: dict[str, list[str]] = {}

    def labels(self, line: str) -> list[str]:
        """Every sidecar label whose word occurs in `line` outside the permits, each once."""
        known = self._known.get(line)
        if known is not None:
            return list(known)
        found: list[str] = []
        seen: set[bytes] = set()
        for haystack, lengths in ((_fold(line), self.nocase), (line, self.cased)):
            # Taken on the string the windows slide over.
            spans = permitted_spans(haystack)
            for width in lengths:
                # Distinct windows only: a long run of one repeated character
                # (the filler of a size-limit vector) has a handful of them, and
                # hashing each of a million equal windows answered nothing new.
                for window in dict.fromkeys(_windows(haystack, width)):
                    digest = hashlib.sha256(self._salt_bytes + window).digest()
                    label = self._raw.get(digest)
                    if label is None or digest in seen:
                        continue
                    if spans and not _outside_permits(haystack, width, window, spans):
                        continue
                    seen.add(digest)
                    found.append(label)
        self._known[line] = found
        return list(found)


def _git(*args: str) -> str:
    try:
        done = subprocess.run(["git", *args], capture_output=True, check=False)
    except OSError as exc:
        print(f"identity-scan: git could not be run: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if done.returncode != 0:
        print(
            f"identity-scan: git {' '.join(args[:3])} failed: "
            f"{done.stderr.decode('utf-8', 'replace').strip()}",
            file=sys.stderr,
        )
        raise SystemExit(2)
    # `replace`, not `surrogateescape`: a byte that is not UTF-8 becomes U+FFFD,
    # which every later encode accepts. A lone surrogate from `surrogateescape`
    # crashed the digest step on this repository's own history at commit 12
    # of 688, and a scanner that crashes reports nothing about the rest.
    return done.stdout.decode("utf-8", "replace")


def _holds(sha: str) -> bool:
    try:
        done = subprocess.run(
            ["git", "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True, check=False
        )
    except OSError as exc:
        print(f"identity-scan: git could not be run: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    return done.returncode == 0


def _bare_hits(where: str, text: str, sidecar: Sidecar) -> list[str]:
    """Every rule hit in one piece of text that carries no diff marker."""
    hits = [f"{where}: {label} (text withheld)" for label in rule_labels(text, BARE_RULES)]
    for label in sidecar.labels(text):
        hits.append(f"{where}: {label} (word withheld)")
    return hits


def _decoded_hits(where: str, text: str, sidecar: Sidecar) -> list[str]:
    """Every rule hit in every decoded view of `text`.

    The layers crossed are printed and the matched string is not, which is the
    same trade the rest of this file makes: a reader needs to know that the hit
    is in the base64 `payload` of an envelope and not in its prose, and does
    not need the string reproduced into a CI log to act on it.
    """
    hits: list[str] = []
    for layers, decoded in views(text, GUARD_MATERIAL):
        hits.extend(_bare_hits(f"{where} [{layers}]", decoded, sidecar))
    return hits


def _message_hits(sha: str, message: str, sidecar: Sidecar) -> list[str]:
    """Every rule hit in one commit message, one entry per matching line and rule."""
    hits: list[str] = []
    for number, line in enumerate(message.splitlines(), start=1):
        where = f"{sha[:12]} (commit message):{number}"
        hits.extend(_bare_hits(where, line, sidecar))
        hits.extend(_decoded_hits(where, line, sidecar))
    return hits


FULL_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _scan_messages(rev_args: list[str], expected: int, sidecar: Sidecar) -> list[str]:
    """Commit messages first: three of this repository's own messages once
    carried a private name, and a message is not a diff line.

    A message may hold any byte but NUL, so no fixed byte can cut one record
    from the next: the reader that cut on 0x01 read the text after a 0x01 in a
    message as a record of its own, found no commit id in it, and skipped it.
    The cut is a mark drawn for this run, which no commit written before it can
    hold, and the run still checks what it read: every record opens with a full
    commit id, and there is one record per commit the range reaches.
    """
    mark = "\x1e" + secrets.token_hex(16)
    records = _git("log", "--no-show-signature", f"--format={mark}%H%n%B", *rev_args).split(mark)
    if records[0].strip():
        print("identity-scan: the message log began with text outside a record", file=sys.stderr)
        raise SystemExit(2)
    hits: list[str] = []
    for record in records[1:]:
        sha, _, message = record.partition("\n")
        if not FULL_ID.fullmatch(sha):
            print("identity-scan: a message record did not open with a commit id", file=sys.stderr)
            raise SystemExit(2)
        hits.extend(_message_hits(sha, message, sidecar))
    if len(records) - 1 != expected:
        print(f"identity-scan: read {len(records) - 1} commit message(s) of {expected}",
              file=sys.stderr)
        raise SystemExit(2)
    return hits


def _scan_added_lines(rev_args: list[str], sidecar: Sidecar) -> list[str]:
    """Every ADDED line of every commit. `-U0` keeps context lines out of the
    diff so a hit is always on a line the commit itself introduced."""
    hits: list[str] = []
    sha = ""
    path = ""
    number = 0
    # Cut where git ends a diff line, at "\n" alone. `str.splitlines` also cuts
    # at VT, FF, a lone CR, FS, GS, RS, NEL, U+2028 and U+2029, so an added line
    # `+ok<FF><name>` came out as `+ok` and `<name>`, and the second part, which
    # does not begin with "+", was skipped unscanned.
    # `--text` and `--no-textconv`: without them git prints "Binary files differ"
    # for a file with a NUL byte or one a `.gitattributes` line marks `-diff`,
    # and the scan read nothing of it and reported the range clean.
    for raw in _git(
        "log", "-p", "-U0", "--no-color", "--no-ext-diff", "--text", "--no-textconv",
        "--format=%x02%H", *rev_args
    ).split("\n"):
        if raw.startswith("\x02"):
            sha = raw[1:].strip()
            path = ""
            continue
        if raw.startswith("+++ "):
            path = raw[4:]
            path = path[2:] if path.startswith("b/") else path
            continue
        if raw.startswith("@@"):
            found = re.match(r"@@ -\S+ \+(\d+)", raw)
            number = int(found.group(1)) - 1 if found else 0
            continue
        if not raw.startswith("+") or raw.startswith("+++"):
            continue
        number += 1
        where = f"{sha[:12]} {path}:{number}"
        for label in rule_labels(raw, RULES):
            hits.append(f"{where}: {label} (text withheld)")
        for label in sidecar.labels(raw[1:]):
            hits.append(f"{where}: {label} (word withheld)")
        hits.extend(_decoded_hits(where, raw[1:], sidecar))
    return hits


# IMPORT EXEMPTION. The history of probityai/agent-evidence was merged into this
# repository with its commit ids kept (unrelated-history merge, 2026-10). Every
# commit reachable from this exact tip is already public in that repository, so
# rewriting it would change its ids and push nothing new to the world. The tip is
# pinned to one full SHA, never a ref name: a moving ref would let anyone widen
# the exemption. A commit NOT reachable from it is scanned in full.
IMPORT_TIP = "c1750fe5582b2be6baf50eba72ccff9c64cb6650"


def scan_range(rev_args: list[str], sidecar: Sidecar) -> tuple[int, list[str]]:
    """Scan every commit `git log <rev_args>` reaches. Returns (commits scanned, hits)."""
    every = [c for c in _git("rev-list", *rev_args).split() if c]
    if _holds(IMPORT_TIP):
        # first: after a "--not", "^" would flip back to positive
        rev_args = [f"^{IMPORT_TIP}", *rev_args]
    commits = [c for c in _git("rev-list", *rev_args).split() if c]
    if len(every) != len(commits):
        print(f"identity-scan: {len(every) - len(commits)} imported commit(s) reachable from "
              f"{IMPORT_TIP[:12]} exempt (already public); {len(commits)} scanned")
    if not commits:
        return 0, []
    return len(commits), (_scan_messages(rev_args, len(commits), sidecar)
                          + _scan_added_lines(rev_args, sidecar))


def ranges_from_stdin(lines: list[str]) -> list[list[str]]:
    """Turn the pre-push protocol lines into `git log` revision arguments."""
    ranges: list[list[str]] = []
    for line in lines:
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 4:
            print(f"identity-scan: malformed pre-push line: {line.rstrip()!r}", file=sys.stderr)
            raise SystemExit(2)
        _local_ref, local_sha, _remote_ref, remote_sha = fields
        if ZERO_SHA.match(local_sha):
            continue  # a deletion moves no commits
        if not _holds(local_sha):
            print(f"identity-scan: this clone does not hold {local_sha}", file=sys.stderr)
            raise SystemExit(2)
        if ZERO_SHA.match(remote_sha):
            # A NEW ref: everything it carries that no remote-tracking ref of
            # origin already holds is new to the remote.
            ranges.append([local_sha, "--not", "--remotes=origin"])
            continue
        if not _holds(remote_sha):
            print(
                f"identity-scan: the remote's {remote_sha[:12]} is not in this clone; "
                "fetch first so the push range can be computed",
                file=sys.stderr,
            )
            raise SystemExit(2)
        ranges.append([f"{remote_sha}..{local_sha}"])
    return ranges


def main(argv: list[str], words: Path | None = None) -> int:
    """Scan what `argv` names. `words` is a rule list for a caller in Python: no
    option and no environment variable sets it, so a push cannot choose its rules."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--range", action="append", default=[], metavar="OLD..NEW",
                        help="a revision range to scan; stdin is not read")
    parser.add_argument("--recent", type=int, metavar="N",
                        help="scan the last N commits reachable from HEAD")
    args = parser.parse_args(argv[1:])

    sidecar = Sidecar(words)
    ranges: list[list[str]] = [[r] for r in args.range]
    if args.recent is not None:
        ranges.append([f"--max-count={args.recent}", "HEAD"])
    if not ranges:
        ranges = ranges_from_stdin(sys.stdin.read().splitlines())
    if not ranges:
        print("identity-scan: no revision named (deletions only); nothing to scan")
        return 0

    total = 0
    hits: list[str] = []
    for rev_args in ranges:
        count, found = scan_range(rev_args, sidecar)
        total += count
        hits.extend(found)

    for hit in hits:
        print(hit)
    if hits:
        print(
            f"identity-scan: {len(hits)} hit(s) across {total} commit(s). A private path or "
            "a name on the private list is in this push's HISTORY, not only its tip; "
            "rewrite the commits before pushing.",
            file=sys.stderr,
        )
        return 1
    print(f"identity-scan: {total} commit(s) scanned, clean")
    return 0


def entry(argv: list[str], words: Path | None = None) -> int:
    """Run `main`, and turn any failure that is not a verdict into exit 2.

    An uncaught exception ends a Python process with status 1, the status this
    scanner reserves for "found a hit". A decoder that raises, a read that fails
    half way and a full disk must not print the same status as a finding.
    """
    try:
        return main(argv, words)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        raise
    except BaseException as exc:  # noqa: BLE001 - every other failure is a "could not look"
        print(f"identity-scan: stopped without a verdict: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(entry(sys.argv))
