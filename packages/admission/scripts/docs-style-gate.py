#!/usr/bin/env python3
"""Refuse a tracked file whose prose carries an authorship mark or breaks the style rules.

Two checks live here, and they are built differently on purpose.

The first refuses an authorship mark: a tool name, a vendor name, an attribution
trailer, a session identifier, or one of the internal names the derivation
removed. A gate for those cannot spell them, because spelling them puts them in
the repository that must not carry them -- the same argument
`scripts/host-allowlist-gate.py` makes for checking hosts positively. So this one
compares the SHA-256 of every one-, two- and three-word run against a table of
digests. The table names nothing. `--selftest` proves the table still fires by
assembling a marked string from character codes at run time and feeding it
through the same path, which is the only way a hash table can be shown to be
looking for something rather than for nothing.

The second refuses a word or a heading the Google developer documentation style
guide rules out. Those are ordinary English and safe to write down, so they are
written down.

`--history` runs the mark half over every blob in the object database and every
commit message, because a mark deleted in a later commit is still published when
the repository is. It refuses to run on a shallow clone rather than reporting the
part it can see as the whole.

Neither check is the whole of either rule. A style guide is read and applied by a
writer; this catches the mechanical subset that regresses silently, which is the
part a human reviewer stops noticing after the third file.

    scripts/docs-style-gate.py
    scripts/docs-style-gate.py --history      # every blob and message ever reachable
    scripts/docs-style-gate.py --selftest    # prove both tables still fire

Exit codes:
    0  every tracked file passes both checks
    1  at least one file fails; each finding prints its file, line and rule
    2  could not check: this is not a git checkout, `git ls-files` returned
       nothing, or a table failed its own positive control. A broken read is
       never reported as a clean one.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent

# SHA-256 of each forbidden word run, lowercased and with every non-alphanumeric
# character collapsed to a single space. Ten entries: tool and vendor names,
# attribution trailers, the phrases a generated document announces itself with,
# and the internal names the derivation removed. Add one with:
#
#   python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode())
#   .hexdigest())' '<the run>'
#
# and never commit the run itself, here or in a message.
# The organization word is permitted, as the identity scanner specifies: a digest
# of that word refused published package namespaces and covered no private name.
MARK_DIGESTS = frozenset(
    {
        "c857d09db23e6822e3600bc06ad8d58f92ed62bc8efd81c753f77048662cb97d",
        "c70eca6b0f88f44d81a41311647e50fda1ac454ec04ffd442b0eb4743a993131",
        "7c38d5864015fc722b62d2f5b8cf69be50bcea73de4cfb745c8b9780e9e8d9f5",
        "cdcbb68a3444fdd629ab0af770af3fc99e4d5dde43b576d5f855691e155283ec",
        "c5b23a560550f7a46dd27ed9993b8c807e25f5f862d2dd1c5227d129ed75fb9e",
        "9760d607e65eafcf2cef66bf6b6d00e2c2707e9d4bebe4ab2752bfd16233adb6",
        "9f4716542f75ea730e012a9a471f34b7047bab632b24751be278c246e4d5abc6",
        "5417dcf3515cce99d317b6d1e22915f647f195e0f1cd9578534cf18a6d353895",
        "a885bd3d15a135670ccdfc0bb9921eb29c53e73a366008f9f047bd5c871b56cf",
        "92928e3dad91e5ce0bd5566decd8fb4b22433800f787f67ec3cf1d5bbeefe177",
    }
)

# The names on the private list, as the same word runs, each hashed after the salt
# that `.githooks/commit-msg.forbidden-words` declares. The digest of one plain word
# is in published lookup tables; a salted one is not.
PRIVATE_SALT = "ee361784f5cb073a63f48d6669d05804"
PRIVATE_DIGESTS = frozenset(
    {
        "52752d3a07dc16daaf8bad8b02d8f1a8be2cefab06cbad19f1707117ee68b66c",
        "74fa38962f86429d30b96937877caab2f2d7c87783c41fa5a8cbbd9f2caa1ec0",
        "97d7b5a315142218c7c0c10b81c6558e4d3e82881aba232a6448b3983d8fb155",
        "f7dba3c7aac1d404f90159f966facfdac8f290dc724374336af69f14d4755b01",
    }
)

# SHA-256 of the salt and the sorted digests of both tables, one per line. They name
# nothing, so a digest that was dropped or mistyped reads like any other, and under
# another salt the private table matches nothing; `--selftest` compares this.
MARK_TABLE_PIN = "c5023234ec759469d0aa63073e85ccee12607dbfb3096536cd74f4462c3a82ba"

MAX_GRAM = 3

# Words the style guide rules out, each with what to write instead. The first
# group is the guide's own word list; the second is British spelling, which the
# guide settles in favour of the first Merriam-Webster form.
BANNED_WORDS = {
    "please": "drop it; an instruction does not ask permission",
    "simply": "drop it; it tells the reader the work was easy",
    "just": "drop it, or write `only` or `merely` when that is the sense",
    "easily": "drop it; say what the step costs instead",
    "whitelist": "allowlist",
    "blacklist": "denylist",
    "whilst": "while",
    "amongst": "among",
    "recognise": "recognize",
    "organise": "organize",
    "normalise": "normalize",
    "serialise": "serialize",
    "analyse": "analyze",
    "behaviour": "behavior",
    "colour": "color",
    "defence": "defense",
    "licence": "license",
    "modelled": "modeled",
    "labelled": "labeled",
    "cancelled": "canceled",
    "catalogue": "catalog",
}

BANNED_PHRASES = {
    ("in", "order", "to"): "to",
    ("allows", "you", "to"): "name the actor and the action",
    ("click", "here"): "name the target: `see [the profile registry]`",
}

# The guide rules these out in favour of the English they stand for. They are
# matched on the raw line, because the word split below throws the dots away.
ABBREVIATIONS = {
    re.compile(r"\be\.\s?g\."): "write `for example`",
    re.compile(r"\bi\.\s?e\."): "write `that is`",
    re.compile(r"\betc\."): "finish the list, or write `and so on`",
}

# Headings are sentence case. A word after the first that starts with a capital
# is a finding unless it is a name, an acronym, or a code identifier the heading
# quotes, all of which are listed here.
HEADING_PROPER = frozenset(
    {
        "Apache",
        "CEL",
        "CUE",
        "Continuous",
        "Go",
        "JMESPath",
        "JSON",
        "Kubernetes",
        "Kyverno",
        "Open",
        "Policy",
        "Agent",
        "Pod",
        "Provenance",
        "Rego",
        "SHA",
        "YAML",
    }
)

# Files whose text this repository did not write and may not edit: the licence,
# the corpus projection, and the vendored obligation table. Editing any of them
# to satisfy a style rule would make it disagree with its source.
EXEMPT = frozenset(
    {
        "LICENSE",
        "registry/conditions.json",
        "rego/corpus_vectors.json",
        "rego/test_consumer_pins.json",
        "profiles/rule-index.json",
        # A commit-message hook proves its refusals with example messages that
        # carry the very marks it rejects. Its subject IS the mark table, so
        # reading it here measures the instrument and never the prose, exactly
        # as with the four files above whose text this repository did not write.
        ".githooks/commit-msg",
    }
)

# A style rule governs prose, and a word rule turned loose on source would rename
# an identifier. So each suffix says where the prose in that kind of file lives.
PROSE_ALL = (".md", ".cff")
PROSE_HASH_COMMENTS = (".yml", ".yaml", ".rego", ".py")

WORD_RE = re.compile(r"[A-Za-z0-9]+")
HEADING_RE = re.compile(r"^#{1,6}\s+(.*?)\s*$")
CODE_SPAN_RE = re.compile(r"`[^`]*`")
FENCE_RE = re.compile(r"^\s*```")
HASH_COMMENT_RE = re.compile(r"^\s*#\s?(.*)$")
SLASH_COMMENT_RE = re.compile(r"^\s*//\s?(.*)$")
PY_DOC_RE = re.compile(r'"""')


def cannot(msg: str) -> None:
    print(f"docs-style-gate: COULD NOT CHECK -- {msg}", file=sys.stderr)
    raise SystemExit(2)


def tracked_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files"],
            cwd=HERE,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        cannot(f"git ls-files failed: {exc}")
    names = [n for n in out.splitlines() if n]
    if not names:
        cannot("git ls-files returned nothing, which is a broken read")
    return names


# A client product that the allowlist generator writes managed settings for is named
# in prose, in its identifier and in a generated path. The name is spelled from
# character codes, as the self-test does, so this file does not carry it. Only the
# two-word product name, its identifier forms and its documentation host are permitted: the
# bare word still refuses, and so does every use in a commit message, which is never stripped.
CLIENT_PRODUCT_RE = re.compile(
    "".join(chr(c) for c in (99, 108, 97, 117, 100, 101))
    + r"[\s_-]+"
    + "".join(chr(c) for c in (99, 111, 100, 101))
    + "|"
    + "".join(chr(c) for c in (99, 111, 100, 101))
    + r"\."
    + "".join(chr(c) for c in (99, 108, 97, 117, 100, 101))
    + r"\.com",
    re.IGNORECASE,
)


def marks_in(
    text: str,
    table: frozenset[str] = MARK_DIGESTS,
    private: frozenset[str] = PRIVATE_DIGESTS,
) -> list[str]:
    """Every word run of either table in `text`, as the digest that matched it."""
    words = WORD_RE.findall(text.lower())
    hits = []
    for n in range(1, MAX_GRAM + 1):
        for i in range(len(words) - n + 1):
            run = " ".join(words[i : i + n])
            for salt, held in (("", table), (PRIVATE_SALT, private)):
                digest = hashlib.sha256((salt + run).encode()).hexdigest()
                if digest in held:
                    hits.append(digest)
    return hits


# An authorship mark is a TRAILER, and the history scan below now asks for that
# shape rather than for the words anywhere in a blob.
#
# The words-anywhere test read this project's own commit-message guard as a leak,
# twice over: once for its negative-test cases, which are quoted literals holding
# a bad message, and once for the rule table itself, which has to name the
# assistants in order to match them. Both findings were true about the bytes and
# false about their meaning, and the advice the scan prints -- that only a
# history rewrite fixes it -- is true only when the finding is. Rewriting three
# public histories to delete a test case would have been the most expensive
# possible answer to a scanner defect, and it would have removed the fixture that
# proves the rule works.
#
# A trailer begins a line. That is what makes it a trailer and not a mention, and
# it is the one property the guard's fixtures and rule table do not have: in both
# the words sit inside a quoted literal or a sentence, never at the head of a
# line. So a real trailer added anywhere in that same file, on a line of its own,
# still refuses. That is asserted below rather than hoped for, which is why this
# is narrower than exempting the file by path -- an exemption would have hidden
# exactly that case, in the one file where a leak would be least visible.
TRAILER_RE = re.compile(
    # Any run of non-word characters may precede the key: indentation, a comment
    # marker, a quote, a list bullet, or the robot emoji the common trailer
    # carries. Restricting this to punctuation missed that emoji, and the miss
    # was found by asserting the shape rather than by reading the pattern.
    r"(?im)^[^\w\n]*(?:co-authored-by|assisted-by|generated\s+(?:with|by))\b[^\n]*"
    r"(?:claude|anthropic|openai|chatgpt|gpt|copilot|codex|cursor|gemini)"
)


# The one trailer a commit message may carry although its key is a mark: the
# co-author line GitHub writes when it squash merges a pull request that has
# more than one author. Two kinds of account write it: a person, and a bot. It is
# allowed only as the WHOLE of a line shaped `<key>: <name> <<address>>`, with
# one space after the colon, one before the angle bracket, no padding, no fold
# onto another line and no second address, and only when neither the name nor
# the address, nor any decoded view of either, carries a mark or an assistant's
# name. Any other line holding the key stays a mark, so a trailer that is
# folded, padded or missing its address refuses, and so does one beside an
# allowed line. A name or an address that says `[bot]` or the word bot must be
# one of the three bots this repository's automation uses, address and all.
CO_AUTHOR_LINE = re.compile(
    r"(?i)co-authored-by: (?P<name>[^\s<>\x00](?:[^<>\x00\r\n]*[^\s<>\x00])?)"
    r" <(?P<address>[^<>\s\x00]+@[^<>\s\x00]+)>"
)
BOT_WORD = re.compile(r"(?i)\[bot\]|\bbot\b")
BOT_ACCOUNTS = {
    "dependabot[bot]": re.compile(r"49699333\+dependabot\[bot\]@users\.noreply\.github\.com"),
    "github-actions[bot]": re.compile(
        r"41898282\+github-actions\[bot\]@users\.noreply\.github\.com"
    ),
    "probityai-pin-refresh[bot]": re.compile(
        r"[0-9]+\+probityai-pin-refresh\[bot\]@users\.noreply\.github\.com"
    ),
}
ASSISTANT_NAME = re.compile(r"(?i)claude|anthropic|openai|chatgpt|gpt|copilot|codex|cursor|gemini")


def decoder():
    """The repository's one decoder, scripts/_decoding.py, loaded by path."""
    path = HERE.parent.parent / "scripts" / "_decoding.py"
    spec = importlib.util.spec_from_file_location("_decoding", path)
    if spec is None or spec.loader is None or not path.is_file():
        cannot(f"the decoder is not at {path}")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - a decoder that does not load is a broken read
        cannot(f"the decoder did not load: {exc}")
    return module


def co_author_verdict(line: str) -> bool | None:
    """None when `line` is not an allowed co-author line, True when it is allowed and clean,
    False when it has the allowed shape but carries a mark or an assistant's name."""
    found = CO_AUTHOR_LINE.fullmatch(line)
    if found is None:
        return None
    name, address = found.group("name"), found.group("address")
    if BOT_WORD.search(name) or BOT_WORD.search(address):
        account = BOT_ACCOUNTS.get(name)
        if account is None or not account.fullmatch(address):
            return None
    text = f"{name}\n{address}"
    views = [text] + [view for _, view in decoder().views(text)]
    for view in views:
        if marks_in(view) or ASSISTANT_NAME.search(view):
            return False
    return True


def message_marks(text: str) -> list[str]:
    """Every mark in a commit message. Whole allowed co-author lines are set aside, and
    what is left is read in the pieces between them, so no word is formed across a gap."""
    pieces: list[list[str]] = [[]]
    hits: list[str] = []
    for line in text.split("\n"):
        verdict = co_author_verdict(line)
        if verdict is None:
            pieces[-1].append(line)
        elif verdict is False:
            hits.append("co-author line carries a mark")
        else:
            pieces.append([])
    for piece in pieces:
        hits.extend(marks_in("\n".join(piece)))
    return hits


def trailers_in(text: str) -> list[str]:
    """Every authorship trailer in `text`, as the line that carries it."""
    return [m.group(0).strip() for m in TRAILER_RE.finditer(text)]


def prose_lines(name: str, text: str) -> list[tuple[int, str]]:
    """The prose in a file, as (line number, text), with code left out of it."""
    out: list[tuple[int, str]] = []
    lines = text.splitlines()
    if name.endswith(PROSE_ALL):
        fenced = False
        for number, line in enumerate(lines, 1):
            if FENCE_RE.match(line):
                fenced = not fenced
                continue
            if not fenced:
                out.append((number, line))
        return out
    if not name.endswith(PROSE_HASH_COMMENTS):
        return out
    in_doc = False
    for number, line in enumerate(lines, 1):
        if name.endswith(".py") and len(PY_DOC_RE.findall(line)) % 2 == 1:
            in_doc = not in_doc
            out.append((number, PY_DOC_RE.sub(" ", line)))
            continue
        if in_doc:
            out.append((number, line))
            continue
        comment = HASH_COMMENT_RE.match(line) or SLASH_COMMENT_RE.match(line)
        if comment:
            out.append((number, comment.group(1)))
    return out


def style_findings(name: str, text: str) -> list[tuple[int, str]]:
    findings: list[tuple[int, str]] = []
    for number, line in prose_lines(name, text):
        bare = CODE_SPAN_RE.sub(" ", line)
        for pattern, fix in ABBREVIATIONS.items():
            if pattern.search(bare):
                findings.append((number, f"`{pattern.pattern}` -> {fix}"))
        words = [w.lower() for w in WORD_RE.findall(bare)]
        for word in words:
            if word in BANNED_WORDS:
                findings.append((number, f"`{word}` -> {BANNED_WORDS[word]}"))
        for phrase, fix in BANNED_PHRASES.items():
            n = len(phrase)
            if any(tuple(words[i : i + n]) == phrase for i in range(len(words) - n + 1)):
                findings.append((number, f"`{' '.join(phrase)}` -> {fix}"))
        if name.endswith(".md"):
            heading = HEADING_RE.match(line)
            if heading:
                rest = CODE_SPAN_RE.sub(" ", heading.group(1)).split()[1:]
                shouty = [
                    w
                    for w in rest
                    if w[:1].isupper() and w.strip(".,:;") not in HEADING_PROPER
                ]
                if len(shouty) >= 2:
                    findings.append(
                        (number, f"heading is not sentence case: {' '.join(shouty)}")
                    )
    return findings


def history_objects_shallow_guard() -> None:
    """Refuse a shallow clone: most of the history, and the range, is not there to read."""
    try:
        shallow = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            cwd=HERE, check=True, capture_output=True, text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        cannot(f"git rev-parse failed: {exc}")
    if shallow != "false":
        cannot("this clone is shallow, so most of the history is not here to read")


def history_objects() -> list[str]:
    """Every blob in the object database, as an object name.

    Wider than "reachable from a ref" on purpose. An object no branch points at
    is still in the repository, and a listing that quietly narrowed to the refs
    would report the part it looked at as the whole.
    """
    try:
        shallow = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            cwd=HERE, check=True, capture_output=True, text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        cannot(f"git rev-parse failed: {exc}")
    if shallow != "false":
        cannot("this clone is shallow, so most of the history is not here to read")
    try:
        out = subprocess.run(
            ["git", "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)"],
            cwd=HERE,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        cannot(f"git cat-file failed: {exc}")
    blobs = [line.split()[0] for line in out.splitlines() if line.endswith(" blob")]
    if not blobs:
        cannot("the object listing carried no blobs, which is a broken read")
    return blobs


def check_history() -> int:
    """Refuse a mark anywhere in the history, not only in the tree on disk.

    A mark deleted in a later commit is still published when the repository is,
    because the commit that carried it is still reachable. Checking the working
    tree alone answers a narrower question than the one that matters, and it
    answers it in the reassuring direction.
    """
    return check_history_in(full=True)


def range_revisions() -> list[str]:
    """The revision arguments of the commits this change lands, from the one resolver.

    scripts/push-scan-range.py at the repository root decides the range for every
    guard, so this one reads exactly what the identity scan reads. A resolver that
    is missing or fails is a broken read, never an empty range.
    """
    resolver = HERE.parent.parent / "scripts" / "push-scan-range.py"
    if not resolver.is_file():
        cannot(f"the range resolver is not at {resolver}")
    try:
        done = subprocess.run([sys.executable, str(resolver)], cwd=HERE, capture_output=True,
                              text=True, check=False, env=os.environ.copy())
    except OSError as exc:
        cannot(f"the range resolver could not run: {exc}")
    words = done.stdout.split()
    if done.returncode != 0 or len(words) != 2:
        cannot(f"the range resolver exited {done.returncode} and printed {words!r}")
    flag, value = words
    if flag == "--range":
        return [value]
    if flag == "--recent" and value.isdigit():
        return [f"--max-count={value}", "HEAD"]
    cannot(f"the range resolver printed {words!r}")
    return []


FULL_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def range_objects(revisions: list[str]) -> list[str]:
    """Every blob the commits of the range add."""
    try:
        listed = subprocess.run(["git", "rev-list", "--objects", *revisions], cwd=HERE, check=True,
                                capture_output=True, text=True).stdout
        names = "".join(f"{line.split()[0]}\n" for line in listed.splitlines() if line.strip())
        kinds = subprocess.run(["git", "cat-file", "--batch-check=%(objectname) %(objecttype)"],
                               cwd=HERE, check=True, capture_output=True, text=True,
                               input=names).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        cannot(f"git could not list the objects of the range: {exc}")
    return [line.split()[0] for line in kinds.splitlines() if line.endswith(" blob")]


def check_history_in(full: bool) -> int:
    """The history check. FULL reads every blob and every commit of every ref, which a
    schedule runs. RANGE mode, the check of a change, reads only what the change lands,
    so another entry's queue ref or an unrelated branch is never read."""
    decoder()
    if full:
        blobs = history_objects()
        revisions = ["--all"]
    else:
        history_objects_shallow_guard()
        revisions = range_revisions()
        blobs = range_objects(revisions)
    failures = 0
    for name in blobs:
        try:
            text = subprocess.run(
                ["git", "cat-file", "blob", name],
                cwd=HERE,
                check=True,
                capture_output=True,
            ).stdout.decode("utf-8")
        except (OSError, subprocess.CalledProcessError, UnicodeDecodeError):
            continue
        if trailers_in(text):
            print(f"blob {name}: carries an authorship mark somewhere in the object database")
            failures += 1
    # A message may hold any byte but NUL, so no fixed byte can cut one record or
    # field from the next: with 0x1e and 0x1f as the cuts, a message holding them
    # moved its mark into a field nobody read. The cuts are marks drawn for this
    # run, which no commit written before it can hold, and the read is still
    # checked: every record opens with a full commit id, and there is one record
    # per commit that touches this package.
    record_cut, field_cut = ("\x1e" + secrets.token_hex(16)), ("\x1f" + secrets.token_hex(16))
    package = ["--", "."]
    try:
        reached = int(subprocess.run(
            ["git", "rev-list", "--count", *revisions], cwd=HERE, check=True,
            capture_output=True, text=True).stdout.strip())
        touching = int(subprocess.run(
            ["git", "rev-list", "--count", *revisions, *package], cwd=HERE, check=True,
            capture_output=True, text=True).stdout.strip())
        records = subprocess.run(
            # Every commit that touches this package. The package lives in a
            # repository with other areas, whose commits their own gates hold.
            ["git", "log", "--no-show-signature", *revisions,
             f"--format={record_cut}%H{field_cut}%B{field_cut}%an %ae{field_cut}%cn %ce",
             *package],
            cwd=HERE,
            check=True,
            capture_output=True,
            text=True,
            errors="replace",
        ).stdout.split(record_cut)
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        cannot(f"git log failed: {exc}")
    if reached == 0:
        cannot("the range reaches no commit, which is a broken read and never a clean one")
    if records[0].strip():
        cannot("the commit log began with text outside a record")
    read = 0
    for record in records[1:]:
        parts = record.strip("\n").split(field_cut)
        if len(parts) != 4 or not FULL_ID.fullmatch(parts[0]):
            cannot("a commit record did not open with a commit id and three fields")
        read += 1
        if message_marks(parts[1]) or marks_in(f"{parts[2]}\n{parts[3]}"):
            print(f"commit {parts[0][:12]}: a message or an identity carries an authorship mark")
            failures += 1
    if read != touching:
        cannot(f"read {read} commit record(s) of the {touching} that touch this package")
    print(f"docs-style-gate: {'full' if full else 'range'} mode read {read} commit(s) "
          f"that touch this package, of {reached} in its revisions")
    if failures:
        print(f"\n{failures} finding(s) over {len(blobs)} blob(s)")
        print("Rewriting history is the only fix; deleting the line in a new commit is not.")
        return 1
    print(
        f"docs-style-gate: {len(blobs)} blobs and every commit message carry no mark"
    )
    return 0


def selftest() -> int:
    """Prove both tables fire, on text assembled here rather than written down."""
    probe = "".join(chr(c) for c in (99, 108, 97, 117, 100, 101))
    if not marks_in(f"reviewed by {probe} before landing"):
        cannot("the mark table did not fire on its own positive control")
    prose = f"managed settings for {probe} code and {probe}-code/x"
    if marks_in(CLIENT_PRODUCT_RE.sub(" ", prose)):
        cannot("the client product name was refused in prose")
    if not marks_in(CLIENT_PRODUCT_RE.sub(" ", f"written by {probe} alone")):
        cannot("the bare mark was permitted by the client product rule")
    if marks_in("reviewed by a person before landing"):
        cannot("the mark table fired on text carrying no mark")
    # The published organization and package names are not authorship marks.
    # Match the identity scanner's list instead of refusing the bare
    # organization word inside a source contract or an installed namespace.
    for published in (
        "Probity",
        "probityai/agent-evidence-vectors",
        "probity_policy_vocabulary_reader",
        "probity_policy_vocabulary_reader/cli.py",
    ):
        if marks_in(published):
            cannot("the mark table refused a published organization or package name")
    # The names on the private list stay refused. This file cannot hold one to
    # prove it, so the proof has two halves: the committed tables are the ones that
    # were pinned, and tables of stand-in words, one for each number of words a
    # run can have, fire through the same function in every spelling.
    both = "\n".join([PRIVATE_SALT, *sorted(MARK_DIGESTS | PRIVATE_DIGESTS)])
    if hashlib.sha256(both.encode()).hexdigest() != MARK_TABLE_PIN:
        cannot("a mark table or its salt is not what the pin was taken from")
    stand_ins = ("frobnicator", "quuxpro example", "zig zag zug")
    plain, salted = (
        frozenset(hashlib.sha256((salt + run).encode()).hexdigest() for run in stand_ins)
        for salt in ("", PRIVATE_SALT)
    )
    for run in stand_ins:
        for spelled in (run, run.replace(" ", "-"), run.replace(" ", "."), run.replace(" ", "_")):
            for text in (spelled, f"see {spelled.upper()} for more"):
                if not marks_in(text, plain) or not marks_in(text, private=salted):
                    cannot("a table of stand-in words missed one of them")
                if marks_in(text):
                    cannot("the committed mark table refused a stand-in word")
    if not style_findings("x.md", "You can simply run the gate."):
        cannot("the word table did not fire on its own positive control")
    if not style_findings("x.md", "Pin the anchors in order to admit a run."):
        cannot("the phrase table did not fire on its own positive control")
    if not style_findings("x.md", "Pass a flag, e.g. --check, to compare."):
        cannot("the abbreviation table did not fire on its own positive control")
    if style_findings("x.md", "The gate reads the file and reports what it found."):
        cannot("the word table fired on prose carrying no banned form")
    if style_findings("x.py", "_MODELLED_OPERATORS = frozenset({'Equals'})"):
        cannot("a word rule reached an identifier outside the prose")
    if not style_findings("x.md", "## Running The Conformance Harness"):
        cannot("the heading rule did not fire on its own positive control")
    if style_findings("x.md", "## Running the conformance harness"):
        cannot("the heading rule fired on a sentence-case heading")
    # The trailer rule, in both directions. It exists because the words-anywhere
    # test read this project's own commit-message guard as a leak -- its negative
    # cases and its rule table both have to carry the words -- and the fix is only
    # safe if a real trailer in that same file still refuses. So the guard's own
    # bytes are the negative control here, and the same bytes with a trailer
    # appended are the positive one.
    assistant = "".join(chr(c) for c in (67, 108, 97, 117, 100, 101))
    guard = HERE / ".githooks" / "commit-msg"
    if guard.is_file():
        own = guard.read_text(encoding="utf-8", errors="replace")
        if trailers_in(own):
            cannot("the trailer rule fired on the guard's own fixtures and rule table")
        if not trailers_in(own + f"\n\nCo-Authored-By: {assistant} <noreply@example.invalid>\n"):
            cannot("the trailer rule missed a real trailer appended to the guard's own file")
        if not trailers_in(own + f"\n\n\U0001f916 Generated with [{assistant} Code](https://example.invalid)\n"):
            cannot("the trailer rule missed an emoji-prefixed trailer in the guard's own file")
    if not trailers_in(f"Generated with [{assistant} Code](https://example.invalid)"):
        cannot("the trailer rule did not fire on its own positive control")
    if trailers_in(f"The rule names {assistant.lower()} so that it can match it."):
        cannot("the trailer rule fired on a mention that begins no line")
    # The bot trailer allowance, in both directions: the exact line GitHub
    # writes for its dependency bot passes, and the same key naming a person,
    # an assistant, or the bot with any other address still refuses.
    # The co-author rule, in BOTH directions at once. A person and the repository's bots pass
    # when the line is whole and clean; an assistant, a lookalike bot, a bot with another
    # address and a line that is folded or padded refuse. The older assertion, that every
    # person refuses, was the defect: GitHub writes that trailer on a two-author squash.
    key = "-".join(("Co", "authored", "by"))  # noqa: FLY002
    bot = f"{key}: dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>"
    person = f"{key}: A Person <person@example.invalid>"
    for allowed in (bot, person):
        if message_marks(f"chore: x\n\n{allowed}\n"):
            cannot("the co-author rule refused a whole clean line of an allowed account")
    for other in (f"{key}: {assistant} <noreply@example.invalid>",
                  f"{key}: dependabot[bot] <someone@example.invalid>",
                  f"{key}: A Person\n <person@example.invalid>",
                  f"{person} ",
                  f"{bot} {assistant}"):
        if not message_marks(f"chore: x\n\n{bot}\n{person}\n{other}\n"):
            cannot("the co-author rule passed a line that is not an allowed whole clean line")
    print("selftest: the mark table, the word table, the heading and trailer rules all fire")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--history", action="store_true",
                        help="read the commits this change lands (range mode)")
    parser.add_argument("--full", action="store_true",
                        help="with --history: read every blob and every commit of every ref")
    args = parser.parse_args(argv[1:])

    if args.full and not args.history:
        cannot("--full only widens --history")
    if args.selftest:
        return selftest()

    selftest()

    if args.history:
        return check_history_in(full=args.full)

    failures = 0
    checked = 0
    for name in tracked_files():
        if name in EXEMPT or name == "scripts/docs-style-gate.py":
            continue
        path = HERE / name
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        checked += 1
        if marks_in(CLIENT_PRODUCT_RE.sub(" ", text)):
            print(f"{name}: carries an authorship mark; rewrite the prose")
            failures += 1
        for number, finding in style_findings(name, text):
            print(f"{name}:{number}: {finding}")
            failures += 1

    if failures:
        print(f"\n{failures} finding(s) over {checked} tracked file(s)")
        return 1
    print(f"docs-style-gate: {checked} tracked files carry no mark and no banned form")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
