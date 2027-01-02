#!/usr/bin/env python3
"""Refuse any tracked file containing a word from the salted-hash sidecar.

Companion to the commit-msg hook: the hook covers commit messages, this covers
file contents. Both read `.githooks/commit-msg.forbidden-words`, so there is
one list and no way for the two surfaces to drift apart.

    scripts/forbidden-word-scan.py            # every tracked file
    scripts/forbidden-word-scan.py path ...   # only these

Exit codes are three-valued on purpose, because "found nothing" and "could not
look" must never print the same way:

    0  scanned, nothing found
    1  scanned, at least one hit
    2  did not scan -- missing, malformed or damaged sidecar, or git unavailable

A missing sidecar is exit 2, not exit 0. A guard whose rule list failed to load
has not verified anything, and reporting that as clean is how a check quietly
stops being a check. This one scans its own rule file too: there is no plaintext
in it to exempt, which is the whole reason the list is hashed.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

# A sibling module in this directory, resolved from this file and never from
# the caller's path, the same way scripts/forcing-gate.py reaches
# scripts/_lockfile.py. The sidecar loader below is still a copy and not an
# import, for the reason its own comment gives.
sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    from _decoding import GUARD_MATERIAL, GUARD_SPANS, views  # noqa: E402
except ImportError as exc:
    # An import failure ends a Python process with status 1, which here means a hit.
    print(f"forbidden-word-scan: the decoder next to this file did not load: {exc}",
          file=sys.stderr)
    raise SystemExit(2) from exc

HOOK_DIR = Path(__file__).resolve().parent.parent / ".githooks"
SIDECAR = HOOK_DIR / "commit-msg.forbidden-words"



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


def tracked_files() -> list[Path]:
    done = subprocess.run(
        ["git", "ls-files", "-z"], capture_output=True, check=False
    )
    if done.returncode != 0:
        print(
            f"forbidden-word-scan: git ls-files failed: "
            f"{done.stderr.decode('utf-8', 'replace').strip()}",
            file=sys.stderr,
        )
        raise SystemExit(2)
    names = done.stdout.decode("utf-8", "surrogateescape").split("\0")
    return [Path(n) for n in names if n]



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
        print(f"forbidden-word-scan: no permit sidecar at {PERMIT_SIDECAR}", file=sys.stderr)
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

# The spans exempt from the decoding step are the hex forms of PUBLIC names, for
# the reason `_decoding.material` gives. This scan reads every tracked file, so
# the spans it meets are not only its own, which is why the declared set is
# shared. No private name is among them: those are digests, and digests need no
# exemption.
if OWNER_SPAN not in GUARD_SPANS:
    print(
        "forbidden-word-scan: this file's rule span is not declared in "
        "_decoding.GUARD_SPANS; add it there so every guard exempts it alike",
        file=sys.stderr,
    )
    raise SystemExit(2)


# HOW A PERMIT APPLIES, the same in all three readers. The words are looked up in
# the text as written, and a permit drops a hit only when ONE permitted span covers
# the whole window that hit. Blanking the spans first, as this file once did, changed
# the text beside them: a hit that a span covered only in part was
# no longer found.
def permitted_spans(text: str) -> list[tuple[int, int]]:
    """The (start, end) of every permit match in `text`, one span per match."""
    return [
        match.span() for pattern in PERMITS for match in pattern.finditer(text)
        if match.end() > match.start()
    ]


def _covered(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(low <= start and end <= high for low, high in spans)


def outside_permits(haystack: str, width: int, window: bytes,
                    spans: list[tuple[int, int]]) -> bool:
    """Whether one place `window` occurs in `haystack` is not covered by a permitted span."""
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


def windows(haystack: str, width: int) -> list[bytes]:
    """The UTF-8 bytes of every `width`-character window of `haystack`, in order.

    An ASCII line is one byte per character, so its windows are slices of one
    encoding; any other line is encoded window by window, as before. Both give
    exactly the bytes `haystack[start:start + width].encode()` gives.
    """
    if haystack.isascii():
        encoded = haystack.encode("ascii")
        return [encoded[start : start + width] for start in range(0, len(encoded) - width + 1)]
    return [
        haystack[start : start + width].encode("utf-8")
        for start in range(0, len(haystack) - width + 1)
    ]


def raw_digests(table: dict[str, str]) -> dict[bytes, str]:
    """The sidecar table keyed by the 32 bytes each hex digest spells."""
    return {bytes.fromhex(digest): label for digest, label in table.items()}


def labels(
    line: str, salt: str, nocase_lengths: list[int], cased_lengths: list[int],
    raw_table: dict[bytes, str],
) -> list[str]:
    """Every sidecar label whose word occurs in `line` outside the permits, each once.

    Two passes: case-insensitive entries are probed against the lowercased line,
    case-sensitive ones against the line as written. Folding both into one pass
    would make an all-caps marker match ordinary lower-case prose.

    The digest is compared as raw bytes against `raw_digests(table)`, which is
    the same comparison without formatting a hex string for every window.
    """
    salt_bytes = salt.encode("utf-8")
    found: list[str] = []
    reported: set[bytes] = set()
    for haystack, lengths in ((line.lower(), nocase_lengths), (line, cased_lengths)):
        # Taken on the string the windows slide over: lowering can change a length.
        spans = permitted_spans(haystack)
        for width in lengths:
            # Distinct windows only: filler of one repeated character has a
            # handful, and hashing each of a million equal ones answers nothing.
            for window in dict.fromkeys(windows(haystack, width)):
                digest = hashlib.sha256(salt_bytes + window).digest()
                label = raw_table.get(digest)
                if label is None or digest in reported:
                    continue
                if spans and not outside_permits(haystack, width, window, spans):
                    continue
                reported.add(digest)
                found.append(label)
    return found


def readings(line: str) -> list[tuple[str, str]]:
    """One line as (where it sits, text to match), raw first and then decoded.

    A forbidden word inside a base64 payload is in this repository's tracked
    CONTENT exactly as much as one in its prose, and this scan used to read past
    it: signed statements carry their payload encoded, and signed statements are
    what this repository publishes. `_decoding.views` decodes base64 in both
    alphabets padded or not, hex and percent-encoding, and follows nesting, so
    the sidecar words are probed against every layer. The layers crossed are
    printed with the finding; the word never is.
    """
    decoded = views(line, GUARD_MATERIAL)
    return [("", line), *((f" [{layers}]", text) for layers, text in decoded)]


def main(argv: list[str], words: Path | None = None) -> int:
    """Scan what `argv` names, or the tracked tree. `words` is a rule list for a caller in
    Python: no option and no environment variable sets it."""
    salt, nocase_lengths, cased_lengths, table = load(words or SIDECAR)
    raw_table = raw_digests(table)
    targets = [Path(a) for a in argv[1:]] or tracked_files()

    # The labels of a reading depend on the reading and on the sidecar, which is
    # loaded once above, so a reading met again is answered from the first time
    # it was scanned. Most lines of the tracked tree repeat a line already read
    # (the commit that added this memo records the measurement). Every hit is
    # still printed at every place it occurs.
    seen: dict[str, list[str]] = {}
    hits = 0
    scanned = 0
    for path in targets:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, IsADirectoryError):
            continue  # binary, gone, or a directory: nothing to tokenize
        scanned += 1
        for number, raw_line in enumerate(text.splitlines(), start=1):
            for where, reading in readings(raw_line):
                found = seen.get(reading)
                if found is None:
                    found = labels(reading, salt, nocase_lengths, cased_lengths, raw_table)
                    seen[reading] = found
                for label in found:
                    hits += 1
                    # The word is never echoed. Printing it would reproduce the
                    # string into CI logs and scrollback -- committing, in the
                    # failure report, the exact leak the rule exists to prevent.
                    print(f"{path}:{number}{where}: {label} (word withheld)")

    if hits:
        print(
            f"forbidden-word-scan: {hits} hit(s) across {scanned} file(s). "
            "Names on the private list are refused here.",
            file=sys.stderr,
        )
        return 1
    print(f"forbidden-word-scan: {scanned} file(s) scanned, clean")
    return 0


def entry(argv: list[str]) -> int:
    """Run `main`, and turn any failure that is not a verdict into exit 2, never the 1 of a hit."""
    try:
        return main(argv)
    except Exception as exc:  # noqa: BLE001 - every other failure is a "could not look"
        print(f"forbidden-word-scan: stopped without a verdict: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(entry(sys.argv))
