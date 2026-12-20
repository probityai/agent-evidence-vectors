#!/usr/bin/env python3
"""Refuse a tracked file that references a host or an address this repository does not publish.

This bundle was derived from a working tree that is not published, and the
derivation deleted every reference to a host, a path and an internal identifier
belonging to that tree. A deletion holds for exactly as long as nobody puts one
back, and the way one comes back is not a decision: it is a paragraph copied
across, a comment restored from an older revision, a generator whose header still
carries the URL it was written under.

So the check here is a POSITIVE one. Every hostname any tracked file mentions must
appear in the allowlist below, or be a name RFC 2606 reserves so that a document
can carry a host that resolves to nobody; every local filesystem path and mail
address is refused outright. A negative check would have to spell the strings it forbids,
which puts them in the repository that must not carry them; this one never names
anything it is protecting against, and it catches a host nobody thought to forbid.

    scripts/host-allowlist-gate.py
    scripts/host-allowlist-gate.py --list      # what was seen, and how often

Exit codes:
    0  every referenced host is on the allowlist and no local path or address
       appears
    1  at least one reference is not allowed; each is printed with its file, its
       line number and the line
    2  could not check: this is not a git checkout, or `git ls-files` returned
       nothing, which is a broken read and never a clean one
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent

# Hosts this repository is allowed to name. Add one only when the repository
# genuinely references it, and never to make a failure go away.
ALLOWED_HOSTS = frozenset(
    {
        # the predicate and its home
        "in-toto.io",
        # identity-provider issuer hosts the issuer-pin tests derive the provider from
        "example.okta.com",
        "login.microsoftonline.com",
        "github.com",
        # the hosts the done receipt predicate type is minted on, before and after the
        # identifier host moves (spec/identifiers/HOSTS.md in agent-evidence-vectors)
        "probityai.github.io",
        "probityai.org",
        "raw.githubusercontent.com",
        "doi.org",
        "orcid.org",
        # the advisory database the engine gate resolves the pins against
        "api.osv.dev",
        # the engines
        "openpolicyagent.org",
        "www.openpolicyagent.org",
        "kyverno.io",
        "policies.kyverno.io",
        "release.kyverno.io",
        "policy.sigstore.dev",
        "sigstore.dev",
        "www.sigstore.dev",
        "cuelang.org",
        "cue-lang.org",
        # the CycloneDX schema namespace the digest check parses BOMs under
        "cyclonedx.org",
        # the SPDX 3 context and license namespace the coverage check parses
        "spdx.org",
        # kubernetes api groups and schema hosts that appear in manifests
        "kubernetes.io",
        "apps.kubernetes.io",
        "json-schema.org",
        # license and citation
        "www.apache.org",
        "apache.org",
        "citation-file-format.github.io",
        # the specification vocabulary
        "www.w3.org",
        "www.rfc-editor.org",
        "datatracker.ietf.org",
        # a registry host in a sample manifest
        "ghcr.io",
        # the client documentation the generated allowlist formats are written from
        "code.claude.com",
        "cursor.com",
        "docs.windsurf.com",
        "docs.github.com",
        # the registry server.json schema namespace the generated registry files carry
        "static.modelcontextprotocol.io",
        # the PyPI integrity API the Python README's release check reads provenance from
        "pypi.org",
    }
)

# RFC 2606 reserves names that exist so a document can name a host or an address
# without naming anything real: the top-level domains .test, .example, .invalid
# and .localhost (section 2), and the second-level names example.com, example.net
# and example.org (section 3). None of them resolves to anybody, by IETF
# reservation rather than by anyone's promise, and not resolving to anybody is
# exactly the property this gate spends its effort establishing. So a reference
# under one of those names is admitted BY RULE, and a file that needs a host or an
# address to prove a rule with has a correct name to reach for.
#
# The permit is on the SHAPE OF THE NAME and never on the file that carries it,
# which is what makes it narrower than the path exemption it replaced. Nothing
# below asks which file a line sits in: an ordinary document may name
# example.invalid, and a self-test naming a host that is not reserved is refused
# exactly like any other line would be. Every admission is counted and printed, so
# the permit can be read off a passing run rather than inferred from the source.
RESERVED_NAME_RE = re.compile(
    r"(?:^|\.)(?:test|example|invalid|localhost)\Z"
    r"|(?:^|\.)example\.(?:com|net|org)\Z",
    re.IGNORECASE,
)

# A backslash before a dot is a regular-expression escape (an allowlist pattern
# such as https://mcp\\.example\\.com), so it belongs to the host and is removed.
URL_RE = re.compile(r"\b(?:https?|ftp)://((?:[A-Za-z0-9._~%-]|\\+(?=\.))+(?::[0-9]+)?)")
# A bare hostname carrying a public suffix, outside a URL. Deliberately narrow:
# it must have at least two labels and end in letters, so version strings, file
# names and digests do not register as hosts.
BARE_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9@._/-])"
    r"((?:[a-z0-9][a-z0-9-]*\.)+(?:dev|com|io|org|net|ai|app|sh|cloud|xyz|co))"
    r"(?![A-Za-z0-9_-])"
)
MAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LOCAL_PATH_RE = re.compile(r"(?<![A-Za-z0-9])(?:/home/|/Users/|/mnt/|/blue/|~/)")

# File names, not hosts. A bare-host match against one of these is the regex
# being too eager rather than a reference, so they are removed before matching.
NOT_A_HOST = re.compile(
    r"\b[A-Za-z0-9_.-]+\.(?:json|yaml|yml|md|py|rego|cff|txt|pub|sh|toml|lock|cfg|ini|ts|go|mod|sum)\b"
)

# Where the allowlist itself lives, plus anything binary enough that a line is
# not a meaningful unit. The allowlist file is skipped because a list of allowed
# hosts is a list of hosts, and checking it against itself measures nothing.
SKIP = {
    "scripts/host-allowlist-gate.py",
    # The same argument as the line above, for two more instruments: the package's
    # copy of the identity scanner and its permit test, which asserts which
    # repository URLs pass and can only do so by containing them. Each is a file
    # whose subject IS the thing this gate looks for. Both copies are deleted when
    # the package moves to the repository root's one scanner, and these two entries
    # go with them.
    "scripts/pre-push-identity-scan.py",
    "scripts/pre-push-identity-scan-test.py",
}

# THE PER-LINE MARKER. The commit-message hook proves its refusals with example
# messages, and one of them names an organisational mail address, which this gate
# exists to refuse. A whole-file skip blanked the hook's other lines to save that one
# line, so the file is read now and the one line carries a marker instead. The
# marker is a bound and never a bypass: it is honoured in ONE named file, exactly
# MARKER_COUNT times, only for the mail-address rule (a host or a local path on a
# marked line still refuses) and only for the address whose digest is pinned below
# (a second address on a marked line still refuses), a marker in any other file is
# refused, a different count in the named file is refused, the named file must read
# as text (a file that cannot be read is refused, never skipped past the count), and
# every run that reads the file prints the count it honoured.
MARKER = "host-gate-mail-fixture"
MARKER_FILE = ".githooks/commit-msg"
MARKER_COUNT = 1
# sha256 of the lower-cased address the marked line may carry. A digest, because
# this file is read by the gate it holds and must not spell the address.
MARKER_ADDRESSES = frozenset({"cd29c5ac348a026a3ec5286890908fffb5bf6ab77f20672171be323a70c95026"})

# `git@host:owner/repo`, the way git writes an SSH remote, is not a mail address:
# the git user is not a mailbox. Its HOST is judged like any other host, so a remote
# to a host that is not allowed still refuses, as a host. Only this exact shape is
# set aside for the mail rule: the user `git`, a host, a colon, one owner and one
# repository (with an optional `.git`), then the end of the word. Any other user,
# a path of one segment or of three, or text after the colon that is not a path,
# leaves a mail address, and `jane@<allowed host>:security` is judged as mail.
SSH_REMOTE_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])git@(?P<host>[A-Za-z0-9.-]+\.[A-Za-z]{2,}):"
    r"[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*?(?:\.git)?"
    r"(?=[.,;:)\]'\"`>]?(?:\s|$))"
)

# A citation file carries the author's address because the format requires one,
# and a repository with no contact is worse than one with a personal address. So
# the address is permitted THERE and nowhere else, and its domain is still
# checked: the failure this whole file guards against is an organisational
# address arriving where a personal one belongs.
MAIL_ALLOWED_IN = {"CITATION.cff"}
MAIL_ALLOWED_DOMAINS = frozenset({"gmail.com"})
BINARYISH_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".gz", ".zip"}


def listing_mark(host: str) -> str:
    """How `host` reached a passing run: on the allowlist, by rule, or not at all."""
    if host in ALLOWED_HOSTS:
        return " "
    if RESERVED_NAME_RE.search(host):
        return "~"
    return "!"


def reserved_report(hosts: Counter[str], mail: Counter[str]) -> str | None:
    """One line naming every reference the reserved-name rule admitted, or None."""
    if not hosts and not mail:
        return None
    parts = []
    for label, counter in (("host reference(s)", hosts), ("mail address(es)", mail)):
        if counter:
            spelled = ", ".join(f"{n} x{c}" for n, c in sorted(counter.items()))
            parts.append(f"{sum(counter.values())} {label} ({spelled})")
    return (
        "host-allowlist-gate: admitted under the RFC 2606 reserved-name rule: "
        + " and ".join(parts)
    )


def passing_summary(scanned: int, seen: Counter[str], reserved_hosts: Counter[str]) -> str:
    """The line a clean run ends on, saying how each host was admitted.

    It used to say every host was on the allowlist. With the rule in place that is
    not what a pass means, and a summary overstating its own check is the defect
    this gate exists to catch in prose.
    """
    if reserved_hosts:
        how = (
            f"{len(seen) - len(reserved_hosts)} on the allowlist and the rest "
            "reserved by RFC 2606"
        )
    else:
        how = "every one on the allowlist"
    return (
        f"host-allowlist-gate: {scanned} tracked file(s), {len(seen)} distinct host(s), "
        f"{how}, no unreserved mail address and no local path."
    )


def cannot(msg: str) -> None:
    print(f"host-allowlist-gate: COULD NOT CHECK -- {msg}", file=sys.stderr)
    raise SystemExit(2)


def tracked_files() -> list[str]:
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=HERE,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        cannot(f"could not run git: {exc}")
    if proc.returncode != 0:
        cannot(f"git ls-files exited {proc.returncode}: {proc.stderr.decode().strip()}")
    names = [n for n in proc.stdout.decode("utf-8").split("\0") if n]
    if not names:
        cannot(
            "git ls-files listed no files. A repository of zero files passes every "
            "check here vacuously, which is why an empty listing is a refusal."
        )
    return names


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="print every host seen")
    args = parser.parse_args(argv[1:])

    problems: list[str] = []
    seen: Counter[str] = Counter()
    # What the reserved-name rule let through, by the name that carried it, with
    # hosts and addresses apart: the listing below counts hosts, so one total
    # covering both would read as a contradiction of it. Kept at all so a passing
    # run can say what it admitted -- an exemption nobody can read off the output
    # is the kind that grows.
    reserved_hosts: Counter[str] = Counter()
    reserved_mail: Counter[str] = Counter()
    scanned = 0
    marked_lines: Counter[str] = Counter()
    read_names: set[str] = set()

    for name in tracked_files():
        if name in SKIP or Path(name).suffix.lower() in BINARYISH_SUFFIXES:
            continue
        path = HERE / name
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            if name == MARKER_FILE:
                problems.append(f"{name}: the file that holds the marker cannot be read: {exc}")
            continue
        scanned += 1
        read_names.add(name)
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = NOT_A_HOST.sub(" ", line)
            hosts = {
                m.group(1).replace("\\", "").split(":")[0].lower() for m in URL_RE.finditer(line)
            }
            hosts |= {m.group(1).lower() for m in BARE_HOST_RE.finditer(stripped)}
            hosts |= {m.group("host").lower() for m in SSH_REMOTE_RE.finditer(line)}
            marked = MARKER in line
            if marked:
                marked_lines[name] += 1
                if name != MARKER_FILE:
                    problems.append(f"{name}:{lineno}: the marker counts in {MARKER_FILE} only")
            for host in hosts:
                seen[host] += 1
                if host in ALLOWED_HOSTS:
                    continue
                if RESERVED_NAME_RE.search(host):
                    reserved_hosts[host] += 1
                    continue
                problems.append(f"{name}:{lineno}: host {host!r} is not allowed: {line.strip()}")
            for m in MAIL_RE.finditer(SSH_REMOTE_RE.sub(" ", line)):
                address = m.group(0)
                if (marked and name == MARKER_FILE and hashlib.sha256(
                        address.lower().encode("utf-8")).hexdigest() in MARKER_ADDRESSES):
                    continue
                domain = address.rsplit("@", 1)[1].lower()
                if name in MAIL_ALLOWED_IN and domain in MAIL_ALLOWED_DOMAINS:
                    continue
                # An address under a reserved name is a fixture and cannot be a
                # contact: RFC 2606 guarantees the domain is nobody's. The check
                # this gate exists for -- an organisational address arriving where
                # a personal one belongs -- is untouched, because an
                # organisational address has a domain that resolves.
                if RESERVED_NAME_RE.search(domain):
                    reserved_mail[domain] += 1
                    continue
                problems.append(f"{name}:{lineno}: mail address {address!r}: {line.strip()}")
            if LOCAL_PATH_RE.search(line):
                problems.append(f"{name}:{lineno}: local filesystem path: {line.strip()}")

    if MARKER_FILE in read_names:
        honoured = marked_lines[MARKER_FILE]
        print(f"host-allowlist-gate: per-line marker: {honoured} marked line(s) in {MARKER_FILE} "
              f"(pinned: {MARKER_COUNT})")
        if honoured != MARKER_COUNT:
            problems.append(
                f"{MARKER_FILE}: {honoured} marked line(s), the pinned count is {MARKER_COUNT}"
            )

    if args.list:
        for host, count in sorted(seen.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"{listing_mark(host)} {count:5d}  {host}")

    # Printed whether or not --list was asked for, and whether or not the run
    # passes. The rule is the one way a reference reaches a passing run without
    # being named in the allowlist above, so a run that used it says so.
    admitted = reserved_report(reserved_hosts, reserved_mail)
    if admitted:
        print(admitted)

    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        print(
            f"\nhost-allowlist-gate: {len(problems)} disallowed reference(s) across "
            f"{scanned} tracked file(s).",
            file=sys.stderr,
        )
        return 1

    print(passing_summary(scanned, seen, reserved_hosts))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
