#!/usr/bin/env python3
"""Hold every sibling repository this repository's CI reads to one pinned commit.

Usage: see USAGE below (kept out of the docstring so ``python -OO`` still prints it).

WHY THIS EXISTS. ci__python checked out probityai/probity with no ``ref:``, so it read the
sibling's default-branch head. On 28 Nov 2026 one probity commit (probityai/probity#467) named a
new identifier in a test; from then on every merge group failed the identifier gate on a change
none of its pull requests made (20 red groups over 8 pull requests that day). A sibling's head
reaches CI here only through a pull request that moves its line in sibling-pins.toml, which the
scheduled canary opens after testing that head.

THE LINT. A sibling is every repository but this one. It reads every workflow that can gate a
merge (one triggered by pull_request, pull_request_target, merge_group, push or workflow_call)
and every action file those can run: ``action.yml`` at the root, under .github/actions and at
each local ``uses:`` target.

1. ``uses:`` on a job or a step that names a sibling names a 40-character commit; a
   ``docker://`` image, a job container or a service image on ghcr.io names an ``@sha256:`` digest.
2. A step whose ``with:`` names a sibling as ``repository`` (actions/checkout, or any other
   action, in any letter case) names a pinned ``ref``, and a sibling checkout names a ``path``
   other than the root, so it cannot replace the tree under test.
3. A ``run:`` step that reads a sibling's content reads it at a commit. Read: a
   ``git+`` requirement; a clone URL given to git, gh, cargo or anything else; an archive,
   tarball, zipball, raw, codeload, contents or release URL; a ``gh`` clone or download; a Go
   module at a branch or ``@latest``; a ``github:`` package. A clone passes when the next
   command that names its directory checks out a commit there. A repository named by a
   variable the lint cannot resolve is a sibling.

A PINNED VALUE is a 40-character commit; ``${{ matrix.KEY }}`` where every combination the
job's matrix can build gives KEY a commit; or ``${{ steps.sibling-pins.outputs.NAME }}`` after
the step ``sibling-pins`` of the same job, where sibling-pins.toml pins NAME for the repository
being read. That step runs exactly ``python3 scripts/sibling-pins.py outputs`` with nothing
that could change what it runs, so what it writes is what this tree commits. In a ``run:``, a
variable is pinned when the workflow, job or step ``env``, or one literal assignment in that
script, gives it such a value.

A workflow with none of the gating triggers (schedule or a manual run only) cannot hold a merge,
so it may read a head; that is the canary's place. For rule 3 the same holds for a job whose
``if:`` is true only on schedule or workflow_dispatch, except that a ``git+`` requirement still
needs its commit there; a condition the lint cannot prove to be one is gating.

WHAT IT DOES NOT SEE. It reads the text of workflows and actions. It does not follow a script a
step calls, and a URL assembled by a program at run time is not in that text. It is a guard
against an edit that reads a sibling's head, not a sandbox against code written to evade it: a
pull request that can edit a workflow can also edit this file.

Exit 0 when everything is pinned, 1 on a finding (each printed on its own line), 2 when a file
could not be read. ``set``, ``get`` and ``outputs`` exit 2 on an unknown name, a malformed
commit, or an ``outputs`` run with no GITHUB_OUTPUT.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

USAGE = """\
    sibling-pins.py get NAME            print the commit sibling-pins.toml pins for NAME
    sibling-pins.py outputs             write every pin to $GITHUB_OUTPUT as NAME=COMMIT
    sibling-pins.py set NAME COMMIT     write COMMIT as NAME's pin (the canary's roll)
    sibling-pins.py lint [ROOT]         refuse an unpinned sibling input in a workflow or action"""
ROOT = Path(__file__).resolve().parent.parent
PINS = "sibling-pins.toml"
STEP_ID = "sibling-pins"
STEP_RUN = "python3 scripts/sibling-pins.py outputs"
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\Z")
SEMVER = re.compile(r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?\Z")
EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
PIN_OUTPUT = re.compile(r"steps\.sibling-pins\.outputs\.([A-Za-z0-9_-]+)\Z")
MATRIX = re.compile(r"matrix\.([A-Za-z0-9_-]+)\Z")
GATING = frozenset({"pull_request", "pull_request_target", "merge_group", "push", "workflow_call"})
NONGATING_IF = re.compile(r"github\.event_name\s*==\s*'(?:schedule|workflow_dispatch)'\Z")
# The placeholder a run: scan writes where a value is a pin or is this repository.
PINNED = "0" * 40

# One owner or repository segment, or a variable the lint could not resolve.
_SEG = r"(?:\$\{\{[^}]*\}\}|\$\{[^}]*\}|\$[A-Za-z_]\w*|[A-Za-z0-9_.-])+"
_REPO = rf"(?P<repo>{_SEG}/{_SEG}|\$\{{[^}}]*\}}|\$[A-Za-z_]\w*)"
_END = r"(?=[\s\"'`;|&)<>,\]]|\Z)"
_HOST = r"(?:(?:https?|git|ssh)://(?:[^/\s\"'@]*@)?(?:www\.)?github\.com[:/]|git@github\.com:)"

GIT_REQ = re.compile(rf"git\+(?:{_HOST}){_REPO}(?P<at>@[^#\s\"';|&)]*)?(?=[#\s\"';|&)]|\Z)", re.I)
CLONE_URL = re.compile(rf"(?<![+\w]){_HOST}{_REPO}/?{_END}", re.I)
_TAIL = r"(?P<tail>[^\s\"'`;|&)<>]*)"
WEB_CONTENT = re.compile(
    rf"github\.com/{_REPO}/(?P<kind>archive|zipball|tarball|raw|releases/latest|releases/download)"
    rf"(?:/{_TAIL})?",
    re.I,
)
RAW_CONTENT = re.compile(rf"raw\.githubusercontent\.com/{_REPO}/{_TAIL}", re.I)
CODELOAD = re.compile(
    rf"codeload\.github\.com/{_REPO}/(?:legacy\.)?(?:tar\.gz|zip|tarball|zipball)/{_TAIL}", re.I
)
API_CONTENT = re.compile(
    rf"(?<![\w.-])repos/{_REPO}/(?P<kind>tarball|zipball|contents|git|commits|branches|releases)"
    rf"(?![\w-])(?:/{_TAIL}|(?P<query>\?[^\s\"'`;|&)<>]*))?"
)
GH_VERB = re.compile(
    r"\bgh\s+(?P<verb>repo\s+clone|release\s+download|run\s+download)\b(?P<args>.*)"
)
GO_MODULE = re.compile(
    rf"\bgo\s+(?:install|get|run)\b[^\n;|&]*?\bgithub\.com/{_REPO}(?:/[^\s@\"']*)?@(?P<at>[^\s\"';|&)]+)"
)
NPM_GITHUB = re.compile(rf"(?<![\w.-])github:{_REPO}(?:#(?P<at>[^\s\"';|&)]+))?")
ASSIGN = re.compile(
    r"(?:^|[;&|]\s*|\n\s*)(?:(?:export|readonly|local|declare)\s+)?([A-Za-z_]\w*)=([^\s;&|]*)"
)
READS_NAME = re.compile(
    r"\b(?:read|mapfile|readarray)\b[^\n;|&]*\b([A-Za-z_]\w*)\b|\bfor\s+([A-Za-z_]\w*)\s+in\b"
)
GIT_REMOTE_VERB = re.compile(
    r"\bgit\b(?:\s+-[cC]\s+\S+)*\s+(?:fetch|pull|ls-remote)\b(?P<args>[^\n;|&]*)"
)
GIT_CLONE = re.compile(
    r"\bgit\b(?:\s+-[cC]\s+\S+)*\s+(?:clone|submodule\s+add)\b(?P<args>[^\n;|&]*)"
)
# Options of git clone that take the next word as their value.
CLONE_VALUE = frozenset(
    {
        "-b",
        "--branch",
        "--depth",
        "-o",
        "--origin",
        "--filter",
        "--reference",
        "-j",
        "--jobs",
        "--config",
        "-c",
        "--separate-git-dir",
        "--template",
        "-u",
        "--upload-pack",
        "--server-option",
        "--shallow-since",
        "--shallow-exclude",
        "--bundle-uri",
    }
)


class Unreadable(Exception):
    """A pin file, workflow or action could not be read, so nothing was judged."""


@dataclass(frozen=True)
class Pin:
    repository: str
    commit: str


def _file_commit(root: Path, name: str, repository: str, relative: str) -> str:
    """The commit a committed JSON pin file names, checked against the entry's repository."""
    try:
        data = json.loads((root / relative).read_text(encoding="utf-8"))
        named, commit = data.get("repository", repository), data["commit"]
    except (OSError, ValueError, KeyError, AttributeError) as exc:
        raise Unreadable(f"{PINS}: sibling.{name}: {relative}: {exc!r}") from exc
    if str(named).lower() != repository.lower():
        raise Unreadable(f"{PINS}: sibling.{name}: {relative} pins {named!r}, not {repository}")
    return str(commit)


def read_pins(root: Path = ROOT) -> tuple[str, dict[str, Pin]]:
    """(this repository, {sibling name: pin}) from sibling-pins.toml.

    An entry holds ``commit``, or ``file``: a committed JSON file whose ``commit`` is the pin,
    for a sibling whose checks read that file too.
    """
    try:
        data = tomllib.loads((root / PINS).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise Unreadable(f"{PINS}: {exc}") from exc
    pins: dict[str, Pin] = {}
    for name, entry in data.get("sibling", {}).items():
        if not isinstance(entry, dict) or ("commit" in entry) == ("file" in entry):
            raise Unreadable(f"{PINS}: sibling.{name} needs exactly one of commit and file")
        repository = str(entry.get("repository", ""))
        commit = str(entry.get("commit", ""))
        if "file" in entry:
            commit = _file_commit(root, name, repository, str(entry["file"]))
        if not COMMIT.match(commit):
            raise Unreadable(
                f"{PINS}: sibling.{name}.commit is not a 40-character commit: {commit!r}"
            )
        pins[name] = Pin(repository, commit)
    return str(data.get("repository", "")), pins


def load_pins(root: Path = ROOT) -> tuple[str, dict[str, str]]:
    """(this repository, {sibling name: pinned commit})."""
    repository, pins = read_pins(root)
    return repository, {name: pin.commit for name, pin in pins.items()}


def write_outputs(output: str, root: Path = ROOT) -> None:
    """Append NAME=COMMIT for every pin to the step's output file."""
    lines = "".join(f"{name}={commit}\n" for name, commit in load_pins(root)[1].items())
    if not output:
        raise Unreadable("GITHUB_OUTPUT is not set")
    with open(output, "a", encoding="utf-8") as handle:
        handle.write(lines)


def set_pin(name: str, commit: str, root: Path = ROOT) -> None:
    """Rewrite NAME's commit line in place, keeping every comment and every other line."""
    if not COMMIT.match(commit):
        raise Unreadable(f"not a 40-character commit: {commit!r}")
    path = root / PINS
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    header, inside, done = f"[sibling.{name}]", False, False
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("["):
            inside = stripped == header
        elif inside and re.match(r"^commit\s*=", stripped):
            lines[i] = f'commit = "{commit}"\n'
            done = True
    if not done:
        raise Unreadable(f"{PINS}: no commit line under {header}")
    path.write_text("".join(lines), encoding="utf-8")
    load_pins(root)


def triggers(doc: dict[Any, Any]) -> set[str]:
    # PyYAML reads the bare key `on` as the boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(v) for v in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _split_top(expr: str, operator: str) -> list[str]:
    """EXPR split on OPERATOR outside every parenthesis and string."""
    parts, depth, quoted, start, i = [], 0, False, 0, 0
    while i < len(expr):
        char = expr[i]
        if char == "'":
            quoted = not quoted
        elif not quoted and char in "()":
            depth += 1 if char == "(" else -1
        elif not quoted and depth == 0 and expr.startswith(operator, i):
            parts.append(expr[start:i])
            start = i = i + len(operator)
            continue
        i += 1
    return [*parts, expr[start:]]


def cannot_gate(condition: str) -> bool:
    """True only when CONDITION holds on schedule or workflow_dispatch and on no other event."""
    expr = condition.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    either = _split_top(expr, "||")
    if len(either) > 1:
        return all(cannot_gate(part) for part in either)
    both = _split_top(expr, "&&")
    if len(both) > 1:
        return any(cannot_gate(part) for part in both)
    if expr.startswith("(") and expr.endswith(")"):
        return cannot_gate(expr[1:-1])
    return bool(NONGATING_IF.match(expr))


def matrix_pins(job: Mapping[str, Any], key: str) -> bool:
    """True when every combination the job's matrix can build gives KEY a commit."""
    matrix = (job.get("strategy") or {}).get("matrix")
    if not isinstance(matrix, dict):
        return False
    include = matrix.get("include", [])
    if not isinstance(include, list):
        return False
    axes = {k: v for k, v in matrix.items() if k not in ("include", "exclude")}
    given = [e.get(key) if isinstance(e, dict) else None for e in include]
    # An include entry can add a combination of its own, so each one gives KEY.
    if not all(isinstance(v, str) and COMMIT.match(v) for v in given):
        return False
    if key not in axes:
        # Another axis builds combinations no include entry is sure to reach.
        return not axes and bool(include)
    values = axes[key]
    return (
        isinstance(values, list)
        and bool(values)
        and all(isinstance(v, str) and COMMIT.match(v) for v in values)
    )


@dataclass
class Context:
    """What one job, or one composite action, can pin a value with."""

    self_repo: str
    pins: dict[str, Pin]
    job: Mapping[str, Any]
    env: Mapping[str, Any]
    defaults: bool = False
    gating: bool = True
    composite: bool = False

    def is_self(self, repo: str) -> bool:
        repo = repo.strip().removesuffix(".git")
        return repo.lower() == self.self_repo.lower() or repo in (
            "${{ github.repository }}",
            "$GITHUB_REPOSITORY",
            "${GITHUB_REPOSITORY}",
        )

    def why_not_pinned(self, value: str, repo: str, pins_read: bool) -> str | None:
        """None when VALUE reads REPO at a commit this tree holds, else why not."""
        value = value.strip()
        if COMMIT.match(value):
            return None
        whole = EXPR.fullmatch(value)
        inner = whole.group(1) if whole else ""
        if matrix := MATRIX.match(inner):
            if matrix_pins(self.job, matrix.group(1)):
                return None
            return f"reads matrix.{matrix.group(1)}, which some combination leaves unpinned"
        if output := PIN_OUTPUT.match(inner):
            name = output.group(1)
            if not pins_read:
                return f"reads steps.{STEP_ID}, which is not an earlier step of the job"
            if name not in self.pins:
                return f"reads sibling {name!r}, which {PINS} does not pin"
            named = self.pins[name].repository
            if "$" not in repo and named.lower() != repo.lower().removesuffix(".git"):
                return f"reads the pin of {named}, not of {repo}"
            return None
        return f"is not a 40-character commit, a matrix of commits or a steps.{STEP_ID} output"


def _pins_step(label: str, step: Mapping[str, Any], context: Context) -> list[str]:
    """The step every pin output comes from runs the committed command and nothing else."""
    allowed = {"name", "id", "run"} | ({"shell"} if context.composite else set())
    findings = []
    if extra := sorted(str(k) for k in set(step) - allowed):
        findings.append(f"{label}: the {STEP_ID} step may not set {', '.join(extra)}")
    if context.composite and step.get("shell") != "bash":
        findings.append(f"{label}: the {STEP_ID} step runs in bash")
    if str(step.get("run", "")).strip() != STEP_RUN:
        findings.append(f"{label}: the {STEP_ID} step must run exactly {STEP_RUN!r}")
    if context.defaults:
        findings.append(f"{label}: defaults.run changes what the {STEP_ID} step runs")
    return findings


def _uses(label: str, uses: str, context: Context) -> list[str]:
    uses = uses.strip()
    if uses.startswith("./"):
        return []
    if uses.startswith("docker://"):
        return [] if DIGEST.search(uses) else [f"{label}: uses {uses!r} names no sha256 digest"]
    target, _, ref = uses.partition("@")
    repo = "/".join(target.split("/")[:2])
    if context.is_self(repo) or COMMIT.match(ref):
        return []
    return [f"{label}: uses {uses!r} reads {repo} at a ref that is not a 40-character commit"]


def _with(label: str, step: Mapping[str, Any], context: Context, pins_read: bool) -> list[str]:
    given = step.get("with") or {}
    # An action's input names are read in any letter case.
    inputs = {str(k).lower(): str(v).strip() for k, v in given.items()}
    repo = inputs.get("repository", "")
    if not repo or context.is_self(repo):
        return []
    findings = []
    ref = inputs.get("ref", "")
    if not ref:
        findings.append(f"{label}: checkout of {repo} has no ref:, so it reads the sibling's head")
    elif why := context.why_not_pinned(ref, repo, pins_read):
        findings.append(f"{label}: checkout of {repo} at ref {ref!r} {why}")
    if str(step.get("uses", "")).lower().startswith("actions/checkout@"):
        parts = [p for p in inputs.get("path", "").split("/") if p not in ("", ".")]
        if not parts or ".." in parts:
            findings.append(f"{label}: checkout of {repo} needs a path: below the root")
    return findings


def _known_value(value: str, context: Context, pins_read: bool) -> str | None:
    """What a variable holding VALUE may be replaced with, or None when it cannot be proved."""
    value = value.strip()
    if context.is_self(value):
        return context.self_repo
    if "${{" in value:
        return PINNED if context.why_not_pinned(value, "$any", pins_read) is None else None
    return None if re.search(r"[$`]", value) else value


def _fixed_variables(
    text: str, env: Mapping[str, Any], context: Context, pins_read: bool
) -> dict[str, str]:
    """The variables one script can only ever give one provable value."""
    values: dict[str, set[str | None]] = {}
    for name, value in env.items():
        values.setdefault(str(name), set()).add(_known_value(str(value), context, pins_read))
    for match in ASSIGN.finditer(text):
        raw = match.group(2).strip("\"'")
        found = _known_value(raw, context, pins_read) if raw else None
        values.setdefault(match.group(1), set()).add(found)
    for match in READS_NAME.finditer(text):
        values.setdefault(match.group(1) or match.group(2), set()).add(None)
    values.setdefault("GITHUB_REPOSITORY", {context.self_repo})
    fixed: dict[str, str] = {}
    for name, found_values in values.items():
        only = next(iter(found_values))
        if len(found_values) == 1 and only is not None:
            fixed[name] = only
    return fixed


def resolve_run(run: str, env: Mapping[str, Any], context: Context, pins_read: bool) -> str:
    """RUN with each value the lint can prove written in, and its continued lines joined.

    A pin becomes PINNED and this repository its own name. A name with two different values, or
    one that the script also reads from elsewhere, stays unresolved.
    """
    text = re.sub(r"\\\n\s*", " ", run)
    text = "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))
    fixed = _fixed_variables(text, env, context, pins_read)

    def variable(match: re.Match[str]) -> str:
        return fixed.get(match.group(1) or match.group(2), match.group(0))

    def expression(match: re.Match[str]) -> str:
        inner = match.group(1)
        if inner == "github.repository":
            return context.self_repo
        if inner.startswith("env."):
            return fixed.get(inner[4:], match.group(0))
        resolved = _known_value(match.group(0), context, pins_read)
        return match.group(0) if resolved is None else resolved

    text = EXPR.sub(expression, text)
    return re.sub(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))", variable, text)


def _words(args: str) -> list[str]:
    return [word.strip("\"'") for word in args.split()]


def _clone_directory(args: str) -> str | None:
    """The directory ``git clone ARGS`` writes, or None when it cannot be told."""
    words = _words(args)
    positional: list[str] = []
    skip = False
    for word in words:
        if skip:
            skip = False
        elif word in CLONE_VALUE:
            skip = True
        elif not word.startswith("-"):
            positional.append(word)
    if len(positional) >= 2:
        return positional[1]
    if positional:
        return positional[0].rstrip("/").removesuffix(".git").rsplit("/", 1)[-1] or None
    return None


def _checked_out_at_commit(rest: str, directory: str) -> bool:
    """True when the first later command naming DIRECTORY checks out a commit in it."""
    named = re.compile(rf"(?<![\w.-]){re.escape(directory)}(?![\w.-])")
    for command in re.split(r"\n|;|&&|\|\||\|", rest):
        if named.search(command):
            words = _words(command)
            if words[:3] != ["git", "-C", directory] or len(words) < 5:
                return False
            verb, args = words[3], words[4:]
            allowed = {
                "checkout": {"--detach", "-q", "--quiet", "-f"},
                "switch": {"--detach", "-q", "--quiet"},
                "reset": {"--hard", "-q", "--quiet"},
            }
            if verb not in allowed:
                return False
            plain = [a for a in args if a not in allowed[verb]]
            return len(plain) == 1 and bool(COMMIT.match(plain[0]))
    return False


def _clone_is_pinned(text: str, start: int, end: int) -> bool:
    """Whether the clone whose URL sits at [start, end) is read at a commit."""
    line_start = max(text.rfind(sep, 0, start) for sep in ("\n", ";", "&&", "||", "|")) + 1
    tail = re.search(r"\n|;|&&|\|\||\|", text[end:])
    stop = end + tail.start() if tail else len(text)
    command = text[line_start:stop].lstrip("&| ")
    words = _words(command)
    if "--rev" in words[:-1] and COMMIT.match(words[words.index("--rev") + 1]):
        return True
    if remote := GIT_REMOTE_VERB.search(command):
        verb_is_fetch = re.search(r"\bfetch\b|\bpull\b", command) is not None
        plain = [w for w in _words(remote.group("args")) if not w.startswith("-")]
        return verb_is_fetch and len(plain) >= 2 and all(COMMIT.match(w) for w in plain[1:])
    if clone := GIT_CLONE.search(command):
        directory = _clone_directory(clone.group("args"))
        return directory is not None and _checked_out_at_commit(text[stop:], directory)
    return False


def _ref_of(kind: str, tail: str) -> str:
    """The ref a content URL reads, from what follows its repository."""
    query = re.search(r"[?&]ref=([^&]*)", tail)
    if query:
        return query.group(1)
    segments = tail.split("?", 1)[0].split("/")
    if kind == "git":
        # git/commits/SHA, git/trees/SHA, git/blobs/SHA name an object; git/ref moves.
        return (
            segments[1]
            if len(segments) > 1 and segments[0] in ("commits", "trees", "blobs")
            else ""
        )
    if kind in ("contents", "branches", "releases"):
        return ""
    return re.sub(r"\.(?:tar\.gz|tgz|zip)\Z", "", segments[0])


def _repo(match: re.Match[str]) -> str:
    return match.group("repo").removesuffix(".git")


def _git_requirements(text: str, context: Context) -> Iterator[str]:
    for match in GIT_REQ.finditer(text):
        repo, at = _repo(match), match.group("at") or ""
        if context.is_self(repo) or COMMIT.match(at[1:]):
            continue
        if not at:
            yield f"git+ requirement on {repo} names no commit"
        elif "$" in at:
            yield f"git+ requirement on {repo} at {at[1:]!r}, which no env or assignment pins"
        else:
            yield f"git+ requirement on {repo} at {at[1:]!r}, which is not a 40-character commit"


def _clone_urls(text: str, context: Context) -> Iterator[str]:
    for match in CLONE_URL.finditer(text):
        repo = _repo(match)
        if not context.is_self(repo) and not _clone_is_pinned(text, match.start(), match.end()):
            yield f"reads {repo} by its clone URL and checks out no commit"


def _content_urls(text: str, context: Context) -> Iterator[str]:
    for pattern in (WEB_CONTENT, RAW_CONTENT, CODELOAD, API_CONTENT):
        for match in pattern.finditer(text):
            repo = _repo(match)
            if context.is_self(repo):
                continue
            groups = match.groupdict()
            kind = groups.get("kind") or ""
            tail = (groups.get("tail") or "") + (groups.get("query") or "")
            if kind.startswith("releases/") or not COMMIT.match(_ref_of(kind, tail)):
                yield f"reads content of {repo} at no commit: {match.group(0)!r}"


def _gh_target(verb: str, words: list[str], context: Context) -> str:
    if verb == "repo clone":
        return next((w for w in words if not w.startswith("-")), "")
    flagged = [words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-R", "--repo")]
    flagged += [w.split("=", 1)[1] for w in words if w.startswith("--repo=")]
    return flagged[0] if flagged else context.self_repo


def _gh_reads(text: str, context: Context) -> Iterator[str]:
    for match in GH_VERB.finditer(text):
        verb = " ".join(match.group("verb").split())
        words = _words(re.split(r";|&&|\|", match.group("args"))[0])
        target = _gh_target(verb, words, context)
        if not context.is_self(target):
            yield f"gh {verb} reads {target or 'a repository it does not name'} at no commit"


def _packages(text: str, context: Context) -> Iterator[str]:
    for match in GO_MODULE.finditer(text):
        repo, at = match.group("repo"), match.group("at")
        if not (context.is_self(repo) or SEMVER.match(at) or COMMIT.match(at)):
            yield f"go module of {repo} at {at!r}, which moves"
    for match in NPM_GITHUB.finditer(text):
        repo, at = _repo(match), match.group("at") or ""
        if not (context.is_self(repo) or COMMIT.match(at)):
            yield f"github: package of {repo} at no commit"


def _unresolved_remotes(text: str, context: Context) -> Iterator[str]:
    """A remote given only as a variable the lint cannot resolve could be any sibling."""
    del context
    for pattern in (GIT_CLONE, GIT_REMOTE_VERB):
        for match in pattern.finditer(text):
            remote = next((w for w in _words(match.group("args")) if not w.startswith("-")), "")
            if remote.startswith("$") and not _clone_is_pinned(text, match.start(), match.end()):
                yield f"reads a repository named only by {remote}, which the lint cannot resolve"


RUN_RULES = (
    _git_requirements,
    _clone_urls,
    _content_urls,
    _gh_reads,
    _packages,
    _unresolved_remotes,
)


def run_reads(label: str, text: str, context: Context) -> list[str]:
    """Rule 3 over one resolved run: script.

    A git+ requirement is held in every job of a gating workflow; the job-level exemption covers
    the other rules only.
    """
    rules = RUN_RULES if context.gating else (_git_requirements,)
    return [f"{label}: {why}" for rule in rules for why in rule(text, context)]


def check_steps(where: str, steps: Iterable[Any], context: Context) -> list[str]:
    findings: list[str] = []
    pins_read = False
    for n, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            continue
        label = f"{where} step {n} ({step.get('name') or step.get('uses') or 'run'})"
        if "uses" in step:
            findings += _uses(label, str(step["uses"]), context)
        findings += _with(label, step, context, pins_read)
        if "run" in step:
            env = {**context.env, **(step.get("env") or {})}
            text = resolve_run(str(step["run"]), env, context, pins_read)
            findings += run_reads(label, text, context)
        if step.get("id") == STEP_ID:
            bad = _pins_step(label, step, context)
            findings += bad
            pins_read = not bad
    return findings


def _images(label: str, job: Mapping[str, Any], context: Context) -> list[str]:
    images = [job.get("container"), *(job.get("services") or {}).values()]
    findings = []
    for image in images:
        name = str(image.get("image", "") if isinstance(image, dict) else image or "")
        owner_repo = "/".join(
            name.removeprefix("ghcr.io/").split("@")[0].split(":")[0].split("/")[:2]
        )
        if (
            name.startswith("ghcr.io/")
            and not context.is_self(owner_repo)
            and not DIGEST.search(name)
        ):
            findings.append(f"{label}: image {name!r} names no sha256 digest")
    return findings


def _load_yaml(path: Path) -> dict[Any, Any]:
    # Imported here: `get`, `set` and `outputs` run on a bare runner python3 with the
    # standard library only.
    import yaml

    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise Unreadable(f"{path}: {exc}") from exc
    return doc if isinstance(doc, dict) else {}


def action_files(root: Path, local_uses: Iterable[str]) -> list[Path]:
    """The root action, every action under .github/actions, and each local uses: target."""
    found = {*root.glob("action.y*ml"), *(root / ".github" / "actions").rglob("action.y*ml")}
    for uses in local_uses:
        found.update((root / uses).glob("action.y*ml"))
    return sorted({p.resolve() for p in found})


def _local_uses(steps: Iterable[Any]) -> list[str]:
    return [
        str(s["uses"])
        for s in steps
        if isinstance(s, dict) and str(s.get("uses", "")).startswith("./")
    ]


def lint(root: Path = ROOT) -> list[str]:
    root = root.resolve()
    self_repo, pins = read_pins(root)
    findings: list[str] = []
    local: list[str] = []
    workflows = root / ".github" / "workflows"
    for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        doc = _load_yaml(path)
        if not triggers(doc) & GATING:
            continue
        for job_id, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            where = f"{path.name} job {job_id}"
            context = Context(
                self_repo,
                pins,
                job,
                env={**(doc.get("env") or {}), **(job.get("env") or {})},
                defaults=any((d.get("defaults") or {}).get("run") for d in (doc, job)),
                gating=not cannot_gate(str(job.get("if", ""))),
            )
            if "uses" in job:
                findings += _uses(where, str(job["uses"]), context)
            findings += _images(where, job, context)
            steps = job.get("steps") or []
            local += _local_uses(steps)
            findings += check_steps(where, steps, context)
    seen: set[Path] = set()
    while pending := [p for p in action_files(root, local) if p not in seen]:
        for path in pending:
            seen.add(path)
            runs = _load_yaml(path).get("runs") or {}
            context = Context(self_repo, pins, {}, env={}, composite=True)
            where = str(path.relative_to(root))
            image = str(runs.get("image", ""))
            if image.startswith("docker://"):
                findings += _uses(where, image, context)
            steps = runs.get("steps") or []
            local += _local_uses(steps)
            findings += check_steps(where, steps, context)
    return findings


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 3 and argv[1] == "get":
            _, pins = load_pins()
            if argv[2] not in pins:
                raise Unreadable(f"{PINS} pins no sibling named {argv[2]!r}")
            print(pins[argv[2]])
            return 0
        if len(argv) == 2 and argv[1] == "outputs":
            write_outputs(os.environ.get("GITHUB_OUTPUT", ""))
            for name, commit in load_pins()[1].items():
                print(f"{name} pinned at {commit}")
            return 0
        if len(argv) == 4 and argv[1] == "set":
            if argv[2] not in load_pins()[1]:
                raise Unreadable(f"{PINS} pins no sibling named {argv[2]!r}")
            set_pin(argv[2], argv[3])
            print(f"{argv[2]} pinned at {argv[3]}")
            return 0
        if len(argv) in (2, 3) and argv[1] == "lint":
            findings = lint(Path(argv[2]) if len(argv) == 3 else ROOT)
            for line in findings:
                print(line)
            print(f"sibling pins: {len(findings)} finding(s)")
            return 1 if findings else 0
    except Unreadable as exc:
        print(f"sibling-pins: could not run: {exc}", file=sys.stderr)
        return 2
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
