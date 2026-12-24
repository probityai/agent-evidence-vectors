#!/usr/bin/env python3
"""Refuse a workflow step that runs a Python script where the script's imports are missing.

The defect this exists for, measured 27 Nov 2026. The `resolve` job of pages.yml ran `python3
scripts/identifier-pages-gate.py --live` on a bare runner. That gate builds the site by launching
docs/site/build.py, which imports `markdown`, and a bare python3 sees only the standard library, so
the job failed with `ModuleNotFoundError: No module named 'markdown'` on every main push from 24
Nov 2026 and nothing said so until a person read the run. The same file's build job had installed
`markdown` from the lock and run green, so the dependency was declared and locked; only the job
that ran the script never installed it.

What is read. Every `*.yml` and `*.yaml` workflow, and every composite action in the repository
(`action.yml` or `action.yaml`): inline at each `uses: ./<dir>` that calls it, with the calling
job's environment, and once on its own, from a fresh runner, as an outside caller would run it.
Each job is replayed step by step, in order, and each command of a `run` block in order:

  * `cd`, `pushd` and `popd` move the directory later commands run in, inside one run block; a
    subshell's `cd` ends with the subshell. `defaults.run.working-directory` comes from the job,
    else from the workflow. `$GITHUB_WORKSPACE` and `${{ github.workspace }}` are the repository
    root.
  * the prefixes `env`, `timeout`, `exec`, `time`, `nice`, `nohup`, `sudo`, `command`, `stdbuf`,
    the keywords `if`, `then`, `elif`, `else`, `while`, `until`, `do`, `!`, and `NAME=value` are
    unwrapped, and so is a shell script of the repository that runs its own arguments as a command
    (`sh scripts/fetch-retry.sh uv sync --locked`): the step runs the command after the script's
    name. `bash -c` and `sh -c` bodies are read as run blocks; `$(...)`, backquotes and
    `<(...)` bodies are read as commands; heredoc bodies are data, except where a Python
    interpreter reads them as code.
  * environments are built in the order the steps build them. `uv sync` replaces the project's
    `.venv` with what its flags select (unless `--inexact`); `uv run` adds what its flags select to
    it, except under `--no-sync` or `UV_NO_SYNC`, which add nothing, and `--exact`, which replaces
    it; `uv run --no-project`, `--isolated` and a PEP 723 script get only what they name. A `pip
    install` adds to the interpreter that runs it; `python -m venv`, `virtualenv` and `uv venv`
    make an empty one; `actions/setup-python` puts a fresh interpreter on PATH; `source
    <venv>/bin/activate`, `<venv>/bin` written to `$GITHUB_PATH`, and `setup-uv` with
    `activate-environment` make a venv the bare `python`. Each step of a job sees what the steps
    before it installed, never what comes after.
  * a Python run is `python`, `python3`, `python3.X`, `<venv>/bin/python*`, `pytest`, `uv run`, a
    `./script.py` with a Python shebang, `python -c`, `python -` with a heredoc, `python -m
    <module>` and a `shell: python` step. Every third-party package the run reaches must be in its
    environment: the imports of the script, of the local modules it imports (resolved on the run's
    own `sys.path`: the script's directory unless `-I` or `-P`, the working directory for `-m`,
    `-c` and stdin, `PYTHONPATH`, the `sys.path` inserts of the files it reaches, pytest's rootdir
    insertion), of the scripts it launches with `sys.executable`, and of the conftest files pytest
    loads. pytest itself is required for a pytest run, and the module named by `-m` for a module
    run.
  * an import inside `try` is optional only when every handler that catches it binds a fallback; a
    handler that raises or exits makes the import required. Imports under `TYPE_CHECKING` never
    run.

What is not judged, and is counted and printed instead of passing in silence: a run whose script or
directory the gate cannot compute (a `$VAR` or glob path, a `cd` it cannot follow), a run under an
interpreter no step of the job built, a package that may come from an install the gate cannot name
(a wheel path, a glob), a local import hidden behind a `sys.path` change it cannot compute, imports
inside functions (they run only when the function is called; the gate cannot know which paths a
step takes), and imports whose module name is computed. Every run of a step is assumed to happen:
an `if:` on a step is not evaluated.

The lock is not judged. The gate asks whether a package is present, never whether it came from
uv.lock. It lists under `LOCK NOT JUDGED` each `uv sync` or `uv run` without `--locked` or
`--frozen` (or `UV_LOCKED` / `UV_FROZEN`) and each `pip install` of a package without an exact `==`
pin, and counts them in its summary, but they do not fail it.

Output: a `FINDING` line per missing package, a `NOT JUDGED` line per run it could not judge, a
`LOCK NOT JUDGED` line per unlocked install, the counts of runs judged and not judged, and a last
line that counts what the gate never judges by design.

Exit 0 when sound, 1 on a finding, 2 when a file could not be read.
Usage: python3 scripts/workflow-python-env-gate.py [--root DIR] [--workflows DIR]
"""

from __future__ import annotations

import argparse
import ast
import configparser
import posixpath
import re
import sys
import tomllib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
DEFAULT_ROOT = HERE.parent

# Import name to distribution name, for the packages whose two differ. Any other third-party
# import is taken to be its own distribution, lowercased, with underscores as hyphens.
IMPORT_TO_DIST = {
    "yaml": "pyyaml",
    "Crypto": "pycryptodome",
    "fitz": "pymupdf",
    "pymupdf": "pymupdf",
    "cose": "pycose",
    "pytest_cov": "pytest-cov",
    "xdist": "pytest-xdist",
    "OpenSSL": "pyopenssl",
    "_pytest": "pytest",
    "dateutil": "python-dateutil",
    "jwt": "pyjwt",
    "nacl": "pynacl",
    "multipart": "python-multipart",
    "google": "protobuf",
}

SKIPPED_DIRS = {".venv", "venv", "node_modules", "_site", "target", ".git", "__pycache__", ".build"}

# uv flags that take a value, so the value is not mistaken for the command.
UV_VALUE_FLAGS = {
    "--with", "--extra", "--no-extra", "--group", "--only-group", "--no-group", "--python", "-p",
    "--project", "--directory", "--with-requirements", "--with-editable", "--env-file", "--package",
    "--config-file", "--index", "--index-url", "--default-index", "--extra-index-url", "-i",
    "--find-links", "-f", "--refresh-package", "--no-install-package", "--upgrade-package", "-P",
    "--reinstall-package", "--no-binary-package", "--no-build-package", "--exclude-newer",
    "--prerelease", "--resolution", "--link-mode", "--cache-dir", "--color", "--python-preference",
    "--keyring-provider", "--index-strategy", "--config-setting", "-C", "--fork-strategy",
    "--python-platform", "--script", "-m", "--module", "--allow-insecure-host", "--emit-index-url",
}  # fmt: skip

# pip flags that take a value.
PIP_VALUE_FLAGS = {
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--trusted-host", "--platform",
    "--python-version", "--implementation", "--abi", "--root", "--src", "--upgrade-strategy",
    "--progress-bar", "--log", "--proxy", "--retries", "--timeout", "--exists-action", "--cert",
    "--client-cert", "--cache-dir", "--no-binary", "--only-binary", "--config-settings", "-C",
    "--global-option", "--report", "-c", "--constraint", "--python", "-t", "--target", "--prefix",
    "--group", "--extra", "--index",
}  # fmt: skip

# Python interpreter flags that take a value.
PY_VALUE_FLAGS = {"-W", "-X", "--check-hash-based-pycs"}

# pytest flags that take a value (so the value is never read as a test path).
PYTEST_VALUE_FLAGS = {
    "-k", "-m", "-p", "-c", "-o", "-W", "-n", "--rootdir", "--ignore", "--ignore-glob",
    "--deselect", "--junitxml", "--junit-xml", "--cov", "--cov-report", "--cov-config",
    "--cov-fail-under", "--maxfail", "--basetemp", "--tb", "--durations", "--confcutdir",
    "--import-mode", "--log-level", "--log-file", "--capture", "-r", "--override-ini",
    "--timeout", "--dist", "--numprocesses", "--color", "--lf-no-failures", "--count",
}  # fmt: skip

PREFIX_COMMANDS = {"env", "timeout", "exec", "time", "nice", "nohup", "sudo", "command", "stdbuf"}
KEYWORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "time"}
CLOSERS = {"fi", "done", "}", "esac"}
SHELLS = {"bash", "sh", "zsh", "dash"}
# Commands that never start a program named among their arguments.
INERT = {
    "[", "[[", "test", "echo", "printf", "ls", "cat", "rm", "cp", "mv", "chmod", "mkdir", "grep",
    "sed", "awk", "tee", "readlink", "realpath", "dirname", "basename", "file", "stat", "ln",
    "sha256sum", "git", "touch", "head", "tail", "wc", "sort", "diff", "cmp", "true", "false",
    "set", "trap", "shift", "return", "exit", "read", "mapfile", "readarray", "jq", "curl", "tar",
}  # fmt: skip
# `"$@"` where a shell script starts a command, and what would give it another meaning there: a
# function's own arguments, or a list the script moved or replaced first.
RUNS_ARGUMENTS = re.compile(
    r"""(?:^|[;{(&|]|\b(?:exec|if|then|do|while|until|else|!)[ \t])[ \t]*"\$@"(?=[\s;)&|<>]|$)""",
    re.M,
)
REBINDS_ARGUMENTS = re.compile(r"^[ \t]*(?:shift\b|set[ \t]+--|function\b|\w+[ \t]*\(\))", re.M)
PYTHON_NAMES = re.compile(r"^python(3(\.\d+)?)?$")
GHA_EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
ROOT_VARS = ("$GITHUB_WORKSPACE", "${GITHUB_WORKSPACE}")
DYNAMIC = "\x00"  # marks a word whose value the shell computes


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def req_name(requirement: str) -> str:
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement)
    return norm(match.group(1)) if match else ""


def dist_of(import_name: str) -> str:
    return norm(IMPORT_TO_DIST.get(import_name, import_name))


def truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


KEEP_SYMBOLIC = {"GITHUB_WORKSPACE", "RUNNER_TEMP", "HOME", "GHA_EXPRESSION"}


def expand(word: str, env: dict[str, str]) -> str:
    """``word`` with each `$NAME` the step or the block assigned replaced by its value."""

    def repl(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(2)
        if name in KEEP_SYMBOLIC or name not in env:
            return m.group(0)
        return env[name]

    for _ in range(4):
        new = re.sub(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)", repl, word)
        if new == word:
            break
        word = new
    return word


# --------------------------------------------------------------------------------------------
# Paths. A location is a posix path relative to the repository root ("." is the root), or a
# symbolic one outside it ("$RUNNER_TEMP/venv", "/usr/bin"). None is a place the gate cannot
# compute.


def in_repo(loc: str) -> bool:
    return not loc.startswith(("$", "/", ".."))


def join(base: str | None, word: str) -> str | None:
    """Where ``word`` points from directory ``base``, or None when the shell computes it."""
    for var in ROOT_VARS:
        if word == var or word.startswith(var + "/"):
            return posixpath.normpath("." + word[len(var) :]) if word != var else "."
    if word.startswith("/"):
        return None if DYNAMIC in word or "$" in word else posixpath.normpath(word)
    symbolic = re.match(r"^\$\{?([A-Za-z_]\w*)\}?(/.*)?$", word)
    if symbolic:
        rest = symbolic.group(2) or ""
        if "$" in rest or DYNAMIC in rest or any(c in rest for c in "*?["):
            return None
        return posixpath.normpath(f"${symbolic.group(1)}{rest}")
    if base is None or "$" in word or DYNAMIC in word or any(c in word for c in "*?["):
        return None
    return posixpath.normpath(posixpath.join(base, word))


# --------------------------------------------------------------------------------------------
# The project: what `uv sync` and `uv run` install, by flag, read from pyproject.toml.


@dataclass
class Project:
    loc: str = "."
    base: set[str] = field(default_factory=set)
    extras: dict[str, set[str]] = field(default_factory=dict)
    groups: dict[str, set[str]] = field(default_factory=dict)
    default_groups: list[str] = field(default_factory=lambda: ["dev"])

    @classmethod
    def load(cls, root: Path, loc: str) -> Project:
        data = tomllib.loads((root / loc / "pyproject.toml").read_text(encoding="utf-8"))
        proj = data.get("project", {})
        out = cls(loc=loc, base={req_name(r) for r in proj.get("dependencies", [])})
        if proj.get("name"):
            out.base.add(norm(proj["name"]))
        for name, reqs in proj.get("optional-dependencies", {}).items():
            out.extras[name] = {req_name(r) for r in reqs}
        raw_groups = data.get("dependency-groups", {})

        def group(name: str, depth: int = 0) -> set[str]:
            got: set[str] = set()
            for item in raw_groups.get(name, []):
                if isinstance(item, str):
                    got.add(req_name(item))
                elif isinstance(item, dict) and "include-group" in item and depth < 8:
                    got |= group(str(item["include-group"]), depth + 1)
            return got

        for name in raw_groups:
            out.groups[name] = group(name)
        default = data.get("tool", {}).get("uv", {}).get("default-groups")
        if default == "all":
            out.default_groups = list(out.groups)
        elif isinstance(default, list):
            out.default_groups = [str(g) for g in default]
        return out

    def selected(self, tokens: list[str]) -> set[str]:
        """What `uv sync` or `uv run` with these flags installs from this project."""
        extras = set(flag_values(tokens, "--extra"))
        if "--all-extras" in tokens:
            extras = set(self.extras) - set(flag_values(tokens, "--no-extra"))
        groups = set(self.default_groups)
        if "--no-default-groups" in tokens:
            groups = set()
        if "--no-dev" in tokens:
            groups.discard("dev")
        groups |= set(flag_values(tokens, "--group"))
        if "--all-groups" in tokens:
            groups = set(self.groups)
        groups -= set(flag_values(tokens, "--no-group"))
        only = set(flag_values(tokens, "--only-group"))
        if "--only-dev" in tokens:
            only.add("dev")
        if only:
            have: set[str] = set()
            for name in only:
                have |= self.groups.get(name, set())
            return have
        have = set(self.base)
        for name in extras:
            have |= self.extras.get(name, set())
        for name in groups:
            have |= self.groups.get(name, set())
        return have

    def declared_in(self, dist: str) -> list[str]:
        where = [f"--extra {n}" for n, d in self.extras.items() if dist in d]
        return where + [f"--group {n}" for n, d in self.groups.items() if dist in d]


def flag_values(tokens: list[str], flag: str) -> list[str]:
    out = []
    for i, tok in enumerate(tokens):
        if tok == flag and i + 1 < len(tokens):
            out.append(tokens[i + 1])
        elif tok.startswith(flag + "="):
            out.append(tok.split("=", 1)[1])
    return out


def has_flag(tokens: list[str], flag: str) -> bool:
    return any(t == flag or t.startswith(flag + "=") for t in tokens)


# --------------------------------------------------------------------------------------------
# The shell: a run block read into simple commands, in order, with subshells marked.


@dataclass
class Command:
    words: list[str]
    redirects: list[tuple[str, str]] = field(default_factory=list)
    heredoc: str | None = None
    text: str = ""


class ShellError(ValueError):
    pass


OPERATORS = ("&&", "||", ";;", "|&", ";", "&", "|", "(", ")", "\n")


class Lexer:
    """Words and operators of a shell text. Quotes are removed; a part the shell computes ($VAR,
    a substitution, a glob) is kept as text and the word is marked with DYNAMIC; the bodies of
    command substitutions are collected for reading as commands of their own."""

    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.substs: list[str] = []

    def _balanced(self, start: int, opener: str = "(", closer: str = ")") -> int:
        """Index just past the closer that balances the opener before ``start``."""
        depth, i, s = 1, start, self.s
        while i < len(s):
            c = s[i]
            if c == "\\":
                i += 2
                continue
            if c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ShellError("an unterminated single quote")
                i = j + 1
                continue
            if c == '"':
                i = self._dquote_end(i + 1)
                continue
            if c == opener:
                depth += 1
            elif c == closer:
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        raise ShellError(f"an unbalanced {opener!r}")

    def _dquote_end(self, i: int) -> int:
        s = self.s
        while i < len(s):
            c = s[i]
            if c == "\\":
                i += 2
                continue
            if c == '"':
                return i + 1
            if s.startswith("$(", i):
                i = self._balanced(i + 2)
                continue
            i += 1
        raise ShellError("an unterminated double quote")

    def _dollar(self, out: list[str]) -> bool:
        """Read a $-expansion at self.i into ``out``; True when it was one."""
        s, i = self.s, self.i
        if s.startswith("$((", i):
            end = self._balanced(i + 3)
            end = end + 1 if s[end : end + 1] == ")" else end
            out.append(DYNAMIC + s[i:end])
            self.i = end
            return True
        if s.startswith("$(", i):
            end = self._balanced(i + 2)
            self.substs.append(s[i + 2 : end - 1])
            out.append(DYNAMIC + "$(...)")
            self.i = end
            return True
        if s.startswith("${", i):
            end = self._balanced(i + 2, "{", "}")
            out.append(s[i:end])
            self.i = end
            return True
        m = re.match(r"\$([A-Za-z_]\w*|[0-9@*#?$!-])", s[i:])
        if m:
            out.append(m.group(0))
            self.i = i + len(m.group(0))
            return True
        return False

    def tokens(self) -> Iterator[tuple[str, str]]:
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r":
                self.i += 1
                continue
            if c == "\\" and s.startswith("\\\n", self.i):
                self.i += 2
                continue
            if c == "#":
                nl = s.find("\n", self.i)
                self.i = len(s) if nl < 0 else nl
                continue
            redirect = re.match(r"(\d*)(<<<|<<-|<<|>>|>&|<&|&>>|&>|<>|>\||>|<)", s[self.i :])
            if redirect and (redirect.group(1) == "" or True):
                op = redirect.group(2)
                if op in ("<", ">") and s.startswith("(", self.i + len(redirect.group(0))):
                    start = self.i + len(redirect.group(0)) + 1
                    end = self._balanced(start)
                    self.substs.append(s[start : end - 1])
                    self.i = end
                    yield ("word", DYNAMIC + "<(...)")
                    continue
                self.i += len(redirect.group(0))
                yield ("redirect", op)
                continue
            op = next((o for o in OPERATORS if s.startswith(o, self.i)), None)
            if op:
                self.i += len(op)
                yield ("op", op)
                continue
            yield ("word", self._word())

    def _word(self) -> str:  # noqa: C901
        s = self.s
        out: list[str] = []
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r\n;&|()<>":
                break
            if c == "\\":
                if s.startswith("\\\n", self.i):
                    self.i += 2
                    continue
                out.append(s[self.i + 1 : self.i + 2])
                self.i += 2
                continue
            if c == "'":
                j = s.find("'", self.i + 1)
                if j < 0:
                    raise ShellError("an unterminated single quote")
                out.append(s[self.i + 1 : j])
                self.i = j + 1
                continue
            if c == '"':
                self.i += 1
                while self.i < len(s) and s[self.i] != '"':
                    d = s[self.i]
                    if d == "\\" and self.i + 1 < len(s) and s[self.i + 1] in '"\\$`\n':
                        out.append(s[self.i + 1] if s[self.i + 1] != "\n" else "")
                        self.i += 2
                    elif d == "$" and self._dollar(out):
                        pass
                    elif d == "`":
                        end = s.find("`", self.i + 1)
                        if end < 0:
                            raise ShellError("an unterminated backquote")
                        self.substs.append(s[self.i + 1 : end])
                        out.append(DYNAMIC + "`...`")
                        self.i = end + 1
                    else:
                        out.append(d)
                        self.i += 1
                if self.i >= len(s):
                    raise ShellError("an unterminated double quote")
                self.i += 1
                continue
            if c == "$" and self._dollar(out):
                continue
            if c == "`":
                end = s.find("`", self.i + 1)
                if end < 0:
                    raise ShellError("an unterminated backquote")
                self.substs.append(s[self.i + 1 : end])
                out.append(DYNAMIC + "`...`")
                self.i = end + 1
                continue
            if c in "*?[":
                out.append(DYNAMIC + c)
                self.i += 1
                continue
            out.append(c)
            self.i += 1
        return "".join(out)


def substitute_expressions(text: str, action_dir: str | None) -> str:
    """Replace each `${{ expr }}` as the runner does before the shell starts. The workspace and an
    action's own path are known; any other expression is a value the gate cannot see."""

    def repl(m: re.Match[str]) -> str:
        expr = m.group(1).strip()
        if expr == "github.workspace":
            return "$GITHUB_WORKSPACE"
        if expr == "github.action_path" and action_dir is not None:
            return "$GITHUB_WORKSPACE/" + action_dir
        if expr == "runner.temp":
            return "$RUNNER_TEMP"
        if re.fullmatch(r"env\.[A-Za-z_]\w*", expr):
            return "${" + expr[4:] + "}"
        return "${GHA_EXPRESSION}"

    return GHA_EXPR.sub(repl, text)


Event = tuple[str, Any]  # ("cmd", Command) | ("push", None) | ("pop", None)


def parse_shell(text: str) -> list[Event]:  # noqa: C901
    """The events of a run block: each simple command in order, and subshell starts and ends.
    Substitution bodies come before the command that holds them, each in a subshell."""
    lexer = Lexer(text)
    events: list[Event] = []
    words: list[str] = []
    redirects: list[tuple[str, str]] = []
    heredocs: list[tuple[str, bool]] = []  # (delimiter, strip tabs) waiting for the next newline
    current_heredoc: list[str | None] = [None]
    pending_redirect: list[str] = []
    case_pattern = False
    start = 0
    substs_seen = 0
    tokens = lexer.tokens()
    pending_cmds: list[Command] = []

    def flush(end: int) -> None:
        nonlocal words, redirects, substs_seen
        new_substs = lexer.substs[substs_seen:]
        substs_seen = len(lexer.substs)
        for body in new_substs:
            events.append(("push", None))
            events.extend(parse_shell(body))
            events.append(("pop", None))
        if words or redirects:
            cmd = Command(words, redirects, None, text[start:end].strip())
            events.append(("cmd", cmd))
            if heredocs and current_heredoc[0] is None:
                pending_cmds.append(cmd)
        words, redirects = [], []

    for kind, value in tokens:
        if pending_redirect:
            if kind != "word":
                raise ShellError(f"a redirection {pending_redirect[0]!r} with no target")
            op = pending_redirect.pop()
            if op in ("<<", "<<-"):
                heredocs.append((value.replace(DYNAMIC, ""), op == "<<-"))
            redirects.append((op, value))
            continue
        if kind == "redirect":
            pending_redirect.append(value)
            continue
        if kind == "word":
            if case_pattern:
                continue
            if not words and value == "case":
                words.append(value)
                continue
            if words[:1] == ["case"] and value == "in":
                words = []
                case_pattern = True
                continue
            words.append(value)
            continue
        # an operator
        if case_pattern and value == ")":
            case_pattern = False
            start = lexer.i
            continue
        if case_pattern and value in ("\n", ";;"):
            continue
        flush(lexer.i - len(value))
        if value == ";;":
            case_pattern = True
        elif value == "(":
            events.append(("push", None))
        elif value == ")":
            events.append(("pop", None))
        if value == "\n" and heredocs:
            for delimiter, strip in heredocs:
                body: list[str] = []
                while True:
                    nl = lexer.s.find("\n", lexer.i)
                    line = lexer.s[lexer.i :] if nl < 0 else lexer.s[lexer.i : nl]
                    lexer.i = len(lexer.s) if nl < 0 else nl + 1
                    check = line.lstrip("\t") if strip else line
                    if check.rstrip("\r") == delimiter:
                        break
                    body.append(line)
                    if nl < 0:
                        raise ShellError(f"a heredoc with no closing {delimiter!r}")
                for cmd in pending_cmds[:1]:
                    cmd.heredoc = "\n".join(body) + "\n"
                pending_cmds[:1] = []
            heredocs = []
            pending_cmds = []
        start = lexer.i
    if pending_redirect:
        raise ShellError(f"a redirection {pending_redirect[0]!r} with no target")
    flush(len(text))
    if heredocs:
        raise ShellError(f"a heredoc with no closing {heredocs[0][0]!r}")
    return events


# --------------------------------------------------------------------------------------------
# What a Python file reaches.


class Evaluator:
    """Computes the path a small expression names: `Path(__file__).resolve().parent / "x"`,
    `os.path.join(os.path.dirname(__file__), "x")`, and names bound to such expressions at module
    level. Anything else is None."""

    def __init__(self, tree: ast.Module, file_loc: str) -> None:
        self.file_loc = file_loc
        self.names: dict[str, ast.expr] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    self.names[target.id] = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                if node.value is not None:
                    self.names[node.target.id] = node.value

    def path(self, node: ast.expr, depth: int = 0) -> str | None:
        got = self._eval(node, depth)
        return got if isinstance(got, str) else None

    def _eval(self, node: ast.expr, depth: int) -> str | None:  # noqa: C901
        if depth > 20:
            return None
        ev = self._eval
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            if node.id == "__file__":
                return "/" + self.file_loc
            if node.id in self.names:
                return ev(self.names[node.id], depth + 1)
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left, right = ev(node.left, depth + 1), ev(node.right, depth + 1)
            if left is None or right is None:
                return None
            return posixpath.join(left, right)
        if isinstance(node, ast.Attribute):
            if node.attr == "parent":
                inner = ev(node.value, depth + 1)
                return posixpath.dirname(inner.rstrip("/")) if inner else None
            return None
        if isinstance(node, ast.Subscript):
            if (
                isinstance(node.value, ast.Attribute)
                and node.value.attr == "parents"
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, int)
            ):
                inner = ev(node.value.value, depth + 1)
                for _ in range(node.slice.value + 1):
                    inner = posixpath.dirname(inner.rstrip("/")) if inner else None
                return inner
            return None
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            args = [ev(a, depth + 1) for a in node.args]
            if name in {"Path", "PurePath", "PosixPath", "str", "fspath"} and len(args) == 1:
                return args[0]
            if name in {"resolve", "absolute", "expanduser"} and isinstance(func, ast.Attribute):
                return ev(func.value, depth + 1)
            if name in {"abspath", "realpath", "normpath"} and len(args) == 1:
                return posixpath.normpath(args[0]) if args[0] else None
            if name == "dirname" and len(args) == 1:
                return posixpath.dirname(args[0].rstrip("/")) if args[0] else None
            if name == "join" and args and all(a is not None for a in args):
                return posixpath.join(*[a for a in args if a is not None])
            if name == "joinpath" and isinstance(func, ast.Attribute):
                base = ev(func.value, depth + 1)
                if base is None or any(a is None for a in args):
                    return None
                return posixpath.join(base, *[a for a in args if a is not None])
        return None


def literal_tail(node: ast.expr) -> list[str] | None:
    """The literal path components at the end of `X / "a" / "b.py"` or `join(X, "a", "b.py")`."""
    parts: list[str] = []
    while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        if not (isinstance(node.right, ast.Constant) and isinstance(node.right.value, str)):
            return None
        parts.append(node.right.value)
        node = node.left
    if parts:
        return parts[::-1]
    if isinstance(node, ast.Call):
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in {"join", "joinpath"}:
            tail: list[str] = []
            for arg in reversed(node.args):
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    tail.append(arg.value)
                else:
                    break
            return tail[::-1] or None
        if name in {"str", "Path", "fspath"} and len(node.args) == 1:
            return literal_tail(node.args[0])
    return None


EXIT_CALLS = {"exit", "_exit", "quit", "abort"}
CATCHES_IMPORT = {"ImportError", "ModuleNotFoundError", "Exception", "BaseException"}


def _handler_catches_import(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    names = {n.id for n in ast.walk(handler.type) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(handler.type) if isinstance(n, ast.Attribute)}
    return bool(names & CATCHES_IMPORT)


def _handler_fails(handler: ast.ExceptHandler) -> bool:
    """A handler that raises or exits: the import it guards is required after all."""
    for node in ast.walk(handler):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in EXIT_CALLS or name == "SystemExit":
                return True
    return False


@dataclass
class FileInfo:
    imports: list[tuple[str, int]] = field(default_factory=list)  # (dotted module, level)
    from_names: dict[str, list[str]] = field(default_factory=dict)  # module -> names imported
    in_functions: list[str] = field(default_factory=list)  # third-party candidates in functions
    computed_imports: int = 0
    launched: list[str] = field(default_factory=list)  # scripts a sys.executable list starts
    # Scripts the file names by path elsewhere, which a helper may launch: a guess, so the
    # sys.path such a process gets is not known.
    maybe_launched: list[str] = field(default_factory=list)
    launched_modules: list[str] = field(default_factory=list)  # `-m` launches at module level
    function_launches: list[str] = field(default_factory=list)  # `-m` launches in functions
    unresolved_launches: int = 0
    path_inserts: list[str] = field(default_factory=list)
    unknown_path_insert: bool = False
    sets_pythonpath: bool = False  # it may hand the scripts it launches a PYTHONPATH
    syntax_error: bool = False


class RepoIndex:
    """The repository's Python files, and what a run of one of them reaches."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._files: dict[str, FileInfo] = {}

    def is_file(self, loc: str | None) -> bool:
        return loc is not None and in_repo(loc) and (self.root / loc).is_file()

    def is_dir(self, loc: str | None) -> bool:
        return loc is not None and in_repo(loc) and (self.root / loc).is_dir()

    def runs_its_arguments(self, loc: str | None) -> bool:
        """Whether ``loc`` is a shell script that runs the words after its name as a command."""
        if loc is None or not self.is_file(loc):
            return False
        text = (self.root / loc).read_text(encoding="utf-8", errors="replace")
        first = text.partition("\n")[0]
        if not (loc.endswith(".sh") or re.match(r"#!.*\b(?:ba|da|z)?sh\b", first)):
            return False
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        return bool(RUNS_ARGUMENTS.search(code)) and not REBINDS_ARGUMENTS.search(code)

    def info(self, loc: str, source: str | None = None) -> FileInfo:
        key = loc if source is None else f"{loc}\x00{hash(source)}"
        if key in self._files:
            return self._files[key]
        info = FileInfo()
        self._files[key] = info
        try:
            text = source if source is not None else (self.root / loc).read_text(encoding="utf-8")
            tree = ast.parse(text)
        except (OSError, SyntaxError, UnicodeDecodeError, ValueError):
            info.syntax_error = True
            return info
        self._scan(tree, loc, text, info)
        return info

    def _scan(self, tree: ast.Module, loc: str, text: str, info: FileInfo) -> None:  # noqa: C901
        optional: set[int] = set()
        in_function: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Try | ast.TryStar):
                catching = [h for h in node.handlers if _handler_catches_import(h)]
                if catching and not any(_handler_fails(h) for h in catching):
                    optional |= {id(n) for stmt in node.body for n in ast.walk(stmt)}
            elif isinstance(node, ast.If) and "TYPE_CHECKING" in ast.dump(node.test):
                optional |= {id(n) for stmt in node.body for n in ast.walk(stmt)}
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
                body = node.body if isinstance(node.body, list) else [node.body]
                in_function |= {id(n) for stmt in body for n in ast.walk(stmt)}
        evaluator = Evaluator(tree, loc)
        for node in ast.walk(tree):
            if id(node) in optional:
                continue
            found: list[tuple[str, int]] = []
            if isinstance(node, ast.Import):
                found = [(a.name, 0) for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                found = [(node.module or "", node.level)]
                info.from_names[node.module or ""] = [a.name for a in node.names]
            elif isinstance(node, ast.Call):
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                if name in {"import_module", "__import__"} and node.args:
                    arg = node.args[0]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        found = [(arg.value, 0)] if not arg.value.startswith(".") else []
                    else:
                        info.computed_imports += 1
                self._path_insert(node, evaluator, info)
            if not found:
                continue
            if id(node) in in_function:
                info.in_functions += [m.split(".")[0] for m, level in found if level == 0 and m]
            else:
                info.imports += found
        if "sys.executable" in text:
            info.sets_pythonpath = "PYTHONPATH" in text
            self._launches(tree, loc, evaluator, info, in_function)

    def _path_insert(self, node: ast.Call, evaluator: Evaluator, info: FileInfo) -> None:
        func = node.func
        if not isinstance(func, ast.Attribute):
            return
        target = func.value
        is_sys_path = (
            isinstance(target, ast.Attribute)
            and target.attr == "path"
            and isinstance(target.value, ast.Name)
            and target.value.id == "sys"
        )
        arg: ast.expr | None = None
        if is_sys_path and func.attr == "insert" and len(node.args) == 2:
            arg = node.args[1]
        elif is_sys_path and func.attr == "append" and len(node.args) == 1:
            arg = node.args[0]
        elif func.attr == "addsitedir" and node.args:
            arg = node.args[0]
        elif is_sys_path and func.attr in {"extend", "__setitem__"}:
            info.unknown_path_insert = True
            return
        if arg is None:
            return
        got = evaluator.path(arg)
        if got is not None and got.startswith("/"):
            info.path_inserts.append(posixpath.normpath(got[1:]) if got != "/" else ".")
        else:
            info.unknown_path_insert = True

    def _launches(  # noqa: C901
        self,
        tree: ast.Module,
        loc: str,
        evaluator: Evaluator,
        info: FileInfo,
        in_function: set[int],
    ) -> None:
        """Scripts and modules this file starts with sys.executable. A script path anywhere in
        the file is followed, as a helper may launch it; a `-m` launch inside a function runs
        only when the function is called, like an import there."""
        here = posixpath.dirname(loc) or "."
        for node in ast.walk(tree):
            if isinstance(node, ast.List | ast.Tuple):
                elts = node.elts
                for i, elt in enumerate(elts[:-1]):
                    if ast.unparse(elt) != "sys.executable":
                        continue
                    rest = elts[i + 1 :]
                    while rest and isinstance(rest[0], ast.Constant) and str(rest[0].value) in {
                        "-B", "-I", "-u", "-S", "-E", "-P", "-s",
                    }:  # fmt: skip
                        rest = rest[1:]
                    if (
                        len(rest) >= 2
                        and isinstance(rest[0], ast.Constant)
                        and rest[0].value == "-m"
                        and isinstance(rest[1], ast.Constant)
                        and isinstance(rest[1].value, str)
                    ):
                        if id(node) in in_function:
                            info.function_launches.append(rest[1].value)
                        else:
                            info.launched_modules.append(rest[1].value)
                    elif rest and not self._launch_target(rest[0], here, evaluator, info.launched):
                        if isinstance(rest[0], ast.Constant) and str(rest[0].value).startswith("-"):
                            continue
                        info.unresolved_launches += 1
            # Any path in the file that names a repository script may be launched by a helper.
            target: str | None = None
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                target = node.value if node.value.endswith(".py") else None
                if target:
                    self._resolve_launch(target, here, info.maybe_launched)
            elif isinstance(node, ast.BinOp | ast.Call):
                self._launch_target(node, here, evaluator, info.maybe_launched)

    def _launch_target(self, node: ast.expr, here: str, ev: Evaluator, out: list[str]) -> bool:
        got = ev.path(node)
        if got is not None and got.endswith(".py"):
            if got.startswith("/"):
                loc = posixpath.normpath(got[1:])
                if self.is_file(loc):
                    out.append(loc)
                    return True
                return False
            return self._resolve_launch(got, here, out)
        tail = literal_tail(node)
        if tail and tail[-1].endswith(".py"):
            return self._resolve_launch("/".join(tail), here, out)
        return False

    def _resolve_launch(self, rel: str, here: str, out: list[str]) -> bool:
        base: str | None = here
        while base is not None:
            loc = posixpath.normpath(posixpath.join(base, rel))
            if self.is_file(loc):
                out.append(loc)
                return True
            base = None if base == "." else (posixpath.dirname(base) or ".")
        return False

    def find_module(self, dotted: str, paths: list[str]) -> list[str] | None:
        """The repository files an import of ``dotted`` loads from ``paths``; None if it is not
        a repository module on those paths."""
        parts = dotted.split(".")
        for base in paths:
            top = posixpath.normpath(posixpath.join(base, parts[0]))
            if not (self.is_file(top + ".py") or self.is_dir(top)):
                continue
            files: list[str] = []
            cur = posixpath.normpath(base)
            for part in parts:
                cur = posixpath.normpath(posixpath.join(cur, part))
                if self.is_file(cur + ".py"):
                    files.append(cur + ".py")
                    break
                if self.is_file(cur + "/__init__.py"):
                    files.append(cur + "/__init__.py")
                elif not self.is_dir(cur):
                    break
            return files
        return None


@dataclass
class Reach:
    # (import name, file loc, whether the file's sys.path is one the gate cannot compute)
    third_party: list[tuple[str, str, bool]] = field(default_factory=list)
    not_judged: list[str] = field(default_factory=list)
    in_functions: set[tuple[str, str]] = field(default_factory=set)
    computed: set[str] = field(default_factory=set)
    computed_launches: set[str] = field(default_factory=set)


Entry = tuple[str, list[str], str | None, bool]  # (file loc, sys.path, source, unknown sys.path)


def reach(index: RepoIndex, entries: list[Entry], declared: set[str]) -> Reach:  # noqa: C901
    """Everything a run reaches. Each entry is a process: a file, its sys.path, its source when
    it is inline code, and whether something the gate cannot see may change its sys.path. A
    script launched with sys.executable is a new process with its own sys.path; when its
    launcher names PYTHONPATH, or the script is only named by path in a file that launches
    something (a helper may start it, or the path may be data), that sys.path counts as
    unknown. Each process is walked again until the sys.path inserts of the files it reaches
    stop adding paths.

    An import that resolves to no file on the process's sys.path is a third-party package. Where
    the sys.path is unknown and the name is no package the projects declare, the import may be
    a local module the gate cannot place, so it is listed as not judged instead."""
    out = Reach()
    queue = list(entries)
    seen_proc: set[tuple[str, tuple[str, ...], bool]] = set()
    while queue:
        loc, base_paths, source, unknown_start = queue.pop(0)
        key = (loc + ("\x00src" if source is not None else ""), tuple(base_paths), unknown_start)
        if key in seen_proc:
            continue
        seen_proc.add(key)
        paths = list(base_paths)
        third: list[tuple[str, str]] = []
        launched: list[Entry] = []
        unknown = unknown_start
        for _round in range(6):
            third, launched = [], []
            seen: set[str] = set()
            added = False
            stack: list[tuple[str, str | None]] = [(loc, source)]
            while stack:
                floc, fsrc = stack.pop()
                if floc in seen and fsrc is None:
                    continue
                seen.add(floc)
                info = index.info(floc, fsrc)
                for p in info.path_inserts:
                    if p not in paths:
                        paths.append(p)
                        added = True
                unknown |= info.unknown_path_insert
                fdir = posixpath.dirname(floc) or "."
                out.in_functions |= {
                    (name, floc)
                    for name in info.in_functions
                    if name not in sys.stdlib_module_names
                }
                out.in_functions |= {
                    (name.split(".")[0], floc)
                    for name in info.function_launches
                    if name.split(".")[0] not in sys.stdlib_module_names
                }
                if info.computed_imports:
                    out.computed.add(floc)
                if info.unresolved_launches:
                    out.computed_launches.add(floc)
                for dotted, level in info.imports:
                    if level:
                        base = fdir
                        for _ in range(level - 1):
                            base = posixpath.dirname(base) or "."
                        names = [dotted] if dotted else info.from_names.get("", [])
                        for name in names:
                            stack.extend((f, None) for f in index.find_module(name, [base]) or [])
                        if dotted:
                            for sub in info.from_names.get(dotted, []):
                                more = index.find_module(f"{dotted}.{sub}", [base]) or []
                                stack.extend((f, None) for f in more)
                        continue
                    top = dotted.split(".")[0]
                    if top in sys.stdlib_module_names or top == "__main__":
                        continue
                    files = index.find_module(dotted, paths)
                    if files is None:
                        third.append((top, floc))
                        continue
                    stack.extend((f, None) for f in files)
                    for sub in info.from_names.get(dotted, []):
                        more = index.find_module(f"{dotted}.{sub}", paths) or []
                        stack.extend((f, None) for f in more)
                for script in info.launched:
                    launched.append(
                        (script, [posixpath.dirname(script) or "."], None, info.sets_pythonpath)
                    )
                for script in info.maybe_launched:
                    if script not in info.launched:
                        launched.append((script, [posixpath.dirname(script) or "."], None, True))
                for module in info.launched_modules:
                    top = module.split(".")[0]
                    if top in sys.stdlib_module_names:
                        continue
                    files = index.find_module(module, paths)
                    if files is None:
                        third.append((top, floc))
                    else:
                        launched += [(f, list(paths), None, info.sets_pythonpath) for f in files]
            if not added:
                break
        out.third_party += [
            (name, origin, unknown and dist_of(name) not in declared) for name, origin in third
        ]
        queue.extend(launched)
    return out


# --------------------------------------------------------------------------------------------
# Environments.


@dataclass
class Pkgs:
    label: str
    dists: set[str] = field(default_factory=set)
    opaque: list[str] = field(default_factory=list)  # installs whose packages are not named

    def copy(self, label: str | None = None) -> Pkgs:
        return Pkgs(label or self.label, set(self.dists), list(self.opaque))


BARE = "a bare interpreter (the standard library plus the job's `pip install`s before this step)"
# A runner's interpreter, and one actions/setup-python installs, carry pip and nothing else.
RUNNER_PYTHON = frozenset({"pip"})


@dataclass
class State:
    system: Pkgs = field(default_factory=lambda: Pkgs(BARE, set(RUNNER_PYTHON)))
    venvs: dict[str, Pkgs] = field(default_factory=dict)
    activated: str | None = None
    env: dict[str, str] = field(default_factory=dict)  # job-wide, from GITHUB_ENV writes


@dataclass
class Context:
    where: str
    cwd: str | None
    env: dict[str, str]
    action_dir: str | None = None


@dataclass
class Run:
    """One Python process a step starts, ready to be judged."""

    label: str
    env: Pkgs | None
    entries: Sequence[tuple[str, list[str], str | None]]
    need: list[tuple[str, str]] = field(default_factory=list)  # (dist, why)
    unknown_paths: bool = False
    project: Project | None = None


class Gate:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.index = RepoIndex(root)
        self.projects: dict[str, Project] = {}
        self.findings: list[str] = []
        self.not_judged: list[str] = []
        self.judged = 0
        self.in_functions: set[tuple[str, str]] = set()
        self.computed: set[str] = set()
        self.computed_launches: set[str] = set()
        self.unlocked: list[str] = []
        self._declared: set[str] | None = None
        self.actions: dict[str, dict[str, Any]] = {}
        self.used_actions: set[str] = set()

    # -- projects

    def project_at(self, loc: str | None) -> Project | None:
        """The project `uv` resolves from ``loc``: the nearest pyproject.toml with a [project]
        table, at or above it, inside the repository."""
        if loc is None or not in_repo(loc):
            return None
        here = posixpath.normpath(loc)
        while True:
            if here in self.projects:
                return self.projects[here]
            pyproject = self.root / here / "pyproject.toml"
            if pyproject.is_file():
                text = pyproject.read_text(encoding="utf-8")
                if "[project]" in text:
                    self.projects[here] = Project.load(self.root, here)
                    return self.projects[here]
            if here == ".":
                return None
            here = posixpath.dirname(here) or "."

    def declared(self) -> set[str]:
        """Every package a pyproject.toml of the repository declares, in any table."""
        if self._declared is None:
            self._declared = set()
            for path in self.root.rglob("pyproject.toml"):
                rel = path.relative_to(self.root)
                if SKIPPED_DIRS & set(rel.parts) or "[project]" not in path.read_text(
                    encoding="utf-8"
                ):
                    continue
                try:
                    proj = Project.load(self.root, rel.parent.as_posix() or ".")
                except (OSError, tomllib.TOMLDecodeError):
                    continue
                self._declared |= proj.base
                for group in [*proj.extras.values(), *proj.groups.values()]:
                    self._declared |= group
        return self._declared

    # -- the walk

    def check_workflow(self, name: str, doc: dict[str, Any]) -> int:
        steps = 0
        wf_env = {str(k): str(v) for k, v in (doc.get("env") or {}).items()}
        wf_defaults = (doc.get("defaults") or {}).get("run") or {}
        for jname, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            job_defaults = (job.get("defaults") or {}).get("run") or {}
            default_dir = str(
                job_defaults.get("working-directory") or wf_defaults.get("working-directory") or "."
            )
            default_shell = str(job_defaults.get("shell") or wf_defaults.get("shell") or "")
            env = dict(wf_env)
            env.update({str(k): str(v) for k, v in (job.get("env") or {}).items()})
            state = State()
            for step in job.get("steps") or []:
                steps += 1
                if isinstance(step, dict):
                    where = f"{name} job {jname!r} step {step.get('name') or 'an unnamed step'!r}"
                    self.step(where, step, state, env, default_dir, default_shell, None)
        return steps

    def check_action(self, rel: str, doc: dict[str, Any], state: State, env: dict[str, str]) -> int:
        runs = doc.get("runs") or {}
        if runs.get("using") != "composite":
            return 0
        action_dir = posixpath.dirname(rel) or "."
        count = 0
        for step in runs.get("steps") or []:
            count += 1
            if isinstance(step, dict):
                where = f"action {rel} step {step.get('name') or 'an unnamed step'!r}"
                self.step(where, step, state, env, ".", "", action_dir)
        return count

    def step(
        self,
        where: str,
        step: dict[str, Any],
        state: State,
        env: dict[str, str],
        default_dir: str,
        default_shell: str,
        action_dir: str | None,
    ) -> None:
        uses = str(step.get("uses") or "")
        if uses:
            self.uses(uses, step, state, env)
            return
        if "run" not in step:
            return
        step_env = dict(env)
        step_env.update(state.env)
        step_env.update({str(k): str(v) for k, v in (step.get("env") or {}).items()})
        step_env = {k: substitute_expressions(v, action_dir) for k, v in step_env.items()}
        if action_dir is not None:
            step_env["GITHUB_ACTION_PATH"] = f"$GITHUB_WORKSPACE/{action_dir}"
        workdir_raw = substitute_expressions(
            str(step.get("working-directory") or default_dir), action_dir
        )
        cwd = join(".", workdir_raw) if "GHA_EXPRESSION" not in workdir_raw else None
        ctx = Context(where, cwd, step_env, action_dir)
        shell = str(step.get("shell") or default_shell)
        body = substitute_expressions(str(step["run"]), action_dir)
        shell_words = shell.replace("{0}", "").split()
        if shell_words and PYTHON_NAMES.match(Path(shell_words[0]).name):
            interp = self.interpreter(shell_words[0], ctx, state)
            if interp is None:
                self.skip(ctx, shell, "a `shell:` interpreter no step of the job built")
                return
            # The runner writes the body to a file under RUNNER_TEMP, so its sys.path[0] is that
            # directory, never the working directory.
            self.judge_code(ctx, f"`shell: {shell}`", interp, body, [], state)
            return
        if shell_words and Path(shell_words[0]).name not in SHELLS | {""}:
            if "python" in body:
                self.skip(ctx, shell, f"a `shell: {shell}` step is not read")
            return
        self.run_block(body, ctx, state)

    def uses(self, uses: str, step: dict[str, Any], state: State, env: dict[str, str]) -> None:
        name = uses.split("@")[0]
        with_ = step.get("with") or {}
        if name == "actions/setup-python":
            state.system = Pkgs(BARE, set(RUNNER_PYTHON))
            state.activated = None
        elif name == "astral-sh/setup-uv" and truthy(str(with_.get("activate-environment", ""))):
            workdir = join(".", str(with_.get("working-directory") or "."))
            if workdir is not None:
                venv = posixpath.normpath(posixpath.join(workdir, ".venv"))
                state.venvs.setdefault(venv, Pkgs(f"the `{venv}` setup-uv made"))
                state.activated = venv
        elif name.startswith("./"):
            rel = posixpath.normpath(name[2:])
            for file in (f"{rel}/action.yml", f"{rel}/action.yaml"):
                if file in self.actions:
                    self.used_actions.add(file)
                    self.check_action(file, self.actions[file], state, env)
                    return

    # -- run blocks

    def run_block(self, body: str, ctx: Context, state: State) -> None:
        try:
            events = parse_shell(body)
        except ShellError as exc:
            self.findings.append(
                f"{ctx.where}: the run block cannot be read ({exc}); a block the gate cannot "
                "read is refused, never passed"
            )
            return
        stack: list[tuple[str | None, dict[str, str]]] = []
        dirs: list[str | None] = []
        for kind, value in events:
            if kind == "push":
                stack.append((ctx.cwd, dict(ctx.env)))
            elif kind == "pop":
                if stack:
                    ctx.cwd, ctx.env = stack.pop()
            else:
                self.command(value, ctx, state, dirs)

    def command(self, cmd: Command, ctx: Context, state: State, dirs: list[str | None]) -> None:  # noqa: C901
        words = list(cmd.words)
        while words and words[0] in KEYWORDS:
            words = words[1:]
        if not words or words[0] in CLOSERS or words[0] in {"for", "case", "function", "select"}:
            return
        local_env: dict[str, str] = {}
        cwd = ctx.cwd
        words, cwd = self.unwrap(words, local_env, cwd, ctx.env)
        if not words:
            ctx.env.update(local_env)  # `NAME=value` alone sets a shell variable
            return
        env = {**ctx.env, **local_env}
        words = [expand(w, env) for w in words]
        head = words[0]
        name = Path(head).name
        if head in {"which", "type", "hash"} or (
            head == "command" and words[1:2] in (["-v"], ["-V"])
        ):
            return
        if head in {"cd", "pushd"}:
            target = words[1] if len(words) > 1 else None
            if head == "pushd":
                dirs.append(ctx.cwd)
            ctx.cwd = join(cwd, target) if target and target != "-" else None
            return
        if head == "popd":
            ctx.cwd = dirs.pop() if dirs else None
            return
        if head in {"export", "declare", "local", "readonly"}:
            for word in words[1:]:
                if "=" in word and not word.startswith("-"):
                    key, _, val = word.partition("=")
                    ctx.env[key] = val
            return
        if head == "unset":
            for word in words[1:]:
                ctx.env.pop(word, None)
            return
        if head in {"source", "."} and len(words) > 1:
            target = join(cwd, words[1])
            if target and target.endswith("/bin/activate"):
                venv = target[: -len("/bin/activate")]
                state.venvs.setdefault(venv, Pkgs(f"the `{venv}` venv", set()))
                state.activated = venv
            return
        if head in {"echo", "printf"} and cmd.redirects:
            self.github_files(words, cmd, cwd, state)
            return
        sub = Context(ctx.where, cwd, env, ctx.action_dir)
        if name in SHELLS:
            body = self.shell_c(words)
            if body is not None:
                self.run_block(body, Context(ctx.where, cwd, dict(env), ctx.action_dir), state)
            return
        if head == "uv":
            self.uv(words, cmd, sub, state)
            return
        if name in {"uvx"}:
            return
        if name in {"pip", "pip3"} or re.match(r"^pip3\.\d+$", name):
            self.pip(words[1:], self.interpreter_for_pip(head, sub, state), sub, cmd, state)
            return
        if name in {"virtualenv"}:
            self.make_venv(words[1:], sub, state)
            return
        interp_env = self.interpreter(head, sub, state)
        if PYTHON_NAMES.match(name) or (name.startswith("python") and "/" in head):
            if interp_env is None:
                self.skip(sub, cmd.text, "an interpreter no step of the job built")
                return
            self.python(words[1:], interp_env, cmd, sub, state, head)
            return
        if name in {"pytest", "py.test"}:
            if interp_env is None:
                self.skip(sub, cmd.text, "an interpreter no step of the job built")
                return
            self.pytest(words[1:], interp_env, cmd, sub, state)
            return
        script = join(cwd, head) if "/" in head else None
        if script and self.index.is_file(script):
            self.shebang(script, words[1:], cmd, sub, state)
            return
        if script and script.endswith(".py"):
            self.skip(
                sub, cmd.text, f"{script} is not in the checkout (an earlier step may make it)"
            )
            return
        if name in INERT:
            return
        if any(PYTHON_NAMES.match(Path(w).name) or Path(w).name == "pytest" for w in words[1:]):
            self.skip(sub, cmd.text, f"a Python run inside `{name}`")

    def past_wrappers(self, words: list[str], cwd: str | None, env: dict[str, str]) -> list[str]:
        """The words after any checked-in script that runs its arguments."""
        while True:
            named = 1 if Path(words[0]).name in SHELLS else 0  # `sh wrapper.sh ...`
            if len(words) <= named + 1 or "/" not in words[named]:
                return words
            if not self.index.runs_its_arguments(join(cwd, expand(words[named], env))):
                return words
            words = words[named + 1 :]

    def unwrap(  # noqa: C901
        self, words: list[str], local_env: dict[str, str], cwd: str | None, env: dict[str, str]
    ) -> tuple[list[str], str | None]:
        """Drop prefix commands, scripts that run their arguments, and `NAME=value` words."""
        for _ in range(16):
            while words and re.match(r"^[A-Za-z_]\w*=", words[0]):
                key, _, val = words[0].partition("=")
                local_env[key] = expand(val, {**env, **local_env})
                words = words[1:]
            if not words:
                return words, cwd
            words = self.past_wrappers(words, cwd, {**env, **local_env})
            head = Path(words[0]).name
            if head == "command" and words[1:2] in (["-v"], ["-V"]):
                return words, cwd
            if head not in PREFIX_COMMANDS:
                return words, cwd
            rest = words[1:]
            if head == "env":
                while rest and rest[0].startswith("-"):
                    if rest[0] in {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}:
                        if rest[0] in {"-C", "--chdir"} and len(rest) > 1:
                            cwd = join(cwd, rest[1])
                        rest = rest[2:]
                    else:
                        rest = rest[1:]
            elif head == "timeout":
                while rest and rest[0].startswith("-"):
                    rest = (
                        rest[2:]
                        if rest[0] in {"-s", "--signal", "-k", "--kill-after"}
                        else rest[1:]
                    )
                rest = rest[1:]  # the duration
            elif head in {"nice", "sudo", "stdbuf", "exec", "time", "command"}:
                takes = {"-n", "-u", "-g", "-o", "-e", "-i", "-a"}
                while rest and rest[0].startswith("-"):
                    rest = rest[2:] if rest[0] in takes else rest[1:]
            words = rest
        return words, cwd

    @staticmethod
    def shell_c(words: list[str]) -> str | None:
        rest = words[1:]
        while rest:
            word = rest[0]
            if word in {"-o", "+o"} or (re.fullmatch(r"[-+][a-zA-Z]*o", word) and "c" not in word):
                rest = rest[2:]
                continue
            if word.startswith("-") and "c" in word[1:] and not word.startswith("--"):
                return rest[1] if len(rest) > 1 else None
            if word.startswith(("-", "+")):
                rest = rest[1:]
                continue
            return None
        return None

    def github_files(self, words: list[str], cmd: Command, cwd: str | None, state: State) -> None:
        """`echo X >> $GITHUB_PATH` and `echo NAME=value >> $GITHUB_ENV` for the later steps."""
        for op, target in cmd.redirects:
            if op not in {">>", ">"} or len(words) < 2:
                continue
            value = words[-1]
            if "GITHUB_PATH" in target:
                where = join(cwd, value)
                if where and where.endswith("/bin") and where[:-4] in state.venvs:
                    state.activated = where[:-4]
            elif "GITHUB_ENV" in target and "=" in value:
                key, _, val = value.partition("=")
                state.env[key] = val

    # -- interpreters

    def interpreter(self, word: str, ctx: Context, state: State) -> Pkgs | None:
        """The packages the interpreter ``word`` sees; None when no step of the job built it."""
        name = Path(word).name
        if "/" not in word:
            if state.activated is not None:
                return state.venvs.get(state.activated)
            return state.system
        loc = join(ctx.cwd, word)
        if loc is None:
            return None
        if posixpath.basename(posixpath.dirname(loc)) != "bin":
            return None
        venv = posixpath.dirname(posixpath.dirname(loc))
        if venv in state.venvs:
            return state.venvs[venv]
        if in_repo(venv) and (PYTHON_NAMES.match(name) or name == "pytest"):
            return Pkgs(f"`{word}` in a job that never builds `{venv}`")
        return None

    def interpreter_for_pip(self, word: str, ctx: Context, state: State) -> Pkgs | None:
        if "/" not in word:
            return self.interpreter("python", ctx, state)
        return self.interpreter(posixpath.join(posixpath.dirname(word), "python"), ctx, state)

    # -- installs

    def make_venv(self, args: list[str], ctx: Context, state: State, uv: bool = False) -> None:
        positional = [a for a in args if not a.startswith("-")]
        target = join(ctx.cwd, positional[0]) if positional else None
        if target is None:
            return
        seed = state.system.copy() if "--system-site-packages" in args else Pkgs("")
        if "--without-pip" not in args and (not uv or "--seed" in args):
            seed.dists.add("pip")
        seed.label = f"the `{target}` venv built in the job"
        state.venvs[target] = seed

    def pip(
        self, args: list[str], target: Pkgs | None, ctx: Context, cmd: Command, state: State
    ) -> None:
        if not args or args[0] != "install":
            return
        args = args[1:]
        if has_flag(args, "--target") or "-t" in args or has_flag(args, "--prefix"):
            return
        names, opaque, unpinned = self.requirements(args, ctx)
        if unpinned:
            self.unlocked.append(
                f"{ctx.where}: `{excerpt(cmd.text)}` installs {', '.join(sorted(unpinned))} "
                "without an exact pin"
            )
        if target is None:
            return
        target.dists |= names
        target.opaque += [f"`{cmd.text}`"] if opaque else []

    def requirements(self, args: list[str], ctx: Context) -> tuple[set[str], bool, set[str]]:
        """(names, whether some package cannot be named, names without an exact pin)."""
        names: set[str] = set()
        unpinned: set[str] = set()
        opaque = False
        no_deps = "--no-deps" in args
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in {"-r", "--requirement"} or tok.startswith("--requirement="):
                rel = (
                    args[i + 1]
                    if tok in {"-r", "--requirement"} and i + 1 < len(args)
                    else tok.split("=", 1)[-1]
                )
                got = self.requirements_file(ctx.cwd, rel)
                if got is None:
                    opaque = True
                else:
                    names |= got[0]
                    unpinned |= got[1]
                i += 2 if "=" not in tok else 1
                continue
            if tok in {"-e", "--editable"} and i + 1 < len(args):
                opaque |= not self.path_install(args[i + 1], ctx, names, no_deps)
                i += 2
                continue
            if tok in PIP_VALUE_FLAGS:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            opaque |= not self.requirement(tok, ctx, names, unpinned, no_deps)
            i += 1
        return names, opaque, unpinned

    def requirement(
        self, tok: str, ctx: Context, names: set[str], unpinned: set[str], no_deps: bool
    ) -> bool:
        """Add what one positional `pip install` argument installs; False when it cannot be
        named (a path that is no project, a wheel, a value the shell computes)."""
        if "/" in tok or tok.startswith(".") or tok.endswith((".whl", ".tar.gz", ".zip")):
            return self.path_install(tok, ctx, names, no_deps)
        if DYNAMIC in tok or "$" in tok:
            return False
        name = req_name(tok)
        if name:
            names.add(name)
            if not re.search(r"===?\s*[0-9A-Za-z]", tok) or "*" in tok:
                unpinned.add(name)
        return True

    def path_install(self, word: str, ctx: Context, names: set[str], no_deps: bool) -> bool:
        """Add what installing a local project directory adds; False when it cannot be named."""
        loc = join(ctx.cwd, word.split("[")[0])
        if (
            loc is None
            or not self.index.is_dir(loc)
            or not (self.root / loc / "pyproject.toml").is_file()
        ):
            return False
        try:
            data = tomllib.loads((self.root / loc / "pyproject.toml").read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return False
        proj = data.get("project", {})
        if not proj.get("name"):
            return False
        names.add(norm(str(proj["name"])))
        if not no_deps:
            names |= {req_name(r) for r in proj.get("dependencies", [])}
        return True

    def requirements_file(
        self, cwd: str | None, rel: str, depth: int = 0
    ) -> tuple[set[str], set[str]] | None:
        loc = join(cwd, rel)
        if loc is None or not self.index.is_file(loc):
            return None
        names: set[str] = set()
        unpinned: set[str] = set()
        text = (self.root / loc).read_text(encoding="utf-8").replace("\\\n", " ")
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
                if line.startswith(("-c ", "--constraint ")) or depth >= 4:
                    continue
                inc = self.requirements_file(
                    posixpath.dirname(loc) or ".", line.split(None, 1)[1].strip(), depth + 1
                )
                if inc is None:
                    return None
                names |= inc[0]
                unpinned |= inc[1]
            elif line and not line.startswith("-"):
                name = req_name(line)
                names.add(name)
                if not re.search(r"===?\s*[0-9A-Za-z]", line) or "*" in line.split(";")[0]:
                    unpinned.add(name)
        return names, unpinned

    def uv(self, words: list[str], cmd: Command, ctx: Context, state: State) -> None:
        sub = words[1] if len(words) > 1 else ""
        if sub == "pip" and len(words) > 2 and words[2] in {"install", "sync"}:
            args = words[3:]
            target: Pkgs | None
            python = flag_values(args, "--python") or flag_values(args, "-p")
            if python:
                target = self.interpreter(python[0], ctx, state)
                if target is None and join(ctx.cwd, python[0]) in state.venvs:
                    target = state.venvs[join(ctx.cwd, python[0]) or ""]
            elif "--system" in args or truthy(ctx.env.get("UV_SYSTEM_PYTHON")):
                target = state.system
            else:
                target = self.nearest_venv(ctx, state)
            self.pip(["install", *args], target, ctx, cmd, state)
            return
        if sub == "venv":
            args = words[2:]
            positional = [a for a in args if not a.startswith("-")]
            flags = [a for a in args if a.startswith("-")]
            self.make_venv([*flags, *(positional[:1] or [".venv"])], ctx, state, uv=True)
            return
        if sub == "sync":
            self.uv_sync(words[2:], cmd, ctx, state)
            return
        if sub == "run":
            self.uv_run(words[2:], cmd, ctx, state)

    def nearest_venv(self, ctx: Context, state: State) -> Pkgs | None:
        virtual = ctx.env.get("VIRTUAL_ENV")
        if virtual:
            loc = join(ctx.cwd, virtual)
            return state.venvs.get(loc or "")
        if state.activated:
            return state.venvs.get(state.activated)
        here = ctx.cwd
        while here is not None:
            venv = posixpath.normpath(posixpath.join(here, ".venv"))
            if venv in state.venvs:
                return state.venvs[venv]
            here = (
                None
                if here in {".", "/"} or not in_repo(here)
                else (posixpath.dirname(here) or ".")
            )
        return None

    def uv_project(self, flags: list[str], ctx: Context) -> tuple[str | None, Project | None]:
        """(working directory, project) a uv command resolves, after --directory and --project."""
        cwd = ctx.cwd
        for d in flag_values(flags, "--directory"):
            cwd = join(cwd, d)
        where = cwd
        for p in flag_values(flags, "--project"):
            where = join(cwd, p)
        return cwd, self.project_at(where)

    def project_venv(self, project: Project, ctx: Context) -> str:
        override = ctx.env.get("UV_PROJECT_ENVIRONMENT")
        if override:
            return join(project.loc, override) or override
        return posixpath.normpath(posixpath.join(project.loc, ".venv"))

    def lock_finding(self, flags: list[str], cmd: Command, ctx: Context) -> None:
        if not (
            "--locked" in flags
            or "--frozen" in flags
            or truthy(ctx.env.get("UV_LOCKED"))
            or truthy(ctx.env.get("UV_FROZEN"))
        ):
            self.unlocked.append(f"{ctx.where}: `{excerpt(cmd.text)}` resolves without `--locked`")

    def uv_sync(self, flags: list[str], cmd: Command, ctx: Context, state: State) -> None:
        _cwd, project = self.uv_project(flags, ctx)
        if project is None:
            self.skip(ctx, cmd.text, "a `uv sync` whose project the gate cannot find")
            return
        self.lock_finding(flags, cmd, ctx)
        venv = self.project_venv(project, ctx)
        chosen = project.selected(flags)
        if "--inexact" in flags and venv in state.venvs:
            state.venvs[venv].dists |= chosen
        else:
            state.venvs[venv] = Pkgs(f"the `{venv}` the job's `uv sync` builds", chosen)

    def uv_run(self, args: list[str], cmd: Command, ctx: Context, state: State) -> None:  # noqa: C901
        i = 0
        while i < len(args) and args[i].startswith("-") and args[i] not in {"-m", "--module", "--"}:
            i += 2 if args[i] in UV_VALUE_FLAGS else 1
        flags, command = args[:i], args[i:]
        module = False
        if command[:1] in (["-m"], ["--module"]):
            flags, command, module = flags, command[1:], True
        if command[:1] == ["--"]:
            command = command[1:]
        if not command:
            return
        cwd, project = self.uv_project(flags, ctx)
        sub = Context(ctx.where, cwd, ctx.env, ctx.action_dir)
        head = command[0]
        script_loc = join(cwd, head) if head.endswith(".py") else None
        is_python = module or PYTHON_NAMES.match(Path(head).name) or head in {"pytest", "py.test"}
        if not is_python and script_loc is None:
            if project is not None and "--no-project" not in flags:
                self.uv_env(flags, project, sub, state, cmd)
            return
        with_names = {req_name(v) for v in flag_values(flags, "--with")}
        for rel in flag_values(flags, "--with-requirements"):
            got = self.requirements_file(cwd, rel)
            with_names |= got[0] if got else set()
        inline = self.inline_metadata(script_loc) if script_loc else None
        if "--no-project" in flags or "--script" in flags or inline is not None or project is None:
            env: Pkgs = Pkgs(
                "`uv run` without a project (only what it names)", with_names | (inline or set())
            )
        elif "--isolated" in flags:
            env = Pkgs("`uv run --isolated` as written", project.selected(flags) | with_names)
        else:
            base = self.uv_env(flags, project, sub, state, cmd)
            env = Pkgs("`uv run` as written", base.dists | with_names, list(base.opaque))
        if module:
            self.python(["-m", *command], env, cmd, sub, state, "python", project)
        elif head in {"pytest", "py.test"}:
            self.pytest(command[1:], env, cmd, sub, state, project)
        elif script_loc is not None:
            self.python(command, env, cmd, sub, state, "python", project)
        else:
            self.python(command[1:], env, cmd, sub, state, head, project)

    def uv_env(
        self, flags: list[str], project: Project, ctx: Context, state: State, cmd: Command
    ) -> Pkgs:
        """The project venv after `uv run` with ``flags`` has synced it (or not)."""
        venv = self.project_venv(project, ctx)
        current = state.venvs.get(venv)
        if "--no-sync" in flags or truthy(ctx.env.get("UV_NO_SYNC")):
            return current or Pkgs(f"`uv run --no-sync` in a job that never builds `{venv}`")
        self.lock_finding(flags, cmd, ctx)
        chosen = project.selected(flags)
        if "--exact" in flags or current is None:
            state.venvs[venv] = Pkgs(f"the `{venv}` `uv run` builds", chosen)
        else:
            current.dists |= chosen
        return state.venvs[venv]

    def inline_metadata(self, loc: str) -> set[str] | None:
        if not self.index.is_file(loc):
            return None
        text = (self.root / loc).read_text(encoding="utf-8", errors="replace")
        m = re.search(r"(?m)^# /// script\s*$(.*?)^# ///\s*$", text, re.S)
        if not m:
            return None
        body = "\n".join(
            line[2:] if line.startswith("# ") else line[1:] for line in m.group(1).splitlines()
        )
        try:
            data = tomllib.loads(body)
        except tomllib.TOMLDecodeError:
            return set()
        return {req_name(r) for r in data.get("dependencies", [])}

    # -- Python runs

    def python_paths(self, ctx: Context, isolated: bool) -> tuple[list[str], bool]:
        """PYTHONPATH entries, and whether one of them is a place the gate cannot compute."""
        if isolated:
            return [], False
        raw = ctx.env.get("PYTHONPATH", "")
        paths: list[str] = []
        unknown = False
        for part in raw.split(":") if raw else []:
            loc = join(ctx.cwd, part) if part else ctx.cwd
            if loc is None or "GHA_EXPRESSION" in part:
                unknown = True
            else:
                paths.append(loc)
        return paths, unknown

    def python(  # noqa: C901
        self,
        args: list[str],
        env: Pkgs,
        cmd: Command,
        ctx: Context,
        state: State,
        interp: str,
        project: Project | None = None,
    ) -> None:
        isolated = no_script_dir = False
        i = 0
        while i < len(args) and args[i].startswith("-") and args[i] not in {"-", "-c", "-m"}:
            flag = args[i]
            if flag in PY_VALUE_FLAGS:
                i += 2
                continue
            if not flag.startswith("--"):
                isolated |= "I" in flag or "E" in flag
                no_script_dir |= "I" in flag or "P" in flag
                if flag[1:2] in {"c", "m"}:
                    break
            i += 1
        rest = args[i:]
        if {"--version", "-V", "-h", "--help"} & set(args[:i]):
            return  # prints and exits; runs no program
        no_script_dir |= truthy(ctx.env.get("PYTHONSAFEPATH")) and not isolated
        extra, unknown = self.python_paths(ctx, isolated)
        if not rest:
            if cmd.heredoc is not None:
                self.judge_code(
                    ctx,
                    cmd.text,
                    env,
                    cmd.heredoc,
                    [*([] if no_script_dir else [ctx.cwd]), *extra],
                    state,
                    unknown,
                )
            elif any(op == "<" for op, _ in cmd.redirects):
                self.stdin_file(cmd, ctx, env, extra, unknown, no_script_dir, state)
            else:
                self.skip(ctx, cmd.text, "Python reads its program from a pipe")
            return
        head = rest[0]
        if head.startswith("-c") and len(head) > 2:
            rest = ["-c", head[2:], *rest[1:]]
        if head.startswith("-m") and len(head) > 2:
            rest = ["-m", head[2:], *rest[1:]]
        head = rest[0]
        here: list[str | None] = [] if no_script_dir else [ctx.cwd]
        if head == "-c":
            if len(rest) < 2 or DYNAMIC in rest[1] or re.search(r"\$\{?[A-Za-z_]", rest[1]):
                self.skip(ctx, cmd.text, "`python -c` with code the shell computes")
                return
            self.judge_code(ctx, cmd.text, env, rest[1], [*here, *extra], state, unknown)
            return
        if head == "-":
            if cmd.heredoc is not None:
                self.judge_code(ctx, cmd.text, env, cmd.heredoc, [*here, *extra], state, unknown)
            else:
                self.stdin_file(cmd, ctx, env, extra, unknown, no_script_dir, state)
            return
        if head == "-m":
            if len(rest) < 2:
                return
            self.module(rest[1], rest[2:], env, cmd, ctx, state, [*here, *extra], unknown, project)
            return
        loc = join(ctx.cwd, head)
        if loc is None:
            self.skip(ctx, cmd.text, "a script path the gate cannot compute")
            return
        if loc.startswith("$"):
            self.skip(
                ctx, cmd.text, f"a script path the gate cannot compute (under {loc.split('/')[0]})"
            )
            return
        if not in_repo(loc):
            self.skip(ctx, cmd.text, "a script outside the repository")
            return
        if not self.index.is_file(loc):
            self.skip(ctx, cmd.text, f"{loc} is not in the checkout (an earlier step may make it)")
            return
        paths = ([] if no_script_dir else [posixpath.dirname(loc) or "."]) + extra
        self.judge(
            Run(cmd.text, env, [(loc, paths, None)], unknown_paths=unknown, project=project), ctx
        )

    def stdin_file(
        self,
        cmd: Command,
        ctx: Context,
        env: Pkgs,
        extra: list[str],
        unknown: bool,
        no_dir: bool,
        state: State,
    ) -> None:
        source = next((t for op, t in cmd.redirects if op == "<"), None)
        loc = join(ctx.cwd, source) if source else None
        if loc is None or not self.index.is_file(loc):
            self.skip(ctx, cmd.text, "Python reads its program from a file the gate cannot find")
            return
        text = (self.root / loc).read_text(encoding="utf-8", errors="replace")
        self.judge_code(
            ctx, cmd.text, env, text, [*([] if no_dir else [ctx.cwd]), *extra], state, unknown
        )

    def judge_code(
        self,
        ctx: Context,
        label: str,
        env: Pkgs,
        code: str,
        paths: list[str | None],
        state: State,
        unknown: bool = False,
    ) -> None:
        try:
            ast.parse(code)
        except (SyntaxError, ValueError):
            self.skip(ctx, label, "inline Python the gate cannot parse")
            return
        known = [p for p in paths if p is not None]
        unknown |= len(known) != len(paths)
        loc = posixpath.join(ctx.cwd or ".", "<inline>.py")
        self.judge(Run(label, env, [(loc, known, code)], unknown_paths=unknown), ctx)

    def module(
        self,
        name: str,
        args: list[str],
        env: Pkgs,
        cmd: Command,
        ctx: Context,
        state: State,
        paths: list[str | None],
        unknown: bool,
        project: Project | None,
    ) -> None:
        if DYNAMIC in name or "$" in name:
            self.skip(ctx, cmd.text, "a module name the shell computes")
            return
        top = name.split(".")[0]
        if name in {"pytest", "py.test"}:
            self.pytest(args, env, cmd, ctx, state, project)
            return
        if name == "pip":
            self.pip(args, env, ctx, cmd, state)
            return
        if name in {"venv", "virtualenv"}:
            self.make_venv(args, ctx, state)
            return
        known = [p for p in paths if p is not None]
        unknown |= len(known) != len(paths)
        if name == "unittest":
            self.unittest(args, env, cmd, ctx, known, unknown)
            return
        files = self.index.find_module(name, known)
        if files is None:
            if top in sys.stdlib_module_names:
                return
            if unknown and dist_of(top) not in self.declared():
                self.skip(
                    ctx, cmd.text, f"module {name} may be on a sys.path the gate cannot compute"
                )
                return
            self.judge(
                Run(cmd.text, env, [], need=[(dist_of(top), f"`-m {name}`")], project=project), ctx
            )
            return
        main = files[-1]
        if main.endswith("/__init__.py"):
            candidate = main[: -len("__init__.py")] + "__main__.py"
            files.append(candidate) if self.index.is_file(candidate) else None
        self.judge(
            Run(
                cmd.text,
                env,
                [(f, known, None) for f in files],
                unknown_paths=unknown,
                project=project,
            ),
            ctx,
        )

    def unittest(
        self,
        args: list[str],
        env: Pkgs,
        cmd: Command,
        ctx: Context,
        paths: list[str],
        unknown: bool,
    ) -> None:
        if args[:1] == ["discover"] or not [a for a in args if not a.startswith("-")]:
            opts = args[1:] if args[:1] == ["discover"] else args
            start = flag_values(opts, "-s") or flag_values(opts, "--start-directory")
            pattern = (flag_values(opts, "-p") or flag_values(opts, "--pattern") or ["test*.py"])[0]
            top = flag_values(opts, "-t") or flag_values(opts, "--top-level-directory")
            positional = [
                a for a in opts if not a.startswith("-") and a not in start + [pattern] + top
            ]
            directory = join(ctx.cwd, (start or positional or ["."])[0])
            if directory is None or not self.index.is_dir(directory):
                self.skip(ctx, cmd.text, "a unittest start directory the gate cannot find")
                return
            files = [
                str(p.relative_to(self.root))
                for p in sorted((self.root / directory).rglob(pattern))
                if not SKIPPED_DIRS & set(p.relative_to(self.root).parts)
            ]
            top_dir = join(ctx.cwd, top[0]) if top else directory
            discovered = [(f, [top_dir or directory, *paths], None) for f in files]
            self.judge(Run(cmd.text, env, discovered, unknown_paths=unknown), ctx)
            return
        entries: list[tuple[str, list[str], str | None]] = []
        for name in [a for a in args if not a.startswith("-")]:
            found = self.index.find_module(name, paths)
            if found is None:
                self.skip(ctx, cmd.text, f"unittest module {name} the gate cannot find")
                continue
            entries += [(f, paths, None) for f in found]
        self.judge(Run(cmd.text, env, entries, unknown_paths=unknown), ctx)

    def pytest(  # noqa: C901
        self,
        args: list[str],
        env: Pkgs,
        cmd: Command,
        ctx: Context,
        state: State,
        project: Project | None = None,
    ) -> None:
        need = [("pytest", "pytest itself")]
        if has_flag(args, "--cov"):
            need.append(("pytest-cov", "`--cov`"))
        if has_flag(args, "-n") or has_flag(args, "--numprocesses"):
            need.append(("pytest-xdist", "`-n`"))
        targets: list[str] = []
        i = 0
        while i < len(args):
            tok = args[i]
            if tok in PYTEST_VALUE_FLAGS:
                i += 2
                continue
            if not tok.startswith("-"):
                targets.append(tok.split("::")[0])
            i += 1
        rootdir, ini = self.pytest_rootdir(ctx.cwd)
        if not targets:
            # pytest reads `testpaths` only when it is started from its rootdir.
            targets = ini.get("testpaths", ["."]) if rootdir == ctx.cwd else ["."]
        patterns = ini.get("python_files") or ["test_*.py", "*_test.py"]
        extra, unknown = self.python_paths(ctx, False)
        for p in ini.get("pythonpath") or []:
            loc = join(rootdir or ".", p)
            if loc is not None:
                extra.append(loc)
        files: list[str] = []
        for target in targets:
            loc = join(ctx.cwd, target)
            if loc is None:
                self.skip(
                    ctx,
                    cmd.text,
                    f"a test path the gate cannot compute ({target.replace(DYNAMIC, '')})",
                )
                continue
            if self.index.is_file(loc):
                files.append(loc)
            elif self.index.is_dir(loc):
                for pattern in patterns:
                    files += [
                        str(p.relative_to(self.root))
                        for p in sorted((self.root / loc).rglob(pattern))
                        if not SKIPPED_DIRS & set(p.relative_to(self.root).parts)
                    ]
            else:
                self.skip(
                    ctx, cmd.text, f"{loc} is not in the checkout (an earlier step may make it)"
                )
        conftests: set[str] = set()
        entries = []
        for f in sorted(set(files)):
            entries.append((f, [self.basedir(f), *extra], None))
            d = posixpath.dirname(f) or "."
            while True:
                c = posixpath.normpath(posixpath.join(d, "conftest.py"))
                if self.index.is_file(c) and c not in conftests:
                    conftests.add(c)
                    entries.append((c, [self.basedir(c), *extra], None))
                if d == "." or (ctx.cwd and d == ctx.cwd):
                    break
                d = posixpath.dirname(d) or "."
        self.judge(
            Run(cmd.text, env, entries, need=need, unknown_paths=unknown, project=project), ctx
        )

    def pytest_rootdir(self, cwd: str | None) -> tuple[str | None, dict[str, list[str]]]:
        """pytest's rootdir from ``cwd``: the nearest directory with a pytest.ini, or a
        pyproject.toml with [tool.pytest.ini_options]; and the options it sets."""
        here = cwd
        while here is not None and in_repo(here):
            ini_file = self.root / here / "pytest.ini"
            if ini_file.is_file():
                parser = configparser.ConfigParser()
                try:
                    parser.read_string(ini_file.read_text(encoding="utf-8"))
                except (configparser.Error, OSError):
                    return here, {}
                section = parser["pytest"] if parser.has_section("pytest") else {}
                return here, {
                    k: str(section[k]).split()
                    for k in ("testpaths", "python_files", "pythonpath")
                    if k in section
                }
            pyproject = self.root / here / "pyproject.toml"
            if pyproject.is_file():
                try:
                    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                except (OSError, tomllib.TOMLDecodeError):
                    data = {}
                opts = data.get("tool", {}).get("pytest", {}).get("ini_options")
                if isinstance(opts, dict):
                    got: dict[str, list[str]] = {}
                    for key in ("testpaths", "python_files", "pythonpath"):
                        val = opts.get(key)
                        if val:
                            got[key] = (
                                val.split() if isinstance(val, str) else [str(v) for v in val]
                            )
                    return here, got
            if here == ".":
                break
            here = posixpath.dirname(here) or "."
        return cwd, {}

    def basedir(self, loc: str) -> str:
        """pytest's rootdir insertion: the first directory upwards without an __init__.py."""
        d = posixpath.dirname(loc) or "."
        while d != "." and self.index.is_file(posixpath.join(d, "__init__.py")):
            d = posixpath.dirname(d) or "."
        return d

    def shebang(self, loc: str, args: list[str], cmd: Command, ctx: Context, state: State) -> None:
        try:
            first = (self.root / loc).read_text(encoding="utf-8", errors="replace").splitlines()[:1]
        except OSError:
            return
        line = first[0] if first else ""
        if not line.startswith("#!"):
            if loc.endswith(".py"):
                self.skip(
                    ctx, cmd.text, f"{loc} is run directly but has no `#!` line naming Python"
                )
            return
        words = line[2:].split()
        if words and Path(words[0]).name == "env":
            words = [w for w in words[1:] if not w.startswith("-")]
        if not words:
            return
        name = Path(words[0]).name
        if name == "uv":
            self.skip(
                ctx, cmd.text, "a `uv run --script` shebang; its inline metadata is not judged here"
            )
            return
        if not PYTHON_NAMES.match(name):
            return
        env = self.interpreter(name, ctx, state)
        if env is None:
            self.skip(ctx, cmd.text, "an interpreter no step of the job built")
            return
        paths, unknown = self.python_paths(ctx, False)
        self.judge(
            Run(
                cmd.text,
                env,
                [(loc, [posixpath.dirname(loc) or ".", *paths], None)],
                unknown_paths=unknown,
            ),
            ctx,
        )

    # -- verdicts

    def skip(self, ctx: Context, text: str, reason: str) -> None:
        self.not_judged.append(f"{ctx.where}: `{excerpt(text)}`: {reason.replace(DYNAMIC, '')}")

    def judge(self, run: Run, ctx: Context) -> None:
        env = run.env
        if env is None:
            self.skip(ctx, run.label, "an interpreter no step of the job built")
            return
        self.judged += 1
        entries = [(loc, paths, src, run.unknown_paths) for loc, paths, src in run.entries]
        got = reach(self.index, entries, self.declared())
        self.in_functions |= got.in_functions
        self.computed |= got.computed
        self.computed_launches |= got.computed_launches
        for note in got.not_judged:
            self.not_judged.append(f"{ctx.where}: {note}")
        missing: dict[str, str] = {}
        for dist, why in run.need:
            if dist not in env.dists:
                missing.setdefault(dist, why)
        for imp, origin, uncertain in got.third_party:
            dist = dist_of(imp)
            if dist in env.dists:
                continue
            if uncertain:
                self.not_judged.append(
                    f"{ctx.where}: `import {imp}` in {origin}: no project declares {dist}, and the "
                    "file's sys.path is one the gate cannot compute, so it may be a local module"
                )
                continue
            missing.setdefault(dist, f"imported by {origin}")
        label = excerpt(run.label)
        for dist, why in sorted(missing.items()):
            if env.opaque:
                self.not_judged.append(
                    f"{ctx.where}: `{label}` needs {dist} ({why}); it may come from "
                    f"{env.opaque[0]}, an install whose packages the gate cannot name"
                )
                continue
            project = run.project or self.project_at(ctx.cwd) or self.project_at(".")
            extra = project.declared_in(dist) if project else []
            fix = (
                f"run it with `uv run --locked {extra[0]} ...` "
                f"or after `uv sync --locked {extra[0]}`"
                if extra
                else "declare it in pyproject.toml, lock it, and install it in this job"
            )
            self.findings.append(
                f"{ctx.where}: `{label}` needs {dist} ({why}) but runs under {env.label}; {fix}"
            )


def excerpt(text: str) -> str:
    return " ".join(text.replace("\\\n", " ").replace(DYNAMIC, "").split())[:200]


def load_yaml(path: Path) -> dict[str, Any]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(doc, dict):
        raise yaml.YAMLError(f"{path} is not a mapping")
    return doc


def load(gate: Gate, workflows: Path) -> dict[str, dict[str, Any]]:
    """The workflows, and every composite action into ``gate.actions``."""
    if gate.project_at(".") is None:
        raise OSError(f"no pyproject.toml with a [project] table at {gate.root}")
    docs = {
        p.name: load_yaml(p) for p in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")])
    }
    for pattern in ("action.yml", "action.yaml"):
        for p in sorted(gate.root.rglob(pattern)):
            rel = p.relative_to(gate.root)
            if not SKIPPED_DIRS & set(rel.parts):
                gate.actions[rel.as_posix()] = load_yaml(p)
    return docs


def report(gate: Gate, steps: int, workflows: int, standalone: int) -> None:
    for line in gate.not_judged:
        print(f"NOT JUDGED: {line}")
    for line in gate.findings:
        print(f"FINDING: {line}")
    print(
        f"checked {steps} steps in {workflows} workflows and {len(gate.actions)} actions "
        f"({standalone} also on their own): {gate.judged} Python runs judged, "
        f"{len(gate.not_judged)} not judged (listed above), {len(gate.findings)} findings"
    )
    for line in gate.unlocked:
        print(f"LOCK NOT JUDGED: {line}")
    funcs = sorted({origin for _name, origin in gate.in_functions})
    computed = ", ".join(sorted(gate.computed)) or "none"
    launches = ", ".join(sorted(gate.computed_launches)) or "none"
    print(
        "not judged by design: "
        f"{len(gate.in_functions)} third-party imports or `-m` launches inside functions in "
        f"{len(funcs)} reached files (they run only when called); computed import names in "
        f"{len(gate.computed)} reached files ({computed}); sys.executable launches of a "
        f"computed path in {len(gate.computed_launches)} reached files ({launches}); and the "
        f"lock: {len(gate.unlocked)} installs resolve without `--locked` or an exact pin "
        "(listed above)"
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--workflows", type=Path, default=None)
    args = ap.parse_args(argv)
    root = args.root.resolve()
    gate = Gate(root)
    try:
        docs = load(gate, args.workflows or root / ".github" / "workflows")
    except (OSError, yaml.YAMLError, tomllib.TOMLDecodeError) as exc:
        print(f"could not read the repository: {exc}", file=sys.stderr)
        return 2
    if not docs:
        print("no workflows found; nothing was verified", file=sys.stderr)
        return 2
    steps = sum(gate.check_workflow(name, doc) for name, doc in docs.items())
    standalone = 0
    for rel, doc in sorted(gate.actions.items()):
        if rel not in gate.used_actions:
            standalone += 1
            steps += gate.check_action(rel, doc, State(), {})
    report(gate, steps, len(docs), standalone)
    return 1 if gate.findings else 0


if __name__ == "__main__":
    sys.exit(main())
