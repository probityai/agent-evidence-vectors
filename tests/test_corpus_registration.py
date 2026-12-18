"""A corpus is registered in every place that makes something judge it.

Adding a corpus once meant a spec, a reader, a manifest, a digest and a coverage entry, and
still failed the batch: the Go reader had no reader for the suite, the intake generator had
no checker for it, and the installed-wheel replay and the CI step that runs its own checker
were missed and found only by comparing sibling corpora by hand. Nothing named the places.

This test names them, for every ``[[corpus]]`` row of ``corpora/REGISTRY.toml``:

* the corpus is judged by a Go reader (its manifest ``suite`` equals one Go string literal of
  the ``corpusreaders`` package outside its tests and comments), or its id is in
  ``PYTHON_CHECKERS`` of ``scripts/gen-intake-records.py``;
* a corpus in ``PYTHON_CHECKERS`` has a branch for it on a code line of
  ``scripts/installed-wheel-replay.sh``, its ``check_vectors.py`` exists, and a step of
  ``.github/workflows/ci.yml`` that can fail the job runs it with a Python interpreter;
* nothing is registered twice, and no registration names a corpus the registry lacks, except
  a ``PYTHON_CHECKERS`` entry that ``PENDING_CORPORA`` below names with the open pull request
  that adds its corpus; a pending entry whose corpus is now registered is refused as stale;
* a packaged reader that judges one case file of a corpus (a module that binds ``verify`` and
  whose ``ROOT`` holds a manifest of ``{"id", "path", "files", "expected"}`` entries) is in
  ``CASE_READERS`` of ``tests/test_strict_json_readers.py``, or is named in
  ``STRICT_JSON_NOT_YET`` below, which only shrinks.

Ids, suites and paths are compared byte for byte, as the readers that select at run time
compare them. A source that cannot be read fails the test with the file named, and a scan
that read nothing is refused, never passed as vacuously complete.

The Go check is a necessary condition, not the whole proof: the batch step "one harness
judges every corpus" builds the binary and runs it. This test is the cheap part, so a missed
registration fails on the pull request and not in the queue.

Every rule is a function of a repository root, so each refusal is also driven against a
small copy of the tree with one registration removed or misspelled.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import json
import posixpath
import re
import shlex
import sys
import tomllib
import uuid
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import ModuleType
from typing import NamedTuple

import pytest

REPO = Path(__file__).resolve().parents[1]

#: The one corpus with no MANIFEST.json: the reference rail's own vectors, judged by
#: ``packaging/run_vectors.py --self-test`` and not by a suite reader.
RAIL_CORPUS = "vectors"

#: The package the packaged case readers live in, under ``packaging/``.
PACKAGE = "agent_evidence_vectors"

#: Packaged readers that judge a case-shaped corpus and are not yet in the strict-JSON list.
#: Each is debt, not an exemption: the name leaves this list when the reader is added to
#: ``CASE_READERS``, and the test refuses a name that is already there.
#: agentidentity: the harness finds no accepted member it can hand the reader.
STRICT_JSON_NOT_YET: frozenset[str] = frozenset({"agentidentity"})

#: The debt as it stood when the list was written. STRICT_JSON_NOT_YET may only lose names:
#: a new case reader goes into CASE_READERS, never here.
STRICT_JSON_DEBT_CEILING: frozenset[str] = frozenset({"agentidentity"})


class Pending(NamedTuple):
    """A ``PYTHON_CHECKERS`` entry that main holds before the corpus it names is registered."""

    corpus: str
    #: The open pull request that adds the corpus to ``corpora/REGISTRY.toml``.
    pr: int
    reason: str


#: Checker entries for corpora the registry does not list yet, each with the open pull request
#: that adds the corpus and why the checker landed first. An unregistered checker entry this
#: table does not name is refused. An entry whose corpus the registry now lists is refused as
#: stale, so the pull request that adds a corpus deletes its line here and the table only
#: shrinks. A tuple, not a dict, so a corpus written twice is seen and refused.
PENDING_CORPORA: tuple[Pending, ...] = (
    Pending(
        "vectors-holder-bound-credential",
        934,
        "the intake checker landed in PYTHON_CHECKERS with the count gate fix (#900) "
        "before the pull request that adds the corpus",
    ),
    Pending(
        "vectors-destination-narrowed-exchange",
        935,
        "the intake checker landed in PYTHON_CHECKERS with the count gate fix (#900) "
        "before the pull request that adds the corpus",
    ),
    Pending(
        "vectors-identity-assurance",
        937,
        "the intake checker landed in PYTHON_CHECKERS with the count gate fix (#900) "
        "before the pull request that adds the corpus",
    ),
)


class SourceError(AssertionError):
    """A registration source that cannot be read; the message names the file."""


def _rel(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def read_source(root: Path, path: Path) -> str:
    """The text of one source, or a failure that names it."""
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise SourceError(f"{_rel(root, path)}: cannot be read ({error})") from error


def surrounded(text: str) -> bool:
    return text != text.strip()


# --- the registry ---------------------------------------------------------------------------


def corpus_rows(root: Path) -> list[dict[str, str]]:
    path = root / "corpora" / "REGISTRY.toml"
    try:
        registry = tomllib.loads(read_source(root, path))
    except tomllib.TOMLDecodeError as error:
        raise SourceError(f"corpora/REGISTRY.toml: is not TOML ({error})") from error
    rows = registry.get("corpus", [])
    if not isinstance(rows, list) or not all(
        isinstance(row, dict)
        and isinstance(row.get("id"), str)
        and isinstance(row.get("path"), str)
        for row in rows
    ):
        raise SourceError("corpora/REGISTRY.toml: a [[corpus]] row lacks a string id or path")
    return rows


def manifest_suite(root: Path, row: dict[str, str]) -> str | None:
    """The ``suite`` a corpus's manifest declares, or None for a corpus with no manifest."""
    path = root / row["path"] / "MANIFEST.json"
    if not path.is_file():
        return None
    try:
        manifest = json.loads(read_source(root, path))
    except ValueError as error:
        raise SourceError(f"{_rel(root, path)}: is not JSON ({error})") from error
    if not isinstance(manifest, dict):
        raise SourceError(f"{_rel(root, path)}: is not a JSON object")
    suite = manifest.get("suite")
    return suite if isinstance(suite, str) and suite else ""


def duplicate_rows(rows: list[dict[str, str]]) -> list[str]:
    """An id or a path on two rows, named with both rows; the text does not depend on order."""
    by_id: dict[str, list[str]] = {}
    by_path: dict[str, list[str]] = {}
    for row in rows:
        by_id.setdefault(row["id"], []).append(row["path"])
        by_path.setdefault(posixpath.normpath(row["path"]), []).append(row["id"])
    found = [
        f"{corpus}: is on {len(paths)} rows of corpora/REGISTRY.toml (paths {sorted(paths)})"
        for corpus, paths in sorted(by_id.items())
        if len(paths) > 1
    ]
    found += [
        f"{path}: is the path of {len(ids)} rows of corpora/REGISTRY.toml (ids {sorted(ids)})"
        for path, ids in sorted(by_path.items())
        if len(ids) > 1
    ]
    return found


# --- the Go readers: string literals, read by a small Go lexer --------------------------------

GO_ESCAPES = {
    "a": 7,
    "b": 8,
    "f": 12,
    "n": 10,
    "r": 13,
    "t": 9,
    "v": 11,
    "\\": 92,
    "'": 39,
    '"': 34,
}
GO_HEX_ESCAPES = {"x": 2, "u": 4, "U": 8}


def _go_quoted(text: str, start: int, where: str) -> tuple[bytes, int]:
    """The decoded bytes of the interpreted literal (or rune) opening at ``start``, and its end."""
    quote, value, i = text[start], bytearray(), start + 1
    while i < len(text):
        ch = text[i]
        if ch == quote:
            return bytes(value), i + 1
        if ch == "\n":
            break
        if ch != "\\":
            value += ch.encode("utf-8")
            i += 1
            continue
        code = text[i + 1 : i + 2]
        if code in GO_ESCAPES:
            value.append(GO_ESCAPES[code])
            i += 2
        elif code in GO_HEX_ESCAPES:
            digits = text[i + 2 : i + 2 + GO_HEX_ESCAPES[code]]
            if not re.fullmatch(r"[0-9a-fA-F]+", digits) or len(digits) != GO_HEX_ESCAPES[code]:
                raise SourceError(f"{where}: a \\{code} escape with too few hex digits")
            number = int(digits, 16)
            try:
                value += bytes([number]) if code == "x" else chr(number).encode("utf-8")
            except (ValueError, UnicodeEncodeError) as error:
                raise SourceError(f"{where}: \\{code}{digits} is no code point") from error
            i += 2 + len(digits)
        elif re.fullmatch(r"[0-7]{3}", text[i + 1 : i + 4]) and int(text[i + 1 : i + 4], 8) < 256:
            value.append(int(text[i + 1 : i + 4], 8))
            i += 4
        else:
            raise SourceError(f"{where}: an unknown escape \\{code}")
    raise SourceError(f"{where}: a {quote} literal is not closed on its line")


def go_string_literals(text: str, where: str) -> list[bytes]:
    """Every string literal of one Go source, decoded; comments and runes are not literals."""
    found: list[bytes] = []
    i = 0
    while i < len(text):
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise SourceError(f"{where}: a /* comment is not closed")
            i = end + 2
        elif text[i] == "`":
            end = text.find("`", i + 1)
            if end < 0:
                raise SourceError(f"{where}: a raw literal is not closed")
            found.append(text[i + 1 : end].replace("\r", "").encode("utf-8"))
            i = end + 1
        elif text[i] in "\"'":
            value, i = _go_quoted(text, i, where)
            if text[i - 1] == '"':
                found.append(value)
        else:
            i += 1
    return found


def go_literals(root: Path) -> set[bytes]:
    """The string literals of every non-test Go file of the reader package."""
    package = root / "corpusreaders"
    if not package.is_dir():
        raise SourceError("corpusreaders: the Go reader package is missing")
    literals: set[bytes] = set()
    for path in sorted(package.glob("*.go")):
        if not path.name.endswith("_test.go"):
            literals.update(go_string_literals(read_source(root, path), _rel(root, path)))
    return literals


# --- the Python checkers: one value, read from source and at run time -------------------------

GENERATOR = Path("scripts") / "gen-intake-records.py"


def python_checkers_from_source(root: Path) -> list[str]:
    """The ids ``PYTHON_CHECKERS`` names in the intake generator, read without running it."""
    text = read_source(root, root / GENERATOR)
    try:
        tree = ast.parse(text)
    except SyntaxError as error:
        raise SourceError(f"{GENERATOR.as_posix()}: does not parse ({error})") from error
    constants: dict[str, str] = {}
    first: ast.stmt | None = None
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else []
        if isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets = [node.target]
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if "PYTHON_CHECKERS" in names:
            first = node
            break
        value = node.value if isinstance(node, ast.Assign) else None
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            constants.update({name: value.value for name in names})
    if first is None:
        raise SourceError(f"{GENERATOR.as_posix()}: declares no PYTHON_CHECKERS")
    # A later binding is not read here: the run-time value in python_checkers() catches it.
    if not isinstance(first, ast.Assign) or not isinstance(first.value, (ast.Tuple, ast.List)):
        raise SourceError(
            f"{GENERATOR.as_posix()}: PYTHON_CHECKERS is not one plain tuple or list assignment"
        )
    return [_checker_id(element, constants) for element in first.value.elts]


def _checker_id(element: ast.expr, constants: dict[str, str]) -> str:
    """One element of the PYTHON_CHECKERS literal: a string, or a name bound to one above it."""
    if isinstance(element, ast.Name) and element.id in constants:
        return constants[element.id]
    if isinstance(element, ast.Constant) and isinstance(element.value, str):
        return element.value
    raise SourceError(
        f"{GENERATOR.as_posix()}: PYTHON_CHECKERS holds {ast.unparse(element)}, "
        "which is no string or string constant"
    )


def python_checkers_at_run_time(root: Path) -> object:
    """The generator's own ``PYTHON_CHECKERS``, from the generator of the tree under test."""
    path = root / GENERATOR
    name = f"gen_intake_records_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SourceError(f"{GENERATOR.as_posix()}: cannot be imported")
    module = importlib.util.module_from_spec(spec)
    saved = list(sys.path)
    try:
        spec.loader.exec_module(module)
    except (Exception, SystemExit) as error:
        raise SourceError(f"{GENERATOR.as_posix()}: fails on import ({error!r})") from error
    finally:
        sys.path[:] = saved
    return getattr(module, "PYTHON_CHECKERS", None)


def python_checkers(root: Path) -> tuple[list[str], list[str]]:
    """The checker ids, and a finding when the source read and the run-time value disagree."""
    ids = python_checkers_from_source(root)
    value = python_checkers_at_run_time(root)
    if not isinstance(value, (tuple, list)) or list(value) != ids:
        return ids, [
            (
                f"{GENERATOR.as_posix()}: PYTHON_CHECKERS read from source is {ids}, but the "
                f"generator's own value is {value!r} (a later binding the source read misses)"
            )
        ]
    return ids, []


# --- the installed-wheel replay ---------------------------------------------------------------

REPLAY = Path("scripts") / "installed-wheel-replay.sh"
BRANCH_RE = re.compile(r'"\$corpus" = ([\w.-]+)(?=[\s;\]]|$)')


def shell_code(line: str) -> str:
    """One shell line without its comment: a ``#`` that starts a word, outside quotes."""
    quote, i, previous = "", 0, " "
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "\\":
            i += 1
        elif ch == "#" and previous in " \t;&|(":
            return line[:i]
        previous = ch
        i += 1
    return line


def replay_branches(root: Path) -> set[str]:
    """The corpus ids the installed-wheel replay gives its own branch on a code line."""
    text = read_source(root, root / REPLAY)
    return {m for line in text.splitlines() for m in BRANCH_RE.findall(shell_code(line))}


# --- the CI steps that run a checker ----------------------------------------------------------
#
# A step counts as running a checker only when the reader can tell, from the step's text alone,
# that the checker runs and that its failure fails the job. The reader is fail-closed: a
# spelling it cannot read by the grammar below is no run, never a guess.
#
# * The step and its job carry no `if` the reader cannot tell is live, and no
#   `continue-on-error` other than false; the shell is `bash` or `sh` (both start with errexit
#   on), named by the step, else by `defaults.run.shell` of the job, else of the workflow, else
#   the runner's default, which is `bash -e` only on a runner the job names literally and that
#   is not Windows; no working directory other than the root; no env key the shell or the
#   interpreter starts from; and no earlier `run` step of the job writes $GITHUB_ENV or
#   $GITHUB_PATH.
# * The run is one line that is exactly one simple command (an ending `;` allowed):
#   `[uv run <uv option>... [--]] [.venv/bin/]<python|python3|python3.N> <python option>...
#   <script> ...`,
#   where every word after `uv run` up to the interpreter is a known option of `uv run` or its
#   argument, and <script> is the registered path byte for byte. A subshell, a group, a
#   substitution, an operator, a redirection or a wrapper word on that line makes it no run.
# * Every line before it keeps the shell as it was: each of its commands is an external
#   program or a builtin that changes no shell state, or `set` turning options on; no subshell,
#   group, substitution, heredoc, open quote or trailing operator that could hold the next
#   line. A line that breaks this ends the reading of the step: no run after it counts.
#
# The reader judges the text that runs the checker, not the checker's bytes at run time: a
# step that rewrites the script before running it is sabotage, which review catches, not a
# missed registration, which this test exists to catch.

WORKFLOW = Path(".github") / "workflows" / "ci.yml"
#: The interpreter by name on PATH, or the repository's own environment that ci__python
#: creates and calls as `.venv/bin/python`; any other path is a program the reader cannot tell.
INTERPRETER_RE = re.compile(r"(?:\.venv/bin/)?python(?:3(?:\.[0-9]+)?)?")
#: Options of `uv run` that take no argument and change neither the directory nor the command.
UV_RUN_FLAGS = frozenset(
    {
        "--active",
        "--all-extras",
        "--all-groups",
        "--compile-bytecode",
        "--dev",
        "--exact",
        "--frozen",
        "--isolated",
        "--locked",
        "--no-cache",
        "--no-config",
        "--no-default-groups",
        "--no-dev",
        "--no-editable",
        "--no-progress",
        "--no-project",
        "--no-sync",
        "--offline",
        "--quiet",
        "--refresh",
        "--reinstall",
        "--verbose",
        "-q",
        "-v",
    }
)
#: Options of `uv run` that take one argument (as the next word or after `=`) and change
#: neither the directory nor the command. --directory, --project and --env-file are not here.
UV_RUN_OPTIONS = frozenset(
    {
        "--default-index",
        "--exclude-newer",
        "--extra",
        "--extra-index-url",
        "--group",
        "--index",
        "--index-url",
        "--no-extra",
        "--no-group",
        "--only-group",
        "--package",
        "--prerelease",
        "--python",
        "--resolution",
        "--with",
        "--with-editable",
        "--with-requirements",
        "-p",
    }
)
PYTHON_FLAGS_RE = re.compile(r"-[BEIOPSbqsuv]+")
PYTHON_OPTIONS_WITH_ARGUMENT = frozenset({"-X", "-W"})
#: Operators that end one command of a line. Every other token made only of operator
#: characters (a subshell, a group, a heredoc, a case arm) is beyond the grammar.
COMMAND_OPERATORS = frozenset({";", "&&", "||", "|", "|&", "&"})
REDIRECTIONS = frozenset({">", ">>", "<", ">&", "<&", "&>", "&>>", ">|", "<>"})
#: Characters Python's splitlines() breaks on and bash does not: a line holding one is a line
#: the two read differently, so the reader refuses it.
OTHER_LINE_BREAKS = frozenset("\r\x0b\x0c\x1c\x1d\x1e\x85  ")
OPERATOR_CHARS = frozenset("();<>|&")
#: Bash builtins and reserved words. A command named by one of them may change the shell the
#: next line runs in, unless it is in HARMLESS_BUILTINS or is `set` turning options on.
SHELL_BUILTINS = frozenset(
    re.split(
        r"\s+",
        """
        ! . : [ [[ ]] { } alias bg bind break builtin caller case cd command compgen complete
        compopt continue coproc declare dirs disown do done echo elif else enable esac eval exec
        exit export false fc fg fi for function getopts hash help history if in jobs kill let
        local logout mapfile popd printf pushd pwd read readarray readonly return select set
        shift shopt source suspend test then time times trap true type typeset ulimit umask
        unalias unset until wait while
        """.strip(),
    )
)
#: Not printf: `printf -v PATH ...` assigns a variable.
HARMLESS_BUILTINS = frozenset({":", "[", "[[", "echo", "pwd", "test", "true", "type"})
SET_OPTIONS = frozenset({"errexit", "nounset", "pipefail", "verbose", "xtrace"})
#: Environment keys the shell or the interpreter starts from: each can make a command word or
#: an import mean something other than what the line says.
STARTUP_ENV = frozenset(
    {
        "BASHOPTS",
        "BASH_ENV",
        "ENV",
        "PATH",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "SHELLOPTS",
    }
)
CONTEXTS_RE = re.compile(
    r"\b(?:env|github|inputs|job|jobs|matrix|needs|runner|secrets|steps|strategy|vars)\s*[.\[]"
)
#: An `if` the reader cannot tell is live: a falsy or null literal, a negation, a number, an
#: empty string, a status function other than success() and always(), or a call on literals.
DEAD_IF_RE = re.compile(
    r"\bfalse\b|\bnull\b|![^=]|!$|\b[0-9]|''|\bfailure\s*\(|\bcancelled\s*\("
    r"|\b(?!success\b|always\b)\w+\s*\(\s*(?:'s'\s*(?:,\s*'s'\s*)*)?\)"
)


def _live_if(scope: dict[str, object]) -> bool:
    """Whether a step's or a job's `if` leaves it live, as far as its text tells."""
    if "if" not in scope:
        return True
    value = scope["if"]
    if value is True:
        return True
    if not isinstance(value, str):
        return False
    text = value.strip()
    wrapped = re.fullmatch(r"\$\{\{(.*)\}\}", text, re.DOTALL)
    expression = (wrapped.group(1) if wrapped else text).strip()
    if "${{" in expression or "}}" in expression:
        return False
    if expression in ("true", "success()", "always()"):
        return True
    # Each non-empty string literal becomes 's', so a word inside one is no operand.
    operands = re.sub(r"'(?:[^']|'')+'", "'s'", expression)
    return bool(CONTEXTS_RE.search(operands)) and not DEAD_IF_RE.search(operands)


def _run_defaults(scope: object) -> dict[str, object]:
    defaults = scope.get("defaults") if isinstance(scope, dict) else None
    run = defaults.get("run") if isinstance(defaults, dict) else None
    return run if isinstance(run, dict) else {}


def _literal_runner(job: dict[str, object]) -> bool:
    """Whether the job names its runner literally as a Linux or macOS image (whose default
    shell is `bash -e`), and no label of it is Windows (whose default shell is pwsh)."""
    labels = job.get("runs-on")
    labels = [labels] if isinstance(labels, str) else labels
    if not isinstance(labels, list) or not all(isinstance(label, str) for label in labels):
        return False
    names = [label.casefold() for label in labels]
    return all("${{" not in name and "windows" not in name for name in names) and any(
        re.match(r"(?:ubuntu|macos)-|linux$", name) for name in names
    )


def _runs_here(step: dict[str, object], job: object = None, workflow: object = None) -> bool:
    """Whether a step's run text runs as written: live, not allowed to fail, in the
    repository root, under a POSIX shell with errexit on, from a clean environment."""
    job = job if isinstance(job, dict) else {}
    workflow = workflow if isinstance(workflow, dict) else {}
    for scope in (step, job):
        if not _live_if(scope):
            return False
        if scope.get("continue-on-error", False) not in (False, "false", "${{ false }}"):
            return False
    for scope in (step, job, workflow):
        env = scope.get("env", {})
        if not isinstance(env, dict) or STARTUP_ENV & set(map(str, env)):
            return False
    for directory in (
        step.get("working-directory"),
        _run_defaults(job).get("working-directory"),
        _run_defaults(workflow).get("working-directory"),
    ):
        if directory not in (None, ".", "./"):
            return False
    for shell in (
        step.get("shell"),
        _run_defaults(job).get("shell"),
        _run_defaults(workflow).get("shell"),
    ):
        if shell is not None:
            return shell in ("bash", "sh")
    return _literal_runner(job)


def _shell_lines(run: str) -> Iterator[str]:
    """The logical lines of one ``run`` text as bash reads them: split on newline only, and
    a backslash-newline deleted (not turned into a space), so `ex\\` + `it 0` is `exit 0`."""
    pending = ""
    for line in run.split("\n"):
        trailing = len(line) - len(line.rstrip("\\"))
        if trailing % 2:
            pending += line[:-1]
            continue
        yield pending + line
        pending = ""
    if pending:
        yield pending


def _tokens(line: str) -> list[str] | None:
    """The shell words and operators of one code line, or None for a line the reader cannot
    split: an open quote, a backtick, an ANSI-C quote, or a ``#`` the comment strip left."""
    code = shell_code(line)
    if "`" in code or "$'" in code or any(ch in code for ch in OTHER_LINE_BREAKS):
        return None
    # An expansion or substitution left open here goes on over the next line in bash.
    if code.count("${") > code.count("}") or code.count("$(") > code.count(")"):
        return None
    lexer = shlex.shlex(code, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:
        return None


def _is_operator(token: str) -> bool:
    return bool(token) and set(token) <= OPERATOR_CHARS


def _commands(tokens: list[str]) -> list[list[str]] | None:
    """The simple commands of one line, or None when the line holds a token beyond the
    grammar (a subshell, a group, a heredoc) or ends in an operator that joins the next line."""
    commands: list[list[str]] = [[]]
    for token in tokens:
        if token in COMMAND_OPERATORS:
            commands.append([])
        elif _is_operator(token) and token not in REDIRECTIONS:
            return None
        else:
            commands[-1].append(token)
    if tokens and tokens[-1] in COMMAND_OPERATORS - {";", "&"}:
        return None
    return [words for words in commands if words]


def _keeps_the_shell(words: list[str]) -> bool:
    """Whether one command leaves the shell the next line runs in as it was."""
    head = words[0]
    if _is_operator(head) or head.isdigit() or head.startswith("{"):
        return False  # a command that opens with a redirection: its name is further on
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\+?=.*", head):
        return len(words) > 1 and _keeps_the_shell(words[1:])
    if re.search(r"[$*?\[\]{}()\\]", head) and head not in ("[", "[["):
        return False  # a name the reader cannot resolve to one command
    if head == "set":
        return _turns_options_on(words[1:])
    return head not in SHELL_BUILTINS or head in HARMLESS_BUILTINS


def _turns_options_on(args: list[str]) -> bool:
    i = 0
    while i < len(args):
        if not re.fullmatch(r"-[euvxo]+", args[i]):
            return False
        if "o" in args[i]:
            if args[i].count("o") != 1 or i + 1 >= len(args) or args[i + 1] not in SET_OPTIONS:
                return False
            i += 1
        i += 1
    return bool(args)


def _script_of(words: list[str]) -> str | None:
    """The script one simple command runs with a Python interpreter, or None."""
    if words[:2] == ["uv", "run"]:
        rest = words[2:]
        while rest and rest[0].startswith("-") and rest[0] != "--":
            word = rest[0]
            if word in UV_RUN_FLAGS or ("=" in word and word.split("=", 1)[0] in UV_RUN_OPTIONS):
                rest = rest[1:]
            elif word in UV_RUN_OPTIONS and len(rest) > 1:
                rest = rest[2:]
            else:
                return None
        words = rest[1:] if rest[:1] == ["--"] else rest
    if not words or not INTERPRETER_RE.fullmatch(words[0]):
        return None
    rest = words[1:]
    while rest and rest[0].startswith("-"):
        word = rest[0]
        if word in PYTHON_OPTIONS_WITH_ARGUMENT:
            rest = rest[2:]
        elif word[:2] in PYTHON_OPTIONS_WITH_ARGUMENT or PYTHON_FLAGS_RE.fullmatch(word):
            rest = rest[1:]
        else:
            return None
    return rest[0] if rest else None


def step_scripts(run: str) -> set[str]:
    """The scripts one live step's run text runs for certain, read line by line."""
    scripts: set[str] = set()
    for line in _shell_lines(run):
        tokens = _tokens(line)
        if tokens is None:
            break
        if not tokens:
            continue
        words = tokens[:-1] if tokens[-1] == ";" else tokens
        if words and not any(_is_operator(t) for t in words):
            script = _script_of(words)
            if script is not None:
                scripts.add(script)
                continue
        commands = _commands(tokens)
        if commands is None or not all(_keeps_the_shell(words) for words in commands):
            break
    return scripts


def workflow_runs(root: Path) -> tuple[int, set[str]]:
    """How many steps of ci.yml have a ``run`` text, and the scripts its live steps run."""
    try:
        import yaml
    except ImportError as error:
        raise SourceError(f"{WORKFLOW.as_posix()}: PyYAML is not installed to read it") from error
    try:
        document = yaml.safe_load(read_source(root, root / WORKFLOW))
    except yaml.YAMLError as error:
        raise SourceError(f"{WORKFLOW.as_posix()}: is not YAML ({error})") from error
    jobs = document.get("jobs") if isinstance(document, dict) else None
    if not isinstance(jobs, dict):
        raise SourceError(f"{WORKFLOW.as_posix()}: has no jobs mapping")
    steps_with_run, scripts = 0, set()
    for job in jobs.values():
        steps = job.get("steps", []) if isinstance(job, dict) else []
        environment_written = False
        for step in steps if isinstance(steps, list) else []:
            if not isinstance(step, dict) or "run" not in step:
                continue
            steps_with_run += 1
            run = step["run"]
            if not isinstance(run, str):
                continue
            if not environment_written and _runs_here(step, job, document):
                scripts |= step_scripts(run)
            # A later step starts from what this one writes there; the reader cannot tell what.
            environment_written |= "GITHUB_ENV" in run or "GITHUB_PATH" in run
    return steps_with_run, scripts


# --- the registration census ------------------------------------------------------------------


def python_checked_findings(
    root: Path, row: dict[str, str], branches: set[str], scripts: set[str]
) -> list[str]:
    """What a corpus judged by its own checker lacks: a replay branch, the script, a CI step."""
    corpus, script = row["id"], f"{row['path']}/check_vectors.py"
    found: list[str] = []
    if corpus not in branches:
        found.append(
            f"{corpus}: is in PYTHON_CHECKERS but scripts/installed-wheel-replay.sh "
            "has no branch for it"
        )
    if not (root / script).is_file():
        found.append(f"{corpus}: is in PYTHON_CHECKERS but {script} does not exist")
    elif script not in scripts:
        found.append(
            f"{corpus}: no step of .github/workflows/ci.yml runs {script} in a form this "
            "test can tell runs it and fails the job (the grammar is above workflow_runs)"
        )
    return found


def scan_findings(rows: int, steps: int, literals: set[bytes], checkers: list[str]) -> list[str]:
    """A scan that read nothing is broken, not complete."""
    found = []
    if rows == 0:
        found.append("corpora/REGISTRY.toml lists no corpus: the scan read nothing")
    if steps == 0:
        found.append(".github/workflows/ci.yml has no run step: the scan read nothing")
    if not literals and not checkers:
        found.append(
            "corpusreaders holds no Go string literal and PYTHON_CHECKERS is empty: "
            "the scan read nothing"
        )
    return found


def row_findings(
    root: Path, row: dict[str, str], literals: set[bytes], checkers: set[str]
) -> list[str]:
    corpus, path = row["id"], row["path"]
    if surrounded(corpus) or surrounded(path):
        return [f"{corpus!r}: the id or path {path!r} carries surrounding whitespace"]
    suite = manifest_suite(root, row)
    if suite is None:
        if corpus == RAIL_CORPUS:
            return []
        return [f"{corpus}: {path}/MANIFEST.json is missing, so no reader selects it"]
    if not (suite and suite.encode("utf-8") in literals) and corpus not in checkers:
        return [
            (
                f"{corpus}: suite {suite!r} is no Go string literal in corpusreaders and the "
                "corpus is not in PYTHON_CHECKERS of scripts/gen-intake-records.py: "
                "judged by nothing"
            )
        ]
    return []


def _pending_entry_findings(entry: Pending) -> list[str]:
    """What makes one PENDING_CORPORA record no admission at all."""
    corpus, pr, reason = entry
    if not isinstance(corpus, str) or not corpus or surrounded(corpus):
        return [f"PENDING_CORPORA: {corpus!r} is no corpus id (empty or surrounded by whitespace)"]
    found = []
    if isinstance(pr, bool) or not isinstance(pr, int) or pr <= 0:
        found.append(f"PENDING_CORPORA: {corpus} names {pr!r}, which is no pull request number")
    if not isinstance(reason, str) or not reason.strip():
        found.append(f"PENDING_CORPORA: {corpus} gives no reason")
    return found


def pending_findings(
    pending: Sequence[object], ids: set[str], checkers: set[str]
) -> tuple[set[str], list[str]]:
    """The unregistered corpora a well-formed pending entry admits, and what the table gets
    wrong: a malformed entry, a corpus named twice, a corpus the registry now lists (stale)
    and a corpus no checker entry names (an exemption nothing uses)."""
    admitted: set[str] = set()
    found: list[str] = []
    # Only a string corpus is counted: a malformed one is refused by name below, and an
    # unhashable or non-string one must not crash the count before that refusal is made.
    names = [
        entry.corpus
        for entry in pending
        if isinstance(entry, Pending) and isinstance(entry.corpus, str)
    ]
    for entry in pending:
        if not isinstance(entry, Pending):
            found.append(f"PENDING_CORPORA: {entry!r} is no Pending record")
            continue
        malformed = _pending_entry_findings(entry)
        found += malformed
        if malformed:
            continue
        if entry.corpus in ids:
            found.append(
                f"PENDING_CORPORA names {entry.corpus}, which corpora/REGISTRY.toml now lists: "
                f"the entry is stale, so delete it (pull request {entry.pr} added the corpus)"
            )
        if entry.corpus not in checkers:
            found.append(
                f"PENDING_CORPORA names {entry.corpus}, which no PYTHON_CHECKERS entry names"
            )
        admitted.add(entry.corpus)
    found += [
        f"PENDING_CORPORA names {name} more than once"
        for name in sorted(set(names))
        if names.count(name) > 1
    ]
    return admitted, found


def registration_findings(root: Path, pending: Sequence[object] = ()) -> list[str]:
    """What each corpus lacks of the places that make something judge it. ``pending`` is the
    table of checker entries allowed to precede their corpus (PENDING_CORPORA on the real tree,
    empty for a synthetic one)."""
    rows = corpus_rows(root)
    ids = {row["id"] for row in rows}
    literals = go_literals(root)
    checker_list, found = python_checkers(root)
    checkers = set(checker_list)
    branches = replay_branches(root)
    steps, scripts = workflow_runs(root)
    admitted, pending_found = pending_findings(pending, ids, checkers)
    found += scan_findings(len(rows), steps, literals, checker_list)
    found += duplicate_rows(rows)
    found += [
        f"PYTHON_CHECKERS names {name} more than once"
        for name in sorted(checkers)
        if checker_list.count(name) > 1
    ]
    found += [
        f"PYTHON_CHECKERS names {name}, which corpora/REGISTRY.toml does not list and "
        "PENDING_CORPORA does not name with the open pull request that adds it"
        for name in sorted(checkers - ids - admitted)
    ]
    found += pending_found
    for row in rows:
        found += row_findings(root, row, literals, checkers)
        if row["id"] in checkers:
            found += python_checked_findings(root, row, branches, scripts)
    found += [
        f"scripts/installed-wheel-replay.sh branches on {name}, which is no registered corpus"
        for name in sorted(branches - ids)
    ]
    return found


# --- the strict-JSON census of packaged case readers ------------------------------------------

STRICT_TEST = Path("tests") / "test_strict_json_readers.py"


def strict_case_readers(root: Path) -> list[str]:
    """``CASE_READERS`` of the strict-JSON test, read from its source."""
    text = read_source(root, root / STRICT_TEST)
    for node in ast.parse(text).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "CASE_READERS" for t in node.targets
        ):
            try:
                names = ast.literal_eval(node.value)
            except ValueError as error:
                raise SourceError(
                    f"{STRICT_TEST.as_posix()}: CASE_READERS is no literal"
                ) from error
            if not isinstance(names, (tuple, list)) or not all(isinstance(n, str) for n in names):
                raise SourceError(f"{STRICT_TEST.as_posix()}: CASE_READERS is not a list of names")
            return list(names)
    raise SourceError(f"{STRICT_TEST.as_posix()}: declares no CASE_READERS")


def is_case_manifest(manifest: object) -> bool:
    entries = manifest.get("vectors") if isinstance(manifest, dict) else None
    return (
        isinstance(entries, list)
        and bool(entries)
        and all(
            isinstance(e, dict)
            and "path" in e
            and isinstance(e.get("files"), dict)
            and isinstance(e.get("expected"), dict)
            and "decision" in e["expected"]
            for e in entries
        )
    )


BLOCKS = ("body", "orelse", "finalbody")


def _module_scope(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """Every statement that runs in module scope: the top level and the blocks of its
    ``if``, ``try``, ``with``, ``for``, ``while`` and ``match``, not a def or class body."""
    for node in body:
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for block in BLOCKS:
            yield from _module_scope(getattr(node, block, []))
        for part in [*getattr(node, "handlers", []), *getattr(node, "cases", [])]:
            yield from _module_scope(part.body)


def _header(node: ast.stmt) -> Iterator[ast.AST]:
    """The nodes of one statement outside its blocks: its targets, items and tests."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return
    for field, value in ast.iter_fields(node):
        if field in (*BLOCKS, "handlers", "cases"):
            continue
        for child in value if isinstance(value, list) else [value]:
            if isinstance(child, ast.AST):
                yield from ast.walk(child)


def binds_verify(tree: ast.Module) -> bool:
    """Whether a module may bind ``verify`` in module scope: a def or class, an assignment, a
    loop, ``with`` or ``except`` target, a walrus, an import of that name or a star import,
    at top level or in a module-level block. A ``verify`` named as a string or by ``global``
    may be bound at run time (``globals()["verify"]``), so it counts too: the census imports
    the module and reads what it really binds."""
    for node in _module_scope(tree.body):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == "verify":
                return True
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            if any(
                alias.name == "*" or (alias.asname or alias.name.split(".")[0]) == "verify"
                for alias in node.names
            ):
                return True
        elif isinstance(node, (ast.Try, ast.TryStar)) and any(
            handler.name == "verify" for handler in node.handlers
        ):
            return True
        if any(
            isinstance(n, ast.Name) and n.id == "verify" and isinstance(n.ctx, ast.Store)
            for n in _header(node)
        ):
            return True
    return any(
        (isinstance(n, ast.Constant) and n.value == "verify")
        or (isinstance(n, ast.Global) and "verify" in n.names)
        or (isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name == "verify")
        for n in ast.walk(tree)
    )


def _served_from(module: ModuleType, tree: Path) -> str | None:
    """Where a module was loaded from when that is not the tree under test, else None."""
    file = getattr(module, "__file__", None)
    if not file:
        return "no file"
    resolved = Path(file).resolve()
    return None if resolved.is_relative_to(tree) else str(resolved)


def _reader_finding(module: ModuleType, stem: str, root: Path) -> tuple[bool, str | None]:
    """Whether an imported module is a case reader, or the finding its ROOT gives."""
    if not callable(getattr(module, "verify", None)):
        return False, None
    corpus_root = getattr(module, "ROOT", None)
    manifest = Path(corpus_root) / "MANIFEST.json" if corpus_root else None
    if manifest is None or not manifest.is_file():
        return False, None
    try:
        shape = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return False, f"{stem}: its ROOT manifest {_rel(root, manifest)} cannot be read ({error})"
    return is_case_manifest(shape), None


def case_readers(root: Path, package: str = PACKAGE) -> tuple[set[str], list[str]]:
    """Packaged modules whose ``verify`` judges one case file of a case-shaped corpus, and what
    stopped the census: a module that fails on import or is served from outside the tree."""
    directory = root / "packaging" / package
    tree = directory.resolve()
    found: set[str] = set()
    findings: list[str] = []
    saved = list(sys.path)
    sys.path.insert(0, str(root / "packaging"))
    try:
        for source in sorted(directory.glob("*.py")):
            if source.stem.startswith("_"):
                continue
            try:
                parsed = ast.parse(read_source(root, source))
            except SyntaxError as error:
                findings.append(f"{source.stem}: does not parse ({error})")
                continue
            if not binds_verify(parsed):
                continue
            try:
                module = importlib.import_module(f"{package}.{source.stem}")
            # Any failure of a reader's import is a finding that names it, never a crash that
            # stops the census before the other readers are read.
            except (Exception, SystemExit) as error:  # noqa: BLE001
                findings.append(f"{source.stem}: binds verify and fails on import ({error!r})")
                continue
            elsewhere = _served_from(module, tree)
            if elsewhere is not None:
                findings.append(
                    f"{source.stem}: {package}.{source.stem} is served from {elsewhere}, "
                    f"not from {_rel(root, directory)}"
                )
                continue
            is_reader, finding = _reader_finding(module, source.stem, root)
            findings += [finding] if finding else []
            if is_reader:
                found.add(source.stem)
    finally:
        sys.path[:] = saved
    if not found and not findings:
        findings.append(f"{_rel(root, directory)}: no packaged case reader: the scan read nothing")
    return found, findings


def strict_findings(listed: set[str], readers: set[str], not_yet: frozenset[str]) -> list[str]:
    found = [
        f"{name}: a packaged case reader that tests/test_strict_json_readers.py does not list in "
        "CASE_READERS (add it there; STRICT_JSON_NOT_YET is for debt that already exists)"
        for name in sorted(readers - listed - not_yet)
    ]
    found += [
        f"{name}: is in CASE_READERS, so it leaves STRICT_JSON_NOT_YET"
        for name in sorted(not_yet & listed)
    ]
    found += [
        f"{name}: STRICT_JSON_NOT_YET names a module that is no packaged case reader"
        for name in sorted(not_yet - readers)
    ]
    return found


def debt_findings(not_yet: frozenset[str], ceiling: frozenset[str]) -> list[str]:
    return [
        f"{name}: STRICT_JSON_NOT_YET only shrinks; list a new case reader in CASE_READERS"
        for name in sorted(not_yet - ceiling)
    ]


def listed_findings(listed: list[str]) -> list[str]:
    return [
        f"{name}: CASE_READERS lists it more than once"
        for name in sorted(set(listed))
        if listed.count(name) > 1
    ]


# --- the real tree ----------------------------------------------------------------------------


def test_every_registered_corpus_is_judged_where_it_must_be() -> None:
    assert registration_findings(REPO, PENDING_CORPORA) == []


def test_every_packaged_case_reader_is_in_the_strict_json_list() -> None:
    listed = strict_case_readers(REPO)
    readers, found = case_readers(REPO)
    found += listed_findings(listed)
    found += strict_findings(set(listed), readers, STRICT_JSON_NOT_YET)
    found += debt_findings(STRICT_JSON_NOT_YET, STRICT_JSON_DEBT_CEILING)
    assert found == []


# --- the refusals, one registration removed from a copy of the tree ----------------------

ROW = '[[corpus]]\nid = "{id}"\npath = "corpora/{id}"\n'


def make_tree(
    root: Path,
    *,
    go: str,
    checkers: str,
    replay: str,
    ci: str,
    with_script: bool,
    suite: str = "new-suite/v1",
    registry: str | None = None,
    generator: str | None = None,
    workflow: str | None = None,
) -> None:
    corpus = root / "corpora" / "vectors-new"
    corpus.mkdir(parents=True)
    (corpus / "MANIFEST.json").write_text(json.dumps({"suite": suite}), encoding="utf-8")
    if with_script:
        (corpus / "check_vectors.py").write_text("", encoding="utf-8")
    (root / "corpora" / "REGISTRY.toml").write_text(
        ROW.format(id="vectors-new") if registry is None else registry, encoding="utf-8"
    )
    (root / "corpusreaders").mkdir()
    (root / "corpusreaders" / "new.go").write_text(go, encoding="utf-8")
    (root / "scripts").mkdir()
    (root / "scripts" / "gen-intake-records.py").write_text(
        f'NEW = "vectors-new"\nPYTHON_CHECKERS = ({checkers})\n'
        if generator is None
        else generator,
        encoding="utf-8",
    )
    (root / "scripts" / "installed-wheel-replay.sh").write_text(replay, encoding="utf-8")
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text(
        f"jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {ci}\n"
        if workflow is None
        else workflow,
        encoding="utf-8",
    )


GO_READER = 'const suite = "new-suite/v1"\nfunc init() { register(r{}) }\n'
BRANCH = '    if [ "$corpus" = vectors-new ] && [ "$rc" = 2 ]; then echo ok; fi\n'
STEP = "uv run python corpora/vectors-new/check_vectors.py"


def test_a_corpus_with_a_go_reader_is_complete(tmp_path: Path) -> None:
    make_tree(tmp_path, go=GO_READER, checkers="", replay="", ci="true", with_script=False)
    assert registration_findings(tmp_path) == []


def test_a_corpus_judged_by_nothing_is_refused(tmp_path: Path) -> None:
    make_tree(tmp_path, go="package x\n", checkers="", replay="", ci="true", with_script=False)
    assert any("judged by nothing" in f for f in registration_findings(tmp_path))


def test_a_python_checked_corpus_with_every_registration_is_complete(tmp_path: Path) -> None:
    make_tree(tmp_path, go="", checkers="NEW,", replay=BRANCH, ci=STEP, with_script=True)
    assert registration_findings(tmp_path) == []


@pytest.mark.parametrize(
    "replay,ci,with_script,needle",
    [
        ("", STEP, True, "installed-wheel-replay.sh has no branch"),
        (BRANCH, "true", True, "no step of .github/workflows/ci.yml runs"),
        (BRANCH, STEP, False, "does not exist"),
    ],
)
def test_a_python_checked_corpus_missing_one_registration_is_refused(
    tmp_path: Path, replay: str, ci: str, with_script: bool, needle: str
) -> None:
    make_tree(tmp_path, go="", checkers="NEW,", replay=replay, ci=ci, with_script=with_script)
    assert any(needle in f for f in registration_findings(tmp_path))


def test_a_corpus_with_no_manifest_is_refused_except_the_rail(tmp_path: Path) -> None:
    make_tree(tmp_path, go=GO_READER, checkers="", replay="", ci="true", with_script=False)
    (tmp_path / "corpora" / "vectors-new" / "MANIFEST.json").unlink()
    assert any("MANIFEST.json is missing" in f for f in registration_findings(tmp_path))


def test_a_stale_checker_or_branch_names_a_corpus_the_registry_lacks(tmp_path: Path) -> None:
    make_tree(
        tmp_path,
        go=GO_READER,
        checkers="NEW, 'vectors-gone'",
        replay=BRANCH + '    if [ "$corpus" = vectors-old ]; then echo ok; fi\n',
        ci="true",
        with_script=True,
    )
    found = registration_findings(tmp_path)
    assert any("vectors-gone" in f for f in found)
    assert any("vectors-old" in f for f in found)


# R2-A: a checker entry may name a corpus the registry lacks only while the table names the open
# pull request that adds it. The tree holds the complete corpus vectors-new and a checker entry
# for vectors-coming, which no registry row lists.
COMING = "vectors-coming"
WHY = "the checker landed before the corpus"
ADMITTED = "PYTHON_CHECKERS names vectors-coming, which corpora/REGISTRY.toml does not list"


@pytest.mark.parametrize(
    "pending,replay,needle",
    [
        ((Pending(COMING, 7, WHY),), BRANCH, None),
        ((), BRANCH, ADMITTED),
        ((Pending("vectors-Coming", 7, WHY),), BRANCH, ADMITTED),
        ((Pending(" vectors-coming", 7, WHY),), BRANCH, ADMITTED),
        ((Pending("vectors-coming\t", 7, WHY),), BRANCH, ADMITTED),
        ((Pending(COMING, 0, WHY),), BRANCH, "is no pull request number"),
        ((Pending(COMING, -934, WHY),), BRANCH, "is no pull request number"),
        ((Pending(COMING, True, WHY),), BRANCH, "is no pull request number"),
        ((Pending(COMING, "934", WHY),), BRANCH, "is no pull request number"),  # type: ignore[arg-type]
        ((Pending(COMING, 7, ""),), BRANCH, "gives no reason"),
        ((Pending(COMING, 7, " \t"),), BRANCH, "gives no reason"),
        ((Pending(COMING, 7, WHY), Pending(COMING, 8, WHY)), BRANCH, "more than once"),
        (((COMING, 7, WHY),), BRANCH, "is no Pending record"),
        ((Pending("", 7, WHY),), BRANCH, "PENDING_CORPORA: '' is no corpus id"),
        (
            (Pending(["vectors-coming"], 7, WHY),),  # type: ignore[arg-type]
            BRANCH,
            "PENDING_CORPORA: ['vectors-coming'] is no corpus id",
        ),
        (
            (Pending(COMING, 7, WHY), Pending(7, 7, WHY)),  # type: ignore[arg-type]
            BRANCH,
            "PENDING_CORPORA: 7 is no corpus id",
        ),
        (
            (Pending(COMING, 7, WHY), Pending("vectors-unused", 7, WHY)),
            BRANCH,
            "vectors-unused, which no PYTHON_CHECKERS entry names",
        ),
        (
            (Pending(COMING, 7, WHY),),
            BRANCH + 'if [ "$corpus" = vectors-coming ]; then :; fi\n',
            "branches on vectors-coming, which is no registered corpus",
        ),
    ],
)
def test_a_checker_for_an_unregistered_corpus_must_be_named_pending_with_its_pr(
    tmp_path: Path, pending: tuple[Pending, ...], replay: str, needle: str | None
) -> None:
    make_tree(
        tmp_path, go="", checkers=f"NEW, {COMING!r}", replay=replay, ci=STEP, with_script=True
    )
    found = registration_findings(tmp_path, pending)
    if needle is None:
        assert found == []
    else:
        assert any(needle in f for f in found), found


# R2-A: once the registry lists the corpus, its pending entry is stale and is refused, so the
# pull request that adds the corpus also deletes the entry.
@pytest.mark.parametrize(
    "go,checkers,needles",
    [
        ("", "NEW,", ["vectors-new, which corpora/REGISTRY.toml now lists"]),
        (
            GO_READER,
            "",
            [
                "vectors-new, which corpora/REGISTRY.toml now lists",
                "vectors-new, which no PYTHON_CHECKERS entry names",
            ],
        ),
    ],
)
def test_a_pending_entry_whose_corpus_is_registered_is_refused(
    tmp_path: Path, go: str, checkers: str, needles: list[str]
) -> None:
    make_tree(
        tmp_path,
        go=go,
        checkers=checkers,
        replay=BRANCH if checkers else "",
        ci=STEP,
        with_script=True,
    )
    assert registration_findings(tmp_path) == []
    found = registration_findings(tmp_path, (Pending("vectors-new", 7, WHY),))
    for needle in needles:
        assert any(needle in f for f in found), found


# R2-B: a corpus a Python checker judges needs its installed-wheel replay branch even when a Go
# reader judges it too, because the replay proves the shipped Python reader.
@pytest.mark.parametrize(
    "checkers,replay,branched",
    [
        ("NEW,", "", False),
        ("NEW,", '# if [ "$corpus" = vectors-new ]; then :; fi\n', False),
        ("NEW,", BRANCH, True),
        ("", "", True),
    ],
)
def test_a_python_checked_corpus_also_judged_by_go_still_needs_its_replay_branch(
    tmp_path: Path, checkers: str, replay: str, branched: bool
) -> None:
    make_tree(tmp_path, go=GO_READER, checkers=checkers, replay=replay, ci=STEP, with_script=True)
    found = registration_findings(tmp_path)
    assert not any("judged by nothing" in f for f in found), found
    missing = [f for f in found if "has no branch" in f]
    assert (missing == []) is branched, missing


# R2: a suite counts only as a whole Go string literal outside comments.
@pytest.mark.parametrize(
    "go,judged",
    [
        ('const s = "new-suite/v1"\n', True),
        ("const s = `new-suite/v1`\n", True),
        ('const s = "new-suite\\x2fv1"\n', True),
        ('const s = "new-suite\\u002fv1"\n', True),
        ('const u = "https://example.test/*"\nconst s = "new-suite/v1"\n', True),
        ('var q = \'"\'\nconst s = "new-suite/v1"\n', True),
        ('// const s = "new-suite/v1"\n', False),
        ('/* const s = "new-suite/v1" */\n', False),
        ('/*\nconst s = "new-suite/v1"\n*/\n', False),
        ('const s = "old-new-suite/v1"\n', False),
        ('const s = "new-suite/v1 "\n', False),
        ("const s = `old new-suite/v1`\n", False),
        ("var q = '\"'\nvar r = 'x' // \"new-suite/v1\"\n", False),
    ],
)
def test_a_suite_counts_only_as_a_go_string_literal_outside_comments(
    tmp_path: Path, go: str, judged: bool
) -> None:
    make_tree(tmp_path, go=go, checkers="", replay="", ci="true", with_script=False)
    found = [f for f in registration_findings(tmp_path) if f.startswith("vectors-new:")]
    assert (found == []) is judged, found


@pytest.mark.parametrize(
    "go", ['const s = "unclosed\n', "/* open\n", "const s = `open\n", 'const s = "\\q"\n']
)
def test_a_go_source_the_lexer_cannot_read_fails_naming_it(tmp_path: Path, go: str) -> None:
    make_tree(tmp_path, go=go, checkers="", replay="", ci="true", with_script=False)
    with pytest.raises(SourceError, match="corpusreaders/new.go"):
        registration_findings(tmp_path)


# R3(c): only a live step that can fail the job runs a checker. The reader is fail-closed: a
# spelling it cannot read as a certain run is no run.
RUNS_ON = "    runs-on: ubuntu-latest\n"
SCRIPT = "corpora/vectors-new/check_vectors.py"


def _workflow(step: str, job: str = RUNS_ON, top: str = "") -> str:
    return f"{top}jobs:\n  j:\n{job}    steps:\n      - name: s\n{step}"


def _lines(*lines: str) -> str:
    """A ``run: |`` block of the given shell lines."""
    return _workflow("        run: |\n" + "".join(f"          {line}\n" for line in lines))


@pytest.mark.parametrize(
    "workflow,runs",
    [
        (_workflow(f"        run: {STEP}\n"), True),
        (_workflow(f"        run: |\n          set -e\n          {STEP}\n"), True),
        (_workflow("        run: python3 corpora/vectors-new/check_vectors.py\n"), True),
        (_workflow(f"        run: cd . && uv run --extra x python {SCRIPT}\n"), False),
        (
            _workflow(
                "        run: |\n          uv run python \\\n"
                "            corpora/vectors-new/check_vectors.py\n"
            ),
            True,
        ),
        # The accepted grammar: [uv run <uv option>... [--]] python <python option>... <script>.
        (_workflow(f"        run: uv run --extra x python {SCRIPT}\n"), True),
        (
            _workflow(
                f"        run: uv run --locked --extra dev --extra generators python {SCRIPT}\n"
            ),
            True,
        ),
        (
            _workflow(
                "        run: uv run --no-project --python 3.13 --with "
                f'"agent-evidence-verify @ git+https://example.test/x" python {SCRIPT}\n'
            ),
            True,
        ),
        (_workflow(f"        run: uv run --extra=x -- python {SCRIPT} --json\n"), True),
        (_workflow(f"        run: python3 -I -X utf8 {SCRIPT}\n"), True),
        (_workflow(f"        run: .venv/bin/python -B {SCRIPT}\n"), True),
        (_lines("set -euo pipefail", 'echo "start $(date)"', STEP), True),
        (_lines("set -o errexit", "uv sync --locked > sync.log", STEP), True),
        (_workflow(f"        shell: bash\n        run: {STEP}\n"), True),
        (_workflow(f"        shell: sh\n        run: {STEP}\n"), True),
        (
            _workflow(
                f"        run: {STEP}\n",
                job=RUNS_ON + "    defaults:\n      run:\n        shell: bash\n",
            ),
            True,
        ),
        (_workflow(f"        if: success()\n        run: {STEP}\n"), True),
        (_workflow(f"        if: true\n        run: {STEP}\n"), True),
        (
            _workflow(
                f"        run: {STEP}\n",
                job=RUNS_ON + "    if: ${{ fromJSON(needs.changes.outputs.run)['ci'] }}\n",
            ),
            True,
        ),
        # Words after `uv run` that are no option of it.
        (_workflow(f"        run: uv run echo python {SCRIPT}\n"), False),
        (_workflow(f"        run: uv run true python {SCRIPT}\n"), False),
        (_workflow(f"        run: uv run --directory sub python {SCRIPT}\n"), False),
        (_workflow(f"        run: uv run --env-file x.env python {SCRIPT}\n"), False),
        (_workflow(f"        run: uv run ./bin/python {SCRIPT}\n"), False),
        (_workflow(f"        run: PATH=/tmp/x uv run python {SCRIPT}\n"), False),
        # Decided by the same rule: a wrapper word is no option of uv run,
        # and the script is its registered path byte for byte.
        (_workflow(f"        run: timeout 600 uv run python {SCRIPT}\n"), False),
        (_workflow(f"        run: uv run python ./{SCRIPT}\n"), False),
        # A run inside a subshell, a group or a substitution, or joined to another
        # command by an operator, may be swallowed or never run.
        (_workflow(f"        run: ( {STEP} ) || true\n"), False),
        (_workflow(f"        run: ( {STEP} )\n"), False),
        (_lines(f"{{ {STEP}; }} || true"), False),
        (_workflow(f"        run: echo $({STEP})\n"), False),
        (_workflow(f"        run: echo `{STEP}`\n"), False),
        (_lines(f"{STEP} && echo ok", "echo done"), False),
        (_workflow(f"        run: false && {STEP}\n"), False),
        (_workflow(f"        run: true || {STEP}\n"), False),
        (_lines("false &&", STEP), False),
        (_lines("if false; then", STEP, "fi"), False),
        # A line before the run that ends the script, turns errexit off, changes the
        # directory or the meaning of a command word, or opens a heredoc whose body holds it.
        (_lines("exit 0", STEP), False),
        (_lines("echo a#b; exit 0", STEP), False),
        (_lines("2>/dev/null exit 0", STEP), False),
        (_lines("$'\\x65xit' 0", STEP), False),
        (_lines("set +e", STEP), False),
        (_lines("set +o errexit", STEP), False),
        (_lines("trap 'exit 0' ERR", STEP), False),
        (_lines("cd sub", STEP), False),
        (_lines("uv() { :; }", STEP), False),
        (_lines("alias uv=true", STEP), False),
        (_lines("PATH=/tmp/x", STEP), False),
        (_lines("cat <<EOF", STEP, "EOF"), False),
        # Lines as bash reads them: a backslash-newline is deleted, an expansion left open
        # goes on over the next line, and only a newline ends a line.
        (_lines("ex\\", "it 0", STEP), False),
        (_lines("se\\", "t +e", STEP), False),
        (_lines("echo ${x:-", STEP, "}"), False),
        (_lines("echo $(true", STEP, ")"), False),
        (_workflow(f'        run: "echo hi \\r{STEP}"\n'), False),
        (_workflow(f'        run: "echo hi \\u2028{STEP}"\n'), False),
        (_lines("echo \\\\", STEP), True),
        (_lines('echo "', STEP, '"'), False),
        # The shell the step runs under, from the step, the job or the workflow.
        (_workflow(f"        shell: bash {{0}}\n        run: {STEP}\n"), False),
        (_workflow(f"        shell: pwsh\n        run: {STEP}\n"), False),
        (
            _workflow(
                f"        run: {STEP}\n",
                job=RUNS_ON + "    defaults:\n      run:\n        shell: pwsh\n",
            ),
            False,
        ),
        (_workflow(f"        run: {STEP}\n", top="defaults:\n  run:\n    shell: pwsh\n"), False),
        (_workflow(f"        run: {STEP}\n", job="    runs-on: windows-2025\n"), False),
        (_workflow(f"        run: {STEP}\n", job="    runs-on: ${{ matrix.os }}\n"), False),
        (_workflow(f"        run: {STEP}\n", job="    runs-on: [self-hosted]\n"), False),
        (_lines("printf -v PATH /tmp/x", STEP), False),
        # An `if` that is falsy or that the reader cannot tell is live.
        (_workflow(f"        if: 0\n        run: {STEP}\n"), False),
        (_workflow(f"        if: ${{{{ 0 }}}}\n        run: {STEP}\n"), False),
        (_workflow(f"        if:\n        run: {STEP}\n"), False),
        (_workflow(f"        if: \"''\"\n        run: {STEP}\n"), False),
        (_workflow(f"        if: failure()\n        run: {STEP}\n"), False),
        (_workflow(f"        if: ${{{{ fromJSON('false') }}}}\n        run: {STEP}\n"), False),
        (_workflow(f"        if: ${{{{ !needs.a.outputs.x }}}}\n        run: {STEP}\n"), False),
        (
            _workflow(
                f"        if: ${{{{ needs.a.result == 'x' && false }}}}\n        run: {STEP}\n"
            ),
            False,
        ),
        (_workflow(f"        run: {STEP}\n", job=RUNS_ON + "    if: 0\n"), False),
        (
            _workflow(f"        continue-on-error: ${{{{ matrix.x }}}}\n        run: {STEP}\n"),
            False,
        ),
        # The environment the shell and the interpreter start from.
        (_workflow(f"        env:\n          PATH: /tmp/x\n        run: {STEP}\n"), False),
        (
            _workflow(f"        run: {STEP}\n", job=RUNS_ON + "    env:\n      BASH_ENV: x.sh\n"),
            False,
        ),
        (_workflow(f"        run: {STEP}\n", top="env:\n  PYTHONPATH: x\n"), False),
        (
            _workflow(
                '        run: echo "PATH=/tmp/x" >> "$GITHUB_ENV"\n'
                f"      - name: t\n        run: {STEP}\n"
            ),
            False,
        ),
        (_workflow(f"        run: |\n          # {STEP}\n"), False),
        (_workflow(f"        run: |\n          true  # {STEP}\n"), False),
        (_workflow("        run: echo corpora/vectors-new/check_vectors.py\n"), False),
        (_workflow(f"        run: echo {STEP}\n"), False),
        (_workflow(f"        if: false\n        run: {STEP}\n"), False),
        (_workflow(f"        if: ${{{{ false }}}}\n        run: {STEP}\n"), False),
        (_workflow(f"        run: {STEP}\n", job=RUNS_ON + "    if: ${{ false }}\n"), False),
        (_workflow(f"        run: {STEP}\n", job=RUNS_ON + "    if: false\n"), False),
        (_workflow(f"        continue-on-error: true\n        run: {STEP}\n"), False),
        (_workflow(f"        run: {STEP}\n", job=RUNS_ON + "    continue-on-error: true\n"), False),
        (_workflow(f"        run: {STEP} || true\n"), False),
        (_workflow(f"        run: {STEP} &\n"), False),
        (_workflow(f"        run: {STEP} | tee log\n"), False),
        (
            _workflow("        run: uv run python other.py corpora/vectors-new/check_vectors.py\n"),
            False,
        ),
        (_workflow("        run: python -m pytest corpora/vectors-new/check_vectors.py\n"), False),
        (_workflow(f"        working-directory: sub\n        run: {STEP}\n"), False),
        (
            _workflow(
                f"        run: {STEP}\n",
                job=RUNS_ON + "    defaults:\n      run:\n        working-directory: sub\n",
            ),
            False,
        ),
    ],
)
def test_a_commented_disabled_or_echoed_checker_step_is_not_a_run(
    tmp_path: Path, workflow: str, runs: bool
) -> None:
    make_tree(
        tmp_path, go="", checkers="NEW,", replay=BRANCH, ci="", with_script=True, workflow=workflow
    )
    missing = [f for f in registration_findings(tmp_path) if "no step of" in f]
    assert (missing == []) is runs, missing


# R3(a): a branch counts only on a code line.
@pytest.mark.parametrize(
    "replay,branched",
    [
        (BRANCH, True),
        ('# if [ "$corpus" = vectors-new ]; then echo ok; fi\n', False),
        ('    # elif [ "$corpus" = vectors-new ]; then\n', False),
        ('echo skip  # if [ "$corpus" = vectors-new ]\n', False),
        ("echo '# not a comment'; if [ \"$corpus\" = vectors-new ]; then :; fi\n", True),
        ('if [ "$corpus" = vectors-newer ]; then :; fi\n', False),
    ],
)
def test_a_commented_out_replay_branch_is_not_a_branch(
    tmp_path: Path, replay: str, branched: bool
) -> None:
    make_tree(tmp_path, go="", checkers="NEW,", replay=replay, ci=STEP, with_script=True)
    missing = [f for f in registration_findings(tmp_path) if "has no branch" in f]
    assert (missing == []) is branched, missing


# R5: exact, case-sensitive matching. The cased id keeps its own directory name, so the tree
# is the same on a case-insensitive file system.
CASED_ROW = '[[corpus]]\nid = "vectors-New"\npath = "corpora/vectors-new"\n'


@pytest.mark.parametrize(
    "suite,go,checkers,registry,needle",
    [
        ("New-Suite/v1", GO_READER, "", None, "vectors-new: suite 'New-Suite/v1'"),
        ("new-suite/v1", 'const s = "NEW-SUITE/V1"\n', "", None, "judged by nothing"),
        ("new-suite/v1", "", "NEW,", CASED_ROW, "vectors-New: suite"),
        ("new-suite/v1", "", "NEW,", CASED_ROW, "PYTHON_CHECKERS names vectors-new"),
    ],
)
def test_a_suite_or_id_differing_only_in_case_is_refused(
    tmp_path: Path, suite: str, go: str, checkers: str, registry: str | None, needle: str
) -> None:
    make_tree(
        tmp_path,
        go=go,
        checkers=checkers,
        replay=BRANCH,
        ci=STEP,
        with_script=True,
        suite=suite,
        registry=registry,
    )
    found = registration_findings(tmp_path)
    assert any(needle in f for f in found), found


TAB_ID_ROW = '[[corpus]]\nid = "vectors-new\\t"\npath = "corpora/vectors-new"\n'
SPACE_ID_ROW = '[[corpus]]\nid = " vectors-new"\npath = "corpora/vectors-new"\n'
TAB_BRANCH = 'if [ "$corpus"\t= vectors-new ]; then :; fi\n'


@pytest.mark.parametrize(
    "suite,go,checkers,registry,replay,needle",
    [
        (" new-suite/v1", GO_READER, "", None, BRANCH, "judged by nothing"),
        ("new-suite/v1\t", GO_READER, "", None, BRANCH, "judged by nothing"),
        ("new-suite/v1", 'const s = " new-suite/v1"\n', "", None, BRANCH, "judged by nothing"),
        ("new-suite/v1", GO_READER, "", TAB_ID_ROW, BRANCH, "surrounding whitespace"),
        ("new-suite/v1", GO_READER, "", SPACE_ID_ROW, BRANCH, "surrounding whitespace"),
        ("new-suite/v1", "", "NEW,", None, TAB_BRANCH, "has no branch"),
    ],
)
def test_a_suite_or_id_with_surrounding_whitespace_is_refused(
    tmp_path: Path,
    suite: str,
    go: str,
    checkers: str,
    registry: str | None,
    replay: str,
    needle: str,
) -> None:
    make_tree(
        tmp_path,
        go=go,
        checkers=checkers,
        replay=replay,
        ci=STEP,
        with_script=True,
        suite=suite,
        registry=registry,
    )
    found = registration_findings(tmp_path)
    assert any(needle in f for f in found), found


# R6: one id or one path on two rows.
TWO_IDS = ROW.format(id="vectors-new") + '[[corpus]]\nid = "vectors-new"\npath = "corpora/other"\n'
TWO_PATHS = (
    ROW.format(id="vectors-new")
    + '[[corpus]]\nid = "vectors-alias"\npath = "corpora/vectors-new/"\n'
)


@pytest.mark.parametrize(
    "registry,needle", [(TWO_IDS, "is on 2 rows"), (TWO_PATHS, "is the path of 2 rows")]
)
def test_a_corpus_id_or_path_registered_twice_is_refused(
    tmp_path: Path, registry: str, needle: str
) -> None:
    rows = registry.split("[[corpus]]\n")[1:]
    verdicts = []
    for order, text in (("forward", rows), ("reversed", rows[::-1])):
        root = tmp_path / order
        make_tree(
            root,
            go=GO_READER,
            checkers="",
            replay="",
            ci="true",
            with_script=False,
            registry="".join("[[corpus]]\n" + r for r in text),
        )
        (root / "corpora" / "other").mkdir()
        (root / "corpora" / "other" / "MANIFEST.json").write_text(
            '{"suite": "new-suite/v1"}', encoding="utf-8"
        )
        found = registration_findings(root)
        assert any(needle in f for f in found), found
        verdicts.append(sorted(found))
    assert verdicts[0] == verdicts[1]


def test_a_checker_named_twice_is_refused(tmp_path: Path) -> None:
    make_tree(tmp_path, go="", checkers="NEW, NEW", replay=BRANCH, ci=STEP, with_script=True)
    assert any("more than once" in f for f in registration_findings(tmp_path))


# R7: an empty scan is a broken scan.
@pytest.mark.parametrize(
    "kwargs",
    [
        {"registry": "", "go": GO_READER, "checkers": ""},
        {"go": "package x\n", "checkers": ""},
        {"go": GO_READER, "checkers": "", "workflow": "jobs:\n  j:\n    steps:\n      - uses: x\n"},
    ],
)
def test_an_empty_scan_is_refused_as_broken(tmp_path: Path, kwargs: dict[str, str]) -> None:
    make_tree(tmp_path, replay="", ci="true", with_script=False, **kwargs)  # type: ignore[arg-type]
    assert any("the scan read nothing" in f for f in registration_findings(tmp_path))


def test_an_empty_packaging_tree_is_refused_as_broken(tmp_path: Path) -> None:
    package = new_package(tmp_path, {"plain": "X = 1\n"})
    readers, found = case_readers(tmp_path, package)
    assert readers == set()
    assert any("the scan read nothing" in f for f in found)


# R8: a source that cannot be read fails, naming it.
@pytest.mark.parametrize(
    "change,named",
    [
        (
            lambda r: (r / "corpora/vectors-new/MANIFEST.json").write_text("{not json"),
            "corpora/vectors-new/MANIFEST.json",
        ),
        (
            lambda r: (r / "corpora/vectors-new/MANIFEST.json").write_text("[]"),
            "corpora/vectors-new/MANIFEST.json",
        ),
        (lambda r: (r / ".github/workflows/ci.yml").unlink(), ".github/workflows/ci.yml"),
        (
            lambda r: (r / ".github/workflows/ci.yml").write_text("jobs: ["),
            ".github/workflows/ci.yml",
        ),
        (
            lambda r: (r / ".github/workflows/ci.yml").write_text("on: push\n"),
            ".github/workflows/ci.yml",
        ),
        (lambda r: (r / "corpora/REGISTRY.toml").unlink(), "corpora/REGISTRY.toml"),
        (
            lambda r: (r / "corpora/REGISTRY.toml").write_text("[[corpus]\n"),
            "corpora/REGISTRY.toml",
        ),
        (
            lambda r: (r / "corpora/REGISTRY.toml").write_text('[[corpus]]\nid = "x"\n'),
            "corpora/REGISTRY.toml",
        ),
        (lambda r: (r / "corpusreaders/new.go").write_bytes(b'"\xff"'), "corpusreaders/new.go"),
        (
            lambda r: (r / "scripts/installed-wheel-replay.sh").unlink(),
            "scripts/installed-wheel-replay.sh",
        ),
        (lambda r: (r / "scripts/gen-intake-records.py").unlink(), "scripts/gen-intake-records.py"),
        (
            lambda r: (r / "scripts/gen-intake-records.py").write_text(
                'PYTHON_CHECKERS: tuple[str, ...] = ("vectors-new",)\n'
            ),
            "scripts/gen-intake-records.py",
        ),
        (
            lambda r: (r / "scripts/gen-intake-records.py").write_text(
                'PYTHON_CHECKERS = tuple(["vectors-new"])\n'
            ),
            "scripts/gen-intake-records.py",
        ),
        (
            lambda r: (r / "scripts/gen-intake-records.py").write_text(
                "PYTHON_CHECKERS = (UNKNOWN,)\n"
            ),
            "scripts/gen-intake-records.py",
        ),
        (
            lambda r: (r / "scripts/gen-intake-records.py").write_text("X = 1\n"),
            "scripts/gen-intake-records.py",
        ),
        (
            lambda r: (r / "scripts/gen-intake-records.py").write_text(
                'PYTHON_CHECKERS = ("vectors-new",)\nraise RuntimeError("no")\n'
            ),
            "scripts/gen-intake-records.py",
        ),
    ],
)
def test_an_unreadable_registration_source_fails_naming_it(
    tmp_path: Path, change: Callable[[Path], object], named: str
) -> None:
    make_tree(tmp_path, go=GO_READER, checkers="", replay="", ci="true", with_script=False)
    change(tmp_path)
    with pytest.raises(SourceError, match=re.escape(named)):
        registration_findings(tmp_path)


def test_a_missing_yaml_module_fails_naming_the_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_tree(tmp_path, go=GO_READER, checkers="", replay="", ci="true", with_script=False)
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(SourceError, match=re.escape(".github/workflows/ci.yml")):
        registration_findings(tmp_path)


# R9: one definition of PYTHON_CHECKERS.
@pytest.mark.parametrize(
    "generator,agrees",
    [
        ('NEW = "vectors-new"\nPYTHON_CHECKERS = (NEW,)\n', True),
        ('NEW = "vectors-new"\nPYTHON_CHECKERS = (NEW,)\nPYTHON_CHECKERS += ("x",)\n', False),
        ('NEW = "vectors-new"\nPYTHON_CHECKERS = (NEW,)\nPYTHON_CHECKERS = ()\n', False),
        ('NEW = "vectors-new"\nPYTHON_CHECKERS = (NEW,)\nNEW = "vectors-old"\n', True),
        (
            'NEW = "vectors-new"\nPYTHON_CHECKERS = (NEW,)\nglobals()["PYTHON_CHECKERS"] = ()\n',
            False,
        ),
    ],
)
def test_python_checkers_read_from_source_equals_the_generators_own(
    tmp_path: Path, generator: str, agrees: bool
) -> None:
    make_tree(
        tmp_path, go="", checkers="", replay=BRANCH, ci=STEP, with_script=True, generator=generator
    )
    _, found = python_checkers(tmp_path)
    assert (found == []) is agrees, found
    if not agrees:
        assert any("generator's own value" in f for f in registration_findings(tmp_path))


def test_python_checkers_of_the_real_generator_agree() -> None:
    saved = list(sys.path)
    ids, found = python_checkers(REPO)
    assert found == []
    assert ids
    assert sys.path == saved


# --- the strict-JSON census against small packaging trees -----------------------------------

CASE_MANIFEST = {"vectors": [{"path": "c", "files": {}, "expected": {"decision": "accepted"}}]}


def new_package(root: Path, modules: dict[str, str]) -> str:
    """A packaging tree under a fresh package name, so no cached package of another tree serves
    it; ``ROOT`` in a module's text is replaced by a corpus holding a case-shaped manifest."""
    package = f"aev_census_{uuid.uuid4().hex}"
    directory = root / "packaging" / package
    directory.mkdir(parents=True)
    (directory / "__init__.py").write_text("", encoding="utf-8")
    corpus = root / "corpus"
    corpus.mkdir(exist_ok=True)
    (corpus / "MANIFEST.json").write_text(json.dumps(CASE_MANIFEST), encoding="utf-8")
    for name, text in modules.items():
        body = text.replace("ROOT_HERE", f"ROOT = {str(corpus)!r}")
        (directory / f"{name}.py").write_text(body, encoding="utf-8")
    return package


IMPL = {"_impl": "def verify(path):\n    return {}\n"}


@pytest.mark.parametrize(
    "text,others",
    [
        ("ROOT_HERE\ndef verify(path):\n    return {}\n", {}),
        ("ROOT_HERE\nasync def verify(path):\n    return {}\n", {}),
        ("ROOT_HERE\ndef _verify(path):\n    return {}\nverify = _verify\n", {}),
        ("ROOT_HERE\ndef _verify(path):\n    return {}\nverify: object = _verify\n", {}),
        ("ROOT_HERE\nfrom json import loads as verify\n", {}),
        ("ROOT_HERE\nverify, other = (len, 1)\n", {}),
        # A binding under a module-level block, by a star import or by name at run time.
        (
            (
                "ROOT_HERE\ntry:\n    def verify(path):\n        return {}\n"
                "except ImportError:\n    raise\n"
            ),
            {},
        ),
        ("ROOT_HERE\nif True:\n    def verify(path):\n        return {}\n", {}),
        ("ROOT_HERE\nif False:\n    pass\nelse:\n    verify = len\n", {}),
        (
            "ROOT_HERE\nimport contextlib\nwith contextlib.nullcontext(len) as verify:\n    pass\n",
            {},
        ),
        ("ROOT_HERE\nfor verify in (len,):\n    pass\n", {}),
        ("ROOT_HERE\n(verify := len)\n", {}),
        ("ROOT_HERE\nclass verify:\n    def __init__(self, path):\n        pass\n", {}),
        ('ROOT_HERE\nglobals()["verify"] = len\n', {}),
        ("ROOT_HERE\nfrom ._impl import *\n", IMPL),
    ],
)
def test_a_reader_whose_verify_is_not_a_top_level_def_is_still_found(
    tmp_path: Path, text: str, others: dict[str, str]
) -> None:
    package = new_package(tmp_path, {"reader": text, **others})
    readers, found = case_readers(tmp_path, package)
    assert found == []
    assert readers == {"reader"}
    assert any(
        "reader: a packaged case reader" in f for f in strict_findings(set(), readers, frozenset())
    )


def test_a_module_that_does_not_bind_verify_is_not_imported(tmp_path: Path) -> None:
    package = new_package(
        tmp_path,
        {
            "reader": "ROOT_HERE\ndef verify(path):\n    return {}\n",
            "other": 'raise RuntimeError("imported")\n',
        },
    )
    readers, found = case_readers(tmp_path, package)
    assert (readers, found) == ({"reader"}, [])


def test_a_reader_import_that_raises_restores_sys_path(tmp_path: Path) -> None:
    package = new_package(
        tmp_path,
        {
            "boom": 'def verify(path):\n    return {}\nraise RuntimeError("boom at import")\n',
            "exits": "import sys\ndef verify(path):\n    return {}\nsys.exit(3)\n",
            "reader": "ROOT_HERE\ndef verify(path):\n    return {}\n",
        },
    )
    saved = list(sys.path)
    readers, found = case_readers(tmp_path, package)
    assert readers == {"reader"}
    assert any(f.startswith("boom: binds verify and fails on import") for f in found), found
    assert any(f.startswith("exits: binds verify and fails on import") for f in found), found
    assert sys.path == saved
    assert str(tmp_path / "packaging") not in sys.path


def test_a_reader_whose_root_manifest_is_unreadable_is_named(tmp_path: Path) -> None:
    package = new_package(tmp_path, {"reader": "ROOT_HERE\ndef verify(path):\n    return {}\n"})
    (tmp_path / "corpus" / "MANIFEST.json").write_text("{not json", encoding="utf-8")
    _, found = case_readers(tmp_path, package)
    assert any(f.startswith("reader: its ROOT manifest") for f in found), found


def test_case_readers_are_imported_from_the_tree_under_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = new_package(tmp_path, {"reader": "ROOT_HERE\ndef verify(path):\n    return {}\n"})
    shadow = ModuleType(f"{package}.reader")
    shadow.__file__ = str(tmp_path / "site-packages" / package / "reader.py")
    shadow.verify = lambda path: {}  # type: ignore[attr-defined]
    shadow.ROOT = str(tmp_path / "corpus")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, f"{package}.reader", shadow)
    readers, found = case_readers(tmp_path, package)
    assert readers == set()
    assert any(f.startswith("reader:") and "site-packages" in f for f in found), found


def test_a_package_served_from_an_installed_copy_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tree = tmp_path / "tree"
    installed = tmp_path / "installed"
    package = new_package(tree, {"reader": "ROOT_HERE\ndef verify(path):\n    return {}\n"})
    copy = installed / package
    copy.mkdir(parents=True)
    (copy / "__init__.py").write_text("", encoding="utf-8")
    (copy / "reader.py").write_text(
        (tree / "packaging" / package / "reader.py").read_text(encoding="utf-8"), encoding="utf-8"
    )
    monkeypatch.syspath_prepend(str(installed))
    importlib.import_module(package)
    readers, found = case_readers(tree, package)
    assert readers == set()
    assert any(f.startswith("reader:") and str(installed.resolve()) in f for f in found), found


# R10 to R11: the list rules.
def test_a_case_reader_missing_from_the_strict_list_is_refused() -> None:
    assert strict_findings({"a"}, {"a", "b"}, frozenset()) != []
    assert strict_findings({"a"}, {"a", "b"}, frozenset({"b"})) == []
    assert strict_findings({"a", "b"}, {"a", "b"}, frozenset({"b"})) != []
    assert strict_findings({"a"}, {"a"}, frozenset({"zzz"})) != []
    assert listed_findings(["a", "b", "a"]) != []
    assert listed_findings(["a", "b"]) == []


def test_the_strict_json_debt_list_only_shrinks() -> None:
    assert debt_findings(STRICT_JSON_NOT_YET, STRICT_JSON_DEBT_CEILING) == []
    assert debt_findings(frozenset(), STRICT_JSON_DEBT_CEILING) == []
    grown = STRICT_JSON_NOT_YET | {"newreader"}
    assert debt_findings(grown, STRICT_JSON_DEBT_CEILING) == [
        "newreader: STRICT_JSON_NOT_YET only shrinks; list a new case reader in CASE_READERS"
    ]


@pytest.mark.parametrize(
    "manifest,expected",
    [
        ({"vectors": [{"path": "p", "files": {}, "expected": {"decision": "x"}}]}, True),
        ({"vectors": [{"path": "p", "files": {}, "expected": {}}]}, False),
        ({"vectors": []}, False),
        ({"cases": []}, False),
        ([], False),
    ],
)
def test_a_case_manifest_is_told_from_other_shapes(manifest: object, expected: bool) -> None:
    assert is_case_manifest(manifest) is expected
