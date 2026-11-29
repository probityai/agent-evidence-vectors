#!/usr/bin/env python3
"""Hold every sibling repository this repository's CI reads to one pinned commit.

Usage: see USAGE below (kept out of the docstring so ``python -OO`` still prints it).

WHY THIS EXISTS. ci__python checked out probityai/probity with no ``ref:``, so it read the
sibling's default-branch head. On 28 Nov 2026 one probity commit (probityai/probity#467) named a
new identifier in a test; from then on every merge group failed the identifier gate on a change
none of its pull requests made (20 red groups over 8 pull requests that day, research 1424 in
the probity repository). A sibling's head reaches CI here only through a pull request that moves
its line in sibling-pins.toml, which the scheduled canary opens after testing that head.

THE LINT. In every workflow that can gate a merge (one triggered by pull_request,
pull_request_target, merge_group, push or workflow_call) and in every composite action:

1. An ``actions/checkout`` whose ``repository:`` is not this repository names ``ref:`` as one of:
   a 40-character commit; ``${{ matrix.KEY }}`` where every value the job's matrix gives KEY is
   a 40-character commit; or ``${{ steps.ID.outputs.KEY }}`` where ID is an earlier step of the
   same job, which reads a pin committed in this tree (for ID ``sibling-pins``, KEY must be a
   sibling pinned in sibling-pins.toml).
2. A ``git+https://github.com/OWNER/REPO`` requirement in a ``run:`` names ``@`` and a
   40-character commit, or ``@$VAR`` / ``@${VAR}`` where the step's ``env`` sets VAR to a value
   rule 1 accepts.

A workflow with none of those triggers (schedule or a manual run only) cannot hold a merge, so it
may read a head; that is the canary's place. A branch, a tag, or an expression read from the
event, an input, a variable or another job is refused, because each of them moves without a pull
request here.

Exit 0 when everything is pinned, 1 on a finding (each printed on its own line), 2 when a file
could not be read. ``set`` and ``get`` exit 2 on an unknown name or a malformed commit.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path
from typing import Any

USAGE = """\
    sibling-pins.py get NAME            print the commit sibling-pins.toml pins for NAME
    sibling-pins.py set NAME COMMIT     write COMMIT as NAME's pin (the canary's roll)
    sibling-pins.py lint [ROOT]         refuse an unpinned sibling input in a workflow or action"""
ROOT = Path(__file__).resolve().parent.parent
PINS = "sibling-pins.toml"
STEP_ID = "sibling-pins"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
EXPR = re.compile(
    r"^\$\{\{\s*(steps|matrix)\.([A-Za-z0-9_-]+)(?:\.outputs\.([A-Za-z0-9_-]+))?\s*\}\}$"
)
GIT_REQ = re.compile(
    r"git\+https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(@[^#\s\"']*)?(?=[#\s\"']|$)"
)
ENV_REF = re.compile(r"^@\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$")
GATING = frozenset({"pull_request", "pull_request_target", "merge_group", "push", "workflow_call"})


class Unreadable(Exception):
    """A pin file, workflow or action could not be read, so nothing was judged."""


def load_pins(root: Path = ROOT) -> tuple[str, dict[str, str]]:
    """(this repository, {sibling name: pinned commit}) from sibling-pins.toml."""
    try:
        data = tomllib.loads((root / PINS).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise Unreadable(f"{PINS}: {exc}") from exc
    pins: dict[str, str] = {}
    for name, entry in data.get("sibling", {}).items():
        commit = entry.get("commit", "") if isinstance(entry, dict) else ""
        if not COMMIT.match(commit):
            raise Unreadable(
                f"{PINS}: sibling.{name}.commit is not a 40-character commit: {commit!r}"
            )
        pins[name] = commit
    return str(data.get("repository", "")), pins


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


def _pinned_ref(
    value: str, pins: dict[str, str], earlier: set[str], matrix: dict[str, list[str]]
) -> str | None:
    """None when VALUE is a ref this job reads from a commit or a committed pin, else why not."""
    value = value.strip()
    if COMMIT.match(value):
        return None
    m = EXPR.match(value)
    if not m:
        return "is not a 40-character commit, a matrix of commits or a pin read in the job"
    kind, name, key = m.groups()
    if kind == "matrix":
        values = matrix.get(name, [])
        if key or not values or not all(COMMIT.match(v) for v in values):
            return f"reads matrix.{name}, whose values are not all 40-character commits"
        return None
    if key is None or name not in earlier:
        return f"reads steps.{name}, which is not an earlier step of the job"
    if name == STEP_ID and key not in pins:
        return f"reads sibling {key!r}, which {PINS} does not pin"
    return None


def matrix_values(job: dict[str, Any]) -> dict[str, list[str]]:
    """Every value the job's matrix gives each key, from its lists and its include entries."""
    matrix = (job.get("strategy") or {}).get("matrix") or {}
    out: dict[str, list[str]] = {}
    if not isinstance(matrix, dict):
        return out
    for key, value in matrix.items():
        if key == "include" and isinstance(value, list):
            for entry in value:
                for k, v in entry.items() if isinstance(entry, dict) else ():
                    out.setdefault(str(k), []).append(str(v))
        elif isinstance(value, list):
            out.setdefault(str(key), []).extend(str(v) for v in value)
        else:
            out.setdefault(str(key), []).append(str(value))
    return out


def check_steps(
    where: str,
    steps: list[Any],
    self_repo: str,
    pins: dict[str, str],
    matrix: dict[str, list[str]] | None = None,
) -> list[str]:
    findings: list[str] = []
    earlier: set[str] = set()
    for n, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            continue
        findings += _check_step(
            f"{where} step {n} ({step.get('name') or step.get('uses') or 'run'})",
            step,
            self_repo,
            pins,
            earlier,
            matrix or {},
        )
        if step.get("id"):
            earlier.add(str(step["id"]))
    return findings


def _check_step(
    label: str,
    step: dict[str, Any],
    self_repo: str,
    pins: dict[str, str],
    earlier: set[str],
    matrix: dict[str, list[str]],
) -> list[str]:
    findings: list[str] = []
    uses = str(step.get("uses", ""))
    with_ = step.get("with") or {}
    repo = str(with_.get("repository", "")).strip()
    if (
        uses.startswith("actions/checkout@")
        and repo
        and repo not in (self_repo, "${{ github.repository }}")
    ):
        ref = str(with_.get("ref", "")).strip()
        if not ref:
            findings.append(
                f"{label}: checkout of {repo} has no ref:, so it reads the sibling's head"
            )
        elif why := _pinned_ref(ref, pins, earlier, matrix):
            findings.append(f"{label}: checkout of {repo} at ref {ref!r} {why}")
    env = step.get("env") or {}
    for m in GIT_REQ.finditer(str(step.get("run", ""))):
        target, at = m.group(1), m.group(2) or ""
        if target == self_repo or COMMIT.match(at[1:]):
            continue
        if not at:
            findings.append(f"{label}: git+https://github.com/{target} names no commit")
            continue
        var = ENV_REF.match(at)
        if not var:
            findings.append(
                f"{label}: git+https://github.com/{target}{at} is not a 40-character commit"
            )
            continue
        why = (
            _pinned_ref(str(env.get(var.group(1), "")), pins, earlier, matrix)
            if var.group(1) in env
            else (f"reads ${var.group(1)}, which the step's env does not set")
        )
        if why:
            findings.append(f"{label}: git+https://github.com/{target}{at} {why}")
    return findings


def _load_yaml(path: Path) -> dict[Any, Any]:
    # Imported here: `get` and `set` run on a bare runner python3 with the standard library only.
    import yaml

    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise Unreadable(f"{path}: {exc}") from exc
    return doc if isinstance(doc, dict) else {}


def lint(root: Path = ROOT) -> list[str]:
    self_repo, pins = load_pins(root)
    findings: list[str] = []
    workflows = root / ".github" / "workflows"
    for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        doc = _load_yaml(path)
        if not triggers(doc) & GATING:
            continue
        for job_id, job in (doc.get("jobs") or {}).items():
            if isinstance(job, dict):
                findings += check_steps(
                    f"{path.name} job {job_id}",
                    job.get("steps") or [],
                    self_repo,
                    pins,
                    matrix_values(job),
                )
    for path in sorted((root / ".github" / "actions").glob("*/action.y*ml")):
        runs = _load_yaml(path).get("runs") or {}
        findings += check_steps(
            str(path.relative_to(root)), runs.get("steps") or [], self_repo, pins
        )
    return findings


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 3 and argv[1] == "get":
            _, pins = load_pins()
            if argv[2] not in pins:
                raise Unreadable(f"{PINS} pins no sibling named {argv[2]!r}")
            print(pins[argv[2]])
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
