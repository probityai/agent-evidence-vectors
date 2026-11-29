#!/usr/bin/env python3
"""Tests for scripts/sibling-pins.py.

The first planted input is the step that failed every merge group on 28 Nov 2026: a checkout
of probityai/probity with no ref. Each other case plants one way a sibling's moving head can
still reach a gating workflow (a branch, an event field, a step that runs later, a matrix that
names a branch, a git requirement with no commit) and one form that must keep passing, so a lint
that refused everything would fail here as surely as one that refused nothing.

Usage: uv run python scripts/sibling-pins-test.py
Exit 0 when every case holds; 1 on a summary of failures.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import subprocess
import sys
import tempfile
import textwrap
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("sibling_pins", HERE / "sibling-pins.py")
assert SPEC and SPEC.loader
SP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SP)

PIN = "ac88e562d7da8249af5cb4d459b091054b667253"
OTHER = "96b302de87a32d3d4d414e7b62d41a2ece2d668f"
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
PINS_TEXT = f"""# a comment that must survive a roll
repository = "probityai/agent-evidence-vectors"

[sibling.probity]
repository = "probityai/probity"
# the commit line moves; this comment stays
commit = "{PIN}"

[sibling.other]
repository = "probityai/other"
commit = "{OTHER}"
"""
READ_PINS = """      - name: read the sibling pins
        id: sibling-pins
        run: echo "probity=$(python3 scripts/sibling-pins.py get probity)" >> "$GITHUB_OUTPUT"
"""


def tree(workflows: dict[str, str], actions: dict[str, str] | None = None) -> Path:
    root = Path(tempfile.mkdtemp(prefix="sibling-pins-test-"))
    (root / "sibling-pins.toml").write_text(PINS_TEXT, encoding="utf-8")
    wf = root / ".github" / "workflows"
    wf.mkdir(parents=True)
    for name, text in workflows.items():
        (wf / name).write_text(text, encoding="utf-8")
    for name, text in (actions or {}).items():
        d = root / ".github" / "actions" / name
        d.mkdir(parents=True)
        (d / "action.yml").write_text(text, encoding="utf-8")
    return root


def workflow(steps: str, on: str = "merge_group:", job_extra: str = "") -> str:
    return (
        f"name: t\non:\n  {on}\njobs:\n  j:\n    runs-on: ubuntu-24.04\n{job_extra}    steps:\n"
        + textwrap.indent(textwrap.dedent(steps), "      ")
    )


def checkout(repo: str, ref: str | None) -> str:
    line = f"\n    ref: {ref}" if ref is not None else ""
    return f"- uses: {CHECKOUT}\n  with:\n    repository: {repo}{line}\n    path: sib\n"


def findings_for(steps: str, **kw: str) -> list[str]:
    return list(SP.lint(tree({"w.yml": workflow(steps, **kw)})))


CASES: list[Callable[[], None]] = []


def case(fn: Callable[[], None]) -> Callable[[], None]:
    CASES.append(fn)
    return fn


@case
def the_repository_workflows_pass() -> None:
    assert SP.lint() == [], SP.lint()


@case
def the_28_nov_checkout_with_no_ref_is_refused() -> None:
    found = findings_for(checkout("probityai/probity", None))
    assert len(found) == 1 and "has no ref:" in found[0] and "probityai/probity" in found[0], found


@case
def a_branch_or_tag_ref_is_refused() -> None:
    for ref in ("main", "v1.2.3", "refs/heads/main", "ac88e56"):
        found = findings_for(checkout("probityai/probity", ref))
        assert len(found) == 1 and "not a 40-character commit" in found[0], (ref, found)


@case
def an_event_input_or_variable_ref_is_refused() -> None:
    for ref in (
        "${{ github.event.inputs.ref }}",
        "${{ inputs.ref }}",
        "${{ vars.PROBITY_REF }}",
        "${{ needs.pin.outputs.sha }}",
        "${{ env.REF }}",
    ):
        found = findings_for(checkout("probityai/probity", ref))
        assert len(found) == 1, (ref, found)


@case
def a_commit_ref_passes() -> None:
    assert findings_for(checkout("probityai/probity", PIN)) == []


@case
def the_sibling_pins_output_passes_after_its_step() -> None:
    steps = textwrap.dedent(READ_PINS) + checkout(
        "probityai/probity", "${{ steps.sibling-pins.outputs.probity }}"
    )
    assert findings_for(steps) == [], findings_for(steps)


@case
def the_sibling_pins_output_is_refused_before_its_step_or_without_it() -> None:
    ref = "${{ steps.sibling-pins.outputs.probity }}"
    before = checkout("probityai/probity", ref) + textwrap.dedent(READ_PINS)
    found = findings_for(before)
    assert len(found) == 1 and "not an earlier step" in found[0], found
    found = findings_for(checkout("probityai/probity", ref))
    assert len(found) == 1 and "not an earlier step" in found[0], found


@case
def an_unpinned_sibling_name_is_refused() -> None:
    steps = textwrap.dedent(READ_PINS) + checkout(
        "probityai/probity", "${{ steps.sibling-pins.outputs.nobody }}"
    )
    found = findings_for(steps)
    assert len(found) == 1 and "does not pin" in found[0], found


@case
def a_pin_read_by_an_earlier_step_of_the_job_passes() -> None:
    steps = '- id: pin\n  run: echo commit=x >> "$GITHUB_OUTPUT"\n' + checkout(
        "Witnessability/witnessability-research", "${{ steps.pin.outputs.commit }}"
    )
    assert findings_for(steps) == []


@case
def a_matrix_of_commits_passes_and_a_matrix_with_a_branch_is_refused() -> None:
    step = checkout("owner/repo", "${{ matrix.ref }}")
    good = (
        "    strategy:\n      matrix:\n        include:\n"
        f"          - ref: {PIN}\n          - ref: {OTHER}\n"
    )
    assert findings_for(step, job_extra=good) == []
    listed = f"    strategy:\n      matrix:\n        ref: [{PIN}, main]\n"
    found = findings_for(step, job_extra=listed)
    assert len(found) == 1 and "matrix.ref" in found[0], found
    assert len(findings_for(step)) == 1, "a matrix key the job does not define must be refused"


@case
def a_checkout_of_this_repository_is_not_a_sibling() -> None:
    for repo in ("probityai/agent-evidence-vectors", "${{ github.repository }}"):
        assert findings_for(checkout(repo, None)) == [], repo
    assert findings_for(f"- uses: {CHECKOUT}\n  with:\n    fetch-depth: 0\n") == []


@case
def a_git_requirement_needs_a_commit() -> None:
    base = (
        '- run: uv run --with "pkg @ git+https://github.com/probityai/probity{at}'
        '#subdirectory=p" python x.py\n'
    )
    assert findings_for(base.format(at=f"@{PIN}")) == []
    found = findings_for(base.format(at=""))
    assert len(found) == 1 and "names no commit" in found[0], found
    found = findings_for(base.format(at="@main"))
    assert len(found) == 1 and "not a 40-character commit" in found[0], found
    plain = "- run: pip download git+https://github.com/probityai/probity.git\n"
    assert len(findings_for(plain)) == 1
    own = "- run: pip install git+https://github.com/probityai/agent-evidence-vectors@main\n"
    assert findings_for(own) == []


@case
def a_git_requirement_may_read_the_pin_through_the_step_env() -> None:
    req = (
        '  run: uv run --with "pkg @ git+https://github.com/probityai/probity@${{V}}'
        '#subdirectory=p" python x.py\n'
    )
    good = textwrap.dedent(READ_PINS) + (
        "- name: judged\n  env:\n    V: ${{ steps.sibling-pins.outputs.probity }}\n"
        + req.replace("{{V}}", "{V}")
    )
    assert findings_for(good) == [], findings_for(good)
    bare = good.replace("@${V}", "@$V")
    assert findings_for(bare) == [], findings_for(bare)
    unset = textwrap.dedent(READ_PINS) + "- name: judged\n" + req.replace("{{V}}", "{V}")
    found = findings_for(unset)
    assert len(found) == 1 and "does not set" in found[0], found
    moving = textwrap.dedent(READ_PINS) + (
        "- name: judged\n  env:\n    V: ${{ github.event.inputs.ref }}\n"
        + req.replace("{{V}}", "{V}")
    )
    assert len(findings_for(moving)) == 1


@case
def only_a_workflow_that_can_gate_a_merge_is_held() -> None:
    step = checkout("probityai/probity", None)
    for on in ("pull_request:", "push:", "workflow_call:", "pull_request_target:"):
        assert len(findings_for(step, on=on)) == 1, on
    for on in ("schedule:\n    - cron: '0 6 * * *'", "workflow_dispatch:"):
        assert findings_for(step, on=on) == [], on
    listed = workflow(step).replace("on:\n  merge_group:", "on: [push, merge_group]")
    assert len(SP.lint(tree({"w.yml": listed}))) == 1
    single = workflow(step).replace("on:\n  merge_group:", "on: workflow_dispatch")
    assert SP.lint(tree({"w.yml": single})) == []


@case
def a_composite_action_is_held() -> None:
    action = "runs:\n  using: composite\n  steps:\n" + textwrap.indent(
        checkout("probityai/probity", None), "    "
    )
    found = SP.lint(tree({}, {"a": action}))
    assert len(found) == 1 and ".github/actions/a/action.yml" in found[0], found


@case
def set_moves_only_the_named_commit_line() -> None:
    root = tree({})
    new = "0123456789abcdef0123456789abcdef01234567"
    SP.set_pin("probity", new, root)
    text = (root / "sibling-pins.toml").read_text(encoding="utf-8")
    assert text == PINS_TEXT.replace(PIN, new), text
    assert SP.load_pins(root)[1] == {"probity": new, "other": OTHER}
    for bad in ("main", PIN[:12], PIN.upper()):
        try:
            SP.set_pin("probity", bad, root)
        except SP.Unreadable:
            continue
        raise AssertionError(f"set accepted {bad!r}")
    try:
        SP.set_pin("nobody", new, root)
    except SP.Unreadable:
        pass
    else:
        raise AssertionError("set wrote a sibling the file does not pin")


@case
def a_malformed_pin_file_cannot_be_read() -> None:
    root = tree({})
    (root / "sibling-pins.toml").write_text(
        '[sibling.probity]\ncommit = "main"\n', encoding="utf-8"
    )
    try:
        SP.load_pins(root)
    except SP.Unreadable:
        pass
    else:
        raise AssertionError("a branch was accepted as a pin")
    (root / "sibling-pins.toml").write_text("not [ toml", encoding="utf-8")
    try:
        SP.lint(root)
    except SP.Unreadable:
        pass
    else:
        raise AssertionError("an unparsable pin file was read")
    root = tree({"w.yml": "jobs: [unclosed\n"})
    try:
        SP.lint(root)
    except SP.Unreadable:
        pass
    else:
        raise AssertionError("an unparsable workflow was read as clean")


@case
def the_command_line_exits_as_documented() -> None:
    def run(*argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = SP.main(["sibling-pins.py", *argv])
        return code, out.getvalue()

    def usage_of(*argv: str) -> str:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            SP.main(["sibling-pins.py", *argv])
        return err.getvalue()

    code, out = run("get", "probity")
    assert code == 0 and SP.COMMIT.match(out.strip()), (code, out)
    assert run("get", "nobody")[0] == 2
    assert run("set", "nobody", PIN)[0] == 2
    assert run("bogus")[0] == 2
    assert run()[0] == 2
    for bad_argv in ((), ("bogus",)):
        text = usage_of(*bad_argv)
        assert all(verb in text for verb in ("get NAME", "set NAME COMMIT", "lint [ROOT]")), text
    code, out = run("lint")
    assert code == 0 and "0 finding(s)" in out, out
    bad = tree({"w.yml": workflow(checkout("probityai/probity", None))})
    code, out = run("lint", str(bad))
    assert code == 1 and "1 finding(s)" in out, out
    (bad / "sibling-pins.toml").unlink()
    assert run("lint", str(bad))[0] == 2
    done = subprocess.run(
        [sys.executable, "-B", str(HERE / "sibling-pins.py"), "get", "probity"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0 and SP.COMMIT.match(done.stdout.strip()), done


def main() -> int:
    failed = []
    for fn in CASES:
        try:
            fn()
        except (AssertionError, SP.Unreadable) as exc:
            failed.append(f"FAIL {fn.__name__}: {exc}")
            continue
        print(f"ok   {fn.__name__}")
    for line in failed:
        print(line)
    print(f"sibling-pins: {len(CASES) - len(failed)} of {len(CASES)} cases hold")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
