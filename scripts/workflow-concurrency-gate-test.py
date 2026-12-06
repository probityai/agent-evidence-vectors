#!/usr/bin/env python3
"""The workflow concurrency gate passes the repository and fails each rule it states."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
GATE = HERE / "workflow-concurrency-gate.py"
REPO_WORKFLOWS = HERE.parent / ".github" / "workflows"

GOOD = """name: x
on:
  pull_request:
  push:
    branches: [main]
concurrency:
  group: x-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  go:
    runs-on: ubuntu-latest
    steps: [{run: "true"}]
"""


def jobs(*names: str) -> str:
    body = "".join(f"  {n}:\n    runs-on: x\n    steps: []\n" for n in names)
    return GOOD.split("jobs:")[0] + "jobs:\n" + body


AGGREGATOR = (
    "  ci-ok:\n    if: ${{ always() }}\n    needs: [go, python]\n    runs-on: x\n    steps: []\n"
)


def ci(extra: str = AGGREGATOR, merge_group: bool = True) -> str:
    head = GOOD.split("jobs:")[0]
    if merge_group:
        head = head.replace("  push:\n", "  merge_group:\n  push:\n")
    return head + "jobs:\n" + jobs("go", "python").split("jobs:\n")[1] + extra


def fixture(files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="wf-conc-") as d:
        for name, text in files.items():
            (Path(d) / name).write_text(text, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(GATE), "--workflows", d],
            capture_output=True,
            text=True,
            check=False,
        )


DCO = """name: dco
on:
  pull_request:
  merge_group:
concurrency:
  group: dco-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  dco:
    name: dco/sign-off
    runs-on: x
    steps: []
"""


def base() -> dict[str, str]:
    return {"ci.yml": ci(), "dco.yml": DCO}


STEPS_GATE = HERE / "workflow-steps-gate.py"

# The events whose context a matrix expression can be read in: every branch of the
# repository's queue-or-not expressions is reached by one of them.
CONTEXTS = (
    {"github.event_name": "pull_request", "github.ref": "refs/pull/1/merge"},
    {"github.event_name": "merge_group", "github.ref": "refs/heads/gh-readonly-queue/main/x"},
    {"github.event_name": "push", "github.ref": "refs/heads/main"},
    {"github.event_name": "push", "github.ref": "refs/heads/lane/x"},
    {"github.event_name": "push", "github.ref": "refs/tags/v1.0.0"},
    {"github.event_name": "schedule", "github.ref": "refs/heads/main"},
    {"github.event_name": "release", "github.ref": "refs/tags/v1.0.0"},
)
MATRIX_REF_ANY_SPACING = re.compile(r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}")


def load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def second_reader_runner_is_macos(runs_on: Any, combo: dict[str, str]) -> bool:
    """A second reader of `runs-on`, written apart from the gate's: plain text substitution.

    It reads only the forms the repository uses (a literal label, or a label written with
    `${{ matrix.k }}`), and stops on anything else, so a new form fails this test until a
    reader for it is written here too.
    """
    assert isinstance(runs_on, str), f"second reader: runs-on {runs_on!r} is not a string"
    text = MATRIX_REF_ANY_SPACING.sub(lambda m: combo[m.group(1)], runs_on)
    assert "${{" not in text, f"second reader: runs-on {runs_on!r} is not a matrix reference"
    return text.strip().lower().startswith("macos-")


def second_reader_counts_every_run_alike(gate: Any, docs: dict[str, dict[str, Any]]) -> None:
    """The SECOND READER: the steps mirror's expansion, read in every event's context.

    workflow-steps-gate.py expands a matrix by evaluating its expressions in one event's
    context; the concurrency gate takes every value an expression can have. For every job
    of every repository workflow, the legs the mirror builds over the events above must be
    among the gate's variants, and the per-run macOS total built from the mirror's legs and
    the text reader above must equal the gate's run count for every file.
    """
    steps = load_module("steps_gate_second_reader", STEPS_GATE)

    def mirror_legs(job: dict[str, Any]) -> list[list[dict[str, str]]]:
        found: list[list[dict[str, str]]] = []
        for context in CONTEXTS:
            combos, reason = steps.matrix_combinations(job, context)
            if not reason and combos not in found:
                found.append(combos)
        return found

    def total(name: str) -> int:
        count = 0
        for job_name, job in (docs[name].get("jobs") or {}).items():
            legs = mirror_legs(job)
            gate_legs, reason = gate.job_legs(job)
            where = f"{name}: job {job_name}"
            if reason:
                # The gate cannot fix the legs: only a runner that can never be macOS makes
                # that a 0 rather than a finding, and the gate must agree.
                assert gate.runs_on_is_fixed_off_macos(job), f"{where}: unknown legs ({reason})"
                assert not second_reader_runner_is_macos(job.get("runs-on", ""), {}), where
                continue
            # Every expansion the mirror builds for an event is one the gate counts. The gate
            # may hold more: it chooses each expression-written key on its own, so two keys
            # chosen by one condition give it combinations no single event builds. That only
            # counts higher, and the run totals below must still agree on this tree.
            missing = [v for v in legs if v not in gate_legs]
            assert legs and not missing, f"{where}: the gate never counts {missing or 'any leg'}"
            if "uses" in job:
                callee = str(job["uses"]).rsplit("/", 1)[1]
                count += max(len(v) for v in legs) * total(callee)
                continue
            count += max(
                sum(second_reader_runner_is_macos(job.get("runs-on"), c) for c in v) for v in legs
            )
        return count

    for name in docs:
        want, found = gate.run_macos(name, docs)
        got = total(name)
        assert (got, found) == (want, []), f"{name}: second reader {got}, gate {want} {found}"


def cross_workflow_findings(
    fixture: Callable[[dict[str, str]], subprocess.CompletedProcess[str]],
    base: dict[str, str],
    head: str,
) -> None:
    """Rule 5 across files: a called workflow's jobs count in the caller's run, per leg."""
    callee = "name: c\non:\n  workflow_call:\njobs:\n  t:\n    runs-on: macos-15\n    steps: []\n"

    def caller(legs: int, uses: str = "./.github/workflows/c.yml") -> str:
        shards = ", ".join(str(i) for i in range(legs))
        return head + (
            f"  call:\n    strategy:\n      matrix:\n        shard: [{shards}]\n    uses: {uses}\n"
        )

    # A matrix on the calling job runs the callee once per leg: exactly five passes, six is
    # one more than the free plan runs at once.
    assert fixture({**base, "c.yml": callee, "w.yml": caller(5)}).returncode == 0
    r = fixture({**base, "c.yml": callee, "w.yml": caller(6)})
    assert r.returncode == 1 and "w.yml: 6 macOS jobs in one run" in r.stdout, r.stdout
    # Transitive: w calls m with 2 legs, m calls c with 3 legs: 6.
    middle = (
        "name: m\non:\n  workflow_call:\njobs:\n  call:\n    strategy:\n      matrix:\n"
        "        shard: [a, b, c]\n    uses: ./.github/workflows/c.yml\n"
    )
    w = caller(2, "./.github/workflows/m.yml")
    r = fixture({**base, "c.yml": callee, "m.yml": middle, "w.yml": w})
    assert r.returncode == 1 and "w.yml: 6 macOS jobs in one run" in r.stdout, r.stdout
    # A reusable workflow in another repository cannot be counted: a finding, never 0.
    remote = caller(1, "octo/other/.github/workflows/c.yml@v1")
    r = fixture({**base, "w.yml": remote})
    assert r.returncode == 1 and "outside this repository" in r.stdout, r.stdout
    # A callee that is not in the directory, and a uses: cycle, are findings.
    r = fixture({**base, "w.yml": caller(1)})
    assert r.returncode == 1 and "c.yml, which is not in this directory" in r.stdout, r.stdout
    loop = "name: c\non:\n  workflow_call:\njobs:\n  back:\n    uses: ./.github/workflows/c.yml\n"
    r = fixture({**base, "c.yml": loop, "w.yml": caller(1)})
    assert r.returncode == 1 and "a uses: cycle" in r.stdout, r.stdout
    # A .yaml callee is read too.
    r = fixture({**base, "c.yaml": callee, "w.yml": caller(6, "./.github/workflows/c.yaml")})
    assert r.returncode == 1 and "w.yml: 6 macOS jobs in one run" in r.stdout, r.stdout
    # A leg count the calling job's matrix does not fix is a finding when the callee has macOS.
    lazy = head + (
        "  call:\n    strategy:\n      matrix: ${{ fromJSON(needs.a.outputs.m) }}\n"
        "    uses: ./.github/workflows/c.yml\n"
    )
    r = fixture({**base, "c.yml": callee, "w.yml": lazy})
    assert r.returncode == 1 and "how often it runs c.yml" in r.stdout, r.stdout


def runs_on_forms(gate: Any) -> None:
    """Every `runs-on` form the workflow syntax allows, and the text variants of a label."""

    def count(runs_on: str, legs: int = 3, matrix: str = "") -> int:
        shards = ", ".join(str(i) for i in range(legs))
        text = (
            "jobs:\n  t:\n    runs-on: " + runs_on + "\n    strategy:\n      matrix:\n"
            f"        shard: [{shards}]\n" + matrix + "    steps: []\n"
        )
        return int(gate.macos_jobs(yaml.safe_load(text)))

    assert count("[self-hosted, macos-15]") == 3
    assert count("[ubuntu-24.04, self-hosted]") == 0
    assert count("{group: big-runners}") == 3, "a group with no labels can be macOS"
    assert count("{group: g, labels: [ubuntu-24.04]}") == 0
    assert count("{group: g, labels: macos-15}") == 3
    schedule = "\"${{ github.event_name == 'schedule' && '%s' || 'ubuntu-24.04' }}\""
    assert count(schedule % "macos-15") == 3
    assert count(schedule % "windows-2025") == 0
    assert count("${{ inputs.runner }}") == 3, "a runner the text does not fix can be macOS"
    # encoding-case and whitespace: labels are case-insensitive, and padding is not a label.
    assert count("MacOS-15") == 3
    assert count("MACOS-LATEST") == 3
    assert count("' macos-15 '") == 3
    axis = "        os: [macos-15]\n"
    assert count("${{matrix.os}}", 2, axis) == 2
    assert count("${{   matrix.os   }}", 2, axis) == 2
    assert count("${{ matrix.missing }}", 2, axis) == 2, "an unresolved matrix key can be macOS"
    # order and duplicates: a duplicate axis value is its own leg, as Actions runs it.
    assert count("${{ matrix.os }}", 1, "        os: [macos-15, macos-15, ubuntu-24.04]\n") == 2
    # A label that only contains macos- is not a macOS label.
    assert count("ubuntu-macos-15") == 0


def main() -> int:
    real = subprocess.run([sys.executable, str(GATE)], capture_output=True, text=True, check=False)
    assert real.returncode == 0, real.stdout + real.stderr
    assert fixture(base()).returncode == 0
    extra = "name: e\non: [push]\njobs:\n  a:\n    runs-on: x\n    steps: []\n"
    r = fixture({**base(), "extra.yml": extra})
    assert r.returncode == 1 and "extra.yml: no concurrency" in r.stdout, r.stdout
    cancel = GOOD.replace("${{ github.event_name == 'pull_request' }}", "true")
    r = fixture({**base(), "extra.yml": cancel})
    assert r.returncode == 1 and "unconditionally true" in r.stdout, r.stdout
    filtered = ci().replace("  pull_request:\n", "  pull_request:\n    paths: ['a']\n")
    r = fixture({"ci.yml": filtered})
    assert r.returncode == 1 and "path-filters pull_request" in r.stdout, r.stdout
    r = fixture({"ci.yml": ci().replace("  ci-ok:", "  other:")})
    assert r.returncode == 1 and "no job of that name" in r.stdout, r.stdout
    r = fixture({"ci.yml": ci(AGGREGATOR.replace("${{ always() }}", "${{ success() }}"))})
    assert r.returncode == 1 and "always()" in r.stdout, r.stdout
    r = fixture({"ci.yml": ci(AGGREGATOR.replace("[go, python]", "[go]"))})
    assert r.returncode == 1 and "does not need python" in r.stdout, r.stdout
    r = fixture({**base(), "ci.yml": ci(merge_group=False)})
    assert r.returncode == 1 and "'ci-ok': ci.yml does not run on merge_group" in r.stdout
    # The second required check, a plain job matched by its name, not its key.
    r = fixture({"ci.yml": ci()})
    assert r.returncode == 1 and "workflow dco.yml is missing" in r.stdout, r.stdout
    r = fixture({**base(), "dco.yml": DCO.replace("name: dco/sign-off", "name: dco")})
    assert r.returncode == 1 and "'dco/sign-off': no job of that name" in r.stdout, r.stdout
    r = fixture({**base(), "dco.yml": DCO.replace("  merge_group:\n", "")})
    assert r.returncode == 1 and "'dco/sign-off': dco.yml does not run on merge_group" in r.stdout
    # pull_request_target alone never starts in a public repository: the check pends.
    prt = DCO.replace("  pull_request:\n", "  pull_request_target:\n")
    r = fixture({**base(), "dco.yml": prt})
    assert r.returncode == 1 and "dco.yml does not run on pull_request" in r.stdout, r.stdout
    # Rule 5, the 24 Nov 2026 batch: 3 systems x 8 row groups asked for 8 macOS jobs.
    fan = (
        "  m:\n    runs-on: ${{ matrix.os }}\n    strategy:\n      matrix:\n"
        "        os: [ubuntu-24.04, macos-15]\n        rows: [a, b, c, d, e, f]\n    steps: []\n"
    )
    r = fixture({**base(), "mac.yml": GOOD.split("jobs:")[0] + "jobs:\n" + fan})
    assert r.returncode == 1 and "mac.yml: 6 macOS jobs in one run" in r.stdout, r.stdout
    head = GOOD.split("jobs:")[0] + "jobs:\n"
    rows = "        rows: [a, b, c, d, e, f]\n"
    # One macOS leg that takes every row, added by include, is one job.
    one = fan.replace("[ubuntu-24.04, macos-15]", "[ubuntu-24.04]")
    one = one.replace(
        rows, rows + "        include:\n          - os: macos-15\n            rows: all\n"
    )
    assert fixture({**base(), "mac.yml": head + one}).returncode == 0
    # An exclude removes a leg: five macOS jobs is the whole free allowance and passes.
    cut = fan.replace(
        rows, rows + "        exclude:\n          - os: macos-15\n            rows: a\n"
    )
    assert fixture({**base(), "mac.yml": head + cut}).returncode == 0
    # An exclude or include that GitHub resolves at run time adds and removes nothing the gate
    # can count: the literal axes still decide, and nothing in the gate crashes on the text.
    lazy = fan.replace(
        rows,
        rows + "        exclude: ${{ fromJSON(needs.go.outputs.skip) }}\n"
        "        include: ${{ fromJSON(needs.go.outputs.extra) }}\n",
    )
    r = fixture({**base(), "mac.yml": head + lazy})
    assert r.returncode == 1 and "an unknown is never 0" in r.stdout, r.stdout
    # The same with no macOS axis value is still unknown: the include another job writes can
    # name macos-15 for ${{ matrix.os }}, so the legs are a finding, never counted as 0.
    r = fixture({**base(), "mac.yml": head + lazy.replace("macos-15", "ubuntu-22.04")})
    assert r.returncode == 1 and "mac.yml: job m:" in r.stdout, r.stdout
    assert "an unknown is never 0" in r.stdout, r.stdout
    # Under a literal non-macOS runner the same unknown matrix counts 0: no leg can be macOS.
    literal = lazy.replace("macos-15", "ubuntu-22.04").replace(
        "runs-on: ${{ matrix.os }}", "runs-on: ubuntu-24.04"
    )
    assert fixture({**base(), "mac.yml": head + literal}).returncode == 0
    # A list entry that is not a mapping is not a matrix GitHub accepts: a finding, not 0 legs.
    bare = fan.replace(rows, rows + "        include: [skip]\n")
    r = fixture({**base(), "mac.yml": head + bare})
    assert r.returncode == 1 and "matrix include must be a list" in r.stdout, r.stdout
    # An include chosen by an expression counts its worst branch. The merge-queue branch has no
    # macOS leg and the other has six, so the run can ask for six: refused.
    six = ",".join(f'{{"os":"macos-15","rows":"{r}"}}' for r in "abcdef")
    chosen = (
        "  m:\n    runs-on: ${{ matrix.os }}\n    strategy:\n      matrix:\n"
        "        include: ${{ fromJSON(github.event_name == 'merge_group' && "
        f"'[{{\"os\":\"ubuntu-24.04\"}}]' || '[{six}]') }}}}\n    steps: []\n"
    )
    r = fixture({**base(), "mac.yml": head + chosen})
    assert r.returncode == 1 and "mac.yml: 6 macOS jobs in one run" in r.stdout, r.stdout
    assert (
        fixture(
            {**base(), "mac.yml": head + chosen.replace(',{"os":"macos-15","rows":"f"}', "")}
        ).returncode
        == 0
    )
    # The real workflows, counted at their worst branch: the three macOS legs of ci.yml (the
    # W3C appendix harness and rerun, and the W3C matrix) and those of the reusable workflows.
    spec = importlib.util.spec_from_file_location("gate", GATE)
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    # The real workflows: each file's own macOS jobs at the worst branch (ci.yml's one is
    # w3c_v01_appendix__macos, which runs both W3C areas; the build workflow's one is
    # python-wheels-macos, which builds both Darwin wheels), then one run of each with every
    # reusable workflow it calls. ci.yml: 1 own + parts.yml (actions-admission 2, the build 1,
    # the wheel test 1) = 5, the free plan's limit.
    docs = {
        p.name: yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        for p in sorted(REPO_WORKFLOWS.glob("*.y*ml"))
    }
    for name, want in (
        ("ci.yml", 1),
        ("actions-admission.yml", 2),
        ("jcs-admit-python-build.yml", 1),
        ("jcs-admit-python-test.yml", 1),
    ):
        got = gate.macos_jobs(docs[name])
        assert got == want, f"{name}: {got} macOS jobs counted, {want} expected"
    for name, want in (
        ("ci.yml", 5),
        ("parts.yml", 4),
        ("release.yml", 4),
        ("crate-jcs-admit.yml", 2),
    ):
        got, found = gate.run_macos(name, docs)
        assert (got, found) == (want, []), f"{name}: one run asks for {got} ({found}), not {want}"
    assert all(gate.run_macos(n, docs)[0] <= gate.MACOS_SLOTS for n in docs)
    second_reader_counts_every_run_alike(gate, docs)
    cross_workflow_findings(fixture, base(), head)
    runs_on_forms(gate)
    # The include merge follows GitHub's own example (workflow syntax reference, "Expanding or
    # adding matrix configurations"): a later include overwrites a value an earlier include
    # added, never an original axis value, and never merges into a row an include added.
    doc_example = {
        "fruit": ["apple", "pear"],
        "animal": ["cat", "dog"],
        "include": [
            {"color": "green"},
            {"color": "pink", "animal": "cat"},
            {"fruit": "apple", "shape": "circle"},
            {"fruit": "banana"},
            {"fruit": "banana", "animal": "cat"},
        ],
    }
    doc_rows = [
        {"fruit": "apple", "animal": "cat", "color": "pink", "shape": "circle"},
        {"fruit": "apple", "animal": "dog", "color": "green", "shape": "circle"},
        {"fruit": "pear", "animal": "cat", "color": "pink"},
        {"fruit": "pear", "animal": "dog", "color": "green"},
        {"fruit": "banana"},
        {"fruit": "banana", "animal": "cat"},
    ]
    assert gate.expand_matrix(doc_example) == doc_rows, gate.expand_matrix(doc_example)
    # Six shards, then two includes that set the runner: the second overwrites the first, so
    # every shard runs on macOS, as Actions runs it.
    overwrite = (
        "  m:\n    runs-on: ${{ matrix.os }}\n    strategy:\n      matrix:\n"
        "        shard: [1, 2, 3, 4, 5, 6]\n        include:\n"
        "          - os: ubuntu-24.04\n          - os: macos-15\n    steps: []\n"
    )
    r = fixture({**base(), "mac.yml": head + overwrite})
    assert r.returncode == 1 and "mac.yml: 6 macOS jobs in one run" in r.stdout, r.stdout
    assert fixture({}).returncode == 2
    print("workflow-concurrency-gate-test: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
