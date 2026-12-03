#!/usr/bin/env python3
"""The workflow concurrency gate passes the repository and fails each rule it states."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
GATE = HERE / "workflow-concurrency-gate.py"
REPO_WORKFLOWS = HERE.parent / ".github" / "workflows"
_spec = importlib.util.spec_from_file_location("gate", GATE)
assert _spec is not None and _spec.loader is not None
GATE_MODULE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(GATE_MODULE)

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


PR = "github.event_name == 'pull_request'"
QUEUE = (
    "(github.event_name == 'merge_group' || "
    "github.event_name == 'push' && github.ref == 'refs/heads/main')"
)
LINUX = '["ubuntu-24.04"]'
BOTH = '["ubuntu-24.04","macos-15"]'
MAC_ROW = '[{"os":"macos-15"}]'


def called(job: str) -> dict[str, str]:
    """ci.yml calling a.yml calling b.yml, which holds `job`."""
    plain = "  go:\n    runs-on: x\n    steps: []\n"
    assert plain in ci()
    top = ci().replace(plain, "  go:\n    uses: ./.github/workflows/a.yml\n")
    mid = "on: {workflow_call: }\njobs:\n  a:\n    uses: ./.github/workflows/b.yml\n"
    return {"ci.yml": top, "a.yml": mid, "b.yml": "on: {workflow_call: }\njobs:\n" + job}


def matrix_job(os_value: str, include: str = "") -> str:
    extra = f"        include: {include}\n" if include else ""
    return (
        "  t:\n    runs-on: ${{ matrix.os }}\n    strategy:\n      matrix:\n"
        f"        os: {os_value}\n{extra}    steps: []\n"
    )


def choice(*arms: str) -> str:
    return "${{ fromJSON(" + " || ".join(arms) + ") }}"


def when(condition: str, value: str) -> str:
    return f"{condition} && '{value}'"


MACOS_FINDING = "b.yml: job t asks for macOS"
UNVERIFIED_FINDING = "b.yml: job t runner on a merge group or a push to main is not verified"


def expect(files: dict[str, str], finding: str | None, label: str) -> None:
    """The gate's verdict on `files`: refused with `finding`, or admitted when None."""
    r = fixture(files)
    if finding is None:
        assert r.returncode == 0, label + "\n" + r.stdout
    else:
        assert r.returncode == 1 and finding in r.stdout, label + "\n" + r.stdout


def step_job(runs_on: str, extra: str = "") -> str:
    return f"  t:\n{extra}    runs-on: {runs_on}\n    steps: []\n"


def queue_path_cases() -> None:
    asks = [
        step_job("macos-latest"),
        matrix_job("[ubuntu-24.04, macos-15]"),
        step_job("macOS-latest"),
        matrix_job("[MacOS-15]"),
        step_job("[self-hosted, macOS]"),
        matrix_job("[ubuntu-24.04]", "[{os: macos-15}]"),
        # the pull-request-only choice this rule replaces: the full list on a merge group
        matrix_job(choice(when(PR, LINUX), f"'{BOTH}'")),
        # the arms swapped
        matrix_job(choice(when(QUEUE, BOTH), f"'{LINUX}'")),
        matrix_job("[ubuntu-24.04]", choice(when(PR, "[]"), f"'{MAC_ROW}'")),
        # A job that runs only on a schedule never reaches the queue, but its `if` is
        # not read: refusing it is strict, never unsafe. Gate it out of ci.yml instead.
        step_job("macos-15", "    if: github.event_name == 'schedule'\n"),
    ]
    for job in asks:
        expect({**base(), **called(job)}, MACOS_FINDING, job)
    # Every runner this gate cannot read is refused as not verified, whatever it names.
    unverified = [
        # a nested matrix key, which the expansion does not fill
        "  t:\n    runs-on: ${{ matrix.p.os }}\n    strategy:\n      matrix:\n"
        "        p: [{os: macos-15}]\n    steps: []\n",
        # an unknown condition, a narrower one, and another shape
        matrix_job(choice(when("github.actor == 'x'", LINUX), f"'{BOTH}'")),
        matrix_job(choice(when("github.event_name == 'merge_group'", LINUX), f"'{BOTH}'")),
        matrix_job(choice(when(QUEUE + " && github.actor == 'x'", LINUX), f"'{BOTH}'")),
        # no parentheses: && binds tighter than ||, so a merge group gets `true`, not a list
        matrix_job(choice(when(QUEUE[1:-1], LINUX), f"'{BOTH}'")),
        # a job output, with and without a telling name
        matrix_job("${{ fromJSON(needs.x.outputs.macos) }}"),
        matrix_job("${{ fromJSON(needs.changes.outputs.oses) }}"),
        # an empty-string arm: not JSON, so nothing is known
        matrix_job(choice(when(QUEUE, ""), f"'{BOTH}'")),
        # a variable, format() and a runner group
        step_job("${{ vars.MAC_RUNNER }}"),
        step_job("${{ format('mac{0}', 'os-15') }}"),
        step_job("{group: mac-pool}"),
        step_job("${{ matrix.os }}"),
        # an include GitHub builds at run time
        matrix_job("[ubuntu-24.04]", "${{ fromJSON(needs.x.outputs.rows) }}"),
        # a whole strategy written as an expression
        "  t:\n    runs-on: ${{ matrix.os }}\n    strategy: ${{ fromJSON(needs.x.outputs.s) }}\n"
        "    steps: []\n",
    ]
    for job in unverified:
        expect({**base(), **called(job)}, UNVERIFIED_FINDING, job)
    admitted = [
        matrix_job(choice(when(QUEUE, LINUX), f"'{BOTH}'")),
        matrix_job(choice(when(PR, LINUX), when(QUEUE, LINUX), f"'{BOTH}'")),
        matrix_job("[ubuntu-24.04]", choice(when(QUEUE, "[]"), f"'{MAC_ROW}'")),
        # an exclude on the queue path can only remove legs
        matrix_job("[ubuntu-24.04, macos-15]").replace(
            "    steps: []\n",
            "        exclude: " + choice(when(QUEUE, MAC_ROW), "'[]'") + "\n    steps: []\n",
        ),
        # a plain label list and a label built from two literal axes
        step_job("[self-hosted, linux]"),
        "  t:\n    runs-on: ubuntu-${{ matrix.v }}\n    strategy:\n      matrix:\n"
        "        v: ['24.04', 24.04-arm]\n    steps: []\n",
    ]
    for job in admitted:
        expect({**base(), **called(job)}, None, job)
    # include-only matrices: every entry is its own job, so a later macOS one counts
    only_include = (
        "  t:\n    runs-on: ${{ matrix.os }}\n    strategy:\n      matrix:\n"
        "        include: [{os: ubuntu-24.04}, {os: macos-15}]\n    steps: []\n"
    )
    expect({**base(), **called(only_include)}, MACOS_FINDING, only_include)
    missing = {**base(), **called("  t:\n    runs-on: x\n")}
    del missing["b.yml"]
    expect(missing, "b.yml: called on the queue path and not found, so not verified", "missing")
    # A called workflow that takes its runner from the caller's `with:` is not read
    # through the call, so the input in its runs-on is refused, whatever the caller passes.
    by_input = {
        "b.yml": "on: {workflow_call: {inputs: {os: {type: string}}}}\njobs:\n"
        + step_job("${{ inputs.os }}"),
    }
    top = called("  t:\n    runs-on: x\n    steps: []\n")
    call = "uses: ./.github/workflows/b.yml\n"
    top["a.yml"] = top["a.yml"].replace(call, call + "    with: {os: macos-15}\n")
    expect({**base(), **top, **by_input}, UNVERIFIED_FINDING, "inputs runner")
    # A reusable workflow at a full path, ours or not, is not the file read here.
    for uses in (
        "probityai/agent-evidence-vectors/.github/workflows/b.yml@main",
        "./.github/workflows/sub/b.yml",
        "./other/b.yml",
    ):
        files = called("  t:\n    runs-on: x\n    steps: []\n")
        files["a.yml"] = files["a.yml"].replace("./.github/workflows/b.yml", uses)
        expect({**base(), **files}, f"a.yml: job a calls '{uses}', which this gate cannot read",
               uses)


def release_tests_cases() -> None:
    """With macOS off the queue path, the release is where a macOS wheel is first tested:
    the wheel tests are one workflow, called by the crate's checks and by release.yml,
    and the PyPI publish of the binding needs them."""
    release = yaml.safe_load((REPO_WORKFLOWS / "release.yml").read_text(encoding="utf-8"))
    test_wf = "./.github/workflows/jcs-admit-python-test.yml"
    testers = [k for k, j in release["jobs"].items() if j.get("uses") == test_wf]
    assert testers, "release.yml does not call the wheel tests"
    needs = release["jobs"]["publish-jcs-admit-python"]["needs"]
    assert set(testers) <= set(needs), needs
    crate = yaml.safe_load((REPO_WORKFLOWS / "crate-jcs-admit.yml").read_text(encoding="utf-8"))
    assert crate["jobs"]["python-wheel-test"]["uses"] == test_wf
    # A called workflow cannot read its caller's env, so the uv pin is written in both
    # files; the wheel tests and the source tests must install the same uv.
    tests_uv = yaml.safe_load((REPO_WORKFLOWS / "jcs-admit-python-test.yml").read_text())["env"]
    assert tests_uv["UV_VERSION"] == crate["env"]["UV_VERSION"], (tests_uv, crate["env"])
    tests_path = REPO_WORKFLOWS / "jcs-admit-python-test.yml"
    tests = yaml.safe_load(tests_path.read_text(encoding="utf-8"))
    full = GATE_MODULE.CHOICE.fullmatch(
        tests["jobs"]["python-wheel-test"]["strategy"]["matrix"]["include"]
    )
    assert full is not None and '"wheel":"macos-aarch64"' in full.group(1).rsplit("||", 1)[-1]


def judge_step(env_name: str = "NEEDS", run: str | None = None) -> str:
    body = (run if run is not None else GATE_MODULE.JUDGE).rstrip("\n").split("\n")
    return (
        "  ok:\n    if: always()\n    needs: [go, python]\n    runs-on: x\n    steps:\n"
        f"      - env:\n          {env_name}: ${{{{ toJSON(needs) }}}}\n        run: |\n"
        + "".join(f"          {line}\n" for line in body)
    )


def judge_cases() -> None:
    """Rule 7, and the judge itself run on every result GitHub can report."""
    head = GOOD.split("jobs:")[0] + "jobs:\n" + jobs("go", "python").split("jobs:\n")[1]
    expect({**base(), "j.yml": head + judge_step()}, None, "the one judge")
    denylist = GATE_MODULE.JUDGE.replace(
        'not in ("success", "skipped")', 'in ("failure", "cancelled")'
    )
    finding = "j.yml: job ok reads toJSON(needs) and does not judge it with the one allowlist judge"
    expect({**base(), "j.yml": head + judge_step(run=denylist)}, finding, "denylist judge")
    expect({**base(), "j.yml": head + judge_step(env_name="RESULTS")}, finding, "renamed env")
    wildcard = (
        "  ok:\n    if: ${{ always() && !contains(needs.*.result, 'failure') }}\n"
        "    needs: [go, python]\n    runs-on: x\n    steps: []\n"
    )
    expect({**base(), "j.yml": head + wildcard}, "j.yml: job ok judges needs.*.result", "wildcard")
    # The judge every aggregator runs, taken from the real workflows and executed.
    for wf, job in (("ci.yml", "ci-ok"), ("parts.yml", "ci-ok")):
        doc = yaml.safe_load((REPO_WORKFLOWS / wf).read_text(encoding="utf-8"))
        runs = [s["run"] for s in doc["jobs"][job]["steps"] if "run" in s]
        assert runs == [GATE_MODULE.JUDGE], (wf, runs)
    for results, passes in (
        (["success", "skipped"], True),
        (["success"], True),
        (["skipped"], True),
        (["success", "failure"], False),
        (["cancelled"], False),
        (["abandoned"], False),
        (["success", "some result nobody listed"], False),
    ):
        needs = {f"j{i}": {"result": r, "outputs": {}} for i, r in enumerate(results)}
        done = subprocess.run(
            ["bash", "-c", GATE_MODULE.JUDGE],
            env={**os.environ, "NEEDS": json.dumps(needs)},
            capture_output=True, text=True, check=False,
        )
        assert (done.returncode == 0) is passes, (results, done.stdout, done.stderr)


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
    assert r.returncode == 1 and "mac.yml: 6 macOS jobs in one run" in r.stdout, r.stdout
    assert (
        fixture({**base(), "mac.yml": head + lazy.replace("macos-15", "ubuntu-22.04")}).returncode
        == 0
    )
    # A list entry that is not a mapping is no leg either.
    bare = fan.replace(rows, rows + "        include: [skip]\n")
    r = fixture({**base(), "mac.yml": head + bare})
    assert r.returncode == 1 and "mac.yml: 6 macOS jobs in one run" in r.stdout, r.stdout
    queue_path_cases()
    judge_cases()
    release_tests_cases()
    assert fixture({}).returncode == 2
    print("workflow-concurrency-gate-test: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
