#!/usr/bin/env python3
"""The workflow concurrency gate passes the repository and fails each rule it states."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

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
    for name, want in (
        ("ci.yml", 3),
        ("actions-admission.yml", 2),
        ("jcs-admit-python-build.yml", 2),
        ("jcs-admit-python-test.yml", 1),
    ):
        doc = yaml.safe_load((REPO_WORKFLOWS / name).read_text(encoding="utf-8"))
        got = gate.macos_jobs(doc)
        assert got == want, f"{name}: {got} macOS jobs counted, {want} expected"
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
