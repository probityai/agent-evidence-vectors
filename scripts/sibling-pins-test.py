#!/usr/bin/env python3
"""Tests for scripts/sibling-pins.py.

The first planted input is the step that failed every merge group on 28 Nov 2026: a checkout
of probityai/probity with no ref. Each other case plants one way a sibling's moving head can
still reach a gating workflow (a branch, an event field, a step that resolves a branch, a matrix
that leaves a combination unpinned, a ``uses:`` at a branch, a clone, an archive or an API read
in a ``run:``) beside a form that must keep passing, so a lint that refused everything would
fail here as surely as one that refused nothing.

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
# dataclass looks its module up by name while the class is built.
sys.modules[SPEC.name] = SP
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
        run: python3 scripts/sibling-pins.py outputs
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
def a_step_that_resolves_the_head_is_not_a_pin() -> None:
    steps = (
        "- id: head\n  run: |\n"
        "    sha=$(git ls-remote https://github.com/probityai/probity refs/heads/main | cut -f1)\n"
        '    echo "sha=$sha" >> "$GITHUB_OUTPUT"\n'
    ) + checkout("probityai/probity", "${{ steps.head.outputs.sha }}")
    found = findings_for(steps)
    assert any("by its clone URL" in f for f in found), found
    assert any("steps.head.outputs.sha" in f and "not a 40-character" in f for f in found), found
    quiet = '- id: pin\n  run: echo commit=x >> "$GITHUB_OUTPUT"\n' + checkout(
        "probityai/probity", "${{ steps.pin.outputs.commit }}"
    )
    assert len(findings_for(quiet)) == 1, findings_for(quiet)


@case
def the_pins_step_runs_the_committed_command_and_nothing_else() -> None:
    use = checkout("probityai/probity", "${{ steps.sibling-pins.outputs.probity }}")
    base = "- id: sibling-pins\n  run: python3 scripts/sibling-pins.py outputs\n"
    assert findings_for(base + use) == []
    forged = (
        '- id: sibling-pins\n  run: echo "probity=main" >> "$GITHUB_OUTPUT"\n',
        "- id: sibling-pins\n  run: |\n    python3 scripts/sibling-pins.py outputs\n"
        '    echo "probity=main" >> "$GITHUB_OUTPUT"\n',
        base + "  working-directory: sib\n",
        base + "  env:\n    PATH: ./sib\n",
        base + "  shell: bash -c 'echo probity=main' {0}\n",
        base + "  if: false\n",
        f"- id: sibling-pins\n  uses: owner/action@{PIN}\n",
    )
    for step in forged:
        found = findings_for(step + use)
        assert any("sibling-pins step" in f for f in found), (step, found)
        assert any("not an earlier step" in f for f in found), (step, found)
    defaults = "    defaults:\n      run:\n        working-directory: sib\n"
    found = findings_for(base + use, job_extra=defaults)
    assert any("defaults.run" in f for f in found), found


@case
def one_siblings_pin_does_not_pin_another() -> None:
    steps = textwrap.dedent(READ_PINS) + checkout(
        "probityai/probity", "${{ steps.sibling-pins.outputs.other }}"
    )
    found = findings_for(steps)
    assert len(found) == 1 and "reads the pin of probityai/other" in found[0], found


@case
def a_matrix_of_commits_passes_and_a_matrix_with_a_branch_is_refused() -> None:
    step = checkout("owner/repo", "${{ matrix.ref }}")
    good = (
        "    strategy:\n      matrix:\n        include:\n"
        f"          - ref: {PIN}\n          - ref: {OTHER}\n"
    )
    assert findings_for(step, job_extra=good) == []
    # An include entry without the key builds a combination whose ref is empty.
    gap = (
        f"    strategy:\n      matrix:\n        ref: [{PIN}]\n"
        "        include:\n          - os: other\n"
    )
    assert len(findings_for(step, job_extra=gap)) == 1, "an include without the key"
    other_axis = (
        "    strategy:\n      matrix:\n        os: [a, b]\n"
        f"        include:\n          - os: a\n            ref: {PIN}\n"
    )
    assert len(findings_for(step, job_extra=other_axis)) == 1, "an axis the include misses"
    built = "    strategy:\n      matrix: ${{ fromJSON(needs.a.outputs.m) }}\n"
    assert len(findings_for(step, job_extra=built)) == 1, "a matrix built at run time"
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
    assert len(found) == 1 and "no env or assignment pins" in found[0], found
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


def run_step(script: str, env: str = "", **kw: str) -> list[str]:
    step = "- run: |\n" + textwrap.indent(script, "    ") + "\n"
    return findings_for(step + env, **kw)


@case
def uses_of_a_sibling_names_a_commit_on_a_step_and_on_a_job() -> None:
    for ref in ("main", "v1", "v1.2.3", PIN[:12]):
        step = f"- uses: probityai/probity/.github/actions/foo@{ref}\n"
        assert len(findings_for(step)) == 1, ref
        job = (
            "name: t\non:\n  merge_group:\njobs:\n  j:\n"
            f"    uses: probityai/probity/.github/workflows/x.yml@{ref}\n"
        )
        assert len(SP.lint(tree({"w.yml": job}))) == 1, ref
    assert findings_for("- uses: astral-sh/setup-uv@v7\n") != []
    for fine in (
        f"- uses: probityai/probity/.github/actions/foo@{PIN}\n",
        "- uses: probityai/agent-evidence-vectors@main\n",
        "- uses: ./\n",
        f"- uses: docker://ghcr.io/probityai/probity@sha256:{'a' * 64}\n",
    ):
        assert findings_for(fine) == [], fine
    assert len(findings_for("- uses: docker://ghcr.io/probityai/probity:latest\n")) == 1
    for extra in (
        "    container: ghcr.io/probityai/probity:latest\n",
        "    services:\n      s:\n        image: ghcr.io/probityai/probity\n",
    ):
        assert len(findings_for("- run: true\n", job_extra=extra)) == 1, extra


@case
def any_input_naming_a_sibling_repository_needs_a_ref_in_any_letter_case() -> None:
    other = f"- uses: owner/fetch@{PIN}\n  with:\n    repository: probityai/probity\n"
    assert len(findings_for(other)) == 1
    upper = f"- uses: {CHECKOUT}\n  with:\n    Repository: probityai/probity\n    path: s\n"
    assert len(findings_for(upper)) == 1
    shout = (
        f"- uses: Actions/Checkout@{PIN}\n  with:\n    repository: probityai/probity\n    path: s\n"
    )
    assert len(findings_for(shout)) == 1


@case
def a_sibling_checkout_cannot_replace_the_tree_under_test() -> None:
    for path in ("", "    path: .\n", "    path: ./\n", "    path: a/../..\n"):
        step = (
            f"- uses: {CHECKOUT}\n  with:\n    repository: probityai/probity\n"
            f"    ref: {PIN}\n{path}"
        )
        found = findings_for(step)
        assert len(found) == 1 and "path:" in found[0], (path, found)


URL = "https://github.com/probityai/probity"
REFUSED_RUNS = (
    f"git clone {URL}",
    f"git clone {URL}.git sib",
    f"git clone --depth 1 --branch main {URL} sib",
    "git clone https://GitHub.com/probityai/probity",
    "git clone git@github.com:probityai/probity.git",
    "git clone ssh://git@github.com/probityai/probity.git",
    'git clone "https://x-access-token:${TOKEN}@github.com/probityai/probity.git" sib',
    f"git clone \\\n  --quiet \\\n  {URL} sib",
    f"git clone {URL} sib\nbash sib/run.sh\ngit -C sib checkout {PIN}",
    f"git clone {URL} sib\ngit -C sib checkout main",
    f"git clone {URL} sib\ngit -C other checkout {PIN}",
    f"git clone {URL} sib\ngit -C sib checkout -b work {PIN}",
    f"git clone {URL} sib\ncd sib && git checkout {PIN}",
    f"git ls-remote {URL} refs/heads/main",
    f"git fetch {URL} main\ngit checkout FETCH_HEAD",
    f"git fetch {URL}",
    f"git pull {URL} main",
    f"git submodule add {URL} sib",
    f"git remote add up {URL}",
    'git clone "https://github.com/$OWNER/probity" sib',
    'git clone "$MIRROR" sib',
    f"pin={PIN}\npin=$(date)\ncurl https://raw.githubusercontent.com/probityai/probity/$pin/a",
    f"pin={PIN}\nread -r pin\ncurl https://raw.githubusercontent.com/probityai/probity/$pin/a",
    f"curl -L {URL}/archive/refs/heads/main.tar.gz",
    f"curl -L {URL}/archive/main.zip",
    f"curl -L {URL}/zipball/main",
    f"curl -L {URL}/raw/main/README.md",
    # curl-retry: exempt test fixture text, not a fetch
    f"curl -L {URL}/releases/latest/download/tool",
    # curl-retry: exempt test fixture text, not a fetch
    f"curl -L {URL}/releases/download/v1/tool",
    "curl https://raw.githubusercontent.com/probityai/probity/main/README.md",
    "curl https://codeload.github.com/probityai/probity/tar.gz/refs/heads/main",
    "curl -L https://api.github.com/repos/probityai/probity/tarball",
    "curl -L https://api.github.com/repos/probityai/probity/zipball/main",
    "gh api repos/probityai/probity/contents/a.json",
    "gh api repos/probityai/probity/contents/a.json?ref=main",
    "gh api repos/probityai/probity/commits/main --jq .sha",
    "gh api repos/probityai/probity/git/ref/heads/main",
    "gh api repos/probityai/probity/releases/latest",
    "gh repo clone probityai/probity",
    # curl-retry: exempt test fixture text, not a fetch
    "gh release download v1 --repo probityai/probity",
    "gh run download 1 -R probityai/probity",
    f"pip install 'git+{URL}@main'",
    "pip install git+ssh://git@github.com/probityai/probity",
    f"cargo install --git {URL} tool",
    f"cargo install --git {URL} --branch main tool",
    "go install github.com/probityai/probity/cmd/x@latest",
    "go run github.com/probityai/probity@main",
    "npm install github:probityai/probity",
    "npm install github:probityai/probity#main",
)
PASSING_RUNS = (
    f"git clone {URL} sib\ngit -C sib checkout --detach {PIN}",
    f"git clone --quiet --depth 1 {URL}.git sib && git -C sib checkout -q {PIN}",
    f"git clone {URL}\ngit -C probity reset --hard {PIN}",
    f"git fetch {URL} {PIN}",
    f"cargo install --git {URL} --rev {PIN} tool",
    f"pip install git+{URL}@{PIN}",
    f"curl -L {URL}/archive/{PIN}.tar.gz",
    f"curl https://raw.githubusercontent.com/probityai/probity/{PIN}/README.md",
    f"gh api repos/probityai/probity/contents/a.json?ref={PIN}",
    f"gh api repos/probityai/probity/git/commits/{PIN}",
    f"pin={PIN}\ncurl https://raw.githubusercontent.com/probityai/probity/$pin/a",
    "gh api repos/probityai/probity --jq .full_name",
    f"curl -sS {URL}/blob/main/docs/page.md",
    "go install github.com/fzipp/gocyclo/cmd/gocyclo@v0.6.0",
    "git clone https://github.com/probityai/agent-evidence-vectors self",
    'git clone "https://github.com/$GITHUB_REPOSITORY" self',
    "gh api repos/$GITHUB_REPOSITORY/releases/latest",
    "git fetch --force origin main",
    f"# git clone {URL}\ntrue",
)


@case
def a_run_step_that_reads_a_sibling_at_no_commit_is_refused() -> None:
    quiet = [s for s in REFUSED_RUNS if not run_step(s)]
    assert not quiet, quiet


@case
def a_run_step_that_reads_a_commit_or_no_content_passes() -> None:
    loud = {s: f for s in PASSING_RUNS if (f := run_step(s))}
    assert not loud, loud


@case
def a_run_variable_is_pinned_by_workflow_job_or_step_env() -> None:
    script = 'curl "https://raw.githubusercontent.com/probityai/probity/${C}/README.md"'
    assert run_step(script, env=f"  env:\n    C: {PIN}\n") == []
    assert run_step(script, job_extra=f"    env:\n      C: {PIN}\n") == []
    whole = workflow(f"- run: {script}\n").replace("jobs:\n", f"env:\n  C: {PIN}\njobs:\n")
    assert SP.lint(tree({"w.yml": whole})) == []
    assert len(run_step(script)) == 1
    assert len(run_step(script, env="  env:\n    C: main\n")) == 1
    assert len(run_step(script, env="  env:\n    C: ${{ github.event.inputs.c }}\n")) == 1
    moved = f"C=$(date)\n{script}"
    assert len(run_step(moved, env=f"  env:\n    C: {PIN}\n")) == 1
    own = 'git clone "https://github.com/${REPO}" self'
    assert run_step(own, env="  env:\n    REPO: ${{ github.repository }}\n") == []
    via_env = 'git clone "$SOURCE" sib'
    assert len(run_step(via_env, env=f"  env:\n    SOURCE: {URL}\n")) == 1


@case
def only_a_job_that_provably_cannot_gate_may_run_a_head_read() -> None:
    script = f"git clone {URL}"
    schedule = "github.event_name == 'schedule'"
    manual = "github.event_name == 'workflow_dispatch'"
    for condition in (
        schedule,
        f"{schedule} || {manual}",
        f"${{{{ fromJSON(needs.c.outputs.run)['x'] && ({schedule} || {manual}) }}}}",
    ):
        extra = f'    if: "{condition}"\n'
        assert run_step(script, job_extra=extra) == [], condition
    for condition in (
        f"{schedule} || github.event_name == 'merge_group'",
        f"{schedule} || always()",
        f"a && {schedule} || b",
        f"!({schedule})",
        "github.event_name != 'schedule'",
        f"contains('{schedule}', 'x')",
        "github.event_name == 'merge_group'",
    ):
        extra = f'    if: "{condition}"\n'
        assert len(run_step(script, job_extra=extra)) == 1, condition


@case
def a_git_requirement_is_refused_in_every_job_of_a_gating_workflow() -> None:
    for condition in (
        "github.event_name == 'schedule'",
        "github.event_name == 'workflow_dispatch'",
    ):
        extra = f'    if: "{condition}"\n'
        for script in (f"pip install git+{URL}", f"pip install 'git+{URL}@main'"):
            assert len(run_step(script, job_extra=extra)) == 1, (condition, script)
        assert run_step(f"pip install git+{URL}@{PIN}", job_extra=extra) == [], condition


@case
def every_action_file_a_workflow_can_run_is_held() -> None:
    action = "runs:\n  using: composite\n  steps:\n    - shell: bash\n" + (
        f"      run: git clone {URL}\n"
    )
    root = tree({"w.yml": workflow("- uses: ./tools/local\n")}, {"a/b": action})
    (root / "action.yml").write_text(action, encoding="utf-8")
    local = root / "tools" / "local"
    local.mkdir(parents=True)
    (local / "action.yaml").write_text(action, encoding="utf-8")
    found = SP.lint(root)
    for name in ("action.yml step", ".github/actions/a/b/action.yml", "tools/local/action.yaml"):
        assert any(f.startswith(name) for f in found), (name, found)
    assert len(found) == 3, found


@case
def a_pin_file_entry_reads_its_commit_from_the_committed_file() -> None:
    root = tree({})
    text = PINS_TEXT + '\n[sibling.filed]\nrepository = "o/r"\nfile = "pin.json"\n'
    (root / "sibling-pins.toml").write_text(text, encoding="utf-8")
    pin = root / "pin.json"
    pin.write_text(f'{{"repository": "o/r", "commit": "{PIN}"}}', encoding="utf-8")
    assert SP.load_pins(root)[1]["filed"] == PIN
    for bad in (f'{{"repository": "o/other", "commit": "{PIN}"}}', '{"commit": "main"}', "{}", "x"):
        pin.write_text(bad, encoding="utf-8")
        try:
            SP.load_pins(root)
        except SP.Unreadable:
            continue
        raise AssertionError(f"accepted the pin file {bad!r}")
    both = text.replace('file = "pin.json"', f'file = "pin.json"\ncommit = "{PIN}"')
    (root / "sibling-pins.toml").write_text(both, encoding="utf-8")
    try:
        SP.load_pins(root)
    except SP.Unreadable:
        return
    raise AssertionError("accepted an entry with both commit and file")


@case
def outputs_writes_every_pin_and_refuses_to_write_nowhere() -> None:
    root = tree({})
    out = root / "out"
    out.write_text("kept=1\n", encoding="utf-8")
    SP.write_outputs(str(out), root)
    assert out.read_text(encoding="utf-8") == f"kept=1\nprobity={PIN}\nother={OTHER}\n"
    done = subprocess.run(
        [sys.executable, "-B", str(HERE / "sibling-pins.py"), "outputs"],
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 2 and "GITHUB_OUTPUT" in done.stderr, done
    target = root / "step-output"
    done = subprocess.run(
        [sys.executable, "-B", str(HERE / "sibling-pins.py"), "outputs"],
        env={"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": str(target)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done
    written = dict(line.split("=", 1) for line in target.read_text().splitlines())
    assert written == SP.load_pins()[1], written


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

    sibling = "probity"
    code, out = run("get", sibling)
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
        [sys.executable, "-B", str(HERE / "sibling-pins.py"), "get", sibling],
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
