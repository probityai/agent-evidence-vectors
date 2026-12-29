#!/usr/bin/env python3
"""The workflow Python-environment gate passes the repository and fails each mistake it names.

Every case is a workflow the gate reads in a fixture repository. A case either must be refused
(exit 1, the named package in a FINDING line), must pass (exit 0, no FINDING), or must be listed
as not judged (exit 0 and a NOT JUDGED line naming the reason): a run the gate cannot judge is
never passed in silence. The checks raise AssertionError themselves, so they still test under
`python -O`.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE = HERE / "workflow-python-env-gate.py"

PYPROJECT = """[project]
name = "fx"
version = "0"
dependencies = []

[project.optional-dependencies]
dev = ["markdown>=3.9", "pyyaml>=6"]
generators = ["cryptography>=43"]

[dependency-groups]
dev = ["pytest==9.2.0"]
"""

# The shape of the 24 Nov 2026 defect: a gate that is stdlib itself and launches the site build,
# which imports a package that only the lock provides.
GATE_SCRIPT = (
    "import subprocess, sys\n"
    "from pathlib import Path\n"
    "ROOT = Path(__file__).resolve().parent.parent\n"
    'subprocess.run([sys.executable, str(ROOT / "docs" / "site" / "build.py")], check=False)\n'
)
BUILD_SCRIPT = "import markdown\n"

SYNC = "      - run: uv sync --locked --extra dev\n"


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def workflow(steps: str, job_extra: str = "", workflow_extra: str = "") -> str:
    return (
        f"name: x\non: [push]\n{workflow_extra}jobs:\n  resolve:\n    runs-on: ubuntu-latest\n"
        f"{job_extra}    steps:\n{steps}"
    )


def run_step(command: str, name: str = "gate") -> str:
    body = command.replace("\n", "\n          ")
    return f"      - name: {name}\n        run: |\n          {body}\n"


def fixture(
    steps: str,
    *,
    scripts: dict[str, str] | None = None,
    pyproject: str = PYPROJECT,
    job_extra: str = "",
    workflow_extra: str = "",
    workflow_name: str = "x.yml",
) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="wf-pyenv-") as d:
        root = Path(d)
        (root / "pyproject.toml").write_text(pyproject, encoding="utf-8")
        files = {
            "scripts/gate.py": GATE_SCRIPT,
            "docs/site/build.py": BUILD_SCRIPT,
            **(scripts or {}),
        }
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        wf = root / ".github" / "workflows"
        wf.mkdir(parents=True, exist_ok=True)
        (wf / workflow_name).write_text(
            workflow(steps, job_extra, workflow_extra), encoding="utf-8"
        )
        return subprocess.run(
            [sys.executable, str(GATE), "--root", d], capture_output=True, text=True, check=False
        )


def refused(result: subprocess.CompletedProcess[str], *needles: str) -> None:
    out = result.stdout + result.stderr
    expect(result.returncode == 1, f"expected a refusal (exit 1), got {result.returncode}:\n{out}")
    findings = "\n".join(line for line in result.stdout.splitlines() if line.startswith("FINDING"))
    for needle in needles:
        expect(needle in findings, f"{needle!r} is not in the findings:\n{out}")


def passed(result: subprocess.CompletedProcess[str]) -> None:
    out = result.stdout + result.stderr
    expect(result.returncode == 0, f"expected a pass (exit 0), got {result.returncode}:\n{out}")
    expect("NOT JUDGED:" not in result.stdout, f"a pass must judge every run:\n{out}")


def not_judged(result: subprocess.CompletedProcess[str], *needles: str) -> None:
    out = result.stdout + result.stderr
    expect(
        result.returncode == 0, f"expected exit 0 with a listing, got {result.returncode}:\n{out}"
    )
    lines = "\n".join(line for line in result.stdout.splitlines() if line.startswith("NOT JUDGED"))
    expect(bool(lines), f"the unjudged run is not listed:\n{out}")
    for needle in needles:
        expect(needle in lines, f"{needle!r} is not in the NOT JUDGED lines:\n{out}")
    summary = re.search(r"(\d+) not judged", result.stdout)
    expect(
        summary is not None and int(summary.group(1)) >= 1, f"the summary does not count it:\n{out}"
    )


def the_repository_passes() -> None:
    real = subprocess.run([sys.executable, str(GATE)], capture_output=True, text=True, check=False)
    expect(real.returncode == 0, real.stdout + real.stderr)
    expect(", 0 findings" in real.stdout, real.stdout)
    expect("not judged by design:" in real.stdout, real.stdout)


def the_pages_defect_and_its_fix() -> None:
    # The pages.yml defect: sync installs into .venv, a bare python3 never reads it.
    refused(
        fixture(SYNC + run_step("python3 scripts/gate.py --live")),
        "needs markdown",
        "imported by docs/site/build.py",
        "bare interpreter",
        "uv run --locked --extra dev",
    )
    passed(fixture(SYNC + run_step("uv run --locked --extra dev python scripts/gate.py --live")))
    # `uv run` is inexact, so an earlier sync's extras stay.
    passed(fixture(SYNC + run_step("uv run --locked python scripts/gate.py")))
    refused(
        fixture(
            run_step("uv run --locked python scripts/gate.py"),
            pyproject=PYPROJECT.replace('dev = ["markdown>=3.9", ', "dev = ["),
        ),
        "needs markdown",
        "declare it in pyproject.toml",
    )
    refused(
        fixture(
            "      - run: uv sync --locked\n"
            + run_step("uv run --locked --no-dev python scripts/gate.py"),
            scripts={"docs/site/build.py": "import cryptography\n"},
        ),
        "needs cryptography",
        "--extra generators",
    )


def venv_interpreters() -> None:
    passed(fixture(SYNC + run_step(".venv/bin/python -B scripts/gate.py")))
    refused(
        fixture(
            "      - run: uv sync --locked\n" + run_step(".venv/bin/python -B scripts/gate.py")
        ),
        "needs markdown",
        "the `.venv` the job's `uv sync` builds",
    )
    refused(fixture(run_step(".venv/bin/python -B scripts/gate.py")), "never builds `.venv`")
    # Every spelling of the venv interpreter is judged.
    for exe in (".venv/bin/python3", ".venv/bin/python3.12", "./.venv/bin/python"):
        refused(fixture(run_step(f"{exe} scripts/gate.py")), "needs markdown")
        passed(fixture(SYNC + run_step(f"{exe} scripts/gate.py")))
    # A `uv sync` elsewhere builds that project's .venv, never the root one.
    sub = '[project]\nname = "s"\nversion = "0"\ndependencies = []\n'
    refused(
        fixture(
            "      - run: uv sync --locked --extra dev\n        working-directory: sub\n"
            + run_step(".venv/bin/python scripts/gate.py"),
            scripts={"sub/pyproject.toml": sub},
        ),
        "needs markdown",
    )
    # `uv sync` is exact: a later sync without the extra removes it.
    refused(
        fixture(
            SYNC + "      - run: uv sync --locked\n" + run_step(".venv/bin/python scripts/gate.py")
        ),
        "needs markdown",
    )
    passed(
        fixture(
            SYNC
            + "      - run: uv sync --locked --inexact\n"
            + run_step(".venv/bin/python scripts/gate.py")
        )
    )
    # A venv the job builds and fills, under a symbolic path.
    passed(
        fixture(
            run_step('python3 -m venv "$RUNNER_TEMP/v"')
            + run_step('"$RUNNER_TEMP/v/bin/pip" install markdown==3.11.3')
            + run_step('"$RUNNER_TEMP/v/bin/python" scripts/gate.py')
        )
    )
    refused(
        fixture(
            run_step('python3 -m venv "$RUNNER_TEMP/v"')
            + run_step('"$RUNNER_TEMP/v/bin/python" scripts/gate.py')
        ),
        "needs markdown",
    )
    # An interpreter no step of the job built is listed, never passed in silence.
    not_judged(
        fixture(run_step('"$RUNNER_TEMP/venv/bin/python" scripts/gate.py')),
        "an interpreter no step of the job built",
    )
    # A venv made the bare python: activate, GITHUB_PATH, setup-uv.
    passed(fixture(SYNC + run_step(". .venv/bin/activate\npython scripts/gate.py")))
    passed(
        fixture(
            run_step('python3 -m venv "$RUNNER_TEMP/v"')
            + run_step('"$RUNNER_TEMP/v/bin/pip" install markdown==3.11.3')
            + run_step('echo "$RUNNER_TEMP/v/bin" >> "$GITHUB_PATH"')
            + run_step("python scripts/gate.py")
        )
    )
    activated = (
        "      - uses: astral-sh/setup-uv@v7\n        with:\n          activate-environment: true\n"
    )
    passed(fixture(activated + SYNC + run_step("python scripts/gate.py")))
    refused(fixture(activated + run_step("python scripts/gate.py")), "needs markdown")


def bare_interpreters() -> None:
    passed(
        fixture(
            run_step("python -m pip install markdown==3.11.3") + run_step("python3 scripts/gate.py")
        )
    )
    passed(
        fixture(
            run_step("python -m pip install --require-hashes -r req.txt")
            + run_step("python3 scripts/gate.py"),
            scripts={"req.txt": "markdown==3.11.3 \\\n    --hash=sha256:00\n"},
        )
    )
    # actions/setup-python puts a fresh interpreter on PATH: earlier pip installs are gone.
    refused(
        fixture(
            run_step("python -m pip install markdown==3.11.3")
            + "      - uses: actions/setup-python@v6\n"
            + run_step("python3 scripts/gate.py")
        ),
        "needs markdown",
    )
    passed(
        fixture(
            run_step("python3 scripts/gate.py"), scripts={"docs/site/build.py": "import json\n"}
        )
    )
    # The runner's interpreter carries pip.
    passed(
        fixture(run_step("python3 scripts/gate.py"), scripts={"docs/site/build.py": "import pip\n"})
    )


def step_order() -> None:
    # Each step sees what the steps before it installed, never what a later one installs.
    refused(
        fixture(
            run_step("python3 scripts/gate.py") + run_step("python -m pip install markdown==3.11.3")
        ),
        "needs markdown",
    )
    refused(fixture(run_step(".venv/bin/python scripts/gate.py") + SYNC), "needs markdown")
    refused(
        fixture(run_step("python3 scripts/gate.py\npython -m pip install markdown==3.11.3")),
        "needs markdown",
    )


def uv_run_forms() -> None:
    # --no-sync installs nothing: only what earlier steps put in .venv.
    refused(
        fixture(
            "      - run: uv sync --locked --no-dev\n"
            + run_step("uv run --no-sync --extra dev python scripts/gate.py")
        ),
        "needs markdown",
    )
    passed(fixture(SYNC + run_step("uv run --no-sync python scripts/gate.py")))
    refused(fixture(run_step("uv run --no-sync python scripts/gate.py")), "needs markdown")
    refused(
        fixture(
            "      - name: g\n        env:\n          UV_NO_SYNC: '1'\n"
            "        run: uv run python scripts/gate.py\n"
        ),
        "needs markdown",
    )
    # --exact removes what its own flags do not name.
    refused(
        fixture(SYNC + run_step("uv run --locked --no-dev --exact python scripts/gate.py")),
        "needs markdown",
    )
    # --isolated gets only what its flags name.
    refused(
        fixture(SYNC + run_step("uv run --locked --isolated python scripts/gate.py")),
        "needs markdown",
    )
    # --no-project gets exactly what --with names.
    passed(fixture(run_step("uv run --no-project --with markdown==3.11.3 python scripts/gate.py")))
    refused(fixture(run_step("uv run --no-project python scripts/gate.py")), "needs markdown")
    # A script given to uv run directly, and its PEP 723 metadata.
    passed(fixture(run_step("uv run --locked --extra dev scripts/gate.py")))
    inline = '# /// script\n# dependencies = ["markdown==3.11.3"]\n# ///\nimport markdown\n'
    passed(fixture(run_step("uv run --locked scripts/x.py"), scripts={"scripts/x.py": inline}))
    refused(
        fixture(
            SYNC + run_step("uv run --locked scripts/x.py"),
            scripts={"scripts/x.py": "# /// script\n# dependencies = []\n# ///\nimport markdown\n"},
        ),
        "needs markdown",
    )
    # A step in its own locked project is judged against that project's dependencies.
    nested = '[project]\nname = "n"\nversion = "0"\ndependencies = ["markdown==3.11.3"]\n'
    passed(
        fixture(
            run_step("uv run --locked python gate.py") + "        working-directory: sub\n",
            scripts={"sub/pyproject.toml": nested, "sub/gate.py": "import markdown\n"},
        )
    )
    refused(
        fixture(
            run_step("uv run --locked python gate.py") + "        working-directory: sub\n",
            scripts={
                "sub/pyproject.toml": nested.replace("markdown", "other"),
                "sub/gate.py": "import markdown\n",
            },
        ),
        "needs markdown",
    )


def directories() -> None:
    # `cd` in a run block moves the scripts the later commands name.
    refused(fixture(run_step("cd scripts && python3 gate.py --live")), "needs markdown")
    refused(fixture(run_step("cd scripts\npython3 gate.py")), "needs markdown")
    passed(fixture(SYNC + run_step("cd scripts && ../.venv/bin/python gate.py")))
    # A subshell's cd ends with the subshell.
    refused(
        fixture(run_step("(cd docs && true)\npython3 scripts/gate.py")),
        "needs markdown",
    )
    refused(fixture(run_step("pushd scripts\npython3 gate.py\npopd")), "needs markdown")
    refused(fixture(run_step('cd "$GITHUB_WORKSPACE/scripts"\npython3 gate.py')), "needs markdown")
    # Job-level and workflow-level defaults.
    job_dir = "    defaults:\n      run:\n        working-directory: scripts\n"
    refused(fixture(run_step("python3 gate.py"), job_extra=job_dir), "needs markdown")
    wf_dir = "defaults:\n  run:\n    working-directory: scripts\n"
    refused(fixture(run_step("python3 gate.py"), workflow_extra=wf_dir), "needs markdown")
    # The job's default overrides the workflow's.
    refused(
        fixture(
            run_step("python3 scripts/gate.py"),
            job_extra="    defaults:\n      run:\n        working-directory: .\n",
            workflow_extra=wf_dir,
        ),
        "needs markdown",
    )
    # A directory the gate cannot follow, and a path no file backs, are listed, never passed.
    not_judged(
        fixture(run_step('cd "$SOMEWHERE"\npython3 gate.py')),
        "a script path the gate cannot compute",
    )
    not_judged(fixture(run_step("python3 $DIR/gate.py")), "a script path the gate cannot compute")
    not_judged(fixture(run_step("python3 scripts/*.py")), "a script path the gate cannot compute")
    not_judged(fixture(run_step("python3 scripts/made-later.py")), "is not in the checkout")


def wrappers() -> None:
    for command in (
        "timeout 60 python3 scripts/gate.py",
        "timeout -k 5 60 python3 scripts/gate.py",
        "env FOO=1 python3 scripts/gate.py",
        "FOO=1 python3 scripts/gate.py",
        "exec python3 scripts/gate.py",
        "if ! python3 scripts/gate.py; then exit 1; fi",
        "mapfile -t out < <(python3 scripts/gate.py)",
        "out=$(python3 scripts/gate.py)",
        "out=`python3 scripts/gate.py`",
        "bash -c 'python3 scripts/gate.py'",
        "bash -euo pipefail -c 'python3 scripts/gate.py'",
        "sh -c 'cd scripts && python3 gate.py'",
        "python3 scripts/gate.py | tee out.txt",
        "true && python3 scripts/gate.py || exit 1",
        "for f in a b; do python3 scripts/gate.py; done",
        'case "$X" in a) python3 scripts/gate.py ;; *) true ;; esac',
    ):
        refused(fixture(run_step(command)), "needs markdown")
    # Commands that only look Python up run nothing.
    passed(fixture(run_step("command -v python3\nwhich python3\npython3 --version")))
    # A heredoc body is data unless Python reads it.
    passed(fixture(run_step("cat <<'EOF' > out.txt\npython3 scripts/gate.py\nEOF")))
    # A Python run inside a command the gate does not model is listed.
    not_judged(fixture(run_step("ls | xargs python3")), "a Python run inside `xargs`")
    # A run block the shell cannot read is refused, never passed.
    refused(fixture(run_step("python3 'scripts/gate.py")), "cannot be read")


RETRY_SCRIPT = """#!/bin/sh
# Runs "$@" again when a registry throttled it.
attempt=1
while :; do
    { "$@" </dev/null 2>&1; echo "$?" >rc; } | tee log >&2
    [ "$(cat rc)" -eq 0 ] && exit 0
    attempt=$((attempt + 1))
    [ "$attempt" -le 4 ] || exit 1
done
"""


def scripts_that_run_their_arguments() -> None:
    """A step that hands its install to a script of the repository still installs it."""
    retry = {"scripts/retry.sh": RETRY_SCRIPT}
    gate = run_step(".venv/bin/python scripts/gate.py")
    for spelling in (
        'sh "$GITHUB_WORKSPACE/scripts/retry.sh"',
        "bash scripts/retry.sh",
        "./scripts/retry.sh",
        "timeout 600 sh scripts/retry.sh",
        "FETCH_RETRY_ATTEMPTS=2 sh scripts/retry.sh",
    ):
        passed(fixture(run_step(f"{spelling} uv sync --locked --extra dev") + gate, scripts=retry))
        # The wrapped command is read, not waved through: what it leaves out is still missing,
        # and a Python run it starts is judged like any other.
        refused(
            fixture(run_step(f"{spelling} uv sync --locked") + gate, scripts=retry),
            "needs markdown",
        )
        refused(
            fixture(run_step(f"{spelling} python3 scripts/gate.py"), scripts=retry),
            "needs markdown",
        )
    # A script that does something else with its words installs nothing the gate can credit: the
    # list only quoted in a comment, passed to another program, moved first, or a function's own.
    for body in (
        '#!/bin/sh\n# "$@"\nexit 0\n',
        '#!/bin/sh\necho "$@"\n',
        '#!/bin/sh\nshift\n"$@"\n',
        '#!/bin/sh\nrun() {\n  "$@"\n}\nrun true\n',
    ):
        refused(
            fixture(
                run_step("sh scripts/retry.sh uv sync --locked --extra dev") + gate,
                scripts={"scripts/retry.sh": body},
            ),
            "needs markdown",
        )


def inline_code() -> None:
    refused(fixture(run_step("python3 -c 'import markdown'")), "needs markdown")
    refused(fixture(run_step("python3 - <<'PY'\nimport markdown\nPY")), "needs markdown")
    refused(fixture(run_step("python3 <<EOF\nimport markdown\nEOF")), "needs markdown")
    # A heredoc closes only on a line that is its delimiter alone, as in the shell.
    refused(fixture(run_step("python3 - <<'PY'\nimport markdown\n  PY")), "cannot be read")
    refused(
        fixture(run_step("python3 < scripts/x.py"), scripts={"scripts/x.py": "import markdown\n"}),
        "needs markdown",
    )
    shell_python = (
        "      - name: g\n        shell: python\n        run: |\n          import markdown\n"
    )
    refused(fixture(shell_python), "needs markdown")
    refused(fixture(shell_python.replace("shell: python", "shell: python3 {0}")), "needs markdown")
    passed(fixture(shell_python.replace("import markdown", "import json")))
    not_judged(fixture(run_step('python3 -c "$CODE"')), "code the shell computes")


def modules_and_shebangs() -> None:
    refused(fixture(run_step("python3 -m docs.site.build")), "needs markdown")
    passed(fixture(SYNC + run_step("uv run --locked -m docs.site.build")))
    # A module that is no repository file is a package the environment must hold.
    refused(fixture(run_step("python3 -m markdown")), "needs markdown")
    passed(fixture(run_step("python3 -m json.tool x.json")))
    # unittest discovery reads the test files it would load.
    refused(
        fixture(
            run_step("python3 -m unittest discover -s tests -p 'check_*.py'"),
            scripts={"tests/check_a.py": "import markdown\n"},
        ),
        "needs markdown",
    )
    shebang = "#!/usr/bin/env python3\n" + GATE_SCRIPT
    refused(
        fixture(run_step("./scripts/gate.py --live"), scripts={"scripts/gate.py": shebang}),
        "needs markdown",
    )
    not_judged(fixture(run_step("./scripts/gate.py --live")), "has no `#!` line")


def pytest_runs() -> None:
    test_file = {"tests/test_a.py": "def test_x():\n    assert True\n"}
    # pytest itself is required.
    refused(
        fixture(run_step("python3 -m pytest -q tests/test_a.py"), scripts=test_file), "needs pytest"
    )
    refused(fixture(run_step("pytest -q tests/test_a.py"), scripts=test_file), "needs pytest")
    passed(
        fixture(
            run_step("python -m pip install pytest==9.2.0\npython -m pytest tests/test_a.py"),
            scripts=test_file,
        )
    )
    # The test files, a directory's test files, node ids and conftest files are read.
    for target in ("tests/test_b.py", "tests/test_b.py::test_x", "tests", ""):
        refused(
            fixture(
                run_step(f"uv run --locked --only-group dev python -m pytest {target}"),
                scripts={"tests/test_b.py": "import markdown\n"},
            ),
            "needs markdown",
        )
    refused(
        fixture(
            run_step("python -m pip install pytest==9.2.0\npython -m pytest tests/test_a.py"),
            scripts={**test_file, "tests/conftest.py": "import markdown\n"},
        ),
        "needs markdown",
    )
    refused(
        fixture(
            run_step(
                "python -m pip install pytest==9.2.0\npython -m pytest --cov=x tests/test_a.py"
            ),
            scripts=test_file,
        ),
        "needs pytest-cov",
    )


def imports() -> None:
    # An import in a function, behind an ImportError guard that binds a fallback, or for type
    # checking is not asked for; the function import is counted in the summary.
    function_import = fixture(
        run_step("python3 scripts/gate.py"),
        scripts={"docs/site/build.py": "def f():\n    import markdown\n"},
    )
    passed(function_import)
    expect(
        "1 third-party imports or `-m` launches inside functions" in function_import.stdout,
        function_import.stdout,
    )
    for body in (
        "try:\n    import markdown\nexcept ImportError:\n    markdown = None\n",
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import markdown\n",
    ):
        passed(fixture(run_step("python3 scripts/gate.py"), scripts={"docs/site/build.py": body}))
    # A guard whose handler raises or exits makes the import required.
    for body in (
        "import sys\ntry:\n    import markdown\n"
        "except ImportError:\n    sys.exit('markdown is required')\n",
        "try:\n    import markdown\n"
        "except ImportError as exc:\n    raise SystemExit('no markdown') from exc\n",
        "try:\n    import markdown\nexcept (ImportError, OSError):\n    raise\n",
        "try:\n    import markdown\nexcept Exception:\n    raise RuntimeError('x')\n",
    ):
        refused(
            fixture(run_step("python3 scripts/gate.py"), scripts={"docs/site/build.py": body}),
            "needs markdown",
        )
    # A literal importlib import is an import; a computed one is counted.
    refused(
        fixture(
            run_step("python3 scripts/gate.py"),
            scripts={
                "docs/site/build.py": "import importlib\nimportlib.import_module('markdown')\n"
            },
        ),
        "needs markdown",
    )
    computed = fixture(
        run_step("python3 scripts/gate.py"),
        scripts={
            "docs/site/build.py": "import importlib, sys\nimportlib.import_module(sys.argv[1])\n"
        },
    )
    passed(computed)
    expect(
        "computed import names in 1 reached files (docs/site/build.py)" in computed.stdout,
        computed.stdout,
    )
    # A module beside the script is local; one elsewhere in the tree is not on its sys.path.
    passed(
        fixture(
            run_step("python3 scripts/gate.py"),
            scripts={
                "docs/site/build.py": "import helper\n",
                "docs/site/helper.py": "import json\n",
            },
        )
    )
    refused(
        fixture(run_step("python3 scripts/gate.py"), scripts={"vendor/markdown.py": "x = 1\n"}),
        "needs markdown",
    )
    # -I drops the script's directory from sys.path: a sibling module is then not found.
    refused(
        fixture(
            run_step("python3 -I docs/site/build.py"),
            scripts={
                "docs/site/build.py": "import helper\n",
                "docs/site/helper.py": "import json\n",
            },
        ),
        "needs helper",
    )
    # A sys.path insert the gate can compute is followed.
    passed(
        fixture(
            run_step("python3 scripts/gate.py"),
            scripts={
                "docs/site/build.py": (
                    "import sys\nfrom pathlib import Path\n"
                    "sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'lib'))\n"
                    "import helper\n"
                ),
                "lib/helper.py": "import json\n",
            },
        )
    )
    # PYTHONPATH from the step's env.
    passed(
        fixture(
            "      - name: g\n        env:\n          PYTHONPATH: lib\n"
            "        run: python3 docs/site/build.py\n",
            scripts={"docs/site/build.py": "import helper\n", "lib/helper.py": "import json\n"},
        )
    )
    # Launches: os.path.join, and `-m` with sys.executable at module level.
    refused(
        fixture(
            run_step("python3 scripts/gate.py"),
            scripts={
                "scripts/gate.py": "import os, subprocess, sys\n"
                "subprocess.run([sys.executable, os.path.join('docs', 'site', 'build.py')])\n"
            },
        ),
        "needs markdown",
    )
    refused(
        fixture(
            run_step("python3 scripts/gate.py"),
            scripts={
                "scripts/gate.py": "import subprocess, sys\n"
                "subprocess.run([sys.executable, '-m', 'markdown'])\n"
            },
        ),
        "needs markdown",
    )


def files_read() -> None:
    # `.yaml` workflows are read like `.yml` ones.
    refused(fixture(run_step("python3 scripts/gate.py"), workflow_name="x.yaml"), "needs markdown")
    # A composite action is judged inline with the calling job's environment, and on its own.
    action = (
        "name: a\nruns:\n  using: composite\n  steps:\n"
        "    - shell: bash\n"
        '      run: python3 "${{ github.action_path }}/../../../scripts/gate.py"\n'
    )
    refused(
        fixture(
            "      - uses: ./.github/actions/a\n",
            scripts={".github/actions/a/action.yml": action},
        ),
        "needs markdown",
        "action .github/actions/a/action.yml",
    )
    passed(
        fixture(
            run_step("python -m pip install markdown==3.11.3")
            + "      - uses: ./.github/actions/a\n",
            scripts={".github/actions/a/action.yml": action},
        )
    )
    refused(
        fixture(run_step("true"), scripts={".github/actions/a/action.yml": action}),
        "needs markdown",
    )


def the_lock_is_listed() -> None:
    for steps in (
        "      - run: uv sync --extra dev\n" + run_step(".venv/bin/python scripts/gate.py"),
        run_step("python -m pip install markdown") + run_step("python3 scripts/gate.py"),
        run_step("uv run --extra dev python scripts/gate.py"),
    ):
        got = fixture(steps)
        expect(got.returncode == 0, got.stdout + got.stderr)
        expect("LOCK NOT JUDGED:" in got.stdout, got.stdout)
        expect("1 installs resolve without `--locked` or an exact pin" in got.stdout, got.stdout)
    locked = fixture(SYNC + run_step(".venv/bin/python scripts/gate.py"))
    expect("LOCK NOT JUDGED:" not in locked.stdout, locked.stdout)


def nothing_to_read() -> None:
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
        empty = subprocess.run(
            [sys.executable, str(GATE), "--root", d], capture_output=True, text=True, check=False
        )
        expect(empty.returncode == 2, empty.stdout + empty.stderr)


def main() -> int:
    checks = (
        the_repository_passes,
        the_pages_defect_and_its_fix,
        venv_interpreters,
        bare_interpreters,
        step_order,
        uv_run_forms,
        directories,
        wrappers,
        scripts_that_run_their_arguments,
        inline_code,
        modules_and_shebangs,
        pytest_runs,
        imports,
        files_read,
        the_lock_is_listed,
        nothing_to_read,
    )
    failures = []
    for check in checks:
        try:
            check()
        except AssertionError as exc:
            failures.append(f"{check.__name__}: {exc}")
            print(f"FAIL {check.__name__}")
        else:
            print(f"PASS {check.__name__}")
    for failure in failures:
        print(failure)
    if failures:
        return 1
    print("workflow-python-env-gate-test: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
