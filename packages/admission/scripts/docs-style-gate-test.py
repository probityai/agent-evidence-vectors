#!/usr/bin/env python3
"""Cases for docs-style-gate.py: the co-author trailer rule and the two history modes.

Run as a script: `python3 packages/admission/scripts/docs-style-gate-test.py`. Every case is
called from main(), and a failure decides the exit code (0 all held, 1 a case failed).

The gate refuses an authorship mark in a commit message. GitHub writes a co-author trailer when
it squashes a pull request that has two authors, so a rule that refuses every such trailer
refuses the repository's own merges, while a rule that allows the key lets an assistant sign a
commit. The cases below hold both directions at once, and they hold the two history modes apart:
range mode reads only what a change lands, full mode reads everything.

Every key, name and address is built at run time from fragments, because the gate reads this
file too and the trailer key is itself a mark.
"""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent
TOP = PACKAGE.parent.parent
GATE_PATH = HERE / "docs-style-gate.py"

_spec = importlib.util.spec_from_file_location("docs_style_gate", GATE_PATH)
assert _spec is not None and _spec.loader is not None
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

KEY = bytes.fromhex("436f2d617574686f7265642d6279").decode()
ASSISTANT = "".join(chr(c) for c in (67, 108, 97, 117, 100, 101))
VENDOR = "".join(chr(c) for c in (97, 110, 116, 104, 114, 111, 112, 105, 99))
NOREPLY = ".".join(("users", "noreply", "github", "com"))  # noqa: FLY002
PERSON = f"{KEY}: Alex Example <alex@example.invalid>"
HUMAN_REAL_SHAPE = f"{KEY}: Sam Sample <12345678+samsample@{NOREPLY}>"
DEPENDENCY_BOT = f"{KEY}: dependabot[bot] <49699333+dependabot[bot]@{NOREPLY}>"
WORKFLOW_BOT = f"{KEY}: github-actions[bot] <41898282+github-actions[bot]@{NOREPLY}>"
PIN_BOT = f"{KEY}: probityai-pin-refresh[bot] <359948644+probityai-pin-refresh[bot]@{NOREPLY}>"
SUBJECT = "chore(deps): refresh a pin (#1)"


def message(*trailers: str, body: str = "") -> str:
    parts = [SUBJECT, ""]
    if body:
        parts += [body, ""]
    return "\n".join(parts + list(trailers)) + "\n"


def marks(text: str) -> bool:
    return bool(gate.message_marks(text))


def check(bad: list[str], what: str, held: bool) -> None:
    if held:
        print(f"ok   {what}")
    else:
        bad.append(what)


def a_two_author_squash_passes_and_every_assistant_form_refuses() -> tuple[int, list[str]]:
    """The squash GitHub writes passes; an assistant, in any position of the line, refuses."""
    bad: list[str] = []
    passes = {
        "a person alone": message(PERSON),
        "a person in the shape GitHub writes": message(HUMAN_REAL_SHAPE),
        "the squash of origin/main 15a6da055: a person and three bots": message(
            PERSON, DEPENDENCY_BOT, PIN_BOT, WORKFLOW_BOT
        ),
        "the squash of origin/main ec9ff76cf: the workflow bot": message(WORKFLOW_BOT),
        "the dependency bot": message(DEPENDENCY_BOT),
        "the pin-refresh bot": message(PIN_BOT),
    }
    refuses = {
        "an assistant as co-author": message(f"{KEY}: {ASSISTANT} <noreply@{VENDOR}.com>"),
        "an assistant beside a person": message(PERSON, f"{KEY}: {ASSISTANT} <x@example.invalid>"),
        "an assistant name inside a display name": message(
            f"{KEY}: Alex {ASSISTANT} Example <alex@example.invalid>"
        ),
        "an assistant name inside an address": message(
            f"{KEY}: Alex Example <{ASSISTANT.lower()}@example.invalid>"
        ),
        "a vendor name in an address": message(f"{KEY}: Alex Example <alex@{VENDOR}.com>"),
        "a lookalike bot": message(f"{KEY}: dependab0t[bot] <49699333+dependab0t[bot]@{NOREPLY}>"),
        "the dependency bot with another address": message(
            f"{KEY}: dependabot[bot] <someone@example.invalid>"
        ),
        "the workflow bot with another address": message(
            f"{KEY}: github-actions[bot] <41898282+github-actions[bot]@example.invalid>"
        ),
        "a bot name without the bracket": message(f"{KEY}: dependabot bot <x@example.invalid>"),
        "a mark in the body beside a person trailer": message(
            PERSON, body=f"reviewed by {ASSISTANT} before landing"
        ),
    }
    for what, text in passes.items():
        check(bad, f"passes   {what}", not marks(text))
    for what, text in refuses.items():
        check(bad, f"refuses  {what}", marks(text))
    # The retired assertion said a person co-author refuses. It is replaced by the pair above:
    # a person passes, and the assistant, whatever it is beside, refuses.
    return len(passes) + len(refuses), bad


def a_mark_in_a_co_author_line_is_refused_in_any_case_and_encoding() -> tuple[int, list[str]]:
    """The assistant's name, upper-cased or encoded, in a name or an address, still refuses."""
    bad: list[str] = []
    name = f"{ASSISTANT} Assistant"
    raw = name.encode()
    forms = {
        "upper case": name.upper(),
        "lower case": name.lower(),
        "base64": base64.b64encode(raw).decode(),
        "base64 unpadded": base64.b64encode(raw).decode().rstrip("="),
        "base64 url-safe": base64.urlsafe_b64encode(raw).decode(),
        "hex": raw.hex(),
        "percent-encoding": "".join(f"%{b:02x}" for b in raw),
        "base64 nested twice": base64.b64encode(base64.b64encode(raw)).decode(),
    }
    ran = 0
    for what, form in forms.items():
        spaced = form.replace(" ", "-")
        for where, line in (
            ("display name", f"{KEY}: {form} <alex@example.invalid>"),
            ("address", f"{KEY}: Alex Example <{spaced}@example.invalid>"),
        ):
            ran += 1
            check(bad, f"refuses  {what} in the {where}", marks(message(line)))
    for what, key in (("upper-case key", KEY.upper()), ("lower-case key", KEY.lower())):
        ran += 1
        check(
            bad,
            f"refuses  {what} with an assistant",
            marks(message(f"{key}: {ASSISTANT} <x@example.invalid>")),
        )
    ran += 1
    check(
        bad,
        "passes   a person under the upper-case key",
        not marks(message(f"{KEY.upper()}: Alex Example <alex@example.invalid>")),
    )
    return ran, bad


def a_co_author_trailer_folded_padded_or_without_an_address_is_refused() -> tuple[int, list[str]]:
    """Only a whole line of the exact shape is allowed; any other shape is read as a mark."""
    bad: list[str] = []
    shapes = {
        "folded onto a second line": f"{KEY}: Alex Example\n <alex@example.invalid>",
        "indented": f" {PERSON}",
        "a tab before the key": f"\t{PERSON}",
        "trailing space": f"{PERSON} ",
        "trailing tab": f"{PERSON}\t",
        "trailing carriage return": f"{PERSON}\r",
        "a no-break space after the colon": f"{KEY}: Alex Example <alex@example.invalid>",
        "a no-break space before the address": f"{KEY}: Alex Example <alex@example.invalid>",
        "a NUL in the name": f"{KEY}: Alex\x00Example <alex@example.invalid>",
        "no address": f"{KEY}: Alex Example",
        "an address without angle brackets": f"{KEY}: Alex Example alex@example.invalid",
        "an empty name": f"{KEY}:  <alex@example.invalid>",
        "an empty address": f"{KEY}: Alex Example <>",
        "two addresses": f"{KEY}: Alex Example <a@example.invalid> <b@example.invalid>",
        "text after the address": f"{PERSON} and more",
        "no space after the colon": f"{KEY}:Alex Example <alex@example.invalid>",
        "a trailing separator on the key": f"{KEY} : Alex Example <alex@example.invalid>",
    }
    for what, line in shapes.items():
        check(bad, f"refuses  {what}", marks(message(line)))
    return len(shapes), bad


def a_person_trailer_among_marked_trailers_clears_none_of_them() -> tuple[int, list[str]]:
    """Allowing one line never allows its neighbours, whatever the order."""
    bad: list[str] = []
    assistant = f"{KEY}: {ASSISTANT} <noreply@{VENDOR}.com>"
    folded = f"{KEY}: Alex Example\n <alex@example.invalid>"
    orders = {
        "person then assistant": (PERSON, assistant),
        "assistant then person": (assistant, PERSON),
        "person, assistant, person": (PERSON, assistant, HUMAN_REAL_SHAPE),
        "bots around an assistant": (DEPENDENCY_BOT, assistant, WORKFLOW_BOT),
        "person then a folded trailer": (PERSON, folded),
        "an allowed line cannot join words across a removed line": (
            f"{ASSISTANT[:3]}",
            PERSON,
            f"{ASSISTANT[3:]}",
        ),
    }
    for what, trailers in orders.items():
        text = message(*trailers)
        # The last case holds one word split across a removed line, which is not a mark.
        wanted = "split" not in what and "cannot join" not in what
        check(bad, f"{'refuses ' if wanted else 'passes  '} {what}", marks(text) == wanted)
    return len(orders), bad


def _tree(raw: str) -> Path:
    """A throwaway repository holding the gate, the resolver and the decoder in the real layout."""
    tree = Path(raw) / "tree"
    (tree / "packages" / "admission" / "scripts").mkdir(parents=True)
    (tree / "scripts").mkdir()
    shutil.copy(GATE_PATH, tree / "packages" / "admission" / "scripts" / GATE_PATH.name)
    for name in ("push-scan-range.py", "_decoding.py"):
        shutil.copy(TOP / "scripts" / name, tree / "scripts" / name)
    git(tree, "init", "-q", "-b", "main")
    git(tree, "config", "user.email", "gate-test@invalid")
    git(tree, "config", "user.name", "Gate Test")
    git(tree, "config", "commit.gpgsign", "false")
    return tree


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull},
    )
    return done.stdout.strip()


def commit(repo: Path, name: str, text: str, message_text: str) -> str:
    target = repo / "packages" / "admission" / name
    target.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message_text)
    return git(repo, "rev-parse", "HEAD")


def run_gate(
    tree: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    base = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "PR_BASE": "",
        "PR_BASE_REF": "",
        "PUSH_BEFORE": "",
        "DEFAULT_BRANCH": "main",
    }
    return subprocess.run(
        [sys.executable, str(tree / "packages" / "admission" / "scripts" / GATE_PATH.name), *args],
        cwd=tree / "packages" / "admission",
        env={**base, **(env or {})},
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )


def range_mode_reads_only_the_commits_the_change_lands_and_full_mode_reads_all() -> tuple[
    int, list[str]
]:
    """A mark on an unrelated branch is not read by range mode and is read by full mode."""
    bad: list[str] = []
    marked = f"chore: sign\n\n{KEY}: {ASSISTANT} <noreply@{VENDOR}.com>\n"
    with tempfile.TemporaryDirectory() as raw:
        tree = _tree(raw)
        base = commit(tree, "a.txt", "base\n", "chore: add a base commit")
        git(tree, "checkout", "-q", "-b", "other-entry")
        commit(tree, "b.txt", "other\n", marked)
        git(tree, "checkout", "-q", "main")
        commit(tree, "c.txt", "change\n", "chore: add a change")
        env = {"PUSH_BEFORE": base}
        ranged = run_gate(tree, "--history", env=env)
        full = run_gate(tree, "--history", "--full", env=env)
        check(
            bad,
            f"range mode passes with a mark on another branch (exit {ranged.returncode})",
            ranged.returncode == 0,
        )
        check(
            bad,
            f"full mode reads every ref and refuses it (exit {full.returncode})",
            full.returncode == 1,
        )
        commit(tree, "d.txt", "again\n", marked)
        landed = run_gate(tree, "--history", env=env)
        check(
            bad,
            f"range mode refuses a mark in a commit the change lands (exit {landed.returncode})",
            landed.returncode == 1,
        )
        check(
            bad,
            "range mode names the number of commits it read",
            re.search(r"\b\d+ commit", ranged.stdout + landed.stdout) is not None,
        )
    return 4, bad


def a_range_that_cannot_be_read_exits_two_never_zero() -> tuple[int, list[str]]:
    """A resolver that is missing, or git that cannot run, is exit 2: never a clean pass."""
    bad: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        tree = _tree(raw)
        base = commit(tree, "a.txt", "base\n", "chore: add a base commit")
        commit(tree, "b.txt", "change\n", "chore: add a change")
        (tree / "scripts" / "push-scan-range.py").unlink()
        missing = run_gate(tree, "--history", env={"PUSH_BEFORE": base})
        check(bad, f"the resolver is missing (exit {missing.returncode})", missing.returncode == 2)
        shutil.copy(TOP / "scripts" / "push-scan-range.py", tree / "scripts" / "push-scan-range.py")
        nogit = Path(raw) / "no-git"
        nogit.mkdir()
        absent = run_gate(tree, "--history", env={"PUSH_BEFORE": base, "PATH": str(nogit)})
        check(bad, f"git is absent (exit {absent.returncode})", absent.returncode == 2)
        decoder = tree / "scripts" / "_decoding.py"
        decoder.unlink()
        gone = run_gate(tree, "--history", env={"PUSH_BEFORE": base})
        check(bad, f"the decoder is missing (exit {gone.returncode})", gone.returncode == 2)
    return 3, bad


def commit_verbatim(repo: Path, name: str, message_text: str) -> None:
    """Commit with the message stored byte for byte, as `--cleanup=verbatim -F` keeps it."""
    (repo / "packages" / "admission" / name).write_text("change\n", encoding="utf-8")
    (repo / ".message").write_bytes(message_text.encode("utf-8"))
    git(repo, "add", "packages")
    git(repo, "commit", "-q", "--cleanup=verbatim", "-F", ".message")


def a_message_holding_the_record_separators_cannot_hide_a_mark() -> tuple[int, list[str]]:
    """A message holding the bytes a reader of git log cuts on is read in full, in both modes."""
    bad: list[str] = []
    ran = 0
    mark = f"{KEY}: {ASSISTANT} <noreply@{VENDOR}.com>"
    forged = "0" * 40
    bodies = {
        "a record separator before the mark": f"chore: one\n\nx\x1e{mark}\n",
        "a field separator before the mark": f"chore: one\n\nx\x1f{mark}\n",
        "a forged record of four fields": f"s\x1fa\x1fb\x1e{mark}\x1fq\n",
        "a forged record that opens with a full commit id":
            f"chore: one\n\nx\x1e{forged}\x1f{mark}\x1fa b\x1fc d\x1e\n",
        "the bytes the identity scanner once cut on": f"chore: one\n\nx\x01y\x02{mark}\n",
    }
    for what, body in bodies.items():
        with tempfile.TemporaryDirectory() as raw:
            tree = _tree(raw)
            base = commit(tree, "a.txt", "base\n", "chore: add a base commit")
            commit_verbatim(tree, "b.txt", body)
            for mode in ((), ("--full",)):
                ran += 1
                done = run_gate(tree, "--history", *mode, env={"PUSH_BEFORE": base})
                check(bad, f"{what}, {'full' if mode else 'range'} mode refuses "
                           f"(exit {done.returncode})", done.returncode == 1)
    return ran, bad


def the_weekly_workflow_runs_the_full_mark_check() -> tuple[int, list[str]]:
    """The schedule runs the full reading; the hygiene job of a change runs range mode only."""
    bad: list[str] = []
    workflows = TOP / ".github" / "workflows"
    weekly = (workflows / "package-admission-history.yml").read_text(encoding="utf-8")
    hygiene = (workflows / "package-admission.yml").read_text(encoding="utf-8")
    call = re.compile(r"docs-style-gate\.py\s+--history(?P<rest>[^\n]*)")
    check(
        bad,
        "the weekly workflow runs --history --full",
        any("--full" in m.group("rest") for m in call.finditer(weekly)),
    )
    ranged = [m.group("rest") for m in call.finditer(hygiene)]
    check(
        bad,
        "the hygiene job runs --history and never --full",
        bool(ranged) and not any("--full" in rest for rest in ranged),
    )
    check(
        bad,
        "the weekly workflow still runs the identity audit of the root",
        "history-identity-audit.py" in weekly,
    )
    return 3, bad


def _selftest_exit(module) -> int:
    """The exit status of `module`'s self-test, with what it prints set aside."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            return int(module.selftest())
        except SystemExit as exc:
            return int(exc.code or 0)


def a_changed_salt_or_digest_turns_the_self_test_red() -> tuple[int, list[str]]:
    """The gate's tables match nothing under another salt, so the self-test must see one."""
    bad: list[str] = []
    salt = gate.PRIVATE_SALT
    other = ("1" if salt[0] == "0" else "0") + salt[1:]
    check(bad, "the committed tables pass the self-test", _selftest_exit(gate) == 0)
    for what, name, value in (
        ("one salt digit changed", "PRIVATE_SALT", other),
        ("the salt emptied", "PRIVATE_SALT", ""),
        ("one private digest removed", "PRIVATE_DIGESTS",
         frozenset(sorted(gate.PRIVATE_DIGESTS)[1:])),
        ("one mark digest removed", "MARK_DIGESTS", frozenset(sorted(gate.MARK_DIGESTS)[1:])),
    ):
        with mock.patch.object(gate, name, value):
            check(bad, f"{what} (self-test answers 2)", _selftest_exit(gate) == 2)
    # A control that does not rest on the gate's own pin: entries of one word are the same
    # digests the package's word table holds, and that table states its salt.
    table = (PACKAGE / ".githooks" / "commit-msg.forbidden-words").read_text(encoding="utf-8")
    check(bad, "the salt is the one the word table states", f"# salt: {salt}\n" in table)
    shared = gate.PRIVATE_DIGESTS & set(re.findall(r"(?m)^([0-9a-f]{64})\t", table))
    check(bad, "the two tables hold digests in common", len(shared) >= 2)
    return 7, bad


CASES: tuple[Callable[[], tuple[int, list[str]]], ...] = (
    a_two_author_squash_passes_and_every_assistant_form_refuses,
    a_mark_in_a_co_author_line_is_refused_in_any_case_and_encoding,
    a_co_author_trailer_folded_padded_or_without_an_address_is_refused,
    a_person_trailer_among_marked_trailers_clears_none_of_them,
    range_mode_reads_only_the_commits_the_change_lands_and_full_mode_reads_all,
    a_range_that_cannot_be_read_exits_two_never_zero,
    a_message_holding_the_record_separators_cannot_hide_a_mark,
    the_weekly_workflow_runs_the_full_mark_check,
    a_changed_salt_or_digest_turns_the_self_test_red,
)


def main() -> int:
    total = 0
    failures: list[str] = []
    for case in CASES:
        ran, bad = case()
        total += ran
        failures += [f"{case.__name__}: {line}" for line in bad]
    for line in failures:
        print(f"FAIL {line}", file=sys.stderr)
    print(f"{total - len(failures)}/{total} cases held")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
