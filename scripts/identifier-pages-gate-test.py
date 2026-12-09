#!/usr/bin/env python3
"""The identifier gate passes on this tree and refuses an identifier with no page.

The refusal is proved on a copy of the tree: a URI is removed from the
registry, a schema identifier is planted with no schema behind it, and a new
URI is planted only inside a base64 payload, where a text search cannot see
it, also in a document nested too deep to parse. Each must fail, and the tree
as committed must pass. Set IDENTIFIER_GATE_ALSO to a checkout of the public
probity repository, which the gate scans with this one.

    python3 scripts/identifier-pages-gate-test.py
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, assert_type

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
from agent_evidence_vectors.identifiers import canonical_identifier  # noqa: E402

GATE = ROOT / "scripts" / "identifier-pages-gate.py"
HOST = "https://probityai.github.io/agent-evidence-vectors"
#: Nesting a vector may legitimately carry. 3000 levels parses but outruns a recursive walk of the
#: parsed value; 20000 is past what the interpreter parses at all. The public repository holds a
#: depth-bomb card of the second kind, which crashed the gate with an unhandled RecursionError.
DEEP_DEPTHS = ((3000, "only-in-a-3000-deep-payload"), (20000, "only-in-a-20000-deep-payload"))


def gate(root: Path, *extra: str) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(root / "scripts" / "identifier-pages-gate.py"), *extra],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout + proc.stderr


def _link_or_copy(src: str, dst: str) -> str:
    """Hard-link a file into the copy so the tree costs no disk; copy when linking is refused."""
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)
    return dst


def rewrite(path: Path, text: str) -> None:
    """Replace a file in the copy without writing through a hard link to the real tree."""
    path.unlink()
    path.write_text(text, encoding="utf-8")


def stage(work: Path) -> Path:
    copy = work / "repo"
    # The copy gets a git repository of its own. Copying .git would copy a
    # linked worktree's pointer file, and `git add` in the copy would then write
    # into the index of the checkout under test. Files are hard-linked, not
    # copied: a runner holds the whole tree three times over otherwise.
    shutil.copytree(
        ROOT,
        copy,
        ignore=shutil.ignore_patterns(".git", ".venv", "node_modules", "_site", "probity-public"),
        copy_function=_link_or_copy,
    )
    subprocess.run(["git", "init", "-q", str(copy)], check=True, capture_output=True)
    return copy


def commit_all(repo: Path) -> None:
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)


def helper_keeps_types() -> str | None:
    """The helper's result has the type of its argument, which both type checkers read here.

    A string stays a string and an untyped record member stays untyped, so a caller can look the
    answer up in a table keyed by string. A signature that said ``object`` made the gate refuse
    the restart-records reader, which holds its predicate type as an untyped JSON value.
    """
    spelled = f"{HOST}/predicate/v1/observed-effect"
    member: Any = json.loads(json.dumps(spelled))
    assert_type(canonical_identifier(spelled), str)
    assert_type(canonical_identifier(member), Any)
    assert_type(canonical_identifier(None), None)
    table: dict[str, int] = {spelled: 1}
    if table.get(canonical_identifier(member)) != 1 or canonical_identifier(None) is not None:
        return "the helper did not return an identifier unchanged, or a non-string as it was"
    return None


def transient_answers_are_asked_again() -> str | None:
    """One busy answer does not fail the live check; an answer that stays wrong still does.

    Each transient status is a case of its own, so dropping one from the set fails here, and the
    waits are compared with the written schedule, so a retry that stops waiting fails too.
    """
    spec = importlib.util.spec_from_file_location("identifier_pages_gate", GATE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    stalled = "the request did not complete (timed out)"
    cases: tuple[tuple[list[int | str], int | str, list[float]], ...] = (
        ([503, 200], 200, [2.0]),
        ([500, 200], 200, [2.0]),
        ([502, 200], 200, [2.0]),
        ([504, 200], 200, [2.0]),
        ([stalled, 429, 200], 200, [2.0, 5.0]),
        ([500, 502, 504, 200], 200, [2.0, 5.0, 10.0]),
        ([503, 503, 503, 503, 200], 503, [2.0, 5.0, 10.0]),
        ([stalled] * 5, stalled, [2.0, 5.0, 10.0]),
        ([502, 404, 200], 404, [2.0]),
        ([404, 200], 404, []),
        ([200, 503], 200, []),
    )
    for answers, want, delays in cases:
        got, used, waited = replay(module.settled_status, answers)
        if (got, used, waited) != (want, len(delays) + 1, delays):
            return f"answers {answers} gave {got!r} after {used} request(s) and waits {waited}"
    return None


def replay(settled: Any, answers: list[int | str]) -> tuple[int | str, int, list[float]]:
    """The settled answer for a host that gives ``answers`` in turn, the requests and the waits."""
    left = list(answers)
    waited: list[float] = []
    got: int | str = settled(HOST, lambda _url: left.pop(0), waited.append)
    return got, len(answers) - len(left), waited


def in_process_checks() -> list[str]:
    """The checks that read the gate and its helper directly, without a copy of the tree."""
    checks = (
        (transient_answers_are_asked_again,
         "PASS control: a transient answer is asked again and a lasting one still fails"),
        (helper_keeps_types, "PASS the helper keeps the type of what it is given"),
    )
    failures = []
    for check, passed in checks:
        failure = check()
        if failure:
            failures.append(failure)
        else:
            print(passed)
    return failures


#: Built from parts: a whole identifier in this file would be one the tracked tree names, and the
#: gate would refuse the tree for naming it.
NEW_URI = f"{HOST.rsplit('/', 1)[0]}/agent-evidence/predicate/v1/listed-before-its-pull-request"
LISTING = Path("spec") / "identifiers-served-elsewhere.txt"


def listed_before_naming(line: str, *, today: str, named: bool) -> tuple[int, str]:
    """The gate's verdict on a copy of the tree where the listing holds ``line`` and a file names
    the identifier only when ``named``: the order in which two pull requests that need each other
    land, either first."""
    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        listing = repo / LISTING
        rewrite(listing, listing.read_text(encoding="utf-8").rstrip("\n") + "\n" + line + "\n")
        if named:
            (repo / "docs" / "planted-sibling-text.md").write_text(
                f"The sibling names {NEW_URI}.\n", encoding="utf-8"
            )
        commit_all(repo)
        also = os.environ.get("IDENTIFIER_GATE_ALSO")
        sibling = ("--also", str(ROOT / also)) if also else ()
        return gate(repo, "--today", today, *sibling)


def order_independence_checks() -> list[str]:
    """A listing may land before the sibling pull request that names it, for a stated time."""
    pending = f"{NEW_URI}  # pending until 2026-12-31: a sibling pull request"
    cases = (
        ("a listing before the sibling pull request, with no pending date, is stale",
         NEW_URI, "2026-12-01", False, 1, "is listed but no tracked file names it"),
        ("a pending listing before the sibling pull request passes until its date",
         pending, "2026-12-01", False, 0, "OK: every identifier resolves"),
        ("a pending listing passes on the day it names",
         pending, "2026-12-31", False, 0, "OK: every identifier resolves"),
        ("a pending listing past its date is refused",
         pending, "2027-01-01", False, 1, "was listed as pending until 2026-12-31"),
        ("a listing the sibling pull request has since named passes, pending or not",
         pending, "2027-01-01", True, 0, "OK: every identifier resolves"),
        ("the sibling pull request first, then the listing, passes",
         NEW_URI, "2027-01-01", True, 0, "OK: every identifier resolves"),
    )
    failures = []
    for what, line, today, named, want_code, want_text in cases:
        code, out = listed_before_naming(line, today=today, named=named)
        if code != want_code or want_text not in out:
            failures.append(f"{what}: exit {code}, wanted {want_code} and {want_text!r}:\n{out}")
        else:
            print(f"PASS control: {what}")
    return failures


def main() -> int:
    failures = []
    also = os.environ.get("IDENTIFIER_GATE_ALSO")
    extra = ("--also", str(ROOT / also)) if also else ()
    code, out = gate(ROOT, *extra)
    if code != 0:
        failures.append(f"the committed tree fails the gate:\n{out}")
    else:
        print("PASS the committed tree resolves every identifier it names")

    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        registry = repo / "spec" / "predicates" / "REGISTRY.md"
        text = registry.read_text(encoding="utf-8")
        start = text.index("### `predicate/v1/self-reported-record`")
        end = text.index("## Registered here")
        rewrite(registry, text[:start] + text[end:])
        commit_all(repo)
        code, out = gate(repo)
        if code != 1 or "predicate/v1/self-reported-record is named in" not in out:
            failures.append(
                f"an unregistered, referenced URI was not refused (exit {code}):\n{out}"
            )
        else:
            print("PASS control: a referenced URI missing from the registry is refused")

    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        planted = f'{{"predicateType":"{HOST}/predicate/v9/only-in-a-payload"}}'
        envelope = {"payload": base64.b64encode(planted.encode()).decode(), "signatures": []}
        (repo / "docs" / "planted-envelope.json").write_text(json.dumps(envelope), encoding="utf-8")
        commit_all(repo)
        code, out = gate(repo)
        if code != 1 or "predicate/v9/only-in-a-payload" not in out:
            failures.append(f"a URI inside a base64 payload was not found (exit {code}):\n{out}")
        else:
            print("PASS control: a URI only inside a signed payload is found and refused")

    for depth, name in DEEP_DEPTHS:
        with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
            repo = stage(Path(tmp))
            planted = f'{{"predicateType":"{HOST}/predicate/v9/{name}"}}'
            inner = json.dumps({"payload": base64.b64encode(planted.encode()).decode()})
            deep = '{"a":' * depth + inner + "}" * depth
            (repo / "docs" / "planted-deep.json").write_text(deep, encoding="utf-8")
            commit_all(repo)
            code, out = gate(repo)
            if code != 1 or f"predicate/v9/{name}" not in out or "Traceback" in out:
                failures.append(
                    f"a URI in a payload {depth} levels deep was not found and refused "
                    f"cleanly (exit {code}):\n{out}"
                )
            else:
                print(f"PASS control: a payload {depth} levels deep is found and refused")

    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        (repo / "docs" / "planted-schema.md").write_text(
            f"A record names {HOST}/schema/ghost-schema/v1 and no schema backs it.\n",
            encoding="utf-8",
        )
        commit_all(repo)
        code, out = gate(repo)
        if code != 1 or "schema/ghost-schema/v1" not in out:
            failures.append(
                f"a schema identifier with no schema was not refused (exit {code}):\n{out}"
            )
        else:
            print("PASS control: a schema identifier no schema backs is refused")

    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        new_host = "https://probityai.org/agent-evidence-vectors"
        planted = (f"{new_host}/predicate/v9/only-under-the-new-host\n"
                   f"{new_host}/predicate/v1/observed-effect\n"
                   "http://probityai.org/agent-evidence-vectors/predicate/v9/not-a-recognised-spelling\n")
        (repo / "docs" / "planted-new-host.txt").write_text(planted, encoding="utf-8")
        commit_all(repo)
        code, out = gate(repo)
        if (code != 1 or "predicate/v9/only-under-the-new-host" not in out
                or "not-a-recognised-spelling" in out or "observed-effect is named" in out):
            failures.append(f"the new host was not read as ours (exit {code}):\n{out}")
        else:
            print("PASS control: a URI under the new host is checked like one under the old host")

    failures.extend(order_independence_checks())
    failures.extend(in_process_checks())

    for failure in failures:
        print(f"FAIL {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
