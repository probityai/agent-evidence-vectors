#!/usr/bin/env python3
"""Tests for scripts/suite-commit-gate.py.

Every case runs against a throwaway pair of repositories built here: an origin
with a default branch, a side branch and a tag on a commit the default branch
does not reach, and a full clone of it. Reachability is a property of refs, so
a fixture that was not a real clone would prove nothing about the one question
the gate asks.

The case that matters most is the dangling commit. It is written into the
clone's object store with ``git commit-tree`` and no ref points at it, which is
exactly the state an old pinned commit is in after a history rewrite: the object
answers ``git cat-file``, the GitHub API still serves it, and ``git clone`` does
not carry it. A gate that asked "does the object exist" would pass it.

That is also why the suite ends by running MUTANTS of the gate: copies with one
guard removed. Each mutant must fail at least one case here. A mutant that
passes every case means the guard it removed is tested by nothing, and the
suite says so rather than reporting green.

Usage: python3 scripts/suite-commit-gate-test.py
Exit 0 when every case holds and every mutant is killed; 1 otherwise.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / "scripts" / "suite-commit-gate.py"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"

ENV = dict(
    os.environ,
    GIT_CONFIG_GLOBAL=os.devnull,
    GIT_CONFIG_NOSYSTEM="1",
    GIT_AUTHOR_NAME="t",
    GIT_AUTHOR_EMAIL="t@example.invalid",
    GIT_COMMITTER_NAME="t",
    GIT_COMMITTER_EMAIL="t@example.invalid",
)


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, env=ENV, check=True
    )
    return done.stdout.strip()


def commit(repo: Path, name: str) -> str:
    (repo / name).write_text(name, encoding="utf-8")
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", f"add {name}")
    return git(repo, "rev-parse", "HEAD")


class World:
    """An origin and a full clone of it, with every kind of commit a case needs."""

    def __init__(self, tmp: Path) -> None:
        origin = tmp / "origin"
        origin.mkdir()
        git(origin, "init", "-q", "-b", "main")
        self.first = commit(origin, "a")
        self.head = commit(origin, "b")
        git(origin, "checkout", "-q", "-b", "side")
        self.side = commit(origin, "s")
        git(origin, "checkout", "-q", "-b", "gone", "main")
        self.tagged = commit(origin, "t")
        git(origin, "tag", "-a", "cited/tagged", "-m", "held", self.tagged)
        git(origin, "checkout", "-q", "main")
        git(origin, "branch", "-q", "-D", "gone")
        self.origin = origin
        self.clone = tmp / "clone"
        subprocess.run(
            ["git", "clone", "-q", str(origin), str(self.clone)], env=ENV, check=True
        )
        tree = git(self.clone, "rev-parse", "HEAD^{tree}")
        self.dangling = git(self.clone, "commit-tree", tree, "-p", self.head, "-m", "orphan")

    def write(self, repo: Path, ledger: list[str], rows: list[dict[str, object]]) -> None:
        (repo / "docs").mkdir(exist_ok=True)
        runs = [{"suiteCommit": c} for c in ledger]
        (repo / "docs" / "INDEPENDENT-RUNS.json").write_text(
            json.dumps({"runs": runs, "attempts": [{"suiteCommit": None}]}), encoding="utf-8"
        )
        (repo / "docs" / "REWRITE-MAP-2026-09-18.json").write_text(
            json.dumps({"commits": rows}), encoding="utf-8"
        )


Setup = Callable[[World, Path], Path | tuple[Path, list[str]]]
# name, how to build the repository under test, expected exit, words the output must carry
Case = tuple[str, Setup, int, str]


Rows = Callable[[World], list[dict[str, object]]]


def ledger(commits: Callable[[World], list[str]], rows: Rows) -> Setup:
    def setup(world: World, _tmp: Path) -> Path:
        world.write(world.clone, commits(world), rows(world))
        return world.clone

    return setup


def index_case(
    rows: Callable[[World], object], as_url: bool = False,
    tags: Callable[[World], dict[str, str]] | None = None,
) -> Setup:
    """A clean ledger and map, plus one INDEX.json whose rows the case chooses."""
    return index_text(lambda w: json.dumps({"records": rows(w)}), as_url, tags)


def index_source(source: str) -> Setup:
    """A clean ledger and map, and an --index argument the case names as given."""

    def setup(world: World, _tmp: Path) -> tuple[Path, list[str]]:
        world.write(world.clone, [world.head], sound_map(world))
        return world.clone, ["--index", source]

    return setup


def index_text(
    text: Callable[[World], str], as_url: bool = False,
    tags: Callable[[World], dict[str, str]] | None = None,
) -> Setup:
    """A clean ledger and map, plus one INDEX.json whose whole text the case chooses."""

    def setup(world: World, tmp: Path) -> tuple[Path, list[str]]:
        world.write(world.clone, [world.head], sound_map(world))
        for name, target in (tags(world) if tags else {}).items():
            git(world.clone, "tag", name, target)
        path = tmp / "INDEX.json"
        path.write_text(text(world), encoding="utf-8")
        return world.clone, ["--index", path.as_uri() if as_url else str(path)]

    return setup


def index_unreadable(world: World, tmp: Path) -> tuple[Path, list[str]]:
    world.write(world.clone, [world.head], sound_map(world))
    return world.clone, ["--index", str(tmp / "absent.json")]


def two_indexes_one_empty(world: World, tmp: Path) -> tuple[Path, list[str]]:
    """The second index yields nothing; the first one's commits must not cover for it."""
    world.write(world.clone, [world.head], sound_map(world))
    full, empty = tmp / "full.json", tmp / "empty.json"
    full.write_text(json.dumps({"records": [{"suiteCommit": world.head}]}), encoding="utf-8")
    empty.write_text(json.dumps({"records": [{"suiteCommit": None}]}), encoding="utf-8")
    return world.clone, ["--index", str(full), "--index", str(empty)]


def truncated_reply(world: World, tmp: Path) -> tuple[Path, list[str]]:
    """A server that promises more bytes than it sends: http.client.IncompleteRead."""
    world.write(world.clone, [world.head], sound_map(world))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve() -> None:
        connection, _ = listener.accept()
        with connection, listener:
            connection.recv(65536)
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n{")

    threading.Thread(target=serve, daemon=True).start()
    return world.clone, ["--index", f"http://127.0.0.1:{listener.getsockname()[1]}/INDEX.json"]


def raw_inputs(runs: str, rows: str) -> Setup:
    """The ledger and the map written as given JSON text."""

    def setup(world: World, _tmp: Path) -> Path:
        world.write(world.clone, [world.head], sound_map(world))
        fill = {"HEAD": world.head}
        for name, text in (("INDEPENDENT-RUNS.json", runs), ("REWRITE-MAP-2026-09-18.json", rows)):
            for key, value in fill.items():
                text = text.replace(key, value)
            (world.clone / "docs" / name).write_text(text, encoding="utf-8")
        return world.clone

    return setup


SOUND_LEDGER = '{"runs": [{"suiteCommit": "HEAD"}], "attempts": []}'
SOUND_MAP = '{"commits": [{"rewritten": "HEAD"}]}'


def shallow(world: World, tmp: Path) -> Path:
    repo = tmp / "shallow"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", f"file://{world.origin}", str(repo)],
        env=ENV, check=True,
    )
    world.write(repo, [world.first], sound_map(world))
    return repo


def no_default_ref(world: World, _tmp: Path) -> Path:
    world.write(world.clone, [world.head], sound_map(world))
    git(world.clone, "update-ref", "-d", "refs/remotes/origin/main")
    return world.clone


def no_ledger(world: World, _tmp: Path) -> Path:
    world.write(world.clone, [world.head], sound_map(world))
    (world.clone / "docs" / "INDEPENDENT-RUNS.json").unlink()
    return world.clone


def tag_row(tag: str, target: Callable[[World], str]) -> Rows:
    return lambda w: [{"rewritten": target(w), "tag": tag}]


def head(world: World) -> list[str]:
    return [world.head]


def sound_map(world: World) -> list[dict[str, object]]:
    return [{"rewritten": world.head}]


OLD = "abcdef0123456789abcdef0123456789abcdef01"



CASES: list[Case] = [
    ("the default branch, a short ID and a cited tag",
     ledger(lambda w: [w.head, w.first[:7]], tag_row("cited/tagged", lambda w: w.tagged)),
     0, "each reachable"),
    ("a commit that exists as an object and that no ref reaches",
     ledger(lambda w: [w.dangling], sound_map), 1, "a fresh clone does not carry it"),
    ("a commit only a side branch reaches",
     ledger(lambda w: [w.side], sound_map), 1, "neither the default branch nor any tag"),
    ("a commit that is not in the clone at all",
     ledger(lambda w: ["59faf842098183ae7b5387ad13e6351c44687279"], sound_map),
     1, "translates it"),
    ("a value that is not a commit ID",
     ledger(lambda w: ["59faf84Z"], sound_map), 1, "is not a commit ID"),
    ("a map row whose tag points at another commit",
     ledger(head, tag_row("cited/tagged", lambda w: w.head)), 1, "points at"),
    ("a map row whose tag does not exist",
     ledger(head, tag_row("cited/absent", lambda w: w.head)), 1, "does not exist"),
    ("an index whose commits the default branch and a cited tag reach",
     index_case(lambda w: [
         {"file": "a.json", "suiteCommit": w.head},
         {"file": "b.json", "suiteCommit": w.tagged, "suiteCommitBeforeRewrite": OLD},
         {"file": "c.json", "suiteCommit": None}],
        tags=lambda w: {"cited/abcdef0": w.tagged}),
     0, "2 suite commit(s) in 1 index"),
    ("an index read from a URL",
     index_case(lambda w: [{"file": "a.json", "suiteCommit": w.head}], as_url=True),
     0, "1 suite commit(s) in 1 index"),
    ("an index row naming a commit no ref reaches",
     index_case(lambda w: [{"file": "a.json", "suiteCommit": w.dangling}]),
     1, "a.json"),
    ("an index row naming a commit only a side branch reaches",
     index_case(lambda w: [{"file": "a.json", "suiteCommit": w.side}]),
     1, "neither the default branch nor any tag"),
    ("an index row whose cited tag points at another commit",
     index_case(lambda w: [{"file": "a.json", "suiteCommit": w.head,
                            "suiteCommitBeforeRewrite": OLD}],
                tags=lambda w: {"cited/abcdef0": w.first}),
     1, "points at"),
    ("an index file that cannot be read", index_unreadable, 2, "cannot be read"),
    ("an index with an empty records list", index_case(lambda w: []), 2, "no commit to check"),
    ("an index with no records member", index_text(lambda w: "{}"), 2, "no records list"),
    ("an index whose top level is a list", index_text(lambda w: "[]"), 2, "not a JSON object"),
    ("an index whose only row cites null",
     index_case(lambda w: [{"file": "a", "suiteCommit": None}]), 2, "no commit to check"),
    ("an index whose rows are not objects",
     index_case(lambda w: [None, 1, "x"]), 2, "records[0] is not an object"),
    ("one bad row beside a good one",
     index_case(lambda w: [{"suiteCommit": w.head}, None]), 2, "records[1] is not an object"),
    ("an index whose commit member was renamed",
     index_case(lambda w: [{"file": "a", "commit": w.head}]), 2, "has no suiteCommit member"),
    ("a renamed member beside a good row",
     index_case(lambda w: [{"suiteCommit": w.head}, {"commit": w.dangling}]),
     2, "records[1] has no suiteCommit member"),
    ("an index whose only row is empty",
     index_case(lambda w: [{}]), 2, "has no suiteCommit member"),
    ("a second index that yields nothing", two_indexes_one_empty, 2, "no commit to check"),
    ("an index that names records twice",
     index_text(lambda w: '{"records": [{"suiteCommit": "' + w.dangling + '"}], "records": []}'),
     2, "names one member twice"),
    ("an index row that names its commit twice",
     index_text(lambda w: '{"records": [{"suiteCommit": "' + w.dangling
                + '", "suiteCommit": "' + w.head + '"}]}'),
     2, "names one member twice"),
    ("an index holding NaN",
     index_text(lambda w: '{"records": [{"suiteCommit": "' + w.head + '", "n": NaN}]}'),
     2, "not a JSON number"),
    ("an index nested past the parser's stack",
     index_text(lambda w: "[" * 200000), 2, "cannot be read"),
    ("an index reply cut short", truncated_reply, 2, "cannot be read: IncompleteRead"),
    ("an index URL of a scheme nothing opens",
     index_source("nope://x"),
     2, "cannot be read"),
    ("an index row naming a pre-rewrite ID whose cited tag does not exist",
     index_case(lambda w: [{"suiteCommit": w.head, "suiteCommitBeforeRewrite": OLD}]),
     1, "tag cited/abcdef0 does not exist"),
    ("an index row whose pre-rewrite ID is not hexadecimal",
     index_case(lambda w: [{"suiteCommit": w.head, "suiteCommitBeforeRewrite": "ZZZ"}]),
     1, "suiteCommitBeforeRewrite 'ZZZ' is not a commit ID"),
    ("an index row whose pre-rewrite ID is empty",
     index_case(lambda w: [{"suiteCommit": w.head, "suiteCommitBeforeRewrite": ""}]),
     1, "is not a commit ID"),
    ("an index row whose pre-rewrite ID is a number",
     index_case(lambda w: [{"suiteCommit": w.head, "suiteCommitBeforeRewrite": 7}]),
     1, "is not a commit ID"),
    ("an index row with a null pre-rewrite ID",
     index_case(lambda w: [{"suiteCommit": w.head, "suiteCommitBeforeRewrite": None}]),
     0, "1 suite commit(s) in 1 index"),
    ("a commit ID with a trailing newline",
     index_case(lambda w: [{"suiteCommit": w.head + "\n"}]), 1, "is not a commit ID"),
    ("an annotated tag object's ID cited as a commit",
     index_case(lambda w: [{"suiteCommit": git(w.clone, "rev-parse", "refs/tags/cited/tagged")}]),
     1, "does not name exactly one commit"),
    ("an annotated tag object's short ID in the run ledger",
     ledger(lambda w: [git(w.clone, "rev-parse", "refs/tags/cited/tagged")[:12]], sound_map),
     1, "does not name exactly one commit"),
    ("an annotated tag object's ID in the rewrite map",
     ledger(head, lambda w: [{"rewritten": git(w.clone, "rev-parse", "refs/tags/cited/tagged")}]),
     1, "does not name exactly one commit"),
    ("a tag named like a short commit ID",
     index_case(lambda w: [{"suiteCommit": "abcdef0"}], tags=lambda w: {"abcdef0": w.head}),
     1, "does not name exactly one commit"),
    ("a run ledger that cites nothing",
     raw_inputs('{"runs": [{"suiteCommit": null}], "attempts": []}', SOUND_MAP),
     2, "yields no commit to check"),
    ("a run ledger without its runs list",
     raw_inputs('{"attempts": [{"suiteCommit": "HEAD"}]}', SOUND_MAP), 2, "has no runs list"),
    ("a run ledger row without the member",
     raw_inputs('{"runs": [{"suiteCommit": "HEAD"}, {"commit": "x"}], "attempts": []}',
                SOUND_MAP),
     2, "runs[1] has no suiteCommit member"),
    ("a run ledger row that is not an object",
     raw_inputs('{"runs": [{"suiteCommit": "HEAD"}], "attempts": [5]}', SOUND_MAP),
     2, "attempts[0] is not an object"),
    ("a run ledger that is not JSON", raw_inputs("{", SOUND_MAP), 2, "cannot be read"),
    ("a rewrite map without its commits list",
     raw_inputs(SOUND_LEDGER, "{}"), 2, "has no commits list"),
    ("a rewrite map with no rows",
     raw_inputs(SOUND_LEDGER, '{"commits": []}'), 2, "yields no commit to check"),
    ("a rewrite map row that is not an object",
     raw_inputs(SOUND_LEDGER, '{"commits": [null]}'), 2, "commits[0] is not an object"),
    ("a fault inside the gate is not a verdict",
     raw_inputs(SOUND_LEDGER, '{"commits": [{"rewritten": "HEAD", "tag": "\\u0000"}]}'),
     2, "did not run: ValueError"),
    ("a shallow clone", shallow, 2, "shallow"),
    ("a clone without the default branch's ref", no_default_ref, 2, "does not resolve"),
    ("a clone without the run ledger", no_ledger, 2, "is missing"),
]

# Each mutant removes one guard. The replaced text must occur exactly once in
# the gate, or the mutant is not the mutant it says it is.
MUTANTS = [
    ("reachability is not checked, only existence",
     "    if not reachable(repo, full):\n", "    if False:\n"),
    ("a shallow clone is walked anyway",
     '    if shallow.stdout.strip() != "false":\n', "    if False:\n"),
    ("an index is read and never checked",
     "        for source in indexes or []:\n", "        for source in []:\n"),
    ("a moved tag is accepted",
     "    if done.stdout.strip() != full:\n", "    if False:\n"),
    ("a source that yields no commit passes",
     "    if not found:\n", "    if False:\n"),
    ("a row without the member is skipped",
     '        if "suiteCommit" not in row:\n', "        if False:\n"),
    ("a row that is not an object is dropped",
     '            raise CannotAnswer(f"{source} {name}[{position}] is not an object")\n',
     "            continue\n"),
    ("a repeated member keeps the last one",
     "    if len(out) != len(pairs):\n", "    if False:\n"),
    ("a peeled tag object is read as a commit",
     "done.returncode == 0 and full.startswith(cited) else None",
     "done.returncode == 0 else None"),
    ("a malformed pre-rewrite ID is skipped",
     '        return f"{where}: suiteCommitBeforeRewrite {old!r} is not a commit ID"\n',
     "        return None\n"),
    ("a missing cited tag is accepted",
     '    return tag_failure(repo, where, f"cited/{old[:7]}", full)\n',
     '    found = tag_failure(repo, where, f"cited/{old[:7]}", full)\n'
     '    return None if found and "does not exist" in found else found\n'),
    ("a fault of the gate is left to the traceback",
     "    except Exception as why:", "    except CannotAnswer as why:"),
    ("a cut reply is left to the fault handler",
     "(OSError, ValueError, http.client.HTTPException) as why:",
     "(OSError, ValueError) as why:"),
    ("any branch counts as holding the commit",
     '"--format=%(refname)", DEFAULT_REF, "refs/tags",', '"--format=%(refname)", "refs/",'),
]


def run_case(gate: Path, case: Case) -> str | None:
    name, setup, want, words = case
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        built = setup(World(tmp), tmp)
        repo, extra = built if isinstance(built, tuple) else (built, [])
        done = subprocess.run(
            [sys.executable, str(gate), "--repo", str(repo), *extra],
            capture_output=True, text=True,
            # One try per request: a planted server answers once, and the handler is what is tested.
            env={**ENV, "FETCH_RETRY_ATTEMPTS": "1"},
        )
    output = done.stdout + done.stderr
    if done.returncode != want:
        return f"{name}: exit {done.returncode}, wanted {want}\n{output}"
    if words not in output:
        return f"{name}: exit {want} as wanted, but the output does not say {words!r}\n{output}"
    return None


def surviving_mutants() -> list[str]:
    source = GATE.read_text(encoding="utf-8")
    survivors = []
    for label, old, new in MUTANTS:
        if source.count(old) != 1:
            survivors.append(f"{label}: the text it replaces occurs {source.count(old)} times")
            continue
        with tempfile.TemporaryDirectory() as raw:
            mutant = Path(raw) / "suite-commit-gate.py"
            mutant.write_text(source.replace(old, new), encoding="utf-8")
            if all(run_case(mutant, case) is None for case in CASES):
                survivors.append(f"{label}: every case still passes")
    return survivors


def unpinned_indexes(workflow: str) -> list[str]:
    """Why the workflow's outside indexes are not pinned: each ``--index`` URL names a
    full commit ID, and there is at least one, so a renamed flag cannot pass."""
    urls = re.findall(r"suite-commit-gate\.py.*?--index\s+(\S+)", workflow)
    if not urls:
        return ["the workflow reads no outside index"]
    pinned = re.compile(r"https://raw\.githubusercontent\.com/[^/]+/[^/]+/[0-9a-f]{40}/\S+")
    return [f"{url} is not read at a commit ID" for url in urls if not pinned.fullmatch(url)]


def pin_failures() -> list[str]:
    at = "python3 scripts/suite-commit-gate.py --index https://raw.githubusercontent.com/o/r/"
    expected = {
        "a branch": (at + "main/reports/INDEX.json", 1),
        "a tag": (at + "v1.0.0/reports/INDEX.json", 1),
        "a short commit ID": (at + "e4d03fe/reports/INDEX.json", 1),
        "no index at all": ("python3 scripts/suite-commit-gate.py", 1),
        "a commit ID": (at + "a" * 40 + "/reports/INDEX.json", 0),
    }
    wrong = [
        f"the pin check misreads {name}"
        for name, (text, count) in expected.items()
        if len(unpinned_indexes(text)) != count
    ]
    return wrong + unpinned_indexes(WORKFLOW.read_text(encoding="utf-8"))


def main() -> int:
    failures = [f for case in CASES for f in [run_case(GATE, case)] if f]
    failures += pin_failures()
    if failures:
        print("\n\n".join(failures), file=sys.stderr)
        return 1
    survivors = surviving_mutants()
    if survivors:
        print("mutants the cases do not kill:\n" + "\n".join(survivors), file=sys.stderr)
        return 1
    print(f"OK: {len(CASES)} cases hold and all {len(MUTANTS)} mutants of the gate are killed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
