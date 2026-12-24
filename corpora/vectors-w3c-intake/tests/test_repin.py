"""The swap-and-re-pin step of scripts/gen-intake-records.py moves only the swapped file's pins.

2026Oct/0091 asks for every pin that covers the swapped artifact to move to the new bytes, so
that what the checker then reports is about the artifact and not about a pin left behind. Each
test builds a small corpus in a git repository under tmp_path, swaps one file in the generator's
own scratch copy, runs its re-pin step and reads the copy back:

- a pin is moved by the file it names, never by its bytes alone: of two files with the same
  bytes, only the swapped one's pin moves, and a pin that names neither of two twins is refused
  rather than guessed;
- a pin written inside another pinned file is followed: that file's own pins move with it;
- a byte-count pin written beside a moved digest moves with it;
- a member that carries the file's digest as data is no pin over it, and neither is a line the
  checker prints only because such a digest was rewritten;
- a tree is followed: a run directory's per-file digests move only for the file in that run, and
  a listing digest over a directory (sha256-listing-v1) moves when a file under it changes.

The last tests read what a changed result is traced to (2026Oct/0126): the checks whose own line
moved, and the findings the swapped run adds about the corpus as a whole, a checker that stops
before its first check among them. A change that is none of these stops the generator.

Run: uv run --locked --extra dev --extra generators pytest \\
  corpora/vectors-w3c-intake/tests/test_repin.py -q
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[3]
CORPUS = "vectors-t"
BASE = f"corpora/{CORPUS}"

#: The corpus digest routine of the fixture corpus: SHA-256 over the sorted listing of every
#: file but the manifest, the same shape as the published corpora's routines.
ROUTINE = """
import hashlib, os

def corpus_digest(manifest, root):
    lines = []
    for here, _, names in os.walk(root):
        for name in names:
            path = os.path.join(here, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if rel in ("MANIFEST.json", "gen_vectors.py"):
                continue
            with open(path, "rb") as f:
                lines.append(hashlib.sha256(f.read()).hexdigest() + "  " + rel + "\\n")
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest()
"""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def listing(files: dict[str, bytes]) -> str:
    """sha256-listing-v1 over files keyed by their path inside the listed directory."""
    return sha("".join(f"{sha(body)}  {name}\n" for name, body in sorted(files.items())).encode())


def dump(value: Any) -> bytes:
    return (json.dumps(value, indent=2) + "\n").encode()


def generator(root: Path) -> ModuleType:
    path = REPO / "scripts" / "gen-intake-records.py"
    spec = importlib.util.spec_from_file_location("gen_intake_records_repin", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.__dict__["REPO"] = root
    return module


def corpus(root: Path, files: dict[str, bytes], manifest: dict[str, Any]) -> ModuleType:
    """Write the fixture corpus, track every file, and load the generator over it."""
    (root / "corpora").mkdir(parents=True)
    (root / "corpora" / "REGISTRY.toml").write_text(
        f'[[corpus]]\nid = "{CORPUS}"\npath = "{BASE}"\n'
    )
    (root / "release" / "intake").mkdir(parents=True)
    every = dict(files)
    every.setdefault("gen_vectors.py", ROUTINE.encode())
    for rel, body in every.items():
        target = root / BASE / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
    module = generator(root)
    manifest = dict(manifest)
    manifest["corpusDigest"] = "0" * 64
    (root / BASE / "MANIFEST.json").write_bytes(dump(manifest))
    manifest["corpusDigest"] = module.corpus_digest_of(CORPUS, root, manifest)
    (root / BASE / "MANIFEST.json").write_bytes(dump(manifest))
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    return module


class Swap:
    """One swap in the generator's scratch copy, its re-pin, and the copy's bytes read back."""

    def __init__(self, module: ModuleType, rel: str) -> None:
        self.module = module
        self.rel = f"{BASE}/{rel}"
        self.farm = module.Farm(CORPUS, {})
        self.old = module.read(self.rel)
        self.new = module.swapped_bytes(self.rel)
        self.farm.write(self.rel, self.new)
        try:
            self.changed, self.digest_state = module.repin(self.farm, self.rel, self.old, self.new)
        except BaseException:
            self.farm.close()
            raise

    def body(self, rel: str) -> bytes:
        found: bytes = (self.farm.root / BASE / rel).read_bytes()
        return found

    def json(self, rel: str) -> Any:
        return json.loads(self.body(rel))

    def manifest(self) -> Any:
        return self.json("MANIFEST.json")


@pytest.fixture
def swaps() -> Iterator[list[Swap]]:
    made: list[Swap] = []
    yield made
    for swap in made:
        swap.farm.close()


def swap(made: list[Swap], module: ModuleType, rel: str) -> Swap:
    done = Swap(module, rel)
    made.append(done)
    return done


# --------------------------------------------------------------------------
# Twin bytes: a pin moves by the file it names.
# --------------------------------------------------------------------------

LICENCE = b"Licensed under the Apache License, Version 2.0.\n"


def twins(root: Path) -> ModuleType:
    return corpus(
        root,
        {
            "spec-vendored/LICENSE-aaaa": LICENCE,
            "spec-vendored/LICENSE-bbbb": LICENCE,
        },
        {
            "licenseVendored": "spec-vendored/LICENSE-aaaa",
            "licenseDigest": sha(LICENCE),
        },
    )


def test_a_twin_swap_leaves_the_pin_of_the_other_twin(tmp_path: Path, swaps: list[Swap]) -> None:
    """LICENSE-bbbb has LICENSE-aaaa's bytes; the manifest pins aaaa, so bbbb's swap moves none."""
    done = swap(swaps, twins(tmp_path), "spec-vendored/LICENSE-bbbb")
    assert done.manifest()["licenseDigest"] == sha(LICENCE), (
        "the pin of the unswapped twin LICENSE-aaaa was moved to the swapped bytes of LICENSE-bbbb"
    )
    assert sha(done.body("spec-vendored/LICENSE-aaaa")) == done.manifest()["licenseDigest"]


def test_the_named_twin_swap_moves_its_pin(tmp_path: Path, swaps: list[Swap]) -> None:
    done = swap(swaps, twins(tmp_path), "spec-vendored/LICENSE-aaaa")
    assert done.manifest()["licenseDigest"] == sha(done.new)


def test_a_pin_that_names_neither_twin_is_refused(tmp_path: Path, swaps: list[Swap]) -> None:
    """Two twins, one digest that names no file: moving it would be a guess, so the swap stops."""
    module = corpus(
        tmp_path,
        {"a/LICENSE": LICENCE, "b/LICENSE": LICENCE},
        {"licence": {"sha256": sha(LICENCE)}},
    )
    with pytest.raises(SystemExit, match="names none of them apart"):
        swap(swaps, module, "a/LICENSE")


# --------------------------------------------------------------------------
# A pin inside a pinned file: followed.
# --------------------------------------------------------------------------

REPORT = b'{"checks": 3}\n'


def nested(root: Path) -> ModuleType:
    run = dump({"report": {"file": "report.json", "sha256": sha(REPORT)}})
    return corpus(
        root,
        {"observed/report.json": REPORT, "observed/RUN.json": run},
        {
            "runs": [
                {
                    "report": {"path": "observed/report.json", "sha256": sha(REPORT)},
                    "run": {"path": "observed/RUN.json", "sha256": sha(run)},
                }
            ],
        },
    )


def test_a_pin_inside_a_pinned_file_is_followed(tmp_path: Path, swaps: list[Swap]) -> None:
    done = swap(swaps, nested(tmp_path), "observed/report.json")
    entry = done.manifest()["runs"][0]
    assert done.json("observed/RUN.json")["report"]["sha256"] == sha(done.new)
    assert entry["report"]["sha256"] == sha(done.new)
    assert entry["run"]["sha256"] == sha(done.body("observed/RUN.json")), (
        "RUN.json changed when its pin over report.json moved, and its own pin stayed"
    )
    assert f"{BASE}/observed/RUN.json" in done.changed


# --------------------------------------------------------------------------
# Byte-count pins: moved beside the digest.
# --------------------------------------------------------------------------

SAMPLE = b"# Sample output\n\nTwo records follow.\n"


def sized(root: Path) -> ModuleType:
    files = {"SAMPLE-OUTPUT.md": {"sha256": sha(SAMPLE), "length": len(SAMPLE)}}
    source = dump({"files": files})
    return corpus(
        root,
        {"source/SAMPLE-OUTPUT.md": SAMPLE, "source/SOURCE.json": source},
        {
            "source": {"files": files},
            "sourceRecord": {
                "path": "source/SOURCE.json",
                "sha256": sha(source),
                "length": len(source),
            },
        },
    )


def test_a_byte_count_pin_moves_with_its_digest(tmp_path: Path, swaps: list[Swap]) -> None:
    done = swap(swaps, sized(tmp_path), "source/SAMPLE-OUTPUT.md")
    pinned = done.manifest()["source"]["files"]["SAMPLE-OUTPUT.md"]
    vendored = done.json("source/SOURCE.json")["files"]["SAMPLE-OUTPUT.md"]
    assert pinned == {"sha256": sha(done.new), "length": len(done.new)}
    assert vendored == {"sha256": sha(done.new), "length": len(done.new)}
    record = done.manifest()["sourceRecord"]
    source = done.body("source/SOURCE.json")
    assert record == {"path": "source/SOURCE.json", "sha256": sha(source), "length": len(source)}


def test_a_byte_count_in_a_table_row_moves_with_its_digest(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    """A provenance table row, file, bytes and sha256, is a size pin and a digest pin."""
    other = b"x" * len(SAMPLE)
    provenance = (
        "| file | bytes | sha256 |\n|---|---|---|\n"
        f"| `sample.md` | {len(SAMPLE)} | `{sha(SAMPLE)}` |\n"
        f"| `other.md` | {len(other)} | `{sha(other)}` |\n"
    ).encode()
    module = corpus(
        tmp_path,
        {"ext/sample.md": SAMPLE, "ext/other.md": other, "ext/PROVENANCE.md": provenance},
        {},
    )
    done = swap(swaps, module, "ext/sample.md")
    rows = done.body("ext/PROVENANCE.md").decode().splitlines()
    assert rows[2] == f"| `sample.md` | {len(done.new)} | `{sha(done.new)}` |"
    assert rows[3] == f"| `other.md` | {len(other)} | `{sha(other)}` |"


def test_a_count_that_is_not_the_old_length_is_left(tmp_path: Path, swaps: list[Swap]) -> None:
    """Only the count equal to the old byte length is a size pin; another number stays."""
    module = corpus(
        tmp_path,
        {"data/a.bin": SAMPLE},
        {
            "file": {
                "path": "data/a.bin",
                "sha256": sha(SAMPLE),
                "length": len(SAMPLE),
                "size": 2,
            },
        },
    )
    done = swap(swaps, module, "data/a.bin")
    assert done.manifest()["file"] == {
        "path": "data/a.bin",
        "sha256": sha(done.new),
        "length": len(done.new),
        "size": 2,
    }


# --------------------------------------------------------------------------
# Trees: a run's per-file digests, and a listing digest over a directory.
# --------------------------------------------------------------------------

ACTION = b'{"action": "refund", "amount": 12}\n'


def runs(root: Path) -> ModuleType:
    state = dump({"consumed": {sha(ACTION): "op-1"}})
    r1 = {"cases/j01/inputs/aps-action.json": ACTION}
    r2 = {
        "cases/j01/inputs/aps-action.json": ACTION,
        "cases/n3/inputs/aps-action.json": ACTION,
        "admission/state.json": state,
    }
    files = {"input-aps/cases/s-one/case/inputs/aps-action.json": ACTION}
    files.update({f"source/r1/{k}": v for k, v in r1.items()})
    files.update({f"source/r2/{k}": v for k, v in r2.items()})
    return corpus(
        root,
        files,
        {
            "runs": {
                "r1": {"path": "source/r1", "files": {k: sha(v) for k, v in r1.items()}},
                "r2": {"path": "source/r2", "files": {k: sha(v) for k, v in r2.items()}},
            },
        },
    )


def test_a_file_outside_the_runs_leaves_their_trees(tmp_path: Path, swaps: list[Swap]) -> None:
    """input-aps holds a twin of the runs' inputs; its swap moves no digest of either tree."""
    module = runs(tmp_path)
    before = json.loads(module.read(f"{BASE}/MANIFEST.json"))["runs"]
    done = swap(swaps, module, "input-aps/cases/s-one/case/inputs/aps-action.json")
    assert done.manifest()["runs"] == before
    assert done.body("source/r2/admission/state.json") == module.read(
        f"{BASE}/source/r2/admission/state.json"
    )


def test_a_file_in_one_run_moves_that_run_only(tmp_path: Path, swaps: list[Swap]) -> None:
    module = runs(tmp_path)
    before = json.loads(module.read(f"{BASE}/MANIFEST.json"))["runs"]
    done = swap(swaps, module, "source/r1/cases/j01/inputs/aps-action.json")
    after = done.manifest()["runs"]
    assert after["r1"]["files"]["cases/j01/inputs/aps-action.json"] == sha(done.new)
    assert after["r2"] == before["r2"]


LISTED = {"a.txt": b"first\n", "sub/b.txt": b"second\n"}


def listed(root: Path) -> ModuleType:
    return corpus(
        root,
        {f"bundle/{k}": v for k, v in LISTED.items()} | {"other.txt": b"other\n"},
        {
            "tree": {"root": "bundle", "algorithm": "sha256-listing-v1", "digest": listing(LISTED)},
        },
    )


def test_a_listing_digest_over_a_directory_moves(tmp_path: Path, swaps: list[Swap]) -> None:
    done = swap(swaps, listed(tmp_path), "bundle/sub/b.txt")
    now = {name: done.body(f"bundle/{name}") for name in LISTED}
    assert done.manifest()["tree"]["digest"] == listing(now), (
        "the listing digest over bundle/ still names the bytes before the swap"
    )


def test_a_file_outside_a_listed_directory_leaves_its_digest(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    done = swap(swaps, listed(tmp_path), "other.txt")
    assert done.manifest()["tree"]["digest"] == listing(LISTED)


# --------------------------------------------------------------------------
# A pin beside another file's name is that file's; a table names its file a line away.
# --------------------------------------------------------------------------

STREAM = b'{"event": "anchor"}\n'


def test_a_pin_beside_another_files_name_stays(tmp_path: Path, swaps: list[Swap]) -> None:
    """A reject member's wrong digest of its own stream is that stream's pin, not the twin's."""
    module = corpus(
        tmp_path,
        {"baseline/witness.jsonl": STREAM, "streams/v1.jsonl": b"other bytes\n"},
        {
            "baseline": {"path": "baseline/witness.jsonl", "sha256": sha(STREAM)},
            "vectors": [
                {
                    "id": "v1",
                    "kind": "reject",
                    "stream": "streams/v1.jsonl",
                    "streamSha256": sha(STREAM),
                }
            ],
        },
    )
    done = swap(swaps, module, "baseline/witness.jsonl")
    assert done.manifest()["baseline"]["sha256"] == sha(done.new)
    assert done.manifest()["vectors"][0]["streamSha256"] == sha(STREAM), (
        "the reject member's pin, beside its own stream's name, was moved for the swapped file"
    )


UPSTREAM = b'{"statement": "signed upstream"}\n'
TABLE = f'''UPSTREAM_DIR = "upstream/rev-a"
STATEMENT = "statements/v1.json"

UPSTREAM_VECTORS = (
    (
        "signed.json",
        "{sha(UPSTREAM)}",
    ),
)
'''.encode()


def table(root: Path) -> ModuleType:
    """pins.py pins rev-a's signed.json; rev-b's copy and a member statement have the same bytes."""
    return corpus(
        root,
        {
            "upstream/rev-a/signed.json": UPSTREAM,
            "upstream/rev-b/signed.json": UPSTREAM,
            "statements/v1.json": UPSTREAM,
            "pins.py": TABLE,
        },
        {"members": [{"path": "statements/v1.json", "sha256": sha(UPSTREAM)}]},
    )


def test_a_digest_in_a_table_moves_for_the_file_its_block_names(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    """The digest's line names nothing; its block names signed.json, the file names rev-a."""
    done = swap(swaps, table(tmp_path), "upstream/rev-a/signed.json")
    assert sha(done.new).encode() in done.body("pins.py"), "the table's pin over rev-a did not move"
    assert done.manifest()["members"][0]["sha256"] == sha(UPSTREAM)


def test_a_digest_in_a_table_stays_for_a_twin_it_does_not_name(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    done = swap(swaps, table(tmp_path), "upstream/rev-b/signed.json")
    assert done.body("pins.py") == TABLE
    assert done.manifest()["members"][0]["sha256"] == sha(UPSTREAM)


# --------------------------------------------------------------------------
# Another path beside a pin: written whole it names the pin, inside a command it does not.
# --------------------------------------------------------------------------


def test_a_path_inside_a_command_does_not_take_a_pin_away(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    contract = {
        "command": "verify --record record.json --pairs <the pairs>",
        "pairsDigest": sha(b"pairs\n"),
    }
    files = {"pairs.txt": b"pairs\n", "cases/record.json": b"{}\n"}
    done = swap(swaps, corpus(tmp_path, files, {"contract": contract}), "pairs.txt")
    assert done.manifest()["contract"]["pairsDigest"] == sha(done.new)


# --------------------------------------------------------------------------
# Twin directories: a listing digest moves for the directory it names.
# --------------------------------------------------------------------------


def twin_runs(root: Path, named: dict[str, str]) -> ModuleType:
    held = {"out.json": b"{}\n", "log.txt": b"ran\n"}
    files = {f"{run}/{name}": body for run in ("runs/r1", "runs/r2") for name, body in held.items()}
    return corpus(root, files, {"runs": [{**named, "listingDigest": listing(held)}]})


def test_a_listing_digest_moves_for_the_directory_it_names(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    done = swap(swaps, twin_runs(tmp_path, {"path": "runs/r1"}), "runs/r1/out.json")
    moved = {"out.json": done.new, "log.txt": b"ran\n"}
    assert done.manifest()["runs"][0]["listingDigest"] == listing(moved)


def test_a_listing_digest_stays_for_a_twin_directory(tmp_path: Path, swaps: list[Swap]) -> None:
    done = swap(swaps, twin_runs(tmp_path, {"path": "runs/r1"}), "runs/r2/out.json")
    held = {"out.json": b"{}\n", "log.txt": b"ran\n"}
    assert done.manifest()["runs"][0]["listingDigest"] == listing(held)


def test_a_listing_digest_that_names_neither_directory_is_refused(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    with pytest.raises(SystemExit, match="names none of them apart"):
        swap(swaps, twin_runs(tmp_path, {}), "runs/r1/out.json")


# --------------------------------------------------------------------------
# The corpus's own routine holds a pin: the moved routine computes the digest.
# --------------------------------------------------------------------------

PINNING_ROUTINE = """\
import hashlib, os

SOURCE = "source.txt"
SOURCE_SHA256 = "{pin}"


def corpus_digest(manifest, root):
    with open(os.path.join(root, SOURCE), "rb") as fh:
        body = fh.read()
    if hashlib.sha256(body).hexdigest() != SOURCE_SHA256:
        raise SystemExit("the source does not match its pin")
    return hashlib.sha256(b"corpus" + body).hexdigest()
"""


def test_a_routine_with_a_pin_of_its_own_computes_the_digest_once_the_pin_moves(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    routine = PINNING_ROUTINE.format(pin=sha(b"source\n")).encode()
    module = corpus(tmp_path, {"source.txt": b"source\n", "gen_vectors.py": routine}, {})
    done = swap(swaps, module, "source.txt")
    assert done.digest_state == "recomputed"
    assert done.manifest()["corpusDigest"] == sha(b"corpus" + done.new)


# --------------------------------------------------------------------------
# A digest carried as data: rewriting it changes a member, not what a file does.
# --------------------------------------------------------------------------


def runs_over(module: ModuleType, rel: str, reads: list[str]) -> Any:
    """swapped_run over a checker whose one line is the bytes of the files it reads."""

    def checker_run(directory: str, binary: str, cwd: Path) -> Any:
        body = b"".join((cwd / BASE / name).read_bytes() for name in reads)
        return run_of(module, {"members": [{"id": "c1", "saw": sha(body)}]}, 0)

    module.__dict__["checker_run"] = checker_run
    farm = module.Farm(CORPUS, {})
    try:
        first = checker_run(CORPUS, "", farm.root)
        after, changed, _ = module.swapped_run(CORPUS, "", farm, first, f"{BASE}/{rel}")
        return first.stdout != after.stdout, changed
    finally:
        farm.close()


def carried(root: Path) -> ModuleType:
    row = dump({"asset": "witness-1", "sha256": sha(b"one\n")})
    return corpus(root, {"witness-1.jsonl": b"one\n", "streams/s1.jsonl": row}, {})


def test_a_digest_a_member_carries_as_data_does_not_make_its_file_consumed(
    tmp_path: Path,
) -> None:
    assert runs_over(carried(tmp_path), "witness-1.jsonl", ["streams/s1.jsonl"]) == (False, [])


def test_a_file_the_checker_reads_stays_consumed_beside_its_carried_digest(
    tmp_path: Path,
) -> None:
    reads = ["streams/s1.jsonl", "witness-1.jsonl"]
    changed, moved = runs_over(carried(tmp_path), "witness-1.jsonl", reads)
    assert changed and f"{BASE}/streams/s1.jsonl" in moved


# --------------------------------------------------------------------------
# The trace: what a changed result is traced to.
# --------------------------------------------------------------------------

MEMBERS = [{"id": "c1", "kind": "accept"}, {"id": "c2", "kind": "reject"}]


def run_of(module: ModuleType, output: Any, code: int, stderr: bytes = b"") -> Any:
    """A checker run with the output given, as the generator's own Run object."""
    run = module.Run("", ["true"], None, REPO)
    run.stdout = b"" if output is None else dump(output)
    run.stderr, run.code = stderr, code
    return run


def trace_of(output: Any, code: int = 1, stderr: bytes = b"") -> Any:
    module = generator(REPO)
    baseline = run_of(module, {"members": MEMBERS}, 0)
    after = run_of(module, output, code, stderr)
    return module.trace(CORPUS, f"{BASE}/x.json", baseline, after)


def test_a_moved_line_is_traced_to_its_check() -> None:
    moved = [MEMBERS[0], {**MEMBERS[1], "findings": ["W3C-I-001"]}]
    assert trace_of({"members": moved}) == {"traced-to": ["c2"]}


def test_a_checker_that_stops_before_its_first_check_names_no_check() -> None:
    printed = f"Traceback:\nValueError: {BASE}/x.json does not parse\n".encode()
    assert trace_of(None, 1, printed) == {
        "corpus-findings": [
            "the checker stopped before its first check with exit code 1: "
            f"ValueError: {BASE}/x.json does not parse"
        ]
    }


def test_a_checker_that_stops_in_silence_is_said_to_have_printed_nothing() -> None:
    assert trace_of(None, 2) == {
        "corpus-findings": [
            "the checker stopped before its first check with exit code 2: it printed nothing"
        ]
    }


def test_a_check_of_the_whole_corpus_is_traced_to_the_finding_it_adds() -> None:
    said = ["r4 quotes a sentence the vendored copy no longer carries"]
    assert trace_of({"members": MEMBERS, "findings": said}) == {"corpus-findings": said}


def test_a_line_and_a_finding_that_both_move_are_both_kept() -> None:
    assert trace_of({"members": MEMBERS[:1], "findings": ["c2 is missing"]}) == {
        "traced-to": ["c2"],
        "corpus-findings": ["c2 is missing"],
    }


def test_an_exit_code_that_moves_alone_stops_the_generator() -> None:
    with pytest.raises(SystemExit, match="moves no check's line and adds no finding"):
        trace_of({"members": MEMBERS})


# --------------------------------------------------------------------------
# What is measured, over a checker of the test's own.
# --------------------------------------------------------------------------


def measured(module: ModuleType, rel: str, judge: Callable[[Path], Any]) -> Any:
    """The artifact entry the generator writes for one file, with judge as the checker."""

    def checker_run(directory: str, binary: str, cwd: Path) -> Any:
        output = judge(cwd / BASE)
        return module.without_scratch(run_of(module, output, len(output.get("findings", []))), cwd)

    module.__dict__["checker_run"] = checker_run
    farm = module.Farm(CORPUS, {})
    try:
        first = checker_run(CORPUS, "", farm.root)
        return module.consumption(CORPUS, "", farm, first, [f"{BASE}/{rel}"])[0]
    finally:
        farm.close()


def state_of(item: Any) -> tuple[Any, ...]:
    evidence = item["evidence"]
    moved = [path.removeprefix(BASE + "/") for path in evidence["pins-moved"]]
    return item["consumed"], moved, evidence.get("traced-to"), evidence.get("corpus-findings")


def pin_checker(holder: str, file: str) -> Callable[[Path], Any]:
    """A checker that reads a file only to compare its digest with the one written in holder."""

    def judge(base: Path) -> Any:
        found = sha((base / file).read_bytes()) not in (base / holder).read_text()
        said = [f"{file} does not match its pin"] if found else []
        return {"members": [{"id": "c1"}], "findings": said}

    return judge


@pytest.mark.parametrize("line", ["v/a.md: {}", "a.md: {}", "- a.md: {}", "{}  a.md", "[a.md] {}"])
def test_a_pin_only_compared_is_moved_however_its_line_names_the_file(
    tmp_path: Path, line: str
) -> None:
    pins = (line.format(sha(b"a\n")) + "\n").encode()
    module = corpus(tmp_path, {"v/a.md": b"a\n", "pins.yaml": pins}, {})
    item = measured(module, "v/a.md", pin_checker("pins.yaml", "v/a.md"))
    assert state_of(item) == ("no-observed-effect", ["MANIFEST.json", "pins.yaml"], None, None)


def test_a_pin_beside_another_files_name_is_moved_when_the_checker_compares_it(
    tmp_path: Path,
) -> None:
    """report names another file, and inputSha256 is still the pin over inputs/in.json."""
    row = {"id": "c1", "report": "reports/r1.json", "inputSha256": sha(b"in\n")}
    module = corpus(
        tmp_path,
        {"inputs/in.json": b"in\n", "reports/r1.json": b"report\n"},
        {"members": [row]},
    )
    item = measured(module, "inputs/in.json", pin_checker("MANIFEST.json", "inputs/in.json"))
    assert state_of(item) == ("no-observed-effect", ["MANIFEST.json"], None, None)


def test_a_refusal_the_old_pin_would_hide_is_the_files_effect(tmp_path: Path) -> None:
    """c1 is refused for a broken pin or for the policy's words; only moved pins show the words."""
    policy = b"over the limit\n"
    module = corpus(
        tmp_path, {"policy.txt": policy}, {"policy": {"path": "policy.txt", "sha256": sha(policy)}}
    )

    def judge(base: Path) -> Any:
        body = (base / "policy.txt").read_bytes()
        pinned = json.loads((base / "MANIFEST.json").read_text())["policy"]["sha256"]
        refused = pinned != sha(body) or b"over the limit" in body
        return {"members": [{"id": "c1", "verdict": "reject" if refused else "accept"}]}

    assert state_of(measured(module, "policy.txt", judge)) == (
        "consumed", ["MANIFEST.json"], ["c1"], None,
    )


def test_a_file_both_pinned_and_carried_as_data_is_not_consumed(tmp_path: Path) -> None:
    """The checker compares the manifest's pin; c1 prints the stream that carries the digest."""
    notes, carries = b"notes\n", dump({"asset": "notes-1", "sha256": sha(b"notes\n")})
    module = corpus(
        tmp_path,
        {"NOTES.md": notes, "streams/s1.json": carries},
        {"notes": {"path": "NOTES.md", "sha256": sha(notes)}},
    )

    def judge(base: Path) -> Any:
        out = pin_checker("MANIFEST.json", "NOTES.md")(base)
        out["members"][0]["saw"] = sha((base / "streams/s1.json").read_bytes())
        return out

    assert state_of(measured(module, "NOTES.md", judge)) == (
        "no-observed-effect", ["MANIFEST.json"], None, None,
    )


def test_a_file_every_reading_moves_is_consumed(tmp_path: Path) -> None:
    """A coarse verdict says the same of a broken pin and of broken bytes: still a read file."""
    module = corpus(
        tmp_path, {"a.json": b"{}\n"}, {"a": {"path": "a.json", "sha256": sha(b"{}\n")}}
    )

    def judge(base: Path) -> Any:
        body = (base / "a.json").read_bytes()
        pinned = json.loads((base / "MANIFEST.json").read_text())["a"]["sha256"]
        return {"members": [{"id": "c1", "ok": pinned == sha(body) and body == b"{}\n"}]}

    assert state_of(measured(module, "a.json", judge)) == (
        "consumed", ["MANIFEST.json"], ["c1"], None,
    )


def test_a_finding_the_baseline_already_prints_is_not_a_trace(tmp_path: Path) -> None:
    module = corpus(tmp_path, {"a.txt": b"a\n"}, {})

    def judge(base: Path) -> Any:
        said = ["an old finding"]
        if (base / "a.txt").read_bytes() != b"a\n":
            said.append(f"{base}/a.txt does not parse")
        return {"members": [], "findings": said}

    said = [f"{BASE}/a.txt does not parse"]
    assert state_of(measured(module, "a.txt", judge)) == ("consumed", ["MANIFEST.json"], None, said)


# --------------------------------------------------------------------------
# The corpus digest: moved wherever it is written, by the routine as it then stands.
# --------------------------------------------------------------------------

INDEXED = ROUTINE.replace('"gen_vectors.py")', '"gen_vectors.py", "INDEX.md", "SEAL.txt")')


def test_the_corpus_digest_moves_wherever_the_corpus_writes_it(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    """INDEX.md states the digest and SEAL.txt pins the manifest that declares it."""
    files = {"a.md": b"a\n", "INDEX.md": b"", "SEAL.txt": b"", "gen_vectors.py": INDEXED.encode()}
    module = corpus(tmp_path, files, {})
    base = tmp_path / BASE
    declared = json.loads((base / "MANIFEST.json").read_text())["corpusDigest"]
    (base / "INDEX.md").write_text(f"Corpus digest: `{declared}`.\n")
    (base / "SEAL.txt").write_text(sha((base / "MANIFEST.json").read_bytes()) + "  MANIFEST.json\n")
    done = swap(swaps, module, "a.md")
    assert done.digest_state == "recomputed"
    assert done.manifest()["corpusDigest"] != declared
    stated = f"Corpus digest: `{done.manifest()['corpusDigest']}`.\n"
    assert done.body("INDEX.md").decode() == stated
    assert done.body("SEAL.txt").decode() == sha(done.body("MANIFEST.json")) + "  MANIFEST.json\n"


def test_a_routine_whose_pin_sits_in_a_module_beside_it_computes_the_digest(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    load = (
        "import runpy\n"
        'SOURCE_SHA256 = runpy.run_path(os.path.join(os.path.dirname(__file__), "pins.py"))["PIN"]'
    )
    routine = PINNING_ROUTINE.replace('SOURCE_SHA256 = "{pin}"', load)
    files = {
        "source.txt": b"source\n",
        "pins.py": f'SOURCE = "source.txt"\nPIN = "{sha(b"source" + bytes([10]))}"\n'.encode(),
        "gen_vectors.py": routine.encode(),
    }
    done = swap(swaps, corpus(tmp_path, files, {}), "source.txt")
    assert done.digest_state == "recomputed"
    assert done.manifest()["corpusDigest"] == sha(b"corpus" + done.new)
    assert not list(done.farm.root.glob(f"{BASE}/**/__pycache__"))


# --------------------------------------------------------------------------
# What a digest and a byte count are, and what they are not.
# --------------------------------------------------------------------------


def test_a_digest_inside_a_longer_hex_word_is_no_pin() -> None:
    digest = sha(b"x")
    text = f"{digest} a{digest} {digest}0 {digest}\n".encode()
    assert generator(REPO).occurrences(text, digest) == [0, len(text) - 65]


def test_a_digest_written_as_a_key_moves(tmp_path: Path, swaps: list[Swap]) -> None:
    module = corpus(tmp_path, {"a.txt": b"a\n"}, {"admitted": {sha(b"a\n"): "op-1"}})
    done = swap(swaps, module, "a.txt")
    assert done.manifest()["admitted"] == {sha(done.new): "op-1"}


def test_words_that_name_two_twins_tell_neither_apart(tmp_path: Path, swaps: list[Swap]) -> None:
    files = {"a/x.txt": LICENCE, "b/x.txt": LICENCE, "c/x.txt": LICENCE}
    row = {"from": "a/x.txt", "to": "b/x.txt", "sha256": sha(LICENCE)}
    with pytest.raises(SystemExit, match="names none of them apart"):
        swap(swaps, corpus(tmp_path, files, {"copy": row}), "a/x.txt")


def test_twins_named_by_one_word_are_not_told_apart_by_another_files_name(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    """The report beside the pin does not make a pin over one of two x.txt the report's."""
    files = {"a/x.txt": LICENCE, "b/x.txt": LICENCE, "logs/r.txt": b"report\n"}
    row = {"file": "x.txt", "report": "logs/r.txt", "sha256": sha(LICENCE)}
    with pytest.raises(SystemExit, match="names none of them apart"):
        swap(swaps, corpus(tmp_path, files, {"runs": {"one": row}}), "a/x.txt")


def test_two_twins_named_beside_a_pin_keep_a_third_out(tmp_path: Path, swaps: list[Swap]) -> None:
    """The object around a pin names c, and the pin's own object already says a or b."""
    files = {"a/x.txt": LICENCE, "b/x.txt": LICENCE, "c/x.txt": LICENCE}
    row = {"from": "a/x.txt", "to": "b/x.txt", "sha256": sha(LICENCE)}
    with pytest.raises(SystemExit, match="names none of them apart"):
        swap(swaps, corpus(tmp_path, files, {"runs": {"dir": "c", "one": row}}), "a/x.txt")


def test_a_key_that_names_its_file_tells_twins_apart(tmp_path: Path, swaps: list[Swap]) -> None:
    files = {"a/x.txt": LICENCE, "b/x.txt": LICENCE}
    rows = {f"{twin} {sha(LICENCE)}": "op" for twin in files}
    done = swap(swaps, corpus(tmp_path, files, {"admitted": rows}), "a/x.txt")
    assert done.manifest()["admitted"] == {
        f"a/x.txt {sha(done.new)}": "op", f"b/x.txt {sha(LICENCE)}": "op",
    }


def test_a_file_whose_name_has_a_space_keeps_its_pin(tmp_path: Path, swaps: list[Swap]) -> None:
    row = {"path": "in 1.txt", "sha256": sha(b"in\n")}
    done = swap(swaps, corpus(tmp_path, {"in 1.txt": b"in\n"}, {"file": row}), "in 1.txt")
    assert done.manifest()["file"]["sha256"] == sha(done.new)


def test_twins_whose_digest_stands_beside_another_files_name_do_not_stop_the_run(
    tmp_path: Path,
) -> None:
    """The digest beside report fits both twins, so no reading moves it, and a.txt is read."""
    row = {"report": "logs/r.txt", "inputSha256": sha(b"in\n")}
    files = {"a.txt": b"in\n", "b.txt": b"in\n", "logs/r.txt": b"report\n"}
    module = corpus(tmp_path, files, {"run": row})

    def judge(base: Path) -> Any:
        return {"members": [{"id": "c1", "saw": sha((base / "a.txt").read_bytes())}]}

    assert state_of(measured(module, "a.txt", judge)) == (
        "consumed", ["MANIFEST.json"], ["c1"], None,
    )


@pytest.mark.parametrize("beside", [{"directory": "logs"}, {"outer": {"report": "logs/r.txt"}}])
def test_only_a_file_written_whole_beside_a_pin_takes_it_away(
    tmp_path: Path, swaps: list[Swap], beside: dict[str, Any]
) -> None:
    """A directory's name, or a file named one object away, leaves the pin the swapped file's."""
    files = {"in.txt": b"in\n", "logs/r.txt": b"report\n"}
    done = swap(swaps, corpus(tmp_path, files, {**beside, "inputSha256": sha(b"in\n")}), "in.txt")
    assert done.manifest()["inputSha256"] == sha(done.new)


def test_a_file_named_one_object_out_does_not_take_a_pin_away(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    files = {"in.txt": b"in\n", "logs/r.txt": b"report\n"}
    run = {"report": "logs/r.txt", "input": {"sha256": sha(b"in\n")}}
    done = swap(swaps, corpus(tmp_path, files, {"run": run}), "in.txt")
    assert done.manifest()["run"]["input"]["sha256"] == sha(done.new)


def test_a_number_equal_to_the_length_under_another_key_stays(
    tmp_path: Path, swaps: list[Swap]
) -> None:
    row = {"path": "a.bin", "sha256": sha(SAMPLE), "records": len(SAMPLE)}
    done = swap(swaps, corpus(tmp_path, {"a.bin": SAMPLE}, {"file": row}), "a.bin")
    assert done.manifest()["file"]["records"] == len(SAMPLE)


def test_a_byte_count_beside_an_object_of_digests_moves(tmp_path: Path, swaps: list[Swap]) -> None:
    row = {"path": "a.bin", "sizeBytes": len(SAMPLE), "digest": {"sha256": sha(SAMPLE)}}
    done = swap(swaps, corpus(tmp_path, {"a.bin": SAMPLE}, {"file": row}), "a.bin")
    assert done.manifest()["file"] == {
        "path": "a.bin", "sizeBytes": len(done.new), "digest": {"sha256": sha(done.new)},
    }


def test_a_line_that_writes_the_length_twice_is_refused(tmp_path: Path, swaps: list[Swap]) -> None:
    size = len(SAMPLE)
    line = f"| {size} | a.md | {size} | {sha(SAMPLE)} |\n".encode()
    with pytest.raises(SystemExit, match="does not say which is the byte count"):
        swap(swaps, corpus(tmp_path, {"a.md": SAMPLE, "TABLE.md": line}, {}), "a.md")
