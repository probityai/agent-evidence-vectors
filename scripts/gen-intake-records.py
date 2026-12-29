#!/usr/bin/env python3
"""Write an intake record for every corpus this repository publishes.

    uv run --locked --extra generators python scripts/gen-intake-records.py
    uv run --locked --extra generators python scripts/gen-intake-records.py --check

The W3C public-agent-conformance group's intake criteria (v2, 2026Oct/0067,
with the deltas of 0070, 0073 and 0075) say what a submitted conformance
result must carry. This script submits every corpus listed in
``release/CORPUS-DIGESTS.txt`` that way: it RUNS the corpus's checker, twice
for the per-case output and once for the summary, keeps the native output
bytes under ``release/intake/native/``, and writes
``release/intake/<corpus directory>.intake.json`` from what the run printed,
never from what the manifest says the run should print. Each record is then
read by the intake checker (``agent_evidence_vectors.w3cintake``) with the
repository as its root, and a record the checker refuses stops the script.

What each record declares, and why it is true:

- The checker is ``aee-verify`` for every corpus but SCITT/COSE, which no Go
  reader here judges (it needs a CBOR decoder), and the corpora in PYTHON_CHECKERS,
  which only a Python reference reader judges; each such record names the corpus's
  own ``check_vectors.py`` (``corpora/vectors-scitt-cose/check_vectors.py`` for
  SCITT/COSE). The revision is a source listing over the checker's files, which any
  reader recomputes from the bytes; a
  change to any of them makes ``--check`` fail until the records are
  regenerated, because a record names the code that ran.
- The relationship to the reference implementation is ``same-implementation``:
  this repository's runner IS the reference. The expected answers were
  visible: every manifest carries them.
- ``non-author-runs`` carries the one re-run on the record by an operator who
  is not the author: github.com/DSHCorrectover/independent-reader, raised on
  the list in 2026Oct/0041, which read the reference source to derive its
  rules and imports none of it (reference-derived, no shared code). It ran
  against the corpora of release 0.17.6, so each entry carries that release's
  corpus digest and says whether it is the digest of the bytes recorded here.
- ``specification-readers`` names a reader written from the specification
  where one has run: the Rust reader of the v0.1 report, written from the
  text and the corpus, which shares no code path with the other two. It is
  ours, so it is not a non-author run.

- ``artifacts`` lists every tracked file of the corpus that is neither a member
  nor the manifest, pinned by its bytes and covered by the corpus digest, with
  the consumed state the swap-and-re-pin test of 2026Oct/0091 measures: the
  corpus is copied out, the file's bytes are replaced, every pin over it is
  moved (its sha256 wherever the corpus writes it for that file, with a byte
  count written beside it; a sha256-listing-v1 digest over a directory that
  holds it; the pins of any file a moved pin changed, to a fixed point; and the
  corpus digest, computed by the corpus's own routine, wherever the corpus
  writes it), and the checker runs again. ``pins-moved`` names every file
  rewritten that way, whether or not the checker compares what it holds.
  A pin moves for the file it names, so a byte-identical twin keeps its pin, and
  a pin that does not tell twins apart stops the script. A file whose
  swap leaves the complete native result byte for byte the baseline is
  ``no-observed-effect``, and its ``refused-by`` names the grounds the intake checker
  raises when it is swapped with its pin left in place. A file whose swap changes
  the result is ``consumed``, and its ``traced-to`` names the checks whose own
  native lines differ between the baseline run and the swapped run (2026Oct/0126:
  a changed result is traced to the check that read the artifact). A check that
  reads the corpus and not one member, such as a vendored text that no longer
  carries the sentence a requirement quotes, prints a finding instead of moving a
  member's line, and ``corpus-findings`` keeps the findings the swapped run adds,
  or the exit code and last line of a checker that stopped before its first check.
  A change that does neither stops the script rather than naming a check at random.
  A digest is not always a pin: a member can carry it as data, and rewriting it
  then changes that member and says nothing of the file. So a changed result is
  measured twice more. With the same digests rewritten and the file's old bytes
  back, a line or finding that differs from both runs is the file's own effect,
  and the file is ``consumed``. When none does, the swap is run again with fewer
  digests rewritten, and a run that gives the baseline is the one recorded: the
  swapped bytes are in place there and the result has not moved.
- The anchor names the digest routine's file, and is a ``signed-digest-list``
  exactly when ``release/CORPUS-DIGESTS.txt`` verifies under
  ``release/cosign.pub`` with the signature beside it. A candidate tree's list
  has changed since the last release signed it, so its records name a located
  line and say in ``leaves-open`` that it is not a verified one; the release
  commit regenerates the records after signing (RELEASING.md).

``--check`` regenerates into memory and refuses any difference from the tree,
so a record cannot drift from the checker, the corpus or the run.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import functools
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packaging"))

from agent_evidence_vectors import w3cintake  # noqa: E402

DIGESTS = "release/CORPUS-DIGESTS.txt"
SIGNATURE = DIGESTS + ".sig"
PUBLIC_KEY = "release/cosign.pub"
OUT = "release/intake"
NATIVE = OUT + "/native"
REPOSITORY = "https://github.com/probityai/agent-evidence-vectors"
GO_RUNTIME = "1.26"
PYTHON_RUNTIME = (3, 13)

#: The most corpora checked at once; a hosted runner has four cores.
JOBS_MAX = 8

#: The Go checker's packages: the binary's package and every package it imports
#: from this module. The module is stdlib-only, so there is no go.sum; go.work
#: decides which modules a build in this tree resolves. regenerate-derived-test.py
#: compares this list with `go list -deps ./cmd/aee-verify`.
GO_PACKAGES = ["aee", "cmd/aee-verify", "corpusreaders", "internal/identifiers",
               "internal/treecopy", "observedeffect"]


def go_source(root: Path = REPO) -> list[str]:
    """The files `go build ./cmd/aee-verify` compiles, plus go.mod, as record paths.

    A record's revision pins the code that ran. The build named in the record
    compiles a package's .go files and never its _test.go files, a testdata
    directory, or a name starting with "_" or "." (the go command ignores all
    three), so those bytes cannot change a verdict the record reports. Listing
    whole directories pinned them anyway: every test added to a reader made
    every record stale without changing one byte of what aee-verify does, and a
    stale record reached CI twice in one pull request that way. The listing is
    now the compiled files, named one by one, so a reader recomputes it from the
    paths exactly as before.
    """
    found: list[str] = []
    for package in GO_PACKAGES:
        for current, dirs, files in os.walk(root / package):
            dirs[:] = sorted(d for d in dirs
                             if d != "testdata" and not d.startswith(("_", ".")))
            for name in files:
                if (name.endswith(".go") and not name.endswith("_test.go")
                        and not name.startswith(("_", "."))):
                    found.append(Path(current, name).relative_to(root).as_posix())
    return sorted(found) + ["go.mod"]


GO_DEPENDENCIES = ["go.mod", "go.work"]
SCITT = "vectors-scitt-cose"
DELEGATION = "vectors-delegation-chain"
REGISTRATION = "vectors-agent-registration-classification"
FILE_JOIN = "vectors-file-execution-join"
GATEWAY = "vectors-gateway-revocation-replay"
#: Corpora whose checker is a Python script in the corpus directory, not aee-verify.
HOLDER_BOUND = "vectors-holder-bound-credential"
ASSURANCE = "vectors-identity-assurance"
DESTINATION_EXCHANGE = "vectors-destination-narrowed-exchange"
PYTHON_CHECKERS = (SCITT, DELEGATION, REGISTRATION, GATEWAY, HOLDER_BOUND, ASSURANCE,
                   DESTINATION_EXCHANGE, FILE_JOIN)
PYTHON_DEPENDENCIES = ["pyproject.toml", "uv.lock"]

REFUSAL_VERDICTS = ["contradicted", "failed", "must-reject", "reject", "rejected"]
#: The fields of a manifest entry a refusal's rule is read from.
RULE_FIELDS = ("expected", "conditions", "requirements")

#: The corpus digests of release 0.17.6, read from the tag's
#: release/CORPUS-DIGESTS.txt (git show v0.17.6:release/CORPUS-DIGESTS.txt). The
#: re-run below was against that release's wheel; a digest here that differs
#: from the bytes recorded now means the re-run covered other bytes.
RELEASE_0176 = {
    "vectors-aci": "aa8deffa934df48d43f228e48e299be2a136aef32ff5a55d18a2ef99e0286740",
    "vectors-acs-core": "990cc18c1825ecd27cb33b6a68ebf5b5da2493d19e83791ef929b12b5bcad1cb",
    "vectors-agent-audit-record":
        "048ddde8c8ce7e65368c4c46bd91192765444d287b4fcd35c3260bfcf9bb80aa",
    "vectors-ai-agent-action": "36ab3447ae8a037ca30576209591cb0d0223b0539e64513c9c97ee0ed87288b5",
    "vectors-ai-generation": "786164241118262620eabae41936c62512c32a365bb3c2a94800df1cbf37f037",
    "vectors-anchor-stream": "6bc10ebd3b65776e96e78797101f85687437bcff89963864067795de2f2948be",
    "vectors-anchored-chain": "a92cf47c64f905ec6a57c4bf624c2667c075da4a76d58b4d251584831202dc86",
    "vectors-artifact-binding": "e26e5a50267f4f09052f3349388f703d0a332a41cf325a4d248e21414070cbef",
    "vectors-mcp-record-contract":
        "90ba5e8cc42aca0383fe76608b1648406a5824ed303c178dd40a22f1d8e36f26",
    "vectors-mcp-response-phase":
        "caa09e57af6e6ee85feff1fa5117095fa424c11a57a7518ca127d19676bfd5bc",
    "vectors-observed-effect": "1b45a2ea8023b019569fe5ef5489beca138bbe78229fd1f1c80fbae158f9dbaf",
    "vectors-receipt-signature": "cb490284f25c5eebc0a91c7776e6f195ae571c4f7dce029ae437128fce03a6ae",
    "vectors-scitt-cose": "79d651d3e127ce9bb68d4bf782f86b4e79391962ddda37f131fba641ca0c20da",
    "vectors-source-coverage": "1cb4748f8c2e4fd390a0a330d7631fed24023d927a612c32e8ee7b069472f9a3",
    "vectors-w3c-report": "f00d4443f14881b4102693da0b73ecc7524b7410aec25fe9dbef077e7f73f1fe",
    "vectors": "200f25888bafde0aee5f0f751d8c3282449aa25dda6fae2ae2473babb515690b",
}
INDEPENDENT_READER = "https://github.com/DSHCorrectover/independent-reader"
INDEPENDENT_REVISION = "e0e172f02457806a791c53481e7ecf76be12dc4d"
#: What the re-run's README reports per corpus (the table "Results against
#: v0.17.6"). The four named there were read against their full rules; the other
#: twelve corpora of that wheel at the structure and binding level, with the
#: corpus digest recomputed, and the README gives one total for those twelve.
INDEPENDENT_DEPTH = {
    "vectors-receipt-signature": ("full rules", "25/25 verdicts agree"),
    "vectors": ("full rules", "285/285 verdicts agree"),
    "vectors-w3c-report": ("full rules", "235/235 verdicts agree"),
    "vectors-anchored-chain": ("full rules", "14/14 verdicts agree"),
}
STRUCTURE_ONLY = ("structure and binding level, corpus digest recomputed",
                  "382/382 across the twelve corpora read at this depth; no per-corpus count "
                  "is published")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@functools.cache
def read(rel: str) -> bytes:
    """A tracked file's bytes, read once per run.

    Nothing this script reads is written while it runs (a swap writes into a
    scratch copy, never into the repository), and the consumption test asks for
    the same corpus files once per artifact, so a second read is a second
    trip to the disk for the same bytes.
    """
    return (REPO / rel).read_bytes()


@functools.cache
def registry_paths() -> dict[str, str]:
    """Corpus id to its directory in this repository, from corpora/REGISTRY.toml."""
    with open(REPO / "corpora/REGISTRY.toml", "rb") as source:
        rows = tomllib.load(source)["corpus"]
    return {str(row["id"]): str(row["path"]) for row in rows}


def where(corpus: str) -> str:
    """The repository-relative directory of a corpus, named by its published id.

    The digest list, the record file names and the native outputs carry the id;
    every path a record names, and every argument a checker is run with, is the
    corpus's registry path, because that is where its bytes are.
    """
    try:
        return registry_paths()[corpus]
    except KeyError:
        raise SystemExit(f"FAIL: {corpus} is in {DIGESTS} but not in corpora/REGISTRY.toml") \
            from None


def python_script(directory: str) -> str:
    return where(directory) + "/check_vectors.py"


def corpora() -> list[tuple[str, str, str]]:
    """(corpus directory, suite, published digest) for every line of the digest list."""
    out = []
    for line in read(DIGESTS).decode("utf-8").split("\n"):
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        out.append((fields[1].split("/")[0], fields[2], fields[0]))
    return out


def owner(directory: str) -> str:
    """The file whose corpus_digest routine owns the corpus's published digest.

    The same rule scripts/release-digests.py applies. A record names this file
    as its anchor's routine, so a name that resolves to nothing is a refusal
    here rather than a routine the record claims and nobody can run.
    """
    base = where(directory)
    if directory == "vectors":
        rel = base + "/gen_manifest.py"
    elif (REPO / base / "digest.py").is_file():
        rel = base + "/digest.py"
    else:
        rel = base + "/gen_vectors.py"
    if not (REPO / rel).is_file():
        raise SystemExit(f"FAIL: {directory} has no digest routine: {rel} is not here")
    return rel


ROUTINE_LOCK = threading.Lock()


def load_routine(directory: str, root: Path) -> Any:
    """The corpus digest routine, loaded by path from the repository or a copy of the corpus.

    One load at a time: corpora run in threads, and a module executes and is
    entered in sys.modules under a name its directory gives it. No bytecode is
    written: a re-pin rewrites a routine within the second and to the same
    length, which is all a cached file is checked by.
    """
    with ROUTINE_LOCK:
        path = root / owner(directory)
        spec = importlib.util.spec_from_file_location(f"routine_{path.parent.name}", path)
        if spec is None or spec.loader is None:
            raise SystemExit(f"FAIL: {path} could not be loaded")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        writes, sys.dont_write_bytecode = sys.dont_write_bytecode, True
        try:
            spec.loader.exec_module(module)
        finally:
            sys.dont_write_bytecode = writes
        return module


@functools.cache
def corpus_routine(directory: str) -> Any:
    """The repository's own copy of the routine, loaded once."""
    return load_routine(directory, REPO)


def corpus_digest_of(directory: str, root: Path, manifest: dict[str, Any], *,
                     routine: Path | None = None) -> str:
    """The digest the corpus's own routine computes over the files under root.

    The routine is the repository's, or the one under ``routine`` when a re-pin
    changed it: a routine that holds pins of its own refuses swapped bytes until
    those pins move too.
    """
    module = load_routine(directory, routine) if routine else corpus_routine(directory)
    if directory == "vectors":
        return str(module.corpus_digest(str(root / where(directory))))
    return str(module.corpus_digest(manifest, str(root / where(directory))))


# --------------------------------------------------------------------------
# The admitted population, from the manifest.
# --------------------------------------------------------------------------


def member_id(entry: dict[str, Any]) -> str:
    if isinstance(entry.get("id"), str):
        return str(entry["id"])
    return Path(str(entry["path"])).stem


def paths_in(value: Any) -> list[str]:
    """Every string in a manifest entry that could name a path: a slash, no space."""
    if isinstance(value, str):
        named = "/" in value and "://" not in value and not any(c.isspace() for c in value)
        return [value] if named and len(value) < 256 else []
    if isinstance(value, dict):
        return [p for v in value.values() for p in paths_in(v)]
    if isinstance(value, list):
        return [p for v in value for p in paths_in(v)]
    return []


def member_files(directory: str, entry: dict[str, Any]) -> tuple[list[str], list[dict[str, Any]]]:
    """The files a member's entry names, and the locations they sit in."""
    files: list[str] = []
    locations: list[dict[str, Any]] = []
    for rel in paths_in(entry):
        full = REPO / where(directory) / rel
        parent = str(Path(rel).parent) if "/" in rel else ""
        parent = "" if parent == "." else parent
        if full.is_file():
            files.append(f"{where(directory)}/{rel}")
            locations.append({"dir": parent, "suffix": full.suffix, "recursive": False})
        elif full.is_dir():
            for path in sorted(full.rglob("*")):
                if path.is_file():
                    files.append(path.relative_to(REPO).as_posix())
            locations.append({"dir": parent, "suffix": "", "recursive": True})
    return sorted(set(files)), locations


def population(directory: str, manifest: dict[str, Any]) -> dict[str, Any]:
    members = []
    locations: list[dict[str, Any]] = []
    for entry in manifest["vectors"]:
        files, where = member_files(directory, entry)
        if not files:
            raise SystemExit(f"FAIL: {directory} member {member_id(entry)} names no file")
        members.append({
            "id": member_id(entry),
            "files": [{"path": f, "sha256": sha(read(f))} for f in files],
        })
        locations.extend(where)
    unique = [json.loads(u) for u in sorted({json.dumps(loc, sort_keys=True) for loc in locations})]
    return {"members": members, "locations": [loc for loc in unique if not covered(loc, unique)]}


def covered(loc: dict[str, Any], every: list[dict[str, Any]]) -> bool:
    """A location inside a recursive location that takes every suffix adds nothing."""
    return any(
        other is not loc
        and other["recursive"]
        and other["suffix"] == ""
        and (other["dir"] == "" or loc["dir"] == other["dir"]
             or loc["dir"].startswith(other["dir"] + "/"))
        and (loc["dir"] != other["dir"] or not loc["recursive"] or loc["suffix"] != "")
        for other in every
    )


# --------------------------------------------------------------------------
# The run.
# --------------------------------------------------------------------------


class Run:
    """One process: the argv as recorded, its stdout, stderr and exit code."""

    def __init__(self, shown: str, argv: list[str], env: dict[str, str] | None = None,
                 cwd: Path = REPO) -> None:
        proc = subprocess.run(argv, cwd=cwd, capture_output=True, check=False, env=env)
        self.shown = shown
        self.stdout = proc.stdout
        self.stderr = proc.stderr
        self.code = proc.returncode


def go_runs(binary: str, directory: str) -> tuple[Run, Run, Run]:
    base = where(directory)
    first = Run(f"aee-verify -json {base}", [binary, "-json", base])
    second = Run(f"aee-verify -json {base}", [binary, "-json", base])
    text = Run(f"aee-verify {base}", [binary, base])
    return first, second, text


def python_runs(directory: str) -> tuple[Run, Run, Run]:
    env = dict(os.environ, PYTHONHASHSEED="0")
    script = python_script(directory)
    shown = f"PYTHONHASHSEED=0 python {script}"
    first = Run(shown + " --json", [sys.executable, script, "--json"], env)
    second = Run(shown + " --json", [sys.executable, script, "--json"], env)
    text = Run(shown, [sys.executable, script], env)
    return first, second, text


# --------------------------------------------------------------------------
# Consumption (criterion 6 with 2026Oct/0090 and 0091). An artifact is a file
# of the corpus that is neither a member nor the manifest. It is consumed when
# swapping its bytes, with every pin that covers it moved to the new bytes,
# changes the checker's complete native result; opening it is not enough.
# --------------------------------------------------------------------------


@functools.cache
def _tracked(directory: str) -> tuple[str, ...]:
    listed = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", where(directory) + "/"],
                            capture_output=True, check=True)
    return tuple(sorted(p for p in listed.stdout.decode("utf-8").split("\0") if p))


def tracked(directory: str) -> list[str]:
    """The files git tracks under a corpus directory, which is what a tag publishes.

    Listed once per corpus: the swap test asks for the list once per artifact,
    and the list does not change while the run does.
    """
    return list(_tracked(directory))


def artifact_paths(directory: str, pop: dict[str, Any]) -> list[str]:
    members = {f["path"] for m in pop["members"] for f in m["files"]}
    manifest = f"{where(directory)}/MANIFEST.json"
    return [p for p in tracked(directory) if p not in members and p != manifest]


def swapped_bytes(rel: str) -> bytes:
    """What the test writes in place of an artifact: fixed, and unlike any real file."""
    return f"replaced by the swap-and-re-pin consumption test: {rel}\n".encode()


class Farm:
    """One corpus copied out, beside links to everything else in the repository.

    The checker runs here with the same relative arguments as in the
    repository, so its output is comparable byte for byte, and a swap touches
    only the copy. release/intake/native/ holds this run's native output, so
    the intake checker can read a record against the farm as its root.
    """

    def __init__(self, directory: str, natives: dict[str, bytes]) -> None:
        self.directory = directory
        self.root = Path(tempfile.mkdtemp(prefix="intake-consumption-"))
        base = where(directory)
        self.link_beside(Path(base), copy=True)
        self.link_beside(Path(OUT), copy=False)
        for rel, body in natives.items():
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body)

    def link_beside(self, rel: Path, copy: bool) -> None:
        """Link everything on the way to rel, and copy rel itself or leave it out.

        Each directory above rel is a real directory in the farm whose other
        entries are links into the repository, so writing under rel never
        reaches through a link into the repository's own files.
        """
        source, target = REPO, self.root
        for depth, part in enumerate(rel.parts):
            for entry in source.iterdir():
                dest = target / entry.name
                if entry.name != part and not dest.exists() and not dest.is_symlink():
                    dest.symlink_to(entry)
            source, target = source / part, target / part
            if target.is_symlink():
                target.unlink()
            if depth < len(rel.parts) - 1:
                target.mkdir(exist_ok=True)
        if copy:
            shutil.copytree(source, target, symlinks=True,
                            ignore=shutil.ignore_patterns("__pycache__"))

    def write(self, rel: str, body: bytes) -> None:
        (self.root / rel).write_bytes(body)

    def restore(self, rels: list[str]) -> None:
        for rel in rels:
            (self.root / rel).write_bytes(read(rel))

    def close(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


def native_result(run: Run) -> dict[str, Any]:
    return {"sha256": sha(run.stdout), "exit-code": run.code}


def checker_run(directory: str, binary: str, cwd: Path) -> Run:
    """The checker over a scratch copy; no bytecode is kept, so no swap reads another's.

    A scratch copy has another name on every run, so a path the checker prints
    under it is recorded relative to the repository root.
    """
    if directory in PYTHON_CHECKERS:
        env = dict(os.environ, PYTHONHASHSEED="0", PYTHONDONTWRITEBYTECODE="1")
        run = Run("", [sys.executable, python_script(directory), "--json"], env, cwd)
    else:
        run = Run("", [binary, "-json", where(directory)], None, cwd)
    return without_scratch(run, cwd)


def without_scratch(run: Run, cwd: Path) -> Run:
    """A run whose output names files from the repository root, wherever the copy was."""
    prefix = f"{cwd}/".encode()
    run.stdout, run.stderr = run.stdout.replace(prefix, b""), run.stderr.replace(prefix, b"")
    return run


# --------------------------------------------------------------------------
# Re-pin. A pin is a value written in a file of the corpus that a reader
# compares with bytes of the corpus: a file's sha256 (lower-case hex), the byte
# count written beside that digest, a sha256-listing-v1 digest over a
# directory, and the corpus digest. The swap moves every pin over the swapped
# file and no other: a pin is moved for the file it names, not for every file
# with the same bytes, and a pin written inside another pinned file is followed
# to a fixed point, so what the checker then reports is about the swapped bytes
# and not about a pin left behind or moved for a twin.
# --------------------------------------------------------------------------

#: Keys under which a byte count sits beside a digest in the same JSON object.
SIZE_KEYS = frozenset({
    "length", "size", "bytes", "len", "byte_length", "byteLength", "byte_count", "byteCount",
    "size_bytes", "sizeBytes", "content_length", "contentLength"})
#: Keys of an object that holds digests alone, so the byte count sits one object further out.
DIGEST_KEYS = frozenset({"digest", "digests", "hash", "hashes"})
#: Rounds of recomputing the corpus digest before the swap is refused as unsettled.
REPIN_ROUNDS = 32
HEX = frozenset(b"0123456789abcdef")
#: A path-like word in a line of text or a JSON string: what a pin names its file by.
PATH_WORD = re.compile(r"[^\s\"'`(),;<>\[\]{}=]+")
DIGEST_WORD = re.compile(rb"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")


@functools.cache
def digest_of(rel: str) -> str:
    return sha(read(rel))


@functools.cache
def corpus_hex(directory: str) -> frozenset[bytes]:
    """Every 64-digit lower-case hex word the corpus's tracked files carry: all a pin can say."""
    out: set[bytes] = set()
    for rel in tracked(directory):
        out.update(DIGEST_WORD.findall(read(rel)))
    return frozenset(out)


class JNode:
    """A JSON value with its byte span and its place in the document."""

    __slots__ = ("kind", "start", "end", "value", "items", "parent", "key")

    def __init__(self, kind: str, start: int, parent: JNode | None, key: Any) -> None:
        self.kind, self.start, self.end = kind, start, start
        self.value: Any = None
        self.items: list[tuple[Any, JNode]] = []
        self.parent, self.key = parent, key


class JParser:
    """A JSON parser that keeps each scalar's byte span, so a pin is edited in place."""

    def __init__(self, body: bytes) -> None:
        self.b, self.i = body, 0
        self.scalars: list[JNode] = []

    def ws(self) -> None:
        while self.i < len(self.b) and self.b[self.i] in b" \t\r\n":
            self.i += 1

    def expect(self, char: bytes) -> None:
        self.ws()
        if self.b[self.i:self.i + 1] != char:
            raise ValueError(f"expected {char!r} at byte {self.i}")
        self.i += 1

    def string(self, parent: JNode | None, key: Any, kind: str) -> JNode:
        self.ws()
        node = JNode(kind, self.i, parent, key)
        if self.b[self.i:self.i + 1] != b'"':
            raise ValueError(f"expected a string at byte {self.i}")
        i = self.i + 1
        while self.b[i] != 0x22:
            i += 2 if self.b[i] == 0x5C else 1
        self.i = node.end = i + 1
        node.value = json.loads(self.b[node.start:node.end])
        self.scalars.append(node)
        return node

    def value(self, parent: JNode | None, key: Any) -> JNode:
        self.ws()
        c = self.b[self.i:self.i + 1]
        if c == b'"':
            return self.string(parent, key, "str")
        if c in (b"{", b"["):
            node = JNode("obj" if c == b"{" else "arr", self.i, parent, key)
            close = b"}" if c == b"{" else b"]"
            self.i += 1
            self.ws()
            if self.b[self.i:self.i + 1] == close:
                self.i += 1
            else:
                while True:
                    if c == b"{":
                        name = self.string(node, None, "key").value
                        self.expect(b":")
                    else:
                        name = len(node.items)
                    node.items.append((name, self.value(node, name)))
                    self.ws()
                    sep = self.b[self.i:self.i + 1]
                    self.i += 1
                    if sep == close:
                        break
                    if sep != b",":
                        raise ValueError(f"expected , or {close!r} at byte {self.i - 1}")
            node.end = self.i
            return node
        node = JNode("num", self.i, parent, key)
        while self.i < len(self.b) and self.b[self.i] not in b",]} \t\r\n":
            self.i += 1
        node.end = self.i
        node.value = json.loads(self.b[node.start:node.end])
        self.scalars.append(node)
        return node


def json_scalars(body: bytes) -> list[JNode] | None:
    """The scalars and keys of a JSON document with their spans; None when it is not one value."""
    parser = JParser(body)
    try:
        parser.value(None, None)
        parser.ws()
    except (ValueError, IndexError, RecursionError):
        return None
    return parser.scalars if parser.i == len(body) else None


def path_words(texts: list[str]) -> set[str]:
    """The words a path can be, without the marks a list or a mapping puts around one."""
    return {word.lstrip("*").rstrip("*:") for text in texts for word in PATH_WORD.findall(text)}


def json_whole(scalar: JNode) -> set[str]:
    """The strings that stand whole beside a pin: the key it sits under and its siblings' values.

    ``record.json`` as a value names that file; the same word inside a command
    line or a sentence only mentions it.
    """
    if scalar.parent is None:
        return set()
    texts = [scalar.key, *(node.value for _, node in scalar.parent.items
                           if node.kind == "str" and node is not scalar)]
    return {t for t in texts if isinstance(t, str)}


def text_whole(body: bytes, at: int) -> set[str]:
    """The name a line gives a digest when the line holds the two and nothing else."""
    end = body.find(b"\n", at)
    line = body[body.rfind(b"\n", 0, at) + 1:len(body) if end < 0 else end]
    words = [w for w in (t.strip("\"',:*()[]") for t in line.decode("utf-8", "replace").split())
             if w]
    digest = body[at:at + 64].decode("ascii")
    others = [w for w in words if w != digest]
    return set(others) if len(words) == 2 and len(others) == 1 else set()


def json_context(scalar: JNode) -> list[set[str]]:
    """The words around a pin in a JSON document, innermost object first.

    At each level: the key the pin sits under and the string values beside it,
    so {"path": "observed/RUN.json", "sha256": ...}, {"licenseVendored":
    "spec-vendored/LICENSE-x", "licenseDigest": ...} and {"cases/j01/x.json":
    ...} inside {"path": "source/r1", "files": ...} each name their file.
    """
    levels: list[set[str]] = []
    child = scalar
    while child.parent is not None:
        container = child.parent
        texts = [child.value if child.kind == "key" else child.key]
        texts += [node.value for _, node in container.items if node.kind == "str"]
        levels.append(path_words([t for t in texts if isinstance(t, str)]))
        child = container
    return levels


def text_context(body: bytes, at: int) -> list[set[str]]:
    """The words around a pin in a file that is not JSON: its line, its block, the whole file.

    A SHA256SUMS line names its file on the line; a digest in a table of source
    code names it a line away, and the directory the table is read from further
    up the file.
    """
    def line_start(i: int) -> int:
        return body.rfind(b"\n", 0, i) + 1

    def line_end(i: int) -> int:
        end = body.find(b"\n", i)
        return len(body) if end < 0 else end

    start, end = line_start(at), line_end(at)
    block_start, block_end = start, end
    while block_start > 0 and body[line_start(block_start - 1):block_start - 1].strip():
        block_start = line_start(block_start - 1)
    while block_end < len(body) and body[block_end + 1:line_end(block_end + 1)].strip():
        block_end = line_end(block_end + 1)
    return [path_words([chunk.decode("utf-8", "replace")])
            for chunk in (body[start:end], body[block_start:block_end], body)]


def names(word: str, path: str) -> bool:
    """Whether a word names a path: its segments are a run of the path's segments."""
    parts = [p for p in word.split("/") if p not in ("", ".", "..")]
    segments = path.split("/")
    return bool(parts) and any(segments[i:i + len(parts)] == parts
                               for i in range(len(segments) - len(parts) + 1))


def names_file(word: str, path: str) -> bool:
    """Whether a word names a path as a file: its segments end the path's segments."""
    parts = [p for p in word.split("/") if p not in ("", ".", "..")]
    return bool(parts) and path.split("/")[-len(parts):] == parts


def referent(
    candidates: set[str], levels: list[set[str]], whole: set[str], holder: str, others: list[str]
) -> set[str]:
    """The paths among candidates of one digest that one pin is over; empty for another path's.

    The pin's own context decides, innermost first. A pin that has another path
    of the corpus written whole beside it, and nothing there that names a
    candidate, is that path's pin, whatever its value: a reject member that pins
    a digest its own file does not have is not a pin over a file that has it. A
    path inside a longer string can name a candidate and never takes a pin away
    from one. Each level
    that names candidates keeps those, and then the directory the holding file
    sits in decides, since a relative name in a file is read from beside it.
    What is left is either the one file the pin names or the twins it does not
    tell apart. Within a level, the files every naming word agrees on are kept
    (a file name and the directory it is read from together pick one copy); words
    that disagree keep every file any of them names.
    """
    remaining = set(candidates)
    for depth, words in enumerate(levels):
        each = [hits for hits in ({p for p in remaining if names(w, p)} for w in words) if hits]
        hit = set.intersection(*each) or set.union(*each) if each else set()
        if not hit and depth == 0 and any(
                names_file(w, f) for w in whole for f in others if f not in candidates):
            return set()
        remaining = hit or remaining
        if len(remaining) == 1:
            return remaining
    here = holder
    while len(remaining) > 1 and "/" in here:
        here = here.rsplit("/", 1)[0]
        hit = {p for p in remaining if p.startswith(here + "/")}
        remaining = hit or remaining
    return remaining


def occurrences(body: bytes, digest: str) -> list[int]:
    """Where a digest is written as a whole hex word, never as part of a longer one."""
    needle, out = digest.encode("ascii"), []
    at = body.find(needle)
    while at >= 0:
        before = body[at - 1] if at else None
        after = body[at + 64] if at + 64 < len(body) else None
        if before not in HEX and after not in HEX:
            out.append(at)
        at = body.find(needle, at + 1)
    return out


def size_pins(text: bytes, at: int, inside: JNode | None, length: int) -> list[tuple[int, int]]:
    """The byte counts written beside a digest: in its JSON object, or on its line of text.

    A line that writes the old length twice does not say which of the two is the
    byte count, so moving either would be a guess and the script stops.
    """
    if inside is None:
        start = text.rfind(b"\n", 0, at) + 1
        end = text.find(b"\n", at)
        line = text[start:len(text) if end < 0 else end]
        whole = rb"(?<![0-9A-Za-z.])%d(?![0-9A-Za-z.])" % length
        found = [(start + m.start(), start + m.end()) for m in re.finditer(whole, line)]
        if len(found) > 1:
            raise SystemExit(f"FAIL: the line {line[:200]!r} writes {length} {len(found)} times "
                             "beside a digest, and does not say which is the byte count")
        return found
    beside = inside.parent
    if inside.kind != "str" or beside is None:
        return []
    items = list(beside.items)
    if beside.key in DIGEST_KEYS and beside.parent is not None:
        items += beside.parent.items
    return [(node.start, node.end) for key, node in items
            if key in SIZE_KEYS and node.kind == "num" and type(node.value) is int
            and node.value == length]


def listing_of(files: dict[str, str]) -> str:
    return w3cintake.listing_digest(sorted(files.items()))


@functools.cache
def tree_listing(directory: str, folder: str) -> str:
    """The sha256-listing-v1 digest of a directory of the corpus as the repository holds it."""
    return listing_of({p[len(folder) + 1:]: digest_of(p)
                       for p in tracked(directory) if p.startswith(folder + "/")})


@functools.cache
def folders(directory: str) -> list[str]:
    """Every directory of the corpus that holds a tracked file, the corpus itself included."""
    base = where(directory)
    found = {base}
    for path in tracked(directory):
        above = path.rsplit("/", 1)[0]
        while above != base:
            found.add(above)
            above = above.rsplit("/", 1)[0]
    return sorted(found)


Edits = dict[str, list[tuple[int, int, bytes]]]


class Repin:
    """The pins of one swap: what each moved pin says now, and the bytes written.

    ``left`` names files whose digests stay as they are, and ``taken`` moves the
    digests that fit the file alone and that another file's name beside them would keep.
    """

    def __init__(self, farm: Farm, rel: str, old: bytes, new: bytes, *,
                 left: frozenset[str] = frozenset(), taken: bool = False) -> None:
        self.left, self.taken = left, taken
        self.passed_over = False
        self.directory = farm.directory
        self.base = where(farm.directory)
        self.files = tracked(farm.directory)
        self.folders = folders(farm.directory)
        self.written: dict[str, bytes] = {rel: new}
        self.said: dict[str, tuple[str, int]] = {rel: (sha(old), len(old))}
        self.said_dir: dict[str, str] = {}

    def body(self, path: str) -> bytes:
        return self.written[path] if path in self.written else read(path)

    def pinned_as(self, path: str) -> tuple[str, int]:
        return self.said.get(path) or (digest_of(path), len(read(path)))

    def listed_as(self, folder: str) -> str:
        return self.said_dir.get(folder) or tree_listing(self.directory, folder)

    def holders(self, digest: str) -> list[str]:
        needle = digest.encode("ascii")
        return [p for p in self.files if p not in self.left and needle in self.body(p)]

    def named_apart(self, path: str, over: set[str], holder: str, at: int, was: str) -> bool:
        """Whether one written digest is path's own pin; a pin that fits twins stops the script."""
        if path not in over:
            return False
        if len(over) > 1:
            raise SystemExit(
                f"FAIL: {self.directory}: {holder} holds {was} at byte {at}, the digest of "
                f"{sorted(over)}, and names none of them apart, so moving it for {path} "
                "would be a guess")
        return True

    def over(self, twins: set[str], text: bytes, at: int, inside: JNode | None, holder: str,
             others: list[str]) -> set[str]:
        """The paths one written digest is a pin over, read from where it is written."""
        if inside is not None:
            levels, whole = json_context(inside), json_whole(inside)
        else:
            levels, whole = text_context(text, at), text_whole(text, at)
        found = referent(twins, levels, whole, holder, others)
        if not found:
            self.passed_over = True
            if self.taken:
                found = referent(twins, levels, set(), holder, others)
                return found if len(found) == 1 else set()
        return found

    def file_pins(self, path: str, edits: Edits) -> None:
        """Move the pins over one file whose bytes no longer match what its pins say."""
        body = self.body(path)
        was, was_length = self.pinned_as(path)
        if sha(body) == was:
            return
        twins = {p for p in self.files if self.pinned_as(p)[0] == was} | {path}
        count = str(len(body)).encode("ascii")
        for holder in self.holders(was):
            if holder == path:
                continue
            text = self.body(holder)
            scalars = json_scalars(text) or []
            for at in occurrences(text, was):
                inside = next((s for s in scalars if s.start <= at < s.end), None)
                over = self.over(twins, text, at, inside, holder, self.files)
                if self.named_apart(path, over, holder, at, was):
                    spans = [(at, at + 64, sha(body).encode("ascii"))]
                    spans += [(start, end, count)
                              for start, end in size_pins(text, at, inside, was_length)]
                    edits.setdefault(holder, []).extend(spans)
        self.said[path] = (sha(body), len(body))
        self.tree_pins(path, edits)

    def tree_pins(self, path: str, edits: Edits) -> None:
        """Move the sha256-listing-v1 digests over each directory above a changed file."""
        folder = path
        while folder != self.base and "/" in folder:
            folder = folder.rsplit("/", 1)[0]
            was = self.listed_as(folder)
            written = was.encode("ascii") in corpus_hex(self.directory)
            if folder not in self.said_dir and not written:
                continue
            held = [p for p in self.files if p.startswith(folder + "/")]
            now = listing_of({p[len(folder) + 1:]: sha(self.body(p)) for p in held})
            if now == was:
                continue
            twins = {d for d in self.folders if self.listed_as(d) == was} | {folder}
            for holder in self.holders(was):
                text = self.body(holder)
                scalars = json_scalars(text) or []
                for at in occurrences(text, was):
                    inside = next((s for s in scalars if s.start <= at < s.end), None)
                    over = self.over(twins, text, at, inside, holder, self.folders)
                    if self.named_apart(folder, over, holder, at, was):
                        edits.setdefault(holder, []).append((at, at + 64, now.encode("ascii")))
            self.said_dir[folder] = now

    def settle(self, farm: Farm, pending: set[str]) -> None:
        """Move pins round by round until no file's bytes differ from what its pins say."""
        for _ in range(len(self.files) + 1):
            if not pending:
                return
            edits: Edits = {}
            for path in sorted(pending):
                self.file_pins(path, edits)
            for holder, spans in edits.items():
                body = self.body(holder)
                for start, end, value in sorted(set(spans), reverse=True):
                    body = body[:start] + value + body[end:]
                self.written[holder] = body
                farm.write(holder, body)
            pending = set(edits)
        raise SystemExit(f"FAIL: {self.directory}: the pins inside pinned files do not settle")

    def restate(self, farm: Farm, was: str, now: str) -> set[str]:
        """Write the corpus digest anew wherever the corpus writes it, as a whole hex word."""
        moved = set()
        for holder in self.files:
            body = self.body(holder)
            for at in reversed(occurrences(body, was)):
                body = body[:at] + now.encode("ascii") + body[at + 64:]
            if body != self.body(holder):
                self.written[holder] = body
                farm.write(holder, body)
                moved.add(holder)
        return moved


def repin(farm: Farm, rel: str, old: bytes, new: bytes) -> tuple[list[str], str]:
    """Move every pin over an artifact's bytes to its new bytes, inside the corpus copy."""
    return move_pins(farm, Repin(farm, rel, old, new), rel)


def move_pins(farm: Farm, pins: Repin, rel: str) -> tuple[list[str], str]:
    """The re-pin of one swap, and the state the corpus digest ends in.

    A pin over a file is its sha256 written in another file of the corpus, with
    a byte count written beside it in the same JSON object; a sha256-listing-v1
    digest over a directory that holds it; and the corpus digest when the
    corpus's own routine covers it. A pin moves for the file it names: of two
    files with the same bytes only the swapped one's pins move, and a pin that
    does not tell twins apart is refused, never guessed. A file whose bytes a
    moved pin changed has its own pins moved in turn, to a fixed point, and the
    corpus digest is recomputed last and moved wherever the corpus writes it. The
    files changed are returned so the swap can be undone.
    """
    manifest_rel = f"{pins.base}/MANIFEST.json"
    pending, digest_state = {rel}, "unchanged"
    for _ in range(REPIN_ROUNDS):
        pins.settle(farm, pending)
        changed = sorted(set(pins.written) - {rel})
        manifest_body = pins.body(manifest_rel)
        manifest = json.loads(manifest_body)
        declared = str(manifest.get("corpusDigest", ""))
        rewritten = any(p.endswith(".py") for p in changed) and owner(farm.directory) != rel
        routine = farm.root if rewritten else None
        try:
            recomputed = corpus_digest_of(farm.directory, farm.root, manifest, routine=routine)
        except Exception as exc:  # noqa: BLE001 -- the routine read the swapped bytes and failed
            return changed, f"not recomputable over the swapped bytes ({type(exc).__name__})"
        if recomputed == declared:
            return changed, digest_state
        pending, digest_state = pins.restate(farm, declared, recomputed), "recomputed"
    raise SystemExit(f"FAIL: {farm.directory}: the corpus digest over {rel} does not settle")


def native_json(run: Run) -> dict[str, Any]:
    """A run's JSON output, or an empty object when the checker printed none."""
    try:
        value = json.loads(run.stdout)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def traced_to(first: Run, after: Run) -> list[str]:
    """The checks of the baseline whose native line differs in the swapped run.

    No check when the swapped run printed no line for any check: the checker then
    stopped before its checks, and no check read anything.
    """
    before = {m["id"]: m for m in native_json(first)["members"]}
    swapped = {m["id"]: m for m in native_json(after).get("members") or []}
    if not swapped:
        return []
    return sorted(cid for cid, line in before.items() if swapped.get(cid) != line)


def corpus_findings(first: Run, after: Run) -> list[str]:
    """What the swapped run says about the corpus as a whole and the baseline did not.

    A reader checks more than its members: a vendored text still carries the
    sentence a requirement quotes, a source file parses. Such a check answers for
    no member, so it moves no member's line and prints a finding of its own. A
    checker that stops before its first check prints no JSON object, and is
    recorded by its exit code and the last line it prints on stderr.
    """
    before = set(native_json(first).get("findings") or [])
    added = set(native_json(after).get("findings") or []) - before
    if not native_json(after):
        printed = after.stderr.decode("utf-8", "replace").strip()
        said = printed.splitlines()[-1].strip() if printed else "it printed nothing"
        added.add(f"the checker stopped before its first check with exit code {after.code}: {said}")
    return sorted(added)


def trace(directory: str, rel: str, first: Run, after: Run) -> dict[str, list[str]]:
    """What a changed result is traced to; a change nothing accounts for stops the script."""
    found = {"traced-to": traced_to(first, after),
             "corpus-findings": corpus_findings(first, after)}
    named = {key: value for key, value in found.items() if value}
    if not named:
        raise SystemExit(
            f"FAIL: {directory}: swapping {rel} changes the native result, moves no check's "
            f"line and adds no finding (exit {first.code} -> {after.code}); swapped stdout "
            f"began {after.stdout[:300]!r}, stderr {after.stderr[:300]!r}")
    return named


class Reading:
    """Which digests one run of the swap rewrites.

    ``moved`` is off for the file swapped alone; ``left`` and ``taken`` are Repin's.
    """

    def __init__(self, left: frozenset[str] = frozenset(), *, taken: bool = False,
                 moved: bool = True) -> None:
        self.left, self.taken, self.moved = left, taken, moved


class Swapped:
    """One run over the swapped file: its result, the files rewritten, the digest's state.

    ``control`` is the run with the same digests rewritten and the file's old bytes,
    made when the result differs from the baseline given.
    """

    def __init__(self, directory: str, binary: str, farm: Farm, rel: str, reading: Reading,
                 baseline: Run | None = None) -> None:
        old, new = read(rel), swapped_bytes(rel)
        self.changed: list[str] = []
        self.digest, self.passed_over = "unchanged", False
        farm.write(rel, new)
        if reading.moved:
            pins = Repin(farm, rel, old, new, left=reading.left, taken=reading.taken)
            self.changed, self.digest = move_pins(farm, pins, rel)
            self.passed_over = pins.passed_over
        self.run = checker_run(directory, binary, farm.root)
        self.control = self.run
        if baseline is not None and native_result(self.run) != native_result(baseline):
            farm.write(rel, old)
            self.control = checker_run(directory, binary, farm.root)
        farm.restore([rel, *self.changed])


def own_effect(first: Run, after: Run, control: Run) -> bool:
    """Whether the swapped bytes, and not the digests rewritten for them, moved the result.

    The control has the same digests and the file's old bytes, so a line that
    differs from the baseline and from the control differs for the file's bytes.
    """
    rewritten = {m["id"]: m for m in native_json(control).get("members") or []}
    swapped = {m["id"]: m for m in native_json(after).get("members") or []}
    return (any(swapped.get(cid) != rewritten.get(cid) for cid in traced_to(first, after))
            or bool(set(corpus_findings(first, after)) - set(corpus_findings(first, control))))


def swapped_run(directory: str, binary: str, farm: Farm, first: Run,
                rel: str) -> tuple[Run, list[str], str]:
    """One swap: the checker's run over it, the files whose pins moved, the corpus digest's state.

    A digest written in the corpus is a pin only when something compares it with
    the file. A result that moved is the file's when own_effect finds it so. When
    it does not, a member may carry a rewritten digest as data, or a digest that
    stands beside another file's name may be this file's pin after all, and the
    swap runs again under each other reading: a reading under which the swapped
    bytes leave the baseline shows no observed effect, and is the one recorded.
    When every reading moves the result, the file is consumed.
    """
    every = Swapped(directory, binary, farm, rel, Reading(), baseline=first)
    settled = (every.run, every.changed, every.digest)
    if native_result(every.run) == native_result(first):
        return settled
    for reading in readings(every, own_effect(first, every.run, every.control)):
        other = Swapped(directory, binary, farm, rel, reading)
        if native_result(other.run) == native_result(first):
            return other.run, other.changed, other.digest
    return settled


def readings(every: Swapped, its_own: bool) -> list[Reading]:
    """The other readings of the corpus's digests to run a moved result under, in turn.

    A digest passed over for another file's name is moved as well. When the
    result is not the file's own, the file is swapped alone, then with one
    rewritten file left as it was, then with only one rewritten.
    """
    out = [Reading(taken=True)] if every.passed_over else []
    if its_own or not every.changed:
        return out
    whole = frozenset(every.changed)
    each = [frozenset({path}) for path in every.changed]
    left = dict.fromkeys(each + [whole - one for one in each if len(whole) > 2])
    return [*out, Reading(moved=False), *(Reading(one) for one in left)]


def consumption(directory: str, binary: str, farm: Farm, first: Run,
                paths: list[str]) -> list[dict[str, Any]]:
    """The swap-and-re-pin test of 0091, run on every artifact of one corpus."""
    baseline = checker_run(directory, binary, farm.root)
    if (baseline.stdout, baseline.code) != (first.stdout, first.code):
        raise SystemExit(f"FAIL: {directory}: the checker prints other output in the scratch "
                         "copy than in the repository, so a swap there proves nothing")
    out = []
    for rel in paths:
        after, changed, digest_state = swapped_run(directory, binary, farm, first, rel)
        state = "consumed" if native_result(after) != native_result(first) else "no-observed-effect"
        item: dict[str, Any] = {
            "path": rel, "sha256": sha(read(rel)), "serialization": "bytes", "consumed": state,
            "evidence": {
                "test": "swap-and-re-pin",
                "swapped-in": sha(swapped_bytes(rel)),
                "pins-moved": sorted(changed),
                "corpus-digest": digest_state,
                "baseline": native_result(first),
                "swapped": native_result(after),
            },
        }
        if state == "consumed":
            item["evidence"].update(trace(directory, rel, first, after))
        out.append(item)
    return out


def refused_by(document: dict[str, Any], farm: Farm) -> None:
    """For each no-observed-effect artifact, the grounds that refuse its swap, its pin staying."""
    unobserved = [a for a in document["artifacts"] if a["consumed"] == "no-observed-effect"]
    for item in unobserved:
        item["evidence"]["refused-by"] = [w3cintake.G[2]]
    if w3cintake.rejections(document, str(farm.root)):
        raise SystemExit(f"FAIL: {farm.directory}: the record is refused in the scratch copy "
                         f"before any swap: {w3cintake.rejections(document, str(farm.root))}")
    for item in unobserved:
        farm.write(item["path"], swapped_bytes(item["path"]))
        found = w3cintake.rejections(document, str(farm.root))
        farm.restore([item["path"]])
        if not found:
            raise SystemExit(f"FAIL: {item['path']} swapped with its pin left in place is "
                             "refused under no ground")
        item["evidence"]["refused-by"] = found


DELEGATION_LINE = re.compile(r"^answered (\d+) of (\d+) cases$", re.ASCII)
GATEWAY_LINE = DELEGATION_LINE
REGISTRATION_LINE = re.compile(r"^CLASSIFICATION_PASS (\d+) generated cases; ", re.ASCII)
SCITT_LINE = re.compile(r"^OK (\d+) accept, (\d+) reject, (\d+) indeterminate, ", re.ASCII)


#: Corpora whose checker prints one summary line and whose manifest declares the counts:
#: the summary line and the verdict each manifest count names. The line's case total must
#: equal the manifest's counts added up, and a line that names two numbers (answered N of
#: M) must have answered every case.
MANIFEST_COUNTED: dict[str, tuple[re.Pattern[str], dict[str, str]]] = {
    DELEGATION: (DELEGATION_LINE, {"accept": "allow", "reject": "deny"}),
    FILE_JOIN: (DELEGATION_LINE, {"accept": "accept", "reject": "reject"}),
    GATEWAY: (GATEWAY_LINE, {"accept": "allow", "reject": "deny",
                             "indeterminate": "not_established"}),
    REGISTRATION: (REGISTRATION_LINE, {"accept": "registration_credit",
                                       "reject": "no_registration_credit"}),
    HOLDER_BOUND: (DELEGATION_LINE, {"accept": "accept", "reject": "reject"}),
    ASSURANCE: (DELEGATION_LINE, {"accept": "accept", "reject": "reject"}),
    DESTINATION_EXCHANGE: (DELEGATION_LINE, {"accept": "accept", "reject": "reject"}),
}


def summary_line(
    directory: str, pattern: re.Pattern[str], output: str
) -> tuple[str, re.Match[str]]:
    line = output.rstrip("\n")
    match = pattern.match(line)
    if match is None:
        raise SystemExit(f"FAIL: {directory} printed no summary line: {output!r}")
    return line, match


def manifest_counted(directory: str, output: str) -> dict[str, Any]:
    pattern, verdicts = MANIFEST_COUNTED[directory]
    line, match = summary_line(directory, pattern, output)
    declared = json.loads(read(f"{where(directory)}/MANIFEST.json"))["counts"]
    missing = [name for name in verdicts.values() if name not in declared]
    if missing:
        raise SystemExit(f"FAIL: {directory} manifest counts lack {missing!r}: {declared!r}")
    counts = {verdict: declared[name] for verdict, name in verdicts.items()}
    if int(match[1]) != sum(counts.values()):
        raise SystemExit(f"FAIL: {directory} summary counts {match[1]} cases, "
                         f"its manifest declares {sum(counts.values())}")
    if pattern.groups > 1 and match[1] != match[2]:
        raise SystemExit(f"FAIL: {directory} answered {match[1]} of {match[2]} cases")
    return {"line": line, "total": int(match[1]), "counts": counts}


def aggregate_of(directory: str, text: Run) -> dict[str, Any]:
    output = text.stdout.decode("utf-8")
    if directory in MANIFEST_COUNTED:
        return manifest_counted(directory, output)
    if directory == SCITT:
        line, match = summary_line(SCITT, SCITT_LINE, output)
        counts = {"accept": int(match[1]), "reject": int(match[2]),
                  "indeterminate": int(match[3])}
        return {"line": line, "total": sum(counts.values()), "counts": counts}
    parsed = w3cintake.parse_summary(output)
    if parsed is None:
        raise SystemExit(f"FAIL: aee-verify {directory} printed no summary: {output!r}")
    line, total, counts = parsed
    return {"line": line, "total": total, "counts": counts}


# --------------------------------------------------------------------------
# The record.
# --------------------------------------------------------------------------


def listing(paths: list[str]) -> str:
    return w3cintake.source_listing(str(REPO), paths) or ""


def checker(directory: str, runs: tuple[Run, Run, Run]) -> dict[str, Any]:
    if directory in PYTHON_CHECKERS:
        source, deps = [python_script(directory)], PYTHON_DEPENDENCIES
        if directory == FILE_JOIN:
            source.extend(f"packaging/agent_evidence_vectors/{name}.py"
                          for name in ("__init__", "filejoin", "boundedrun", "strictjson"))
        name, runtime = python_script(directory), {
            "name": "cpython", "version": ".".join(map(str, PYTHON_RUNTIME)),
        }
        build = "uv sync --locked --extra generators"
    else:
        source, deps = go_source(), GO_DEPENDENCIES
        name, runtime = "aee-verify", {"name": "go", "version": GO_RUNTIME}
        build = "go build -o aee-verify ./cmd/aee-verify"
    return {
        "name": name,
        "revision": {"kind": "source-listing", "paths": source,
                     "serialization": "sha256-listing-v1", "sha256": listing(source)},
        "commands": [build] + [run.shown for run in runs],
        "runtime": runtime,
        "dependencies": [{"path": d, "sha256": sha(read(d)), "serialization": "bytes"}
                         for d in deps],
        "helpers": [],
        "relationship": "same-implementation",
        "shared-verification-code": source,
    }


def non_author_runs(directory: str, digest: str) -> list[dict[str, Any]]:
    if directory not in RELEASE_0176:
        return []
    depth, result = INDEPENDENT_DEPTH.get(directory, STRUCTURE_ONLY)
    return [{
        "operator": "Guigui Wang, Correctover (not an author of this repository)",
        "reader": INDEPENDENT_READER,
        "revision": {"kind": "git-commit", "value": INDEPENDENT_REVISION},
        "relationship": "reference-derived",
        "shared-verification-code": [],
        "basis": "its README: the reference source is read only to derive the rules, and "
                 "no reference code is imported, executed or copied",
        "list-message": "https://lists.w3.org/Archives/Public/public-agent-conformance/"
                        "2026Oct/0041.html",
        "release": "0.17.6",
        "corpus-digest": RELEASE_0176[directory],
        "covers-these-bytes": RELEASE_0176[directory] == digest,
        "depth": depth,
        "result": result,
    }]


def specification_readers(directory: str) -> list[dict[str, Any]]:
    if directory != "vectors-w3c-report":
        return []
    return [{
        "reader": "readers/w3c-report-rs",
        "operator": "an author of this repository",
        "basis": "written from the v0.1 text and the corpus with no code path shared with the "
                 "Go and Python readers (docs/research/w3c-reader-independence.md)",
        "run": "every pull request: scripts/w3c-rails-parity-test.py diffs its output with "
               "the other two readers over the corpus and mutated copies",
    }]


def scope(suite: str, name: str, total: int, covered: bool, signed: bool) -> dict[str, Any]:
    leaves = [
        "whether an implementation written from the specification, run by someone other "
        "than an author, reaches the same verdicts",
    ]
    if not signed:
        leaves.append(f"whether {DIGESTS} is a list a release signed: the signature beside it "
                      "does not verify over these bytes, so the anchor is a located line, "
                      "not a verified one")
    if not covered:
        leaves.append("whether a re-run by someone other than an author on these exact "
                      "bytes agrees; none is on the record for them")
    return {
        "establishes": [f"{name}, at the source listing named here, judges each of the "
                        f"{total} pinned members of {suite} as its manifest declares"],
        "leaves-open": leaves,
        "does-not-claim": list(w3cintake.SCOPE_LIMITS),
    }


def list_is_signed() -> bool:
    """Whether the digest list on disk verifies under the release key beside it.

    A candidate tree carries the previous release's signature over a list that
    has since changed, so its records name an unsigned digest-list line. The
    release commit signs the list, and the records regenerated in that commit
    name a signed digest list, which the intake checker then verifies.
    """
    key = w3cintake.ed25519_public_key(read(PUBLIC_KEY))
    signature = w3cintake.signature_bytes(read(SIGNATURE))
    return key is not None and signature is not None and w3cintake.ed25519_verify(
        key, read(DIGESTS), signature)


def anchor(directory: str, digest: str) -> dict[str, Any]:
    """The digest-list line for this corpus, named the way the list names it.

    The list's column is ``<id>/MANIFEST.json`` whatever directory the corpus
    sits in (scripts/release-digests.py, pin P5), so the anchor carries that
    name; the record's ``manifest.path`` carries the directory, and the intake
    checker ties the two (W3C-I-022) and reads the bytes at the path.
    """
    routine = owner(directory)
    out: dict[str, Any] = {
        "kind": "digest-list-line",
        "reference": {"uri": f"{REPOSITORY}/blob/main/{DIGESTS}", "path": DIGESTS},
        "manifest": f"{directory}/MANIFEST.json",
        "sha256": digest,
        "serialization": "corpus-routine",
        "routine": f"corpus_digest in {routine}",
        "routine-file": routine,
        "verdicts": {"availability-failure": "inconclusive", "integrity-failure": "fail"},
    }
    if list_is_signed():
        out["kind"] = "signed-digest-list"
        out["signature"] = {"path": SIGNATURE, "key": PUBLIC_KEY,
                            "key-sha256": sha(read(PUBLIC_KEY)), "scheme": "ed25519",
                            "serialization": "bytes"}
    return out


def record(
    directory: str, suite: str, digest: str, runs: tuple[Run, Run, Run],
    artifacts: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, bytes]]:
    first, second, text = runs
    for run in runs:
        if run.stderr:
            raise SystemExit(f"FAIL: {run.shown} wrote to stderr: {run.stderr[:200]!r}")
    try:
        native = json.loads(first.stdout)
    except ValueError as error:
        raise SystemExit(
            f"FAIL: {first.shown} exited {first.code} and its stdout is not JSON ({error}); "
            f"stdout began {first.stdout[:200]!r}") from error
    manifest_path = f"{where(directory)}/MANIFEST.json"
    manifest = json.loads(read(manifest_path))
    if manifest.get("corpusDigest") != digest:
        raise SystemExit(f"FAIL: {manifest_path} declares a digest {DIGESTS} does not list")
    pop = population(directory, manifest)
    ids = [m["id"] for m in pop["members"]]
    native_ids = [m["id"] for m in native["members"]]
    if sorted(native_ids) != sorted(ids):
        raise SystemExit(f"FAIL: {directory}: the checker returned other members than the "
                         "manifest lists")
    stem = directory
    cases_rel, text_rel = f"{NATIVE}/{stem}.json", f"{NATIVE}/{stem}.txt"
    files = {cases_rel: first.stdout, text_rel: text.stdout}
    checks = [
        {"check": m["id"], "state": "fail" if m.get("findings") else "pass",
         "native": {"verdict": m["kind"], "reasons": m.get("findings", [])}}
        for m in native["members"]
    ]
    entries = {member_id(e): e for e in manifest["vectors"]}
    refusals = []
    for check in checks:
        if check["native"]["verdict"] in REFUSAL_VERDICTS or check["state"] == "fail":
            entry = entries[check["check"]]
            fields = {k: entry[k] for k in RULE_FIELDS if k in entry}
            if not fields:
                fields = {"group": str(Path(str(entry.get("path", ""))).parent)}
            rule = "the corpus reader's rule for this member, as its manifest entry states it: " + \
                json.dumps(fields, sort_keys=True, separators=(",", ":"))
            refusals.append({"check": check["check"], "rule": rule,
                             "inputs": [f"member:{check['check']}", f"check:{check['check']}"]})
    member_paths = [(f["path"], f["sha256"]) for m in pop["members"] for f in m["files"]]
    manifest_sha = sha(read(manifest_path))
    is_scitt = directory in PYTHON_CHECKERS
    name = python_script(directory) if is_scitt else "aee-verify"
    nonauthor = non_author_runs(directory, digest)
    covered = any(r["covers-these-bytes"] for r in nonauthor)
    observations: list[dict[str, Any]] = [
        {"id": "native-json", "carry": "referenced", "reference": {
            "path": cases_rel, "sha256": sha(first.stdout), "serialization": "bytes"}},
        {"id": "native-text", "carry": "referenced", "reference": {
            "path": text_rel, "sha256": sha(text.stdout), "serialization": "bytes"}},
        {"id": "stderr", "carry": "carried", "carried": ""},
    ]
    stable = sha(first.stdout) == sha(second.stdout)
    result: dict[str, Any] = {
        "format": w3cintake.FORMAT,
        "suite": suite,
        "boundary": {"root": where(directory), "complete": True,
                     "member-locations": pop["locations"]},
        "manifest": {"closed": True, "path": manifest_path, "sha256": manifest_sha, "ids": ids},
        "members": pop["members"],
        "pin-serialization": "bytes",
        "corpus-digest": {
            "serialization": "sha256-listing-v1",
            "sha256": w3cintake.listing_digest(
                member_paths + [(a["path"], a["sha256"]) for a in artifacts]
                + [(manifest_path, manifest_sha)]),
        },
        "selector": {"language": "id-glob", "expression": "*", "require": "at-least-one",
                     "selected": ids, "matched": len(ids)},
        "checks": checks,
        "aggregate": aggregate_of(directory, text),
        "exit-code": first.code,
        "exit-rule": "zero-iff-every-check-passes",
        "state": "pass" if all(c["state"] == "pass" for c in checks) else "fail",
        "refusal-verdicts": REFUSAL_VERDICTS,
        "refusals": refusals,
        "native": {"format": "corpus-result-json-v1", "cases": "native-json",
                   "summary": None if is_scitt else "native-text",
                   "process-status": {"exit-code": first.code}},
        "observations": observations,
        "artifacts": artifacts,
        "anchor": anchor(directory, digest),
        "checker": checker(directory, runs),
        "specification-readers": specification_readers(directory),
        "non-author-runs": nonauthor,
        "canonicalization": {"encoding": "jcs-sha256"},
        "byte-identity": {"pins": len(member_paths), "serialization": "bytes"},
        "replay-stability": {
            "state": "stable" if stable else "varies",
            "ordering": "emission-order",
            "seed": "PYTHONHASHSEED=0" if is_scitt else None,
            "cause": None,
            "runs": [{"process": "run-1", "sha256": sha(first.stdout)},
                     {"process": "run-2", "sha256": sha(second.stdout)}],
        },
        "exposure": "visible",
        "faults": [],
        "relaxed-controls": [],
        "scope": scope(suite, name, len(ids), covered, list_is_signed()),
    }
    return result, files


def render(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def corpus_files(binary: str, directory: str, suite: str, digest: str,
                 paths: list[str]) -> dict[str, bytes]:
    """Every file one corpus's record is made of: the record and its native outputs.

    Reads only the repository and writes only into this corpus's own scratch
    copy, so corpora can run side by side.
    """
    if directory in PYTHON_CHECKERS:
        runs = python_runs(directory)
    else:
        runs = go_runs(binary, directory)
    natives = {f"{NATIVE}/{directory}.json": runs[0].stdout,
               f"{NATIVE}/{directory}.txt": runs[2].stdout}
    farm = Farm(directory, natives)
    try:
        artifacts = consumption(directory, binary, farm, runs[0], paths)
        document, files = record(directory, suite, digest, runs, artifacts)
        refused_by(document, farm)
    finally:
        farm.close()
    return {f"{OUT}/{directory}.intake.json": render(document), **files}


def workers(corpora_count: int) -> int:
    """How many corpora run at once: one per core this process may use, at most JOBS_MAX.

    The run is one checker process after another (2365 on the 3 Dec 2026 tree)
    and the corpora share nothing, so the cores a run is given decide how long
    it takes. INTAKE_JOBS=1 gives the serial run back, for a caller that already
    owns the machine's parallelism.
    """
    asked = os.environ.get("INTAKE_JOBS")
    width = int(asked) if asked else min(os.process_cpu_count() or 1, JOBS_MAX)
    return max(1, min(width, corpora_count))


def build() -> dict[str, bytes]:
    if sys.version_info[:2] != PYTHON_RUNTIME:
        raise SystemExit(f"FAIL: run under CPython {PYTHON_RUNTIME[0]}.{PYTHON_RUNTIME[1]}; "
                         "the SCITT record names that runtime")
    version = subprocess.run(["go", "version"], capture_output=True, text=True, check=True)
    if f"go{GO_RUNTIME}." not in version.stdout:
        raise SystemExit(f"FAIL: run under Go {GO_RUNTIME}; found {version.stdout.strip()}")
    scratch = tempfile.mkdtemp(prefix="intake-records-")
    try:
        binary = os.path.join(scratch, "aee-verify")
        subprocess.run(["go", "build", "-o", binary, "./cmd/aee-verify"], cwd=REPO, check=True)
        listed = corpora()
        plans = []
        for directory, suite, digest in listed:
            manifest = json.loads(read(f"{where(directory)}/MANIFEST.json"))
            paths = artifact_paths(directory, population(directory, manifest))
            # A digest routine is loaded, as it always was, in corpus order and by the corpora that
            # swap an artifact: a routine puts its own directory on sys.path, so the order it loads
            # in is part of what it imports, and threads must not decide it.
            if paths:
                corpus_routine(directory)
            plans.append((directory, suite, digest, paths))
        out: dict[str, bytes] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers(len(plans))) as pool:
            futures = [pool.submit(corpus_files, binary, *plan) for plan in plans]
            # Joined in list order, so the first refusal reported is the first corpus's, as in a
            # serial run.
            for future in futures:
                out.update(future.result())
        return out
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def on_disk() -> dict[str, bytes]:
    root = REPO / OUT
    if not root.is_dir():
        return {}
    return {p.relative_to(REPO).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def admitted(written: dict[str, bytes]) -> int:
    """Read every record back with the intake checker, the repository as its root.

    It runs on the tree after the native outputs are on disk, because a record's
    claims about bytes are checked against the bytes, not against this script.
    """
    refused = 0
    for rel in sorted(r for r in written if r.endswith(".intake.json")):
        found = w3cintake.evaluate(json.loads(written[rel]), str(REPO))
        if found:
            refused += 1
            print(f"FAIL: the intake checker refuses {rel}: {found}", file=sys.stderr)
    return refused


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    fresh = build()
    if args.check:
        current = on_disk()
        if fresh != current:
            for rel in sorted(set(fresh) | set(current)):
                if fresh.get(rel) != current.get(rel):
                    print(f"FAIL: {rel} is not what a run writes now", file=sys.stderr)
            print("Regenerate with: uv run --locked --extra generators python "
                  "scripts/gen-intake-records.py (a change to the checker's source, a "
                  "corpus or a manifest changes the records)", file=sys.stderr)
            return 1
        if admitted(fresh):
            return 1
        print(f"OK {sum(1 for r in fresh if r.endswith('.intake.json'))} intake records, "
              "each admitted by the intake checker under the repository root")
        return 0
    shutil.rmtree(REPO / OUT, ignore_errors=True)
    for rel, body in fresh.items():
        path = REPO / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    if admitted(fresh):
        return 1
    print(f"wrote {sum(1 for r in fresh if r.endswith('.intake.json'))} intake records, "
          "each admitted by the intake checker under the repository root")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
