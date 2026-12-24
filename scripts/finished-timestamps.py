#!/usr/bin/env python3
"""Keep the finished OpenTimestamps proof of every corpus release.

A release is tagged minutes after `ots stamp` returns, so the proof inside a tag
is normally a pending one: calendars hold the digest and no Bitcoin block is
named. The tag cannot change. The finished proof is therefore kept beside it, on
the default branch, one file per release tag:

    release/timestamps/<tag>/CORPUS-DIGESTS.txt.sig.ots

A release whose own tag already carries a finished proof needs no file here.

FINISHED MEANS A BLOCK IS NAMED, NOT THAT IT WAS CHECKED. A finished proof holds
at least one Bitcoin attestation: a block height and the Merkle root that block
must have. Nothing here reads a block header, so nothing here says the block
agrees. `ots verify` against a Bitcoin node says that; `ots --no-bitcoin verify`
prints the height and the root to compare by hand.

  finished-timestamps.py fetch OUT    ask the calendars about every release that
                                      has no finished proof, and write what is
                                      finished under OUT (network)
  finished-timestamps.py add IN       copy new proofs from IN into
                                      release/timestamps/, replacing nothing
  finished-timestamps.py check        hold every kept proof to its tag (offline)
  finished-timestamps.py status       one line per release tag (offline)

`fetch` and `check` read proofs through the `ots` command and tags through git,
and refuse when either is missing. `add` needs neither.

Exit 0 on success, 1 on a refusal, 2 when a tool or a tag is missing. `fetch`
exits 0 for a pending proof, and 1 when no calendar answered for a release or its
own proof could not be read, after it has written what the others gave.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SIGNATURE = "release/CORPUS-DIGESTS.txt.sig"
PROOF = f"{SIGNATURE}.ots"
KEPT = "release/timestamps"
NAME = Path(PROOF).name
#: The corpus release tag. A part's tag carries a prefix and has no digest list of its own.
TAG = re.compile(r"v\d+\.\d+\.\d+")
#: What `ots upgrade` prints for a calendar that answered and has no block yet.
ANSWERED = re.compile(
    r"Pending confirmation|waiting for \d+ confirmations|not found", re.IGNORECASE
)


class Refusal(Exception):
    """A proof or a path that must not be kept."""


class Missing(Exception):
    """A tool or a tag that has to exist before anything can be said."""


def git(*args: str) -> bytes | None:
    done = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, check=False)
    return done.stdout if done.returncode == 0 else None


def release_tags() -> list[str]:
    """Every corpus release tag whose tree carries a proof, oldest version first."""
    listed = (git("tag", "--list", "v*") or b"").decode().split()
    tags = [
        tag
        for tag in listed
        if TAG.fullmatch(tag) and git("cat-file", "-e", f"{tag}:{PROOF}") is not None
    ]
    if not tags:
        raise Missing("this clone holds no release tag with a proof; run `git fetch --tags` first")
    return sorted(tags, key=lambda tag: tuple(int(part) for part in tag[1:].split(".")))


def signature_digest(tag: str) -> str:
    """The digest a proof for this tag must be over: sha256 of the raw signature bytes."""
    encoded = git("show", f"{tag}:{SIGNATURE}")
    if encoded is None:
        raise Missing(f"{tag}: no tag of that name in this clone carries {SIGNATURE}")
    return hashlib.sha256(base64.b64decode(encoded)).hexdigest()


def ots(*args: str) -> subprocess.CompletedProcess[str]:
    if shutil.which("ots") is None:
        raise Missing("ots is not on PATH, so no proof was read")
    return subprocess.run(["ots", *args], capture_output=True, text=True, check=False)


def blocks(proof: Path, digest: str) -> list[int]:
    """The Bitcoin block heights a proof names, once it is known to cover this digest."""
    done = ots("info", str(proof))
    if done.returncode != 0:
        raise Refusal(f"{proof.name}: ots cannot read it: {done.stderr.strip()[:200]}")
    carried = re.search(r"^File sha256 hash: ([0-9a-f]{64})$", done.stdout, re.MULTILINE)
    if carried is None or carried.group(1) != digest:
        raise Refusal("the proof is over other bytes than this release's signature")
    heights = re.findall(r"BitcoinBlockHeaderAttestation\((\d+)\)", done.stdout)
    return sorted({int(height) for height in heights})


def tagged_blocks(tag: str, scratch: Path) -> tuple[Path, list[int]]:
    """The proof the tag carries, written out, and the blocks it already names."""
    raw = git("show", f"{tag}:{PROOF}")
    if raw is None:
        raise Missing(f"{tag}: {PROOF} is not in the tag")
    proof = scratch / tag / NAME
    proof.parent.mkdir(parents=True)
    proof.write_bytes(raw)
    return proof, blocks(proof, signature_digest(tag))


def named(heights: list[int]) -> str:
    return "Bitcoin block " + ", ".join(str(height) for height in heights)


def finish(tag: str, out: Path, scratch: Path) -> bool:
    """Ask the calendars about one release; False when nothing was learned about it."""
    proof, heights = tagged_blocks(tag, scratch)
    if heights:
        return True
    done = ots("upgrade", str(proof))
    output = (done.stdout + done.stderr).strip()
    heights = blocks(proof, signature_digest(tag))
    if heights:
        target = out / tag / NAME
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(proof, target)
        print(f"{tag}: finished, names {named(heights)}")
        return True
    answered = ANSWERED.search(output) is not None
    print(f"{tag}: {'pending' if answered else 'no calendar answered'}\n{output}")
    return answered


def fetch(out: Path) -> int:
    """Finish what can be finished. One release that fails never hides another."""
    failed = []
    with tempfile.TemporaryDirectory() as raw:
        for tag in release_tags():
            if (REPO / KEPT / tag / NAME).is_file():
                continue
            try:
                learned = finish(tag, out, Path(raw))
            except Refusal as refusal:
                print(f"{tag}: refused: {refusal}")
                learned = False
            if not learned:
                failed.append(tag)
    if failed:
        names = ", ".join(failed)
        print(f"finished-timestamps: nothing learned about {names}; see above", file=sys.stderr)
        return 1
    return 0


def add(source: Path) -> int:
    """Copy proofs in by name. Reads no proof, so it can run where nothing is installed."""
    planned = []
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            raise Refusal(f"{path.relative_to(source)}: a symlink")
        if path.is_dir():
            continue
        tag, *rest = path.relative_to(source).parts
        if not TAG.fullmatch(tag) or rest != [NAME]:
            raise Refusal(f"{path.relative_to(source)}: not <release tag>/{NAME}")
        target = REPO / KEPT / tag / NAME
        if target.exists():
            raise Refusal(f"{KEPT}/{tag}: a finished proof is kept, and it is never replaced")
        planned.append((path, target))
    for path, target in planned:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        print(f"added {target.relative_to(REPO)}")
    return 0


def check() -> int:
    """Every kept file is a finished proof over the signature inside the tag it is named for."""
    errors = []
    root = REPO / KEPT
    files = sorted(path for path in root.rglob("*") if not path.is_dir()) if root.is_dir() else []
    for path in files:
        relative = path.relative_to(root)
        try:
            tag, *rest = relative.parts
            if path.is_symlink() or not TAG.fullmatch(tag) or rest != [NAME]:
                raise Refusal(f"not a regular file at <release tag>/{NAME}")
            if not blocks(path, signature_digest(tag)):
                raise Refusal("the proof names no Bitcoin block, so it is still pending")
        except Refusal as refusal:
            errors.append(f"{KEPT}/{relative}: {refusal}")
    if errors:
        print("finished-timestamps: refused:", *errors, sep="\n  ", file=sys.stderr)
        return 1
    print(
        f"OK: {len(files)} kept proof(s), each over its tag's signature and naming a "
        "Bitcoin block. No block was read."
    )
    return 0


def status() -> int:
    with tempfile.TemporaryDirectory() as raw:
        for tag in release_tags():
            kept = REPO / KEPT / tag / NAME
            _, heights = tagged_blocks(tag, Path(raw))
            where = "in the tag"
            if kept.is_file():
                heights, where = blocks(kept, signature_digest(tag)), f"in {KEPT}/{tag}"
            print(f"{tag}: {f'names {named(heights)}, {where}' if heights else 'pending'}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("fetch").add_argument("out", type=Path)
    commands.add_parser("add").add_argument("source", type=Path)
    commands.add_parser("check")
    commands.add_parser("status")
    args = parser.parse_args()
    try:
        if args.command == "fetch":
            return fetch(args.out)
        if args.command == "add":
            return add(args.source)
        return check() if args.command == "check" else status()
    except Refusal as refusal:
        print(f"finished-timestamps: refused: {refusal}", file=sys.stderr)
        return 1
    except Missing as missing:
        print(f"finished-timestamps: {missing}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
