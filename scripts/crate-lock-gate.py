#!/usr/bin/env python3
"""Refuse a Cargo.lock that names a path dependency at a version its manifest no longer has.

Bumping a crate's version rewrites that crate's Cargo.toml and its own Cargo.lock. Every other
lock file in the repository that depends on the crate by path (a wasm binding, a Go interop
probe, a reader) still lists the old version, and the first command that runs with `--locked`
fails. That is how jcs-admit 0.1.4 to 0.1.5 turned a merge group red on 2 December 2026: two
nested lock files were left at 0.1.4, so `cargo clippy --locked` failed in job jcs_admit_npm,
after the change had taken a queue slot.

This gate reads the answer without cargo, a registry or a network. For every Cargo.lock beside a
Cargo.toml it follows each `path = ...` dependency of that manifest (and every member of its own
workspace), and requires the lock to list the crate it reaches under the version the crate's
manifest declares today. A crate the lock lacks, or lists only from a registry, counts as stale
too: `cargo --locked` refuses both. The check is a subset of what cargo checks, so a pass here is
not a promise that a build succeeds; a fail is always one that `cargo --locked` would also refuse.

    python3 scripts/crate-lock-gate.py [--root DIR]

Exit 0 when every lock agrees; 1 when any lock is stale (each finding prints the lock, the crate
and both versions); 2 when a manifest or a lock could not be read. A file that cannot be read is
never counted as agreeing.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({"target", "node_modules", ".git"})
#: The dependency tables that put a crate into a lock when it is a dependency of a dependency.
NORMAL = ("dependencies", "build-dependencies")
#: A manifest that owns the lock also puts its dev-dependencies into it.
OWN = NORMAL + ("dev-dependencies",)


class Unreadable(Exception):
    """A manifest or a lock file that cannot be read or parsed."""


def read_toml(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise Unreadable(f"{path}: {exc}") from exc


def lock_files(root: Path) -> list[Path]:
    """Every Cargo.lock under root, outside build output and vendored trees, in path order."""
    found = [
        p
        for p in root.rglob("Cargo.lock")
        if not SKIP_DIRS.intersection(p.relative_to(root).parts[:-1])
    ]
    return sorted(found)


def workspace_of(manifest: Path, root: Path) -> tuple[Path, dict[str, Any]] | None:
    """The nearest ancestor manifest (at or below root) that declares a [workspace], if any."""
    for parent in manifest.parent.parents:
        candidate = parent / "Cargo.toml"
        if candidate.is_file():
            document = read_toml(candidate)
            if "workspace" in document:
                return candidate, document
        if parent == root:
            break
    return None


def package_identity(manifest: Path, document: dict[str, Any], root: Path) -> tuple[str, str]:
    """(name, version) of the package a manifest declares, resolving an inherited version."""
    package = document.get("package")
    if not isinstance(package, dict) or "name" not in package:
        raise Unreadable(f"{manifest}: a path dependency with no [package] name")
    version = package.get("version")
    if isinstance(version, dict) and version.get("workspace") is True:
        owner = workspace_of(manifest, root)
        shared = (owner[1].get("workspace") or {}).get("package") or {} if owner else {}
        version = shared.get("version")
    if not isinstance(version, str):
        raise Unreadable(f"{manifest}: the package version cannot be read")
    return str(package["name"]), version


def dependency_tables(document: dict[str, Any], kinds: tuple[str, ...]) -> Iterator[dict[str, Any]]:
    """Each named dependency table, at the top level and under every [target.*]."""
    scopes = [document] + [
        t for t in (document.get("target") or {}).values() if isinstance(t, dict)
    ]
    for scope in scopes:
        for kind in kinds:
            table = scope.get(kind)
            if isinstance(table, dict):
                yield table


def path_targets(
    manifest: Path, document: dict[str, Any], kinds: tuple[str, ...], root: Path
) -> list[Path]:
    """Manifests this manifest reaches by `path`, directly (a workspace dependency resolved)."""
    inherited: dict[str, Any] = {}
    if any(
        isinstance(spec, dict) and spec.get("workspace") is True
        for table in dependency_tables(document, kinds)
        for spec in table.values()
    ):
        owner = workspace_of(manifest, root)
        inherited = ((owner[1].get("workspace") or {}).get("dependencies") or {}) if owner else {}
        base = owner[0].parent if owner else manifest.parent
    else:
        base = manifest.parent
    targets: list[Path] = []
    for table in dependency_tables(document, kinds):
        for key, spec in table.items():
            if isinstance(spec, dict) and spec.get("workspace") is True:
                spec, where = inherited.get(key), base
            else:
                where = manifest.parent
            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                targets.append((where / spec["path"] / "Cargo.toml").resolve())
    return targets


def members_of(manifest: Path, document: dict[str, Any]) -> list[Path]:
    """The member manifests a [workspace] lists, patterns expanded."""
    found: list[Path] = []
    for pattern in (document.get("workspace") or {}).get("members") or []:
        found.extend(sorted(p / "Cargo.toml" for p in manifest.parent.glob(pattern)))
    return found


def reachable(manifest: Path, root: Path) -> dict[Path, tuple[str, str]]:
    """Every package the lock beside `manifest` must list by path: path -> (name, version)."""
    result: dict[Path, tuple[str, str]] = {}
    queue: list[tuple[Path, bool]] = [(manifest.resolve(), True)]
    while queue:
        current, owner = queue.pop()
        if current in result:
            continue
        if not current.is_file():
            raise Unreadable(f"{current}: a path dependency whose Cargo.toml is not there")
        document = read_toml(current)
        if "package" in document:
            result[current] = package_identity(current, document, root)
        else:
            result.setdefault(current, ("", ""))
        kinds = OWN if owner else NORMAL
        queue += [(t, False) for t in path_targets(current, document, kinds, root)]
        if owner:
            queue += [(m.resolve(), True) for m in members_of(current, document)]
    return {path: ident for path, ident in result.items() if ident[0]}


def locked_versions(lock: Path) -> dict[str, list[str]]:
    """name -> versions the lock lists with no source, which is how cargo writes a path crate."""
    document = read_toml(lock)
    listed: dict[str, list[str]] = {}
    for entry in document.get("package") or []:
        if isinstance(entry, dict) and "source" not in entry:
            listed.setdefault(str(entry.get("name")), []).append(str(entry.get("version")))
    return listed


def check_lock(lock: Path, root: Path) -> tuple[list[str], int]:
    """(findings, packages compared) for one lock file beside its manifest."""
    manifest = lock.parent / "Cargo.toml"
    if not manifest.is_file():
        return [f"{lock.relative_to(root)}: a Cargo.lock with no Cargo.toml beside it"], 0
    listed = locked_versions(lock)
    findings: list[str] = []
    wanted = reachable(manifest, root)
    for path, (name, version) in sorted(wanted.items(), key=lambda item: item[1]):
        have = listed.get(name)
        where = f"{lock.relative_to(root)}: {name}"
        manifest_name = path.relative_to(root) if path.is_relative_to(root) else path
        if have is None:
            findings.append(
                f"{where} is not listed as a path crate; {manifest_name} declares {version}"
            )
        elif version not in have:
            findings.append(
                f"{where} is {', '.join(have)} in the lock but {manifest_name} declares {version}"
            )
    return findings, len(wanted)


def run(root: Path) -> int:
    findings: list[str] = []
    compared = 0
    locks = lock_files(root)
    try:
        for lock in locks:
            lock_findings, count = check_lock(lock, root)
            findings += lock_findings
            compared += count
    except Unreadable as exc:
        print(f"crate-lock-gate: cannot read: {exc}", file=sys.stderr)
        return 2
    for line in findings:
        print(f"crate-lock-gate: STALE {line}")
    print(
        f"crate-lock-gate: {len(locks)} lock files, {compared} path crates compared, "
        f"{len(findings)} stale"
    )
    if findings:
        print(
            "crate-lock-gate: regenerate each named lock beside its manifest with "
            "`cargo update --workspace --offline` (or `cargo generate-lockfile --offline`) "
            "and commit it with the version bump",
            file=sys.stderr,
        )
    return 1 if findings else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    return run(parser.parse_args(argv).root.resolve())


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
