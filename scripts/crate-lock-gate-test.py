#!/usr/bin/env python3
"""Tests for scripts/crate-lock-gate.py.

The first case replays the 2 December 2026 incident: jcs-admit went from 0.1.4 to 0.1.5, its own
lock was regenerated, and the two nested locks that depend on it by path (a wasm binding and the
Go interop probe) stayed at 0.1.4, so `cargo clippy --locked` failed in the merge group. Every
other case is a way the same defect can look different, or a way the gate could pass without
reading anything. The last case runs the gate on this repository's own tree.

Usage: python3 scripts/crate-lock-gate-test.py
Exit 0 when every case holds; 1 otherwise.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "crate_lock_gate", ROOT / "scripts" / "crate-lock-gate.py"
)
assert spec is not None and spec.loader is not None
gate: Any = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

FAILURES: list[str] = []


def check(ok: bool, what: str) -> None:
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        FAILURES.append(what)


def manifest(name: str, version: str, deps: str = "") -> str:
    return f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n\n{deps}\n'


def lock(*packages: tuple[str, str, bool]) -> str:
    """A lock file; the flag marks a registry crate (it carries a source line)."""
    body = "version = 4\n\n"
    for name, version, registry in packages:
        body += f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
        if registry:
            body += 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        body += "\n"
    return body


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def judge(root: Path) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = gate.main(["--root", str(root)])
    return status, out.getvalue() + err.getvalue()


def tree(wasm_lock_version: str, crate_version: str = "0.1.5") -> Path:
    """jcs-admit at crate_version with a wasm binding whose lock lists wasm_lock_version."""
    root = Path(tempfile.mkdtemp())
    write(root, "crates/jcs-admit/Cargo.toml", manifest("jcs-admit", crate_version))
    write(root, "crates/jcs-admit/Cargo.lock", lock(("jcs-admit", crate_version, False)))
    write(
        root,
        "crates/jcs-admit/npm/wasm/Cargo.toml",
        manifest("jcs-admit-wasm", "0.1.0", '[dependencies]\njcs-admit = { path = "../.." }\n'),
    )
    write(
        root,
        "crates/jcs-admit/npm/wasm/Cargo.lock",
        lock(("jcs-admit", wasm_lock_version, False), ("jcs-admit-wasm", "0.1.0", False)),
    )
    return root


def with_tree(build: Callable[[], Path]) -> tuple[int, str]:
    root = build()
    return judge(root)


def test_a_fresh_bump_passes() -> None:
    status, text = with_tree(lambda: tree("0.1.5"))
    check(status == 0 and "0 stale" in text, "a bump that regenerated every dependent lock passes")


def test_a_dependent_lock_left_at_the_old_version_fails() -> None:
    status, text = with_tree(lambda: tree("0.1.4"))
    check(status == 1, "a dependent lock left at 0.1.4 after the bump to 0.1.5 fails")
    check(
        "npm/wasm/Cargo.lock: jcs-admit is 0.1.4 in the lock but" in text
        and "declares 0.1.5" in text,
        "the finding names the lock, the crate and both versions",
    )


def test_the_crates_own_lock_is_held_too() -> None:
    root = tree("0.1.5")
    write(root, "crates/jcs-admit/Cargo.lock", lock(("jcs-admit", "0.1.4", False)))
    status, text = judge(root)
    check(
        status == 1 and "crates/jcs-admit/Cargo.lock: jcs-admit is 0.1.4" in text,
        "the bumped crate's own lock at the old version fails",
    )


def test_a_crate_the_lock_lacks_fails() -> None:
    root = tree("0.1.5")
    write(root, "crates/jcs-admit/npm/wasm/Cargo.lock", lock(("jcs-admit-wasm", "0.1.0", False)))
    status, text = judge(root)
    check(
        status == 1 and "is not listed as a path crate" in text,
        "a path crate missing from the lock fails",
    )


def test_a_registry_copy_does_not_stand_for_the_path_crate() -> None:
    root = tree("0.1.5")
    write(
        root,
        "crates/jcs-admit/npm/wasm/Cargo.lock",
        lock(("jcs-admit", "0.1.5", True), ("jcs-admit-wasm", "0.1.0", False)),
    )
    status, _ = judge(root)
    check(
        status == 1, "a lock that lists the crate only from a registry fails, whatever its version"
    )


def test_other_dependency_tables_are_followed() -> None:
    for table in ("dev-dependencies", "build-dependencies", "target.'cfg(unix)'.dependencies"):
        root = tree("0.1.5")
        write(
            root,
            "crates/jcs-admit/npm/wasm/Cargo.toml",
            manifest("jcs-admit-wasm", "0.1.0", f'[{table}]\njcs-admit = {{ path = "../.." }}\n'),
        )
        write(
            root,
            "crates/jcs-admit/npm/wasm/Cargo.lock",
            lock(("jcs-admit", "0.1.4", False), ("jcs-admit-wasm", "0.1.0", False)),
        )
        status, _ = judge(root)
        check(status == 1, f"a path dependency under [{table}] is held to the lock")


def test_a_dependency_of_a_dependency_is_followed() -> None:
    root = tree("0.1.5")
    write(
        root,
        "crates/mid/Cargo.toml",
        manifest("mid", "0.2.0", '[dependencies]\njcs-admit = { path = "../jcs-admit" }\n'),
    )
    write(
        root,
        "app/Cargo.toml",
        manifest("app", "1.0.0", '[dependencies]\nmid = { path = "../crates/mid" }\n'),
    )
    write(
        root,
        "app/Cargo.lock",
        lock(("app", "1.0.0", False), ("mid", "0.2.0", False), ("jcs-admit", "0.1.4", False)),
    )
    status, text = judge(root)
    check(
        status == 1 and "app/Cargo.lock: jcs-admit is 0.1.4" in text,
        "a lock that is stale for a crate reached through another path crate fails",
    )
    write(
        root,
        "app/Cargo.lock",
        lock(("app", "1.0.0", False), ("mid", "0.2.0", False), ("jcs-admit", "0.1.5", False)),
    )
    check(judge(root)[0] == 0, "the same app passes once its lock lists 0.1.5")


def test_an_inherited_version_is_resolved() -> None:
    root = Path(tempfile.mkdtemp())
    write(
        root,
        "Cargo.toml",
        '[workspace]\nmembers = ["crate-a"]\n[workspace.package]\nversion = "2.0.0"\n',
    )
    write(root, "crate-a/Cargo.toml", '[package]\nname = "crate-a"\nversion.workspace = true\n')
    write(root, "Cargo.lock", lock(("crate-a", "1.0.0", False)))
    status, text = judge(root)
    check(
        status == 1 and "crate-a is 1.0.0 in the lock but" in text and "declares 2.0.0" in text,
        "a workspace member that inherits its version is held to the inherited one",
    )


def test_an_unreadable_file_is_never_a_pass() -> None:
    root = tree("0.1.5")
    write(root, "crates/jcs-admit/npm/wasm/Cargo.lock", "this is = not [ toml")
    check(judge(root)[0] == 2, "a lock that does not parse exits 2")
    root = tree("0.1.5")
    write(
        root,
        "crates/jcs-admit/npm/wasm/Cargo.toml",
        manifest("w", "0.1.0", '[dependencies]\ngone = { path = "../../gone" }\n'),
    )
    check(judge(root)[0] == 2, "a path dependency whose manifest is missing exits 2")
    root = tree("0.1.5")
    write(root, "orphan/Cargo.lock", lock(("x", "1.0.0", False)))
    status, text = judge(root)
    check(status == 1 and "no Cargo.toml beside it" in text, "a lock with no manifest is a finding")


def test_build_output_is_not_read() -> None:
    root = tree("0.1.5")
    write(root, "crates/jcs-admit/target/debug/Cargo.lock", "not toml at all [")
    check(judge(root)[0] == 0, "a Cargo.lock under target/ is build output and is skipped")


def test_this_repository_agrees() -> None:
    status, text = judge(ROOT)
    check(
        status == 0,
        "every lock file of this repository agrees with its path crates: " + text.strip(),
    )
    check(
        " 0 lock files" not in text and "0 path crates" not in text,
        "the repository run read lock files and crates",
    )


def main() -> int:
    test_a_fresh_bump_passes()
    test_a_dependent_lock_left_at_the_old_version_fails()
    test_the_crates_own_lock_is_held_too()
    test_a_crate_the_lock_lacks_fails()
    test_a_registry_copy_does_not_stand_for_the_path_crate()
    test_other_dependency_tables_are_followed()
    test_a_dependency_of_a_dependency_is_followed()
    test_an_inherited_version_is_resolved()
    test_an_unreadable_file_is_never_a_pass()
    test_build_output_is_not_read()
    test_this_repository_agrees()
    print(f"crate-lock-gate-test: {len(FAILURES)} failed")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
