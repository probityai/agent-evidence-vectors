#!/usr/bin/env python3
"""Compare the retired package identity scanners with the root scanner, case by case.

The two package copies of `pre-push-identity-scan.py` are deleted. Deleting a reader is a
loosening wherever it refused what the root passes, so this builds the evidence before the
delete and keeps it: one row per case with the three verdicts, and a reason column that
`scripts/scan-census-reasons.toml` must explain wherever a retired scanner refused alone.

    scripts/scan-census-1208.py --base REV [--root tip|base] > scripts/scan-census-1208.tsv

`--base` names a revision that still holds the retired scanners and their rule files; they
are taken from it with `git archive`, so this runs at any later commit. `--root tip` runs the
scanner of the working tree, `--root base` the one in REV (the before count).

Cases: (i) every permitted and refused line of the three test files' tables; (ii) every
commit of the default branch in chunks, and the commits of a sample of other branches; (iii)
the attack inputs of the families: the website host, a private product name, a home path and
a dossier name, plain, upper-case, base64 (both alphabets, padded and not), hex, percent,
nested twice, and as a repeated JSON key, each as an added line and as a commit message.
Strings are built from hex at run time, and only verdicts are written, never the strings.

Verdicts: pass (exit 0), refuse (exit 1), error (anything else, which is never a pass).
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
PACKAGES = ("vocabulary", "admission")
CHUNK = 250
BRANCH_SAMPLE = 20
BRANCH_LIMIT = 300


def git(repo: Path, *args: str, check: bool = True) -> str:
    done = subprocess.run(
        ["git", *args], cwd=repo, env=ENV, capture_output=True, text=True, check=False
    )
    if check and done.returncode != 0:
        raise SystemExit(f"census: git {' '.join(args[:3])} failed: {done.stderr.strip()}")
    return done.stdout.strip()


def verdict(code: int) -> str:
    return {0: "pass", 1: "refuse"}.get(code, "error")


def extract_base(base: str, into: Path) -> None:
    """The files of the retired scanners and the root, as they are at `base`."""
    data = subprocess.run(
        [
            "git",
            "archive",
            "--format=tar",
            base,
            "scripts",
            ".githooks",
            *(f"packages/{p}/scripts" for p in PACKAGES),
            *(f"packages/{p}/.githooks" for p in PACKAGES),
        ],
        cwd=TOP,
        env=ENV,
        capture_output=True,
        check=True,
    ).stdout
    archive = into / "base.tar"
    archive.write_bytes(data)
    with tarfile.open(archive) as tar:
        tar.extractall(into / "base")  # our own `git archive` of a tracked tree


def table_cases() -> list[tuple[str, str, str, str]]:
    """(case id, kind, file text, commit message) for every line of the root test's tables."""
    spec = importlib.util.spec_from_file_location(
        "root_test", TOP / "scripts" / "pre-push-identity-scan-test.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["root_test"] = module
    spec.loader.exec_module(module)
    cases = []
    for kind, rows in (
        ("permitted", module.PERMITTED),
        ("refused", module.REFUSED),
        ("history-refused", module.HISTORY_REFUSED),
    ):
        for number, (_what, line) in enumerate(rows):
            cases.append((f"table-{kind}-{number:02d}", kind, line + "\n", "add a fixture"))
    for kind, rows in (
        ("encoded-refused", module.ENCODED_REFUSED),
        ("encoded-permitted", module.ENCODED_PERMITTED),
    ):
        for number, (_what, contents) in enumerate(rows):
            cases.append((f"table-{kind}-{number:02d}", kind, contents + "\n", "add a fixture"))
    words = {
        "host": module.SITE,
        "product": module.OTHER,
        "home": module.HOME_PATH,
        "dossier": module.DOSSIER_PATH,
    }
    for word, text in words.items():
        raw = text.encode()
        std = base64.b64encode(raw).decode()
        harmless = base64.b64encode(b"harmless text ok").decode()
        forms = {
            "plain": text,
            "upper": text.upper(),
            "b64": std,
            "b64-unpadded": std.rstrip("="),
            "b64-urlsafe": base64.urlsafe_b64encode(raw).decode(),
            "hex": raw.hex(),
            "percent": "".join(f"%{b:02x}" for b in raw),
            "b64-twice": base64.b64encode(std.encode()).decode(),
            "dup-key-first": f'{{"k": "{std}", "k": "{harmless}"}}',
            "dup-key-last": f'{{"k": "{harmless}", "k": "{std}"}}',
        }
        for form, value in forms.items():
            body = json.dumps({"note": value}) if not form.startswith("dup") else value
            cases.append((f"attack-{word}-{form}-line", "attack", body + "\n", "add a fixture"))
            cases.append(
                (
                    f"attack-{word}-{form}-message",
                    "attack",
                    "harmless\n",
                    f"add a fixture\n\nnote: {value}",
                )
            )
    return cases


def run_scanner(scanner: Path, repo: Path, rev_range: str) -> str:
    done = subprocess.run(
        [sys.executable, str(scanner), "--range", rev_range],
        cwd=repo,
        env=ENV,
        capture_output=True,
        text=True,
        check=False,
    )
    if os.environ.get("CENSUS_EXPLAIN") and done.returncode != 0 and rev_range != "HEAD~1..HEAD":
        # A diagnostic for the person reading the job log: what a reader that refused or failed
        # said about a real range. Never written to the census file.
        print(f"EXPLAIN {scanner.parts[-3]} {rev_range}: {done.stdout[:1500]}", file=sys.stderr)
    return verdict(done.returncode)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--base", required=True, help="a revision that still holds the retired scanners"
    )
    parser.add_argument("--root", choices=("tip", "base"), default="tip")
    parser.add_argument(
        "--main", default="origin/main", help="the default branch to read in chunks"
    )
    args = parser.parse_args()
    rows: list[list[str]] = []
    with tempfile.TemporaryDirectory() as raw:
        scratch = Path(raw)
        extract_base(args.base, scratch)
        base = scratch / "base"
        scanners = {
            "root": (TOP if args.root == "tip" else base) / "scripts" / "pre-push-identity-scan.py",
            **{
                p: base / "packages" / p / "scripts" / "pre-push-identity-scan.py" for p in PACKAGES
            },
        }
        missing = [str(path) for path in scanners.values() if not path.is_file()]
        if missing:
            raise SystemExit(f"census: scanner file missing: {missing}")
        repo = scratch / "cases"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        git(repo, "config", "user.email", "census@invalid")
        git(repo, "config", "user.name", "Census")
        git(repo, "config", "commit.gpgsign", "false")
        (repo / "base.txt").write_text("base\n")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "add a base commit")
        for case, kind, body, message in table_cases():
            (repo / "case.txt").write_text(body, encoding="utf-8")
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "--allow-empty", "-m", message)
            found = {
                name: run_scanner(path, repo, "HEAD~1..HEAD") for name, path in scanners.items()
            }
            rows.append([case, kind, found["root"], found["vocabulary"], found["admission"], ""])
        # The real history, read from the clone itself.
        commits = git(TOP, "rev-list", "--reverse", args.main).split()
        previous = None
        for number, start in enumerate(range(0, len(commits), CHUNK)):
            last = commits[min(start + CHUNK, len(commits)) - 1]
            rev_range = last if previous is None else f"{previous}..{last}"
            found = {name: run_scanner_in(path, TOP, rev_range) for name, path in scanners.items()}
            rows.append(
                [
                    f"main-chunk-{number:03d}",
                    "history",
                    found["root"],
                    found["vocabulary"],
                    found["admission"],
                    "",
                ]
            )
            previous = last
        refs = [
            r
            for r in git(TOP, "for-each-ref", "--format=%(refname)", "refs/remotes/origin").split()
            if not r.endswith(("/HEAD", "/main"))
        ][:BRANCH_SAMPLE]
        for number, ref in enumerate(refs):
            rev_range = f"{args.main}..{ref}"
            size = git(TOP, "rev-list", "--count", rev_range, check=False)
            if not size.isdigit() or not 0 < int(size) <= BRANCH_LIMIT:
                continue
            found = {name: run_scanner_in(path, TOP, rev_range) for name, path in scanners.items()}
            rows.append(
                [
                    f"branch-sample-{number:02d}",
                    "branch",
                    found["root"],
                    found["vocabulary"],
                    found["admission"],
                    "",
                ]
            )
    for row in rows:
        if "refuse" in row[3:5] and row[2] != "refuse":
            row[5] = (
                "root-permit-sidecar"
                if row[1] in ("permitted", "encoded-permitted")
                else "unexplained"
            )
    print("\t".join(["case", "kind", "root", "vocabulary", "admission", "reason"]))
    for row in sorted(rows):
        print("\t".join(row))
    return 0


def run_scanner_in(scanner: Path, repo: Path, rev_range: str) -> str:
    return run_scanner(scanner, repo, rev_range)


if __name__ == "__main__":
    raise SystemExit(main())
