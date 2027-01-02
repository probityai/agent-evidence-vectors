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
the attack inputs of the families: two listed words, a home path and
a dossier name, plain, upper-case, base64 (both alphabets, padded and not), hex, percent,
nested twice, and as a repeated JSON key, each as an added line and as a commit message.
Only verdicts are written, never the strings.

The listed names in the cases are the stand-in words of the root test, so the root scanner
judges those cases over that test's temporary word table. The retired scanners knew other
words, so their verdicts on those cases can only be read from the committed census
(`--retired-from`), and the root scanner at REV cannot judge them at all.

Verdicts: pass (exit 0), refuse (exit 1), error (anything else, which is never a pass).

`--retired-from FILE` takes the two retired scanners' verdicts from an earlier census of the
same base instead of running them again (they are the same files at the same revision), so a
case the earlier census holds costs one scanner, not three; a case it lacks runs all three.
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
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


def root_test():
    """The root test's module: the tables, the stand-in words and the driver that reads them."""
    spec = importlib.util.spec_from_file_location(
        "root_test", TOP / "scripts" / "pre-push-identity-scan-test.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["root_test"] = module
    spec.loader.exec_module(module)
    return module


def table_cases(module) -> list[tuple[str, str, str, str]]:
    """(case id, kind, file text, commit message) for every line of the root test's tables."""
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
        "host": module.LISTED,
        "product": module.OTHER,
        "home": module.HOME_PATH,
        "dossier": module.DOSSIER_PATH,
        # Hits that a permit covers only in part: a listed word, and a home directory
        # under the organisation's account.
        "glued-path": f"{module.LEAD}{module.OWNER}/{module.VERIFIER_REPO}",
        "glued-report": f"{module.LEAD}{module.REPORT_NAME}",
        "org-home": "/".join(("", "home", module.OWNER, module.VERIFIER_REPO, "out.log")),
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


def run_scanner(command: list[str], scanner: Path, repo: Path, rev_range: str) -> str:
    started = time.monotonic()
    done = subprocess.run(
        [*command, "--range", rev_range],
        cwd=repo,
        env=ENV,
        capture_output=True,
        text=True,
        check=False,
    )
    if rev_range != "HEAD~1..HEAD":
        # Progress for the person reading the run log; never written to the census file.
        seconds = time.monotonic() - started
        print(
            f"TIMING {scanner.parts[-3]} {rev_range[:12]} {seconds:.0f}s",
            file=sys.stderr,
            flush=True,
        )
    if os.environ.get("CENSUS_EXPLAIN") and done.returncode != 0 and rev_range != "HEAD~1..HEAD":
        # A diagnostic for the person reading the run log: what a reader that refused or failed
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
    parser.add_argument(
        "--retired-from",
        type=Path,
        help="a census of the same base: take the retired scanners' verdicts from it",
    )
    args = parser.parse_args()
    rows: list[list[str]] = []
    ranges: dict[str, str] = {}
    earlier = read_census(args.retired_from) if args.retired_from else {}
    module = root_test()
    cases = table_cases(module)
    unjudged = [case[0] for case in cases if case[0] not in earlier]
    if args.root == "base" or unjudged:
        raise SystemExit(
            "census: the table cases hold stand-in words, which the scanners at REV do not "
            f"list; give --retired-from and --root tip ({len(unjudged)} case(s) have no row)"
        )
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

        def judge(case: str, kind: str, where: Path, rev_range: str) -> None:
            # A case the earlier census holds takes the retired verdicts from it (the
            # same files at the same revision); a case it lacks runs all three.
            wanted = {"root": scanners["root"]} if case in earlier else scanners
            found = {}
            for name, path in wanted.items():
                stand_ins = where == repo and name == "root"
                command = module._command(path) if stand_ins else [sys.executable, str(path)]
                found[name] = run_scanner(command, path, where, rev_range)
            if case in earlier:
                found.update(vocabulary=earlier[case][3], admission=earlier[case][4])
            ranges[case] = rev_range
            rows.append([case, kind, found["root"], found["vocabulary"], found["admission"], ""])

        for case, kind, body, message in cases:
            (repo / "case.txt").write_text(body, encoding="utf-8")
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "--allow-empty", "-m", message)
            judge(case, kind, repo, "HEAD~1..HEAD")
        for case, kind, rev_range in real_ranges(args.main):
            judge(case, kind, TOP, rev_range)
    name_reasons(rows, ranges, import_tip_of(args.root == "base", args.base))
    print("\t".join(["case", "kind", "root", "vocabulary", "admission", "reason"]))
    for row in sorted(rows):
        print("\t".join(row))
    return 0


def real_ranges(main: str) -> list[tuple[str, str, str]]:
    """(case id, kind, range) for the default branch in chunks and a sample of other branches."""
    out = []
    commits = git(TOP, "rev-list", "--reverse", main).split()
    previous = None
    for number, start in enumerate(range(0, len(commits), CHUNK)):
        last = commits[min(start + CHUNK, len(commits)) - 1]
        out.append(
            (
                f"main-chunk-{number:03d}",
                "history",
                last if previous is None else f"{previous}..{last}",
            )
        )
        previous = last
    refs = [
        r
        for r in git(TOP, "for-each-ref", "--format=%(refname)", "refs/remotes/origin").split()
        if not r.endswith(("/HEAD", "/main"))
    ][:BRANCH_SAMPLE]
    for number, ref in enumerate(refs):
        size = git(TOP, "rev-list", "--count", f"{main}..{ref}", check=False)
        if size.isdigit() and 0 < int(size) <= BRANCH_LIMIT:
            out.append((f"branch-sample-{number:02d}", "branch", f"{main}..{ref}"))
    return out


def name_reasons(rows: list[list[str]], ranges: dict[str, str], import_tip: str) -> None:
    """Fill the reason column of every row a retired scanner refused alone."""
    for row in rows:
        if "refuse" in row[3:5] and row[2] != "refuse":
            row[5] = reason_for(row, ranges[row[0]], import_tip)


def read_census(path: Path) -> dict[str, list[str]]:
    """The rows of an earlier census, by case id."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return {row[0]: row for row in (line.split("\t") for line in lines[1:])}


def import_tip_of(base_root: bool, base: str) -> str:
    """The pinned import tip the root scanner exempts, read from the scanner that ran."""
    source = (
        git(TOP, "show", f"{base}:scripts/pre-push-identity-scan.py")
        if base_root
        else (TOP / "scripts" / "pre-push-identity-scan.py").read_text(encoding="utf-8")
    )
    found = re.search(r'^IMPORT_TIP = "([0-9a-f]{40})"', source, re.MULTILINE)
    if not found:
        raise SystemExit("census: the root scanner pins no IMPORT_TIP")
    return found.group(1)


def reason_for(row: list[str], rev_range: str, import_tip: str) -> str:
    """Why a retired scanner refused what the root passed, named by the rule that explains it."""
    if row[1] in ("permitted", "encoded-permitted"):
        return "root-permit-sidecar"
    if row[1] in ("history", "branch"):
        unexempt = git(TOP, "rev-list", "--count", rev_range, f"^{import_tip}", check=False)
        if unexempt == "0":
            return "import-tip-exempt"
    return "unexplained"


if __name__ == "__main__":
    raise SystemExit(main())
