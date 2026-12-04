"""Aggregate MCP conformance ``checks.json`` files, or replay the frozen corpus.

    agent-evidence-vectors mcpchecks aggregate --results DIR --expected expected.json \\
        [--expected-failures baseline.yaml] [--output record.json]
    agent-evidence-vectors mcpchecks run --output DIR

``aggregate`` reads the result directories the suite's runner wrote with ``-o``, joins them
to the population in ``expected.json`` and prints the run record. It exits 0 when the
verdict is ``accept``, 1 when it is ``reject`` (an incomplete population, an unexpected
failure or a stale baseline entry) and 2 when an input cannot be read at all. ``run``
replays the frozen corpus (every case through ``aggregate``, every negative against its
twin), writes ``report.json`` and exits 1 if anything differs.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import sys
from pathlib import Path
from typing import Any

from ..record_paths import portable_command, write_records
from .reader import CODES, MalformedInput, aggregate, parse_strict, sha256_tag

DISTRIBUTION = "agent-evidence-vectors"
PACKAGED_CORPUS = Path(__file__).parent / "corpus"
EXIT_ACCEPT, EXIT_REJECT, EXIT_UNUSABLE = 0, 1, 2


def summarise(record: dict[str, Any]) -> dict[str, Any]:
    """The part of a run record a corpus case pins: verdict, run reasons, scenario states."""
    return {
        "verdict": record["verdict"],
        "reasons": record["reasons"],
        "scenarios": {
            f"{s['side']}:{s['scenario']}": {
                "state": s["state"],
                "codes": sorted({r["code"] for r in s["reasons"]}),
            }
            for s in record["scenarios"]
        },
        "unexpected_results": record["unexpected_results"],
    }


def load_corpus(root: Path) -> dict[str, Any]:
    """Check every member against the manifest, then load the cases."""
    manifest = parse_strict((root / "manifest.json").read_bytes())
    on_disk = sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and p.name != "manifest.json"
    )
    if sorted(manifest["members"]) != on_disk:
        raise MalformedInput("corpus members differ from the manifest's list")
    for name, pinned in manifest["members"].items():
        actual = sha256_tag((root / name).read_bytes())
        if actual != pinned:
            raise MalformedInput(f"corpus member {name} is {actual}, manifest pins {pinned}")
    return {
        "cases": parse_strict((root / "cases.json").read_bytes()),
        "digests": dict(manifest["members"]),
    }


def replay_case(root: Path, case: dict[str, Any]) -> dict[str, Any]:
    """Aggregate one case's recorded run, reading nothing of its expected answer."""
    base = root / case["run"]
    baseline = base / "expected-failures.yaml"
    record = aggregate(
        base / "results",
        (base / "expected.json").read_bytes(),
        baseline.read_text(encoding="utf-8") if baseline.exists() else None,
    )
    return summarise(record)


def run_corpus(root: Path) -> dict[str, Any]:
    """Replay every case, then compare each negative's reasons with its twin's."""
    corpus = load_corpus(root)
    results, failures = [], []
    by_id = {c["id"]: c for c in corpus["cases"]["cases"]}
    for case in corpus["cases"]["cases"]:
        actual = replay_case(root, case)
        ok = actual == case["expected"]
        entry: dict[str, Any] = {
            "case_id": case["id"],
            "kind": case["kind"],
            "about": case["about"],
            "actual": actual,
            "expected": case["expected"],
        }
        if case["kind"] == "negative":
            twin = by_id[case["twin"]]
            entry["twin_verdict"] = twin["expected"]["verdict"]
            ok = ok and twin["expected"]["verdict"] == "accept" and actual["verdict"] == "reject"
        if not ok:
            failures.append(case["id"])
        results.append(entry)
    return {
        "schema": "aev-mcp-checks-report/v1",
        "codes": list(CODES),
        "input_digests": corpus["digests"],
        "results": results,
        "failures": failures,
    }


def _revision(explicit: str | None) -> str:
    if explicit is not None:
        return explicit
    from importlib.metadata import PackageNotFoundError, version

    try:
        return f"{DISTRIBUTION}=={version(DISTRIBUTION)}"
    except PackageNotFoundError:
        raise SystemExit(
            "pass --implementation-revision <40-character commit> when running from a checkout"
        ) from None


def _cmd_run(args: argparse.Namespace) -> int:
    if args.implementation_revision is not None and not re.fullmatch(
        r"[0-9a-f]{40}", args.implementation_revision
    ):
        raise SystemExit("implementation revision must be a 40-character Git commit")
    if args.output.exists():
        raise FileExistsError(args.output)
    report = run_corpus(args.corpus)
    report["implementation_revision"] = _revision(args.implementation_revision)
    report["environment"] = f"Python {platform.python_version()} on {platform.platform()}"
    report["command"] = portable_command()
    write_records(args.output, {"report.json": report})
    print(json.dumps({"cases": len(report["results"]), "failures": report["failures"]}))
    return int(bool(report["failures"]))


def _cmd_aggregate(args: argparse.Namespace) -> int:
    baseline = (
        args.expected_failures.read_text(encoding="utf-8") if args.expected_failures else None
    )
    record = aggregate(args.results, args.expected.read_bytes(), baseline)
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    if args.output is None:
        sys.stdout.write(text)
    else:
        if args.output.exists():
            raise FileExistsError(args.output)
        write_records(args.output.parent, {args.output.name: record})
        print(json.dumps({"verdict": record["verdict"], "reasons": record["reasons"]}))
    return EXIT_ACCEPT if record["verdict"] == "accept" else EXIT_REJECT


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-evidence-vectors mcpchecks",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="replay the frozen corpus into a new directory")
    run.add_argument("--corpus", type=Path, default=PACKAGED_CORPUS)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--implementation-revision", default=None)
    run.set_defaults(func=_cmd_run)
    agg = sub.add_parser("aggregate", help="aggregate the checks.json files of one run")
    agg.add_argument("--results", type=Path, required=True, help="the runner's -o directory")
    agg.add_argument("--expected", type=Path, required=True, help="the population, expected.json")
    agg.add_argument("--expected-failures", type=Path, default=None)
    agg.add_argument("--output", type=Path, default=None, help="write the record here, not stdout")
    agg.set_defaults(func=_cmd_aggregate)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except (MalformedInput, OSError) as exc:
        print(f"mcpchecks: {exc}", file=sys.stderr)
        return EXIT_UNUSABLE


if __name__ == "__main__":
    raise SystemExit(main())
