"""Challenge the MCP checks.json aggregate: every case, every twin, every refusal.

Properties proved here, not assumed:

* every case aggregates to its expected answer, positives are accepted and negatives are
  rejected, and the captured runs are the bytes the suite wrote (pinned by digest);
* a negative differs from its positive twin in exactly the paths it declares, and the twin is
  accepted, so no negative is refused for a reason other than the one it names;
* every reason code a scenario can carry is carried alone by some negative;
* a naive reader (sums the checks.json files that exist, treats a missing file as nothing to
  count) accepts the negatives the population join exists to refuse, so the corpus separates
  a reader that joins the population from one that does not;
* the expected-failures reader takes the suite's grammar and refuses everything else, and the
  command line exits 0, 1 and 2 as documented.
"""

# ruff: noqa: E501
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

PACKAGING = Path(__file__).resolve().parents[1] / "packaging"
sys.path.insert(0, str(PACKAGING))

from agent_evidence_vectors.mcp_checks import reader  # noqa: E402
from agent_evidence_vectors.mcp_checks.reader import (  # noqa: E402
    FAILING_CODES,
    INCOMPLETE_CODES,
    MalformedInput,
    aggregate,
    collapse_duplicate_checks,
    parse_expected,
    parse_expected_failures,
)
from agent_evidence_vectors.mcp_checks.run import (  # noqa: E402
    PACKAGED_CORPUS,
    load_corpus,
    replay_case,
    run_corpus,
)
from agent_evidence_vectors.mcp_checks.run import main as mcpchecks_main  # noqa: E402

CASES = load_corpus(PACKAGED_CORPUS)["cases"]["cases"]
BY_ID = {c["id"]: c for c in CASES}
NEGATIVES = [c for c in CASES if c["kind"] == "negative"]
POSITIVES = [c for c in CASES if c["kind"] == "positive"]


def _files(case: dict[str, Any]) -> dict[str, bytes]:
    root = PACKAGED_CORPUS / case["run"]
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_every_case_aggregates_as_expected(case: dict[str, Any]) -> None:
    assert replay_case(PACKAGED_CORPUS, case) == case["expected"]


@pytest.mark.parametrize("case", POSITIVES, ids=lambda c: c["id"])
def test_every_positive_is_accepted(case: dict[str, Any]) -> None:
    assert case["expected"]["verdict"] == "accept" and case["expected"]["reasons"] == []


@pytest.mark.parametrize("case", NEGATIVES, ids=lambda c: c["id"])
def test_every_negative_is_rejected_and_differs_from_its_twin_by_its_declared_paths(
    case: dict[str, Any],
) -> None:
    twin = BY_ID[case["twin"]]
    assert twin["expected"]["verdict"] == "accept"
    assert case["expected"]["verdict"] == "reject"
    mine, theirs = _files(case), _files(twin)
    changed = sorted(p for p in set(mine) | set(theirs) if mine.get(p) != theirs.get(p))
    assert changed == case["changed"] and changed


def test_every_scenario_code_is_carried_alone_by_a_negative() -> None:
    alone = {
        code
        for case in NEGATIVES
        for scenario in case["expected"]["scenarios"].values()
        if len(scenario["codes"]) == 1
        for code in scenario["codes"]
    }
    assert set(INCOMPLETE_CODES) | set(FAILING_CODES) <= alone


def test_every_run_reason_has_a_negative() -> None:
    seen = {r for c in NEGATIVES for r in c["expected"]["reasons"]}
    assert seen == set(reader.RUN_CODES)


def _naive(results: Path) -> bool:
    """Accept when every checks.json that exists has no failure; never asks what is missing."""
    for path in results.rglob("checks.json"):
        try:
            checks = json.loads(path.read_bytes())
            if any(c["status"] in ("FAILURE", "WARNING") for c in checks):
                return False
        except (ValueError, KeyError, TypeError):
            return False
    return True


@pytest.mark.parametrize(
    "case_id",
    [
        "missing-directory",
        "crashed-no-checks-json",
        "required-check-id-case-differs",
        "required-check-id-space-differs",
        "required-check-absent",
        "all-skipped",
        "zero-checks",
        "multiple-results",
        "empty-population",
        "real-skip-not-excluded",
    ],
)
def test_a_naive_reader_accepts_what_the_join_refuses(case_id: str) -> None:
    case = BY_ID[case_id]
    assert _naive(PACKAGED_CORPUS / case["run"] / "results")
    assert case["expected"]["verdict"] == "reject"


def test_the_replay_report_has_no_failures() -> None:
    report = run_corpus(PACKAGED_CORPUS)
    assert report["failures"] == []
    assert len(report["results"]) == len(CASES)


def test_the_corpus_refuses_a_changed_member(tmp_path: Path) -> None:
    copy = tmp_path / "corpus"
    shutil.copytree(PACKAGED_CORPUS, copy)
    (copy / "cases.json").write_bytes(b"{}")
    with pytest.raises(MalformedInput, match="manifest pins"):
        load_corpus(copy)
    (copy / "stray.txt").write_text("x")
    with pytest.raises(MalformedInput, match="differ from the manifest"):
        load_corpus(copy)


def test_collapse_keeps_the_most_severe_and_every_info() -> None:
    def c(i: str, s: str) -> dict[str, Any]:
        return {"id": i, "status": s}

    got = collapse_duplicate_checks(
        [
            c("a", "SUCCESS"),
            c("a", "FAILURE"),
            c("a", "SUCCESS"),
            c("b", "INFO"),
            c("b", "INFO"),
            c("d", "SKIPPED"),
            c("d", "SKIPPED"),
        ]
    )
    assert [(x["id"], x["status"]) for x in got] == [
        ("a", "FAILURE"),
        ("b", "INFO"),
        ("b", "INFO"),
        ("d", "SKIPPED"),
    ]


# ------------------------------------------------------------ the consumer's inputs


def _expected(**over: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": "mcp-conformance-expected/v1",
        "suite": {"revision": "r"},
        "scenarios": [{"side": "server", "scenario": "a"}],
    }
    doc.update(over)
    return doc


@pytest.mark.parametrize(
    "doc",
    [
        [],
        {"schema": "other"},
        _expected(extra=1),
        _expected(suite={}),
        _expected(suite={"revision": ""}),
        _expected(scenarios={}),
        _expected(scenarios=["x"]),
        _expected(scenarios=[{"side": "both", "scenario": "a"}]),
        _expected(scenarios=[{"side": "server", "scenario": "/a"}]),
        _expected(scenarios=[{"side": "server", "scenario": "a/../b"}]),
        _expected(scenarios=[{"side": "server", "scenario": "a", "x": 1}]),
        _expected(
            scenarios=[{"side": "server", "scenario": "a"}, {"side": "server", "scenario": "a"}]
        ),
        _expected(scenarios=[{"side": "server", "scenario": "a", "excluded": ""}]),
        _expected(scenarios=[{"side": "server", "scenario": "a", "required_check_ids": "x"}]),
        _expected(
            scenarios=[{"side": "server", "scenario": "a", "required_check_ids": ["x", "x"]}]
        ),
        _expected(
            scenarios=[
                {"side": "server", "scenario": "a", "excluded": "r", "required_check_ids": ["x"]}
            ]
        ),
        _expected(policy=[]),
        _expected(policy={"required_statuses": []}),
        _expected(policy={"required_statuses": ["PASSED"]}),
        _expected(policy={"required_statuses": ["SUCCESS", "SUCCESS"]}),
        _expected(policy={"other": 1}),
    ],
)
def test_the_expected_input_refuses_what_it_cannot_judge(doc: Any) -> None:
    with pytest.raises(MalformedInput):
        parse_expected(doc)


def test_the_policy_names_the_statuses_a_required_check_may_hold() -> None:
    assert parse_expected(_expected(policy={"required_statuses": ["SUCCESS", "INFO"]}))[
        "required_statuses"
    ] == ["SUCCESS", "INFO"]


def test_the_expected_failures_file_takes_the_suite_grammar() -> None:
    text = (
        "# baseline\nserver:\n  - a  # whole scenario\n  - 'b:check-1'\n  - \"c:x\"\nclient: []\n"
    )
    assert parse_expected_failures(text) == {
        "server": [("a", None), ("b", "check-1"), ("c", "x")],
        "client": [],
    }
    assert parse_expected_failures("") == {}


@pytest.mark.parametrize(
    "text",
    [
        "server:\n  - a\nserver:\n  - b\n",
        "server: [a]\n",
        "- a\n",
        "server:\n  a\n",
        "server:\n  - a: b\n",
        "server:\n  - :b\n",
        "server:\n  - a:\n",
        "server:\n  - a\n  - a:b\n",
        "other:\n  - a\n",
    ],
)
def test_the_expected_failures_file_refuses_every_other_syntax(text: str) -> None:
    with pytest.raises(MalformedInput):
        parse_expected_failures(text)


# ------------------------------------------------------------ the join, one input at a time


def _run(
    tmp_path: Path,
    files: dict[str, str | bytes],
    scenarios: list[dict[str, Any]],
    baseline: str | None = None,
) -> dict[str, Any]:
    results = tmp_path / "results"
    results.mkdir()
    for name, data in files.items():
        path = results / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return aggregate(results, json.dumps(_expected(scenarios=scenarios)).encode(), baseline)


GOOD = json.dumps(
    [{"id": "i", "name": "n", "description": "d", "status": "SUCCESS", "timestamp": "t"}]
)
STAMP = "2026-12-04T12-00-00-000Z"


def test_a_symlinked_checks_json_is_not_read(tmp_path: Path) -> None:
    results = tmp_path / "results" / f"server-a-{STAMP}"
    results.mkdir(parents=True)
    target = tmp_path / "elsewhere.json"
    target.write_text(GOOD)
    (results / "checks.json").symlink_to(target)
    record = aggregate(tmp_path / "results", json.dumps(_expected()).encode())
    assert record["scenarios"][0]["reasons"] == [
        {"code": "checks_json_unreadable", "detail": "not a regular file"}
    ]


def test_a_missing_results_directory_is_unusable(tmp_path: Path) -> None:
    with pytest.raises(MalformedInput, match="does not exist"):
        aggregate(tmp_path / "nope", json.dumps(_expected()).encode())


def test_a_server_prefix_in_a_scenario_name_is_matched_exactly(tmp_path: Path) -> None:
    files = {f"server-server-initialize-{STAMP}/checks.json": GOOD}
    ok = _run(tmp_path, files, [{"side": "server", "scenario": "server-initialize"}])
    assert ok["verdict"] == "accept"


def test_a_client_scenario_is_not_matched_by_a_server_directory(tmp_path: Path) -> None:
    files = {f"server-a-{STAMP}/checks.json": GOOD}
    record = _run(tmp_path, files, [{"side": "client", "scenario": "a"}])
    assert record["scenarios"][0]["reasons"] == [{"code": "directory_missing"}]
    assert record["unexpected_results"] == [f"server-a-{STAMP}"]


def test_a_baseline_entry_outside_the_population_is_reported(tmp_path: Path) -> None:
    files = {f"server-a-{STAMP}/checks.json": GOOD}
    record = _run(tmp_path, files, [{"side": "server", "scenario": "a"}], "server:\n  - ghost\n")
    assert record["outcome"]["baseline"]["unmatched"] == ["server:ghost"]
    assert record["verdict"] == "accept"


def test_a_per_check_baseline_excuses_that_check_only(tmp_path: Path) -> None:
    bad = json.dumps(
        [
            {"id": "x", "name": "n", "description": "d", "status": "FAILURE", "timestamp": "t"},
            {"id": "y", "name": "n", "description": "d", "status": "FAILURE", "timestamp": "t"},
        ]
    )
    files = {f"server-a-{STAMP}/checks.json": bad}
    pop = [{"side": "server", "scenario": "a"}]
    (tmp_path / "a").mkdir()
    one = _run(tmp_path / "a", files, pop, "server:\n  - a:x\n")
    assert one["outcome"]["baseline"]["unexpected"] == ["server:a:y"]
    assert one["verdict"] == "reject"
    (tmp_path / "b").mkdir()
    both = _run(tmp_path / "b", files, pop, "server:\n  - a:x\n  - a:y\n")
    assert both["verdict"] == "accept"


def test_a_per_check_baseline_goes_stale_when_the_check_passes(tmp_path: Path) -> None:
    files = {f"server-a-{STAMP}/checks.json": GOOD}
    record = _run(tmp_path, files, [{"side": "server", "scenario": "a"}], "server:\n  - a:i\n")
    assert record["outcome"]["baseline"]["stale"] == ["server:a:i"]
    assert record["reasons"] == ["stale_baseline_entry"]


def _checks(*pairs: tuple[str, str]) -> str:
    return json.dumps(
        [
            {"id": i, "name": "n", "description": "d", "status": st, "timestamp": "t"}
            for i, st in pairs
        ]
    )


LOOPED = "sep-2575-http-server-meta-invalid-400"
BOTH = ["check_failed", "required_check_not_passing"]


@pytest.mark.parametrize(
    ("occurrences", "verdict", "codes"),
    [
        (["SUCCESS"] * 3, "accept", []),
        (["SUCCESS", "SUCCESS", "FAILURE"], "reject", BOTH),
        (["FAILURE", "SUCCESS", "SUCCESS"], "reject", BOTH),
        (["SKIPPED", "SUCCESS", "SKIPPED"], "accept", []),
        (["SKIPPED", "SKIPPED"], "reject", ["required_check_not_passing"]),
    ],
)
def test_a_required_id_the_suite_emits_in_a_loop_is_judged_on_the_collapse(
    tmp_path: Path, occurrences: list[str], verdict: str, codes: list[str]
) -> None:
    """The suite emits `sep-2575-http-server-meta-invalid-400` once per `_meta` test case."""
    checks = _checks(("other", "SUCCESS"), *[(LOOPED, status) for status in occurrences])
    files = {f"server-server-stateless-{STAMP}/checks.json": checks}
    pop = [{"side": "server", "scenario": "server-stateless", "required_check_ids": [LOOPED]}]
    record = _run(tmp_path, files, pop)
    assert record["verdict"] == verdict
    assert sorted(r["code"] for r in record["scenarios"][0]["reasons"]) == codes
    assert record["scenarios"][0]["repeated_ids"] == {LOOPED: len(occurrences)}


def test_an_info_only_required_id_passes_only_when_the_policy_allows_info(tmp_path: Path) -> None:
    checks = _checks(("r", "INFO"), ("r", "INFO"), ("s", "SUCCESS"))
    pop = [{"side": "server", "scenario": "a", "required_check_ids": ["r"]}]
    strict = _run(tmp_path, {f"server-a-{STAMP}/checks.json": checks}, pop)
    assert [r["code"] for r in strict["scenarios"][0]["reasons"]] == ["required_check_not_passing"]
    results = tmp_path / "lenient"
    (results / f"server-a-{STAMP}").mkdir(parents=True)
    (results / f"server-a-{STAMP}" / "checks.json").write_text(checks)
    doc = _expected(scenarios=pop, policy={"required_statuses": ["SUCCESS", "INFO"]})
    assert aggregate(results, json.dumps(doc).encode())["verdict"] == "accept"


# ------------------------------------------------------------ the command line


def _tree(tmp_path: Path, good: bool) -> tuple[Path, Path]:
    results = tmp_path / "results"
    (results / f"server-a-{STAMP}").mkdir(parents=True)
    if good:
        (results / f"server-a-{STAMP}" / "checks.json").write_text(GOOD)
    expected = tmp_path / "expected.json"
    expected.write_text(json.dumps(_expected()))
    return results, expected


def test_the_command_exits_0_for_accept_1_for_reject_2_for_unusable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    results, expected = _tree(tmp_path, good=True)
    assert (
        mcpchecks_main(["aggregate", "--results", str(results), "--expected", str(expected)]) == 0
    )
    assert json.loads(capsys.readouterr().out)["verdict"] == "accept"
    out = tmp_path / "record"
    code = mcpchecks_main(
        ["aggregate", "--results", str(results), "--expected", str(expected), "--output", str(out)]
    )
    assert (
        code == 0
        and json.loads((out / "record.json").read_text())["schema"] == "mcp-checks-aggregate/v1"
    )
    assert (
        mcpchecks_main(
            [
                "aggregate",
                "--results",
                str(results),
                "--expected",
                str(expected),
                "--output",
                str(out),
            ]
        )
        == 2
    )
    bad = tmp_path / "bad"
    bad.mkdir()
    r2, e2 = _tree(bad, good=False)
    assert mcpchecks_main(["aggregate", "--results", str(r2), "--expected", str(e2)]) == 1
    baseline = bad / "baseline.yaml"
    baseline.write_text("server: [a]\n")
    assert (
        mcpchecks_main(
            [
                "aggregate",
                "--results",
                str(r2),
                "--expected",
                str(e2),
                "--expected-failures",
                str(baseline),
            ]
        )
        == 2
    )
    assert mcpchecks_main(["aggregate", "--results", str(r2), "--expected", str(bad / "none")]) == 2
    capsys.readouterr()


def test_the_run_command_writes_a_report_and_refuses_to_overwrite(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "report"
    revision = "a" * 40
    assert mcpchecks_main(["run", "--output", str(out), "--implementation-revision", revision]) == 0
    report = json.loads((out / "report.json").read_text())
    assert report["failures"] == [] and report["implementation_revision"] == revision
    assert mcpchecks_main(["run", "--output", str(out), "--implementation-revision", revision]) == 2
    with pytest.raises(SystemExit):
        mcpchecks_main(["run", "--output", str(tmp_path / "x"), "--implementation-revision", "abc"])
    capsys.readouterr()


def test_the_revision_is_required_from_a_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib.metadata as metadata

    def absent(name: str) -> str:
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "version", absent)
    with pytest.raises(SystemExit):
        mcpchecks_main(["run", "--output", str(tmp_path / "r")])
