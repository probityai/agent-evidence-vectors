#!/usr/bin/env python3
"""The action's declared profile, case counts, null controls, conformance mode,
python -S reference path, evaluation-claim producer class and mutation stage.

Why this file exists
--------------------
Each input closes a way a green run could say less than it looked: a failure
outside the profile a verifier declares (``profile``), a corpus a runner found
empty (``fail-on-no-vectors``), a listed case that went missing
(``fail-on-missing-case``), a corpus a constant answer passes (the null
controls), a project's own cases held to their own expected file (conformance
mode, ``python -S``, nothing installed), a claim record judged under a rule its
producer did not choose (``record-class: evaluation-claim``), and a mutant that
two verifiers judged differently or both accepted (``mutate``). Every case runs
the script the action runs. Three cases end by deleting a guard in a copy of
the script and requiring the case it protects to go red.

Usage: uv run --group crosscheck python scripts/action-v8-test.py
(the mutation cases need agent-evidence-verify; the rest need only the stdlib
and PyYAML). Exit 0 when every case behaves as described; 1 otherwise.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
FIXTURES = SCRIPTS / "fixtures" / "action-v8"
A2A = ROOT / "corpora" / "vectors-a2a-jcs-v01"
W3C = ROOT / "corpora" / "vectors-w3c-report"
sys.path.insert(0, str(SCRIPTS))
import action_checks  # noqa: E402

Case = Callable[[Path], None]


def run(
    argv: list[str], env: dict[str, str] | None = None, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, check=False, env=env, cwd=cwd)  # noqa: S603


def outputs(path: Path) -> dict[str, str]:
    return dict(
        line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line
    )


def action() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))


def step(name: str) -> dict[str, Any]:
    for item in action()["runs"]["steps"]:
        if item.get("name") == name:
            return item
    raise AssertionError(f"action.yml has no step {name!r}")


# ---------------------------------------------------------------- action.yml shape


def case_inputs_exist_with_strict_defaults(work: Path) -> None:
    inputs = action()["inputs"]
    for name, default in (
        ("profile", ""),
        ("fail-on-no-vectors", "true"),
        ("fail-on-missing-case", "true"),
        ("expected-verdicts", ""),
        ("cases", "."),
        ("mutate", "none"),
        ("mutate-limit", "2000"),
    ):
        assert name in inputs, f"input {name} missing"
        assert inputs[name]["default"] == default, f"{name} default {inputs[name]['default']!r}"
    assert "evaluation-claim" in inputs["record-class"]["description"]


def case_conformance_mode_installs_nothing(work: Path) -> None:
    for name in ("Set up Python", "Install the suite"):
        assert "inputs.expected-verdicts == ''" in step(name)["if"], (
            f"{name} runs in conformance mode"
        )
    body = step("Run the verifier over the listed cases")["run"]
    assert '"$py" -S ' in body, "the conformance mode does not run under python -S"
    assert "-S" in step("Report the reference stage for the listed cases")["run"]


def case_the_summary_decides_the_replay_job(work: Path) -> None:
    gate = step("Fail the job when the replay did, or the verifier did not run")["if"]
    assert "steps.summary.outputs.result != 'pass'" in gate and "'no-verdict'" in gate
    summary_env = step("Write the job summary")["env"]
    for key in (
        "CORPUS_DIR",
        "PROFILE",
        "FAIL_ON_NO_VECTORS",
        "FAIL_ON_MISSING_CASE",
        "CONTROLS_DIR",
    ):
        assert key in summary_env, f"the summary step is not handed {key}"
    names = [s.get("name") for s in action()["runs"]["steps"]]
    assert names.index("Score the null controls") < names.index("Write the job summary")
    assert "inputs.mutate != 'none'" in step("Check mutants against the reference verifier")["if"]


# ---------------------------------------------------------------- profiles and counts


def case_a2a_float_inputs_are_out_of_integer_only(work: Path) -> None:
    features = action_checks.member_features(A2A)
    floats = sorted(k for k, v in features.items() if "non-integer-number" in v)
    assert len(floats) == 11, f"{len(floats)} float inputs: {floats}"
    split = action_checks.split_by_profile(
        {"vectors": [{"id": k, "status": "FAIL" if k in floats else "PASS"} for k in features]},
        features,
        action_checks.load_profile("integer-only"),
    )
    assert split["outOfProfile"] == {"vectors": 11, "pass": 0, "fail": 11}, split["outOfProfile"]
    assert split["inProfile"]["fail"] == 0 and not split["inProfileFailures"]


def case_a_profile_file_names_features_and_ids(work: Path) -> None:
    path = work / "profile.json"
    path.write_text(
        json.dumps({"name": "mine", "excludes": ["unsafe-integer"], "outOfProfile": ["A2-001"]})
    )
    profile = action_checks.load_profile(str(path))
    assert profile["ids"] == {"A2-001"} and profile["excludes"] == {"unsafe-integer"}
    path.write_text(json.dumps({"excludes": ["no-such-feature"]}))
    try:
        action_checks.load_profile(str(path))
    except ValueError:
        return
    raise AssertionError("a profile naming an unknown feature was accepted")


def case_counts_name_a_missing_case(work: Path) -> None:
    corpus = work / "a2a"
    shutil.copytree(A2A, corpus)
    first = action_checks.listed_members(action_checks.manifest_of(corpus) or {})[0]
    (corpus / first["path"]).unlink()
    counted = action_checks.count_cases(corpus)
    assert counted["missingOnDisk"] == [first["path"]], counted
    assert counted["present"] == counted["listed"] - 1
    report = {
        "vectors": [
            {"id": m["id"]}
            for m in action_checks.listed_members(action_checks.manifest_of(A2A) or {})[1:]
        ]
    }
    assert action_checks.count_cases(A2A, report)["missingFromReport"] == [first["id"]]


def _a2a_report(failing: set[str]) -> dict[str, Any]:
    ids = sorted(action_checks.member_features(A2A))
    rows = [
        {"id": i, "kind": "MUST-ACCEPT", "status": "FAIL" if i in failing else "PASS"} for i in ids
    ]
    passed = len(rows) - len(failing)
    return {
        "rail": "external",
        "target": "card-signing-input",
        "vectors": rows,
        "verifier": {"vectorsExecuted": len(rows)},
        "totals": {
            "vectors": len(rows),
            "pass": passed,
            "fail": len(failing),
            "conform": passed,
            "reasonParityMismatch": 0,
            "suiteRefusals": 0,
        },
    }


def summarize(work: Path, report: dict[str, Any], status: str, **env: str) -> dict[str, str]:
    report_path = work / "report.json"
    report_path.write_text(json.dumps(report))
    out = work / "out"
    out.write_text("")
    done = run(
        [sys.executable, str(SCRIPTS / "action-summary.py")],
        {
            **os.environ,
            "REPORT": str(report_path),
            "STATUS": status,
            "CORPUS_DIR": str(A2A),
            "GITHUB_STEP_SUMMARY": str(work / "summary.md"),
            "GITHUB_OUTPUT": str(out),
            **env,
        },
    )
    assert done.returncode == 0, done.stderr
    return outputs(out)


def case_profile_excuses_only_out_of_profile_failures(work: Path) -> None:
    floats = {k for k, v in action_checks.member_features(A2A).items() if "non-integer-number" in v}
    got = summarize(work, _a2a_report(floats), "1", PROFILE="integer-only")
    assert got["result"] == "pass" and got["out-of-profile"] == "11", got
    assert summarize(work, _a2a_report(floats), "1")["result"] == "fail", (
        "no profile, float failures passed"
    )
    inside = floats | {"A2-001"}
    assert summarize(work, _a2a_report(inside), "1", PROFILE="integer-only")["result"] == "fail", (
        "an in-profile failure was excused"
    )


def case_no_vectors_and_missing_cases(work: Path) -> None:
    empty = _a2a_report(set())
    empty["vectors"], empty["totals"]["vectors"] = [], 0
    assert summarize(work, empty, "0")["result"] == "fail"
    assert summarize(work, empty, "0", FAIL_ON_NO_VECTORS="false")["result"] == "no-verdict"
    short = _a2a_report(set())
    short["vectors"] = short["vectors"][1:]
    short["totals"]["vectors"] -= 1
    short["verifier"]["vectorsExecuted"] -= 1
    got = summarize(work, short, "0")
    assert got["result"] == "fail" and got["missing-cases"] == "1", got
    assert summarize(work, short, "0", FAIL_ON_MISSING_CASE="false")["result"] == "pass"


def case_controls_are_scored_and_judged(work: Path) -> None:
    accept = run(
        [sys.executable, "-S", str(SCRIPTS / "action-control-verifier.py"), "accept", "x.json"]
    )
    reject = run(
        [sys.executable, "-S", str(SCRIPTS / "action-control-verifier.py"), "reject", "x.json"]
    )
    assert (accept.returncode, reject.returncode) == (0, 1)
    assert action_checks.controls(["accept", "reject"], 1, 1)["discriminates"] is True
    lax = action_checks.controls(["accept", "reject"], 2, 1)
    passed_all = " of ".join(("2", "2"))  # built: a fixture figure, not a corpus count
    assert lax["discriminates"] is False
    assert f"always-accept passes {passed_all}" in lax["findings"][0]
    controls = work / "controls"
    controls.mkdir()
    for mode, passed in (("accept", 46), ("reject", 0)):
        (controls / f"always-{mode}.json").write_text(json.dumps({"totals": {"pass": passed}}))
    got = summarize(work, _a2a_report(set()), "0", CONTROLS_DIR=str(controls))
    assert got["control-always-accept"] == "46" and got["discriminates"] == "true", got
    assert "Null controls" in (work / "summary.md").read_text()


# ---------------------------------------------------------------- conformance mode and -S


def conformance(
    work: Path, expected: str, verifier: str, *extra: str
) -> tuple[int, dict[str, Any]]:
    fixture = FIXTURES / "conformance"
    report = work / "conf.json"
    done = run(
        [
            sys.executable,
            "-S",
            str(SCRIPTS / "action-conformance.py"),
            "--expected",
            str(fixture / expected),
            "--cases",
            str(fixture / "cases"),
            "--verifier",
            f"{sys.executable} -S {fixture / verifier}",
            "--report",
            str(report),
            *extra,
        ]
    )
    return done.returncode, json.loads(report.read_text()) if report.is_file() else {}


def case_conformance_mode_holds_each_case(work: Path) -> None:
    code, report = conformance(work, "verify-expected.txt", "verifier.py")
    assert code == 0 and report["totals"]["pass"] == 4, report.get("totals")
    code, report = conformance(work, "verify-expected.txt", "lenient-verifier.py")
    assert code == 1 and {r["id"] for r in report["vectors"] if r["status"] == "FAIL"} == {
        "invalid/flag-false.json",
        "invalid/not-json.json",
    }
    code, report = conformance(work, "verify-expected-missing.txt", "verifier.py")
    assert code == 1 and report["missing"] == ["invalid/removed-case.json"]
    code, _ = conformance(
        work, "verify-expected-missing.txt", "verifier.py", "--fail-on-missing-case", "false"
    )
    assert code == 0


def case_conformance_mode_found_nothing(work: Path) -> None:
    expected = work / "expected.txt"
    expected.write_text("")
    empty = work / "empty"
    empty.mkdir()
    base = [
        sys.executable,
        "-S",
        str(SCRIPTS / "action-conformance.py"),
        "--expected",
        str(expected),
        "--cases",
        str(empty),
        "--verifier",
        "true",
        "--report",
        str(work / "r.json"),
    ]
    assert run(base).returncode == 1
    assert run([*base, "--fail-on-no-vectors", "false"]).returncode == 2


def case_reference_stage_runs_under_dash_s(work: Path) -> None:
    report = work / "r.json"
    report.write_text(json.dumps({"totals": {"vectors": 4}}))
    out = work / "out"
    out.write_text("")
    done = run(
        [sys.executable, "-S", str(SCRIPTS / "action-reference-stage.py")],
        {
            "PATH": os.environ.get("PATH", ""),
            "REPORT": str(report),
            "CORPUS_DIR": str(FIXTURES / "conformance" / "cases"),
            "GITHUB_STEP_SUMMARY": str(work / "s.md"),
            "GITHUB_OUTPUT": str(out),
        },
    )
    assert done.returncode == 0, done.stderr
    got = outputs(out)
    assert got["reference-checked"] == "0" and got["reference-total"] == "4", got
    assert got["reference-verifier-id"] == "unavailable"
    none_of_four = " of ".join(("0", "4"))  # built: the fixture report's own totals
    assert f"reference-checked conformance {none_of_four}" in done.stdout


# ---------------------------------------------------------------- producer: evaluation-claim


def produced(work: Path, record: str, pins: bool = True) -> tuple[int, dict[str, Any]]:
    receipt = work / "receipt.json"
    argv = [
        sys.executable,
        "-m",
        "agent_evidence_vectors.producer",
        "evaluation-claim",
        str(FIXTURES / "claim" / record),
        "--receipt",
        str(receipt),
    ]
    if pins:
        argv += ["--pins", str(FIXTURES / "claim" / "pins.json")]
    done = run(argv, {**os.environ, "PYTHONPATH": str(ROOT / "packaging")})
    return done.returncode, json.loads(receipt.read_text()) if receipt.is_file() else {}


def case_evaluation_claim_is_judged_under_the_pinned_rule(work: Path) -> None:
    code, receipt = produced(work, "record-pass.json")
    assert code == 0 and receipt["result"] == "pass", receipt
    assert receipt["reference"]["verifier"]["id"].endswith("#reader/evaluation-claim")
    assert receipt["acceptance"]["rule"]["sha256"]
    code, receipt = produced(work, "record-refused.json")
    assert code == 1 and "CASE_SET_NOT_ACCEPTED" in receipt["records"][0]["findings"][0]
    code, receipt = produced(work, "record-fail.json")
    assert code == 1 and "verdict fail" in receipt["records"][0]["findings"][0]
    code, receipt = produced(work, "record-pass.json", pins=False)
    assert code == 2 and receipt["result"] == "no-verdict", "a claim with no rule was judged"


# ---------------------------------------------------------------- mutation stage


def mutate(
    work: Path, corpus: str, candidate: str, mode: str, limit: str = "40", stage: Path | None = None
) -> dict[str, str]:
    report = work / "r.json"
    report.write_text(json.dumps({"totals": {"vectors": 1}}))
    out = work / "out"
    out.write_text("")
    done = run(
        [sys.executable, str(stage or SCRIPTS / "action-mutate-stage.py")],
        {
            **os.environ,
            "MUTATE": mode,
            "MUTATE_LIMIT": limit,
            "VERIFIER": candidate,
            "REPORT": str(report),
            "CORPUS_DIR": str(FIXTURES / "mutate" / corpus),
            "GITHUB_STEP_SUMMARY": str(work / "s.md"),
            "GITHUB_OUTPUT": str(out),
        },
    )
    assert done.returncode == 0, done.stderr
    return outputs(out)


def candidate(name: str, *args: str) -> str:
    return " ".join([sys.executable, str(FIXTURES / "mutate" / name), *args])


def case_mutants_both_reject_and_agree(work: Path) -> None:
    got = mutate(work, "aee", candidate("reference_candidate.py"), "bytes")
    assert got["mutation-result"] == "pass", (got, (work / "s.md").read_text())
    assert got["mutation-checked"] == got["mutation-total"] != "0", got
    # Structural mutants are re-signed, so some may change only a field no rule
    # binds: both verifiers then accept it and it is a named survivor. What the
    # stage must show is that the two verifiers never disagree.
    got = mutate(work, "aee", candidate("reference_candidate.py"), "structural")
    assert got["mutation-agreement"] == got["mutation-total"] != "0", got
    survivors = int(got["mutation-survivors"])
    assert got["mutation-result"] == ("pass" if survivors == 0 else "fail"), got
    assert int(got["mutation-checked"]) + survivors == int(got["mutation-total"]), got


def case_bytes_mode_skips_a_member_with_nothing_signed(work: Path) -> None:
    got = mutate(work, "plain", candidate("lenient_candidate.py"), "bytes")
    assert got["mutation-total"] == "0" and got["mutation-result"] == "fail", got
    assert "no DSSE envelope" in (work / "s.md").read_text()


def case_a_lenient_candidate_fails_and_names_survivors(work: Path) -> None:
    got = mutate(work, "aee", candidate("lenient_candidate.py"), "bytes")
    assert got["mutation-result"] == "fail" and got["mutation-checked"] == "0", got
    assert "disagreement" in (work / "s.md").read_text()


def case_one_disagreement_fails(work: Path) -> None:
    got = mutate(work, "aee", candidate("reference_candidate.py", "--flip-one", "0"), "bytes")
    assert got["mutation-result"] == "fail", got
    assert int(got["mutation-agreement"]) == int(got["mutation-total"]) - 1, got


def case_members_with_no_accept_kind_are_named(work: Path) -> None:
    # A manifest that declares no kind leaves nothing to mutate. The stage must say
    # how many listed members it left out, never only that it compared nothing.
    corpus = work / "kindless"
    (corpus / "members").mkdir(parents=True)
    (corpus / "members" / "one.json").write_text('{"ok": true}')
    listed = [{"id": "one", "file": "members/one.json"}]
    (corpus / "MANIFEST.json").write_text(json.dumps({"vectors": listed}))
    got = mutate(work, str(corpus), candidate("lenient_candidate.py"), "structural")
    assert got["mutation-result"] == "fail", got
    notes = json.loads((work / "r.json").read_text())["mutation"]["notes"]
    expected = f"{len(listed)} of {len(listed)} listed members declare no accept kind"
    assert any(expected in n for n in notes), notes


def case_no_reference_route_reads_zero_of_m(work: Path) -> None:
    got = mutate(work, "plain", candidate("lenient_candidate.py"), "structural")
    assert got["mutation-checked"] == "0" and got["mutation-total"] != "0", got
    assert got["mutation-result"] == "fail"
    report = json.loads((work / "r.json").read_text())
    assert (
        report["mutation"]["checked"] == 0
        and "no reference route" in report["mutation"]["notes"][0]
    )


# ---------------------------------------------------------------- the guards go red


def _copy_with(work: Path, script: str, anchor: str, replacement: str) -> Path:
    source = (SCRIPTS / script).read_text(encoding="utf-8")
    assert anchor in source, f"{script}: the guard {anchor!r} moved; update this test"
    mutant = work / "scripts" / script
    mutant.parent.mkdir(parents=True, exist_ok=True)
    mutant.write_text(source.replace(anchor, replacement), encoding="utf-8")
    shutil.copy(SCRIPTS / "action_checks.py", mutant.parent / "action_checks.py")
    shutil.copy(SCRIPTS / "action-reference-stage.py", mutant.parent / "action-reference-stage.py")
    # The copied reference stage imports identifiers relative to its own checkout.
    package = Path("packaging") / "agent_evidence_vectors"
    (work / package).mkdir(parents=True, exist_ok=True)
    for filename in ("__init__.py", "identifiers.py"):
        shutil.copy(ROOT / package / filename, work / package / filename)
    return mutant


def case_a_survivor_tolerant_stage_goes_red(work: Path) -> None:
    mutant = _copy_with(
        work,
        "action-mutate-stage.py",
        '"pass": bool(judged) and tally["checked"] == judged and not refusals,',
        '"pass": True,',
    )
    got = mutate(work, "aee", candidate("lenient_candidate.py"), "bytes", stage=mutant)
    assert got["mutation-result"] == "pass", "the copy without the guard still failed"


def case_a_profile_that_excuses_everything_goes_red(work: Path) -> None:
    mutant = _copy_with(
        work,
        "action-summary.py",
        "gates.profile_excuses = _profile_excuses(report, inside, outside)",
        "gates.profile_excuses = True",
    )
    report = work / "report.json"
    report.write_text(json.dumps(_a2a_report({"A2-001"})))
    out = work / "out"
    out.write_text("")
    run(
        [sys.executable, str(mutant)],
        {
            **os.environ,
            "REPORT": str(report),
            "STATUS": "1",
            "CORPUS_DIR": str(A2A),
            "PROFILE": "integer-only",
            "GITHUB_STEP_SUMMARY": str(work / "s.md"),
            "GITHUB_OUTPUT": str(out),
        },
    )
    assert outputs(out).get("result") == "pass", (
        "the copy that excuses in-profile failures still failed"
    )


def case_a_missing_case_tolerant_count_goes_red(work: Path) -> None:
    mutant = _copy_with(work, "action-conformance.py", "bool(missing) and fail_on_missing", "False")
    fixture = FIXTURES / "conformance"
    done = run(
        [
            sys.executable,
            "-S",
            str(mutant),
            "--expected",
            str(fixture / "verify-expected-missing.txt"),
            "--cases",
            str(fixture / "cases"),
            "--verifier",
            f"{sys.executable} -S {fixture / 'verifier.py'}",
            "--report",
            str(work / "r.json"),
        ]
    )
    assert done.returncode == 0, "the copy without the missing-case guard still failed"


# ---------------------------------------------------------------- broken by the adversary pass
#
# Each case below is an input that turned a red run green (or green-looking)
# before the fix next to it. The case states what the input did.


def _load(script: str) -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location(script.replace("-", "_"), SCRIPTS / script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def case_profile_features_come_from_tokens_not_spellings(work: Path) -> None:
    # An escaped backslash before `u00e9` is six ASCII characters; it read as a
    # non-ASCII escape and moved the member out of `ascii-only`.
    assert action_checks.features_of(b'{"input": {"s": "\\\\u00e9"}}') == set()
    assert action_checks.features_of(b'{"input": {"s": "\\u00e9"}}') == {"non-ascii"}
    # A nested `"input": 1.5` before an integer top-level input moved the member
    # out of `integer-only`.
    assert action_checks.features_of(b'{"meta": {"input": 1.5}, "input": {"n": 1}}') == set()
    # NaN and Infinity are not JSON numbers; a member carrying one needs no
    # float support to be rejected, so it stays in `integer-only`.
    assert action_checks.features_of(b'{"input_raw": "{\\"n\\": NaN}"}') == set()
    assert action_checks.features_of(b'{"input": [-0, 9007199254740993]}') == {
        "negative-zero",
        "unsafe-integer",
    }
    unparsed = action_checks.features_of(b'{"input_raw": "{\\"s\\": \\"\\\\\\\\u00e9\\", 1.5"}')
    assert unparsed == {"non-integer-number"}, unparsed


def case_an_id_two_members_share_carries_no_feature(work: Path) -> None:
    corpus = work / "c"
    corpus.mkdir()
    (corpus / "a.json").write_text(json.dumps({"id": "A", "input": {"x": 1.5}}))
    # Member B's file says its id is "A": a float in member A must not excuse it.
    (corpus / "b.json").write_text(json.dumps({"id": "A", "input": {"x": 1}}))
    (corpus / "MANIFEST.json").write_text(
        json.dumps({"vectors": [{"id": "A", "path": "a.json"}, {"id": "B", "path": "b.json"}]})
    )
    features = action_checks.member_features(corpus)
    assert features["A"] == set() and features["B"] == set(), features


def case_a_profile_never_excuses_an_exit_it_does_not_explain(work: Path) -> None:
    # Every row passes and the harness still exited 1: the profile explains
    # nothing, and before the fix the run read `pass`.
    got = summarize(work, _a2a_report(set()), "1", PROFILE="integer-only")
    assert got["result"] == "fail", got
    floats = {k for k, v in action_checks.member_features(A2A).items() if "non-integer-number" in v}
    report = _a2a_report(floats)
    report["totals"]["fail"] += 1  # a failure the rows do not show
    assert summarize(work, report, "1", PROFILE="integer-only")["result"] == "fail"
    report = _a2a_report(floats)
    report["totals"]["vectors"] += 1  # a vector the report counts and does not list
    assert summarize(work, report, "1", PROFILE="integer-only")["result"] == "fail"


def case_a_disk_count_never_turns_a_scored_report_into_no_verdict(work: Path) -> None:
    # The corpus directory lists every member and holds none of them, while the
    # report scored them all and one failed. With both flags false the run read
    # `no-verdict`, which the action does not fail.
    corpus = work / "listed-only"
    corpus.mkdir()
    shutil.copy(A2A / "MANIFEST.json", corpus / "MANIFEST.json")
    got = summarize(
        work,
        _a2a_report({"A2-001"}),
        "1",
        CORPUS_DIR=str(corpus),
        FAIL_ON_NO_VECTORS="false",
        FAIL_ON_MISSING_CASE="false",
    )
    assert got["result"] == "fail", got


def case_a_corpus_directory_that_did_not_resolve_is_not_a_clean_count(work: Path) -> None:
    # The replay step writes an empty corpus-dir when it cannot resolve one; the
    # missing-case check was then skipped and the run passed.
    got = summarize(work, _a2a_report(set()), "0", CORPUS_DIR="")
    assert got["result"] == "fail", got
    assert "Cases were not counted" in (work / "summary.md").read_text()
    got = summarize(work, _a2a_report(set()), "0", CORPUS_DIR="", FAIL_ON_MISSING_CASE="false")
    assert got["result"] == "pass", got


def case_no_report_over_a_directory_with_files_is_not_an_empty_corpus(work: Path) -> None:
    cases = work / "cases"
    cases.mkdir()
    (cases / "one.json").write_text("{}")
    out = work / "out"
    out.write_text("")
    done = run(
        [sys.executable, str(SCRIPTS / "action-summary.py")],
        {
            **os.environ,
            "REPORT": str(work / "never-written.json"),
            "STATUS": "2",
            "CORPUS_DIR": str(cases),
            "FAIL_ON_NO_VECTORS": "false",
            "GITHUB_STEP_SUMMARY": str(work / "s.md"),
            "GITHUB_OUTPUT": str(out),
        },
    )
    assert done.returncode == 0, done.stderr
    assert outputs(out)["result"] == "fail", outputs(out)


def _conform(
    work: Path, expected: Path, verifier: str, cases: Path, cwd: Path | None = None
) -> tuple[int, dict[str, str]]:
    out = work / "out"
    out.write_text("")
    done = run(
        [
            sys.executable,
            "-S",
            str(SCRIPTS / "action-conformance.py"),
            "--expected",
            str(expected),
            "--cases",
            str(cases),
            "--verifier",
            verifier,
            "--report",
            str(work / "conf.json"),
            "--github",
        ],
        {**os.environ, "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(work / "s.md")},
        cwd,
    )
    return done.returncode, outputs(out)


def case_a_conformance_check_that_cannot_start_fails(work: Path) -> None:
    fixture = FIXTURES / "conformance"
    good = f"{sys.executable} -S {fixture / 'verifier.py'}"
    # A misspelt expected-verdicts path wrote result=no-verdict, which the
    # action's last step lets through: a green job that checked nothing.
    code, got = _conform(work, work / "no-such-file.txt", good, fixture / "cases")
    assert code == 3 and got["result"] == "fail", (code, got)
    # A JSON expected file listing one case twice kept the last verdict silently.
    twice = work / "twice.json"
    twice.write_text('{"valid/minimal.json": "invalid", "valid/minimal.json": "valid"}')
    code, got = _conform(work, twice, good, fixture / "cases")
    assert code == 3 and got["result"] == "fail", (code, got)
    # An empty verifier ran each case file as the program.
    code, got = _conform(work, fixture / "verify-expected.txt", "", fixture / "cases")
    assert code == 3 and got["result"] == "fail", (code, got)


def case_conformance_paths_keep_hashes_and_never_read_as_options(work: Path) -> None:
    cases = work / "cases"
    cases.mkdir()
    (cases / "#12.json").write_text("{}")
    (cases / "-v.json").write_text("{}")
    expected = work / "expected.txt"
    # `#` at the start of a line opens a comment, so a name that starts with one is
    # written `./#12.json`, the way a shell would need it too.
    expected.write_text("./#12.json valid  # a comment after whitespace\n-v.json valid\n")
    assert action_checks.read_expected(expected) == {"#12.json": "valid", "-v.json": "valid"}
    seen = work / "seen.txt"
    echo = work / "echo.py"
    echo.write_text(f"import sys\nopen({str(seen)!r}, 'a').write(sys.argv[1] + '\\n')\n")
    # Run from inside the cases directory, so the case path is the bare name.
    code, got = _conform(work, expected, f"{sys.executable} -S {echo}", Path("."), cases)
    assert code == 0 and got["result"] == "pass", (code, got)
    args = seen.read_text().split()
    assert "./-v.json" in args and "-v.json" not in args, args


def case_a_windows_command_line_loses_its_quotes(work: Path) -> None:
    words = action_checks.split_command('"C:\\Program Files\\v.exe" --json', windows=True)
    assert words == ["C:\\Program Files\\v.exe", "--json"], words
    assert action_checks.split_command("./v --json", windows=False) == ["./v", "--json"]
    try:
        action_checks.split_command("   ", windows=False)
    except ValueError:
        return
    raise AssertionError("an empty verifier command was accepted")


def case_a_move_that_changes_nothing_is_no_mutant(work: Path) -> None:
    stage = _load("action-mutate-stage.py")
    assert "to 2^53" not in dict(stage.nudged(2**53)), stage.nudged(2**53)
    assert "plus one" not in dict(stage.nudged(1e300)), stage.nudged(1e300)
    assert all(
        new != value for value in (0, 2**64 - 1, "x", True) for _, new in stage.nudged(value)
    )
    for hostile in ("../../escape", "a/b", "..", ""):
        name = stage.file_name(hostile, "m000001")
        assert "/" not in name and not name.startswith("."), name


def case_an_always_reject_verifier_fails_the_mutation_stage(work: Path) -> None:
    # Every mutant must be rejected, so a verifier that rejects everything read
    # every mutant as checked and passed. Its control (the unmutated member,
    # rebuilt the way the mutants are) is rejected too, and that fails the stage.
    reject = f"{sys.executable} -S -c 'import sys; sys.exit(1)'"
    got = mutate(work, "aee", reject, "bytes")
    assert got["mutation-result"] == "fail" and got["mutation-checked"] == "0", got
    assert "the unmutated member" in (work / "s.md").read_text()


def case_a_wrong_resign_key_is_caught_by_the_control(work: Path) -> None:
    # A corpus whose key recipe the stage reads wrongly re-signs every mutant
    # with a key no verifier trusts: each is rejected for its signature, never
    # for its edit, and was counted as checked.
    corpus = FIXTURES / "mutate" / "aee-wrong-key"
    got = mutate(work, "aee-wrong-key", candidate("reference_candidate.py"), "structural", "400")
    report = json.loads((work / "r.json").read_text())["mutation"]
    assert got["mutation-result"] == "fail", got
    assert report["controls"]["failed"] >= 1, report["controls"]
    assert "re-signed unchanged" in " ".join(report["refusals"]), report["refusals"]
    assert corpus.is_dir()


def case_a_control_keeps_the_members_tier_and_a_mutant_need_not(work: Path) -> None:
    # The reference keeps a wrong-key signature `valid` and drops only its tier, so
    # a control is held to the member's attested tier. A mutant is not: an edit that
    # lowers the tier (a basis other than substrate) is the reference's own reading,
    # and holding a mutant to it made the reference disagree with itself.
    import copy
    import hashlib

    stage = _load("action-mutate-stage.py")
    corpus = FIXTURES / "mutate" / "aee"
    manifest = action_checks.manifest_of(corpus)
    assert manifest is not None, "the AEE fixture has no manifest"
    route = stage.reference_route(manifest, corpus)
    assert route is not None, "no reference route into the AEE fixture"
    judge, _, judge_control = route
    member = action_checks.listed_members(manifest)[0]
    document = json.loads((corpus / member["path"]).read_bytes())
    path = next(stage.envelopes(document))
    inner = json.loads(stage.base64.b64decode(stage.get_at(document, path)["payload"]))
    right = stage.key_seed(manifest)
    wrong = hashlib.sha256(b"not-the-published-label").digest()
    dropped = copy.deepcopy(document)
    dropped["predicate"]["attackResults"][0]["basis"] = "substratf"
    files = {
        "true": json.dumps(document).encode(),
        "right-key": stage._resealed_as_is(document, path, inner, right)(),
        "wrong-key": stage._resealed_as_is(document, path, inner, wrong)(),
        "dropped-tier": json.dumps(dropped).encode(),
    }
    seen = {}
    for name, data in files.items():
        (work / f"{name}.json").write_bytes(data)
        entry = {"id": member["id"], "file": f"{name}.json"}
        seen[name] = (judge_control(entry, work), judge(entry, work))
    assert seen["true"] == ("valid", "valid"), seen
    assert seen["right-key"] == ("valid", "valid"), seen
    assert seen["wrong-key"][0] != "valid", seen
    assert seen["dropped-tier"][0] != "valid", seen
    assert seen["dropped-tier"][1] == "valid", seen


def case_a_control_tolerant_stage_goes_red(work: Path) -> None:
    mutant = _copy_with(work, "action-mutate-stage.py", "if control[key]:", "if False:")
    reject = f"{sys.executable} -S -c 'import sys; sys.exit(1)'"
    got = mutate(work, "aee", reject, "bytes", stage=mutant)
    assert got["mutation-checked"] == got["mutation-total"] != "0", (
        "the copy without the control check still refused the always-reject verifier"
    )


def case_a_profile_excuse_without_its_cause_goes_red(work: Path) -> None:
    mutant = _copy_with(work, "action-summary.py", 'and outside["fail"] > 0', "")
    report = work / "report.json"
    report.write_text(json.dumps(_a2a_report(set())))
    out = work / "out"
    out.write_text("")
    run(
        [sys.executable, str(mutant)],
        {
            **os.environ,
            "REPORT": str(report),
            "STATUS": "1",
            "CORPUS_DIR": str(A2A),
            "PROFILE": "integer-only",
            "GITHUB_STEP_SUMMARY": str(work / "s.md"),
            "GITHUB_OUTPUT": str(out),
        },
    )
    assert outputs(out).get("result") == "pass", "the copy without the cause check still failed"


def case_a_runtime_replay_is_counted_by_scenario(work: Path) -> None:
    # The runtime corpora keep one directory per case and score each scenario
    # once: the first count read all 54 uncertain-effect cases as missing and
    # failed the reference runtime that passed every scenario.
    corpus = ROOT / "corpora" / "vectors-uncertain-effect"
    members = action_checks.listed_members(action_checks.manifest_of(corpus) or {})
    scenarios = sorted({m["entry"]["runtime"]["scenario"]["id"] for m in members})
    report = {"unit": "runtime scenario", "vectors": [{"id": i} for i in scenarios]}
    counted = action_checks.count_cases(corpus, report)
    assert counted["present"] == counted["listed"] == len(members), counted
    assert not counted["missingFromReport"] and counted["reportGap"] == 0, counted
    report["vectors"] = report["vectors"][1:]
    assert action_checks.count_cases(corpus, report)["missingFromReport"] == [scenarios[0]]
    copy = work / "ue"
    shutil.copytree(corpus, copy)
    first = members[0]
    (copy / first["path"] / next(iter(first["entry"]["files"]))).unlink()
    assert action_checks.count_cases(copy)["missingOnDisk"] == [first["path"]]


def _w3c_report(work: Path) -> dict[str, Any]:
    """The report the harness writes for a verifier that answers every member right.

    ``run_external`` writes it; only the call of the verifier is replaced, by
    the member's expected answer, so the report has the shape the Action reads.
    """
    sys.path.insert(0, str(ROOT / "packaging"))
    from agent_evidence_vectors import w3creport  # noqa: PLC0415

    manifest = action_checks.manifest_of(W3C) or {}
    expected = {e["id"]: e["expected"] for e in manifest["vectors"]}

    def answer(command: list[str], directory: str) -> Any:
        (name,) = os.listdir(directory)
        want = expected[name.removesuffix(".json")]
        line = json.dumps({"verdict": want["verdict"], "rejects": want["rejects"]})
        return w3creport._Reply(True, True, line, want["verdict"], want["rejects"])

    path = work / "w3c-report.json"
    saved, w3creport._ask = w3creport._ask, answer
    try:
        code = w3creport.run_external(str(W3C), ["oracle"], str(path), "test")
    finally:
        w3creport._ask = saved
    assert code == 0, f"the harness exited {code} on a verifier that answers every member right"
    report: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return report


def case_members_outside_a_selection_are_not_missing(work: Path) -> None:
    # The v0.1 report corpus asks a verifier about its section 10 members
    # only. The first count read the 104 others as missing, so a verifier that
    # passed every member it was asked about failed the job.
    report = _w3c_report(work)
    left = [i for row in report["notAttempted"] for i in row["ids"]]
    assert left, "the report names no member outside the selection"
    got = summarize(work, report, "0", CORPUS_DIR=str(W3C))
    assert got["result"] == "pass" and got["missing-cases"] == "0", got
    summary = (work / "summary.md").read_text(encoding="utf-8")
    assert f"**Outside the run:** {len(left)} listed members" in summary, summary
    short = json.loads(json.dumps(report))
    dropped = short["vectors"].pop()
    short["totals"]["vectors"] -= 1
    short["totals"]["pass"] -= 1
    got = summarize(work, short, "0", CORPUS_DIR=str(W3C))
    assert got["result"] == "fail" and got["missing-cases"] == "1", got
    assert f"`{dropped['id']}`" in (work / "summary.md").read_text(encoding="utf-8")


def case_a_not_attempted_list_is_taken_only_whole(work: Path) -> None:
    report = _w3c_report(work)
    scored = report["vectors"][0]["id"]
    left = sum(row["members"] for row in report["notAttempted"])

    def broken(edit: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        copy: dict[str, Any] = json.loads(json.dumps(report))
        edit(copy)
        return copy

    def add_id(name: str) -> Callable[[dict[str, Any]], None]:
        def edit(copy: dict[str, Any]) -> None:
            copy["notAttempted"][0]["ids"].append(name)
            copy["notAttempted"][0]["members"] += 1

        return edit

    def repeat(copy: dict[str, Any]) -> None:
        entry = copy["notAttempted"][0]
        entry["ids"].append(entry["ids"][0])
        entry["members"] += 1

    def miscount(copy: dict[str, Any]) -> None:
        copy["notAttempted"][0]["members"] += 1

    for label, edit in (
        ("an unlisted id", add_id("not-a-member")),
        ("a scored id", add_id(scored)),
        ("an id named twice", repeat),
        ("a count that is not its ids", miscount),
    ):
        got = summarize(work, broken(edit), "0", CORPUS_DIR=str(W3C))
        assert got["result"] == "fail", f"{label}: {got}"
        assert int(got["missing-cases"]) >= left, f"{label}: {got}"
        assert "list was refused" in (work / "summary.md").read_text(encoding="utf-8"), label

    def remove_ids(copy: dict[str, Any]) -> None:
        for row in copy["notAttempted"]:
            row.pop("ids")

    # Counts with no ids exclude nothing, so every member outside it is missing.
    counts_only = broken(remove_ids)
    got = summarize(work, counts_only, "0", CORPUS_DIR=str(W3C))
    assert got["result"] == "fail" and got["missing-cases"] == str(left), got


# ---------------------------------------------------------------- one case per report shape
#
# The package's readers do not write one report shape. The rail, the a2a suite
# and the runtime replays write per-member rows under `vectors` with PASS and
# FAIL; the agent audit record suite writes them under `rows` with pass and
# fail and no `pass` total; most other suites write totals and failures and no
# row at all. The action's v0.40.0 readers knew the first shape only, so the
# audit record corpus, replayed by a verifier that answered every member,
# read as every member not scored and failed the job.

AUDIT = ROOT / "corpora" / "vectors-agent-audit-record"
#: Members the corpus lists, read from its manifest so the cases below hold a derived count.
LISTED = json.loads((AUDIT / "MANIFEST.json").read_text(encoding="utf-8"))["vectors"]
MEMBERS = len(LISTED)
#: The report the audit record suite wrote in a hosted run of the v0.40.0 action
#: (the mi-24 conformance workflow, artifact mi24-audit-record-report), with the
#: `controls` and `reference` blocks the action adds afterwards taken out. The
#: file is a recording, so it names the members the corpus listed that day.
AUDIT_REPORT = FIXTURES / "audit-record-report.json"


def _audit_report() -> dict[str, Any]:
    """The recorded report, plus a passing row for each member the corpus has gained since.

    The cases below score a report against the corpus on disk, which grows
    with each member a draft revision adds. Reading the recording alone would
    leave every later member unscored and fail the cases on the count; each
    gained member is therefore added as the row a conforming replay writes,
    and the totals follow, so the report always names every listed member. A
    member regenerated since keeps its draftId and moves its id, which is a digest
    of its bytes, so its recorded row takes the id the corpus lists now.
    """
    report = json.loads(AUDIT_REPORT.read_text(encoding="utf-8"))
    listed_id = {member["draftId"]: member["id"] for member in LISTED}
    for row in report["rows"]:
        row["id"] = listed_id.get(row["draftId"], row["id"])
    scored = {row["id"] for row in report["rows"]}
    for member in LISTED:
        if member["id"] in scored:
            continue
        report["rows"].append(
            {
                "conformance": "conform",
                "conformanceReasons": [],
                "draftId": member["draftId"],
                "id": member["id"],
                "kind": member["kind"],
                "reasonParityFindings": [],
                "status": "pass",
                "text": "proposed" if "proposed" in member else "published",
            }
        )
        text = report["rows"][-1]["text"]
        report["totals"]["vectors"] += 1
        report["totals"]["conform"] += 1
        report["totals"][text] += 1
        report["verifier"]["vectorsExecuted"] += 1
    return report


def _totals_only(report: dict[str, Any], answered: int | None) -> dict[str, Any]:
    """The report a suite writes when it names no member: totals, a verifier block, failures."""
    out = {k: v for k, v in report.items() if k not in ("rows", "vectors")}
    out["totals"] = {**report["totals"]}
    if answered is None:
        out["totals"].pop("vectors")
        out["verifier"] = {"command": "x"}
    else:
        out["totals"]["vectors"] = answered
        out["verifier"] = {**report["verifier"], "vectorsExecuted": answered}
    return out


def case_a_rows_report_is_counted_by_its_rows(work: Path) -> None:
    report = _audit_report()
    assert "vectors" not in report and len(report["rows"]) == MEMBERS
    got = summarize(work, report, "0", CORPUS_DIR=str(AUDIT))
    assert got["result"] == "pass" and got["missing-cases"] == "0", got
    assert got["vectors-found"] == str(MEMBERS) and got["executed"] == str(MEMBERS), got
    # The audit report counts no unchecked vectors, so that column is shown as absent.
    row = f"| {MEMBERS} | {MEMBERS} | 0 | n/a | {MEMBERS} |"
    assert row in (work / "summary.md").read_text(), "the pass column"
    # The bypass: a replay that scored one member fewer, with its totals
    # edited to agree, still names the member it dropped and fails.
    dropped = _audit_report()
    gone = dropped["rows"].pop()
    dropped["totals"]["vectors"] -= 1
    dropped["totals"]["conform"] -= 1
    dropped["verifier"]["vectorsExecuted"] -= 1
    got = summarize(work, dropped, "0", CORPUS_DIR=str(AUDIT))
    assert got["result"] == "fail" and got["missing-cases"] == "1", got
    assert f"`{gone['id']}`" in (work / "summary.md").read_text(), "the dropped member is named"


def case_a_rows_report_keeps_its_failures_and_profile_split(work: Path) -> None:
    report = _audit_report()
    bad = report["rows"][0]
    bad.update(status="fail", conformance="fail", conformanceReasons=["wrong verdict"])
    report["totals"]["fail"], report["totals"]["conform"] = 1, MEMBERS - 1
    got = summarize(work, report, "1", CORPUS_DIR=str(AUDIT))
    assert got["result"] == "fail", got
    table = (work / "summary.md").read_text()
    assert f"| `{bad['id']}` | {bad['kind']} | wrong verdict |" in table, "the failure table"
    split = action_checks.split_by_profile(
        report, {}, {"name": "x", "excludes": frozenset(), "ids": frozenset()}
    )
    assert split["inProfile"] == {"vectors": MEMBERS, "pass": MEMBERS - 1, "fail": 1}, split
    assert split["inProfileFailures"] == [bad["id"]], split
    outside = action_checks.split_by_profile(
        report, {}, {"name": "x", "excludes": frozenset(), "ids": frozenset({bad["id"]})}
    )
    assert outside["outOfProfile"] == {"vectors": 1, "pass": 0, "fail": 1}, outside


def case_the_pass_count_is_never_a_missing_number_read_as_zero(work: Path) -> None:
    rows = _audit_report()
    assert action_checks.report_pass_count(rows) == MEMBERS
    assert action_checks.report_pass_count({"totals": {"pass": 7}, "vectors": []}) == 7
    assert action_checks.report_pass_count(_totals_only(rows, MEMBERS)) is None
    controls = work / "controls"
    controls.mkdir()
    (controls / "always-accept.json").write_text(json.dumps(_audit_report()))
    (controls / "always-reject.json").write_text(json.dumps(_totals_only(rows, MEMBERS)))
    got = summarize(work, _audit_report(), "0", CORPUS_DIR=str(AUDIT), CONTROLS_DIR=str(controls))
    assert got["control-always-accept"] == str(MEMBERS), got
    assert got["control-always-reject"] == "" and got["discriminates"] == "", got


def case_a_report_with_no_rows_is_counted_from_its_totals(work: Path) -> None:
    whole = _totals_only(_audit_report(), MEMBERS)
    got = summarize(work, whole, "0", CORPUS_DIR=str(AUDIT))
    assert got["result"] == "pass" and got["missing-cases"] == "0", got
    assert got["discriminates"] == "", "a report with no member kind showed it discriminates"
    assert "counted from its totals" in (work / "summary.md").read_text()
    short = _totals_only(_audit_report(), MEMBERS - 1)
    got = summarize(work, short, "0", CORPUS_DIR=str(AUDIT))
    assert got["result"] == "fail" and got["missing-cases"] == "1", got
    unsaid = action_checks.count_cases(AUDIT, {"totals": {}, "verifier": {"command": "x"}})
    assert unsaid["reportGap"] == MEMBERS and unsaid["missingFromReport"] == [], unsaid
    # Two counts, and the smaller one decides.
    split = _totals_only(_audit_report(), MEMBERS)
    split["verifier"]["vectorsExecuted"] = 200
    got = summarize(work, split, "0", CORPUS_DIR=str(AUDIT))
    assert got["result"] == "fail" and got["missing-cases"] == str(MEMBERS - 200), got


def case_the_v0400_row_reader_goes_red_on_the_audit_record_report(work: Path) -> None:
    """Putting the v0.40.0 reader back (rows read from `vectors` only) fails the real report."""
    scripts = work / "scripts"
    scripts.mkdir()
    shutil.copy(SCRIPTS / "action-summary.py", scripts / "action-summary.py")
    old_reader = (
        "\n\ndef report_rows(report):\n"
        '    return [row for row in report.get("vectors") or [] if isinstance(row, dict)]\n'
    )
    source = (SCRIPTS / "action_checks.py").read_text(encoding="utf-8")
    (scripts / "action_checks.py").write_text(source + old_reader, encoding="utf-8")
    report = work / "report.json"
    report.write_text(AUDIT_REPORT.read_text(encoding="utf-8"))
    out = work / "out"
    out.write_text("")
    run(
        [sys.executable, str(scripts / "action-summary.py")],
        {
            **os.environ,
            "REPORT": str(report),
            "STATUS": "0",
            "CORPUS_DIR": str(AUDIT),
            "GITHUB_STEP_SUMMARY": str(work / "s.md"),
            "GITHUB_OUTPUT": str(out),
        },
    )
    got = outputs(out)
    assert got["result"] == "fail" and got["missing-cases"] == str(MEMBERS), (
        "the v0.40.0 reader no longer fails the audit record report; the cases above prove nothing"
    )


CASES: list[Case] = [
    case_inputs_exist_with_strict_defaults,
    case_conformance_mode_installs_nothing,
    case_the_summary_decides_the_replay_job,
    case_a2a_float_inputs_are_out_of_integer_only,
    case_a_profile_file_names_features_and_ids,
    case_counts_name_a_missing_case,
    case_profile_excuses_only_out_of_profile_failures,
    case_no_vectors_and_missing_cases,
    case_controls_are_scored_and_judged,
    case_conformance_mode_holds_each_case,
    case_conformance_mode_found_nothing,
    case_reference_stage_runs_under_dash_s,
    case_evaluation_claim_is_judged_under_the_pinned_rule,
    case_mutants_both_reject_and_agree,
    case_bytes_mode_skips_a_member_with_nothing_signed,
    case_a_lenient_candidate_fails_and_names_survivors,
    case_one_disagreement_fails,
    case_no_reference_route_reads_zero_of_m,
    case_members_with_no_accept_kind_are_named,
    case_a_survivor_tolerant_stage_goes_red,
    case_a_profile_that_excuses_everything_goes_red,
    case_a_missing_case_tolerant_count_goes_red,
    case_profile_features_come_from_tokens_not_spellings,
    case_an_id_two_members_share_carries_no_feature,
    case_a_profile_never_excuses_an_exit_it_does_not_explain,
    case_a_disk_count_never_turns_a_scored_report_into_no_verdict,
    case_a_corpus_directory_that_did_not_resolve_is_not_a_clean_count,
    case_no_report_over_a_directory_with_files_is_not_an_empty_corpus,
    case_a_conformance_check_that_cannot_start_fails,
    case_conformance_paths_keep_hashes_and_never_read_as_options,
    case_a_windows_command_line_loses_its_quotes,
    case_a_move_that_changes_nothing_is_no_mutant,
    case_an_always_reject_verifier_fails_the_mutation_stage,
    case_a_wrong_resign_key_is_caught_by_the_control,
    case_a_control_keeps_the_members_tier_and_a_mutant_need_not,
    case_a_control_tolerant_stage_goes_red,
    case_a_profile_excuse_without_its_cause_goes_red,
    case_a_runtime_replay_is_counted_by_scenario,
    case_members_outside_a_selection_are_not_missing,
    case_a_not_attempted_list_is_taken_only_whole,
    case_a_rows_report_is_counted_by_its_rows,
    case_a_rows_report_keeps_its_failures_and_profile_split,
    case_the_pass_count_is_never_a_missing_number_read_as_zero,
    case_a_report_with_no_rows_is_counted_from_its_totals,
    case_the_v0400_row_reader_goes_red_on_the_audit_record_report,
]


def main() -> int:
    failed = 0
    for case in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                case(Path(tmp))
                print(f"ok   {case.__name__}")
            except AssertionError as exc:
                failed += 1
                print(f"FAIL {case.__name__}: {exc}")
    print(f"{len(CASES) - failed}/{len(CASES)} cases passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
