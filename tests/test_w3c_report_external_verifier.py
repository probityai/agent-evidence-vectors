"""The external-verifier contract of the v0.1 per-check report corpus."""

from __future__ import annotations

import hashlib
import importlib
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))

w3creport = importlib.import_module("agent_evidence_vectors.w3creport")

CORPUS = ROOT / "corpora" / "vectors-w3c-report"
HARNESS = ROOT / "packaging" / "run_vectors.py"
MANIFEST = json.loads((CORPUS / "MANIFEST.json").read_text(encoding="utf-8"))
# Only the v0.1 rows carry a status; a draft's own requirement rows have none.
STATUS = {row["id"]: row.get("status") for row in MANIFEST["requirements"]}
SELECTED = sorted(
    (e for e in MANIFEST["vectors"] if w3creport.outside_selection(e, STATUS) is None),
    key=lambda e: e["id"],
)

# A verifier driven by a mode: it reads the one member it is handed, writes
# what it saw to a log, and answers from the manifest or as the mode says.
VERIFIER = '''
import json, os, sys
mode, manifest, log, directory = sys.argv[1:5]
names = os.listdir(directory)
with open(os.path.join(directory, names[0]), "rb") as handle:
    raw = handle.read()
member = json.loads(raw)
with open(log, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({"names": names, "fields": sorted(member)}) + "\\n")
with open(manifest, encoding="utf-8") as handle:
    document = json.load(handle)
rows = {r["id"]: r for r in document["vectors"]}
ROWS = sorted(r["id"] for r in document["requirements"])
expected = rows[member["id"]]["expected"]
other = {"accept": "reject", "reject": "accept"}
answer = {"verdict": expected["verdict"], "rejects": expected["rejects"]}
if mode == "cannot-tell":
    answer = {"verdict": "cannot-tell"}
if mode == "differ":
    answer = {"verdict": other[expected["verdict"]]}
if mode == "wrong-row":
    answer["rejects"] = ["W3C-R-999"] if expected["verdict"] == "reject" else []
if mode == "no-rows":
    answer = {"verdict": expected["verdict"], "ground": "extra fields are ignored"}
if mode == "allrows" and expected["verdict"] == "reject":
    answer["rejects"] = ROWS
if mode == "garbage-rows" and expected["verdict"] == "reject":
    answer["rejects"] = ["not-a-row", "W3C-R-999", *expected["rejects"]]
if mode == "duplicate-rows" and expected["verdict"] == "reject":
    answer["rejects"] = expected["rejects"] * 2
if mode == "accept-with-rejects" and expected["verdict"] == "accept":
    answer["rejects"] = ["W3C-R-001"]
if mode == "always-reject-allrows":
    answer = {"verdict": "reject", "rejects": ROWS}
if mode == "bad-verdict":
    answer = {"verdict": "valid"}
if mode == "bad-rejects":
    answer["rejects"] = "W3C-R-001"
if mode == "not-json":
    print("accept")
    sys.exit(0)
if mode == "silent":
    sys.exit(0)
print("diagnostic line")
print(json.dumps(answer, ensure_ascii=False))
sys.exit(1 if mode == "exit-1" else 0)
'''


_RUNS: dict[str, tuple[subprocess.CompletedProcess[str], Path, Path]] = {}


def _run(tmp_path: Path, mode: str) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    """One harness run per mode for the module: each costs one call per member.

    The run's files stay in the directory of the first test that asked for it,
    which pytest keeps for the session.
    """
    if mode not in _RUNS:
        _RUNS[mode] = _harness(tmp_path, mode)
    return _RUNS[mode]


def _harness(tmp_path: Path, mode: str) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    script = tmp_path / "verifier.py"
    script.write_text(VERIFIER, encoding="utf-8")
    report = tmp_path / "report.json"
    log = tmp_path / "log.jsonl"
    command = f"{sys.executable} {script} {mode} {CORPUS / 'MANIFEST.json'} {log}"
    done = subprocess.run(
        [sys.executable, str(HARNESS), "--vectors", str(CORPUS), "--verifier", command,
         "--report", str(report)],
        capture_output=True, text=True, check=False, timeout=600, cwd=tmp_path,
    )
    return done, report, log


def _totals(report: Path) -> dict[str, int]:
    return dict(json.loads(report.read_text(encoding="utf-8"))["totals"])


def test_a_verifier_that_answers_the_manifest_passes_every_selected_member(
    tmp_path: Path,
) -> None:
    done, report, log = _run(tmp_path, "oracle")
    assert done.returncode == 0, done.stdout + done.stderr
    body = json.loads(report.read_text(encoding="utf-8"))
    totals = body["totals"]
    assert totals["vectors"] == totals["pass"] == totals["agree"] == len(SELECTED)
    assert totals["fail"] == totals["suiteRefusals"] == totals["errored"] == 0
    rejects = sum(1 for e in SELECTED if e["kind"] == "reject")
    assert totals["rejectsNamed"] == rejects
    assert body["rail"] == "external"
    assert body["verifier"]["vectorsExecuted"] == len(SELECTED)
    assert body["corpus"]["corpusDigest"] == MANIFEST["corpusDigest"]
    left = sum(row["members"] for row in body["notAttempted"])
    assert left + len(SELECTED) == len(MANIFEST["vectors"])
    assert [row["id"] for row in body["vectors"]] == [e["id"] for e in SELECTED]
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [c["names"] for c in calls] == [[f"{e['id']}.json"] for e in SELECTED]
    for call in calls:
        assert set(call["fields"]) <= {"id", "resolves", "subject"}
        assert "subject" in call["fields"]


def test_the_answers_digest_binds_each_answer_line_to_its_member(tmp_path: Path) -> None:
    _, report, _ = _run(tmp_path, "cannot-tell")
    line = json.dumps({"verdict": "cannot-tell"})
    body = "".join(f"{e['id']}\t{line}\n" for e in SELECTED)
    expected = hashlib.sha256(body.encode()).hexdigest()
    assert json.loads(report.read_text(encoding="utf-8"))["verifier"]["answersSha256"] == expected


def test_two_runs_that_leave_different_members_unanswered_never_share_a_digest() -> None:
    answer = json.dumps({"verdict": "accept"})
    ids = [e["id"] for e in SELECTED[:3]]
    first = w3creport.answers_digest([(ids[0], None), (ids[1], answer), (ids[2], answer)])
    second = w3creport.answers_digest([(ids[0], answer), (ids[1], None), (ids[2], answer)])
    assert first != second


@pytest.mark.parametrize(
    ("mode", "column"), [("cannot-tell", "cannotTell"), ("differ", "differ")]
)
def test_an_answer_that_is_not_agreement_fails_in_its_own_column(
    tmp_path: Path, mode: str, column: str
) -> None:
    done, report, _ = _run(tmp_path, mode)
    assert done.returncode == 1, done.stdout + done.stderr
    totals = _totals(report)
    assert totals[column] == totals["fail"] == len(SELECTED)
    assert totals["agree"] == totals["pass"] == 0


def test_a_reject_naming_the_wrong_requirement_fails_on_the_reason(tmp_path: Path) -> None:
    done, report, _ = _run(tmp_path, "wrong-row")
    assert done.returncode == 1
    totals = _totals(report)
    rejects = sum(1 for e in SELECTED if e["kind"] == "reject")
    assert totals["reasonParityMismatch"] == totals["fail"] == rejects
    assert totals["agree"] == len(SELECTED)


def test_a_reject_that_names_no_requirement_is_not_a_pass(tmp_path: Path) -> None:
    done, report, _ = _run(tmp_path, "no-rows")
    assert done.returncode == 1, done.stdout + done.stderr
    totals = _totals(report)
    rejects = sum(1 for e in SELECTED if e["kind"] == "reject")
    assert totals["agree"] == len(SELECTED)
    assert totals["fail"] == totals["reasonParityMismatch"] == rejects
    assert totals["pass"] == len(SELECTED) - rejects
    assert totals["rejectsNamed"] == 0


@pytest.mark.parametrize(
    "mode", ["allrows", "garbage-rows", "duplicate-rows", "accept-with-rejects"]
)
def test_only_exactly_the_expected_rows_pass_the_reason(tmp_path: Path, mode: str) -> None:
    # A superset of the expected rows, made-up identifiers, a padded list and an
    # accept that names a row each passed under the first rule, which asked only
    # that the named rows meet the expected ones.
    done, report, _ = _run(tmp_path, mode)
    assert done.returncode == 1, done.stdout + done.stderr
    totals = _totals(report)
    kind = "accept" if mode == "accept-with-rejects" else "reject"
    hit = sum(1 for e in SELECTED if e["kind"] == kind)
    assert totals["agree"] == len(SELECTED)
    assert totals["reasonParityMismatch"] == totals["fail"] == hit
    assert totals["pass"] == len(SELECTED) - hit


def test_a_constant_reject_naming_every_row_passes_nothing(tmp_path: Path) -> None:
    done, report, _ = _run(tmp_path, "always-reject-allrows")
    assert done.returncode == 1
    totals = _totals(report)
    assert totals["pass"] == totals["rejectsNamed"] == 0


def test_the_strongest_constant_stays_under_the_must_reject_share() -> None:
    # A constant reject passes only the members that expect the one row it
    # names, so the best constant names the row most members expect. The
    # always-reject control names no row; this holds that the difference
    # cannot flip the control verdict (passes above the must-reject share).
    rows = [tuple(e["expected"]["rejects"]) for e in SELECTED if e["kind"] == "reject"]
    best = max(rows.count(row) for row in set(rows))
    assert best < len(rows)


@pytest.mark.parametrize(
    ("named", "expected", "words"),
    [
        (["W3C-R-002", "W3C-R-001"], ["W3C-R-001", "W3C-R-002"], None),
        (["W3C-R-001"], ["W3C-R-001", "W3C-R-002"], "expects exactly"),
        (["W3C-R-001", "W3C-R-001"], ["W3C-R-001"], "named more than once"),
        (["W3C-R-001", "W3C-R-002", "W3C-R-001"], ["W3C-R-001", "W3C-R-002"], "more than once"),
        (["W3C-R-001", "nope"], ["W3C-R-001"], "not a requirement of MANIFEST.json: [nope]"),
        ([], ["W3C-R-001"], "names no requirement"),
        (["W3C-R-001"], [], "expects exactly []"),
    ],
)
def test_the_reason_rule_is_set_equality_without_repeats(
    named: list[str], expected: list[str], words: str | None
) -> None:
    got = w3creport.reason_mismatch(named, expected, {"W3C-R-001", "W3C-R-002"})
    assert (got is None) if words is None else (got is not None and words in got)


HONEST = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
from agent_evidence_vectors import w3creport
directory = sys.argv[2]
(name,) = os.listdir(directory)
with open(os.path.join(directory, name), "rb") as handle:
    member = w3creport.load_json(handle.read())
subject = member["subject"]
if w3creport.shape_errors(subject):
    print(json.dumps({"verdict": "cannot-tell"}))
    sys.exit(0)
rows = w3creport.rejections(subject, resolves=member.get("resolves"))
print(json.dumps({"verdict": "reject" if rows else "accept", "rejects": rows}))
"""


def test_a_reader_given_only_the_member_meets_the_exact_rule(tmp_path: Path) -> None:
    # The exact rule is met by a conforming reader, not only by one that reads
    # the answers: this reader sees the cut-down member alone, runs isolated
    # (-I) and never opens MANIFEST.json.
    script = tmp_path / "honest.py"
    script.write_text(HONEST, encoding="utf-8")
    report = tmp_path / "report.json"
    command = f"{sys.executable} -I {script} {ROOT / 'packaging'}"
    done = subprocess.run(
        [sys.executable, str(HARNESS), "--vectors", str(CORPUS), "--verifier", command,
         "--report", str(report)],
        capture_output=True, text=True, check=False, timeout=600, cwd=tmp_path,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    totals = _totals(report)
    rejects = sum(1 for e in SELECTED if e["kind"] == "reject")
    assert totals["pass"] == len(SELECTED)
    assert totals["rejectsNamed"] == rejects and totals["reasonParityMismatch"] == 0


def test_the_report_names_every_member_outside_the_selection(tmp_path: Path) -> None:
    _, report, _ = _run(tmp_path, "oracle")
    body = json.loads(report.read_text(encoding="utf-8"))
    left = [i for row in body["notAttempted"] for i in row["ids"]]
    assert all(row["members"] == len(row["ids"]) for row in body["notAttempted"])
    scored = {row["id"] for row in body["vectors"]}
    assert not scored & set(left)
    assert sorted([*left, *scored]) == sorted(e["id"] for e in MANIFEST["vectors"])


@pytest.mark.parametrize(
    "mode", ["bad-verdict", "bad-rejects", "not-json", "silent", "exit-1"]
)
def test_an_unreadable_answer_is_errored_and_never_scored(tmp_path: Path, mode: str) -> None:
    done, report, _ = _run(tmp_path, mode)
    assert done.returncode == 1, done.stdout + done.stderr
    totals = _totals(report)
    assert totals["errored"] == totals["fail"] == len(SELECTED)
    assert totals["agree"] == totals["pass"] == 0


def test_a_verifier_that_cannot_start_writes_no_report(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    code = w3creport.run_external(
        str(CORPUS), [str(tmp_path / "absent")], str(report), "test"
    )
    assert code == 2
    assert not report.exists()


def test_a_verifier_that_starts_and_never_exits_is_not_called_unstarted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    hung = w3creport._Reply(True, False, fault="the verifier started and did not exit")
    monkeypatch.setattr(w3creport, "_ask", lambda command, directory: hung)
    report = tmp_path / "report.json"
    code = w3creport.run_external(str(CORPUS), ["hung"], str(report), "test")
    out = capsys.readouterr()
    assert code == 1
    assert "did NOT run" not in out.out + out.err
    assert f"0 of {len(SELECTED)} section 10 members answered" in out.out
    assert f"{len(SELECTED)} calls started, 0 exited" in out.out
    totals = _totals(report)
    assert totals["errored"] == totals["fail"] == len(SELECTED)


def test_exit_zero_with_nothing_said_is_not_counted_as_an_answer(tmp_path: Path) -> None:
    done, report, _ = _run(tmp_path, "silent")
    assert f"0 of {len(SELECTED)} section 10 members answered" in done.stdout
    body = json.loads(report.read_text(encoding="utf-8"))
    assert body["verifier"]["vectorsExecuted"] == len(SELECTED)
    assert body["verifier"]["vectorsAnswered"] == 0


def test_a_timeout_is_reported_as_a_verifier_that_did_not_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(w3creport, "TIMEOUT_S", 1)
    script = tmp_path / "hang.py"
    script.write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
    reply = w3creport._ask([sys.executable, str(script)], str(tmp_path))
    assert reply.started and not reply.exited
    assert "did not finish within 1 s" in reply.fault


def test_numbers_reach_the_verifier_as_the_tokens_they_were_written_as() -> None:
    raw = '{"a":[1.0,1e2,-0,0.99999999999999999,1000000000000000000000],"b":true,"c":null}'
    assert w3creport.dump_tokens(w3creport.load_json(raw)) == raw


def test_without_a_named_verifier_the_corpus_is_judged_as_before(tmp_path: Path) -> None:
    done = subprocess.run(
        [sys.executable, str(HARNESS), "--vectors", str(CORPUS)],
        capture_output=True, text=True, check=False, timeout=600, cwd=tmp_path,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "verdict: every member behaves as MANIFEST.json declares" in done.stdout


def test_a_huge_rejects_list_is_judged_at_once_and_quoted_in_part() -> None:
    named = ["W3C-R-001"] * 100_000 + [f"made-up-{n}" for n in range(100_000)]
    started = time.monotonic()
    got = w3creport.reason_mismatch(named, ["W3C-R-001"], {"W3C-R-001"})
    assert time.monotonic() - started < 5
    assert got is not None and "named more than once: [W3C-R-001]" in got
    assert f"... {len(named)} in all" in got and len(got) < 10_000
