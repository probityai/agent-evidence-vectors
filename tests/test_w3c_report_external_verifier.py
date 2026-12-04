"""The external-verifier contract of the v0.1 per-check report corpus."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))

from agent_evidence_vectors import w3creport  # noqa: E402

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
    rows = {r["id"]: r for r in json.load(handle)["vectors"]}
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


def _run(tmp_path: Path, mode: str) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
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


def test_the_answers_digest_is_over_the_answer_lines_in_identifier_order(
    tmp_path: Path,
) -> None:
    _, report, _ = _run(tmp_path, "cannot-tell")
    line = json.dumps({"verdict": "cannot-tell"}) + "\n"
    expected = hashlib.sha256((line * len(SELECTED)).encode()).hexdigest()
    assert json.loads(report.read_text(encoding="utf-8"))["verifier"]["answersSha256"] == expected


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
