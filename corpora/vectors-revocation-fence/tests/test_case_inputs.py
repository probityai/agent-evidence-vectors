"""A case input the reader cannot read whole is refused as malformed, never accepted or closed.

Each test builds one case with the generator's own record builders, writes it to a temporary
directory and asks the reference reader for its answer. The cases are the ones a fresh read of
the reader found it accepting, reading as closed or crashing on: a retry of a revoked
subject's request still in flight, a lease time that is negative or not a canonical decimal
string, an epoch-update case with no update, a commit under a shape the format does not
define, a clock that is not a canonical decimal string, and a held epoch that is not an
integer.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gen = _load("revocation_fence_generator_inputs", ROOT / "gen_vectors.py")
from agent_evidence_vectors import revocationfence  # noqa: E402

MALFORMED = {"decision": "refused", "reason": "malformed", "revocation_status": "unknown"}


def _answer(tmp_path: Path, case: dict[str, Any], files: dict[str, bytes] | None = None) -> Any:
    for name, data in (files or {}).items():
        (tmp_path / name).write_bytes(data)
    path = tmp_path / "case.json"
    path.write_text(json.dumps(case), encoding="utf-8")
    return revocationfence.verify(path)


def _built(case: Any) -> tuple[dict[str, Any], dict[str, bytes]]:
    _, body, files, *_ = case
    return json.loads(json.dumps(body)), dict(files)


def _ledger(steps: list[dict[str, Any]]) -> dict[str, Any]:
    return {"kind": "ledger", "steps": steps, "v": 1}


def _propagation(**lease: Any) -> dict[str, Any]:
    body, _ = _built(gen.propagation_case("p", gen.LEASES, [], 1, "", "", "", ""))
    body["leases"] = {"gw-west": {**gen.lease(-20), **lease}}
    body["now_ns"] = str(gen.COMMIT + gen.SECOND)
    return body


def _commit(shape: str, st: dict[str, Any], **case: Any) -> tuple[dict[str, Any], dict[str, bytes]]:
    body, files = _built(gen.commit_case("c", shape, st, "committed", "commit_done", "live", ""))
    body.update(case)
    return body, files


class TestLedgerRetry:
    def test_retry_of_an_in_flight_request_of_a_revoked_subject_is_refused(
        self, tmp_path: Path
    ) -> None:
        steps = [gen.submit("p1"), gen.revoke(), gen.retry("p1")]
        answer = _answer(tmp_path, _ledger(steps))
        assert (answer["decision"], answer["reason"]) == ("refused", "retry_after_revoke")
        assert answer["revocation_status"] == "unknown"
        assert answer["steps"][-1]["state"] == "in flight"

    def test_retry_of_a_settled_request_of_a_revoked_subject_proceeds(
        self, tmp_path: Path
    ) -> None:
        steps = [gen.submit("p1"), gen.resolve("p1", False), gen.revoke(), gen.retry("p1")]
        answer = _answer(tmp_path, _ledger(steps))
        assert (answer["decision"], answer["reason"]) == ("done", "retry_allowed")

    @pytest.mark.parametrize(
        "steps",
        [
            [],
            [{"op": "retry", "permit_id": "p9", "read_only": False}],
            [gen.submit("p1"), {"op": "retry", "permit_id": "p1", "read_only": "no"}],
            [{"op": "submit", "permit_id": "p1", "reservation": "100", "subject": "agent:alpha"}],
            [gen.submit("p1"), {"op": "cancel", "permit_id": "p1"}],
        ],
        ids=["no-steps", "unknown-request", "read-only-not-boolean", "reservation-string", "op"],
    )
    def test_unreadable_ledger_is_malformed(self, tmp_path: Path, steps: list[Any]) -> None:
        assert _answer(tmp_path, _ledger(steps)) == MALFORMED


class TestPropagationTimes:
    def test_live_lease_with_skew_is_pending(self, tmp_path: Path) -> None:
        assert _answer(tmp_path, _propagation())["decision"] == "pending"

    @pytest.mark.parametrize(
        "lease",
        [
            {"skew_ns": str(-30 * 1_000_000_000)},
            {"granted_ns": gen.COMMIT - 20 * 1_000_000_000},
            {"length_ns": "025000000000"},
            {"skew_ns": None},
        ],
        ids=["negative-skew", "granted-json-number", "length-leading-zero", "skew-null"],
    )
    def test_unreadable_lease_time_is_malformed(
        self, tmp_path: Path, lease: dict[str, Any]
    ) -> None:
        assert _answer(tmp_path, _propagation(**lease)) == MALFORMED

    @pytest.mark.parametrize("member", ["commit_ns", "now_ns"])
    def test_unreadable_case_time_is_malformed(self, tmp_path: Path, member: str) -> None:
        body = _propagation()
        body[member] = "-1"
        assert _answer(tmp_path, body) == MALFORMED
        del body[member]
        assert _answer(tmp_path, body) == MALFORMED


class TestEpochUpdateInputs:
    def _case(self, held: Any, updates: Any) -> tuple[dict[str, Any], dict[str, bytes]]:
        body, files = _built(gen.update_case("u", {}, [gen.update()], "", "", None, ""))
        body["held"] = held
        if updates is None:
            del body["updates"]
        else:
            body["updates"] = updates
        return body, files

    @pytest.mark.parametrize("updates", [[], None], ids=["empty", "missing"])
    def test_no_update_is_malformed(self, tmp_path: Path, updates: Any) -> None:
        assert _answer(tmp_path, *self._case({gen.SUBJECT: 3}, updates)) == MALFORMED

    @pytest.mark.parametrize("held", ["3", 3.0, True, -1], ids=["string", "float", "bool", "neg"])
    def test_held_epoch_that_is_not_a_non_negative_integer_is_malformed(
        self, tmp_path: Path, held: Any
    ) -> None:
        answer = _answer(tmp_path, *self._case({gen.SUBJECT: held}, ["update-1.json"]))
        assert answer == MALFORMED

    def test_held_integer_epoch_installs_the_next(self, tmp_path: Path) -> None:
        answer = _answer(tmp_path, *self._case({gen.SUBJECT: 3}, ["update-1.json"]))
        assert (answer["decision"], answer["revocation_status"]) == ("installed", "closed")


class TestCommitInputs:
    @pytest.mark.parametrize(
        ("shape", "st"),
        [
            ("d", {"effects": {}, "epoch": 3, "hold": "voided"}),
            ("b", {"effects": {}, "epoch": 3, "lease_expired": False}),
            ("c", {"effects": {}, "epoch": 3, "hold": "released"}),
            ("b", {"effects": {}, "epoch": "unavailable", "lease_expired": False,
                   "revocation_pending": False}),
            ("a", {"effects": {}, "epoch": "3"}),
            ("a", {"epoch": 3}),
        ],
        ids=["shape-d", "b-pending-missing", "c-hold-unknown", "b-unavailable",
             "epoch-string", "effects-missing"],
    )
    def test_undefined_shape_or_state_is_malformed(
        self, tmp_path: Path, shape: str, st: dict[str, Any]
    ) -> None:
        assert _answer(tmp_path, *_commit(shape, st)) == MALFORMED

    def test_undefined_stage_is_malformed(self, tmp_path: Path) -> None:
        assert _answer(tmp_path, *_commit("a", gen.state("a"), stage="done")) == MALFORMED

    @pytest.mark.parametrize("now", ["-1", gen.NOW, None], ids=["negative", "number", "null"])
    def test_unreadable_clock_is_malformed(self, tmp_path: Path, now: Any) -> None:
        assert _answer(tmp_path, *_commit("a", gen.state("a"), now_ns=now)) == MALFORMED

    def test_defined_shape_commits(self, tmp_path: Path) -> None:
        assert _answer(tmp_path, *_commit("c", gen.state("c")))["decision"] == "committed"


class TestPermitClock:
    @pytest.mark.parametrize("now", ["-1", gen.NOW, "0" + str(gen.NOW), None],
                             ids=["negative", "number", "leading-zero", "null"])
    def test_unreadable_clock_is_malformed(self, tmp_path: Path, now: Any) -> None:
        body, files = _built(gen.permit_case("p", gen.permit(), "", "", ""))
        body["now_ns"] = now
        assert _answer(tmp_path, body, files) == {"decision": "refused", "reason": "malformed"}
