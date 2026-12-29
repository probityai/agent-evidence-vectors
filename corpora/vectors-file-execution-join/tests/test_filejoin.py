"""Prove the join and the later observation move independently."""

from __future__ import annotations

import hashlib
import json
import runpy
import shutil
import sys
from pathlib import Path
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import filejoin as reader  # noqa: E402

Record = dict[str, Any]


def record(name: str) -> Record:
    """Use the actual release bytes, with no generator or manifest lookup."""
    value: Record = json.loads((ROOT / "cases" / name / "record.json").read_bytes())
    return value


def rebind(box: Record) -> None:
    """Recompute the reference independently for the ASCII fixture subset."""
    data = json.dumps(box["preimage"], sort_keys=True, separators=(",", ":")).encode()
    box["ref"] = hashlib.sha256(data).hexdigest()


def copy_inputs(destination: Path) -> None:
    """Isolate only the files used by the reader, excluding source and test caches."""
    destination.mkdir()
    for name in ("PROFILE.md", "MANIFEST.json"):
        shutil.copyfile(ROOT / name, destination / name)
    shutil.copytree(ROOT / "cases", destination / "cases")


def tree(path: Path) -> dict[str, bytes]:
    return {str(p.relative_to(path)): p.read_bytes() for p in path.rglob("*") if p.is_file()}


class TestFileExecutionJoin:
    class TestPassingCases:
        def test_regeneration(self, tmp_path: Path) -> None:
            shutil.copyfile(ROOT / "PROFILE.md", tmp_path / "PROFILE.md")
            generate = runpy.run_path(str(ROOT / "gen_vectors.py"))["generate"]
            manifest = generate(tmp_path)
            for name, raw in tree(tmp_path).items():
                assert (ROOT / name).read_bytes() == raw
            assert tree(tmp_path / "cases") == tree(ROOT / "cases")
            assert reader.check(root=tmp_path) == (len(manifest["vectors"]), [])

        def test_record_provenance(self) -> None:
            """Keep local extensions distinct from pinned upstream scenarios."""
            manifest = json.loads((ROOT / "MANIFEST.json").read_bytes())
            sources = manifest["provenance"]
            assert manifest["predicateType"] is None
            assert manifest["contractId"] == "file-execution-join/v1"
            assert sources["specificationAuthor"] == sources["corpusAuthor"] == "probityai"
            assert sources["upstreamAuthor"] == "giskard09"
            assert sources["caseDesign"]["author"] == "astrogilda"
            assert sources["caseDesign"]["source"].endswith("/issues/350")
            vectors = {v["id"]: v for v in manifest["vectors"]}
            producer = {
                "original": "file-write-rebinding-fixed-001",
                "rewrite-without-permit": "file-write-rebinding-failed-001",
                "rewrite-deny": "effective-call-binding-covering-deny-001",
                "rewrite-defer": "effective-call-binding-covering-defer-001",
                "later-same": "post-commit-consistency-confirmed-001",
                "later-different": "post-commit-divergence-001",
            }
            atlas = {
                "rewrite-authorized": "Approved rewrite",
                "rewrite-late-permit": "Approved rewrite",
                "result-preimage-changed": "Changed evidence preimage",
                "observation-damaged": "Changed evidence preimage",
                "other-target": "Later changed file",
                "other-result": "Later changed file",
                "premature-observation": "Later changed file",
            }
            assert vectors.keys() == producer.keys() | atlas.keys()
            for name, fixture in producer.items():
                assert vectors[name]["sourceCase"] == fixture
                assert vectors[name]["source"] == sources["sourceFixtures"]
                assert vectors[name]["sourceAuthor"] == sources["upstreamAuthor"]
            for name, row in atlas.items():
                assert vectors[name]["sourceCase"] == row
                assert vectors[name]["source"] == sources["caseTable"]
                assert vectors[name]["sourceAuthor"] == sources["caseDesign"]["author"]
            extensions = atlas.keys() - {"rewrite-authorized", "result-preimage-changed"}
            assert {k for k, v in vectors.items() if v.get("localChange")} == extensions
            assert {
                k for k, v in vectors.items() if v["sourceRelation"] == "local extension"
            } == extensions

        def test_genuine_reapproval_is_distinct_from_reverted_path(self) -> None:
            approved = record("rewrite-authorized")
            original = record("original")
            assert original["requested"] == original["sent"]
            assert approved["requested"] != approved["sent"]
            assert approved["replacement"]["preimage"]["action_ref"] == approved["effective"]["ref"]
            for example in (approved, original):
                assert reader.judge(example) == {
                    "decision": "allow",
                    "reason": "AUTHORIZED_EFFECTIVE_CALL",
                    "join": "authorized",
                    "later": "unobserved",
                }

        def test_repair_both_defects(self) -> None:
            rewritten = record("rewrite-without-permit")
            rewritten["effective"] = rewritten["original"]
            rewritten["sent"] = rewritten["requested"]
            assert reader.judge(rewritten)["decision"] == "allow"
            changed = record("later-different")
            later = changed["later"]
            later["bytes_hex"] = changed["committed_hex"]
            later["statement"]["preimage"]["observed_hash"] = changed["result"]["preimage"][
                "output_hash"
            ]
            rebind(later["statement"])
            assert reader.judge(changed)["later"] == "same"

        @settings(max_examples=70, derandomize=True, deadline=None)
        @given(data=st.binary(max_size=320))
        def test_fresh_bytes_affect_only_the_later_verdict(self, data: bytes) -> None:
            item = record("later-same")
            item["later"]["bytes_hex"] = data.hex()
            box = item["later"]["statement"]
            box["preimage"]["observed_hash"] = hashlib.sha256(data).hexdigest()
            rebind(box)
            answer = reader.judge(item)
            assert answer["join"] == "authorized"
            assert answer["later"] == (
                "same" if data.hex() == item["committed_hex"] else "different"
            )

        def test_missing_observation_is_not_a_match(self) -> None:
            item = record("later-same")
            item["later"] = None
            assert reader.judge(item)["later"] == "unobserved"

    class TestFailingCases:
        def test_earlier_failure_survives_later_match(self) -> None:
            item = record("rewrite-without-permit")
            item["later"] = record("later-same")["later"]
            item["later"]["target"] = item["sent"]["path"]
            assert reader.judge(item) == {
                "decision": "deny",
                "reason": "EFFECTIVE_CALL_REBINDING_FAILED",
                "join": "unauthorized",
                "later": "unassessed",
            }

        def test_refused_decisions_even_with_consistent_references(self) -> None:
            for case, key in (("original", "approval"), ("rewrite-authorized", "replacement")):
                for status in ("deny", "defer"):
                    item = record(case)
                    item[key]["preimage"]["outcome"] = status
                    rebind(item[key])
                    assert reader.judge(item)["reason"] == "EFFECTIVE_CALL_REBINDING_FAILED"

        @settings(max_examples=60, derandomize=True, deadline=None)
        @given(when=st.integers(min_value=141, max_value=2**53 - 1))
        def test_late_permit(self, when: int) -> None:
            item = record("rewrite-authorized")
            item["replacement"]["preimage"]["ts_ms"] = when
            rebind(item["replacement"])
            assert reader.judge(item)["join"] == "unauthorized"

        def test_wrong_binding_and_missing_observer(self) -> None:
            for name, expected in (
                ("other-target", "UNRELATED_TARGET"),
                ("other-result", "UNRELATED_RESULT"),
                ("premature-observation", "NOT_LATER"),
                ("observation-damaged", "DIGEST_MISMATCH"),
            ):
                result = reader.judge(record(name))
                assert (result["join"], result["later"], result["reason"]) == (
                    "authorized",
                    "invalid",
                    expected,
                )
            item = record("later-same")
            box = item["later"]["statement"]
            box["preimage"]["observer_id"] = ""
            rebind(box)
            assert reader.judge(item)["later"] == "invalid"

        def test_different_states_are_not_corrupted_evidence(self) -> None:
            assert reader.judge(record("later-different")) == {
                "decision": "deny",
                "reason": "POST_COMMIT_DIVERGENCE",
                "join": "authorized",
                "later": "different",
            }
            assert reader.judge(record("result-preimage-changed")) == {
                "decision": "deny",
                "reason": "DIGEST_MISMATCH",
                "join": "unverified",
                "later": "unassessed",
            }

        def test_credit_changes_break_the_digest(self, tmp_path: Path) -> None:
            """Reject a changed author even if every test input is still valid."""
            copy = tmp_path / "copy"
            copy_inputs(copy)
            path = copy / "MANIFEST.json"
            data = json.loads(path.read_bytes())
            data["provenance"]["specificationAuthor"] = data["provenance"]["upstreamAuthor"]
            path.write_text(json.dumps(data), encoding="utf-8")
            assert reader.check(root=copy) == (0, ["invalid corpus: manifest digest mismatch"])

        def test_manifest_and_membership(self, tmp_path: Path) -> None:
            copy = tmp_path / "copy"
            copy_inputs(copy)
            member = copy / "cases/original/record.json"
            original = member.read_bytes()
            member.write_bytes(original + b" ")
            assert reader.check(root=copy) == (0, ["invalid corpus: file digest mismatch"])
            member.write_bytes(original)
            extra = copy / "cases/unlisted"
            extra.mkdir()
            assert reader.check(root=copy) == (0, ["invalid corpus: case set changed"])
            extra.rmdir()
            path = copy / "MANIFEST.json"
            data = json.loads(path.read_bytes())
            data["vectors"].append(data["vectors"][0])
            path.write_text(json.dumps(data), encoding="utf-8")
            assert reader.check(root=copy) == (0, ["invalid corpus: unsorted or duplicate ids"])

        def test_wrong_answer_fails_after_repinning(self, tmp_path: Path) -> None:
            copy = tmp_path / "copy"
            copy_inputs(copy)
            path = copy / "MANIFEST.json"
            data = json.loads(path.read_bytes())
            entry = next(v for v in data["vectors"] if v["id"] == "later-different")
            entry["expected"]["reason"] = "DIGEST_MISMATCH"
            data["corpusDigest"] = reader.corpus_digest(data, str(copy))
            path.write_text(json.dumps(data), encoding="utf-8")
            answered, issues = reader.check(root=copy)
            assert answered == len(data["vectors"])
            assert len(issues) == 1 and issues[0].startswith("later-different: expected")

        def test_strict_json(self, tmp_path: Path) -> None:
            raw = json.dumps(record("original"))
            path = tmp_path / "record.json"
            for prefix in ('"later": null,', '"extra": NaN,', '"extra": 1e999,'):
                path.write_text("{" + prefix + raw[1:], encoding="utf-8")
                assert reader.verify(path)["reason"] == "MALFORMED_EVIDENCE"

        def test_unknown_profile_and_rebound_result(self) -> None:
            item = record("original")
            item["approval"]["preimage"]["canonicalization_profile_id"] = "unsupported"
            rebind(item["approval"])
            assert reader.judge(item)["reason"] == "UNSUPPORTED_CANONICAL_PROFILE"
            item = record("original")
            item["result"]["preimage"]["attempt_id"] = "0" * 64
            rebind(item["result"])
            assert reader.judge(item)["reason"] == "CHAIN_MISMATCH"
