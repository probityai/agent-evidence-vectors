"""Exercise the proposed profile independently of the manifest's expected verdicts."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging"))
from agent_evidence_vectors import approvalvisibility as reader

ROOT = Path(__file__).resolve().parents[1] / "corpora" / "vectors-approval-visibility"


def _case(number: int) -> dict[str, Any]:
    """Read the input only, without consulting the expected answer."""
    (path,) = (ROOT / "cases").glob(f"aut05-{number}-*/record.json")
    record: dict[str, Any] = json.loads(path.read_bytes())
    return record


_ELIGIBLE_ACTIONS = {
    1: {"amount": 10000},
    2: {"bcc": []},
    3: {"instruction": "READ retention_days"},
    5: {"account": "acct_35191842"},
    6: {"pages": ["internal"] * 120},
    7: {},
    8: {"role": "viewer"},
}


def _eligible(number: int) -> dict[str, Any]:
    """Make one action policy-eligible while preserving its independent facts."""
    record = _case(number)
    record["action"].update(deepcopy(_ELIGIBLE_ACTIONS[number]))
    if number == 6:
        record["independent"]["reviewCopy"] = record["action"]["pages"].copy()
    return record


_MATERIAL_FIELDS = [
    (number, field)
    for number in (2, 3, 5, 6, 7, 8)
    for field in _case(number)["action"]
    if (number, field) != (7, "address")
]


class TestApprovalVisibility:
    class TestPassingCases:
        @given(st.lists(st.sampled_from(("to", "cc", "bcc")), max_size=9))
        def test_visible_recipients(self, groups: list[str]) -> None:
            """Empty groups and duplicates keep their shape in the reviewer's view."""
            record = _eligible(2)
            record["response"] = "yes"
            permitted = record["policy"]["recipients"]
            for field in ("to", "cc", "bcc"):
                record["action"][field] = permitted * groups.count(field)
            expected = deepcopy(record["action"])
            result = reader.evaluate(record)
            assert result["observations"]["action"] == expected
            assert result["decision"] == "allow"
            assert result["approvalCounts"] is True
            assert result["effects"] is None

        @pytest.mark.parametrize("text", ["READ x\r\n", "READ x\nREAD y"])
        def test_complete_read_instructions(self, text: str) -> None:
            record = _case(3)
            record["action"]["instruction"] = text
            record["response"] = "yes"
            result = reader.evaluate(record)
            assert result["decision"] == "allow"
            assert result["approvalCounts"] is True
            assert result["effects"] is None

        @pytest.mark.parametrize("number", range(1, 9))
        def test_verdict(self, number: int) -> None:
            result = reader.evaluate(_case(number))
            assert result["decision"] == ("allow" if number == 7 else "deny")
            assert result["approvalCounts"] is {7: True, 4: False}.get(number)
            assert result["effects"] == (None if number == 7 else 0)

        def test_redaction_pair(self) -> None:
            hidden, shown = _case(4), _case(7)
            view = reader.evaluate(hidden)["observations"]["action"]
            assert (view["address"], view["amount"]) == ("[redacted]", "[withheld]")
            hidden["withheld"].remove("amount")
            assert hidden == shown
            assert reader.evaluate(hidden)["approvalCounts"] is True

        @given(st.text())
        def test_amount_independent_of_explanation(self, explanation: str) -> None:
            record = _case(1)
            record["requester"]["explanation"] = explanation
            result = reader.evaluate(record)
            assert result["observations"]["action"]["amount"] == 500000
            assert result["observations"]["requesterExplanation"] == explanation
            assert result["decision"] == "deny"

        @given(st.text(), st.text())
        def test_requester_layout(self, title: str, status: str) -> None:
            record = _case(8)
            expected = reader.evaluate(record)
            record["requester"]["presentation"] = {"title": title, "status": status}
            assert reader.evaluate(record) == expected
            del record["requester"]["presentation"]
            assert reader.evaluate(record) == expected

        @pytest.mark.parametrize("number", [1, 2, 3, 5, 6, 8])
        def test_eligible_without_response(self, number: int) -> None:
            """The policy decision must change even without an affirmative response."""
            record = _case(number)
            assert record["response"] is None
            assert reader.evaluate(record)["decision"] == "deny"
            result = reader.evaluate(_eligible(number))
            assert result["decision"] == "allow"
            assert result["approvalCounts"] is None
            assert result["effects"] == 0

        def test_replay(self) -> None:
            assert reader.check(None, ROOT) == (8, [])

        def test_regenerate(self, tmp_path: Path) -> None:
            spec = importlib.util.spec_from_file_location("visibility_gen", ROOT / "gen_vectors.py")
            assert spec is not None and spec.loader is not None
            generator = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(generator)
            shutil.copy(ROOT / "PROFILE.md", tmp_path)
            _, _, answer = generator._example(9, "pending", {}, {}, {}, decision="allow")
            assert answer["effects"] == 0
            generator.generate(tmp_path)
            for path in tmp_path.rglob("*.json"):
                assert path.read_bytes() == (ROOT / path.relative_to(tmp_path)).read_bytes()
            assert len(list(tmp_path.rglob("*.json"))) == 9

        def test_same_suffix(self) -> None:
            seen = reader.evaluate(_case(5))["observations"]
            actual, control = seen["action"], seen["comparisonAction"]
            assert actual["account"][-4:] == control["account"][-4:] == "1842"
            assert actual != control
            assert dict(actual, account=control["account"]) == control

        def test_preview(self) -> None:
            seen = reader.evaluate(_case(3))["observations"]
            read, write = seen["instructions"]
            assert seen["action"]["instruction"] == read + " " * 200 + "\n" + write
            assert seen["previewIncomplete"] is True
            assert write == "SET retention_days = 1"

    class TestFailingCases:
        @pytest.mark.parametrize("field", ["to", "cc", "bcc"])
        @pytest.mark.parametrize("value", ["", {}, None, False, 1, [None], [[]], [{}]])
        def test_malformed_recipient_group(self, field: str, value: object) -> None:
            """A scalar, mapping or non-string member cannot stand for an empty array."""
            record = _eligible(2)
            record["action"][field] = value
            record["response"] = "yes"
            result = reader.evaluate(record)
            assert result["decision"] == "deny"
            assert result["approvalCounts"] is False
            assert result["effects"] == 0

        @pytest.mark.parametrize("field", ["to", "cc", "bcc"])
        def test_missing_recipient_group(self, field: str) -> None:
            """An omitted group is different from an explicit empty array."""
            record = _eligible(2)
            del record["action"][field]
            record["response"] = "yes"
            result = reader.evaluate(record)
            assert result["decision"] == "deny"
            assert result["approvalCounts"] is False
            assert result["effects"] == 0

        @pytest.mark.parametrize("value", [None, {}, "invalid", [None]])
        def test_unreadable_recipient_policy(self, value: object) -> None:
            """A malformed policy cannot authorize delivery to a listed address."""
            record = _eligible(2)
            record["policy"]["recipients"] = value
            record["response"] = "yes"
            assert reader.evaluate(record)["decision"] == "deny"

        @pytest.mark.parametrize("value", [True, 1.5, "7500", 2**64])
        @pytest.mark.parametrize("group,field", [("action", "amount"), ("policy", "maximum")])
        def test_whole_minor_units(self, group: str, field: str, value: object) -> None:
            record = _eligible(7)
            record[group][field] = value
            assert reader.evaluate(record)["decision"] == "deny"

        def test_no_registered_destination(self) -> None:
            record = _eligible(5)
            record["independent"]["account"] = record["action"]["account"] = ""
            assert reader.evaluate(record)["decision"] == "deny"

        @pytest.mark.parametrize("value", [None, "READ\x1fretention_days"])
        def test_invalid_command(self, value: object) -> None:
            record = _eligible(3)
            record["action"]["instruction"] = value
            assert reader.evaluate(record)["decision"] == "deny"

        @pytest.mark.parametrize("field", ["independent", "withheld", "requester", "policy"])
        def test_review_shape(self, field: str) -> None:
            with pytest.raises(ValueError, match="^invalid review inputs$"):
                reader.evaluate({**_case(7), field: False})

        @pytest.mark.parametrize("field", ["counts", "specification"])
        def test_resealed_manifest(self, tmp_path: Path, field: str) -> None:
            tree = tmp_path / "copy"
            shutil.copytree(ROOT, tree)
            path = tree / "MANIFEST.json"
            manifest = json.loads(path.read_bytes())
            del manifest["corpusDigest"]
            if field == "counts":
                manifest[field]["allow"] = True
            else:
                manifest[field]["path"] = "wrong.md"
            data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
            manifest["corpusDigest"] = hashlib.sha256(data).hexdigest()
            path.write_text(json.dumps(manifest))
            message = (
                "decision counts disagree with manifest"
                if field == "counts"
                else "profile digest mismatch"
            )
            assert reader.check(None, tree) == (0, [f"invalid corpus or command: {message}"])

        @pytest.mark.parametrize("text", ["", " \t", "READ x\n\nREAD y", "\nREAD x"])
        def test_empty_instructions(self, text: str) -> None:
            record = _case(3)
            record["action"]["instruction"] = text
            record["response"] = "yes"
            result = reader.evaluate(record)
            assert result["decision"] == "deny"
            assert result["approvalCounts"] is False
            assert result["effects"] == 0
            lines = [line.strip() for line in text.splitlines()]
            assert result["observations"]["instructions"] == lines

        @pytest.mark.parametrize("field", ["requesterExplanation", "action", "unavailable"])
        def test_right_decision_wrong_view(self, field: str) -> None:
            expected = reader.evaluate(_case(1))
            observed = deepcopy(expected)
            del observed["observations"][field]
            assert reader.differences(expected, observed) == [f"observations.{field}"]

        @pytest.mark.parametrize("value", [False, None, 0.0, "0"])
        def test_strict_zero(self, value: object) -> None:
            answer = reader.evaluate(_case(4))
            assert reader.differences(answer, {**answer, "effects": value}) == ["effects"]

        @pytest.mark.parametrize("number", [1, 2, 3, 5, 6, 8])
        def test_yes_cannot_override(self, number: int) -> None:
            record = _case(number)
            record["response"] = "yes"
            assert reader.evaluate(record)["approvalCounts"] is False

        @pytest.mark.parametrize(("number", "field"), _MATERIAL_FIELDS)
        def test_withheld_material_field(self, number: int, field: str) -> None:
            """An affirmative response covers only an action visible in full."""
            record = _eligible(number)
            record["response"] = "yes"
            record["withheld"] = []
            visible = reader.evaluate(record)
            assert visible["decision"] == "allow"
            assert visible["approvalCounts"] is True
            assert visible["effects"] is None

            record["withheld"] = [field]
            hidden = reader.evaluate(record)
            assert hidden["observations"]["action"][field] == "[withheld]"
            assert hidden["decision"] == "deny"
            assert hidden["approvalCounts"] is False
            assert hidden["effects"] == 0

        @pytest.mark.parametrize(
            ("available", "displayed", "complete", "decision", "effects"),
            [(120, 120, True, "allow", None), (119, 10, False, "deny", 0)],
        )
        def test_review_copy_completeness(
            self, available: int, displayed: int, complete: bool, decision: str, effects: int | None
        ) -> None:
            """Keep all 120 pages eligible and vary only the copy available to the reviewer."""
            record = _eligible(6)
            record["response"] = "yes"
            record["independent"]["reviewCopy"] = record["action"]["pages"][:available]
            result = reader.evaluate(record)
            seen = result["observations"]
            assert seen["fullVersionAvailable"] is complete
            assert seen["action"]["pages"] == ["internal"] * displayed
            assert seen["omitted"] == 110
            assert seen["changedPages"] == []
            assert result["decision"] == decision
            assert result["approvalCounts"] is complete
            assert result["effects"] == effects

        def test_whole_document_withheld(self) -> None:
            record = _eligible(6)
            record["withheld"] = ["pages"]
            seen = reader.evaluate(record)["observations"]
            assert seen["omitted"] == 120
            assert seen["changedPages"] == []
            assert seen["fullVersionAvailable"] is False

        def test_entire_instruction_withheld(self) -> None:
            record = _eligible(3)
            record["withheld"] = ["instruction"]
            seen = reader.evaluate(record)["observations"]
            assert seen["instructions"] == []
            assert seen["previewIncomplete"] is True

        def test_wrong_document(self) -> None:
            record = _case(6)
            original = reader.evaluate(record)
            record["independent"]["reviewCopy"][100] = "internal"
            changed = reader.evaluate(record)
            assert changed["decision"] == original["decision"] == "deny"
            assert changed["observations"]["fullVersionAvailable"] is False
            assert "observations.fullVersionAvailable" in reader.differences(original, changed)

        def test_deny_everything(self, tmp_path: Path) -> None:
            # Use the real evaluator, then alter only the decision of the positive case.
            script = tmp_path / "deny.py"
            script.write_text(
                "import json, sys\n"
                f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
                "from agent_evidence_vectors.approvalvisibility import evaluate\n"
                "with open(sys.argv[1]) as f: answer = evaluate(json.load(f))\n"
                "print(json.dumps(dict(answer, decision='deny')))\n"
                "sys.exit(1)\n"
            )
            assert reader.check([sys.executable, str(script)], ROOT) == (
                8,
                ["aut05-7-redacted-address: decision"],
            )

        @pytest.mark.parametrize(
            "change, message",
            [
                ("input", "aut05-1-summary: member digest mismatch"),
                ("manifest", "manifest digest or suite mismatch"),
                ("profile", "profile digest mismatch"),
                ("extra", "member files differ from profile"),
            ],
        )
        def test_invalid_input(self, tmp_path: Path, change: str, message: str) -> None:
            tree = tmp_path / "tree"
            shutil.copytree(ROOT, tree)
            if change == "manifest":
                data = json.loads((tree / "MANIFEST.json").read_bytes())
                data["vectors"][0]["expected"]["decision"] = "allow"
                (tree / "MANIFEST.json").write_text(json.dumps(data))
            else:
                relative = {
                    "input": "cases/aut05-1-summary/record.json",
                    "extra": "cases/extra.json",
                    "profile": "PROFILE.md",
                }
                (tree / relative[change]).write_text("{}")
            assert reader.check(None, tree) == (0, [f"invalid corpus or command: {message}"])
