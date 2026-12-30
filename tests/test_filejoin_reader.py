"""Exercise the reader with one local input and no registered suite."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging"))
from agent_evidence_vectors import filejoin as reader


def _check(root: Path, count: object) -> tuple[int, list[str]]:
    """Pin an isolated one-case manifest with a supplied rejection count."""
    case = root / "cases" / "empty"
    case.mkdir(parents=True)
    (case / "record.json").write_bytes(b"{}")
    (root / "PROFILE.md").write_bytes(b"profile")
    expected = {
        "decision": "deny",
        "reason": "MALFORMED_EVIDENCE",
        "join": "unverified",
        "later": "unassessed",
    }
    files = {"record.json": reader.sha(b"{}")}
    entry = {
        "id": "empty",
        "path": "cases/empty",
        "kind": "reject",
        "expected": expected,
        "files": files,
    }
    profile = reader.sha(b"profile")
    data = {
        "suite": reader.SUITE,
        "specificationDigest": profile,
        "vectors": [entry],
        "counts": {"reject": count},
    }
    digest = reader.sha(reader.canonical(data))
    (root / "MANIFEST.json").write_bytes(reader.canonical(dict(data, corpusDigest=digest)))
    return reader.check(root=root)


class TestFileJoinReader:
    class TestPassingCases:
        def test_integer_count(self, tmp_path: Path) -> None:
            assert _check(tmp_path, 1) == (1, [])

    class TestFailingCases:
        @pytest.mark.parametrize("count", [True, 1.0, "1", None, 0, 2])
        def test_bad_count(self, tmp_path: Path, count: object) -> None:
            assert _check(tmp_path, count) == (0, ["invalid corpus: bad counts"])
