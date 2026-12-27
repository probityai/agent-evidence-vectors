"""The corpus regenerates, forces every check, and refuses a verifier that compares with the
published frame, skips a field of step (1), ignores the lease, or authenticates less than the
whole frame. The frame reader is also held to the text octet by octet."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT.parents[1] / "corpusreaders" / "testdata" / "attestation-envelope-records.json"


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("attestation_envelope_corpus", ROOT / "check_vectors.py")
generator = _load("attestation_envelope_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import ae128frame, strictjson  # noqa: E402
from agent_evidence_vectors import attestationenvelope as reader  # noqa: E402

BASE, KEY, READ_AT, LEASE = (
    generator.BASE, reader.PUBLISHED_TEST_KEY, generator.READ_AT, generator.LEASE,
)
OWN_ACCEPTED = {f"accept-standing-{word}" for word in ("ghost", "probation", "genesis")}
ACCEPTED = [c[0] for c in generator.cases() if c[2] == reader.ACCEPT]
REJECTED = {c[0]: c[3] for c in generator.cases() if c[2] == reader.REJECT}


def _manifest() -> dict:  # type: ignore[type-arg]
    return json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))


def _records() -> dict[str, dict]:  # type: ignore[type-arg]
    return {
        p.parent.name: json.loads(p.read_text(encoding="utf-8"))
        for p in (ROOT / "cases").glob("*/record.json")
    }


def _failed(errors: list[str]) -> set[str]:
    return {e.split(":", 1)[0] for e in errors if "declared retained" not in e}


def test_regeneration_is_byte_identical(tmp_path: Path) -> None:
    generator.generate(tmp_path)
    committed = {
        p.relative_to(ROOT): p.read_bytes()
        for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
        if p.is_file()
    }
    regenerated = {
        p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
    }
    assert regenerated == committed


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = corpus.check()
    assert errors == []
    assert answered == len(generator.cases())


def test_every_family_case_is_present_once_with_the_frame_the_family_publishes() -> None:
    frames = {}
    for entry in _manifest()["vectors"]:
        family, _, case_id = entry["source"].partition(" ")
        if family == "aicent-ae128-fail-closed":
            assert case_id not in frames
            frames[case_id] = entry["retained"]["frameSha256"]
    assert frames == generator.FAMILY_FRAMES


def test_the_published_vector_is_rebuilt_from_its_parameters() -> None:
    assert BASE[32:64].hex() == (
        "4bd14b6ae7b00904986294a326a0f0255847184ff2c9185539d4863efb84596a"
    )
    assert BASE[16:32].hex() == "557c8154d3780cb78cc5fa1bd72b331c"


@pytest.mark.parametrize("name", reader.CHECKS)
def test_every_check_is_forced_by_some_case(name: str) -> None:
    _, errors = corpus.check(skip=frozenset({name}))
    assert name in {REJECTED[case] for case in _failed(errors)}


@pytest.mark.parametrize(
    "name", ["reject-flags-nonzero-attested", "reject-organ-not-ascii-attested"]
)
def test_the_attested_pair_members_have_one_defect_only(name: str) -> None:
    """Without its check the frame is accepted, so nothing else in it is wrong."""
    record = _records()[name]
    assert reader.judge(record, frozenset({REJECTED[name]}))["decision"] == reader.ACCEPT


Judge = Callable[[bytes, int], bool]


def _whole(frame: bytes) -> bytes:
    return hmac.new(KEY, frame[:32] + bytes(32) + frame[64:], hashlib.sha256).digest()


def _accepts_wrongly_or_refuses(judge: Judge) -> set[str]:
    """The members with a frame and a clock that a decision-only checker gets wrong."""
    wrong = set()
    for name, record in _records().items():
        frame, now = reader.frame_of(record), reader.read_at(record)
        if frame is not None and now is not None and record.get("contractId") == (
            reader.CONTRACT_ID
        ) and judge(frame, now) != (name in ACCEPTED):
            wrong.add(name)
    return wrong


def test_checker_that_compares_with_the_published_frame_fails_the_other_standings() -> None:
    assert _accepts_wrongly_or_refuses(
        lambda frame, now: frame == BASE and now <= LEASE
    ) == OWN_ACCEPTED


def test_checker_that_only_authenticates_accepts_the_attested_malformed_frames() -> None:
    assert _accepts_wrongly_or_refuses(
        lambda frame, now: now <= LEASE and hmac.compare_digest(_whole(frame), frame[32:64])
    ) == {"reject-flags-nonzero-attested", "reject-organ-not-ascii-attested"}


def test_checker_without_a_clock_accepts_exactly_the_ended_lease() -> None:
    assert _accepts_wrongly_or_refuses(
        lambda frame, now: ae128frame.read_frame(frame, KEY, 0)[0] == reader.ACCEPT
    ) == {"reject-lease-ended"}


def test_checker_that_only_parses_accepts_every_rewritten_frame() -> None:
    wrong = _accepts_wrongly_or_refuses(
        lambda frame, now: ae128frame.read_frame(
            frame, KEY, now, skip=frozenset({"attestation_mismatch"})
        )[0] == reader.ACCEPT
    )
    assert wrong == {n for n, reason in REJECTED.items() if reason == "attestation_mismatch"}


@pytest.mark.parametrize(
    "row", json.loads(TABLE.read_text(encoding="utf-8")), ids=lambda row: row["why"]
)
def test_the_shared_record_table(row: dict[str, str]) -> None:
    """corpusreaders/attestationenvelope_test.go reads the same table."""
    assert reader.judge(strictjson.loads_record(row["record"])) == {
        "decision": row["decision"], "reason": row["reason"],
    }


def test_no_octet_of_the_published_frame_can_change_unnoticed() -> None:
    for offset in range(128):
        for value in range(256):
            if value != BASE[offset]:
                frame = generator.edited(offset, bytes([value]))
                assert ae128frame.read_frame(frame, KEY, 0)[0] == reader.REJECT, (offset, value)


def test_every_other_length_is_refused_for_its_length() -> None:
    long = BASE + bytes(128)
    for length in range(256):
        if length != 128:
            assert ae128frame.read_frame(long[:length], KEY, 0) == ("reject", "length_not_128")


def test_the_lease_instant_is_fresh_and_the_next_second_is_not() -> None:
    assert ae128frame.LEASE_INSTANT_IS_FRESH
    assert ae128frame.read_frame(BASE, KEY, LEASE) == ("accept", "frame_accepted")
    assert ae128frame.read_frame(BASE, KEY, LEASE + 1) == ("reject", "lease_expired")


def test_a_receiver_that_carries_no_key_for_the_organ_refuses_the_frame() -> None:
    assert ae128frame.read_frame(BASE, None, READ_AT) == ("reject", "organ_key_not_carried")


def test_an_unknown_check_name_cannot_pass_for_a_disabled_check() -> None:
    with pytest.raises(ValueError, match="unknown check names"):
        ae128frame.read_frame(BASE, KEY, READ_AT, skip=frozenset({"flags"}))


@pytest.mark.parametrize(
    ("decision", "reason", "status", "wrong"),
    [("reject", "length_not_128", 1, set(ACCEPTED)),
     ("accept", "frame_accepted", 0, set(REJECTED))],
)
def test_verifier_that_always_says_one_thing_fails_the_others(
    tmp_path: Path, decision: str, reason: str, status: int, wrong: set[str]
) -> None:
    script = tmp_path / "constant.py"
    script.write_text(
        f"import json, sys\nprint(json.dumps({{'decision': {decision!r}, "
        f"'reason': {reason!r}}}))\nsys.exit({status})\n",
        encoding="ascii",
    )
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert wrong <= _failed(errors)


def test_missing_verifier_does_not_count_as_answered(tmp_path: Path) -> None:
    answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
    assert answered == 0 and errors


@pytest.mark.parametrize("body", ["[]", "null", '"frame"', "1"])
def test_a_record_that_is_not_an_object_does_not_parse(tmp_path: Path, body: str) -> None:
    record = tmp_path / "record.json"
    record.write_text(body, encoding="ascii")
    with pytest.raises(strictjson.NotStrictJson, match="not a JSON object"):
        reader.verify(record)
