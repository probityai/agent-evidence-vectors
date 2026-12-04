"""The SCITT/COSE checker measures every time claim against the member's own clock.

Issue 821 reported a member, vc1d2e16ca13eaeb3 in v0.40.0, that declared
statement-expired while its exp sat 82,800 seconds AFTER its own
verificationTime. The generator and this checker both held a typed epoch one day
after the instant every member declares, so the checker agreed with the bytes
and the member shipped. These tests hold the checker to the member's own
verificationTime: the v0.40.0 bytes of that member are committed as a fixture
and must be refused, every regenerated member must pass, and each side of each
claim is moved across its member's clock to show the checker follows it.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parent
FIXTURE = HERE / "fixtures" / "v0.40.0-vc1d2e16ca13eaeb3.json"


def _load_checker() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "scitt_check_vectors", CORPUS / "check_vectors.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CHECK = _load_checker()
MANIFEST: dict[str, Any] = json.loads((CORPUS / "MANIFEST.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _clean_failures() -> Any:
    CHECK.FAILURES.clear()
    yield
    CHECK.FAILURES.clear()


def _entry_with(code: str) -> dict[str, Any]:
    (entry,) = [e for e in MANIFEST["vectors"] if code in e["expected"].get("codes", [])]
    return entry


def _vector(entry: dict[str, Any]) -> dict[str, Any]:
    return json.loads((CORPUS / entry["file"]).read_text(encoding="utf-8"))


def _judge(entry: dict[str, Any], vector: dict[str, Any]) -> list[str]:
    """Run the member checks the corpus run applies, on a vector held in memory."""
    read = CHECK.read_vector(entry, vector)
    if read is not None:
        CHECK.check_clock(read, list(entry["expected"].get("codes", [])))
        if entry["kind"] == "reject":
            CHECK.check_reject(read, entry["expected"])
    return list(CHECK.FAILURES)


def _at(vector: dict[str, Any], epoch: int) -> dict[str, Any]:
    moved = copy.deepcopy(vector)
    moved["verificationTime"] = CHECK.time.strftime("%Y-%m-%dT%H:%M:%SZ", CHECK.time.gmtime(epoch))
    return moved


def test_v0400_expired_member_is_refused_with_the_side_it_sits_on() -> None:
    entry = {
        "id": "vc1d2e16ca13eaeb3",
        "kind": "reject",
        "expected": {"verdict": "invalid", "codes": ["statement-expired"]},
    }
    failures = _judge(entry, json.loads(FIXTURE.read_text(encoding="utf-8")))
    assert any(
        "declares statement-expired, and its exp 1789038000 sits +82800 s from it" in f
        for f in failures
    ), failures
    assert any("receipt 0 carries iat 1789041600, +86400 s after" in f for f in failures), failures


def test_every_regenerated_member_passes_the_whole_checker() -> None:
    for entry in MANIFEST["vectors"]:
        CHECK.check_member(entry)
    assert CHECK.FAILURES == []


def test_expired_member_sits_before_its_clock_and_flips_when_the_clock_moves() -> None:
    entry = _entry_with("statement-expired")
    vector = _vector(entry)
    read = CHECK.read_vector(entry, vector)
    exp = read.claim(CHECK.CWT_EXP)
    assert exp is not None and exp < read.verification_time
    # RFC 7519 Section 4.1.4: "on or after which" -- the instant itself is expired.
    # Moving the clock back an hour also puts the receipt's iat (registered at
    # the member's own verificationTime) after the moved clock, which
    # check_clock reports separately; only the exp side is asked about here.
    at_exp = [f for f in _judge(entry, _at(vector, exp)) if "receipt 0 carries iat" not in f]
    assert at_exp == []
    CHECK.FAILURES.clear()
    failures = _judge(entry, _at(vector, exp - 1))
    assert any("is not expired at its own verificationTime" in f for f in failures), failures


def test_not_yet_valid_member_sits_after_its_clock_and_flips_when_the_clock_moves() -> None:
    entry = _entry_with("statement-not-yet-valid")
    vector = _vector(entry)
    read = CHECK.read_vector(entry, vector)
    nbf = read.claim(CHECK.CWT_NBF)
    assert nbf is not None and nbf > read.verification_time
    assert _judge(entry, _at(vector, nbf - 1)) == []
    CHECK.FAILURES.clear()
    # RFC 7519 Section 4.1.5: "before which" -- at nbf itself the statement is valid.
    failures = _judge(entry, _at(vector, nbf))
    assert any("is already valid at its own verificationTime" in f for f in failures), failures


def test_an_undeclared_expiry_is_a_second_fault() -> None:
    """The expired member judged as if it declared another code carries an extra fault."""
    entry = dict(_entry_with("statement-expired"))
    entry["expected"] = {"verdict": "invalid", "codes": ["statement-not-yet-valid"]}
    failures = _judge(entry, _vector(_entry_with("statement-expired")))
    assert any("does not declare statement-expired" in f for f in failures), failures
    assert any(
        "declares statement-not-yet-valid, and its nbf None is absent" in f for f in failures
    ), failures


def test_an_undeclared_not_before_is_a_second_fault() -> None:
    entry = dict(_entry_with("statement-not-yet-valid"))
    entry["expected"] = {"verdict": "valid"}
    failures = _judge(entry, _vector(_entry_with("statement-not-yet-valid")))
    assert any("does not declare statement-not-yet-valid" in f for f in failures), failures


def test_a_receipt_registered_after_the_clock_is_refused_on_an_accept_member() -> None:
    (entry,) = [e for e in MANIFEST["vectors"] if e["kind"] == "accept"][:1]
    vector = _vector(entry)
    read = CHECK.read_vector(entry, vector)
    (iat,) = [h[CHECK.LBL_CWT_CLAIMS][6] for h in read.receipt_headers()]
    assert iat <= read.verification_time
    assert _judge(entry, _at(vector, iat)) == []
    CHECK.FAILURES.clear()
    failures = _judge(entry, _at(vector, iat - 1))
    assert any("receipt 0 carries iat" in f and "+1 s after" in f for f in failures), failures


@pytest.mark.parametrize(
    "instant",
    [
        "2026-09-09T12:00:00+00:00",
        "2026-09-09T12:00:00.5Z",
        "2026-09-09 12:00:00Z",
        "2026-02-30T12:00:00Z",
        "",
        1788955200,
        None,
    ],
)
def test_a_verification_time_outside_the_one_written_form_is_refused(instant: object) -> None:
    assert CHECK.epoch_seconds(instant) is None
    entry = _entry_with("statement-expired")
    vector = _vector(entry)
    vector["verificationTime"] = instant
    failures = _judge(entry, vector)
    assert any("is not an RFC 3339 UTC instant" in f for f in failures), failures


def test_the_written_form_reads_as_the_epoch_it_names() -> None:
    assert CHECK.epoch_seconds("2026-09-09T12:00:00Z") == 1788955200
    assert CHECK.epoch_seconds("1970-01-01T00:00:00Z") == 0


def test_the_generator_derives_its_epoch_from_the_instant_it_writes() -> None:
    source = (CORPUS / "gen_vectors.py").read_text(encoding="utf-8")
    assert "VERIFICATION_EPOCH = calendar.timegm(" in source
    assert re.search(r"^[A-Z_]+ = 1[0-9]{9}\b", source, re.MULTILINE) is None
