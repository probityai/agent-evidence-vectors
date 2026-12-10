"""A kill of a delegator reaches every grant below the delegator's grants.

A revocation reaches every grant below the revoked one, and a kill (a revoke with an empty
``ref``) revokes every grant of its subject, so a kill of any holder on the request's grant
chain applies to the request. Each test builds one log with the generator's own builders,
writes it to a temporary directory and asks the reference reader for its answer.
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


gen = _load("authority_epoch_generator_cascade", ROOT / "gen_vectors.py")
from agent_evidence_vectors import authorityepoch  # noqa: E402

A, B, C = gen.A, gen.B, gen.C


def _answer(tmp_path: Path, log: Any, request: dict[str, Any]) -> dict[str, str]:
    for name, value in gen.bundle(log, request).items():
        (tmp_path / name).write_text(json.dumps(value), encoding="utf-8")
    return dict(authorityepoch.verify(tmp_path / "case.json"))


def _answer_tuple(answer: dict[str, str]) -> tuple[str, str, str]:
    return answer["decision"], answer["reason"], answer["revocation_status"]


@pytest.mark.parametrize(
    ("log", "presented", "want"),
    [
        (
            lambda: gen.Log().grant("g1", C).grant("g2", A, "g1").revoke("", C),
            lambda: gen.request(A, "g2"),
            ("refuse", "revoked", "closed"),
        ),
        (
            lambda: gen.Log().grant("g1", C).revoke("", C).grant("g2", A, "g1"),
            lambda: gen.request(A, "g2"),
            ("refuse", "parent_revoked", "closed"),
        ),
        (
            lambda: gen.Log().grant("g1", C).grant("g2", B, "g1").grant("g3", A, "g2")
            .revoke("", C, "new_admissions"),
            lambda: gen.request(A, "g3"),
            ("refuse", "revoked", "partial"),
        ),
        (
            lambda: gen.Log().grant("g1", C).grant("g2", A, "g1").revoke("", B),
            lambda: gen.request(A, "g2"),
            ("admit", "authority_valid", "live"),
        ),
        (
            lambda: gen.Log().grant("g1", C).grant("g2", A).revoke("", C),
            lambda: gen.request(A, "g2"),
            ("admit", "authority_valid", "live"),
        ),
        (
            lambda: gen.Log().grant("g1", C).revoke("", A),
            lambda: gen.request(A, "g1"),
            ("refuse", "no_grant", "closed"),
        ),
    ],
    ids=[
        "delegator-killed-after-delegation",
        "delegator-killed-before-delegation",
        "grand-delegator-killed-new-admissions",
        "kill-of-an-unrelated-subject",
        "kill-of-a-subject-off-the-chain",
        "killed-requester-presenting-another-grant",
    ],
)
def test_a_kill_reaches_every_grant_below_the_killed_holder(
    tmp_path: Path, log: Any, presented: Any, want: tuple[str, str, str]
) -> None:
    assert _answer_tuple(_answer(tmp_path, log(), presented())) == want


def test_the_kill_of_the_requester_stays_revoked_not_parent_revoked(tmp_path: Path) -> None:
    log = gen.Log().grant("g1", C).revoke("", A).grant("g2", A, "g1")
    assert _answer_tuple(_answer(tmp_path, log, gen.request(A, "g2"))) == (
        "refuse", "revoked", "closed",
    )
