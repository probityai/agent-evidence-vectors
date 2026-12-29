#!/usr/bin/env python3
"""Cases for scripts/reference-coverage.py, the per-corpus reference coverage on the shield.

    uv run --group crosscheck python scripts/reference-coverage-test.py

Exit 0 when every case behaves as described; 1 otherwise.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
FROZEN_ID = "https://probityai.github.io/probity/verifiers/agent-evidence-verify"


def load() -> Any:
    spec = importlib.util.spec_from_file_location(
        "aev_reference_coverage", ROOT / "scripts" / "reference-coverage.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


COVERAGE = load()


def committed_status() -> dict[str, Any]:
    return dict(json.loads((ROOT / COVERAGE.STATUS).read_text(encoding="utf-8")))


def case_a_shield_states_n_of_m_and_a_full_corpus_is_green() -> None:
    def corpus(ident: str, checked: int, total: int) -> dict:
        return {"id": ident, "checked": checked, "total": total, "disagreements": 0}

    corpora = [corpus("a", 3, 3), corpus("b", 2, 6)]
    status = {
        "verifier": FROZEN_ID,
        "checked": sum(c["checked"] for c in corpora),
        "total": sum(c["total"] for c in corpora),
        "corpora": corpora,
    }
    files = COVERAGE.render(status)
    def members(checked: int, total: int) -> str:
        return f"{checked} of {total} members"

    assert members(status["checked"], status["total"]) in files[COVERAGE.SHIELD], (
        "the overall shield does not state N of M"
    )
    one, two = (files[COVERAGE.PER_CORPUS / f"{name}.svg"] for name in ("a", "b"))
    assert members(3, 3) in one and "#2ea44f" in one, "a fully covered corpus is not green"
    assert members(2, 6) in two and "#2ea44f" not in two, "a partly covered corpus is green"


def case_every_registered_corpus_has_a_row() -> None:
    registry = tomllib.loads((ROOT / "corpora" / "REGISTRY.toml").read_text(encoding="utf-8"))
    ids = [r["id"] for r in committed_status()["corpora"]]
    registered = [c["id"] for c in registry["corpus"]]
    if os.environ.get("DERIVED_STALE_OK") == "1":
        # The status may be stale (ci.yml sets DERIVED_STALE_OK): a pull request that adds or
        # removes a corpus leaves it as its base has it, so the row is missing or left over
        # until derived-refresh.yml rebuilds main. The rows the two share must still be in
        # registry order, with no corpus listed twice.
        assert len(ids) == len(set(ids)), "the status file lists a corpus twice"
        shared = set(ids) & set(registered)
        assert [i for i in ids if i in shared] == [i for i in registered if i in shared], (
            "the status file lists the registered corpora out of registry order"
        )
        return
    assert ids == registered, (
        "the status file does not list every registered corpus, in registry order"
    )


def case_the_status_names_the_frozen_verifier_and_adds_up() -> None:
    status = committed_status()
    assert status["verifier"] == FROZEN_ID, f"the verifier id is {status['verifier']}"
    assert status["checked"] == sum(r["checked"] for r in status["corpora"])
    assert status["total"] == sum(r["total"] for r in status["corpora"])
    assert all(r["checked"] <= r["total"] for r in status["corpora"])


def case_every_corpus_has_its_own_shield() -> None:
    for row in committed_status()["corpora"]:
        shield = ROOT / COVERAGE.PER_CORPUS / f"{row['id']}.svg"
        assert shield.is_file(), f"{row['id']} has no shield"
        assert f"{row['checked']} of {row['total']} members" in shield.read_text(encoding="utf-8")


def case_the_committed_files_match_the_verifier() -> None:
    # The committed files are derived; a pull request, a merge group and a push to main may carry
    # them stale (ci.yml sets DERIVED_STALE_OK there), and derived-refresh.yml
    # rebuilds them on main.
    if os.environ.get("DERIVED_STALE_OK") == "1":
        print("skip the committed files may be stale here (DERIVED_STALE_OK)")
        return
    files = COVERAGE.render(COVERAGE.build_status(ROOT))
    for path, text in files.items():
        assert (ROOT / path).read_text(encoding="utf-8") == text, (
            f"{path} is stale; run scripts/reference-coverage.py"
        )


CASES = [
    case_a_shield_states_n_of_m_and_a_full_corpus_is_green,
    case_every_registered_corpus_has_a_row,
    case_the_status_names_the_frozen_verifier_and_adds_up,
    case_every_corpus_has_its_own_shield,
    case_the_committed_files_match_the_verifier,
]


def main() -> int:
    failed = 0
    for case in CASES:
        try:
            case()
            print(f"ok   {case.__name__}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL {case.__name__}: {exc}")
    print(f"{len(CASES) - failed}/{len(CASES)} cases passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
