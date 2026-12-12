#!/usr/bin/env python3
"""The Python reference reader and the Go reader of corpora/vectors-agent-payment-mandate/ give
the same decision and reason on every case, and both give the one a record's construction fixes.

``aee-verify <dir>`` judges a corpus through corpusreaders/paymentmandate.go and
``agent_evidence_vectors.paymentmandate.check`` judges it through the reference reader.

Committed. Both readers pass the committed corpus.

Generated. corpora/vectors-agent-payment-mandate/delivery_generated.py seals random records
(every scheme and a pack, one or two actions, signed or not, a random file), applies one drawn
fault and labels each record by the fault. Both readers must agree with every label. The labels
must reach every delivery rule, record_malformed and acceptance, so a run over cases nobody
labelled differently proves nothing.

A third reader (agent-evidence-verify) joins through ``check_vectors.py --verifier`` once its
payment-mandate adapter reads this form; this script is the two-reader leg.

Usage: python3 scripts/payment-mandate-rails-test.py
Exit 0 when every check holds; 1 otherwise.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "corpora" / "vectors-agent-payment-mandate"
sys.path.insert(0, str(REPO / "packaging"))
sys.path.insert(0, str(CORPUS))

import delivery_generated as dg  # noqa: E402
from agent_evidence_vectors import paymentmandate  # noqa: E402


def go_judges(binary: Path, corpus: Path) -> tuple[int, str]:
    proc = subprocess.run(
        [str(binary), str(corpus)], cwd=REPO, capture_output=True, text=True, check=False
    )
    return proc.returncode, proc.stdout + proc.stderr


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="payment-mandate-rails-") as tmp:
        work = Path(tmp)
        binary = work / "aee-verify"
        built = subprocess.run(
            ["env", "GOWORK=off", "go", "build", "-o", str(binary), "./cmd/aee-verify"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        if built.returncode != 0:
            print("FAIL build:", built.stderr)
            return 1
        status, out = go_judges(binary, CORPUS)
        answered, errors = paymentmandate.check(root=CORPUS)
        if status != 0 or errors:
            print(f"FAIL committed: go exit {status}, python errors {errors}\n{out}")
            return 1
        print(f"ok   committed: both readers pass {answered} cases")
        cases = dg.generate(20261212, 1200)
        corpus = dg.write_corpus(
            work / "generated" / "corpora" / "vectors-agent-payment-mandate", cases
        )
        status, out = go_judges(binary, corpus)
        answered, errors = paymentmandate.check(root=corpus)
        if status != 0 or errors or answered != len(cases):
            print(
                f"FAIL generated: go exit {status}, python answered {answered}, errors {errors[:5]}"
            )
            print(out[:3000])
            return 1
        reasons = Counter(case.expected[1] for case in cases)
        wanted = {code for code, _ in paymentmandate.DELIVERY_CHECKS} | {
            "record_malformed",
            "mandate_chain_holds",
        }
        if not wanted <= set(reasons):
            print(f"FAIL generated: labels never reached {sorted(wanted - set(reasons))}")
            return 1
        print(
            f"ok   generated: both readers give the constructed label for "
            f"{len(cases)} of {len(cases)} "
            f"records across {len(reasons)} reasons"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
