"""Run the definition-digest cases through the jcs-admit canonicalizer.

    python3 corpora/vectors-definition-digest/check_jcs_admit.py \\
        --probe "sh run.sh" --probe-dir interop/mcp-sdks/jcs-admit

``--probe`` names a command, run in ``--probe-dir`` when that is given, that reads one JSON
document per line on standard input and writes
one line per input, ``<rfc8785>\\t<ijson>``, where each field is ``OK <base64 canonical bytes>``
or ``ERR <error variant>``. ``interop/mcp-sdks/jcs-admit`` is that command for the jcs-admit
crate: ``admit`` gives the RFC 8785 bytes and ``admit_ijson`` the same bytes under the I-JSON
profile, which refuses an integer at or above 2^53.

The reference reader judges every case with its own serializer replaced by the probe's. The
cases it must agree on include ``pair-control-number-form``: ``10000`` and ``10000.0`` are one
number, so a canonicalizer that keeps the literal reports a change nobody made. A second check
holds the reader's number domain to the probe's: the two must refuse the same documents, except
where the probe refuses a Unicode noncharacter, which this corpus's domain does not.

Exit 0 when every case agrees, 1 otherwise, 2 when the probe does not run.
"""

from __future__ import annotations

import argparse
import base64
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import definitiondigest as reader  # noqa: E402

RULES = ("whole", "whole-minus-top-meta", "six-field-list")
# The I-JSON refusals that are about numbers. A noncharacter is refused by the probe and is not
# a number, so the reader's domain does not follow it there.
NUMBER_REFUSALS = ("UnsafeInteger", "NonFiniteNumber", "NonIntegerNumber", "InexactNumber")


def text_of(value: Any) -> str:
    """The document a probe reads: one line of JSON with number literals as written."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def definitions(case: dict[str, Any]) -> list[dict[str, Any]]:
    kind = case["kind"]
    if kind == "digest":
        return [case["object"]]
    if kind in ("pair", "contested"):
        return [case["approved"], case["served"]]
    return [tool for page in case["pages"] for tool in page["tools"]]


def preimages(root: Path) -> list[Any]:
    """Every document the three RFC 8785 rules hash, over every case."""
    found: list[Any] = []
    manifest = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    for row in manifest["vectors"]:
        case = json.loads((root / row["path"] / "case.json").read_text(encoding="utf-8"))
        for obj in definitions(case):
            for rule in RULES:
                body = reader.preimage(obj, rule)
                if body is not None:
                    found.append(body)
    return found


def run_probe(
    command: list[str], documents: list[str], cwd: Path | None = None
) -> dict[str, tuple[str, str]]:
    done = subprocess.run(
        command,
        input="\n".join(documents) + "\n",
        capture_output=True,
        text=True,
        check=False,
        cwd=cwd,
    )
    lines = done.stdout.splitlines()
    if done.returncode != 0 or len(lines) != len(documents):
        raise RuntimeError(
            f"probe exit {done.returncode}, {len(lines)} lines for {len(documents)} documents: "
            f"{done.stderr.strip()[-400:]}"
        )
    answers = {}
    for document, line in zip(documents, lines, strict=True):
        plain, ijson = line.split("\t")
        answers[document] = (plain, ijson)
    return answers


def check(
    command: list[str], root: Path = ROOT, probe_dir: Path | None = None
) -> tuple[int, list[str]]:
    """``(documents the probe answered, disagreements)``."""
    documents = sorted({text_of(body) for body in preimages(root)})
    answers = run_probe(command, documents, probe_dir)
    errors: list[str] = []

    def canon(value: Any) -> bytes:
        plain, _ = answers[text_of(value)]
        if not plain.startswith("OK "):
            raise ValueError(f"the probe refused a document: {plain}")
        return base64.b64decode(plain[3:])

    for document, (_, ijson) in answers.items():
        body = json.loads(document)
        refused = ijson.startswith("ERR ") and ijson[4:] in NUMBER_REFUSALS
        if refused == reader.in_domain(body):
            errors.append(
                f"number domain: reader says in_domain={reader.in_domain(body)}, "
                f"probe says {ijson} for {document[:80]}"
            )
    _, case_errors = reader.check(None, root, canon)
    return len(answers), errors + case_errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--probe", required=True, help="the command that canonicalizes with jcs-admit"
    )
    parser.add_argument(
        "--probe-dir",
        type=Path,
        default=None,
        help="the directory the probe runs in (the jcs-admit probe builds the crate beside run.sh)",
    )
    args = parser.parse_args(argv)
    try:
        answered, errors = check(shlex.split(args.probe), probe_dir=args.probe_dir)
    except (OSError, RuntimeError) as exc:
        print(f"jcs-admit path did not run: {exc}")
        return 2
    for error in errors:
        print(error)
    print(f"jcs-admit path: {answered} documents canonicalized, {len(errors)} disagreements")
    return 1 if errors or not answered else 0


if __name__ == "__main__":
    raise SystemExit(main())
