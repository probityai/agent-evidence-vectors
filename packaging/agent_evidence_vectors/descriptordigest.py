"""Judge one pin against one observation of an MCP tool descriptor, digest by digest.

A tool-descriptor digest is a bare ``sha256`` string until a profile says which
bytes it covers. Public digests disagree on the field set (name, description,
inputSchema and outputSchema, or also title and annotations), on an absent
member (an empty description or an omitted one) and on what the member is
canonicalized as. Two honest implementations can therefore produce different
digests for a descriptor that never changed, and a pin and an observation
produced by different code can then read as ``contradicted``, the strongest
negative verdict, over bytes nobody compared. The OWASP Agentic-Evidence
project's rule for this (issue 4) is that a pin and an observation compare only
when both carry a profile and the two profiles are equal; where they differ the
result is a gap, not a contradiction.

Every record is one pin and one observation. Each side is an object carrying a
``descriptor`` object, a ``digest`` string computed from it and, when its
producer named one, a ``profile``. The three closed profiles are named by what
they cover:

- ``name-description-inputschema.omit-absent.jcs``: the members name,
  description and inputSchema; an absent member is omitted;
- ``name-description-inputschema-outputschema.empty-description.jcs``: the same
  plus outputSchema; an absent or non-string description is the empty string and
  any other absent member is omitted (the title, annotations and _meta members
  are not covered);
- ``whole-descriptor.omit-absent.jcs``: every member except ``_meta``, absent
  members omitted.

A digest is ``sha256-`` and the base64 of the SHA-256 of the RFC 8785 bytes of
the covered projection.

What is read at all. A record is one JSON text in UTF-8, nested at most 128
objects and arrays deep, with no member named twice, no ``NaN`` or ``Infinity``
and no number past the range of a double. Anything else is not a record: the
reader gives no decision. Member names are read as spelled, so ``Pin`` is not
``pin``.

Numbers. A covered member admits a number whose value is an integer below 2^53
in magnitude, in any notation: ``100``, ``100.0`` and ``1e2`` are one number and
have the same RFC 8785 bytes. The value is read exactly, never through a double,
so ``1.0000000000000000001`` is not an integer. Any other number has no digest
here. A number no profile covers is not read.

The reader checks in a fixed order and names the first check that fails:

1. every string of the record, member names included and wherever it sits, is
   I-JSON text: no lone surrogate and no Unicode noncharacter
   (``record_not_ijson``);
2. the record is an object carrying ``contractId`` (``contract_id_missing``);
3. ``contractId`` is the descriptor-digest contract (``contract_id_unknown``);
4. the pin and the observation are each an object with a ``descriptor`` object
   and a ``digest`` string (``side_incomplete``);
5. a ``profile`` member, where present, is one of the three; ``null`` is a value
   that is none of them (``profile_unknown``);
6. each descriptor under a profile has an RFC 8785 form
   (``descriptor_not_canonicalizable``);
7. each stated digest under a profile equals the one recomputed from its
   descriptor (``digest_not_recomputed``).

A record that passes is then compared: a side with no ``profile`` member makes a
``gap`` (``profile_absent``); two profiles that differ are a ``gap``
(``profiles_differ``) even when the digests happen to be equal; two equal
profiles with different digests are ``contradicted`` (``descriptor_changed``);
two equal profiles with equal digests are a ``match`` (``descriptor_unchanged``).
So ``match`` and ``contradicted`` are said only of two digests that were each
recomputed from a descriptor in the record.

The external-verifier contract: ``<verifier> <case-dir>/record.json --json``
prints one JSON object carrying ``decision`` and ``reason`` and exits 0 for
``match``, 1 for ``contradicted``, 2 for ``gap`` and 3 for ``refused``. When it
reaches no decision (the file cannot be read, or the reader itself fails) it
prints no object and exits 4.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import shlex
import subprocess
import sys
from collections.abc import Callable, Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

from agent_evidence_vectors.monitorcoverage import (
    _fixture_error,
    _validated_entries,
    run_corpus,
)

from . import a2ajcs, strictjson

SUITE = "tool-descriptor-digest/v1"
CONTRACT_ID = (
    "https://probityai.github.io/agent-evidence-vectors/predicate/v1/tool-descriptor-digest"
)
MATCH, CONTRADICTED, GAP, REFUSED = "match", "contradicted", "gap", "refused"
EXIT_FOR = {MATCH: 0, CONTRADICTED: 1, GAP: 2, REFUSED: 3}
NO_DECISION = 4
NDI = "name-description-inputschema.omit-absent.jcs"
NDIO = "name-description-inputschema-outputschema.empty-description.jcs"
WHOLE = "whole-descriptor.omit-absent.jcs"
PROFILES = (NDI, NDIO, WHOLE)
CHECKS = (
    "record_not_ijson",
    "contract_id_missing",
    "contract_id_unknown",
    "side_incomplete",
    "profile_unknown",
    "descriptor_not_canonicalizable",
    "digest_not_recomputed",
)
GAPS = ("profile_absent", "profiles_differ")
MAX_DEPTH = 128
# The code points RFC 7493 section 2.1 keeps out of every string: the surrogates (a lone
# one is all a parsed string can still hold) and the 66 noncharacters.
_NOT_IJSON = re.compile(
    "[\ud800-\udfff\ufdd0-\ufdef"
    + "".join(chr(plane * 0x10000 + low) for plane in range(17) for low in (0xFFFE, 0xFFFF))
    + "]"
)
_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-tool-descriptor-digest"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-tool-descriptor-digest"
)

Record = dict[str, Any]


class NotCanonicalizable(ValueError):
    """A value the suite has no RFC 8785 form for."""


def _walk(node: Any) -> Iterator[tuple[Any, int]]:
    """Every value and member name in a parsed record with the number of containers
    it sits in, itself included. Iterative, so no record overflows the stack.

    A list of pairs read by :func:`load_record` is an object as spelled, so a member
    a later one of the same name would hide is walked too."""
    stack: list[tuple[Any, int]] = [(node, 0)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict):
            depth += 1
            stack.extend((item, depth) for pair in value.items() for item in pair)
        elif isinstance(value, _Pairs):
            depth += 1
            stack.extend((item, depth) for pair in value for item in pair)
        elif isinstance(value, list):
            depth += 1
            stack.extend((item, depth) for item in value)
        yield value, depth


def _strings_are_ijson(node: Any) -> bool:
    return not any(isinstance(v, str) and _NOT_IJSON.search(v) for v, _ in _walk(node))


class _Pairs(list):  # type: ignore[type-arg]
    """One object's members as spelled, repeated ones included."""


def _unheld(token: str) -> Decimal:
    """A number token as an exact value."""
    if not math.isfinite(float(token)):
        raise strictjson.NotStrictJson(f"number {token[:40]} is past the range of a double", "", 0)
    try:
        return Decimal(token)
    except ArithmeticError:
        # An exponent no Decimal holds, on a number a double reads as finite: its value
        # is not an integer this suite admits (a zero written so is refused with it).
        return Decimal("0.5")


def parse_record(text: str) -> Any:
    """One record's JSON text, with every number exact.

    Raises ValueError for bytes that are not a record. A record carrying a string
    that is not I-JSON is returned so that :func:`judge` can name it, before the
    repeated-member and number rules, which a reader that decodes such a string to
    a replacement character cannot apply faithfully.
    """
    try:
        spelled = json.loads(
            text,
            object_pairs_hook=_Pairs,
            parse_constant=strictjson.refuse_constant,
            parse_int=str,
            parse_float=str,
        )
    except RecursionError as exc:
        raise strictjson.NotStrictJson("nested past the parser's stack", text, 0) from exc
    if any(depth > MAX_DEPTH for _, depth in _walk(spelled)):
        raise strictjson.NotStrictJson(f"nested deeper than {MAX_DEPTH}", text, 0)
    if not _strings_are_ijson(spelled):
        # judge() is told by the type, not by walking the dict: the string may sit in a
        # member that a later one of the same name hides.
        return _NotIJson(_members(json.loads(text, parse_int=float, parse_float=float)))
    return strictjson.loads(text, parse_int=_unheld, parse_float=_unheld)


class _NotIJson(dict):  # type: ignore[type-arg]
    """The members of a record that carries a string which is not I-JSON."""


def _admitted(node: Any) -> Any:
    """The value as the encoder takes it, or NotCanonicalizable.

    The suite admits less than RFC 8785 does: integer values below 2^53 and I-JSON
    strings. What it admits, the package's own encoder writes.
    """
    if node is None or isinstance(node, bool):
        return node
    if isinstance(node, str):
        if _NOT_IJSON.search(node):
            raise NotCanonicalizable("a string that is not I-JSON")
        return node
    if isinstance(node, int | float | Decimal):
        exact = node if isinstance(node, Decimal) else Decimal(node)
        if not exact.is_finite() or exact != exact.to_integral_value():
            raise NotCanonicalizable("non-integer number")
        if exact.copy_abs() >= 2**53:
            raise NotCanonicalizable("integer outside the I-JSON range")
        return 0 if exact.is_zero() else int(exact)
    if isinstance(node, list):
        return [_admitted(item) for item in node]
    if isinstance(node, dict):
        return {_admitted(key): _admitted(value) for key, value in node.items()}
    raise NotCanonicalizable(type(node).__name__)


def jcs(node: Any) -> bytes:
    """The RFC 8785 bytes of a value this suite admits."""
    return a2ajcs.canonicalize(_admitted(node))


def project(descriptor: dict[str, Any], profile: str) -> dict[str, Any]:
    """The members a profile covers, with its absent-member rule applied."""
    if profile == WHOLE:
        return {key: value for key, value in descriptor.items() if key != "_meta"}
    covered = ["name", "description", "inputSchema"] + (["outputSchema"] if profile == NDIO else [])
    covered_members = {key: descriptor[key] for key in covered if key in descriptor}
    if profile == NDIO and not isinstance(covered_members.get("description"), str):
        covered_members["description"] = ""
    return covered_members


def digest(descriptor: dict[str, Any], profile: str) -> str:
    """The digest of a descriptor under a profile, as a ``sha256-`` string."""
    raw = hashlib.sha256(jcs(project(descriptor, profile))).digest()
    return "sha256-" + base64.b64encode(raw).decode("ascii")


def _members(node: Any) -> dict[str, Any]:
    """The members of an object; anything that is not an object has none."""
    return node if isinstance(node, dict) else {}


def _sides(record: Any) -> list[dict[str, Any]]:
    return [_members(_members(record).get(name)) for name in ("pin", "observation")]


def _stated_profile(side: dict[str, Any]) -> str:
    if "profile" not in side:
        return "absent"
    profile = side["profile"]
    return profile if isinstance(profile, str) else "not-a-string"


def retained(record: Any) -> dict[str, str]:
    """The two profiles and whether two stated digests are equal, as a verifier keeps them."""
    pin, observation = _sides(record)
    digests = [pin.get("digest"), observation.get("digest")]
    equal = all(isinstance(d, str) for d in digests) and digests[0] == digests[1]
    return {
        "digestsEqual": "true" if equal else "false",
        "observation": _stated_profile(observation),
        "pin": _stated_profile(pin),
    }


def _complete(side: dict[str, Any]) -> bool:
    return isinstance(side.get("descriptor"), dict) and isinstance(side.get("digest"), str)


def _known(profile: Any) -> bool:
    return isinstance(profile, str) and profile in PROFILES


def _unknown_profile(record: Any) -> bool:
    return any("profile" in side and not _known(side["profile"]) for side in _sides(record))


def _profiled(record: Any) -> list[dict[str, Any]]:
    """The sides whose digest can be recomputed: a known profile over a descriptor."""
    return [
        side
        for side in _sides(record)
        if _known(side.get("profile")) and isinstance(side.get("descriptor"), dict)
    ]


def _recomputed(side: dict[str, Any]) -> str | None:
    try:
        return digest(side["descriptor"], side["profile"])
    except NotCanonicalizable:
        return None


def _uncanonicalizable(record: Any) -> bool:
    return any(_recomputed(side) is None for side in _profiled(record))


def _not_recomputed(record: Any) -> bool:
    return any(
        _recomputed(side) is None or _recomputed(side) != side.get("digest")
        for side in _profiled(record)
    )


def _first_failure(record: Any, skip: frozenset[str]) -> str | None:
    """Name the first check in ``CHECKS`` the record fails, or None.

    ``skip`` switches named checks off so the corpus's own tests can prove each
    check is forced by some member; a verifier never sets it.
    """
    members = _members(record)
    failures: dict[str, Callable[[], bool]] = {
        "record_not_ijson": lambda: isinstance(record, _NotIJson) or not _strings_are_ijson(record),
        "contract_id_missing": lambda: "contractId" not in members,
        "contract_id_unknown": lambda: members.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "side_incomplete": lambda: not all(_complete(side) for side in _sides(record)),
        "profile_unknown": lambda: _unknown_profile(record),
        "descriptor_not_canonicalizable": lambda: _uncanonicalizable(record),
        "digest_not_recomputed": lambda: _not_recomputed(record),
    }
    for name in CHECKS:
        if name not in skip and failures[name]():
            return name
    return None


def judge(record: Any, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision and reason for one parsed record."""
    failure = _first_failure(record, skip)
    if failure is not None:
        return {"decision": REFUSED, "reason": failure}
    pin, observation = _sides(record)
    if "profile" not in pin or "profile" not in observation:
        return {"decision": GAP, "reason": "profile_absent"}
    if pin["profile"] != observation["profile"]:
        return {"decision": GAP, "reason": "profiles_differ"}
    if pin.get("digest") != observation.get("digest"):
        return {"decision": CONTRADICTED, "reason": "descriptor_changed"}
    return {"decision": MATCH, "reason": "descriptor_unchanged"}


def _load(record_path: Path) -> Any:
    return parse_record(record_path.read_bytes().decode("utf-8"))


def verify(record_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision and reason for one record file.

    Raises OSError or ValueError for a file that holds no record.
    """
    return judge(_load(record_path), skip)


def external_answer(command: list[str], path: Path) -> tuple[bool, dict[str, Any] | str]:
    """Run one external verifier on one record and read its decision."""
    try:
        result = subprocess.run(
            [*command, str(path), "--json"],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"verifier did not run: {exc}"
    try:
        answer = strictjson.loads(result.stdout)
        observed = {key: answer[key] for key in ("decision", "reason")}
    except (ValueError, KeyError, TypeError):
        return True, f"verifier returned no decision (exit {result.returncode})"
    if EXIT_FOR.get(str(observed["decision"])) != result.returncode:
        return True, f"exit {result.returncode} disagrees with decision {observed['decision']}"
    return True, observed


def _check_member(
    root: Path, entry: dict[str, Any], command: list[str] | None, skip: frozenset[str]
) -> tuple[bool, list[str]]:
    """Whether one member was answered, and every disagreement it raises."""
    name, directory = entry["id"], root / entry["path"]
    fixture_error = _fixture_error(directory, entry)
    if fixture_error:
        return False, [f"{name}: {fixture_error}"]
    record_path = directory / "record.json"
    try:
        record = _load(record_path)
    except (OSError, ValueError) as exc:
        return False, [f"{name}: record cannot be read: {exc}"]
    errors = []
    if retained(record) != entry["retained"]:
        errors.append(f"{name}: declared retained fields do not hold")
    observed: dict[str, Any] | str
    if command is None:
        ran, observed = True, judge(record, skip)
    else:
        ran, observed = external_answer(command, record_path)
    if isinstance(observed, str):
        errors.append(f"{name}: {observed}")
    elif observed != entry["expected"]:
        errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return ran, errors


def check(
    verifier: str | list[str] | None = None,
    root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every record, through the named verifier or the reference reader."""
    try:
        entries, manifest_error = _validated_entries(root, SUITE)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    if manifest_error:
        return 0, [manifest_error]
    command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    if command is not None and not command:
        return 0, ["verifier command is empty"]
    results = [_check_member(root, entry, command, skip) for entry in entries]
    return sum(ran for ran, _ in results), [error for _, errors in results for error in errors]


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    return run_corpus(SUITE, check, root, verifier, report_path, rail_note)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("record", nargs="?", help="judge one record.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every record through this verifier instead")
    args = parser.parse_args(argv)
    if args.record:
        try:
            answer = verify(Path(args.record))
        except Exception as exc:  # a traceback exits 1, which the contract reads as contradicted
            print(f"no decision: {type(exc).__name__}: {exc}", file=sys.stderr)
            return NO_DECISION
        print(
            json.dumps(answer, sort_keys=True)
            if args.json
            else f"{answer['decision']} {answer['reason']}"
        )
        return EXIT_FOR[answer["decision"]]
    answered, errors = check(args.verifier)
    for error in errors:
        print(error)
    total = len(strictjson.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))["vectors"])
    print(f"answered {answered} of {total} cases")
    return 1 if errors or answered != total else 0


if __name__ == "__main__":
    raise SystemExit(main())
