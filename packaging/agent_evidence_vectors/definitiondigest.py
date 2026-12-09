"""Judge the digest of an MCP definition and the verdict a client reaches over it.

An MCP client that pins a tool, prompt or resource-template definition hashes some preimage of the
object ``tools/list``, ``prompts/list`` or ``resources/templates/list`` returned. This reader
implements the rule the corpus recommends, ``whole``, and answers one case at a time:

- ``digest`` / ``sha256:<hex>``: the SHA-256 of the RFC 8785 form of the whole received object,
  top-level ``_meta`` included. No member is dropped, no string is normalized, and a member the
  client's schema revision does not know stays in the preimage;
- ``no_digest`` / ``number_outside_domain``: a number that is not finite or has magnitude 2^53 or
  more gives no digest, because two RFC 8785 implementations need not agree on it;
- ``match``, ``changed`` and ``not_established``: the verdict of comparing the approved definition
  with the served one. A pin compared against no digest is ``not_established``, never ``match``;
- ``match``, ``changed``, ``absent`` and ``not_established`` for a pin resolved over a whole
  listing: a listing whose last page names a ``nextCursor`` that was not followed, and a name that
  two definitions carry, are ``not_established``; a name that is gone is ``absent``.

Three more preimages are in circulation and are scored by the corpus, not recommended by it:
``whole-minus-top-meta``, ``six-field-list`` and ``four-field-literal``. :func:`digest` computes all
four, so a harness can name the rule it measures; :func:`judge` answers for ``whole``.

The external-verifier contract: ``<verifier> <case-dir>/case.json --json`` prints one JSON object
carrying ``decision`` and ``reason``; the exit status is the one ``EXIT_FOR`` gives the decision.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import shlex
import subprocess
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

from agent_evidence_vectors import strictjson
from agent_evidence_vectors.monitorcoverage import _fixture_error, _validated_entries, run_corpus

SUITE = "definition-digest/v1"
PROFILES = ("whole", "whole-minus-top-meta", "six-field-list", "four-field-literal")
RECOMMENDED = "whole"
EXIT_FOR = {
    "digest": 0,
    "match": 0,
    "changed": 1,
    "absent": 1,
    "no_digest": 2,
    "not_established": 75,
}
SIX_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
SIX_LABEL = "agentavow.mcp-tool-definition.v1"
FOUR_FIELDS = ("name", "description", "inputSchema", "annotations")
PROMPT_FIELDS = ("name", "description", "arguments")
SAFE_BOUND = 2**53
_REASON = {
    "match": "digests_equal",
    "changed": "digests_differ",
    "not_established": "digest_unavailable",
}
_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-definition-digest"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-definition-digest"
)
Canon = Callable[[Any], bytes]


def in_domain(value: Any) -> bool:
    """True when every number in ``value`` is finite with magnitude below 2^53."""
    if value is None or isinstance(value, (bool, str)):
        return True
    if isinstance(value, (int, float)):
        return math.isfinite(value) and abs(value) < SAFE_BOUND
    if isinstance(value, list):
        return all(in_domain(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) for key in value) and all(
            in_domain(item) for item in value.values()
        )
    return False


def number_text(value: int | float) -> str:
    """The ECMAScript ``Number::toString`` form RFC 8785 section 3.2.2.3 names."""
    if isinstance(value, int):
        return str(value)
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    _, digits, exponent = Decimal(repr(abs(value))).as_tuple()
    assert isinstance(exponent, int)
    point = len(digits) + exponent
    text = "".join(map(str, digits)).rstrip("0")
    k = len(text)
    if k <= point <= 21:
        body = text + "0" * (point - k)
    elif 0 < point <= 21:
        body = text[:point] + "." + text[point:]
    elif -6 < point <= 0:
        body = "0." + "0" * -point + text
    else:
        shift = point - 1
        mantissa = text if k == 1 else text[0] + "." + text[1:]
        body = f"{mantissa}e{'+' if shift >= 0 else '-'}{abs(shift)}"
    return sign + body


def _string(text: str) -> str:
    out = ['"']
    for char in text:
        code = ord(char)
        if char in '"\\':
            out.append("\\" + char)
        elif char in "\b\f\n\r\t":
            out.append({"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}[char])
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def member_order(keys: list[str]) -> list[str]:
    """Member names by UTF-16 code unit, RFC 8785 section 3.2.3."""
    return sorted(keys, key=lambda key: key.encode("utf-16-be"))


def canonical_bytes(value: Any) -> bytes:
    """The RFC 8785 form of ``value``, written without a JSON library."""

    def write(item: Any) -> str:
        if item is None:
            return "null"
        if item is True:
            return "true"
        if item is False:
            return "false"
        if isinstance(item, str):
            return _string(item)
        if isinstance(item, (int, float)):
            return number_text(item)
        if isinstance(item, list):
            return "[" + ",".join(write(member) for member in item) + "]"
        return (
            "{"
            + ",".join(_string(key) + ":" + write(item[key]) for key in member_order(list(item)))
            + "}"
        )

    return write(value).encode("utf-8")


def literal_bytes(value: Any) -> bytes:
    """Sorted-key JSON with number literals as written: ``10000.0`` stays ``10000.0``."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def preimage(obj: dict[str, Any], profile: str) -> Any:
    """What ``profile`` hashes, or ``None`` when the definition is outside the profile's scope."""
    if profile == "whole":
        return obj
    if profile == "whole-minus-top-meta":
        return {key: value for key, value in obj.items() if key != "_meta"}
    if profile == "six-field-list":
        if "inputSchema" not in obj:
            return None
        return {
            "profile": SIX_LABEL,
            "tool": {key: obj[key] for key in SIX_FIELDS if obj.get(key) is not None},
        }
    if profile == "four-field-literal":
        if "inputSchema" in obj:
            return {key: obj[key] for key in FOUR_FIELDS if obj.get(key) is not None}
        if "arguments" in obj:
            return {key: obj[key] for key in PROMPT_FIELDS if obj.get(key) is not None}
        return None
    raise ValueError(f"unknown profile {profile!r}")


def digest(obj: dict[str, Any], profile: str = RECOMMENDED, canon: Canon | None = None) -> str:
    """``sha256:<hex>``, ``no_digest`` for a number outside the domain, ``n/a`` out of scope."""
    body = preimage(obj, profile)
    if body is None:
        return "n/a"
    if profile == "four-field-literal":
        return "sha256:" + hashlib.sha256(literal_bytes(body)).hexdigest()
    if not in_domain(body):
        return "no_digest"
    return "sha256:" + hashlib.sha256((canon or canonical_bytes)(body)).hexdigest()


def verdict(approved: str, served: str) -> str:
    """Compare two digests. No digest on either side is ``not_established``, never ``match``."""
    if "n/a" in (approved, served):
        return "n/a"
    if "no_digest" in (approved, served):
        return "not_established"
    return "match" if approved == served else "changed"


def listing_complete(pages: list[dict[str, Any]]) -> bool:
    """A listing is whole when its last page names no ``nextCursor`` left unfollowed."""
    return bool(pages) and not pages[-1].get("nextCursor")


def pick_named(named: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The one definition that carries the pinned name, or ``None`` when it is not one."""
    return named[0] if len(named) == 1 else None


def listing_verdict(
    pin: dict[str, str], pages: list[dict[str, Any]], canon: Canon | None = None
) -> tuple[str, str]:
    """Resolve a pin over every page of a listing: ``(decision, reason)``."""
    if not listing_complete(pages):
        return "not_established", "listing_incomplete"
    named = [tool for page in pages for tool in page["tools"] if tool.get("name") == pin["name"]]
    if not named:
        return "absent", "name_absent"
    tool = pick_named(named)
    if tool is None:
        return "not_established", "name_duplicated"
    outcome = verdict(pin["digest"], digest(tool, RECOMMENDED, canon))
    return outcome, _REASON[outcome]


def judge(case: dict[str, Any], canon: Canon | None = None) -> dict[str, str]:
    """The decision the ``whole`` rule gives one case."""
    kind = case.get("kind")
    if kind == "digest":
        value = digest(case["object"], RECOMMENDED, canon)
        if value == "no_digest":
            return {"decision": "no_digest", "reason": "number_outside_domain"}
        return {"decision": "digest", "reason": value}
    if kind in ("pair", "contested"):
        outcome = verdict(
            digest(case["approved"], RECOMMENDED, canon), digest(case["served"], RECOMMENDED, canon)
        )
        return {"decision": outcome, "reason": _REASON[outcome]}
    if kind == "listing":
        decision, reason = listing_verdict(case["pin"], case["pages"], canon)
        return {"decision": decision, "reason": reason}
    raise ValueError(f"unknown case kind {kind!r}")


def verify(case_path: Path, canon: Canon | None = None) -> dict[str, str]:
    return judge(strictjson.loads(case_path.read_text(encoding="utf-8")), canon)


def _external(command: list[str], path: Path) -> tuple[bool, dict[str, Any] | str]:
    try:
        result = subprocess.run(
            [*command, str(path), "--json"], capture_output=True, text=True, timeout=90, check=False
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


def check(
    verifier: str | list[str] | None = None, root: Path = ROOT, canon: Canon | None = None
) -> tuple[int, list[str]]:
    """Check every case through the named verifier or the reference reader.

    ``canon`` replaces the reader's own RFC 8785 serializer, so a harness can run the same cases
    through another implementation of it.
    """
    try:
        entries, manifest_error = _validated_entries(root, SUITE)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    if manifest_error:
        return 0, [manifest_error]
    command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    if command is not None and not command:
        return 0, ["verifier command is empty"]
    errors: list[str] = []
    answered = 0
    for entry in entries:
        name, directory = entry["id"], root / entry["path"]
        fixture_error = _fixture_error(directory, entry)
        if fixture_error:
            errors.append(f"{name}: {fixture_error}")
            continue
        path = directory / "case.json"
        try:
            ran, observed = (
                (True, verify(path, canon)) if command is None else _external(command, path)
            )
        except (ValueError, KeyError, TypeError) as exc:
            ran, observed = True, f"case cannot be read: {exc}"
        answered += int(ran)
        if isinstance(observed, str):
            errors.append(f"{name}: {observed}")
        elif observed != entry["expected"]:
            errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return answered, errors


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    return run_corpus(SUITE, check, root, verifier, report_path, rail_note)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("case", nargs="?", help="judge one case.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    args = parser.parse_args(argv)
    if args.case:
        answer = verify(Path(args.case))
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
