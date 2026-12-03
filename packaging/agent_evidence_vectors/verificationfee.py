"""Verification fee: the reference reader for the `verification-fee/v1` corpus.

A facilitator that runs a verification (a policy or identity check) before it lets a payment
through can charge the payer a separate fee for that check. The record is the facilitator's
log for one merchant payment: one or more verification attempts, each with the fee leg it
carried, the verdict outcome, what it settled and whether it granted access.

The fee pays for a completed verification, so it settles on either terminal outcome,
``approved`` or ``rejected``, and never on ``pending``, ``timeout``, ``error`` or a verdict that
was never requested (``not_run``). Before the facilitator relies on a fee authorization it
compares the caller-supplied fee requirement with a quote it fetched itself, during that
verification (at or after its request, and not after the next verification's request), by
network, asset contract, payee and base-unit amount; the authorization must
pay that requirement, must be signed by the merchant payer (source line 3497: "The payer signs
the merchant authorization and, when quoted, a separate verification-fee authorization") and
must not be the merchant authorization. Access is granted only on
``approved`` with the merchant payment and any required fee settled. One fee authorization pays
for one verification.

Every authorization in the record is an EIP-3009 authorization, signed under an EVM chain id, so
every requirement names its network by :func:`caip2.evm_network`: an x402 v1 name or an eip155
identifier in the one spelling the EIP-712 domain grammar reads. Any other namespace names no
chain an authorization here can be signed under, and the record is malformed; a reader that kept
it as a chain of its own would key one authorization twice. The facilitator's contract (source
line 3586) refuses requirements outside its configured network.

The decision is ``accepted`` with ``verification_fee_holds`` or ``rejected`` with the code of
the first rule that fires, in table order.

External-verifier contract: ``<verifier> <case-dir>/case.json --json`` prints one JSON object
``{"decision", "reason"}`` and exits 0 for ``accepted`` and 1 for ``rejected``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent_evidence_vectors import strictjson
from agent_evidence_vectors.caip2 import evm_network

SUITE = "verification-fee/v1"
SCHEMA = "verification-fee-record/v1"
ACCEPTED, REJECTED = "accepted", "rejected"
ACCEPT_CODE = "verification_fee_holds"
MALFORMED = "record_malformed"

#: The verdict outcomes a record may carry. ``not_run`` is a verification the facilitator
#: never requested because it refused the payment first.
OUTCOMES = frozenset({"approved", "rejected", "pending", "timeout", "error", "not_run"})
#: The outcomes that complete a verification, and so the only ones a fee pays for.
TERMINAL = frozenset({"approved", "rejected"})
SETTLEMENT_STATES = frozenset({"settled", "failed", "not_attempted"})
ACCESS = frozenset({"granted", "denied"})

ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX32 = re.compile(r"^0x[0-9a-fA-F]{64}$")
#: A base-unit amount: an unsigned integer in base 10 with no leading zero, at most 78 digits
#: (2**256 - 1 has 78), so no amount reaches an integer conversion at a length the
#: interpreter's own digit limit decides.
BASE_UNITS = re.compile(r"^(0|[1-9][0-9]{0,77})$")
UTC_INSTANT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
UINT256_MAX = 2**256 - 1
#: An EIP-3009 authorization's identity: network, asset contract, payer and nonce.
Key = tuple[object, ...]

_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-verification-fee"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-verification-fee"
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _get(node: Any, path: str) -> Any:
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _in(value: object, allowed: frozenset[str]) -> bool:
    """Whether a value is one of a closed set of strings; any other type is not."""
    return isinstance(value, str) and value in allowed


def _lower(value: object) -> object:
    return value.lower() if isinstance(value, str) else value


def _instant(value: object) -> datetime | None:
    """The instant an RFC 3339 UTC timestamp with a `Z` and whole seconds names, else None.

    The calendar is the proleptic Gregorian one from year 0001 to 9999: no year 0000, no
    second 60, no day the month does not have. Timestamps are whole seconds, so a quote
    fetched up to a second before its request can read as fetched in the same second.
    """
    if not isinstance(value, str) or not UTC_INSTANT.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _attempts(r: Any) -> list[dict[str, Any]]:
    attempts = _get(r, "attempts")
    return [a for a in attempts if isinstance(a, dict)] if isinstance(attempts, list) else []


# Shape. A record that could be read two ways, or that leaves a member out, is refused
# before anything is compared: every later rule assumes the shape holds.


def _requirement_ok(node: Any) -> bool:
    return (
        isinstance(node, dict)
        and evm_network(node.get("network")) is not None
        and isinstance(node.get("asset"), str)
        and ADDRESS.fullmatch(node["asset"]) is not None
        and isinstance(node.get("payTo"), str)
        and ADDRESS.fullmatch(node["payTo"]) is not None
        and "amount" in node
    )


def _authorization_ok(node: Any) -> bool:
    return (
        isinstance(node, dict)
        and all(
            isinstance(node.get(k), str) and ADDRESS.fullmatch(node[k]) is not None
            for k in ("from", "to")
        )
        and isinstance(node.get("nonce"), str)
        and HEX32.fullmatch(node["nonce"]) is not None
        and "value" in node
    )


def _settlement_ok(node: Any) -> bool:
    if not isinstance(node, dict) or not _in(node.get("status"), SETTLEMENT_STATES):
        return False
    if node["status"] == "settled":
        return isinstance(node.get("transaction"), str) and HEX32.fullmatch(
            node["transaction"]
        ) is not None
    return "transaction" not in node


def _fee_ok(fee: Any) -> bool:
    if fee is None:
        return True
    if not isinstance(fee, dict):
        return False
    quote = fee.get("quote", False)
    quote_ok = quote is None or (
        isinstance(quote, dict)
        and _instant(quote.get("fetched_at")) is not None
        and _requirement_ok(quote.get("requirement"))
    )
    return (
        quote_ok
        and _requirement_ok(fee.get("requirement"))
        and _authorization_ok(fee.get("authorization"))
        and _settlement_ok(fee.get("settlement"))
    )


def _attempt_ok(a: Any) -> bool:
    return (
        isinstance(a, dict)
        and _instant(a.get("verify_requested_at")) is not None
        and _in(a.get("access"), ACCESS)
        and _settlement_ok(a.get("merchant_settlement"))
        and "fee" in a
        and _fee_ok(a["fee"])
    )


def _malformed(r: Any) -> bool:
    if not isinstance(r, dict) or r.get("schema") != SCHEMA:
        return True
    if not (
        _requirement_ok(_get(r, "merchant.requirement"))
        and _authorization_ok(_get(r, "merchant.authorization"))
    ):
        return True
    attempts = r.get("attempts")
    if not isinstance(attempts, list) or not attempts:
        return True
    if not all(_attempt_ok(a) for a in attempts):
        return True
    times = [_instant(a["verify_requested_at"]) for a in attempts]
    return any(b is None or a is None or b <= a for a, b in zip(times, times[1:], strict=False))


def _outcome_unknown(r: Any) -> bool:
    return any(not _in(a.get("outcome"), OUTCOMES) for a in _attempts(r))


def _amounts(r: Any) -> list[object]:
    values: list[object] = [
        _get(r, "merchant.requirement.amount"),
        _get(r, "merchant.authorization.value"),
    ]
    for a in _attempts(r):
        if isinstance(a.get("fee"), dict):
            values += [
                _get(a, "fee.requirement.amount"),
                _get(a, "fee.authorization.value"),
            ]
            if isinstance(_get(a, "fee.quote"), dict):
                values.append(_get(a, "fee.quote.requirement.amount"))
    return values


def _amount_not_base_units(r: Any) -> bool:
    return not all(
        isinstance(value, str) and BASE_UNITS.fullmatch(value) and int(value) <= UINT256_MAX
        for value in _amounts(r)
    )


def _units(value: object) -> object:
    """A comparison key: a string of ASCII digits by the integer it names, written without
    leading zeros (no conversion, so no length is refused here); any other value as it is."""
    if isinstance(value, str) and value and all("0" <= c <= "9" for c in value):
        return ("units", value.lstrip("0") or "0")
    return value


# Per-attempt predicates.


def _fee(a: dict[str, Any]) -> dict[str, Any] | None:
    fee = a.get("fee")
    return fee if isinstance(fee, dict) else None


def _fee_status(a: dict[str, Any]) -> object:
    return _get(a, "fee.settlement.status")


def _proceeded(a: dict[str, Any]) -> bool:
    """The facilitator went past its fee check: it asked for a verdict, settled or granted."""
    fee_attempted = _fee(a) is not None and _fee_status(a) != "not_attempted"
    return a.get("outcome") != "not_run" or fee_attempted or a.get("access") == "granted"


def _quoted(a: dict[str, Any]) -> dict[str, Any] | None:
    """The fee leg of an attempt that relied on it and has a quote, else None."""
    fee = _fee(a)
    if fee is None or not _proceeded(a) or not isinstance(fee.get("quote"), dict):
        return None
    return fee


def _quote_differs(field: str, normalise: Callable[[object], object]) -> Callable[[Any], bool]:
    def fires(r: Any) -> bool:
        for a in _attempts(r):
            fee = _quoted(a)
            if fee is None:
                continue
            asked = normalise(_get(fee, f"requirement.{field}"))
            quoted = normalise(_get(fee, f"quote.requirement.{field}"))
            if asked != quoted:
                return True
        return False

    return fires


def _without_quote(r: Any) -> bool:
    return any(
        _fee(a) is not None and _get(a, "fee.quote") is None and _proceeded(a)
        for a in _attempts(r)
    )


def _quote_not_fresh(r: Any) -> bool:
    """A quote serves the verification it was fetched for: at or after that request, and not
    after the next verification's request, which it can no longer have served."""
    attempts = _attempts(r)
    for i, a in enumerate(attempts):
        fee = _quoted(a)
        if fee is None:
            continue
        fetched = _instant(_get(fee, "quote.fetched_at"))
        requested = _instant(a.get("verify_requested_at"))
        if fetched is None or requested is None:
            continue
        if fetched < requested:
            return True
        if i + 1 < len(attempts):
            following = _instant(attempts[i + 1].get("verify_requested_at"))
            if following is not None and fetched > following:
                return True
    return False


def _authorization_not_requirement(r: Any) -> bool:
    for a in _attempts(r):
        fee = _fee(a)
        if fee is None or not _proceeded(a):
            continue
        if _lower(_get(fee, "authorization.to")) != _lower(_get(fee, "requirement.payTo")):
            return True
        if _units(_get(fee, "authorization.value")) != _units(_get(fee, "requirement.amount")):
            return True
    return False


def _payer_not_merchant(r: Any) -> bool:
    """The fee authorization is signed by someone other than the merchant payer.

    Source line 3497: "The payer signs the merchant authorization and, when quoted, a separate
    verification-fee authorization." Both ``from`` fields have passed the ASCII address shape
    before any rule runs, so letter case is the only spelling they can differ by.
    """
    payer = _lower(_get(r, "merchant.authorization.from"))
    return any(
        (fee := _fee(a)) is not None
        and _proceeded(a)
        and _lower(_get(fee, "authorization.from")) != payer
        for a in _attempts(r)
    )


def _authorization_key(network: object, asset: object, payer: object, nonce: object) -> Key:
    return (evm_network(network), _lower(asset), _lower(payer), _lower(nonce))


def _merchant_key(r: Any) -> Key:
    return _authorization_key(
        _get(r, "merchant.requirement.network"),
        _get(r, "merchant.requirement.asset"),
        _get(r, "merchant.authorization.from"),
        _get(r, "merchant.authorization.nonce"),
    )


def _fee_key(fee: dict[str, Any]) -> Key:
    return _authorization_key(
        _get(fee, "requirement.network"),
        _get(fee, "requirement.asset"),
        _get(fee, "authorization.from"),
        _get(fee, "authorization.nonce"),
    )


def _is_merchant_authorization(r: Any) -> bool:
    merchant = _merchant_key(r)
    return any(
        (fee := _fee(a)) is not None and _proceeded(a) and _fee_key(fee) == merchant
        for a in _attempts(r)
    )


def _reused(r: Any) -> bool:
    keys: set[Key] = set()
    transactions: set[object] = set()
    for a in _attempts(r):
        fee = _fee(a)
        if fee is None or _fee_status(a) != "settled":
            continue
        key = _fee_key(fee)
        transaction = _lower(_get(fee, "settlement.transaction"))
        if key in keys or transaction in transactions:
            return True
        keys.add(key)
        transactions.add(transaction)
    return False


def _any(test: Callable[[dict[str, Any]], bool]) -> Callable[[Any], bool]:
    return lambda r: any(test(a) for a in _attempts(r))


CHECKS: tuple[tuple[str, Callable[[Any], bool]], ...] = (
    (MALFORMED, _malformed),
    ("outcome_unknown", _outcome_unknown),
    ("amount_not_base_units", _amount_not_base_units),
    ("fee_without_quote", _without_quote),
    ("fee_quote_not_fresh", _quote_not_fresh),
    ("fee_network_not_quoted", _quote_differs("network", evm_network)),
    ("fee_asset_not_quoted", _quote_differs("asset", _lower)),
    ("fee_payee_not_quoted", _quote_differs("payTo", _lower)),
    ("fee_amount_not_quoted", _quote_differs("amount", _units)),
    ("fee_authorization_not_requirement", _authorization_not_requirement),
    ("fee_payer_not_merchant_payer", _payer_not_merchant),
    ("fee_authorization_is_merchant_authorization", _is_merchant_authorization),
    ("fee_authorization_reused", _reused),
    ("fee_settled_without_terminal_outcome", _any(
        lambda a: _fee(a) is not None and _fee_status(a) != "not_attempted"
        and not _in(a.get("outcome"), TERMINAL))),
    ("terminal_outcome_fee_not_attempted", _any(
        lambda a: _fee(a) is not None and _fee_status(a) == "not_attempted"
        and _in(a.get("outcome"), TERMINAL))),
    ("merchant_settled_without_approval", _any(
        lambda a: _get(a, "merchant_settlement.status") != "not_attempted"
        and a.get("outcome") != "approved")),
    ("access_granted_without_approval", _any(
        lambda a: a.get("access") == "granted" and a.get("outcome") != "approved")),
    ("access_granted_fee_unsettled", _any(
        lambda a: a.get("access") == "granted" and _fee(a) is not None
        and _fee_status(a) != "settled")),
    ("access_granted_merchant_unsettled", _any(
        lambda a: a.get("access") == "granted"
        and _get(a, "merchant_settlement.status") != "settled")),
)  # fmt: skip

RULES = tuple(code for code, _ in CHECKS)


def decide(record: Any, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The first rule that fires, in table order, else accepted."""
    for code, fires in CHECKS:
        if code not in skip and fires(record):
            return {"decision": REJECTED, "reason": code}
    return {"decision": ACCEPTED, "reason": ACCEPT_CODE}


def exit_code(answer: dict[str, Any]) -> int:
    """0 when accepted, 1 otherwise."""
    return 0 if answer.get("decision") == ACCEPTED else 1


#: The most arrays and objects a case file may hold open at once. Past it the record is
#: malformed on the strict read and ``None`` on the mutant's lenient read. CPython's ``json``
#: reads about a thousand levels on 3.11 and ten thousand on 3.12 and 3.13, and Go's
#: ``encoding/json`` ten thousand, so without a bound of the reader's own a record nested 2000
#: deep would parse on one host and not on another. Every supported interpreter reads 512
#: levels with room to spare, so up to it every host and both readers read the same record.
#: The Go reader applies the same count (``vfMaxDepth`` in corpusreaders/verificationfee.go).
MAX_DEPTH = 512


def _deepest(text: str) -> int:
    """The most arrays and objects open at once in ``text``, read without parsing it, so the
    count never depends on the interpreter's stack. Brackets inside a string do not count; an
    unterminated string or an unbalanced bracket is left for the parser to refuse."""
    depth = deepest = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif char in "]}":
            depth -= 1
    return deepest


def _strict(data: bytes) -> Any:
    """The record the strict parser reads from the bytes, refusing nesting past
    :data:`MAX_DEPTH` before the parser runs, so no host's stack decides the answer."""
    if _deepest(data.decode("utf-8", "replace")) > MAX_DEPTH:
        raise strictjson.NotStrictJson(f"more than {MAX_DEPTH} arrays and objects open", "", 0)
    return strictjson.loads(data)


def _lenient(data: bytes) -> Any:
    """What a lenient reader makes of the bytes, for the mutant that switches the malformed
    rule off: invalid UTF-8 replaced, the last of a repeated member kept, ``NaN`` and an
    overflowing number admitted, and ``None`` where even that reader cannot read them: syntax,
    an integer past the interpreter's digit limit, or nesting past :data:`MAX_DEPTH`.

    The nesting bound is fixed here, not left to the interpreter. CPython's own ``json`` reads
    about a thousand levels on 3.11 and ten thousand on 3.12 and 3.13, so a lenient read that
    left the bound to the interpreter would give a mutant one answer on one host and another
    elsewhere (a record nested 2000 deep). Only the mutant paths call it."""
    text = data.decode("utf-8", "replace")
    if _deepest(text) > MAX_DEPTH:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        # RecursionError: a caller already deep in its own stack on an interpreter that counts
        # frames (3.11); the same None as nesting past the bound.
        return None


def verify(case_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """Judge one case file. Bytes outside the strict profile are a malformed record.

    With the malformed rule switched off (a mutant), the bytes are read the way Python's
    lenient parser reads them, so the mutant judges what it reads and never stops on them.
    """
    data = case_path.read_bytes()
    try:
        record = _strict(data)
    except strictjson.NotStrictJson:
        if MALFORMED not in skip:
            return {"decision": REJECTED, "reason": MALFORMED}
        record = _lenient(data)
    return decide(record, skip)


def _fixture_error(directory: Path, entry: dict[str, Any]) -> str | None:
    files = entry["files"]
    actual = {path.name for path in directory.iterdir() if path.is_file()}
    if actual != set(files):
        return "file set changed"
    if any(_sha((directory / name).read_bytes()) != digest for name, digest in files.items()):
        return "fixture digest mismatch"
    return None


def _expected_error(entry: dict[str, Any]) -> str | None:
    expected = entry.get("expected")
    if not isinstance(expected, dict) or set(expected) != {"decision", "reason"}:
        return f"{entry['id']}: expected must carry exactly decision and reason"
    if expected == {"decision": ACCEPTED, "reason": ACCEPT_CODE}:
        return None
    if expected["decision"] == REJECTED and expected["reason"] in RULES:
        return None
    stated = f"{expected['decision']}/{expected['reason']}"
    return f"{entry['id']}: {stated} is not a rule this reader applies"


def _validated_entries(root: Path) -> tuple[list[dict[str, Any]], str | None]:
    manifest = strictjson.loads((root / "MANIFEST.json").read_bytes())
    entries = manifest["vectors"]
    if _sha(_json(entries)) != manifest["corpusDigest"]:
        return [], "manifest digest mismatch"
    if manifest.get("suite") != SUITE:
        return [], "unexpected suite"
    ids = {entry["id"] for entry in entries}
    if not entries or len(ids) != len(entries):
        return [], "empty or duplicate vector identifiers"
    if any(entry.get("path") != f"cases/{entry['id']}" for entry in entries):
        return [], "case path does not match identifier"
    actual_dirs = {p.name for p in (root / "cases").iterdir() if p.is_dir()}
    if actual_dirs != ids:
        return [], "case directories do not match manifest"
    by_id = {entry["id"]: entry for entry in entries}
    for entry in entries:
        error = _expected_error(entry)
        if error:
            return [], error
        if entry["expected"]["decision"] == ACCEPTED:
            continue
        twin = by_id.get(entry.get("twin", ""))
        if twin is None or twin["expected"]["decision"] != ACCEPTED:
            return [], f"{entry['id']}: a rejected member must name an accepted twin"
    return entries, None


def _external_answer(command: list[str], case_path: Path) -> tuple[bool, dict[str, str] | str]:
    try:
        result = subprocess.run(
            [*command, str(case_path), "--json"],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"verifier did not run: {exc}"
    try:
        answer = strictjson.loads(result.stdout)
        observed = {"decision": answer["decision"], "reason": answer["reason"]}
    except (ValueError, KeyError, TypeError):
        return True, f"verifier returned no decision and reason (exit {result.returncode})"
    if exit_code(observed) != result.returncode:
        return True, f"exit {result.returncode} disagrees with the decision {observed}"
    return True, observed


def check(
    verifier: str | list[str] | None = None,
    root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every case through the named verifier or the reference reader.

    Returns the number of cases answered and every disagreement.
    """
    try:
        entries, manifest_error = _validated_entries(root)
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
        observed: dict[str, str] | str
        if command is None:
            ran, observed = True, verify(directory / "case.json", skip)
        else:
            ran, observed = _external_answer(command, directory / "case.json")
        answered += int(ran)
        if isinstance(observed, str):
            errors.append(f"{name}: {observed}")
        elif observed != entry["expected"]:
            errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return answered, errors


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    directory = Path(root)
    answered, errors = check(verifier, directory)
    try:
        manifest = strictjson.loads((directory / "MANIFEST.json").read_bytes())
        total = len(manifest["vectors"])
    except (OSError, ValueError, KeyError, TypeError):
        manifest, total = {}, 0
    for error in errors:
        print(error)
    rail = "reference reader" if verifier is None else shlex.join(verifier)
    print(f"{SUITE}: {rail} answered {answered} of {total} cases, {len(errors)} disagreements")
    if not answered or not total:
        print("no report written: no case was answered")
        return 2
    report = {
        "suite": SUITE,
        "rail": "own-reader" if verifier is None else "external",
        "verifier": {"command": verifier, "vectorsExecuted": answered, "note": rail_note},
        "corpusDigest": manifest["corpusDigest"],
        "totals": {
            "vectors": total,
            "conform": total - len(errors),
            "fail": len(errors),
            "suiteRefusals": 0,
        },
        "failures": errors,
    }
    Path(report_path).write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return 1 if errors or answered != total else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("case", nargs="?", help="judge one case.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    args = parser.parse_args(argv)
    if args.case:
        answer = verify(Path(args.case))
        if args.json:
            print(json.dumps(answer, sort_keys=True))
        else:
            print(f"{answer['decision']} {answer['reason']}")
        return exit_code(answer)
    answered, errors = check(args.verifier)
    for error in errors:
        print(error)
    total = len(strictjson.loads((ROOT / "MANIFEST.json").read_bytes())["vectors"])
    print(f"answered {answered} of {total} cases")
    return 1 if errors or answered != total else 0


if __name__ == "__main__":
    raise SystemExit(main())
