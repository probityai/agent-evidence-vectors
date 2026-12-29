#!/usr/bin/env python3
"""Does the committed corpus behave as MANIFEST.json claims, and is every rule
in the reference reader load-bearing?

    uv run --extra generators python vectors-agent-audit-record/check_vectors.py

Three checks, each able to fail on its own.

1. The corpus judge: the packaged reader (agent_evidence_vectors.auditrecord,
   the one ``uvx agent-evidence-vectors --corpus vectors-agent-audit-record``
   runs) reaches every member's declared verdict and first refusal, and the
   counts, parents and corpus digest hold.
2. A second signature path: every member the manifest says must not be refused
   carries a signature that verifies under the ``cryptography`` library over
   the RFC 8785 bytes this directory's own canonicalizer derives, and T2 does
   not. The reader borrows the rail's Ed25519, so without this check one
   Ed25519 implementation would be grading itself.
3. The mutation sweep: disabling any one rule of the reader must turn at least
   one reject member into a non-refusal, must never turn an accept member into
   a refusal, and must never move an indeterminate member to a verdict none of
   its readings lists. A rule whose removal changes no verdict measures nothing.

4. The dating sweep: disabling any one rule of the dating check of Section
   4.7.1 must move at least one retained member (R1 to R9) off its declared
   dating result, and must never move its record verdict.

7. The binding sweep: a delegation-root element that is a key set records the
   key the chain verifier held and names no party, so every member carrying one
   declares the binding not established, and the scoring refuses an answer that
   reports it established (R13, R25). Its algorithm is the curve the key's JWK
   names, and a set naming no single curve is unreadable (R26 to R28).

6. The aggregation check: FR14 lists the two values of one input a decision
   depended on. The reference aggregation must reproduce FR14's entry, and the
   revision 00 aggregation must instead write FR15's, which the reader refuses.

5. The section sweep: each weakened reading of Sections 5.4 and 5.5 below (a
   closed set cut to the one value Appendix B's accept rows carry, an optional
   member made required, a sub-check dropped) must fail the corpus on exactly
   the members that test that sentence. The rule sweep in 3 turns off a whole
   rule; this one turns off one sentence of a rule, which the rule sweep cannot
   see.

8. The dating reading sweep: the same for the anchor rules of Section 4.7.2.
   Each weakened reading must move the dating result of exactly the members that
   test it (R29, R30).

Every member is judged under the text it is labelled with: a member carrying
draftRevision under the published text, one carrying proposed under the text
proposed for revision 05 (``auditrecord.text_of``). The reader implements both,
so every sweep scores every member, and a weakening of one text's rule is caught
by that text's members.

An indeterminate member (N2, PS1b) is scored on its readings: any verdict it lists
conforms, and it carries no expected.verdict. scripts/indeterminate-readers-test.py
deletes each listed reading in turn and requires the judge to refuse the result.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import datetime
import json
import os
import sys
from collections.abc import Callable, Iterator
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "packaging"))

import run_vectors  # noqa: E402,F401  (the reader resolves the rail's Ed25519 through it)
from agent_evidence_vectors import auditrecord, strictjson  # noqa: E402
from canonical import canonical_bytes  # noqa: E402


def _manifest() -> dict[str, object]:
    with open(os.path.join(HERE, "MANIFEST.json"), encoding="utf-8") as fh:
        loaded: dict[str, object] = strictjson.load(fh)
    return loaded


def _raw(entry: dict[str, object]) -> bytes:
    with open(os.path.join(HERE, str(entry["file"])), "rb") as fh:
        return fh.read()


def _retained(entry: dict[str, object]) -> bool:
    expected = entry.get("expected")
    return isinstance(expected, dict) and "dating" in expected


def _set(entry: dict[str, object]) -> bool:
    expected = entry.get("expected")
    return isinstance(expected, dict) and "set" in expected


def _envelopes(entry: dict[str, object]) -> list[bytes]:
    """Every envelope a member carries: a set member's records, else the one."""
    if _set(entry):
        try:
            return auditrecord.set_records(_raw(entry))
        except (auditrecord.Malformed, ValueError, KeyError, TypeError):
            return []
    return [_envelope_bytes(entry)]


def _envelope_bytes(entry: dict[str, object]) -> bytes:
    """The envelope a member carries: the whole file, or a retained member's
    envelope beside its retention entry."""
    raw = _raw(entry)
    if _retained(entry):
        return json.dumps(strictjson.loads(raw)["envelope"]).encode()
    return raw


def _verify(
    entry: dict[str, object],
    policy: auditrecord.Policy,
    disabled: str | None = None,
) -> auditrecord.Report:
    if _retained(entry):
        with open(os.path.join(HERE, "MANIFEST.json"), encoding="utf-8") as fh:
            heads = auditrecord.tree_heads(strictjson.load(fh))
        return auditrecord.verify_retained(_raw(entry), policy, heads, disabled=disabled)[0]
    return auditrecord.verify(_envelope_bytes(entry), policy, disabled=disabled)


def _second_signature_path(manifest: dict[str, object]) -> list[str]:
    keys = manifest["keys"]
    assert isinstance(keys, dict)
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys["observer"]["publicKey"]))
    out: list[str] = []
    entries = manifest["vectors"]
    assert isinstance(entries, list)
    for entry in entries:
        must_hold = entry["kind"] != "reject" or entry["draftId"] == "T2"
        if not must_hold:
            continue
        holds = True
        for raw_envelope in _envelopes(entry):
            envelope = strictjson.loads(raw_envelope)
            payload = base64.b64decode(envelope["payload"])
            canonical = canonical_bytes(strictjson.loads(payload))
            message = auditrecord.pae(auditrecord.PAYLOAD_TYPE, canonical)
            sig = base64.b64decode(envelope["signatures"][0]["sig"])
            try:
                public.verify(sig, message)
            except InvalidSignature:
                holds = False
        if entry["draftId"] == "T2" and holds:
            out.append("T2: the signature verifies over the RFC 8785 bytes, so T2 tests nothing")
        elif entry["draftId"] != "T2" and not holds:
            out.append(f"{entry['draftId']}: the signature does not verify under a second library")
    return out


def _mutation_sweep(manifest: dict[str, object]) -> tuple[list[str], list[str]]:
    """Findings, and notes for rules another rule backs up.

    A rule is load-bearing when disabling it changes what at least one reject
    member is refused FOR. Where the verdict still holds because a later rule
    refuses the same member, that is printed: the Appendix B row does not isolate
    the rule, which is a property of the draft's corpus and worth knowing.
    """
    entries = manifest["vectors"]
    assert isinstance(entries, list)
    bodies = [
        (entry, raw, auditrecord.policy_for(manifest, entry))
        for entry in entries
        for raw in _envelopes(entry)
    ]
    bodies_full = [
        (entry, raw, policy, auditrecord.verify(raw, policy)) for entry, raw, policy in bodies
    ]
    findings: list[str] = []
    notes: list[str] = []
    swept = [n for n in auditrecord.rule_names() if n not in auditrecord.UNREACHED_BY_CORPUS]
    for name in ["signature", *swept]:
        moved, flipped = [], []
        for entry, raw, policy, full in bodies_full:
            report = auditrecord.verify(raw, policy, disabled=name)
            if entry["kind"] == "accept" and report.verdict != "valid":
                findings.append(f"disabling {name} refuses accept member {entry['draftId']}")
            open_member = entry["kind"] == "indeterminate"
            if open_member and report.verdict not in auditrecord.conforming_verdicts(entry):
                findings.append(
                    f"disabling {name} moves indeterminate member {entry['draftId']} to "
                    f"{report.verdict!r}, which none of its readings lists"
                )
            if entry["kind"] != "reject":
                continue
            if report.verdict == "valid":
                flipped.append(entry["draftId"])
            elif report.codes != full.codes:
                moved.append(f"{entry['draftId']} -> {report.codes[0]}")
        if not moved and not flipped:
            findings.append(f"rule {name} is inert: disabling it changes no reject member")
        elif not flipped:
            notes.append(f"rule {name}: a later check still refuses {', '.join(moved)}")
    return findings, notes


Rule = Callable[[Any], None]


@dataclasses.dataclass(frozen=True)
class _Freshness:
    """The freshness sentences of Section 5.4 as a reader might take them."""

    #: "reference" is the text's reference time (decision.evaluatedAt when carried,
    #: under the proposed text only, and decision.reportedAt otherwise);
    #: "reportedAt" ignores evaluatedAt; "issuedAt" is the seal time.
    reference: str = "reference"
    #: Whether an age equal to maxAge is stale; None takes the text's own boundary
    #: (auditrecord.STALE_AT_MAX_AGE).
    stale_at_bound: bool | None = None
    skew: datetime.timedelta | None = auditrecord.SKEW_TOLERANCE
    #: The skew of a lastResult measured to the reference time, or to reportedAt.
    skew_to_reported: bool = False
    #: How far evaluatedAt may follow reportedAt, which is not at all; None accepts it
    #: however late, and a negative value refuses one equal to reportedAt.
    evaluated_skew: datetime.timedelta | None = datetime.timedelta(0)
    never_held_unavailable: bool = True
    refuse_negative: bool = True
    refuse_extra: bool = True
    refuse_repeat: bool = True

    def shape(self, entry: dict[str, Any], seen: set[str], predicate_type: str) -> None:
        extra = set(entry) - auditrecord.ENTRY_MEMBERS - auditrecord.ENTRY_OPTIONAL
        if self.refuse_extra and extra:
            raise auditrecord.Malformed("evaluation-entry-malformed")
        if entry["input"] not in auditrecord.evaluation_inputs(predicate_type):
            raise auditrecord.Malformed("value-outside-vocabulary")
        if self.refuse_negative and entry["maxAge"] < 0:
            raise auditrecord.Malformed("evaluation-entry-malformed")
        if self.refuse_repeat and entry["input"] in seen:
            raise auditrecord.Malformed("evaluation-input-repeated")
        seen.add(entry["input"])

    def unavailable(
        self,
        entry: dict[str, Any],
        moment: datetime.datetime,
        skew_from: datetime.datetime,
        text: str,
    ) -> bool:
        if entry["lastResult"] == auditrecord.NEVER_HELD:
            return self.never_held_unavailable
        produced = auditrecord._instant(entry["lastResult"])
        if self.skew is not None and produced - skew_from > self.skew:
            raise auditrecord.Malformed("evaluation-result-after-decision")
        age = (moment - produced).total_seconds()
        at_bound = self.stale_at_bound
        if at_bound is None:
            at_bound = auditrecord.STALE_AT_MAX_AGE[text]
        return age > entry["maxAge"] or (at_bound and age == entry["maxAge"])

    def reference_time(self, pred: dict[str, Any], text: str) -> datetime.datetime:
        decision = pred["decision"]
        reported_at = auditrecord._instant(decision["reportedAt"])
        if self.reference == "issuedAt":
            return auditrecord._instant(pred["issuedAt"])
        if text != auditrecord.TEXT_PROPOSED_05 or "evaluatedAt" not in decision:
            return reported_at
        evaluated_at = auditrecord._instant(decision["evaluatedAt"])
        if self.evaluated_skew is not None and evaluated_at - reported_at > self.evaluated_skew:
            raise auditrecord.Malformed("evaluation-result-after-decision")
        return reported_at if self.reference == "reportedAt" else evaluated_at

    def derive(self, pred: dict[str, Any], predicate_type: str, text: str) -> list[str]:
        moment = self.reference_time(pred, text)
        skew_from = (
            auditrecord._instant(pred["decision"]["reportedAt"])
            if self.skew_to_reported
            else moment
        )
        seen: set[str] = set()
        out: list[str] = []
        for entry in pred["evaluation"]["inputs"]:
            self.shape(entry, seen, predicate_type)
            if self.unavailable(entry, moment, skew_from, text):
                out.append(entry["input"])
        return out


def _evaluation_reading(
    *,
    refuse_empty: bool = True,
    refuse_repeat: bool = True,
    wrap_string: bool = False,
    evaluated_by_truth: bool = False,
    evaluated_by_entries: bool = True,
    match_entries: bool = True,
    closed: bool = True,
    derive: Callable[[dict[str, Any], str, str], list[str]] | None = None,
) -> Rule:
    """Section 5.4 as a reader might take it, one sentence at a time."""

    def rule(state: Any) -> None:
        evaluation = state.predicate["evaluation"]
        if closed and set(evaluation) - auditrecord.EVALUATION_MEMBERS:
            raise auditrecord.Malformed("evaluation-malformed")
        predicate_type = state.policy.predicate_type
        derived = (derive or auditrecord.derive_unavailable)(
            state.predicate, predicate_type, state.policy.text
        )
        if evaluation["status"] == "evaluated":
            carried = (
                bool(evaluation.get("unavailableInput"))
                if evaluated_by_truth
                else "unavailableInput" in evaluation
            )
            if carried or (evaluated_by_entries and derived):
                raise auditrecord.Malformed("evaluation-inconsistent")
            return
        inputs = evaluation.get("unavailableInput")
        if wrap_string and isinstance(inputs, str):
            inputs = [inputs]
        allowed = auditrecord.unavailable_inputs(predicate_type)
        _not_evaluated(inputs, derived, allowed, (refuse_empty, refuse_repeat, match_entries))

    return rule


def _not_evaluated(
    inputs: Any, derived: list[str], allowed: frozenset[str], knobs: tuple[bool, bool, bool]
) -> None:
    """The not-evaluated half of Section 5.4 under the readings above."""
    refuse_empty, refuse_repeat, match = knobs
    if not isinstance(inputs, list) or (refuse_empty and not inputs):
        raise auditrecord.Malformed("evaluation-inconsistent")
    for value in inputs:
        if value not in allowed:
            raise auditrecord.Malformed("value-outside-vocabulary")
    if refuse_repeat and len(set(inputs)) != len(inputs):
        raise auditrecord.Malformed("evaluation-inconsistent")
    if match and set(inputs) != set(derived):
        raise auditrecord.Malformed("evaluation-inconsistent")


def _freshness(**knobs: Any) -> contextlib.AbstractContextManager[None]:
    return _swapped_rule("evaluation", _evaluation_reading(derive=_Freshness(**knobs).derive))


def _oversight_reading(*, act_required: bool = True, digest_required: bool = False) -> Rule:
    """Section 5.5 as a reader might take it."""

    def rule(state: Any) -> None:
        if "oversight" not in state.predicate:
            return
        oversight = state.predicate["oversight"]
        if act_required and "act" not in oversight:
            raise auditrecord.Malformed("member-missing")
        if digest_required and "recordDigest" not in oversight:
            raise auditrecord.Malformed("oversight-malformed")
        if set(oversight) - auditrecord.OVERSIGHT_MEMBERS:
            raise auditrecord.Malformed("oversight-malformed")

    return rule


@contextlib.contextmanager
def _coverage_reading(*, clause: str, refuse_contradiction: bool | str) -> Iterator[None]:
    """Section 5.7 as a reader might take it: the tier's coverage clause as
    revision 00 or 01 states it, and the refusal of a gap inside pathScope
    beside scopeComplete of true kept, dropped, or applied only at one tier."""

    def coverage(state: Any) -> None:
        pred = state.predicate
        if refuse_contradiction is False:
            return
        if isinstance(refuse_contradiction, str) and pred["tier"] != refuse_contradiction:
            return
        if pred["observation"]["coverage"]["scopeComplete"] is True and (
            auditrecord.gaps_inside_scope(pred)
        ):
            raise auditrecord.Malformed("coverage-inconsistent")

    def clause_fails(pred: dict[str, Any]) -> bool:
        complete = pred["observation"]["coverage"]["scopeComplete"] is True
        if clause == "00":
            return not complete and auditrecord.gaps_inside_scope(pred)
        return not complete

    original = auditrecord.coverage_clause_fails
    auditrecord.coverage_clause_fails = clause_fails
    try:
        with _swapped_rule("coverage", coverage):
            yield
    finally:
        auditrecord.coverage_clause_fails = original


def _aggregation_check(manifest: dict[str, object]) -> list[str]:
    """Section 5.4 of revision 01 on the producer's side. FR14 lists two values
    of one input; the reference aggregation must reproduce its entry, and the
    revision 00 aggregation (the oldest lastResult beside the smallest maxAge,
    from different values) must not, and must write FR15's entry instead, which
    the reader refuses. A verifier holding only a record cannot tell the two
    aggregations apart, so without this check FR14 would test nothing about how
    the entry was made."""
    entries = manifest["vectors"]
    assert isinstance(entries, list)
    by_draft = {str(e["draftId"]): e for e in entries}
    carrying = [e for e in entries if "aggregation" in e]
    if not carrying:
        return ["no member carries an aggregation block, so Section 5.4's pairing is untested"]
    findings = []
    for entry in carrying:
        findings.extend(auditrecord.aggregation_findings(entry, _raw(entry)))

    def independent_minima(values: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "lastResult": min(v["lastResult"] for v in values),
            "maxAge": min(v["maxAge"] for v in values),
        }

    original = auditrecord.aggregate_values
    auditrecord.aggregate_values = independent_minima
    try:
        for entry in carrying:
            if not auditrecord.aggregation_findings(entry, _raw(entry)):
                findings.append(
                    f"{entry['draftId']}: the revision 00 aggregation reproduces its entry, "
                    "so the member does not distinguish the two rules"
                )
        fr15 = by_draft.get("FR15")
        if fr15 is None:
            findings.append("FR15, the record the revision 00 aggregation writes, is missing")
        else:
            moved = dict(fr15, aggregation=by_draft["FR14"]["aggregation"])
            if auditrecord.aggregation_findings(moved, _raw(fr15)):
                findings.append("FR15 does not carry the entry the revision 00 aggregation writes")
    finally:
        auditrecord.aggregate_values = original
    return findings


@contextlib.contextmanager
def _without_check(name: str) -> Iterator[None]:
    """The consumption rule with one of its sentences dropped."""
    original = auditrecord.CONSUMPTION_CHECKS
    auditrecord.CONSUMPTION_CHECKS = original - {name}
    try:
        yield
    finally:
        auditrecord.CONSUMPTION_CHECKS = original


@contextlib.contextmanager
def _without_chain_join() -> Iterator[None]:
    """The set checks over one limitDigest each, a replacement no longer joining
    the limit documents it links into one ledger."""
    auditrecord.SET_GROUPING["chain"] = False
    try:
        yield
    finally:
        auditrecord.SET_GROUPING["chain"] = True


@contextlib.contextmanager
def _group_every_record() -> Iterator[None]:
    """The set checks over one ledger of every record, whatever its limitDigest
    and whether or not a supersedes links it."""
    auditrecord.SET_GROUPING["all"] = True
    try:
        yield
    finally:
        auditrecord.SET_GROUPING["all"] = False


@contextlib.contextmanager
def _retry_by_request_digest() -> Iterator[None]:
    """A retry identified by the request digest rather than the operation key."""

    def held_for(consumption: dict[str, Any], decision: dict[str, Any]) -> Any:
        for held in consumption["held"]:
            if held["requestDigest"] == decision["requestDigest"]:
                return held
        return None

    original = auditrecord.held_for
    auditrecord.held_for = held_for
    try:
        yield
    finally:
        auditrecord.held_for = original


def _stale_by_digest(group: list[dict[str, Any]]) -> bool:
    """The stale-state check keyed on the request digest, as a reader that
    identifies an operation by its content would write it."""
    for later in group:
        for earlier in group:
            if later is earlier or auditrecord._revision(later) >= auditrecord._revision(earlier):
                continue
            if later["decision"]["reported"] not in auditrecord.PERMITS:
                continue
            seen = {h["requestDigest"] for h in auditrecord.consumption_of(later)["held"]}  # type: ignore[index]
            seen.add(later["decision"]["requestDigest"])
            if any(
                h["requestDigest"] not in seen
                for h in auditrecord.consumption_of(earlier)["held"]  # type: ignore[index]
            ):
                return True
    return False


@contextlib.contextmanager
def _set_checks(drop: str | None = None, by_request_digest: bool = False) -> Iterator[None]:
    """The set checks with one dropped (or all of them), or the stale-revision
    check keyed on the request digest."""
    original = list(auditrecord.SET_RULES)
    stale_by_digest = auditrecord.text_free(_stale_by_digest)
    kept: list[tuple[str, str, auditrecord.SetCheck]] = []
    for name, code, check in original:
        if name == drop or (drop is None and not by_request_digest):
            continue
        if by_request_digest and name == "stale-revision":
            check = stale_by_digest
        kept.append((name, code, check))
    auditrecord.SET_RULES[:] = kept
    claim = auditrecord.CLAIM_READING["check"]
    if drop is None and not by_request_digest:
        auditrecord.CLAIM_READING["check"] = False
    try:
        yield
    finally:
        auditrecord.SET_RULES[:] = original
        auditrecord.CLAIM_READING["check"] = claim


@contextlib.contextmanager
def _reading(table: dict[str, Any], name: str, value: Any) -> Iterator[None]:
    """One knob of a reading (CLAIM_READING, ASSET_MATCH, SETTLED_READING, or a text's
    entry of STALE_AT_MAX_AGE or DEADLINE_INCLUSIVE) set to value."""
    original = table[name]
    table[name] = value
    try:
        yield
    finally:
        table[name] = original


@contextlib.contextmanager
def _without_sequence_check(name: str) -> Iterator[None]:
    auditrecord.SEQUENCE_SET_CHECKS[name] = False
    try:
        yield
    finally:
        auditrecord.SEQUENCE_SET_CHECKS[name] = True


def _sequence_reading(*, refuse_extra: bool = True, positive: bool = True) -> Rule:
    """The sequence rule as a reader might take it: tolerating other members, or
    any integer seq."""

    def rule(state: Any) -> None:
        sequence = state.predicate.get("sequence")
        if sequence is None:
            return
        if refuse_extra and set(sequence) != auditrecord.SEQUENCE_MEMBERS:
            raise auditrecord.Malformed("sequence-malformed")
        seq = sequence["seq"]
        if not isinstance(seq, int) or (positive and seq < 1):
            raise auditrecord.Malformed("sequence-malformed")

    return rule


@contextlib.contextmanager
def _swapped_rule(name: str, replacement: Rule) -> Iterator[None]:
    index = auditrecord.rule_names().index(name)
    original = auditrecord.RULES[index]
    auditrecord.RULES[index] = (name, replacement)
    try:
        yield
    finally:
        auditrecord.RULES[index] = original


@contextlib.contextmanager
def _repeated_name_kept(which: str) -> Iterator[None]:
    """A parser that keeps one occurrence of a repeated member name, the first or
    the last, where Section 4.1.2 refuses the Statement."""

    def keep(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        return dict(pairs if which == "last" else reversed(pairs))

    original = auditrecord._no_duplicates
    auditrecord._no_duplicates = keep
    try:
        yield
    finally:
        auditrecord._no_duplicates = original


def _commitment_at_opening(state: Any) -> None:
    """The commitment rule of a reader that takes a commitment made at the instant
    the interval opens as made before it. Nothing else reads committedAt, so the
    later checks run on the same record dated one microsecond earlier."""
    commitment = auditrecord._commitment(state.predicate)
    opened = auditrecord._instant(state.predicate["effect"]["interval"]["openedAt"])
    if (
        commitment is None
        or not auditrecord._commitment_complete(state.predicate)
        or auditrecord._instant(commitment["committedAt"]) != opened
    ):
        auditrecord._rule_commitment(state)
        return
    before = (opened - datetime.timedelta(microseconds=1)).isoformat()
    predicate = {
        **state.predicate,
        "observation": {
            **state.predicate["observation"],
            "priorCommitment": {**commitment, "committedAt": before},
        },
    }
    auditrecord._rule_commitment(dataclasses.replace(state, predicate=predicate))


@contextlib.contextmanager
def _block_root_unchecked(*, any_height: bool) -> Iterator[None]:
    """An opentimestamps proof validated without holding its commitment to the
    Merkle root at the height it names: against no root, or, with ``any_height``,
    against the root of whichever held block carries it."""

    def moment(
        proof: bytes, envelope_digest: bytes, trust: auditrecord.AnchorTrust
    ) -> tuple[str, int] | None:
        found = []
        for message, kind, payload in auditrecord.ots_attestations(proof, envelope_digest):
            if kind != auditrecord.OTS_BITCOIN:
                continue
            named = auditrecord._Reader(payload).varuint()
            for block in trust:
                if not isinstance(block, auditrecord.BlockHeader):
                    continue
                if (block.merkle_root == message) if any_height else (block.height == named):
                    found.append((block.height, block.timestamp))
        return min(found)[::-1] if found else None

    original = auditrecord._ots_moment
    auditrecord._ots_moment = moment
    try:
        yield
    finally:
        auditrecord._ots_moment = original


@contextlib.contextmanager
def _anchors_by_time() -> Iterator[None]:
    """Two opentimestamps anchors ordered by header time, as any other pair is."""

    def earlier(a: auditrecord._Moment, b: auditrecord._Moment) -> int:
        ta, tb = auditrecord._instant(a.time), auditrecord._instant(b.time)
        return (ta > tb) - (ta < tb)

    original = auditrecord._earlier
    auditrecord._earlier = earlier
    try:
        yield
    finally:
        auditrecord._earlier = original


@contextlib.contextmanager
def _narrowed_inputs(values: frozenset[str]) -> Iterator[None]:
    original = auditrecord.UNAVAILABLE_INPUTS
    auditrecord.UNAVAILABLE_INPUTS = values
    try:
        yield
    finally:
        auditrecord.UNAVAILABLE_INPUTS = original


@contextlib.contextmanager
def _inputs_ignoring_uri() -> Iterator[None]:
    """A reader that extends the v1 set along with the v2 set."""
    originals = (auditrecord.EVALUATION_INPUTS, auditrecord.UNAVAILABLE_INPUTS)
    auditrecord.EVALUATION_INPUTS = originals[0] | auditrecord.V2_INPUTS
    auditrecord.UNAVAILABLE_INPUTS = originals[1] | auditrecord.V2_INPUTS
    try:
        yield
    finally:
        auditrecord.EVALUATION_INPUTS, auditrecord.UNAVAILABLE_INPUTS = originals


@contextlib.contextmanager
def _v2_without_extension() -> Iterator[None]:
    """A reader that accepts the v2 URI and applies the v1 set under it."""
    original = auditrecord.V2_INPUTS
    auditrecord.V2_INPUTS = frozenset()
    try:
        yield
    finally:
        auditrecord.V2_INPUTS = original


@contextlib.contextmanager
def _narrowed_vocabulary(path: str, values: frozenset[str]) -> Iterator[None]:
    original = auditrecord.VOCABULARIES[path]
    auditrecord.VOCABULARIES[path] = values
    try:
        yield
    finally:
        auditrecord.VOCABULARIES[path] = original


#: Each weakened reading, and the members that must catch it and no others.
SECTION_READINGS: list[tuple[str, Callable[[], contextlib.AbstractContextManager[None]], str]] = [
    (
        "unavailableInput known only as standing-source",
        lambda: _narrowed_inputs(frozenset({"standing-source"})),
        "A12,A13,A14,A18,A19,A20",
    ),
    (
        "principal-standing-source accepted under the v1 URI as well as the v2 URI",
        _inputs_ignoring_uri,
        "PS2",
    ),
    (
        "the v2 URI read with the v1 input set",
        _v2_without_extension,
        "PS1,PS1c,PS3,PS4,PS5,PS6",
    ),
    (
        "agent.authentication without api-key",
        lambda: _narrowed_vocabulary(
            "agent.authentication",
            auditrecord.VOCABULARIES["agent.authentication"] - {"api-key"},
        ),
        "A21",
    ),
    (
        "a sequence member carrying an undefined member accepted",
        lambda: _swapped_rule("sequence", _sequence_reading(refuse_extra=False)),
        "SQ2",
    ),
    (
        "a sequence seq of 0 accepted",
        lambda: _swapped_rule("sequence", _sequence_reading(positive=False)),
        "SQ3",
    ),
    (
        "two records at one place in a series accepted",
        lambda: _without_sequence_check("duplicate"),
        "SQ5",
    ),
    (
        "a number missing below the highest held left unnamed",
        lambda: _without_sequence_check("gap"),
        "SQ4",
    ),
    (
        "oversight.act known only as check",
        lambda: _narrowed_vocabulary("oversight.act", frozenset({"check"})),
        "A15,A16,A17",
    ),
    (
        "an empty unavailableInput accepted",
        lambda: _swapped_rule("evaluation", _evaluation_reading(refuse_empty=False)),
        "EV14",
    ),
    (
        "a repeated unavailableInput accepted",
        lambda: _swapped_rule("evaluation", _evaluation_reading(refuse_repeat=False)),
        "EV6",
    ),
    (
        "a bare string read as a one-element unavailableInput",
        lambda: _swapped_rule("evaluation", _evaluation_reading(wrap_string=True)),
        "EV7",
    ),
    (
        "evaluated refusing only a non-empty unavailableInput",
        lambda: _swapped_rule("evaluation", _evaluation_reading(evaluated_by_truth=True)),
        "EV8,EV9,EV10",
    ),
    (
        "an age measured to issuedAt rather than the reference time",
        lambda: _freshness(reference="issuedAt"),
        "FR2,FR9,FR21,FR22,FR23,FR25,FR26,FR30",
    ),
    (
        "the proposed text read with the published boundary: an age equal to maxAge fresh",
        lambda: _reading(auditrecord.STALE_AT_MAX_AGE, auditrecord.TEXT_PROPOSED_05, False),
        "FR24,FR28,PS1c",
    ),
    (
        "the published text read with the proposed boundary: an age equal to maxAge stale",
        lambda: _reading(auditrecord.STALE_AT_MAX_AGE, auditrecord.TEXT_PUBLISHED, True),
        "FR2",
    ),
    (
        "decision.evaluatedAt ignored, every age measured to decision.reportedAt",
        lambda: _freshness(reference="reportedAt"),
        "FR21,FR22,FR23",
    ),
    (
        "a decision.evaluatedAt after decision.reportedAt accepted however late",
        lambda: _freshness(evaluated_skew=None),
        "FR25,FR26,FR30",
    ),
    (
        "the skew tolerance applied between decision.evaluatedAt and decision.reportedAt",
        lambda: _freshness(evaluated_skew=auditrecord.SKEW_TOLERANCE),
        "FR26,FR30",
    ),
    (
        "a decision.evaluatedAt equal to decision.reportedAt refused",
        lambda: _freshness(evaluated_skew=datetime.timedelta(microseconds=-1)),
        "FR29",
    ),
    (
        "a lastResult's skew measured to decision.reportedAt rather than the reference time",
        lambda: _freshness(skew_to_reported=True),
        "FR27",
    ),
    (
        "a lastResult after the reference time accepted however late",
        lambda: _freshness(skew=None),
        "FR9,FR27",
    ),
    (
        "a lastResult after the reference time refused with no skew tolerance",
        lambda: _freshness(skew=datetime.timedelta(0)),
        "FR18",
    ),
    (
        "a lastResult of none read as fresh",
        lambda: _freshness(never_held_unavailable=False),
        "A18,A20,FR4,PS3",
    ),
    (
        "a negative maxAge accepted",
        lambda: _freshness(refuse_negative=False),
        "FR13b",
    ),
    (
        "an entry member the draft does not define accepted",
        lambda: _freshness(refuse_extra=False),
        "FR11",
    ),
    (
        "one input named in two entries accepted",
        lambda: _freshness(refuse_repeat=False),
        "FR10",
    ),
    (
        "unavailableInput not matched against the entries",
        lambda: _swapped_rule("evaluation", _evaluation_reading(match_entries=False)),
        "FR7,FR22",
    ),
    (
        "evaluated not checked against the entries",
        lambda: _swapped_rule("evaluation", _evaluation_reading(evaluated_by_entries=False)),
        "FR8,FR17c,FR15,FR24,FR28",
    ),
    (
        "an evaluation member the draft does not define accepted",
        lambda: _swapped_rule("evaluation", _evaluation_reading(closed=False)),
        "EV12",
    ),
    (
        "unavailableInput without policy-source",
        lambda: _narrowed_inputs(frozenset({"standing-source", "key-source", "consumption-state"})),
        "A18,A20",
    ),
    (
        "revision 00's coverage clause: scopeComplete of true or every gap outside "
        "pathScope, and no refusal of a gap inside pathScope beside scopeComplete of true",
        lambda: _coverage_reading(clause="00", refuse_contradiction=False),
        "TI6,V4,V5",
    ),
    (
        "revision 00's coverage clause alone, the contradiction still refused",
        lambda: _coverage_reading(clause="00", refuse_contradiction=True),
        "TI6",
    ),
    (
        "a gap inside pathScope beside scopeComplete of true refused only when the "
        "record declares authoritative",
        lambda: _coverage_reading(clause="01", refuse_contradiction="authoritative"),
        "V5",
    ),
    (
        "a retry identified by the request digest rather than the operation key",
        _retry_by_request_digest,
        "CS10,CS12",
    ),
    (
        "consumption outside a consumption-state entry accepted",
        lambda: _without_check("misplaced"),
        "CS6",
    ),
    (
        "reserved not held to the sum of the held amounts",
        lambda: _without_check("reserved"),
        "CS3",
    ),
    (
        "two held entries under one operation key accepted",
        lambda: _without_check("distinct-keys"),
        "CS13",
    ),
    (
        "a decision with no operation key accepted beside consumption",
        lambda: _without_check("operation-key"),
        "CS14",
    ),
    (
        "a negative amount accepted",
        lambda: _without_check("counts"),
        "CS5",
    ),
    (
        "stateRevision optional",
        lambda: _without_check("state-revision"),
        "CS9",
    ),
    (
        "one operation key reused for a different request accepted",
        lambda: _without_check("key-reuse"),
        "CS10",
    ),
    (
        "one operation key reused for the same request at another amount accepted",
        lambda: _without_check("retry-amount"),
        "CS56",
    ),
    (
        "a commitment made at the instant the interval opens accepted",
        lambda: _swapped_rule("commitment", _commitment_at_opening),
        "C4",
    ),
    (
        "a supersedes that is not a digest accepted",
        lambda: _without_check("supersedes-digest"),
        "CS24",
    ),
    (
        "a supersedes that names the record's own limitDigest accepted",
        lambda: _without_check("supersedes-self"),
        "CS23",
    ),
    (
        "no check across the records of a set",
        lambda: _set_checks(),
        "CS7,CS8,CS17,CS20,CS21,CS30,CS31,CS32,CS38,CS39,CS49,CS53,CS55",
    ),
    (
        "a record that read an older state and omits a held permit accepted",
        lambda: _set_checks("stale-revision"),
        "CS7,CS17,CS21",
    ),
    (
        "a held permit released with no record of the operation accepted",
        lambda: _set_checks("release-unshown"),
        "CS8,CS20,CS30",
    ),
    (
        "the set checks read per limitDigest, a replacement not joining the limits it links",
        _without_chain_join,
        "CS20,CS21,CS30",
    ),
    (
        "a retry presented as a new operation accepted",
        lambda: _reading(auditrecord.CLAIM_READING, "check", False),
        "CS31,CS32",
    ),
    (
        "a held claim keyed by the limit document, so an unlinked limit drops it",
        lambda: _reading(auditrecord.CLAIM_READING, "ledger", True),
        "CS32",
    ),
    (
        "a held claim read without its principal and agent key",
        lambda: _reading(auditrecord.CLAIM_READING, "scope", False),
        "CS33",
    ),
    (
        "a record of the operation showing none not ending its claim",
        lambda: _reading(auditrecord.CLAIM_READING, "release", False),
        "CS28",
    ),
    (
        "an asset id that is not CAIP-19 accepted",
        lambda: _without_check("asset-id"),
        "CS35",
    ),
    (
        "an asset decimals beyond a count accepted",
        lambda: _without_check("asset-decimals"),
        "CS36",
    ),
    (
        "a record carrying both unit and asset accepted",
        lambda: _without_check("asset-exclusive"),
        "CS37",
    ),
    (
        "one ledger counting two denominations accepted",
        lambda: _set_checks("asset-mismatch"),
        "CS38,CS39",
    ),
    (
        "an asset matched by its id alone, its decimals ignored",
        lambda: _reading(auditrecord.ASSET_MATCH, "decimals", False),
        "CS39",
    ),
    (
        "a retry whose payee differs from the held entry's accepted",
        lambda: _without_check("retry-payee"),
        "CS42",
    ),
    (
        "a settled amount above the authorized maximum accepted",
        lambda: _without_check("settled-amount"),
        "CS44",
    ),
    (
        "a settled asset or payee other than the approved one accepted",
        lambda: _without_check("settled-terms"),
        "CS45,CS46",
    ),
    (
        "settled terms read from the signed payload accepted",
        lambda: _without_check("settled-source"),
        "CS47",
    ),
    (
        "a later record counting less than the settled amount accepted",
        lambda: _set_checks("settled-uncounted"),
        "CS49",
    ),
    (
        "an empty transaction at a settlement of 0 refused",
        lambda: _without_check("zero-settled-transaction"),
        "CS50,CS53,CS54,CS55",
    ),
    (
        "an empty transaction at a non-zero settled amount accepted",
        lambda: _without_check("empty-transaction-nonzero"),
        "CS51",
    ),
    (
        "a transaction named at a settlement of 0 accepted",
        lambda: _without_check("transaction-at-zero"),
        "CS57",
    ),
    (
        "a zero settlement whose held entry has no deadline accepted",
        lambda: _without_check("zero-settled-deadline"),
        "CS52",
    ),
    (
        "a zero settlement's hold released by a record before its deadline accepted",
        lambda: _set_checks("unexpired-hold"),
        "CS53,CS55",
    ),
    (
        "a principal's token refused when issued within the skew tolerance after the decision",
        lambda: _reading(auditrecord.PRINCIPAL_SKEW_READING, "issued", False),
        "PR13",
    ),
    (
        "a principal's token refused when expired within the skew tolerance before the decision",
        lambda: _reading(auditrecord.PRINCIPAL_SKEW_READING, "expires", False),
        "PR12",
    ),
    (
        "the published text's zero-settlement hold ended only by a record after its deadline",
        lambda: _reading(auditrecord.DEADLINE_INCLUSIVE, auditrecord.TEXT_PUBLISHED, False),
        "CS54",
    ),
    (
        "the proposed text's zero-settlement hold ended by a record dated at its deadline",
        lambda: _reading(auditrecord.DEADLINE_INCLUSIVE, auditrecord.TEXT_PROPOSED_05, True),
        "CS55",
    ),
    (
        "consumed taking the held amount of an upto permit, not the settled amount",
        lambda: _reading(auditrecord.SETTLED_READING, "amount", "held"),
        "CS48,CS54",
    ),
    (
        "every record of a set grouped into one ledger whatever its limitDigest",
        _group_every_record,
        "CS25,CS40",
    ),
    (
        "the stale-state check keyed on the request digest rather than the operation key",
        lambda: _set_checks(by_request_digest=True),
        "CS17",
    ),
    (
        "oversight without act accepted",
        lambda: _swapped_rule("oversight", _oversight_reading(act_required=False)),
        "OV3",
    ),
    (
        "oversight.recordDigest required",
        lambda: _swapped_rule("oversight", _oversight_reading(digest_required=True)),
        "A16",
    ),
    (
        "a repeated member name read as its last occurrence",
        lambda: _repeated_name_kept("last"),
        "T3",
    ),
    (
        "a repeated member name read as its first occurrence",
        lambda: _repeated_name_kept("first"),
        "T3b",
    ),
]


def _tree_head_check(manifest: dict[str, Any]) -> list[str]:
    """Each test log publishes one head. The trees share no entry, so none extends
    another, and one log cannot hold two of them (RFC 9162 Section 2.1). A verifier
    that holds one head for each log and size would keep one of two roots at one size,
    and the members in the other tree would date nothing."""
    sizes: dict[str, list[int]] = {}
    for head in manifest["anchorTrust"]["treeHeads"]:
        sizes.setdefault(head["logId"], []).append(head["treeSize"])
    if not sizes:
        return ["the manifest pins no tree head, so no transparency-log anchor is tested"]
    return [
        f"anchorTrust.treeHeads pins {len(held)} heads for log {log}, at tree sizes {sorted(held)}"
        for log, held in sorted(sizes.items())
        if len(held) > 1
    ]


#: Each weakened reading of the anchor rules of Section 4.7.2, and the members
#: whose dating result must move and no others. The section sweep scores record
#: verdicts, which no dating reading changes, so these have a sweep of their own.
DATING_READINGS: list[tuple[str, Callable[[], contextlib.AbstractContextManager[None]], str]] = [
    (
        "an opentimestamps proof dated at the height it names whatever root it commits to",
        lambda: _block_root_unchecked(any_height=False),
        "R29",
    ),
    (
        "an opentimestamps proof dated at any held block whose root it commits to",
        lambda: _block_root_unchecked(any_height=True),
        "R29",
    ),
    (
        "two opentimestamps anchors ordered by header time rather than block height",
        _anchors_by_time,
        "R30",
    ),
]


def _misdated(manifest: dict[str, object]) -> str:
    """The retained members whose dating result is not the declared one."""
    heads = auditrecord.tree_heads(manifest)
    entries = manifest["vectors"]
    assert isinstance(entries, list)
    moved = []
    for entry in entries:
        if not _retained(entry):
            continue
        policy = auditrecord.policy_for(manifest, entry)
        dated = auditrecord.verify_retained(_raw(entry), policy, heads)[1]
        if auditrecord.dating_dict(dated) != entry["expected"]["dating"]:
            moved.append(str(entry["draftId"]))
    return ",".join(moved)


def _dating_reading_sweep(manifest: dict[str, object]) -> list[str]:
    if _misdated(manifest):
        return ["the dating reading sweep needs a clean corpus to start from"]
    findings = []
    for label, weaken, want in DATING_READINGS:
        with weaken():
            got = _misdated(manifest)
        if got != want:
            findings.append(f"{label}: caught by [{got}], want [{want}]")
    return findings


def _dating_sweep(manifest: dict[str, object]) -> list[str]:
    """Disabling one dating rule must move some retained member's dating result
    and no retained member's record verdict."""
    heads = auditrecord.tree_heads(manifest)
    members = manifest["vectors"]
    assert isinstance(members, list)
    entries = [e for e in members if _retained(e)]
    if not entries:
        return ["the corpus carries no retained member, so the dating check is untested"]
    findings: list[str] = []
    swept = [n for n in auditrecord.dating_rule_names() if n not in auditrecord.DATING_UNREACHED]
    for name in swept:
        moved = []
        for entry in entries:
            policy = auditrecord.policy_for(manifest, entry)
            report, dated = auditrecord.verify_retained(_raw(entry), policy, heads, disabled=name)
            if report.verdict != entry["expected"]["verdict"]:
                findings.append(f"disabling dating rule {name} moves {entry['draftId']}'s verdict")
            if auditrecord.dating_dict(dated) != entry["expected"]["dating"]:
                moved.append(str(entry["draftId"]))
        if not moved:
            findings.append(f"dating rule {name} is inert: disabling it moves no retained member")
    return findings


def _binding_sweep(manifest: dict[str, object]) -> list[str]:
    """No key set binds its key to a party: every retained member whose root
    element is a key set declares the binding not established, and an answer
    reporting it established is a normative disagreement, never a note."""
    findings: list[str] = []
    swept = 0
    entries = manifest["vectors"]
    assert isinstance(entries, list)
    for entry in entries:
        if not _retained(entry):
            continue
        member = strictjson.loads(_raw(entry))
        retention = member.get("retention") if isinstance(member, dict) else None
        if not isinstance(retention, dict):
            continue
        roots = [
            v
            for v in retention.get("validationData") or []
            if v.get("for") == "delegation-root"
            and v.get("mediaType") == "application/jwk-set+json"
        ]
        declared = entry["expected"]["dating"]
        root = declared["delegationRoot"]
        if not roots or root.get("result") != "established":
            continue
        swept += 1
        if root.get("binding") != "not-established":
            findings.append(
                f"{entry['draftId']}: a key set root declares binding {root.get('binding')!r}"
            )
        forged = {**declared, "delegationRoot": {**root, "binding": "established"}}
        if not auditrecord._dating_mismatch(declared, forged)[0]:
            findings.append(
                f"{entry['draftId']}: an answer reporting the binding established passes"
            )
    if swept == 0:
        findings.append(
            "no retained member carries a key set root, so the binding rule is untested"
        )
    return findings


def _failing(manifest: dict[str, object]) -> str:
    """The members a reader fails, each judged under the text it is labelled with."""
    entries = manifest["vectors"]
    assert isinstance(entries, list)
    failing = []
    for entry in entries:
        if _fails(entry, auditrecord.policy_for(manifest, entry)):
            failing.append(str(entry["draftId"]))
    return ",".join(failing)


def _fails(entry: dict[str, object], policy: auditrecord.Policy) -> bool:
    """A member fails a weakened reader when a record's verdict leaves the ones
    it conforms to, when the withinLimit it derives is not the declared one, or
    when a set of records reaches another verdict than the member declares."""
    expected = entry["expected"]
    assert isinstance(expected, dict)
    if _set(entry):
        reports, joint = auditrecord.verify_set(_raw(entry), policy)
        declared = expected["set"]
        limits = [
            auditrecord.within_limit(
                strictjson.loads(auditrecord._envelope_payload(env)[1])["predicate"]
            )
            for env in _envelopes(entry)
        ]
        return (
            any(r.verdict != expected["verdict"] for r in reports)
            or joint.verdict != declared["verdict"]
            or limits != declared.get("withinLimit", [None] * len(limits))
            or joint.missing != declared.get("missing", [])
        )
    verdict = _verify(entry, policy).verdict
    if verdict not in auditrecord.conforming_verdicts(entry):
        return True
    if "withinLimit" in expected:
        payload = auditrecord._envelope_payload(_envelope_bytes(entry))[1]
        pred = strictjson.loads(payload)["predicate"]
        return bool(auditrecord.within_limit(pred) != expected["withinLimit"])
    return False


def _section_sweep(manifest: dict[str, object]) -> list[str]:
    findings = []
    if _failing(manifest):
        return ["the section sweep needs a clean corpus to start from"]
    for label, weaken, want in SECTION_READINGS:
        with weaken():
            got = _failing(manifest)
        if got != want:
            findings.append(f"{label}: caught by [{got}], want [{want}]")
    return findings


def _set_bundle_profile() -> list[str]:
    """A set bundle is read under the JSON profile and must carry a records array."""
    findings = []
    for name, raw in [
        ("records is an empty object", b'{"records":{}}'),
        ("records is an empty string", b'{"records":""}'),
        ("bundle is an array", b"[]"),
        ("records carries a float token", b'{"records":[],"n":1.0}'),
    ]:
        try:
            auditrecord.set_records(raw)
        except (auditrecord.Malformed, ValueError, KeyError, TypeError):
            continue
        findings.append(f"set_records accepts a set bundle where {name}")
    return findings


def main() -> int:
    manifest = _manifest()
    judged = auditrecord.judge(HERE)
    sys.stdout.write(auditrecord.render(judged, auditrecord.SUITE))
    swept, notes = _mutation_sweep(manifest)
    findings = (
        _second_signature_path(manifest)
        + swept
        + _tree_head_check(manifest)
        + _dating_sweep(manifest)
        + _dating_reading_sweep(manifest)
        + _binding_sweep(manifest)
        + _section_sweep(manifest)
        + _aggregation_check(manifest)
        + _set_bundle_profile()
    )
    for note in notes:
        print(f"note: {note}")
    for finding in findings:
        print(f"FAIL check: {finding}")
    if judged.ok() and not findings:
        print(
            "check: a second Ed25519 library agrees, every rule and dating rule is "
            "load-bearing, and "
            f"each of {len(SECTION_READINGS) + len(DATING_READINGS)} weakened readings fails "
            "its own members"
        )
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
