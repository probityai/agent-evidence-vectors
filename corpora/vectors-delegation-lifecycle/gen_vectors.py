"""Build the deterministic delegation lifecycle cases.

    uv run --extra generators python vectors-delegation-lifecycle/gen_vectors.py

Every case asks one question a relying party asks about an AI agent: does this
presenter hold this delegated authority at the time the relying party observed
the presentation? A case is a set of signed records (identifier registrations,
grants, revocations, disputes, resolutions, identifier links, retirements) and
one signed presentation, with the policy that judges them. The sets:

* ``tree-``: revocation across a delegation tree, including a revocation that is
  disputed;
* ``rereg-``: re-registration, where an old identifier is linked to a new one;
* ``reassign-``: the registry registers a retired identifier again, to a new key,
  and what the new holder and the old holder's records read as;
* ``recovery-``: recovery after the old key is lost or compromised, where a
  record signed by the registry and the Responsible entity carries the old
  identifier's history to a new one, and no grant; and the registry's own
  succession record when an operator re-registers a matching agent without
  asking for continuity;
* ``subagent-``: sub-agents whose identifiers the registry bound to a parent
  agent's lifespan, and what happens to them when the parent retires, is
  deprovisioned, is recovered after a lost or compromised key, or is succeeded.

Every record is a DSSE v1 envelope signed with Ed25519 by the published test
keys below, so every byte in the corpus is a function of this file alone. The
expected outcome of each case is written here by hand, in ``CASES``; the Go
reader in ``corpusreaders/delegationlifecycle.go`` derives its own and the two must
agree.

TEST KEYS ONLY. Each seed is the SHA-256 of a public label, so anyone can
re-derive the private key. Never trust these keys for anything else.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent
_DIGEST = importlib.util.spec_from_file_location("delegation_lifecycle_digest", ROOT / "digest.py")
assert _DIGEST is not None and _DIGEST.loader is not None
_digest_module = importlib.util.module_from_spec(_DIGEST)
_DIGEST.loader.exec_module(_digest_module)
corpus_digest = _digest_module.corpus_digest

SUITE = "delegation-lifecycle/v1"
PAYLOAD_TYPE = "application/vnd.agent-evidence.delegation-lifecycle.v1+json"
TREE, REREG, RECOVERY = "delegation-tree", "re-registration", "recovery"
SUBAGENT, REASSIGN = "sub-agent", "reassignment"

ORG = "did:example:org"
PLANNER = "did:example:planner"
WORKER = "did:example:worker"
SUB = "did:example:sub-worker"
SIBLING = "did:example:sibling"
V1 = "did:example:agent-v1"
V2 = "did:example:agent-v2"
V3 = "did:example:agent-v3"
V2B = "did:example:agent-v2b"
B1 = "did:example:agent-b-v1"
OPERATOR = "did:example:operator"
OPERATOR_2 = "did:example:operator-successor"
SA1 = "did:example:sub-agent-v1"
SA2 = "did:example:sub-agent-v2"
GSA1 = "did:example:sub-sub-agent-v1"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: object) -> bytes:
    """Canonical JSON for the signed bytes: sorted keys, no whitespace, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _pretty(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


def public_raw(k: Ed25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def keyid(k: Ed25519PrivateKey) -> str:
    """The SHA-256 of the raw 32-byte public key, lowercase hex."""
    return _sha(public_raw(k))


def _identity_key(identifier: str, label: str = "") -> Ed25519PrivateKey:
    """The published test key of an identifier. A label names a later key of the same
    identifier, for a case in which the registry registers it to a new holder; the
    unlabelled key is the one every other case uses."""
    suffix = f" ({label})" if label else ""
    return key(f"{SUITE} test key for {identifier}{suffix}")


NEW_HOLDER = "new holder"
NEW_HOLDER_KEY = _identity_key(V1, NEW_HOLDER)
# Every key that is not the unlabelled key of an identifier, for the tools that
# need to know every key a case may be signed with.
LABELLED_KEYS = (NEW_HOLDER_KEY,)


REGISTRY = key(f"{SUITE} test registry key")
RELYING_PARTY = key(f"{SUITE} test relying party key")
INTRUDER = key(f"{SUITE} test key that nobody registered")


def pae(payload_type: str, body: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def at(hhmm: str) -> str:
    """A time on the day every case happens."""
    return f"2026-10-01T{hhmm}:00Z"


Signer = tuple[Ed25519PrivateKey, str]


def as_self(k: Ed25519PrivateKey) -> Signer:
    return k, keyid(k)


def of(identifier: str, label: str = "") -> Signer:
    return as_self(_identity_key(identifier, label))


def posing_as(k: Ed25519PrivateKey, identifier: str) -> Signer:
    """A signature by key ``k`` that names the keyid registered to ``identifier``."""
    return k, keyid(_identity_key(identifier))


class Case:
    """One case before it is written: its records, its presentation and its policy."""

    def __init__(self) -> None:
        self.records: list[tuple[str, bytes]] = []
        self.presentation = b""

    def _sign(self, payload: dict[str, Any], signers: list[Signer]) -> bytes:
        body = canonical(payload)
        sigs = [{"keyid": kid, "sig": _b64(k.sign(pae(PAYLOAD_TYPE, body)))} for k, kid in signers]
        return canonical({"payload": _b64(body), "payloadType": PAYLOAD_TYPE, "signatures": sigs})

    def add(self, label: str, payload: dict[str, Any], signers: list[Signer]) -> None:
        name = f"{len(self.records) + 1:02d}-{payload['type']}-{label}.json"
        self.records.append((name, self._sign(payload, signers)))

    def register(self, identifier: str, when: str, responsible: str | None = None,
                 software: str | None = None, parent: str | None = None,
                 key_label: str = "") -> None:
        """Register an identifier. A recovery case also names the Responsible entity
        and the software attestation digest the registry matched; a sub-agent names
        the parent agent whose lifespan bounds its own. ``key_label`` registers the
        identifier to a later key, as when the registry assigns it to a new holder."""
        k = _identity_key(identifier, key_label)
        payload: dict[str, Any] = {"type": "registration", "identifier": identifier,
                                   "keyid": keyid(k), "public_key": _b64(public_raw(k)),
                                   "registered_at": when}
        if responsible is not None:
            payload["responsible"] = responsible
        if software is not None:
            payload["software"] = software
        if parent is not None:
            payload["parent"] = parent
        self.add(identifier.rsplit(":", 1)[-1], payload, [as_self(REGISTRY)])

    def retire(self, identifier: str, when: str) -> None:
        self.add(identifier.rsplit(":", 1)[-1],
                 {"type": "retirement", "identifier": identifier, "retired_at": when},
                 [as_self(REGISTRY)])

    def revoke_identifier(self, identifier: str, when: str, grounds: str) -> None:
        self.add(identifier.rsplit(":", 1)[-1],
                 {"type": "identifier-revocation", "identifier": identifier,
                  "revoked_at": when, "grounds": grounds},
                 [as_self(REGISTRY)])

    def grant(self, grant_id: str, parent: str | None, issuer: str, delegate: str,
              when: str, signer: Signer | None = None) -> None:
        self.add(grant_id, {"type": "grant", "grant_id": grant_id, "parent": parent,
                            "issuer": issuer, "delegate": delegate, "issued_at": when},
                 [signer or of(issuer)])

    def revoke(self, revocation_id: str, grant_id: str, initiator: str, grounds: str,
               effective: str, issued: str, signer: Signer | None = None) -> None:
        self.add(revocation_id,
                 {"type": "revocation", "revocation_id": revocation_id, "grant_id": grant_id,
                  "initiator": initiator, "grounds": grounds, "effective_at": effective,
                  "issued_at": issued},
                 [signer or of(initiator)])

    def dispute(self, dispute_id: str, revocation_id: str, filed_by: str, grounds: str,
                when: str) -> None:
        self.add(dispute_id,
                 {"type": "dispute", "dispute_id": dispute_id, "revocation_id": revocation_id,
                  "filed_by": filed_by, "grounds": grounds, "filed_at": when},
                 [of(filed_by)])

    def resolve(self, dispute_id: str, revocation_id: str, decided_by: str, outcome: str,
                when: str, replacement: str | None = None) -> None:
        payload: dict[str, Any] = {
            "type": "resolution", "dispute_id": dispute_id, "revocation_id": revocation_id,
            "decided_by": decided_by, "outcome": outcome, "decided_at": when}
        if replacement is not None:
            payload["replacement_grant"] = replacement
        self.add(dispute_id + "-outcome", payload, [of(decided_by)])

    def link(self, link_id: str, old: str, new: str, when: str,
             signers: list[Signer] | None = None) -> None:
        self.add(link_id, {"type": "link", "link_id": link_id, "old": old, "new": new,
                           "linked_at": when},
                 signers if signers is not None else [of(old), of(new), as_self(REGISTRY)])

    def recover(self, recovery_id: str, old: str, new: str, responsible: str, when: str,
                signers: list[Signer] | None = None) -> None:
        self.add(recovery_id, {"type": "recovery", "recovery_id": recovery_id, "old": old,
                               "new": new, "responsible": responsible, "recovered_at": when},
                 signers if signers is not None else [as_self(REGISTRY), of(responsible)])

    def succeed(self, succession_id: str, old: str, new: str, responsible: str,
                when: str) -> None:
        """The registry records, on its own signature, that a registration matched a
        retired or revoked agent of the same Responsible entity and software."""
        self.add(succession_id, {"type": "succession", "succession_id": succession_id,
                                 "old": old, "new": new, "responsible": responsible,
                                 "recorded_at": when}, [as_self(REGISTRY)])

    def assert_new(self, assertion_id: str, identifier: str, succession_id: str,
                   responsible: str, grounds: str, when: str) -> None:
        """The Responsible entity asserts that a matched agent is new."""
        self.add(assertion_id, {"type": "new-agent-assertion", "assertion_id": assertion_id,
                                "identifier": identifier, "succession_id": succession_id,
                                "responsible": responsible, "grounds": grounds,
                                "asserted_at": when}, [of(responsible)])

    def hand_over(self, record_id: str, old: str, new: str, when: str) -> None:
        """One Responsible entity succeeds another, signed by the registry and the
        predecessor."""
        self.add(record_id, {"type": "responsible-succession", "record_id": record_id,
                             "old_responsible": old, "new_responsible": new,
                             "succeeded_at": when}, [as_self(REGISTRY), of(old)])

    def present(self, presenter: str, chain: list[str], when: str,
                signers: list[Signer] | None = None) -> None:
        payload = {"type": "presentation", "presenter": presenter, "chain": chain,
                   "observed_at": when}
        self.presentation = self._sign(
            payload, signers if signers is not None else [of(presenter), as_self(RELYING_PARTY)])

    def replace(self, name_part: str, data: bytes) -> None:
        """Swap one record's bytes, keeping its file name."""
        self.records = [(n, data if name_part in n else b) for n, b in self.records]


def tree_base(c: Case) -> None:
    """The organisation delegates to a planner, which delegates to a worker and a
    sibling; the worker delegates to a sub-worker."""
    for identifier in (ORG, PLANNER, WORKER, SUB, SIBLING):
        c.register(identifier, at("08:00"))
    c.grant("g-planner", None, ORG, PLANNER, at("09:00"))
    c.grant("g-worker", "g-planner", PLANNER, WORKER, at("09:10"))
    c.grant("g-sibling", "g-planner", PLANNER, SIBLING, at("09:20"))
    c.grant("g-sub", "g-worker", WORKER, SUB, at("09:30"))


GROUNDS = "the planner's credential was used outside its task"
DISPUTE_GROUNDS = "the task log shows the planner acted inside its task"


def _revoke_planner(c: Case, effective: str = "12:00", issued: str = "12:00") -> None:
    c.revoke("r-planner", "g-planner", ORG, GROUNDS, at(effective), at(issued))


def _worker_presents(c: Case, when: str = "13:00") -> None:
    c.present(WORKER, ["g-planner", "g-worker"], at(when))


def t_chain_valid(c: Case) -> None:
    tree_base(c)
    _worker_presents(c)


def t_parent_revoked(c: Case) -> None:
    tree_base(c)
    _revoke_planner(c)
    _worker_presents(c)


def t_before_revocation(c: Case) -> None:
    tree_base(c)
    _revoke_planner(c)
    _worker_presents(c, "11:00")


def t_sibling(c: Case) -> None:
    tree_base(c)
    c.revoke("r-worker", "g-worker", PLANNER, "the worker's task was cancelled", at("12:00"),
             at("12:00"))
    c.present(SIBLING, ["g-planner", "g-sibling"], at("13:00"))


def t_grandchild(c: Case) -> None:
    tree_base(c)
    _revoke_planner(c)
    c.present(SUB, ["g-planner", "g-worker", "g-sub"], at("13:00"))


def t_child_revoked_parent_presents(c: Case) -> None:
    tree_base(c)
    c.revoke("r-worker", "g-worker", PLANNER, "the worker's task was cancelled", at("12:00"),
             at("12:00"))
    c.present(PLANNER, ["g-planner"], at("13:00"))


def t_backdated(c: Case) -> None:
    tree_base(c)
    _revoke_planner(c, effective="10:00", issued="14:00")
    _worker_presents(c)


def t_without_standing(c: Case) -> None:
    tree_base(c)
    c.revoke("r-worker", "g-worker", SIBLING, "the sibling objects to the worker", at("12:00"),
             at("12:00"))
    _worker_presents(c)


def t_incomplete(c: Case) -> None:
    tree_base(c)
    c.revoke("r-planner", "g-planner", ORG, "", at("12:00"), at("12:00"))
    _worker_presents(c)


def _disputed(c: Case, filed_by: str = WORKER) -> None:
    tree_base(c)
    _revoke_planner(c)
    c.dispute("d-planner", "r-planner", filed_by, DISPUTE_GROUNDS, at("12:30"))


def t_dispute_open(c: Case) -> None:
    _disputed(c)
    _worker_presents(c)


def _restored(c: Case) -> None:
    _disputed(c, filed_by=PLANNER)
    c.grant("g-planner-2", None, ORG, PLANNER, at("12:45"))
    c.resolve("d-planner", "r-planner", ORG, "restored", at("12:45"), replacement="g-planner-2")


def t_restored_by_new_grant(c: Case) -> None:
    _restored(c)
    c.present(PLANNER, ["g-planner-2"], at("13:00"))


def t_revoked_chain_after_restoration(c: Case) -> None:
    _restored(c)
    c.present(PLANNER, ["g-planner"], at("13:00"))


def t_cascade_victim(c: Case) -> None:
    _restored(c)
    c.present(WORKER, ["g-planner-2", "g-worker"], at("13:00"))


def t_cascade_victim_reissued(c: Case) -> None:
    _restored(c)
    c.grant("g-worker-2", "g-planner-2", PLANNER, WORKER, at("12:50"))
    c.present(WORKER, ["g-planner-2", "g-worker-2"], at("13:00"))


def t_dispute_confirmed(c: Case) -> None:
    _disputed(c)
    c.resolve("d-planner", "r-planner", ORG, "confirmed", at("12:45"))
    _worker_presents(c)


def t_resolution_without_standing(c: Case) -> None:
    _disputed(c)
    c.resolve("d-planner", "r-planner", WORKER, "restored", at("12:45"))
    _worker_presents(c)


def t_conflicting_revocations(c: Case) -> None:
    tree_base(c)
    c.revoke("r-worker-planner", "g-worker", PLANNER, "the worker's task was cancelled",
             at("12:00"), at("12:00"))
    c.revoke("r-worker-org", "g-worker", ORG, "the worker is retired at the end of the day",
             at("15:00"), at("12:10"))
    _worker_presents(c)


def t_grant_tampered(c: Case) -> None:
    tree_base(c)
    _worker_presents(c)
    for name, data in c.records:
        if "g-worker" in name:
            env = json.loads(data)
            body = json.loads(base64.b64decode(env["payload"]))
            body["issued_at"] = at("08:30")
            env["payload"] = _b64(canonical(body))
            c.replace("g-worker", canonical(env))


def t_unattested(c: Case) -> None:
    tree_base(c)
    c.present(WORKER, ["g-planner", "g-worker"], at("13:00"), signers=[of(WORKER)])


def t_chain_skips(c: Case) -> None:
    tree_base(c)
    c.present(SUB, ["g-planner", "g-sub"], at("13:00"))


def t_malformed(c: Case) -> None:
    tree_base(c)
    _worker_presents(c)
    c.replace("g-sibling", b'{"payload": ')


def t_forged_revocation(c: Case) -> None:
    tree_base(c)
    c.revoke("r-planner", "g-planner", ORG, GROUNDS, at("12:00"), at("12:00"),
             signer=posing_as(INTRUDER, ORG))
    _worker_presents(c)


def t_root_not_trusted(c: Case) -> None:
    tree_base(c)
    c.grant("g-self", None, PLANNER, WORKER, at("09:40"))
    c.present(WORKER, ["g-self"], at("13:00"))


def rereg_base(c: Case, link: bool = True, retire: bool = True) -> None:
    """The organisation grants to agent-v1, which is re-registered as agent-v2."""
    c.register(ORG, at("08:00"))
    c.register(V1, at("08:00"))
    c.register(V2, at("10:00"))
    c.grant("g-agent", None, ORG, V1, at("09:00"))
    if link:
        c.link("l-v1-v2", V1, V2, at("10:15"))
    if retire:
        c.retire(V1, at("10:30"))


def _v2_presents(c: Case) -> None:
    c.present(V2, ["g-agent"], at("13:00"))


def r_linked(c: Case) -> None:
    rereg_base(c)
    _v2_presents(c)


def r_no_link(c: Case) -> None:
    rereg_base(c, link=False)
    _v2_presents(c)


def r_wrong_key(c: Case) -> None:
    rereg_base(c, link=False, retire=False)
    c.link("l-v1-v2", V1, V2, at("10:15"),
           signers=[posing_as(_identity_key(V2), V1), of(V2), as_self(REGISTRY)])
    c.retire(V1, at("10:30"))
    _v2_presents(c)


def r_merge(c: Case) -> None:
    rereg_base(c)
    c.register(B1, at("08:00"))
    c.link("l-b1-v2", B1, V2, at("10:20"))
    _v2_presents(c)


def r_fork(c: Case) -> None:
    rereg_base(c)
    c.register(V2B, at("10:00"))
    c.link("l-v1-v2b", V1, V2B, at("10:20"))
    _v2_presents(c)


def r_link_after_revoked(c: Case) -> None:
    rereg_base(c, link=False, retire=False)
    c.revoke_identifier(V1, at("10:05"), "the agent-v1 key was reported compromised")
    c.link("l-v1-v2", V1, V2, at("10:15"))
    _v2_presents(c)


def _three_hops(c: Case, revoke_middle: bool) -> None:
    rereg_base(c)
    c.register(V3, at("11:00"))
    if revoke_middle:
        c.revoke_identifier(V2, at("11:05"), "the agent-v2 key was reported compromised")
    c.link("l-v2-v3", V2, V3, at("11:15"))
    c.retire(V2, at("11:30"))
    c.present(V3, ["g-agent"], at("13:00"))


def r_chain(c: Case) -> None:
    _three_hops(c, revoke_middle=False)


def r_chain_middle_revoked(c: Case) -> None:
    _three_hops(c, revoke_middle=True)


def r_old_after_retirement(c: Case) -> None:
    rereg_base(c)
    c.present(V1, ["g-agent"], at("13:00"))


def r_old_before_retirement(c: Case) -> None:
    rereg_base(c)
    c.present(V1, ["g-agent"], at("10:20"))


def r_revocation_follows(c: Case) -> None:
    rereg_base(c)
    c.revoke("r-agent", "g-agent", ORG, "the task the agent held was cancelled", at("12:00"),
             at("12:00"))
    _v2_presents(c)


def r_unattested_link(c: Case) -> None:
    rereg_base(c, link=False, retire=False)
    c.link("l-v1-v2", V1, V2, at("10:15"), signers=[of(V1), of(V2)])
    c.retire(V1, at("10:30"))
    _v2_presents(c)


SOFTWARE = "sha256:" + _sha(b"delegation-lifecycle/v1 test agent build 1")
OTHER_SOFTWARE = "sha256:" + _sha(b"delegation-lifecycle/v1 test agent build 2")
LOST = "the agent-v1 key was lost at redeployment"
COMPROMISED = "the agent-v1 key was reported compromised"


def recovery_base(c: Case, compromised: bool = False, history: bool = False,
                  software: str = SOFTWARE, recovery_signers: list[Signer] | None = None) -> None:
    """The organisation operates agent-v1 and grants to it. The agent-v1 key is lost,
    or reported compromised, and the same software is registered again as agent-v2.
    The registry and the organisation, as Responsible entity, sign a recovery record."""
    c.register(ORG, at("08:00"))
    c.register(V1, at("08:00"), responsible=ORG, software=SOFTWARE)
    c.grant("g-agent", None, ORG, V1, at("09:00"))
    if history:
        c.revoke("r-agent", "g-agent", ORG, "the agent acted outside its task", at("09:30"),
                 at("09:30"))
        c.dispute("d-agent", "r-agent", V1, "the task log shows the agent acted inside its task",
                  at("09:45"))
        c.resolve("d-agent", "r-agent", ORG, "confirmed", at("10:00"))
    if compromised:
        c.revoke_identifier(V1, at("10:05"), COMPROMISED)
    else:
        c.retire(V1, at("10:05"))
    c.register(V2, at("10:30"), responsible=ORG, software=software)
    c.recover("rc-v1-v2", V1, V2, ORG, at("11:00"), signers=recovery_signers)


def _regrant(c: Case) -> None:
    c.grant("g-agent-2", None, ORG, V2, at("11:30"))
    c.present(V2, ["g-agent-2"], at("13:00"))


def rc_regrant(c: Case) -> None:
    recovery_base(c)
    _regrant(c)


def rc_grant_not_carried(c: Case) -> None:
    recovery_base(c)
    _v2_presents(c)


def rc_registry_only(c: Case) -> None:
    recovery_base(c, recovery_signers=[as_self(REGISTRY)])
    _regrant(c)


def rc_software_mismatch(c: Case) -> None:
    recovery_base(c, software=OTHER_SOFTWARE)
    _regrant(c)


def rc_compromise_no_revival(c: Case) -> None:
    recovery_base(c, compromised=True)
    _v2_presents(c)


def rc_compromise_regrant(c: Case) -> None:
    recovery_base(c, compromised=True)
    _regrant(c)


def rc_history_follows(c: Case) -> None:
    recovery_base(c, history=True)
    _regrant(c)


def _adverse_v1(c: Case, responsible: str) -> None:
    """agent-v1 is registered to ``responsible``, and its grant is revoked, disputed
    and the revocation confirmed, so it leaves adverse records."""
    c.register(ORG, at("08:00"))
    if responsible != ORG:
        c.register(responsible, at("08:00"))
    c.register(V1, at("08:00"), responsible=responsible, software=SOFTWARE)
    c.grant("g-agent", None, ORG, V1, at("09:00"))
    c.revoke("r-agent", "g-agent", ORG, "the agent acted outside its task", at("09:30"),
             at("09:30"))
    c.dispute("d-agent", "r-agent", V1, "the task log shows the agent acted inside its task",
              at("09:45"))
    c.resolve("d-agent", "r-agent", ORG, "confirmed", at("10:00"))
    c.retire(V1, at("10:05"))


def _unclaimed(c: Case, recorded: bool = True) -> None:
    """The organisation redeploys agent-v1's software as agent-v2 and asks for no
    continuity. The registry matches the registration and records a succession."""
    _adverse_v1(c, ORG)
    c.register(V2, at("10:30"), responsible=ORG, software=SOFTWARE)
    if recorded:
        c.succeed("s-v1-v2", V1, V2, ORG, at("10:30"))


def rc_unclaimed_succession(c: Case) -> None:
    _unclaimed(c)
    _regrant(c)


def rc_unclaimed_unrecorded(c: Case) -> None:
    _unclaimed(c, recorded=False)
    _regrant(c)


def rc_new_agent_asserted(c: Case) -> None:
    _unclaimed(c)
    c.assert_new("a-v2-new", V2, "s-v1-v2", ORG,
                 "agent-v2 is a new deployment with its own task", at("10:45"))
    _regrant(c)


def _successor_responsible(c: Case, handed_over: bool = True) -> None:
    """The operator runs agent-v1 for the organisation. The operator's business
    passes to a successor operator, the agent-v1 key is lost, and the successor
    re-registers the same software as agent-v2 and signs the recovery."""
    _adverse_v1(c, OPERATOR)
    c.register(OPERATOR_2, at("10:10"))
    if handed_over:
        c.hand_over("h-operator", OPERATOR, OPERATOR_2, at("10:15"))
    c.register(V2, at("10:30"), responsible=OPERATOR_2, software=SOFTWARE)
    c.recover("rc-v1-v2", V1, V2, OPERATOR_2, at("11:00"))
    _regrant(c)


def rc_successor_responsible(c: Case) -> None:
    _successor_responsible(c)


def rc_successor_unrecorded(c: Case) -> None:
    _successor_responsible(c, handed_over=False)


SUB_SOFTWARE = "sha256:" + _sha(b"delegation-lifecycle/v1 test sub-agent build 1")
SUB_GROUNDS = "the sub-agent called a tool outside its task"


def subagent_base(c: Case) -> None:
    """The organisation operates agent-v1 and grants to it; agent-v1 spawns
    sub-agent-v1, which the registry registers with agent-v1 as its parent, and
    grants to it under its own grant."""
    c.register(ORG, at("08:00"))
    c.register(V1, at("08:00"), responsible=ORG, software=SOFTWARE)
    c.register(SA1, at("08:10"), responsible=ORG, software=SUB_SOFTWARE, parent=V1)
    c.grant("g-agent", None, ORG, V1, at("09:00"))
    c.grant("g-sub", "g-agent", V1, SA1, at("09:10"))


def _sa1_presents(c: Case) -> None:
    c.present(SA1, ["g-agent", "g-sub"], at("13:00"))


def _respawn(c: Case, recorded: bool = True) -> None:
    """agent-v2 spawns sub-agent-v2 from the same sub-agent software, the registry
    records the succession from sub-agent-v1 unless ``recorded`` is false, and
    agent-v2 grants to sub-agent-v2 under its own new grant."""
    c.grant("g-agent-2", None, ORG, V2, at("11:30"))
    c.register(SA2, at("11:40"), responsible=ORG, software=SUB_SOFTWARE, parent=V2)
    if recorded:
        c.succeed("s-sub", SA1, SA2, ORG, at("11:40"))
    c.grant("g-sub-2", "g-agent-2", V2, SA2, at("11:50"))


def _sa2_presents_new(c: Case) -> None:
    c.present(SA2, ["g-agent-2", "g-sub-2"], at("13:00"))


def _parent_recovered(c: Case) -> None:
    """The agent-v1 key is reported compromised, the registry revokes agent-v1, and
    the registry and the organisation sign a recovery record to agent-v2."""
    subagent_base(c)
    c.revoke_identifier(V1, at("10:05"), COMPROMISED)
    c.register(V2, at("10:30"), responsible=ORG, software=SOFTWARE)
    c.recover("rc-v1-v2", V1, V2, ORG, at("11:00"))
    _respawn(c)


def _parent_succeeded(c: Case, recorded: bool = True) -> None:
    """sub-agent-v1's grant is revoked, sub-agent-v1 disputes it and agent-v1
    confirms the revocation; agent-v1 is retired at redeployment, the registry
    records the succession to agent-v2, and agent-v2 spawns sub-agent-v2."""
    subagent_base(c)
    c.revoke("r-sub", "g-sub", V1, SUB_GROUNDS, at("09:30"), at("09:30"))
    c.dispute("d-sub", "r-sub", SA1, "the task log shows the call was inside the task",
              at("09:45"))
    c.resolve("d-sub", "r-sub", V1, "confirmed", at("10:00"))
    c.retire(V1, at("10:05"))
    c.register(V2, at("10:30"), responsible=ORG, software=SOFTWARE)
    c.succeed("s-v1-v2", V1, V2, ORG, at("10:30"))
    _respawn(c, recorded=recorded)


def sa_parent_active(c: Case) -> None:
    subagent_base(c)
    _sa1_presents(c)


def sa_parent_retired(c: Case) -> None:
    subagent_base(c)
    c.retire(V1, at("12:00"))
    _sa1_presents(c)


def sa_respawned_after_recovery(c: Case) -> None:
    _parent_recovered(c)
    _sa2_presents_new(c)


def sa_not_carried_by_recovery(c: Case) -> None:
    _parent_recovered(c)
    _sa1_presents(c)


def sa_succession_history(c: Case) -> None:
    _parent_succeeded(c)
    _sa2_presents_new(c)


def sa_succession_grant_not_carried(c: Case) -> None:
    _parent_succeeded(c)
    c.present(SA2, ["g-agent", "g-sub"], at("13:00"))


def sa_succession_unrecorded(c: Case) -> None:
    _parent_succeeded(c, recorded=False)
    _sa2_presents_new(c)


DEPROVISIONED = "a distrust signal named agent-v1 and the registry deprovisioned it"


def _deprovisioned(c: Case) -> None:
    """The registry revokes agent-v1's identifier at 12:00, and no grant is revoked."""
    subagent_base(c)
    c.revoke_identifier(V1, at("12:00"), DEPROVISIONED)


def sa_parent_deprovisioned(c: Case) -> None:
    _deprovisioned(c)
    _sa1_presents(c)


def sa_presented_before_deprovisioning(c: Case) -> None:
    _deprovisioned(c)
    c.present(SA1, ["g-agent", "g-sub"], at("11:00"))


def sa_deprovisioned_at_observed_instant(c: Case) -> None:
    _deprovisioned(c)
    c.present(SA1, ["g-agent", "g-sub"], at("12:00"))


def sa_grandchild_of_deprovisioned(c: Case) -> None:
    """sub-agent-v1 spawns a sub-agent of its own, which the registry registers with
    sub-agent-v1 as its parent, and grants to it under sub-agent-v1's grant."""
    _deprovisioned(c)
    c.register(GSA1, at("08:20"), responsible=ORG, parent=SA1)
    c.grant("g-subsub", "g-sub", SA1, GSA1, at("09:20"))
    c.present(GSA1, ["g-agent", "g-sub", "g-subsub"], at("13:00"))


def reassign_base(c: Case, registered: str = "12:30") -> None:
    """The organisation grants to agent-v1. The registry retires agent-v1 at 12:00 and
    registers the same identifier again, to a new holder with a key of its own."""
    c.register(ORG, at("08:00"))
    c.register(V1, at("08:00"))
    c.grant("g-agent", None, ORG, V1, at("09:00"))
    c.retire(V1, at("12:00"))
    c.register(V1, at(registered), key_label=NEW_HOLDER)


def _new_holder_presents(c: Case, when: str) -> None:
    c.present(V1, ["g-agent"], at(when),
              signers=[of(V1, NEW_HOLDER), as_self(RELYING_PARTY)])


def ra_old_record_resolves(c: Case) -> None:
    reassign_base(c)
    c.present(V1, ["g-agent"], at("11:00"))


def ra_new_holder_presents(c: Case) -> None:
    reassign_base(c)
    _new_holder_presents(c, "13:00")


def ra_new_holder_at_retirement_instant(c: Case) -> None:
    reassign_base(c, registered="12:00")
    _new_holder_presents(c, "12:00")


ACCEPT, REJECT, NO_VERDICT = "accept", "reject", "no_verdict"

R_TIME = ("A revocation applies to a presentation the relying party observed at or after the "
          "revocation's effective_at; observed_at comes from the relying party's signature, "
          "never from the presenter.")
R_CASCADE = ("A presented chain fails when any grant in it is revoked, so a revocation cuts "
             "off every grant beneath the revoked one and nothing beside or above it.")
R_STANDING = ("Only the issuer of the revoked grant, or an issuer above it in the presented "
              "chain, has standing to revoke it; a revocation signed by anyone else is ignored.")
R_BACKDATED = ("Proposed: a revocation binds from when it is issued. A presentation observed "
               "before that is still refused, as containment, as an X.509 invalidity date "
               "is; the reason says the revocation was retroactive, so the refusal is never "
               "read as proof the grant was revoked when it was presented.")
R_INCOMPLETE = ("Proposed: a revocation from a principal with standing that states no grounds "
                "still stops the authority, and the reason names the missing record field.")
R_DISPUTE = ("Proposed: a dispute filed by an affected principal, including one cut off by the "
             "cascade, does not suspend the revocation; until a resolution signed by a "
             "principal with standing exists, the reason says the dispute is open.")
R_RESTORE = ("A revocation is irreversible; a restoration is a new grant, which carries "
             "authority from its own issuance and does not revive the revoked grant.")
R_REVOKED_STAYS = ("A revocation is irreversible, so the revoked grant stays revoked after the "
                   "dispute is resolved in the principal's favour.")
R_CASCADE_RESTORE = ("Proposed: a restoration does not cascade; every principal cut off by the "
                     "revocation needs its own grant re-issued under the replacement, because "
                     "its old grant still names the revoked parent.")
R_CASCADE_REISSUED = ("A grant re-issued under the replacement grant forms a chain of its own "
                      "and carries authority.")
R_CONFIRMED = ("A resolution that confirms the revocation closes the dispute, and the "
               "revocation stands.")
R_RESOLUTION_STANDING = ("Proposed: a resolution counts only when its signer has standing to "
                         "revoke the grant, so a disputing principal cannot resolve its own "
                         "dispute.")
R_EARLIEST = ("When several revocations with standing name one grant, the earliest "
              "effective_at applies.")
R_SIGNATURE = ("A record counts only when its signature verifies under the key the registry "
               "bound to its signer; a grant on the presented chain that fails is named.")
R_FORGED = ("A revocation whose signature does not verify counts as absent, so a forged "
            "revocation stops nothing.")
R_ATTESTED = ("A presentation needs the presenter's signature and the relying party's "
              "signature; the relying party's signature is what fixes observed_at.")
R_CHAIN = ("Each grant's parent is the grant before it in the chain and its issuer is that "
           "grant's delegate.")
R_ROOT = "The first grant of a chain must be issued by a root the policy trusts."
R_MALFORMED = ("A record that is not a DSSE envelope over a JSON object of a known type gives "
               "no verdict.")
R_VALID = ("A chain whose every grant verifies, links to its parent and is unrevoked at "
           "observed_at, held by its last delegate, carries authority.")
R_LINK = ("A grant held by an old identifier is held by its successor when a link names old "
          "and new and carries signatures by the old identifier's key, the new identifier's "
          "key and the registry.")
R_NO_LINK = "Without a link, a new identifier holds nothing an old identifier held."
R_LINK_KEY = ("The old identifier's signature on a link must verify under the key the registry "
              "bound to the old identifier; the new identifier cannot sign for it.")
R_LINK_REGISTRY = ("A link needs the registry's signature, because that signature is what "
                   "makes linked_at trustworthy.")
R_MERGE = ("Proposed: a link is one to one; two old identifiers linked to one new one would "
           "merge two principals' authority, which needs a new grant, so it is rejected.")
R_FORK = ("Proposed: one old identifier linked to two new ones leaves the successor "
          "ambiguous, so it is rejected.")
R_LINK_INACTIVE = ("A link counts only when the registry had neither retired nor revoked the "
                   "old identifier at linked_at, so a key revoked for compromise cannot pass "
                   "its authority on.")
R_LINK_HOPS = ("Links are followed one hop at a time, and every hop is checked as a link of "
               "its own.")
R_PRESENTER = ("A presenter whose identifier the registry retired or revoked at or before "
               "observed_at holds nothing.")
R_BEFORE_RETIRE = ("Proposed: an old identifier stays usable until the registry retires it; a "
                   "link alone does not end it.")
R_FOLLOWS = ("A link carries a grant as it stands, so a revocation of the grant applies to the "
             "successor as well.")
R_RECOVERY_REGRANT = ("A new grant to the recovered identifier carries authority from its own "
                      "issuance.")
R_RECOVERY_NO_GRANT = ("Proposed: a recovery record carries history, not authority; a grant "
                       "reaches a new identifier only through a link signed by the old key, or "
                       "through a new grant.")
R_RECOVERY_SIGNERS = ("Proposed: a recovery record needs the registry's signature and the "
                      "Responsible entity's, so the registry alone cannot move an agent's "
                      "history, and a presenter named by a recovery record that fails is "
                      "refused because its history cannot be resolved.")
R_RECOVERY_MATCH = ("Proposed: a recovery counts only when the registry registered the old and "
                    "the new identifier to the same Responsible entity with the same software "
                    "attestation digest.")
R_RECOVERY_NO_REVIVAL = ("Proposed: a recovery never restores authority, including authority the "
                         "registry removed by revoking the old identifier for compromise.")
R_RECOVERY_HISTORY = ("Proposed: adverse records of the old identifier (an identifier revocation, "
                      "a revocation of a grant made to it, its disputes and their resolutions) "
                      "resolve from the successor through the recovery record, and the "
                      "acceptance names that history.")

R_SUCCESSION = ("Proposed: when the registry registers an identifier whose Responsible entity and "
                "software attestation digest match an agent it had retired or revoked, it records "
                "a succession on its own signature, without a claim from the Responsible entity; "
                "the succession carries history and no grant, like a recovery.")
R_SUCCESSION_UNRECORDED = ("Proposed: a presenter whose registration matches a retired or "
                           "revoked agent of the same Responsible entity and software, with no "
                           "succession or recovery record joining them, is refused, because "
                           "its history was dropped at registration.")
R_NEW_AGENT = ("Proposed: a Responsible entity's assertion that a matched agent is new is recorded "
               "and does not cut the succession; the predecessor's adverse records still resolve, "
               "and the acceptance names the history as contested so that a relying party or a "
               "dispute can take it up.")
R_SUCCESSOR_RESPONSIBLE = ("Proposed: a recovery may be signed by a successor Responsible entity "
                           "when a responsible-succession record, signed by the registry and the "
                           "predecessor, hands the predecessor's agents to it before the "
                           "recovery.")
R_SUCCESSOR_UNRECORDED = ("Proposed: a recovery signed by a Responsible entity that the registry "
                          "did not bind to the old identifier, directly or through a recorded "
                          "responsible succession, does not match.")

R_SUB_LIFESPAN = ("Proposed: a sub-agent's identifier is bound to the lifespan of the parent its "
                  "registration names, so a presenter whose parent, or any parent above it, the "
                  "registry retired or revoked at or before the observation is refused, even "
                  "when its own grants are unrevoked.")
R_SUB_ACTIVE = ("A sub-agent whose parent is active holds the grants made to it like any other "
                "delegate.")
R_SUB_NOT_CARRIED = ("Proposed: a recovery or succession record that joins a parent to a "
                     "successor carries history, and neither the parent's grants nor its "
                     "sub-agents; a sub-agent of the old parent ends with it.")
R_SUB_RESPAWN = ("Proposed: the successor's sub-agent holds authority only through new grants "
                 "from the successor, and its acceptance names the history the successor "
                 "carries from its predecessor.")
R_SUB_HISTORY = ("Proposed: a sub-agent redeployed under the successor follows its predecessor "
                 "through the registry's succession record as history only, so the predecessor "
                 "sub-agent's adverse records resolve from it.")
R_SUB_NO_GRANT = ("Proposed: a succession record carries no grant, so the successor sub-agent "
                  "cannot present the grants made to its predecessor.")
R_SUB_UNRECORDED = ("Proposed: a sub-agent that ended with its parent is a retired agent for the "
                    "succession rule, so a matching sub-agent registered later with no "
                    "succession record joining them is refused.")
R_SUB_DEPROVISIONED = ("Proposed: when the registry revokes a parent agent's identifier at "
                       "deprovisioning, the sub-agents it registered under that parent end with "
                       "it, so a presenter whose parent was revoked at or before the observation "
                       "is refused, though none of its own grants was revoked.")
R_SUB_BEFORE_DEPROVISIONING = ("A sub-agent holds its grants until the registry revokes its "
                               "parent's identifier, and the revocation binds from its "
                               "revoked_at, never from before.")
R_SUB_DEPROVISIONED_INSTANT = ("Proposed: an identifier revocation binds at its revoked_at "
                               "instant, so a presentation observed at that instant is "
                               "refused, as it is for a retirement.")
R_SUB_GRANDCHILD = ("Proposed: the end of a parent reaches every sub-agent below it, through "
                    "each level, so a sub-agent of a sub-agent is refused when the top parent "
                    "was revoked.")
R_REASSIGN_OLD_RECORD = ("A presentation the relying party observed while the registry had the "
                         "identifier active is judged under the key its holder then held, so a "
                         "later registration of the same identifier to a new key does not "
                         "change it.")
R_REASSIGN_RETIRED = ("Proposed: a retirement ends the identifier, and registering it again to "
                      "a new key does not reactivate it, so the new holder presents nothing "
                      "under the grants made to the old holder.")
R_REASSIGN_INSTANT = ("Proposed: a retirement binds at its retired_at instant, so a new holder "
                      "registered at that instant is refused as the old holder is.")


class Spec(NamedTuple):
    """One case: its identifier, set, builder, expected outcome, twin and texts."""

    name: str
    family: str
    build: Callable[[Case], None]
    decision: str
    reason: str
    situation: str
    rule: str
    twin: str = ""


TREE_TWIN, REREG_TWIN = "tree-chain-valid", "rereg-linked-successor"
RECOVERY_TWIN = "recovery-regrant"
SUBAGENT_HISTORY_TWIN = "subagent-succession-history-only"
DEPROVISIONING_TWIN = "subagent-presented-before-deprovisioning"
REASSIGN_TWIN = "reassign-old-record-resolves"

CASES: tuple[Spec, ...] = (
    Spec("tree-chain-valid", TREE, t_chain_valid, ACCEPT, "authority_valid",
         "The worker presents its grant and the planner's grant above it, and nothing is "
         "revoked.", R_VALID),
    Spec("tree-parent-revoked-child-presented", TREE, t_parent_revoked, REJECT, "grant_revoked",
         "The organisation revokes the planner's grant at 12:00 and the worker presents its "
         "child grant at 13:00.", R_CASCADE, "tree-child-presented-before-revocation"),
    Spec("tree-child-presented-before-revocation", TREE, t_before_revocation, ACCEPT,
         "authority_valid",
         "The same revocation, and the relying party observed the worker's presentation at "
         "11:00, before it took effect.", R_TIME),
    Spec("tree-sibling-of-revoked-child", TREE, t_sibling, ACCEPT, "authority_valid",
         "The planner revokes the worker's grant and the sibling presents its own grant from "
         "the same planner.", R_CASCADE),
    Spec("tree-grandchild-under-revoked-parent", TREE, t_grandchild, REJECT, "grant_revoked",
         "The organisation revokes the planner's grant and the sub-worker, two levels below, "
         "presents its chain.", R_CASCADE, "tree-chain-valid"),
    Spec("tree-child-revocation-keeps-parent", TREE, t_child_revoked_parent_presents, ACCEPT,
         "authority_valid",
         "The planner revokes the worker's grant and the planner presents its own grant.",
         R_CASCADE),
    Spec("tree-revocation-backdated", TREE, t_backdated, REJECT, "grant_revoked_retroactively",
         "A revocation issued at 14:00 states it took effect at 10:00, and the presentation "
         "was observed at 13:00.", R_BACKDATED, "tree-child-presented-before-revocation"),
    Spec("tree-revocation-without-standing", TREE, t_without_standing, ACCEPT, "authority_valid",
         "The sibling signs a revocation of the worker's grant and the worker presents.",
         R_STANDING),
    Spec("tree-revocation-incomplete", TREE, t_incomplete, REJECT, "revocation_incomplete",
         "The organisation revokes the planner's grant without stating grounds and the worker "
         "presents.", R_INCOMPLETE, "tree-chain-valid"),
    Spec("tree-dispute-open", TREE, t_dispute_open, REJECT, "grant_revoked_dispute_open",
         "The worker, cut off by the revocation of the planner's grant, files a dispute at "
         "12:30 and presents at 13:00 with no resolution.", R_DISPUTE, "tree-chain-valid"),
    Spec("tree-dispute-restored-by-new-grant", TREE, t_restored_by_new_grant, ACCEPT,
         "authority_valid",
         "The planner disputes, the organisation resolves the dispute in its favour and issues "
         "a replacement grant, and the planner presents the replacement.", R_RESTORE),
    Spec("tree-revoked-grant-after-restoration", TREE, t_revoked_chain_after_restoration,
         REJECT, "grant_revoked",
         "After the restoration the planner presents the old, revoked grant.", R_REVOKED_STAYS,
         "tree-dispute-restored-by-new-grant"),
    Spec("tree-cascade-victim-after-restoration", TREE, t_cascade_victim, REJECT,
         "chain_broken",
         "After the restoration the worker presents its old grant under the planner's "
         "replacement grant.", R_CASCADE_RESTORE, "tree-cascade-victim-reissued"),
    Spec("tree-cascade-victim-reissued", TREE, t_cascade_victim_reissued, ACCEPT,
         "authority_valid",
         "The planner re-issues the worker's grant under the replacement and the worker "
         "presents the new chain.", R_CASCADE_REISSUED),
    Spec("tree-dispute-confirmed", TREE, t_dispute_confirmed, REJECT, "grant_revoked",
         "The organisation resolves the worker's dispute by confirming the revocation, and the "
         "worker presents.", R_CONFIRMED, "tree-chain-valid"),
    Spec("tree-resolution-without-standing", TREE, t_resolution_without_standing, REJECT,
         "grant_revoked_dispute_open",
         "The worker signs a resolution of its own dispute that restores the grant, and "
         "presents.", R_RESOLUTION_STANDING, "tree-chain-valid"),
    Spec("tree-conflicting-revocations", TREE, t_conflicting_revocations, REJECT,
         "grant_revoked",
         "The planner revokes the worker's grant from 12:00, the organisation revokes it from "
         "15:00, and the worker presents at 13:00.", R_EARLIEST, "tree-chain-valid"),
    Spec("tree-grant-tampered", TREE, t_grant_tampered, REJECT, "signature_invalid:grant",
         "The worker's grant was edited after the planner signed it.", R_SIGNATURE,
         "tree-chain-valid"),
    Spec("tree-revocation-forged", TREE, t_forged_revocation, ACCEPT, "authority_valid",
         "A revocation of the planner's grant names the organisation and is signed by a key "
         "the registry never bound to it.", R_FORGED),
    Spec("tree-presentation-unattested", TREE, t_unattested, REJECT,
         "signature_invalid:presentation",
         "The worker signs its presentation and the relying party does not.", R_ATTESTED,
         "tree-chain-valid"),
    Spec("tree-chain-skips-a-grant", TREE, t_chain_skips, REJECT, "chain_broken",
         "The sub-worker presents its grant directly under the planner's grant, leaving out "
         "the worker's.", R_CHAIN, "tree-chain-valid"),
    Spec("tree-root-not-trusted", TREE, t_root_not_trusted, REJECT, "chain_broken",
         "The planner issues a top-level grant to the worker on its own authority.", R_ROOT,
         "tree-chain-valid"),
    Spec("tree-record-not-json", TREE, t_malformed, NO_VERDICT, "malformed_record",
         "One record file in the set is not JSON.", R_MALFORMED, "tree-chain-valid"),
    Spec("rereg-linked-successor", REREG, r_linked, ACCEPT, "authority_valid_via_link",
         "agent-v1 is re-registered as agent-v2 with a link signed by both keys and the "
         "registry, agent-v1 is retired, and agent-v2 presents agent-v1's grant.", R_LINK),
    Spec("rereg-no-link", REREG, r_no_link, REJECT, "presenter_not_delegate",
         "agent-v2 presents agent-v1's grant and no link names them.", R_NO_LINK, REREG_TWIN),
    Spec("rereg-link-signed-by-wrong-key", REREG, r_wrong_key, REJECT, "signature_invalid:link",
         "The link's agent-v1 signature is made with agent-v2's key.", R_LINK_KEY, REREG_TWIN),
    Spec("rereg-link-not-registry-attested", REREG, r_unattested_link, REJECT,
         "signature_invalid:link",
         "The link carries both agents' signatures and not the registry's.", R_LINK_REGISTRY,
         REREG_TWIN),
    Spec("rereg-two-old-one-new", REREG, r_merge, REJECT, "link_conflict",
         "agent-v1 and a second agent, agent-b-v1, are both linked to agent-v2, which presents "
         "agent-v1's grant.", R_MERGE, REREG_TWIN),
    Spec("rereg-one-old-two-new", REREG, r_fork, REJECT, "link_conflict",
         "agent-v1 is linked to agent-v2 and to agent-v2b, and agent-v2 presents.", R_FORK,
         REREG_TWIN),
    Spec("rereg-link-after-old-revoked", REREG, r_link_after_revoked, REJECT,
         "link_old_inactive",
         "The registry revokes agent-v1 for key compromise at 10:05 and a link to agent-v2 is "
         "made at 10:15.", R_LINK_INACTIVE, REREG_TWIN),
    Spec("rereg-chain-old-middle-new", REREG, r_chain, ACCEPT, "authority_valid_via_link",
         "agent-v1 is linked to agent-v2, agent-v2 to agent-v3, and agent-v3 presents "
         "agent-v1's grant.", R_LINK_HOPS),
    Spec("rereg-chain-middle-revoked", REREG, r_chain_middle_revoked, REJECT,
         "link_old_inactive",
         "The registry revokes agent-v2 before the agent-v2 to agent-v3 link is made, and "
         "agent-v3 presents.", R_LINK_HOPS, "rereg-chain-old-middle-new"),
    Spec("rereg-old-presents-after-retirement", REREG, r_old_after_retirement, REJECT,
         "presenter_inactive",
         "agent-v1 presents its own grant after the registry retired it.", R_PRESENTER,
         "rereg-old-presents-before-retirement"),
    Spec("rereg-old-presents-before-retirement", REREG, r_old_before_retirement, ACCEPT,
         "authority_valid",
         "agent-v1 presents its own grant after the link and before its retirement.",
         R_BEFORE_RETIRE),
    Spec("rereg-revocation-follows-link", REREG, r_revocation_follows, REJECT, "grant_revoked",
         "The organisation revokes agent-v1's grant and agent-v2 presents it through the link.",
         R_FOLLOWS, REREG_TWIN),
    Spec("recovery-regrant", RECOVERY, rc_regrant, ACCEPT, "authority_valid",
         "The agent-v1 key is lost, the registry retires agent-v1, the registry and the "
         "organisation sign a recovery record to agent-v2, and the organisation grants agent-v2 "
         "anew, which agent-v2 presents.", R_RECOVERY_REGRANT),
    Spec("recovery-grant-not-carried", RECOVERY, rc_grant_not_carried, REJECT,
         "presenter_not_delegate",
         "After the same recovery, agent-v2 presents agent-v1's grant.", R_RECOVERY_NO_GRANT,
         RECOVERY_TWIN),
    Spec("recovery-registry-only", RECOVERY, rc_registry_only, REJECT,
         "signature_invalid:recovery",
         "The recovery record carries the registry's signature and not the organisation's, and "
         "agent-v2 presents its new grant.", R_RECOVERY_SIGNERS, RECOVERY_TWIN),
    Spec("recovery-software-mismatch", RECOVERY, rc_software_mismatch, REJECT,
         "recovery_mismatch",
         "The registry registered agent-v2 with a software attestation digest that differs from "
         "agent-v1's, and agent-v2 presents its new grant.", R_RECOVERY_MATCH, RECOVERY_TWIN),
    Spec("recovery-after-compromise-no-revival", RECOVERY, rc_compromise_no_revival, REJECT,
         "presenter_not_delegate",
         "The registry revokes agent-v1 for key compromise, a recovery record names agent-v2, "
         "and agent-v2 presents agent-v1's grant.", R_RECOVERY_NO_REVIVAL,
         "recovery-after-compromise-regrant"),
    Spec("recovery-after-compromise-regrant", RECOVERY, rc_compromise_regrant, ACCEPT,
         "authority_valid_with_history",
         "The registry revokes agent-v1 for key compromise, a recovery record names agent-v2, "
         "and the organisation grants agent-v2 anew, which agent-v2 presents.",
         R_RECOVERY_HISTORY),
    Spec("recovery-history-follows", RECOVERY, rc_history_follows, ACCEPT,
         "authority_valid_with_history",
         "agent-v1's grant was revoked, agent-v1 disputed the revocation and the organisation "
         "confirmed it; after the key is lost and recovered to agent-v2, agent-v2 presents a new "
         "grant.", R_RECOVERY_HISTORY),
    Spec("recovery-unclaimed-succession", RECOVERY, rc_unclaimed_succession, ACCEPT,
         "authority_valid_with_history",
         "agent-v1 left adverse records and was retired; the organisation registers the same "
         "software as agent-v2 and asks for no continuity, the registry records the succession, "
         "and agent-v2 presents a new grant.", R_SUCCESSION),
    Spec("recovery-unclaimed-unrecorded", RECOVERY, rc_unclaimed_unrecorded, REJECT,
         "succession_unrecorded",
         "The same re-registration, and the registry records no succession; agent-v2 presents a "
         "new grant.", R_SUCCESSION_UNRECORDED, "recovery-unclaimed-succession"),
    Spec("recovery-new-agent-asserted", RECOVERY, rc_new_agent_asserted, ACCEPT,
         "authority_valid_with_history_contested",
         "After the registry records the succession, the organisation asserts that agent-v2 is "
         "a new agent, and agent-v2 presents a new grant.", R_NEW_AGENT),
    Spec("recovery-successor-responsible", RECOVERY, rc_successor_responsible, ACCEPT,
         "authority_valid_with_history",
         "The operator responsible for agent-v1 hands its agents to a successor operator; the "
         "agent-v1 key is lost, the successor registers the same software as agent-v2 and signs "
         "the recovery with the registry, and agent-v2 presents a new grant.",
         R_SUCCESSOR_RESPONSIBLE),
    Spec("recovery-successor-responsible-unrecorded", RECOVERY, rc_successor_unrecorded, REJECT,
         "recovery_mismatch",
         "The successor operator signs the recovery, and no responsible-succession record hands "
         "agent-v1 to it.", R_SUCCESSOR_UNRECORDED, "recovery-successor-responsible"),
    Spec("subagent-parent-active", SUBAGENT, sa_parent_active, ACCEPT, "authority_valid",
         "agent-v1 spawns sub-agent-v1, the registry registers it with agent-v1 as its parent, "
         "and sub-agent-v1 presents its grant under agent-v1's while agent-v1 is active.",
         R_SUB_ACTIVE),
    Spec("subagent-parent-retired", SUBAGENT, sa_parent_retired, REJECT, "parent_inactive",
         "The registry retires agent-v1 at 12:00, and sub-agent-v1 presents the same unrevoked "
         "grants at 13:00.", R_SUB_LIFESPAN, "subagent-parent-active"),
    Spec("subagent-respawned-after-parent-recovery", SUBAGENT, sa_respawned_after_recovery,
         ACCEPT, "authority_valid_with_history",
         "The registry revokes agent-v1 for key compromise and the organisation recovers it to "
         "agent-v2; agent-v2 spawns sub-agent-v2 from the same sub-agent software, the registry "
         "records the succession from sub-agent-v1, and sub-agent-v2 presents new grants from "
         "the organisation and agent-v2.", R_SUB_RESPAWN),
    Spec("subagent-not-carried-by-parent-recovery", SUBAGENT, sa_not_carried_by_recovery,
         REJECT, "parent_inactive",
         "After the same recovery, sub-agent-v1 presents its grant under agent-v1's.",
         R_SUB_NOT_CARRIED, "subagent-respawned-after-parent-recovery"),
    Spec("subagent-succession-history-only", SUBAGENT, sa_succession_history, ACCEPT,
         "authority_valid_with_history",
         "agent-v1 revoked sub-agent-v1's grant and confirmed the revocation over sub-agent-v1's "
         "dispute; agent-v1 is retired at redeployment, the registry records the successions to "
         "agent-v2 and sub-agent-v2, and sub-agent-v2 presents new grants.", R_SUB_HISTORY),
    Spec("subagent-succession-grant-not-carried", SUBAGENT, sa_succession_grant_not_carried,
         REJECT, "presenter_not_delegate",
         "After the same successions, sub-agent-v2 presents the grants made to agent-v1 and "
         "sub-agent-v1.", R_SUB_NO_GRANT, SUBAGENT_HISTORY_TWIN),
    Spec("subagent-respawn-unrecorded", SUBAGENT, sa_succession_unrecorded, REJECT,
         "succession_unrecorded",
         "The same redeployment, and the registry records no succession from sub-agent-v1 to "
         "sub-agent-v2; sub-agent-v2 presents new grants.", R_SUB_UNRECORDED,
         SUBAGENT_HISTORY_TWIN),
    Spec("subagent-parent-deprovisioned", SUBAGENT, sa_parent_deprovisioned, REJECT,
         "parent_inactive",
         "The registry revokes agent-v1's identifier at 12:00, after a distrust signal, and "
         "sub-agent-v1 presents the same unrevoked grants at 13:00.", R_SUB_DEPROVISIONED,
         DEPROVISIONING_TWIN),
    Spec("subagent-presented-before-deprovisioning", SUBAGENT, sa_presented_before_deprovisioning,
         ACCEPT, "authority_valid",
         "The same revocation of agent-v1's identifier, and the relying party observed "
         "sub-agent-v1's presentation at 11:00, before it took effect.",
         R_SUB_BEFORE_DEPROVISIONING),
    Spec("subagent-deprovisioned-at-observed-instant", SUBAGENT,
         sa_deprovisioned_at_observed_instant, REJECT, "parent_inactive",
         "The same revocation of agent-v1's identifier, and the relying party observed "
         "sub-agent-v1's presentation at 12:00, the instant it took effect.",
         R_SUB_DEPROVISIONED_INSTANT, DEPROVISIONING_TWIN),
    Spec("subagent-grandchild-of-deprovisioned", SUBAGENT, sa_grandchild_of_deprovisioned,
         REJECT, "parent_inactive",
         "The registry revokes agent-v1's identifier, and a sub-agent of sub-agent-v1 presents "
         "its chain at 13:00.", R_SUB_GRANDCHILD, DEPROVISIONING_TWIN),
    Spec("reassign-old-record-resolves", REASSIGN, ra_old_record_resolves, ACCEPT,
         "authority_valid",
         "agent-v1 presents its grant at 11:00; the registry retires agent-v1 at 12:00 and "
         "registers the same identifier to a new key at 12:30, and the relying party judges the "
         "presentation after that.", R_REASSIGN_OLD_RECORD),
    Spec("reassign-new-holder-presents", REASSIGN, ra_new_holder_presents, REJECT,
         "presenter_inactive",
         "After the same reassignment, the new holder of agent-v1 presents agent-v1's grant "
         "at 13:00.", R_REASSIGN_RETIRED, REASSIGN_TWIN),
    Spec("reassign-new-holder-at-retirement-instant", REASSIGN,
         ra_new_holder_at_retirement_instant, REJECT, "presenter_inactive",
         "The registry retires agent-v1 and registers the identifier to a new key at 12:00, "
         "and the new holder presents agent-v1's grant at 12:00.", R_REASSIGN_INSTANT,
         REASSIGN_TWIN),
)


def policy() -> dict[str, Any]:
    return {
        "payload_type": PAYLOAD_TYPE,
        "registry_key": {"keyid": keyid(REGISTRY), "public_key": _b64(public_raw(REGISTRY))},
        "relying_party_key": {"keyid": keyid(RELYING_PARTY),
                              "public_key": _b64(public_raw(RELYING_PARTY))},
        "roots": [ORG],
    }


def _write_case(root: Path, name: str, c: Case) -> dict[str, str]:
    directory = root / "cases" / name
    directory.mkdir(parents=True, exist_ok=True)
    for stale in directory.iterdir():
        stale.unlink()
    files: dict[str, bytes] = dict(c.records)
    files["presentation.json"] = c.presentation
    files["case.json"] = _pretty({"policy": policy(), "records": [n for n, _ in c.records],
                                  "presentation": "presentation.json"})
    for file, data in files.items():
        (directory / file).write_bytes(data)
    return {file: _sha(data) for file, data in sorted(files.items())}


def _index(entries: list[dict[str, Any]], digest: str) -> bytes:
    lines = [
        "# Delegation lifecycle cases", "",
        "Generated by `gen_vectors.py`. Do not edit: every regeneration rewrites it.", "",
        f"Suite: `{SUITE}`. Payload type: `{PAYLOAD_TYPE}`", "",
        f"Registry test keyid: `{keyid(REGISTRY)}`", "",
        f"Relying party test keyid: `{keyid(RELYING_PARTY)}`", "",
        f"Corpus digest: `{digest}`", "",
    ]
    titles = {TREE: "Revocation across a delegation tree", REREG: "Re-registration",
              RECOVERY: "Recovery after a lost or compromised key",
              SUBAGENT: "Sub-agents bound to the parent's lifespan",
              REASSIGN: "Reassignment of a retired identifier"}
    for family in (TREE, REREG, RECOVERY, SUBAGENT, REASSIGN):
        lines += [f"## {titles[family]}", "",
                  "| id | outcome | reason | situation | rule |",
                  "| --- | --- | --- | --- | --- |"]
        for e in entries:
            if e["set"] != family:
                continue
            x = e["expected"]
            lines.append(f"| `{e['id']}` | {x['decision']} | `{x['reason']}` | "
                         f"{e['description']} | {e['rule']} |")
        lines.append("")
    return ("\n".join(lines)).encode()


def generate(root: Path = ROOT) -> dict[str, Any]:
    """Write every case, the manifest and the index."""
    entries = []
    for spec in CASES:
        c = Case()
        spec.build(c)
        entry: dict[str, Any] = {
            "id": spec.name, "set": spec.family, "path": f"cases/{spec.name}",
            "files": _write_case(root, spec.name, c), "description": spec.situation,
            "rule": spec.rule, "expected": {"decision": spec.decision, "reason": spec.reason},
        }
        if spec.decision != ACCEPT:
            entry["twin"] = spec.twin
        entries.append(entry)
    digest = _sha(_pretty(entries))
    manifest = {"suite": SUITE, "payloadType": PAYLOAD_TYPE, "vectors": entries,
                "registryKeyid": keyid(REGISTRY), "relyingPartyKeyid": keyid(RELYING_PARTY),
                "corpusDigest": digest}
    verdict_words = [entry["expected"]["decision"] for entry in entries]
    manifest["counts"] = {word: verdict_words.count(word) for word in sorted(set(verdict_words))}
    import sys
    from pathlib import Path as _Path

    sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
    from comparison_declarations import declared
    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_pretty(manifest))
    (root / "INDEX.md").write_bytes(_index(entries, digest))
    return manifest


if __name__ == "__main__":
    generate()
