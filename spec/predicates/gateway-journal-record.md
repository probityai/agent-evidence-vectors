# Gateway journal record

- Type URI (clear form): `https://probityai.github.io/agent-evidence-vectors/predicate/v1/gateway-journal-record`
- Type URI (sealed form): `https://probityai.github.io/agent-evidence-vectors/predicate/v1/gateway-journal-record-sealed`
- Corpus: `corpora/vectors-gateway-revocation-replay/`, suite `gateway-revocation-replay/v1`, revision 1
- Reference reader: `packaging/agent_evidence_vectors/gatewayreplay.py`
- Status: draft. The words MUST, MUST NOT and MAY are used as in RFC 2119.

A gateway that enforces a signed revocation list in front of a tool server writes one
journal per tenant. This document defines the members of that journal a third party needs
to replay its revocation records against its decision and outcome records, and the replay
itself. It does not define the gateway's other members: every member this document does
not name is opaque, and its presence, absence or value never changes a replay verdict.

The two type URIs name two forms of one record, not two versions. In the clear form every
member is signed as written. In the sealed form the personal members are sealed under keys
a custodian holds, using the record envelope v2 construction of the public
`probity_records.erasure` module (keyed commitments and pseudonyms per leaf, ciphertexts
held outside the journal); this document references that construction and does not restate
it.

## 1. The journal

A journal is a file of lines, each ending in one line feed (0x0A). Every line is a DSSE
envelope, written as one JSON object with exactly the members `payload` (standard base64
with padding, canonical spelling), `payloadType` (`application/vnd.in-toto+json`) and
`signatures` (exactly one entry `{keyid, sig}`). The signature is Ed25519 over the DSSE
pre-authentication encoding of the payload type and the payload bytes. `keyid` is a hint;
a reader verifies under the keys it pins.

The payload is the RFC 8785 (JCS) form of an in-toto Statement v1 with exactly one subject
`{name, digest: {sha256}}`, a `predicateType` that is one of the two URIs above, and a
predicate. A payload that is not exactly the JCS form of what it parses to is malformed.
Every JSON text is I-JSON: UTF-8, no repeated member, integers only and within
-(2^53 - 1) to 2^53 - 1, no lone surrogate, nesting at most 64 levels, a line at most 1 MiB.

Every predicate carries the structure members:

| Member | Type |
|---|---|
| `contract_version` | string |
| `tenant_id` | string, the same on every line |
| `sequence` | integer, 1 on the first line and one more on each line after |
| `previous_record_sha256` | 64 lowercase hex: SHA-256 of the previous line's bytes (without its line feed), 64 zeros on the first line |
| `recorded_at` | `YYYY-MM-DDTHH:MM:SS.ffffffZ`, the writer's clock |
| `record_kind` | one of `admission`, `approval`, `approval_vote`, `credential_echo`, `credential_release`, `decision`, `degradation`, `outcome`, `promotion`, `release_refusal`, `revocation`, `revocation_refusal`, `summary`, `token_grant_receipt` |
| `signing_window` | optional object, opaque in this revision |

A writer that restarts after a torn write removes the torn bytes (no signature covers them)
before it appends. It never terminates them with a line feed or links a record to them.

One journal is in one form: every line carries the same predicate type. A line's digest is
the SHA-256 of its bytes without its line feed; an outcome binds its decision by that
digest.

The statement subject is what the statement is about, and it is bound to the record that
carries it. Every subject digest is exactly `{sha256: <64 lowercase hex>}`; otherwise the
line is `record_malformed:statement`. Beyond that shape:

| Kind | Form | `subject[0].name` | `subject[0].digest.sha256` |
|---|---|---|---|
| `decision` | clear | `intent.action_id` | SHA-256 of the JCS bytes of `intent` |
| `outcome` | clear | the action id of the decision it binds | `decision_record_sha256` |
| `revocation` | both | not read | `list_digest` without its `sha256:` prefix |
| every kind | sealed | `probity-record/<erasure.leaf>` | for a decision and an outcome, the envelope v2 subject commitment, not read here |
| `outcome` | sealed | equal to the name of the decision it binds: an outcome carries its decision's leaf | as above |
| other kinds | clear | not read | shape only |

A name or digest the table reads that disagrees with the record is
`record_malformed:subject` (deny). An outcome whose name is not the name of the decision its
`decision_record_sha256` binds fails `outcome_binding` with `outcome_names_another_call`.
With the decision bound to its intent and the outcome bound to its decision, every action
id the replay compares is signed in one place. A sealed line's subject commitment needs the
subject key, so a sealed binding rests on the leaf name.

## 2. The members the replay reads

### 2.1 `decision`

| Member | Type |
|---|---|
| `verdict` | string; reported, never judged |
| `forwarded` | boolean: the gateway signed that it would forward the call |
| `intent` | clear form: an object with a string `action_id`, the call's action id |
| `principals.agent.clientId` | optional string (clear form) |
| `revocation` | absent or null (no revocation gate saw the call), a gate refusal, or an admission |

A gate refusal is an object with a string `refusal`; its other members (`list_seq`,
`list_digest`, `label`, `pending_list_seq`, `effect`, `evaluable`, `fault`) describe the
gate's state and are not judged. A refused call is never a forward.

An admission is an object with `list_seq` (integer at least 1: the list in force when the
call was admitted), `list_digest` (`sha256:` and 64 hex: that list's digest), `effect`
(string) and `subjects`: an object with exactly the members `agents`, `streams`, `grants`,
`sponsors` and `builds`, each an array of strings, naming every subject the call answers to
under the list kinds `agent`, `stream`, `grant`, `sponsor` and `build`. The subjects are the
gateway's own report of what the call answered to. Each id is in the one form its list kind
holds: a `grant` id is 64 lowercase hex; an `agent`, `stream`, `sponsor` or `build` id is 1 to
512 printable ASCII characters without a space. A list can revoke an id only in its kind's
form, so an id outside it could never meet a revocation; it is
`record_malformed:revocation.subjects`, in the clear form and in a disclosed sealed form
alike. A list entry outside its kind's form is `revocation_list_shape`.

In the sealed form `intent` (whose `action_id` member is the action id) and
`revocation.subjects` are sealed with a keyed commitment each (`erasure.commitments`
carries `intent` and, for an admission, `revocation.subjects`), and `principals` is
pseudonymised. Every other member above is kept in clear.

### 2.2 `outcome`

| Member | Type |
|---|---|
| `decision_record_sha256` | 64 hex: the digest of the decision line it binds |
| `effect_knowledge` | string; reported, never judged |
| `released` | boolean: true when the gate opened the call's forward, so bytes may have left; false is a claim that nothing left |
| `committed_under` | `{list_seq, list_digest}`: present exactly when `released` is true and the journal is gated; the list the gate committed the forward under |
| `revocation` | absent, or `{in_flight: true, state, effect, list_seq}` (a list marked the call in flight and its answer was withheld; `list_seq` is reported, not judged), or `{before_release: true, list_seq}` (only when `released` is false: the list that refused the call before release) |

### 2.3 `revocation`

| Member | Type |
|---|---|
| `list_seq`, `list_digest` | the list this record is about |
| `label` | `pending` (the gateway began the list: admissions for its subjects close, and every in-flight call of a revoked subject is marked) or `revoked for new admissions` (the list is installed) |
| `effect` | string |
| `revoked_in_flight` | array of action ids: every call the list's begin marked, cumulative over a pending list it superseded |

A gateway MUST write a begin record before any outcome its mark affects, and MUST append
an install record only after the install. So the begin record is the fence instant, and an
install record standing before a line was installed before that line was appended.

### 2.4 The sealed form

A sealed predicate keeps the structure members and the kept members above, and carries
`erasure`: the envelope v2 block (`format` `probity-record-envelope/v2`, a 32-hex `leaf`,
`classes`, `roles`, `commitments`, `pseudonyms`, `ciphertexts`, and `subjectRole` when the
record has a data subject). A kept member of an object the schema splits is signed under its
dotted path (`revocation.list_seq`, `committed_under.list_digest`); a reader reads it as the
clear form nests it. A sealed journal is replayed in full only with the disclosures that
open the sealed members it reads (section 4).

## 3. Inputs

An auditor holds, beside the journal:

- `lists.json`: the signed revocation list chain the gateway enforced, in the
  `predicate/v2/revocation-list` delta form, from seq 1. It is folded under the pinned root
  key ids by that format's rules; a chain that fails the fold refuses the replay with the
  fold's code.
- `trust.json`: `journalKeys` (non-empty array of base64 raw Ed25519 keys a line may verify
  under), `revocationRoots` (non-empty array of 64-hex root key ids), `maxApplySeconds`
  (integer, 1 to 2^53 - 1: how long after a list's `issuedAt` a gateway may still forward
  without having taken the list up; the replay compares instants as exact integers of
  microseconds, so every value in range and every instant of years 0001 to 9999 is judged),
  and optional `journalHead` (`{count, sha256}`: a head
  taken from outside the journal, such as a checkpoint).
- `opened.json`, for a sealed journal: an object mapping a decision line's digest to an
  array of disclosures `{leaf, path, value, fieldKey}` with `path` `intent` or
  `revocation.subjects`. A disclosure holds when `leaf` is the line's leaf and
  HMAC-SHA256 under the 32-byte `fieldKey` over the JCS bytes of `value` is the line's
  commitment for `path`. It needs no subject key, so a disclosure made before a key is
  destroyed still holds after.

## 4. The replay

### 4.1 Reading the inputs

The replay judges only a journal it can read whole under a pinned key and a chain it can
fold; anything else is refused with the first defect, in this order, and no face runs:

1. `trust.json` malformed: `trust_malformed:<member>` (not established).
2. No `lists.json`, or one that holds no list: `revocation_chain_not_pinned` (the chain
   holds at least one list); a chain that fails the fold: the fold's
   code (`revocation_list_shape`, `revocation_list_signer_not_a_root`,
   `revocation_list_signature_unverified`, `revocation_list_other_chain`,
   `revocation_list_rollback`, `revocation_list_gap`, `revocation_list_previous_mismatch`,
   `revocation_list_time_reversed`, `revocation_entry_from_future`,
   `revocation_entry_repeated`) (not established: the auditor's input). A journal file that
   is missing or cannot be read: `journal_not_supplied` (not established).
3. Bytes after the last line feed are a torn tail and are set aside. With `journalHead`,
   fewer complete lines than `count`, or a line `count` whose digest is not `sha256`, is
   `journal_truncated` (deny); only the first `count` lines are judged and the rest is
   reported, not judged. The last judged line, when it is not I-JSON or is over 1 MiB, is
   set aside like a torn tail (a write torn as the writer crashed): the faces run over the
   lines before it, and it answers `record_unreadable` (4.4).
4. Each judged line in order: not I-JSON or over 1 MiB and not the last judged line,
   `record_unreadable_within_chain`, whether or not the next line links to its bytes (the
   writer rule of section 1); not one signed envelope verifying under a pinned key,
   `record_signature_unverified`; a payload that is not JCS I-JSON,
   `record_malformed:payload`; not a Statement of the shape above,
   `record_malformed:statement`; a type other than the two URIs (compared byte for byte
   under the recognised hosts, so another case or an unpublished `urn:` type is refused),
   `predicate_type_unpublished`; another form or tenant than line 1, `journal_mixed`; a
   structure member of the wrong type, `record_malformed:<member>`; a sequence out of turn,
   `chain_seq_gap`; a previous digest that is not the previous line's, `chain_broken`; a
   kind outside the vocabulary, `record_kind_unknown`; a read member absent or of the wrong
   type, `record_malformed:<member>`; a subject the table of section 1 binds that disagrees
   with its record, `record_malformed:subject`. All of these deny. Lines after the first
   defect are not read.
5. A journal with no decision carrying a `revocation` block and no `revocation` record
   claims no revocation enforcement: `journal_not_gated` (not established). In a gated
   journal, a forwarded decision without an admission is `record_malformed:revocation` and
   a released outcome without `committed_under` is `record_malformed:committed_under`
   (deny). An unforwarded decision without a block is a call refused before the gate was
   asked, and is not malformed.
6. A list sequence number a judged line names (a record's, an admission's, a
   `committed_under` or a `before_release`) beyond the chain's head is not a refusal: the
   auditor's chain is stale, every face still runs over every judged line, and each reads
   such a list through its known lower bound (4.2). It answers
   `revocation_chain_behind_journal` (4.4). A `revocation` record of a seq the chain holds
   whose digest is not the chain's at that seq: `revocation_record_digest_not_in_chain` (deny; an input refusal
   that judges no line, unlike the `currency` face's `list_digest_not_in_chain`, which
   names a digest a decision or an outcome carries).
7. A disclosure that does not hold, or names no sealed decision line:
   `opened_subjects_not_committed` (deny).

### 4.2 The rule

Journal order decides, never `recorded_at`. At a line n, B(n) is the set of subjects
revoked by the chain folded to the newest list whose `revocation` record, of either label,
stands before n; I(n) is the `list_seq` of the newest list whose `revoked for new
admissions` record stands before n. A forward is a decision with `forwarded: true` and an
admission; a refusal never is, whatever its `verdict` says. An outcome is bound to the
decision line its `decision_record_sha256` names.

B(n) and I(n) for a list k beyond the chain's head are read through its known lower bound,
the head's revoked set. The fold is cumulative and `revocation_entry_repeated` refuses a
re-add, so every list the chain may later hold at seq k revokes a superset of it. A check
that fails on the lower bound fails on every such list and is `failed`. A check that reads
such a list and passes is not established, and marks its face `not_checked`, never
`verified`. A digest of a list beyond the head is unknown, so `list_digest_not_in_chain` is
never failed for it, and a `before_release` list beyond the head is never found to revoke
no subject (a larger list may); both mark their face `not_checked`. `latency` counts a
record of a seq beyond the head as taking up every chain list; a check that passes only
through such a record marks `latency` `not_checked`.

**A call is forwarded or relayed at line n only if B(n) revokes nothing it answers to and it
was committed under list I(n) or later; a call that a begin catches in flight is named by
that begin, and its outcome is withheld.**

The rule claims admission fencing only. It never claims the tool server did not act.

### 4.3 The faces

| Face | Fails when | Code |
|---|---|---|
| `outcome_binding` | an outcome's digest names no earlier decision line; its subject names another call than the decision it binds (section 1); it binds a decision with `forwarded: false`; a second outcome binds one decision | `outcome_unbound`, `outcome_names_another_call`, `outcome_without_forward`, `outcome_repeated` |
| `signer_key` | a line verifies under a journal key that the list of I(n) (the fold through it) revokes as kind `key`, or that a list whose apply deadline (`issuedAt` plus `maxApplySeconds`) is earlier than the line's `recorded_at` revokes, whatever the journal records: a begin without an install satisfies `latency` but never stops a revoked key | `signer_key_revoked` |
| `currency` | a forward's admission digest is not the chain's at its seq, or no `revocation` record of its seq stands before it; a released outcome's `committed_under` digest is not the chain's, no record of its seq stands before the outcome, its seq is below I(d) of its decision d, or the chain folded to its seq revokes a subject of d | `list_digest_not_in_chain`, `list_not_journalled`, `committed_under_superseded_list`, `committed_under_revoking_list` |
| `admission` | a forward d whose subjects meet B(d), unless its bound outcome says `released: false` (the exemption needs that outcome among the judged lines); an outcome's `before_release` list has no `pending` record before the outcome, or its fold revokes no subject of the call | `forwarded_after_revocation`, `release_refusal_unfounded` |
| `enumeration` | at a `pending` record b of list L, a forward before b with no outcome before b, whose subjects the chain folded to L revokes, is not in b's `revoked_in_flight` | `in_flight_not_named` |
| `relay` | an outcome after a `pending` record b, of a call b names, has neither `revocation.in_flight: true` nor `released: false` | `relayed_after_revocation` |
| `latency` | for a list k, a forward or a released outcome (whatever its `revocation` block: bytes left the gate when it opened the forward) whose `recorded_at` is later than k's `issuedAt` plus `maxApplySeconds`, with no `revocation` record of seq k or later before it (`recorded_at` is the writer's own clock, used only to convict the writer) | `list_not_applied` |
| `agent_subject` | clear form: a decision with an admission whose `principals.agent.clientId` is a non-empty string not in `subjects.agents`; otherwise the face does not apply to the line, and it never applies in the sealed form | `subjects_omit_agent` |

The converse of `enumeration` is not a rule: a call admitted before the mark may reach its
decision line after the begin, or never write one. Each named action id with no decision
line anywhere is counted (`namedWithoutDecision`), never a failure.

### 4.4 The verdict

Each face reports `verified`, `failed`, `not_checked` (a check it must make reads a sealed
member no disclosure opened) or, for `agent_subject`, `not_applicable`. The verdict is:

- `deny` with the code of the first failure in line order, a line's faces judged in the
  order `outcome_binding`, `signer_key`, `currency`, `admission`, `enumeration`, `relay`,
  `latency`, `agent_subject`, and within a face in the order its codes are listed;
- otherwise `not_established` with the first reason that holds, in this order:
  `record_unreadable` when the last judged line was set aside (with no `revocation` block and
  no record in the lines before it, the unread line may hold the gate: `judgedLines` 0 and
  every face `not_checked`), `revocation_chain_behind_journal` when a judged line names a list
  beyond the chain's head, `torn_tail` when a torn tail was set aside and no head was pinned,
  `faces_not_checked` when a face is `not_checked`;
- otherwise `allow` with `replay_consistent`.

A deny wins: an unreadable last line, a list beyond the chain's head, a torn tail or a
sealed journal without disclosures still denies a failure in what was checked, wherever the
line it cannot judge stands.

A verifier that fails inside itself answers `not_established` with reason `reader_fault`,
every face `not_checked` and `judgedLines` 0, and exits 2; it never exits without printing
an answer. No case expects `reader_fault`: a conforming verifier never gives it.

The answer is one JSON object: `decision`, `reason`, `faces` (every face and its status),
`judgedLines` (complete lines the faces ran over, 0 when refused before them) and
`namedWithoutDecision`. A verifier exits 0 for `allow`, 1 for `deny` and 2 for
`not_established`.

Monotonicity. Adding a `revocation` record before a forward never turns a deny into allow,
except a deny whose only failures are `list_not_journalled` or `list_not_applied` for that
record's list, or `release_refusal_unfounded` that the added begin now founds. A
`signer_key_revoked` from an apply deadline is not lifted by any record. Removing a
record carries no such guarantee: it lowers B and I, so it can lift an obligation.
Replacing a list beyond the chain's head by any list the chain may later hold at that seq
never turns a deny into allow.

## 5. Out of scope in this revision

Window keys certified under a record root (`signing_window` certificates) are not
verified: an auditor pins the journal keys it accepted. Whether the tool server acted is
not judged. The members this document does not name are not defined here.
