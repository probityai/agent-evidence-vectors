# Proposed text for draft-gilda-audit-agent-audit-record-05: the dating check of a record that cannot be read

Change text for the next revision of Section 4.7.1, one sentence of Section 4.6 and one row of
Appendix B. The dating check compares the retention entry with the record's `issuedAt`. When the
record cannot be read there is no `issuedAt` to compare. The Appendix B row of revision 04 for `X15`
prints the entry malformed, and no section of that revision states a rule that makes it so: Section
4.7.1 lists conditions on the entry, and the entry of `X15` meets none of them. The fault is in the
record, whose own verdict already says so.

Proposed text for Section 4.7.1, as a paragraph after the list of conditions that make an entry
malformed:

> When the record cannot be read, the dating check of a retention entry that parses under
> Section 4.1 is not evaluated. A record cannot be read when its envelope's payloadType is not the
> one Section 4.4 gives, when its payload does not parse under Section 4.1, or when its predicate
> carries no issuedAt that is an [RFC3339] date-time. A verifier that reports a dating result then
> reports the check as not evaluated and the delegation root as not established (vector X15). It
> applies none of the conditions that this section, Section 4.6 and Section 4.7 place on the entry,
> and MUST NOT report the entry as well formed or malformed, or the record as dated, even where an
> anchor validates over envelopeDigest.

Proposed text for the relying-party sentence of Section 4.7.1, in place of "on a malformed entry or
on an entry in which no anchor of origin retainer validates":

> on a malformed entry, on an entry whose dating check was not evaluated, or on an entry in which
> no anchor of origin retainer validates

Proposed text for the sentence of Section 4.6 that introduces the check, in place of "A verifier
that holds a retained record (Section 4.7) applies one more check, the dating check":

> A verifier that holds a retained record (Section 4.7) that can be read (Section 4.7.1) applies one
> more check, the dating check

Proposed text for the verdict column of row `X15` in Appendix B, in place of "record malformed,
entry malformed":

> record malformed, dating not evaluated

The record's verdict does not change: it is malformed under Section 4.6.

The rule costs something. An anchor is over `envelopeDigest`, so it can validate beside a record
that cannot be read and show when those bytes existed. Several conditions on the entry also need no
`issuedAt`: `receivedAt` beside `received` of `false`, a received record with no anchor of origin
`retainer`, a `receivedAt` later than the retention time, a retention time later than `receivedAt`
by more than `anchorWithin`, an `envelopeDigest` of another envelope, and a delegation-root element
whose digest differs, where `delegation.rootDigest` can still be read. The proposed text reports
none of these, and no date, so that one unreadable record has one dating result.

In the corpus the result is `not-evaluated` in the member `entry` of a retained member's dating
result: `expected.dating.entry` in the manifest entry, and `dating.entry` in a verifier's answer.
`datedAt` and `receipt` are absent.

The reference readers do not hold an entry to the whole profile of Section 4.1. Beside a record that
cannot be read, both report an entry that carries a number such as 0.5 as not evaluated, and for an
entry nested past 128 levels or holding invalid UTF-8 the Python reader reports it malformed and the
Go reader not evaluated.

The member that tests this text is `X15`. Its bytes and its identifier do not change. Through
v0.41.0 it was a published member and declared the entry malformed, as Appendix B prints it. It now
declares the dating check not evaluated and is labelled proposed, because no published revision
states that result, so a verifier of revision 04 is not scored on it. `FR2` was handled another way:
a sentence of revision 04 states its result, so `FR2` keeps it and `FR28` tests the proposed one on
bytes of its own.

The cases beside it are left as they are. `X16`, a retained member with no retention entry, keeps
its result. A record that parses and is malformed for another reason, such as a signature that does
not verify, is still dated by the reference readers. Section 4.6 says that nothing further is read
from a statement whose signature does not verify, and Section 4.8 says the same of a Statement whose
`_type` is another value. The readers also date a record whose `hashAlgorithm` they do not know,
taking `envelopeDigest` under SHA-256. Whether the dating check of any of the three should be
evaluated is an open question that this text does not settle.

The question about `X15` was raised by robertolocatelli81-dev in
[#625](https://github.com/probityai/agent-evidence-vectors/issues/625), point 5.
