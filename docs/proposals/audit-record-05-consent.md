# Proposed text: the consent a call relied on

An optional member beside `dataSubject` ([audit-record-04-data-subject.md](audit-record-04-data-subject.md)).
The predicate URI does not change. A record without `consent` is judged as before. The rows below
are proposed, not yet generated.

## 1. Why

GDPR Article 7(1) requires a controller relying on consent to be able to demonstrate it. Article
6(1)(a) ties consent to specific purposes. Article 7(3) and PIPEDA principle 4.3.8 let the person
withdraw it. `dataSubject` says whose data a call read and why, but not what allowed the call.

This covers consent only, not lawful basis. Consent is one of six bases in Article 6(1), and other
laws list theirs differently. A record without `consent` claims nothing about the basis.

## 2. The member

Add to Section 5, after `dataSubject`:

> `consent`, OPTIONAL. Present only when the server relied on the data subject's consent, and only
> beside `dataSubject` (`CN3`). It carries exactly these members, and MAY carry `expiresAt` and
> `withdrawnAt`; any other member, the consent text or a raw identifier included, is malformed
> (`CN4`, `CN6`):
>
> * `reference`, the SHA-256 digest, as lowercase hex, of the RFC 8785 bytes of
>   `{"salt": <the salt, base64url>, "consent": <the server's consent identifier>}`, with the salt
>   `dataSubject.saltId` names (`CN5`).
> * `givenAt`, RFC 3339. Not later than `decision.reportedAt` (`CN9`).
> * `purposes`, a non-empty array of distinct strings, each on `dataSubject.purposes` (`CN8`).
>   `dataSubject.purpose` MUST be one of them (`CN7`).
> * `expiresAt`, if the consent was given for a fixed period. On a `permit`, later than
>   `decision.reportedAt` (`CN10`).
> * `withdrawnAt`, only when `decision.reported` is `deny` (`CN11`), and not later than
>   `decision.reportedAt`. A call refused because consent was withdrawn names that consent (`CN2`).

## 3. Rows

| Row | From | Change | Expected |
| --- | --- | --- | --- |
| `CN1` | `DS1` | adds `consent` covering the call's purpose | valid |
| `CN2` | a `deny` row with `dataSubject` | adds `consent` with `withdrawnAt` before the decision | valid |
| `CN3` | `CN1` | `dataSubject` removed | `consent-without-data-subject` |
| `CN4` | `CN1` | `givenAt` removed | `consent-member-missing` |
| `CN5` | `CN1` | `reference` is the raw identifier | `consent-malformed` |
| `CN6` | `CN1` | a member carrying the consent text | `consent-member-unknown` |
| `CN7` | `CN1` | `purposes` omits the call's purpose | `consent-purpose-not-covered` |
| `CN8` | `CN1` | `purposes` has one not on the server's list | `consent-purpose-undeclared` |
| `CN9` | `CN1` | `givenAt` after the decision | `consent-not-yet-given` |
| `CN10` | `CN1` | `expiresAt` before the decision | `consent-expired` |
| `CN11` | `CN1` | `withdrawnAt` on a `permit` | `consent-withdrawn-on-permit` |

## 4. What it does not establish

That the consent was valid in law, that the consent record exists, or that consent was the right
basis. On a `permit`, that consent had not been withdrawn: a server that missed a withdrawal still
records a permit. The server vouches for these, as it does for `dataSubject.reference`.
