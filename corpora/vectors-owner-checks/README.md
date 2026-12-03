# Owner-check vectors

Cases for `owner-checks/v1`: a block of owner checks an identity provider says it ran for an agent's owner (control of a domain, a GitHub account or an email address), the digest a relying party pinned for that block, and the assessment it makes at the time of an action. The expected decision and reason for every case, and the status of every required kind, are in `MANIFEST.json`.

A provider shows each check with a first-verified date, an expiry and a last-read time. A check counts at the action only when `firstVerifiedAt <= at < expiresAt`; the last-read time is never a verification time. A GitHub check binds on the instance host and the numeric account id, because a login can be renamed. A required check that is absent, expired or not yet verified leaves ownership `not_established`, never `contradicted`; a counting check that names another owner is `contradicted`, whatever else the block lacks.

| Case | Expected |
| --- | --- |
| all-in-force | supported, `owner_checks_in_force` |
| github-login-renamed | supported, `owner_checks_in_force` (login drift reported) |
| verified-at-action | supported, `owner_checks_in_force` |
| email-domain-case-differs | supported, `owner_checks_in_force` |
| expired-one-second-before | not_established, `owner_check_expired_at_action` |
| expires-at-action | not_established, `owner_check_expired_at_action` |
| verified-after-action-read-before | not_established, `owner_check_not_yet_verified` |
| required-check-absent | not_established, `owner_check_absent` |
| github-login-match-id-mismatch | contradicted, `owner_principal_mismatch` |
| github-other-host-same-id | contradicted, `owner_principal_mismatch` |
| email-local-part-differs | contradicted, `owner_principal_mismatch` |
| domain-mismatch | contradicted, `owner_principal_mismatch` |
| mismatch-beside-expired | contradicted, `owner_principal_mismatch` |
| expired-check-names-other-principal | not_established, `owner_check_expired_at_action` |
| block-subject-mismatch | not_established, `owner_block_subject_mismatch` |
| block-not-pinned | not_established, `owner_block_not_pinned` |
| block-digest-mismatch | not_established, `owner_block_unavailable` |
| block-missing | not_established, `owner_block_unavailable` |

## What a case holds

- `owner-block.json`: `{"subject": {"issuer", "subject"}, "checks": [{"kind", "principal", "firstVerifiedAt", "expiresAt", "lastReadAt"}]}`. `kind` is `domain`, `github` or `email`. A `github` principal is `{"host", "id", "login"}`, with `id` a positive JSON integer below 2^53.
- `case.json`: names the block, pins its SHA-256 as `ownerBlockSha256`, and states the assessment: `at`, the `subject` the block must be about, the `required` kinds (sorted, distinct) and the `expected` principal for each.

`domain` is lowercase ASCII (A-labels) compared exactly; `email` is compared exactly after lowercasing the domain part only. Input a reader cannot read (a time outside RFC 3339 with seconds and a zone, an unknown kind, an id that is a boolean, a fraction or not below 2^53, an uppercase or non-ASCII domain or host, a required list holding anything but kind names, two checks of one kind naming different principals) gets exit 2 and no decision.

## Running it

```sh
python3 vectors-owner-checks/check_vectors.py
python3 vectors-owner-checks/check_vectors.py --verifier './verifier'
```

A verifier under test takes `case.json --json`, prints one JSON object carrying `decision` and `reason`, and exits 0 for `supported`, 1 for `contradicted` and 2 for `not_established`, the codes the vocabulary term `evaluation_claim.verification_decision` gives accepted, rejected and indeterminate. Input it cannot read also exits 2, with no decision on stdout. Regenerate the cases with `python3 vectors-owner-checks/gen_vectors.py`.

The block is the provider's own statement and is unsigned, so `supported` says only that the bytes the relying party pinned state the checks; it does not say the provider ran them. The vocabulary term `owner_check_kind` in agent-evidence-vocabulary names the three kinds and their comparison rules.
