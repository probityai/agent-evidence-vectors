# Dependency-selection conformance corpus

A worked, signed record of one AI-assisted dependency change, and a twin per
way a reviewer must refuse it. The record is an
[artifact-binding v1](../spec/artifact-binding/v1.md) manifest judged under the
consumer-held profile `dependency-selection/v1` (section 6.2), so the verifier,
the signature scheme and the three verdicts are the ones
[`vectors-artifact-binding`](../vectors-artifact-binding/) already pins.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

Run it:

```bash
aee-verify corpora/vectors-dependency-selection/                       # behaviour
python3 corpora/vectors-artifact-binding/check_vectors.py corpora/vectors-dependency-selection
python3 corpora/vectors-dependency-selection/gen_vectors.py            # regenerate, byte-identically
```

## The accepting record

`cases/intact-selection/trial/binding/manifest.json` covers, by SHA-256 and
length:

| Role | File |
|---|---|
| `lockfile_before` | `lock/before/requirements.lock` |
| `lockfile_after` | `lock/after/requirements.lock` |
| `skill_instructions` | `agent/skills/dependency-selection.md`, the instructions in force |
| `provenance_check_output` | `checks/provenance-check.log` |
| `vulnerability_scan_output` | `checks/vulnerability-scan.log` |
| `approval` | `approval/approval.json`, naming the approver and the approved lockfile digest |
| `verifier_files` | `binding/grading-inputs/checks.txt`, the checks that ran |

It is signed with the published test key in `public.key`. `MANIFEST.json`
carries the consumer's side: `profile` and `inForce`, the instruction-file
digest the consumer accepts.

## The refusing twins

Each differs from the accepting record in one thing:

| Case | What changed | Verdict |
|---|---|---|
| `lockfile-after-changed` | the lockfile on disk is not the one covered and approved | `failed` |
| `skill-not-in-force` | the record honestly covers a different instruction file | `failed` |
| `vulnerability-scan-absent` | no vulnerability-scan output is covered | `not-established` |
| `approval-absent` | no approval is covered | `not-established` |
| `wrong-signer` | signed by a key the consumer did not pin | `failed` |

`INDEX.md` lists the member identifiers and codes. It is emitted by the
generator, never edited by hand.

## Verify one record with the reference tool

```bash
python3 tools/artifact-binding/aee_bind.py verify \
  corpora/vectors-dependency-selection/cases/intact-selection/trial \
  --pubkey corpora/vectors-dependency-selection/public.key \
  --profile dependency-selection/v1 \
  --in-force skill_instructions=<inForce.skill_instructions from MANIFEST.json>
```

Exit code 0 is `verified`, 2 is `failed`, 3 is `not-established`.

The lockfile hashes, package versions and check logs are synthetic and fixed so
the corpus regenerates byte-identically; the shape is the point.
