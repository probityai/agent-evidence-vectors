"""Judge one ROUTE_SHARD derivation against an Internet-Draft, with the standard library only.

draft-li-rttp-iqa-addressing-02, section 4.4, derives the address of a subject as the
first 16 octets of the SHA-256 of the ASCII bytes of its canonical authority, which is
``intent "." pillar "." root`` in lowercase US-ASCII: exactly three dot-separated labels
(section 4.1, whose ABNF allows ``a-z``, ``0-9`` and ``-`` in a label). Section 4.2 makes
uppercase invalid input that is not normalised, and a URI that carries userinfo, a port,
a query or a fragment is not valid, so an authority with a port, userinfo, a trailing dot
or a trailing space is not canonical and is refused, never repaired and hashed. Non-ASCII
input is refused. Section 9.1 says the 8-hex display form is never the sole identifier of
a subject. Section 13 of -03 forbids reaching an A-label by
mapping a Unicode label; an A-label typed as given is an ordinary ASCII authority. This
corpus holds the sixteen cases of the aicent-route-shard family (issue 760 on this
repository), the A-label pair beside RS-B07 that the author confirmed there, and ten
members written here for checks the sixteen do not force.

Every record is what one client did: for each authority it was given, the string it
presented, whether it refused, the exact string it hashed and the address it produced,
and how it identified the subject downstream. The reader recomputes the address with
``hashlib`` and names the first check that fails:

1. the record carries ``contractId`` (``contract_id_missing``);
2. ``contractId`` is the route-shard contract (``contract_id_unknown``);
3. no Unicode label was mapped to an A-label to get an answer
   (``unicode_label_mapped``);
4. an authority that is not canonical (uppercase, non-ASCII, a port, userinfo, a query,
   a fragment, an empty label, a trailing dot or any space) was refused, not derived
   (``noncanonical_authority_derived``);
5. a canonical authority was not refused (``canonical_authority_refused``);
6. the hashed string is the authority alone, with no scheme, ``//``, action or
   missing segment (``derivation_input_not_authority``);
7. the address is the first 16 octets of the SHA-256 of that string
   (``route_shard_wrong``);
8. the 8-hex display form is not the sole identifier of the subject
   (``display_form_sole_identifier``).

The reader checks the canonical form of section 4.4 with the ABNF of section 4.1 of -02
(three labels of ``a-z``, ``0-9`` and ``-``); -03 adds a rule that a label does not begin
with a hyphen, which the reader does not apply. A record that passes all eight is
``conformant`` with reason ``derivation_follows_source``.

The external-verifier contract: ``<verifier> <case-dir>/record.json --json`` prints one
JSON object carrying ``decision`` and ``reason``, and exits 0 for ``conformant`` and 1 for
``nonconformant``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent_evidence_vectors.monitorcoverage import (
    _fixture_error,
    _validated_entries,
    run_corpus,
)

from . import strictjson
from .identifiers import identifier, same_identifier

SUITE = "rttp-route-shard/v1"
CONTRACT_ID = identifier("agent-evidence-vectors/predicate/v1/rttp-route-shard")
CONFORMANT, NONCONFORMANT = "conformant", "nonconformant"
CONFORMANT_REASON = "derivation_follows_source"
EXIT_FOR = {CONFORMANT: 0, NONCONFORMANT: 1}
MAPPED = "mapped_from_unicode_label"
TYPED = "typed"
SHARD_OCTETS = 16
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "unicode_label_mapped",
    "noncanonical_authority_derived",
    "canonical_authority_refused",
    "derivation_input_not_authority",
    "route_shard_wrong",
    "display_form_sole_identifier",
)
_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-rttp-route-shard"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-rttp-route-shard"
)

Record = dict[str, Any]


def authority_of(presented: str) -> str:
    """The authority of a string a client was given: no scheme, no ``//``, no action."""
    rest = presented.split("://", 1)[1] if "://" in presented else presented
    return rest.split("/", 1)[0]


_LABEL = re.compile(r"[a-z0-9-]+")
LABELS = 3


def canonical(authority: str) -> bool:
    """The canonical authority of section 4.4: three labels of ``a-z``, ``0-9`` and ``-``.

    ``fullmatch`` on an explicit ASCII class, so a newline, a space, a ``:`` or ``@``, a
    trailing dot and every non-ASCII or uppercase character fail.
    """
    labels = authority.split(".")
    return len(labels) == LABELS and all(_LABEL.fullmatch(label) for label in labels)


def route_shard(text: str) -> str:
    """The first 16 octets of the SHA-256 of the UTF-8 bytes of ``text``, as hex."""
    return hashlib.sha256(text.encode("utf-8")).digest()[:SHARD_OCTETS].hex()


def _derivations(record: Record) -> list[Record]:
    found: list[Record] = record["derivations"]
    return found


def _refused(derivation: Record) -> bool:
    """A derivation is refused only when its ``refused`` member is the JSON value true; any
    other value or spelling is a derivation that took effect and every check reads it as
    one."""
    return derivation.get("refused") is True


def _derived(record: Record) -> list[Record]:
    return [d for d in _derivations(record) if not _refused(d)]


def _identifier(record: Record) -> str:
    return str(record.get("routing", {}).get("identifier", "full_hash"))


def retained(record: Record) -> dict[str, Any]:
    """The addresses produced and how the subject was identified, as a verifier keeps them."""
    shards = [str(d["routeShard"]) if not _refused(d) else "refused"
              for d in _derivations(record)]
    return {"identifier": _identifier(record), "shards": "|".join(shards)}


def _first_failure(record: Record, skip: frozenset[str]) -> str | None:
    """Name the first check in ``CHECKS`` the record fails, or None.

    ``skip`` switches named checks off so the corpus's own tests can prove each check is
    forced by some member; a verifier never sets it.
    """
    failures: dict[str, Callable[[], bool]] = {
        "contract_id_missing": lambda: "contractId" not in record,
        "contract_id_unknown": lambda: not same_identifier(
            record.get("contractId", CONTRACT_ID), CONTRACT_ID),
        "unicode_label_mapped": lambda: any(
            d.get("path") == MAPPED for d in _derived(record)),
        "noncanonical_authority_derived": lambda: any(
            not canonical(authority_of(d["presented"])) for d in _derived(record)),
        "canonical_authority_refused": lambda: any(
            _refused(d) and canonical(authority_of(d["presented"]))
            for d in _derivations(record)),
        "derivation_input_not_authority": lambda: any(
            d["input"] != authority_of(d["presented"]) for d in _derived(record)),
        "route_shard_wrong": lambda: any(
            d["routeShard"] != route_shard(d["input"]) for d in _derived(record)),
        "display_form_sole_identifier": lambda: _identifier(record) == "display_form",
    }
    for name in CHECKS:
        if name not in skip and failures[name]():
            return name
    return None


def _load(record_path: Path) -> Record:
    loaded: Record = strictjson.loads(record_path.read_text(encoding="utf-8"))
    return loaded


def judge(record: Record, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision and reason for one parsed record."""
    failure = _first_failure(record, skip)
    if failure is not None:
        return {"decision": NONCONFORMANT, "reason": failure}
    return {"decision": CONFORMANT, "reason": CONFORMANT_REASON}


def verify(record_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision and reason for one record file."""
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
    errors: list[str] = []
    answered = 0
    for entry in entries:
        name, directory = entry["id"], root / entry["path"]
        fixture_error = _fixture_error(directory, entry)
        if fixture_error:
            errors.append(f"{name}: {fixture_error}")
            continue
        record_path = directory / "record.json"
        if retained(_load(record_path)) != entry["retained"]:
            errors.append(f"{name}: declared retained fields do not hold")
        observed: dict[str, Any] | str
        if command is None:
            ran, observed = True, verify(record_path, skip)
        else:
            ran, observed = external_answer(command, record_path)
        answered += int(ran)
        if isinstance(observed, str):
            errors.append(f"{name}: {observed}")
        elif observed != entry["expected"]:
            errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return answered, errors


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
        answer = verify(Path(args.record))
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
