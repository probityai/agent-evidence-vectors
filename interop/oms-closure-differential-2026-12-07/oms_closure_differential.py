"""Differential cases for the OMS closure predicate draft (ossf/model-signing-spec PR 21).

Every case here is new: none is among the 26 that the draft's own check.py runs. A case carries
the answer the DRAFT SPEC TEXT requires (spec_expected, with the section it comes from), and the
script then asks the draft's reference functions (manifest_digest, check_binding, check_fetch,
statement_errors, imported unchanged from check.py) what they answer. A difference is a
difference between the reference and the text, not between the reference and our code.

Groups:
  B  model binding, Section 6.2: a model whose OMS resource list lost, gained or doubled an entry
  F  fetch check, Section 6.3: a closure that lost a dependency or a resource, and edge algorithms
  S  statement rules, Sections 3.2 to 3.4: a statement that lost a required field, or names a
     file the OMS path rules (v1.0 Section 6.1.2) forbid

Usage:
  python3 oms_closure_differential.py --spec-repo PATH --out DIR [--commit SHA]

Exit 0 when the script ran every case, whatever the differences; the differences are the output.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

PINNED_COMMIT = "4130e3f849e109b6f057da1e7f0abd1b0a849e2c"

# Known answers from the algorithms' own specifications (not computed by hashlib in this script).
# RFC 7693 Appendix A: BLAKE2b-512("abc"). BLAKE3 test vectors: hash of the empty input.
BLAKE2B_ABC = (
    "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
    "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
)
BLAKE3_EMPTY = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"

# The resource digests of the draft's own layout-a and single-file vectors, reused as model content.
MODEL = [
    {
        "name": "config.json",
        "algorithm": "sha256",
        "digest": "df46af5b82e79b7685b0e64fce00f1dafd4c292b6655251315c110070966190d",
    },
    {
        "name": "extra.json",
        "algorithm": "sha256",
        "digest": "04c333a9548f673cb72d094e0201a8d7ab5b0e518e8d055513e99c40165b040a",
    },
    {
        "name": "model.safetensors",
        "algorithm": "sha256",
        "digest": "2b68115c5606ef9a5aa8aa1ab9c3f67ed65a69d60a8c51a519021df8e5af9cb3",
    },
]

URI_A = "https://huggingface.co/example-org/custom-layers"
URI_B = "https://huggingface.co/example-org/base-encoder"
FILES = {
    (URI_A, "configuration_example.py"): b"class ExampleConfig:\n    pass\n",
    (URI_A, "modeling_example.py"): b"class ExampleModel:\n    pass\n",
    (URI_B, "config.json"): b'{"hidden_size": 8}\n',
}


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resource(uri: str, name: str) -> dict[str, str]:
    return {
        "name": name,
        "algorithm": "sha256",
        "digest": sha256_hex(FILES[(uri, name)]),
    }


def dependencies() -> list[dict[str, Any]]:
    return [
        {"uri": URI_B, "kind": "model", "resources": [resource(URI_B, "config.json")]},
        {
            "uri": URI_A,
            "kind": "code",
            "resources": [
                resource(URI_A, "configuration_example.py"),
                resource(URI_A, "modeling_example.py"),
            ],
            "claimed_signer": {
                "method": "sigstore",
                "identity": "https://github.com/example-org/custom-layers/.github/workflows/release.yml@refs/heads/main",
                "issuer": "https://token.actions.githubusercontent.com",
            },
        },
    ]


def statement(manifest: str, deps: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "model", "digest": {"omsManifest": manifest}}],
        "predicateType": "https://model_signing/closure/v0.1",
        "predicate": {"dependencies": deps},
    }


def build_cases(ref: Any) -> list[dict[str, Any]]:
    """Return the cases. `ref` is the draft's check.py module, used only to compute inputs."""
    manifest = ref.manifest_digest(MODEL)
    base = statement(manifest, dependencies())
    cases: list[dict[str, Any]] = []

    def binding(
        cid: str, resources: list[dict[str, str]], expected: str, cite: str, note: str
    ) -> None:
        cases.append(
            {
                "id": cid,
                "group": "B",
                "check": "binding",
                "closure": base,
                "model_resources": resources,
                "spec_expected": expected,
                "cite": cite,
                "note": note,
            }
        )

    def fetch(
        cid: str,
        closure: dict[str, Any],
        uri: str,
        path: str,
        content: bytes,
        expected: str,
        cite: str,
        note: str,
    ) -> None:
        cases.append(
            {
                "id": cid,
                "group": "F",
                "check": "fetch",
                "closure": closure,
                "uri": uri,
                "path": path,
                "content_hex": content.hex(),
                "spec_expected": expected,
                "cite": cite,
                "note": note,
            }
        )

    def stmt(
        cid: str, doc: dict[str, Any], expected: str, cite: str, note: str
    ) -> None:
        cases.append(
            {
                "id": cid,
                "group": "S",
                "check": "statement",
                "statement": doc,
                "spec_expected": expected,
                "cite": cite,
                "note": note,
            }
        )

    # B: dropped, added and doubled entries of the model's resource list
    binding(
        "B01-full-list-control",
        MODEL,
        "established",
        "6.2",
        "The list the closure was produced for.",
    )
    for i, entry in enumerate(MODEL):
        binding(
            f"B0{i + 2}-model-entry-dropped-{entry['name']}",
            [r for j, r in enumerate(MODEL) if j != i],
            "not established",
            "4, 6.2",
            "One resource of the verified OMS statement is gone; the manifest digest must differ.",
        )
    binding(
        "B05-model-entry-added",
        MODEL
        + [
            {
                "name": "tokenizer.json",
                "algorithm": "sha256",
                "digest": sha256_hex(b"tok"),
            }
        ],
        "not established",
        "4, 6.2",
        "One extra resource; the manifest digest must differ.",
    )
    binding(
        "B06-list-reversed-control",
        list(reversed(MODEL)),
        "established",
        "4 step 1",
        "Order of the list is not part of the identity; only names are sorted.",
    )
    dup = MODEL + [
        {"name": "config.json", "algorithm": "sha256", "digest": sha256_hex(b"other")}
    ]
    binding(
        "B07-duplicate-resource-name",
        dup,
        "not established",
        "4 step 1, 6.2",
        "Section 4 says reject the list when two descriptors share a name. A rejected list has "
        "no manifest digest, so the binding is not established.",
    )
    odd = copy.deepcopy(MODEL)
    odd[0]["digest"] = odd[0]["digest"][:-1]
    binding(
        "B08-odd-length-digest",
        odd,
        "spec silent",
        "4 step 3",
        "Section 4 decodes the digest from hex; the OMS schema pattern accepts odd lengths. "
        "The text gives no result for a digest that cannot decode.",
    )

    # F: dropped dependencies and resources of the closure, and edge algorithms
    uri_a, uri_b = URI_A, URI_B
    fetch(
        "F01-declared-control",
        base,
        uri_a,
        "configuration_example.py",
        FILES[(uri_a, "configuration_example.py")],
        "match",
        "6.3",
        "A declared file, right bytes.",
    )
    no_b = statement(manifest, [d for d in dependencies() if d["uri"] != URI_B])
    fetch(
        "F02-dependency-dropped",
        no_b,
        uri_b,
        "config.json",
        FILES[(uri_b, "config.json")],
        "undeclared",
        "6.3 step 1",
        "The whole dependency entry is gone; the fetch is undeclared.",
    )
    no_res = statement(manifest, dependencies())
    no_res["predicate"]["dependencies"][1]["resources"] = [
        resource(uri_a, "configuration_example.py")
    ]
    fetch(
        "F03-resource-dropped",
        no_res,
        uri_a,
        "modeling_example.py",
        FILES[(uri_a, "modeling_example.py")],
        "undeclared",
        "6.3 step 2",
        "One file of the dependency is gone; the fetch is undeclared.",
    )
    fetch(
        "F04-resource-dropped-sibling-control",
        no_res,
        uri_a,
        "configuration_example.py",
        FILES[(uri_a, "configuration_example.py")],
        "match",
        "6.3",
        "The sibling file that stayed in the list still matches.",
    )
    fetch(
        "F05-case-differs",
        base,
        uri_a,
        "Modeling_example.py",
        FILES[(uri_a, "modeling_example.py")],
        "undeclared",
        "6.3 step 2, OMS 6.1.2 item 6",
        "Path comparison is byte-exact and case-sensitive.",
    )
    blake2 = statement(
        manifest,
        [
            {
                "uri": uri_a,
                "kind": "code",
                "resources": [
                    {"name": "m.py", "algorithm": "blake2b", "digest": BLAKE2B_ABC}
                ],
            }
        ],
    )
    fetch(
        "F06-blake2b-known-answer",
        blake2,
        uri_a,
        "m.py",
        b"abc",
        "match",
        "6.3, registry",
        "blake2b is a registered optional algorithm; RFC 7693 gives the digest of 'abc'.",
    )
    blake3 = statement(
        manifest,
        [
            {
                "uri": uri_a,
                "kind": "code",
                "resources": [
                    {"name": "m.py", "algorithm": "blake3", "digest": BLAKE3_EMPTY}
                ],
            }
        ],
    )
    fetch(
        "F07-blake3-known-answer",
        blake3,
        uri_a,
        "m.py",
        b"",
        "match",
        "6.3, registry",
        "blake3 is a registered optional algorithm and is in the schema enum; the BLAKE3 test "
        "vectors give the digest of the empty input. The text gives no fourth result for a "
        "consumer that does not implement it.",
    )
    traversal = statement(manifest, dependencies())
    traversal["predicate"]["dependencies"][1]["resources"][0] = {
        "name": "../../etc/passwd",
        "algorithm": "sha256",
        "digest": sha256_hex(b"payload"),
    }
    fetch(
        "F08-traversal-name-declared",
        traversal,
        uri_a,
        "../../etc/passwd",
        b"payload",
        "spec silent",
        "6.3, 3.3.3 + 3.4",
        "The statement names ../../etc/passwd, which S10 holds invalid; the text defines no fetch "
        "result for an invalid statement. The reference compares the name byte for byte.",
    )

    # S: statement rules
    def mutated(fn: Any) -> dict[str, Any]:
        doc = copy.deepcopy(base)
        fn(doc)
        return doc

    stmt(
        "S00-valid-control",
        base,
        "accepted",
        "3",
        "The draft's code-and-model example, rebuilt.",
    )
    stmt(
        "S01-dependencies-dropped",
        mutated(lambda d: d["predicate"].pop("dependencies")),
        "rejected",
        "3.3",
        "dependencies is REQUIRED.",
    )
    stmt(
        "S02-resource-digest-dropped",
        mutated(
            lambda d: d["predicate"]["dependencies"][0]["resources"][0].pop("digest")
        ),
        "rejected",
        "3.3.3",
        "A resource descriptor needs name, digest and algorithm.",
    )
    stmt(
        "S03-subject-digest-dropped",
        mutated(lambda d: d["subject"][0].update(digest={})),
        "rejected",
        "3.2",
        "The subject digest carries exactly one key, omsManifest.",
    )
    stmt(
        "S04-resources-empty",
        mutated(lambda d: d["predicate"]["dependencies"][0].update(resources=[])),
        "rejected",
        "3.3.3",
        "resources MUST contain at least one entry.",
    )
    stmt(
        "S05-kind-dropped",
        mutated(lambda d: d["predicate"]["dependencies"][0].pop("kind")),
        "rejected",
        "3.3",
        "kind is REQUIRED.",
    )
    stmt(
        "S06-claimed-signer-dropped-control",
        mutated(lambda d: d["predicate"]["dependencies"][1].pop("claimed_signer")),
        "accepted",
        "3.3.4",
        "claimed_signer is OPTIONAL.",
    )
    stmt(
        "S07-two-subjects",
        mutated(
            lambda d: d["subject"].append(
                {"name": "m2", "digest": {"omsManifest": manifest}}
            )
        ),
        "rejected",
        "3.2",
        "subject MUST contain exactly one entry.",
    )
    stmt(
        "S08-uppercase-resource-digest",
        mutated(
            lambda d: d["predicate"]["dependencies"][0]["resources"][0].update(
                digest=d["predicate"]["dependencies"][0]["resources"][0][
                    "digest"
                ].upper()
            )
        ),
        "rejected",
        "3.3.3, OMS 5.2.1",
        "Digests are lowercase hex.",
    )
    stmt(
        "S09-unregistered-algorithm",
        mutated(
            lambda d: d["predicate"]["dependencies"][0]["resources"][0].update(
                algorithm="md5"
            )
        ),
        "rejected",
        "3.3.3",
        "algorithm MUST be an identifier from the algorithm registry.",
    )
    for cid, name, why in (
        ("S10-name-parent-traversal", "../../etc/passwd", "item 2: no ../ components"),
        ("S11-name-absolute", "/etc/passwd", "item 2: no leading /"),
        ("S12-name-not-normalized", "./pkg//mod.py", "item 3: collapse ./ and //"),
        ("S13-name-trailing-slash", "pkg/", "item 4: no trailing /"),
        (
            "S14-name-lone-surrogate",
            "pkg/\ud800.py",
            "item 7: names must be valid UTF-8",
        ),
    ):
        stmt(
            cid,
            mutated(
                lambda d, n=name: d["predicate"]["dependencies"][0]["resources"][
                    0
                ].update(name=n)
            ),
            "rejected",
            "3.3.3 + 3.4, OMS 6.1.2",
            f"Section 3.3.3 requires names canonicalized per OMS 6.1.2 ({why}); Section 3.4 says a "
            "consumer MUST reject a statement that violates it.",
        )
    return cases


def run_reference(ref: Any, validator: Any, case: dict[str, Any]) -> str:
    """The reference's answer, as the token the text uses, or CRASH <type>."""
    try:
        if case["check"] == "binding":
            return ref.check_binding(
                {"predicate": {"resources": case["model_resources"]}}, case["closure"]
            )
        if case["check"] == "fetch":
            return ref.check_fetch(
                case["closure"],
                case["uri"],
                case["path"],
                bytes.fromhex(case["content_hex"]),
            )
        errors = ref.statement_errors(case["statement"], validator)
        return "rejected" if errors else "accepted"
    except (
        Exception
    ) as exc:  # the point of the run: a verdict function that raises has no verdict
        return f"CRASH {type(exc).__name__}"


def classify(case: dict[str, Any], got: str) -> str:
    if got.startswith("CRASH"):
        return "NO VERDICT"
    if case["spec_expected"] == "spec silent":
        return "SPEC SILENT"
    return "agree" if got == case["spec_expected"] else "DISAGREE"


def load_reference(repo: Path) -> Any:
    path = repo / "test-vectors/closure/v0.1/check.py"
    spec = importlib.util.spec_from_file_location("closure_check_ref", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load the reference checker at {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def known_answer_selfcheck() -> list[str]:
    """Confirm the literal known answers with libraries that are not the reference's."""
    lines = []
    got = hashlib.new("blake2b", b"abc").hexdigest()
    lines.append(
        f"selfcheck blake2b-512('abc') hashlib == RFC 7693 literal: {got == BLAKE2B_ABC}"
    )
    try:
        # The library is declared in this directory's own pyproject.toml, not the repository's,
        # so the repository's type check cannot resolve it: load it by name.
        blake3 = importlib.import_module("blake3")
        same = blake3.blake3(b"").hexdigest() == BLAKE3_EMPTY
        lines.append(f"selfcheck blake3('') library == BLAKE3 literal: {same}")
    except ImportError as exc:
        lines.append(f"selfcheck blake3: library missing ({exc})")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spec-repo", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--commit", default=PINNED_COMMIT)
    args = parser.parse_args()

    head = subprocess.run(
        ["git", "-C", str(args.spec_repo), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if head != args.commit:
        print(f"REFUSED: spec repo is at {head}, the run pins {args.commit}")
        return 2
    ref = load_reference(args.spec_repo)
    validator = ref.statement_validator()
    cases = build_cases(ref)

    print(f"spec repo: michikuehne/model-signing-spec @ {head}")
    print(
        f"python {platform.python_version()}; draft check.py loaded unchanged from "
        f"test-vectors/closure/v0.1/check.py"
    )
    for line in known_answer_selfcheck():
        print(line)

    rows = []
    for case in cases:
        got = run_reference(ref, validator, case)
        rows.append(
            {
                "id": case["id"],
                "check": case["check"],
                "cite": case["cite"],
                "spec_expected": case["spec_expected"],
                "reference": got,
                "result": classify(case, got),
                "note": case["note"],
            }
        )

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "cases.json").write_text(
        json.dumps(cases, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    )
    (args.out / "results.json").write_text(
        json.dumps(rows, indent=1, sort_keys=True) + "\n"
    )

    width = max(len(r["id"]) for r in rows)
    print()
    print(
        f"{'case'.ljust(width)}  {'spec text says'.ljust(16)} {'reference says'.ljust(18)} result"
    )
    for r in rows:
        print(
            f"{r['id'].ljust(width)}  {r['spec_expected'].ljust(16)} "
            f"{r['reference'].ljust(18)} {r['result']}"
        )
    tally: dict[str, int] = {}
    for r in rows:
        tally[r["result"]] = tally.get(r["result"], 0) + 1
    print()
    print("CASES", len(rows), "TALLY", json.dumps(tally, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
