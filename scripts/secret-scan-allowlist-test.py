"""The corpus allowlist covers the fixture shapes and nothing wider.

Each case writes a scratch repository carrying the repository's .gitleaks.toml, commits one file,
and runs scripts/secret-scan.sh over it. The fixture shapes must scan clean; the same field with
a realistic secret, or the fixture shape in another place, must still fail.

A public key passes only when three things hold together: a corpus or fixture directory, a field
name that ends in a public-key term (or the exact member issuerKey, or key in a TRUST.json trust
root), and a value that decodes to exactly 32 bytes. A 32-byte secret has a public key's size,
so the name and the directory are what separate them; a 64-byte private key, a value of any other
length, a non-canonical encoding, a name without a public-key term, a public-key name that also
says private, and the same line outside a corpus directory must all still fail.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "scripts" / "secret-scan.sh"
GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
}
# One published test key, in both alphabets. Every probe built on it is proved to fire with no
# allowlist at all (test_every_still_fails_probe_fires_with_no_allowlist_at_all), so a probe
# never passes for a reason other than the allowlist it is aimed at.
PUBLIC_KEY = "Ob6mHCtjckbIra26o4A/wgoaPfjBID6naeJBKAYZc5E="
PUBLIC_KEY_URL = PUBLIC_KEY.replace("/", "_")
# The producer public key of the principal-action cases, kept as 64 hex characters so that no
# base64 key literal sits in this file. .gitleaks.toml pins this one line of this one file.
PRODUCER_KEY_HEX = "a566e22954e9af7e0f45999600f3fda371187d53af1af449d3da82e032f1f5ec"
PRODUCER_KEY = base64.b64encode(bytes.fromhex(PRODUCER_KEY_HEX)).decode()
EMPTY_JWT = "eyJhbGciOiJub25lIn0.e30."
# A high-entropy 256-bit value that is not a published test key (a stand-in for a real secret).
REAL_B64 = base64.b64encode(bytes((i * 37 + 11) % 256 for i in range(2 * 16))).decode()
REAL_B64URL = REAL_B64.replace("+", "-").replace("/", "_")
# Built here so no secret-shaped literal sits in the file.
REAL_JWT = ".".join(
    [
        base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode(),
        base64.urlsafe_b64encode(b'{"sub":"user-42","role":"admin"}').rstrip(b"=").decode(),
        base64.urlsafe_b64encode(bytes((i * 29 + 5) % 256 for i in range(2 * 16)))
        .rstrip(b"=")
        .decode(),
    ]
)
DIGEST = "4badc4f0c891b654107a33eb52b94a3d31ef3bd9dbba322958019ad1a9cc07bb"
KEY = "k" + "ey"
# A 64-byte Ed25519 private key (seed then public half), built here, never a literal. A
# hash output, not an arithmetic run: gitleaks drops a value whose text holds one of its
# stopwords, and a run of evenly spaced bytes encodes to one often enough to pass a case.
PRIVATE_64 = hashlib.sha512(b"ed25519 private key: seed then public half").digest()
B64URL_32 = (
    base64.urlsafe_b64encode(bytes((i * 41 + 3) % 256 for i in range(2 * 16))).decode().rstrip("=")
)
HEX_32 = bytes((i * 23 + 19) % 256 for i in range(2 * 16)).hex()
TRUST = "corpora/vectors-actor-marker-survival/TRUST.json"


def _scan_run(tmp_path: Path, relpath: str, text: str) -> subprocess.CompletedProcess[bytes]:
    work = tmp_path / "repo"
    work.mkdir()
    git = lambda *a: subprocess.run(  # noqa: E731
        ["git", "-C", str(work), *a], check=True, capture_output=True, env=GIT_ENV
    )
    git("init", "-q", "-b", "main")
    shutil.copy(ROOT / ".gitleaks.toml", work / ".gitleaks.toml")
    target = work / relpath
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    git("add", ".")
    git("commit", "-q", "-m", "fixture")
    argv = ["bash", str(SCAN), "--repo", str(work), "--config", str(work / ".gitleaks.toml")]
    return subprocess.run(argv, capture_output=True, check=False)


def _scan(tmp_path: Path, relpath: str, text: str) -> int:
    return _scan_run(tmp_path, relpath, text).returncode


CTX = "corpora/vectors-agent-card-receipt/cases/accept-x/context.json"
STMT = "corpora/vectors-credential-release/cases/credential-carries-secret/statement.json"
JWS_PATH = "corpora/vectors-principal-binding/cases/uma-bound/binding.jws"
# The committed agreement: a JWS whose header names the published agent test key.
AGREEMENT = (ROOT / JWS_PATH).read_text()
DNS_AID = "corpora/vectors-dns-aid-sig-v01/cases/full-coverage-valid.json"
_DNS_AID_CASE = json.loads((ROOT / DNS_AID).read_text(encoding="utf-8"))
DNS_AID_SIG = _DNS_AID_CASE["sig"]
DNS_AID_X = _DNS_AID_CASE["jwks"]["keys"][0]["x"]
PRINCIPAL = "corpora/vectors-principal-action/cases/basic-user-agent-act-absent/case.json"
# A committed principal-action envelope: its base64 payload carries a keyThumbprint, which the
# scanner finds once it decodes the payload.
ENVELOPE = "corpora/vectors-principal-action/cases/act-names-another-agent/envelope.json"
THIS_FILE = "scripts/secret-scan-allowlist-test.py"


@pytest.mark.parametrize(
    ("relpath", "text"),
    [
        (CTX, f'{{\n  "issuerKey": "{PUBLIC_KEY}",\n  "now": "2026-10-27T12:00:00Z"\n}}\n'),
        (STMT, f'{{\n  "credential": {{\n    "token": "{EMPTY_JWT}"\n  }}\n}}\n'),
        (
            "corpora/vectors-credential-release/cases/credential-carries-token-hash/statement.json",
            f'{{\n  "credential": {{\n    "tokenSha256": "{DIGEST}"\n  }}\n}}\n',
        ),
        (
            "corpora/vectors-credential-release/gen_vectors.py",
            f'cred = dict(token="{EMPTY_JWT}")\n',
        ),
        # issuerKey is the issuer's public key by the suites' definition: any 32-byte value
        # passes in a case file, so a new suite needs no new pin.
        (CTX, f'{{\n  "issuerKey": "{REAL_B64}",\n  "now": "2026-10-27T12:00:00Z"\n}}\n'),
        (
            "corpora/vectors-x/cases/a/case.json",
            f'{{\n  "verifying{KEY.title()}": "{B64URL_32}"\n}}\n',
        ),
        ("vectors/statements/v1.json", f'{{"embeddedVerification{KEY.title()}": "{HEX_32}"}}\n'),
        ("interop/x/fixtures/w.json", f'{{\n  "signer_public_{KEY}_hex": "{HEX_32}"\n}}\n'),
        (
            "packages/admission/rego/corpus_vectors.json",
            f'{{"embeddedVerification{KEY.title()}": "{HEX_32}"}}\n',
        ),
        (
            TRUST,
            f'{{"writers": {{"agent": {{\n  "{KEY}": "{B64URL_32}",\n  "role": "agent"}}}}}}\n',
        ),
        (JWS_PATH, AGREEMENT),
        (
            DNS_AID,
            f'{{\n "jwks": {{"keys": [{{"x": "{DNS_AID_X}"}}]}},\n "sig": "{DNS_AID_SIG}"\n}}\n',
        ),
        (
            PRINCIPAL,
            f'{{\n  "producerKey": "{PRODUCER_KEY}",\n  "now": "2026-11-10T12:00:00Z"\n}}\n',
        ),
        (ENVELOPE, (ROOT / ENVELOPE).read_text(encoding="utf-8")),
        # This file's own constant: the one published producer key, on its PRODUCER_KEY_HEX line.
        (THIS_FILE, f'PRODUCER_KEY_HEX = "{PRODUCER_KEY_HEX}"\n'),
    ],
)
def test_the_fixture_shapes_scan_clean(tmp_path: Path, relpath: str, text: str) -> None:
    assert _scan(tmp_path, relpath, text) == 0


# Every case here must fire. Each one also fires with no allowlist in the config, which
# test_every_still_fails_probe_fires_with_no_allowlist_at_all proves, so none of them can go
# green by dodging an allowlist instead of meeting the one it is aimed at.
STILL_FAILS = [
    (CTX, f'{{\n  "issuerKey": "{base64.b64encode(PRIVATE_64).decode()}"\n}}\n'),
    (CTX, f'{{\n  "public{KEY.title()}": "{PRIVATE_64.hex()}"\n}}\n'),
    (CTX, f'{{\n  "issuerKey": "{REAL_B64[:-2]}B="\n}}\n'),
    (CTX, f'{{\n  "issuerKey": "{REAL_B64URL[:-2]}B="\n}}\n'),
    (CTX, f'{{\n  "private{KEY.title()}": "{REAL_B64}"\n}}\n'),
    (CTX, f'{{\n  "issuer_{KEY}": "{REAL_B64}"\n}}\n'),
    (CTX, f'{{\n  "seed_public_{KEY}": "{REAL_B64}"\n}}\n'),
    (TRUST, f'{{\n  "{KEY}": "{base64.b64encode(PRIVATE_64).decode()}"\n}}\n'),
    ("src/config.json", f'{{\n  "issuerKey": "{PUBLIC_KEY}"\n}}\n'),
    ("src/config.json", f'{{\n  "issuerKey": "{PUBLIC_KEY_URL}"\n}}\n'),
    ("src/config.json", f'{{\n  "holderKey": "{PUBLIC_KEY}"\n}}\n'),
    ("src/config.json", f'{{\n  "holderKey": "{REAL_B64}"\n}}\n'),
    ("src/client.py", f'cfg = {{"issuerKey": "{REAL_B64}"}}\n'),
    ("src/config.json", f'{{\n  "verifying{KEY.title()}": "{B64URL_32}"\n}}\n'),
    ("src/config.json", f'{{\n  "public{KEY.title()}": "{PRIVATE_64.hex()}"\n}}\n'),
    ("src/config.json", f'{{\n  "public_{KEY}_seed": "{REAL_B64}"\n}}\n'),
    ("src/client.py", f'signing_{KEY} = "{HEX_32}"\n'),
    ("scripts/probe-test.py", f'OTHER_{KEY.upper()} = "{HEX_32}"\n'),
    (STMT, f'{{\n  "credential": {{\n    "token": "{REAL_JWT}"\n  }}\n}}\n'),
    ("src/client.py", f'cred = dict(token="{EMPTY_JWT}")\n'),
    ("src/record.json", f'{{\n "sig": "{DNS_AID_SIG}"\n}}\n'),
    ("src/client.py", 'api_key = "%s"\n' % ("ghp_" + "a1B2c3D4e5F6g7H8i9J0" * 2)),
    (JWS_PATH, REAL_JWT + "\n"),
    ("src/agreement.jws", AGREEMENT),
    (PRINCIPAL, f'{{\n  "producerKey": "{REAL_B64}"\n}}\n'),
    ("src/config.json", f'{{\n  "producerKey": "{PRODUCER_KEY}"\n}}\n'),
    # The pin on this file's constant is one file and one value, never a pattern.
    ("scripts/other-test.py", f'PRODUCER_KEY_HEX = "{PRODUCER_KEY_HEX}"\n'),
    (THIS_FILE, f'PRODUCER_KEY_HEX = "{HEX_32}"\n'),
    (THIS_FILE, f'SEED_KEY_HEX = "{PRODUCER_KEY_HEX}"\n'),
]


@pytest.mark.parametrize(("relpath", "text"), STILL_FAILS)
def test_a_realistic_secret_or_a_misplaced_fixture_still_fails(
    tmp_path: Path, relpath: str, text: str
) -> None:
    assert _scan(tmp_path, relpath, text) == 1


def test_a_refused_scan_names_the_file_and_line_of_each_finding(tmp_path: Path) -> None:
    # The hook ends "gitleaks reports findings ... (see above)", so the scan has to print them.
    done = _scan_run(tmp_path, "src/config.json", f'{{\n  "producerKey": "{PRODUCER_KEY}"\n}}\n')
    assert done.returncode == 1
    report = (done.stdout + done.stderr).decode()
    assert "File:        src/config.json" in report
    assert "Line:        2" in report
    assert "RuleID:      generic-api-key" in report
    assert PRODUCER_KEY not in report


PINNED_ENTRY = "Base64url Ed25519 public keys in the actor-marker-survival trust bundle"


def the_general_trust_root_entry_alone_passes_eight_keys_and_a_ninth_value_fires(
    tmp_path: Path,
) -> None:
    """The one general trust-root entry covers every key the pinned entry once listed.

    The eight values are read from the committed trust root at run time, never written here.
    With no pinned entry in the config, each of them passes, and a ninth value in the same
    file, one of the eight in any other file, and a key that is not 32 bytes all still fire.
    """
    config = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    assert PINNED_ENTRY not in config, "the pinned trust-bundle entry is still in .gitleaks.toml"
    trust_text = (ROOT / TRUST).read_text(encoding="utf-8")
    values = [member["key"] for member in json.loads(trust_text)["writers"].values()]
    assert len(values) == 8 and len(set(values)) == 8
    for name in ("all", "ninth", "elsewhere"):
        (tmp_path / name).mkdir()
    assert _scan(tmp_path / "all", TRUST, trust_text) == 0
    ninth = json.loads(trust_text)
    ninth["writers"]["agent:ninth"] = {
        "key": base64.urlsafe_b64encode(PRIVATE_64).decode().rstrip("="),
        "role": "agent",
    }
    assert _scan(tmp_path / "ninth", TRUST, json.dumps(ninth, indent=2) + "\n") == 1
    assert _scan(tmp_path / "elsewhere", "src/TRUST.json", trust_text) == 1
    for index, value in enumerate(values):
        one = f'{{"writers": {{"agent": {{\n  "{KEY}": "{value}",\n  "role": "agent"}}}}}}\n'
        for prefix, where, wanted in (("one", TRUST, 0), ("other", "src/trust-notes.json", 1)):
            (tmp_path / f"{prefix}{index}").mkdir()
            assert _scan(tmp_path / f"{prefix}{index}", where, one) == wanted, value


def test_the_general_trust_root_entry_alone_passes_eight_keys_and_a_ninth_value_fires(
    tmp_path: Path,
) -> None:
    the_general_trust_root_entry_alone_passes_eight_keys_and_a_ninth_value_fires(tmp_path)


# ---- key allowlists bounded by a path or an exact value ----------------------------------------
# Two entries once passed any 44-character standard-alphabet value under issuerKey or holderKey in
# every path and every file type, with no path condition and no 32-byte check. The cases below scan
# many files at once: one scratch repository per case, one scan, and the set of files the report
# names. A scan that cannot run (exit 2) is never read as clean and never as a finding.

DELEGATION = "corpora/vectors-delegation-chain/cases/a/case.json"
REVOCATION = "corpora/vectors-revocation-list/cases/a/list-01.json"
FIXTURES = (CTX, DELEGATION, REVOCATION)
OUTSIDE = ("src/config.json", "docs/notes/key.json", "tools/run.py")


def _fired(work: Path, files: dict[str, str], config: str | None = None) -> set[str]:
    """Scan one scratch repository holding every file; return the paths the report names."""
    work.mkdir(parents=True)
    git = lambda *a: subprocess.run(  # noqa: E731
        ["git", "-C", str(work), *a], check=True, capture_output=True, env=GIT_ENV
    )
    git("init", "-q", "-b", "main")
    cfg = work / ".gitleaks.toml"
    cfg.write_text(config if config is not None else (ROOT / ".gitleaks.toml").read_text())
    for relpath, text in files.items():
        target = work / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    git("add", ".")
    git("commit", "-q", "-m", "fixture")
    done = subprocess.run(
        ["bash", str(SCAN), "--repo", str(work), "--config", str(cfg)],
        capture_output=True,
        check=False,
    )
    report = (done.stdout + done.stderr).decode()
    assert done.returncode in (0, 1), (
        f"the scan did not run (exit {done.returncode}): {report[-400:]}"
    )
    named = {
        line.split(":", 1)[1].strip() for line in report.splitlines() if line.startswith("File:")
    }
    assert (done.returncode == 1) == bool(named), f"exit {done.returncode} but files {named}"
    return named


def _member(name: str, value: str) -> str:
    return f'{{\n  "{name}": "{value}"\n}}\n'


def _spread(cases: dict[str, tuple[str, str]]) -> dict[str, str]:
    """Give each case its own file under its directory, named by the case."""
    files = {}
    for label, (relpath, text) in cases.items():
        folder, _, name = relpath.rpartition("/")
        stem, _, suffix = name.rpartition(".")
        files[f"{folder}/{stem}-{label}.{suffix}"] = text
    return files


def _realistic_spellings() -> dict[str, str]:
    raw = bytes((i * 37 + 11) % 256 for i in range(2 * 16))
    std = base64.b64encode(raw).decode()
    url = base64.urlsafe_b64encode(raw).decode()
    return {
        "std-padded": std,
        "std-unpadded": std.rstrip("="),
        "url-padded": url,
        "url-unpadded": url.rstrip("="),
        "hex-lower": raw.hex(),
        "hex-upper": raw.hex().upper(),
    }


def test_a_realistic_key_fires_outside_fixtures_in_every_alphabet_and_case(tmp_path: Path) -> None:
    names = ("issuerKey", "holderKey", "IssuerKey", "issuerkey", "HolderKey")
    cases = {}
    for name in names:
        for spelling, value in _realistic_spellings().items():
            for where in OUTSIDE:
                cases[f"{name}-{spelling}-{where.split('/')[0]}"] = (where, _member(name, value))
            if name not in ("issuerKey", "holderKey") and not spelling.startswith("hex"):
                # Only the exact member names pass base64 in a fixture; a case variant still
                # fires. 64 hex characters under any key-named member in a corpus directory are
                # the published test keys of the 64-hex corpus entry, which this item leaves as is.
                cases[f"{name}-{spelling}-fixture"] = (DELEGATION, _member(name, value))
    files = _spread(cases)
    assert _fired(tmp_path / "scan", files) == set(files)


def test_separator_and_quoting_variants_of_a_key_member_fire_outside_fixtures(
    tmp_path: Path,
) -> None:
    value = REAL_B64
    shapes = {
        "spaces": ("src/a.json", f'{{\n  "issuerKey"  :   "{value}"\n}}\n'),
        "tabs": ("src/b.json", f'{{\n\t"holderKey"\t:\t"{value}"\n}}\n'),
        "crlf": ("src/c.json", f'{{\r\n  "issuerKey": "{value}"\r\n}}\r\n'),
        "yaml": ("src/d.yaml", f"issuerKey: {value}\n"),
        "yaml-quoted": ("src/e.yaml", f'holderKey: "{value}"\n'),
        "python": ("src/f.py", f'issuerKey = "{value}"\n'),
        "dict": ("src/g.py", f'cfg = {{"holderKey": "{value}", "n": 1}}\n'),
        "single-quotes": ("src/h.py", f"cfg = {{'issuerKey': '{value}'}}\n"),
    }
    files = {relpath: text for relpath, text in shapes.values()}
    assert _fired(tmp_path / "scan", files) == set(files)


def test_a_secret_beside_an_allowed_key_or_in_a_duplicate_member_still_fires(
    tmp_path: Path,
) -> None:
    secret = f'"private{KEY.title()}": "{REAL_B64URL}"'
    allowed = f'"issuerKey": "{PUBLIC_KEY}"'
    files = {
        "corpora/vectors-agent-card-receipt/cases/a/key-first.json": f"{{{allowed}, {secret}}}\n",
        "corpora/vectors-agent-card-receipt/cases/a/secret-first.json": (
            f"{{{secret}, {allowed}}}\n"
        ),
        "corpora/vectors-delegation-chain/cases/a/duplicate.json": (
            f'{{\n  "holderKey": "{PUBLIC_KEY}",\n'
            f'  "holderKey": "{base64.b64encode(PRIVATE_64).decode()}"\n}}\n'
        ),
    }
    assert _fired(tmp_path / "scan", files) == set(files)
    # The allowed key alone, on the same paths, passes: the finding above is the secret's.
    clean = {path: f"{{{allowed}}}\n" for path in files}
    assert _fired(tmp_path / "clean", clean) == set()


def _sized(count: int) -> bytes:
    """A high-entropy value of COUNT bytes (at most 64), a hash output and never a literal."""
    return hashlib.sha512(f"a value of {count} bytes".encode()).digest()[:count]


def test_only_an_exactly_32_byte_canonical_value_passes_in_a_fixture(tmp_path: Path) -> None:
    raw = bytes((i * 41 + 3) % 256 for i in range(2 * 16))
    canonical = base64.b64encode(raw).decode()
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    bad = {
        "31-bytes": base64.b64encode(_sized(31)).decode(),
        "33-bytes": base64.b64encode(_sized(33)).decode(),
        "64-bytes": base64.b64encode(PRIVATE_64).decode(),
        "42-chars": canonical[:42],
        "45-chars": canonical[:43] + "==",
        "two-pads": canonical[:42] + "==",
        **{
            f"final-{c}": canonical[:42] + c + "="
            for c in alphabet
            if c not in "AEIMQUYcgkosw048" and c not in "+/"
        },
    }
    files, passing = {}, {}
    for name in ("issuerKey", "holderKey"):
        for label, value in bad.items():
            files[f"{DELEGATION.rsplit('/', 1)[0]}/{name}-{label}.json"] = _member(name, value)
        for label, value in (("44-chars", canonical), ("43-chars", canonical.rstrip("="))):
            passing[f"{DELEGATION.rsplit('/', 1)[0]}/{name}-{label}.json"] = _member(name, value)
    assert _fired(tmp_path / "bad", files) == set(files)
    assert _fired(tmp_path / "good", passing) == set()


def test_a_scan_that_cannot_run_is_exit_two_and_never_reads_as_clean_or_firing(
    tmp_path: Path,
) -> None:
    work = tmp_path / "repo"
    work.mkdir()
    subprocess.run(["git", "-C", str(work), "init", "-q", "-b", "main"], check=True, env=GIT_ENV)
    missing = subprocess.run(
        ["bash", str(SCAN), "--repo", str(work), "--config", str(work / "absent.toml")],
        capture_output=True,
        check=False,
    )
    assert missing.returncode == 2
    # A cached tarball that fails its pinned hash, with no route to download a good one.
    cache = tmp_path / "cache"
    (cache / "aev-gitleaks" / "8.30.1").mkdir(parents=True)
    (cache / "aev-gitleaks" / "8.30.1" / "gitleaks.tgz").write_bytes(b"not the pinned tarball")
    (work / ".gitleaks.toml").write_text((ROOT / ".gitleaks.toml").read_text())
    env = {**GIT_ENV, "XDG_CACHE_HOME": str(cache), "AEV_PYTHON": "false"}
    tampered = subprocess.run(
        ["bash", str(SCAN), "--repo", str(work)], capture_output=True, check=False, env=env
    )
    assert tampered.returncode == 2
    # The helper every case reads refuses exit 2 in both directions.
    with pytest.raises(AssertionError, match="did not run"):
        _fired(tmp_path / "bad-config", {"src/a.json": "{}\n"}, config="this is [ not toml")


def _no_allowlists(config: str) -> str:
    """The config with every [[allowlists]] table removed and every [[rules]] table kept."""
    kept, skipping = [], False
    for line in config.splitlines(keepends=True):
        if line.startswith("[[") or line.startswith("["):
            skipping = line.strip() == "[[allowlists]]"
        if not skipping:
            kept.append(line)
    out = "".join(kept)
    import tomllib  # noqa: PLC0415 - standard library, read only here

    assert "allowlists" not in tomllib.loads(out)
    return out


def test_every_still_fails_probe_fires_with_no_allowlist_at_all(tmp_path: Path) -> None:
    bare = _no_allowlists((ROOT / ".gitleaks.toml").read_text())
    files = _spread({str(index): case for index, case in enumerate(STILL_FAILS)})
    assert _fired(tmp_path / "scan", files, config=bare) == set(files)


# The key allowlists that are bounded by neither a path nor an exact value, each with the reason
# it may stay so. The table must equal the set of such entries: a new path-free entry fails here
# until it is bounded or argued, and an entry bounded later must leave the table.
UNBOUNDED_EXEMPT = {
    "64-hex SHA-256 digests under a field whose name ends in digest or sha256, anywhere": (
        "the whole match is a digest-named member and exactly 64 lower-case hex characters"
    ),
    "did:key identifiers (multibase public keys)": (
        "a did:key identifier is a public key by its method; no secret has that prefix"
    ),
    "Type annotation, not a value": "the match is a Python type name, which holds no value",
}
LITERAL = re.compile(r"^\^?(?:[^\\\[\](){}.*+?|^$]|\\[.+/\\-])+\$?$")


def _bounded(entry: dict) -> bool:
    if entry.get("paths") and (entry.get("condition") == "AND" or not entry.get("regexes")):
        return True
    regexes = entry.get("regexes", [])
    return (
        entry.get("regexTarget") == "secret"
        and bool(regexes)
        and all(LITERAL.match(regex) for regex in regexes)
    )


def test_every_key_allowlist_entry_is_bounded_by_a_path_or_an_exact_value() -> None:
    import tomllib  # noqa: PLC0415 - standard library, read only here

    entries = tomllib.loads((ROOT / ".gitleaks.toml").read_text())["allowlists"]
    unbounded = {entry["description"] for entry in entries if not _bounded(entry)}
    assert unbounded == set(UNBOUNDED_EXEMPT), (
        f"bound or argue: {sorted(unbounded - set(UNBOUNDED_EXEMPT))}; "
        f"no longer unbounded: {sorted(set(UNBOUNDED_EXEMPT) - unbounded)}"
    )
    assert all(len(reason) > 20 for reason in UNBOUNDED_EXEMPT.values())


MEMBER = re.compile(r'"(issuerKey|holderKey)"\s*:\s*"([^"]*)"')
FIXTURE_PATH = re.compile(r"(?:^|/)(?:testdata|fixtures?|corpora|vectors(?:-[a-z0-9-]+)?)/")
CANONICAL_32 = re.compile(
    r"[0-9a-f]{64}|[0-9A-F]{64}|[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=?"
    r"|[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]=?"
)
PINNED = {
    (
        "corpora/vectors-revocation-list/cases/rl16-issuer-key-noncanonical-base64/list-01.json",
        "31J9Yt30rIbYE7BUMeLJwD+WxLxznqGNkbouuyOQwwl=",
    ),
    ("aee/testdata/revocation-list.json", "31J9Yt30rIbYE7BUMeLJwD+WxLxznqGNkbouuyOQwwl="),
    ("aee/testdata/revocation-list-v1.json", "31J9Yt30rIbYE7BUMeLJwD+WxLxznqGNkbouuyOQwwl="),
    ("aee/testdata/revocation-list-v2.json", "31J9Yt30rIbYE7BUMeLJwD+WxLxznqGNkbouuyOQwwl="),
    (
        "corpora/vectors-gateway-revocation-replay/tests/revocation-shared.json",
        "31J9Yt30rIbYE7BUMeLJwD+WxLxznqGNkbouuyOQwwl=",
    ),
}


def test_every_issuer_and_holder_key_in_the_tree_is_a_bounded_fixture_or_a_pinned_vector(
    tmp_path: Path,
) -> None:
    listed = subprocess.run(
        [
            "git",
            "-C",
            str(ROOT),
            "grep",
            "-l",
            "-E",
            '"(issuerKey|holderKey)"',
            "--",
            ":!*.md",
            ":!scripts/secret-scan-allowlist-test.py",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert listed, "no issuerKey or holderKey member in the tree: the census read nothing"
    files, outside, malformed = {}, [], {}
    for relpath in listed:
        text = (ROOT / relpath).read_text(encoding="utf-8")
        files[relpath] = text
        for name, value in MEMBER.findall(text):
            if (relpath, value) in PINNED:
                continue
            if not FIXTURE_PATH.search(relpath):
                outside.append(f"{relpath}: {name} outside a fixture path")
            elif not CANONICAL_32.fullmatch(value):
                malformed[f"{relpath.rsplit('.', 1)[0]}-{len(malformed)}.json"] = _member(
                    name, value
                )
    assert outside == []
    # A deliberately malformed value that is neither a full-size canonical key nor pinned (a
    # key one byte short, a key with a line break) is one gitleaks never reports: it needs no
    # allowlist at all.
    bare = _no_allowlists((ROOT / ".gitleaks.toml").read_text())
    assert _fired(tmp_path / "malformed", malformed, config=bare) == set() if malformed else True
    # And the config agrees: every such file, at its own path, scans clean.
    assert _fired(tmp_path / "census", files) == set()
