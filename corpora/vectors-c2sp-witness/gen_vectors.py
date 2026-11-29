"""Generate the C2SP signed-note, checkpoint and cosignature cases, byte for byte.

Accept cases are upstream bytes (``upstream.py``): the signed-note specification's example, the
golang.org/x/mod sumdb/note test notes, the transparency-dev/formats test notes from Sigstore Rekor,
the Pixel transparency log and the Static CT log rome, and the ML-DSA-44 key and cosignatures that
filippo.io/torchwood generated for transparency-dev/formats. The remaining cases are those bytes
with one change, or notes signed here with Ed25519 under keys whose private halves upstream
publishes (sumdb/note's PeterNeumann, formats' Wit1) or under one log key derived below from a
fixed seed. Ed25519 is deterministic (RFC 8032), so every byte regenerates. No ML-DSA-44 signature
is made here: each ML-DSA-44 case is torchwood's signature, as published or with one change.

Run from the repository root: ``python3 corpora/vectors-c2sp-witness/gen_vectors.py``.
"""

from __future__ import annotations

import base64
import hashlib
import shutil
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import upstream as U  # noqa: E402
from digest import canonical  # noqa: E402

SUITE = "c2sp-witness-notes/v1"
SPEC = {
    "repository": "https://github.com/C2SP/C2SP",
    "commit": "d35150e795e178b7ad26cdff0ec1877bcc9e9723",
    "documents": {
        "signed-note.md": "bd9bf002294385e0cf3c79aac74b193a3831ccc7b32073fb00baa727653816ae",
        "tlog-checkpoint.md": "528317ad4dabb0568a1c20728b74fdab6fbad99749cc2fb089e8fe92c8ddf00e",
        "tlog-cosignature.md": "9cf3f0ef2690319697fcbb4d1e823b593d90a1769912fdcb859ab89a3f924fbe",
    },
    "text": "upstream",
}
ACCEPT, REJECT, INDETERMINATE = "accept", "reject", "indeterminate"
DASH = "—"
SIG_ED25519, SIG_COSIG_V1, SIG_MLDSA44 = 0x01, 0x04, 0x06
TIMESTAMP = 1795900000
LOG_NAME = "example.com/c2sp-witness-vectors"
LOG_SEED = hashlib.sha256(b"vectors-c2sp-witness log key").digest()
CP_SIZE, CP_ROOT = "20852163", "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I="

XMOD = {"repository": "https://go.googlesource.com/mod", "version": "v0.41.0",
        "commit": "d0a27b2d4a48460806692bf5c87fc157c3c65292", "path": "sumdb/note/note_test.go"}
FORMATS = {"repository": "https://github.com/transparency-dev/formats",
           "commit": "c97e37833724f18319aeaa71785fe3cd88368aa3"}
C2SP_DOC = {"repository": SPEC["repository"], "commit": SPEC["commit"]}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def key_id(name: str, sig_type: int, public: bytes) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + bytes([sig_type]) + public).digest()[:4]


def vkey(name: str, sig_type: int, public: bytes) -> str:
    return f"{name}+{key_id(name, sig_type, public).hex()}+{b64(bytes([sig_type]) + public)}"


def private_key(skey: str) -> tuple[str, Ed25519PrivateKey]:
    """A golang.org/x/mod PRIVATE+KEY string: name, key ID, base64(0x01 || 32-byte seed)."""
    _, _, name, _, material = skey.split("+", 4)
    raw = unb64(material)
    if raw[0] != SIG_ED25519 or len(raw) != 33:
        raise ValueError("not an Ed25519 private key")
    return name, Ed25519PrivateKey.from_private_bytes(raw[1:])


def public_raw(key: Ed25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sig_line(name: str, signature: bytes) -> str:
    return f"{DASH} {name} {b64(signature)}\n"


def sign_note(text: str, name: str, key: Ed25519PrivateKey) -> str:
    """An Ed25519 (0x01) signature line over the note text."""
    return sig_line(name, key_id(name, SIG_ED25519, public_raw(key)) + key.sign(text.encode()))


def cosign_ed25519(body: str, name: str, key: Ed25519PrivateKey, timestamp: int) -> str:
    """A cosignature/v1 (0x04) line: key ID, 8-byte timestamp, Ed25519 over the signed message."""
    message = f"cosignature/v1\ntime {timestamp}\n{body}".encode()
    prefix = key_id(name, SIG_COSIG_V1, public_raw(key)) + timestamp.to_bytes(8, "big")
    return sig_line(name, prefix + key.sign(message))


def checkpoint(origin: str = LOG_NAME, size: str = CP_SIZE, root: str = CP_ROOT, *extensions: str) -> str:
    return "".join(f"{line}\n" for line in (origin, size, root, *extensions))


PETER_NAME, PETER = private_key(U.PETER_SKEY)
WIT1_NAME, WIT1 = private_key(U.ED_WIT1_SKEY)
LOG = Ed25519PrivateKey.from_private_bytes(LOG_SEED)
LOG_VKEY = vkey(LOG_NAME, SIG_ED25519, public_raw(LOG))
WIT1_COSIG_VKEY = vkey(WIT1_NAME, SIG_COSIG_V1, public_raw(WIT1))
MLDSA_PUBLIC = unb64(U.MLDSA_W1_VKEY.split("+", 2)[2])[1:]


def split_mldsa_cp() -> tuple[str, str, bytes]:
    body, _, line = U.MLDSA_W1_CP.partition("\n\n")
    name, sig = line[len(DASH) + 1:].rstrip("\n").split(" ")
    return body + "\n", name, unb64(sig)


def flip_padding(text: str) -> str:
    """The same bytes in non-canonical base64: set a padding bit of the last data character."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    stripped = text.rstrip("=")
    last = alphabet.index(stripped[-1])
    if last & 1:
        raise ValueError("padding bit already set")
    return stripped[:-1] + alphabet[last | 1] + text[len(stripped):]


def source_xmod(test: str) -> dict[str, Any]:
    return {"kind": "upstream", **XMOD, "test": test}


def source_formats(path: str, test: str) -> dict[str, Any]:
    return {"kind": "upstream", **FORMATS, "path": path, "test": test}


def derived(base: str, change: str) -> dict[str, Any]:
    return {"kind": "derived", "from": base, "change": change}


def generated(keys: str) -> dict[str, Any]:
    return {"kind": "generated", "keys": keys}


def rule(document: str, section: str, text: str) -> dict[str, str]:
    return {"document": document, "section": section, "text": text}


NOTE_FORMAT = rule("signed-note.md", "Format", "A signed note consists of a text ending in newline (U+000A), "
                   "followed by a blank line (only a newline), followed by one or more signature lines of this "
                   "form: em dash (U+2014), space (U+0020), key name, space, base64-encoded signature, newline.")
NO_KNOWN = rule("signed-note.md", "Signatures", "If no signature from a known key verifies successfully, "
                "clients MUST reject the note.")
IGNORE_UNKNOWN = rule("signed-note.md", "Signatures", "Verifiers MUST ignore signatures from unknown keys, even "
                      "if they share a name or ID (but not both) with a known key.")
CANONICAL_B64 = rule("signed-note.md", "Conventions used in this document", "Encoders MUST generate canonical "
                     "base64 according to RFC 4648, Section 3.5, and decoders MUST reject non-canonical encodings.")
CP_CANONICAL_B64 = rule("tlog-checkpoint.md", "Conventions used in this document", "Encoders MUST generate "
                        "canonical base64 according to RFC 4648, Section 3.5, and decoders MUST reject "
                        "non-canonical encodings.")
CP_TEXT = rule("tlog-checkpoint.md", "Note text", "The note text of a checkpoint is a sequence of at least three "
               "non-empty lines, separated by newlines (U+000A).")
CP_SIZE_RULE = rule("tlog-checkpoint.md", "Note text", "The second line is the tree size, the number of leaves in "
                    "the tree encoded as an ASCII decimal.")
ED_COSIG_EXT = rule("tlog-checkpoint.md", "Ed25519 Checkpoint Cosignatures", "Extension lines from the checkpoint "
                    "MUST be included in the signature computation.")
MLDSA_EXT = rule("tlog-checkpoint.md", "Signatures", "Note that ML-DSA-44 checkpoint cosignatures don't sign the "
                 "extension lines, which SHOULD be empty.")
MLDSA_STRUCT = rule("tlog-cosignature.md", "ML-DSA-44", "the signature value is computed according to [FIPS 204], "
                    "over a CosignedSubtree structure")


class Cases:
    def __init__(self) -> None:
        self.members: list[dict[str, Any]] = []

    def add(self, member_id: str, kind: str, case: dict[str, Any], verdict: str, rule_: dict[str, str],
            source: dict[str, Any], attack: str, readings: list[dict[str, str]] | None = None) -> None:
        if (verdict == INDETERMINATE) != (readings is not None):
            raise ValueError(f"{member_id}: readings go with an indeterminate verdict and only with it")
        expected: dict[str, Any] = {"verdict": verdict}
        if readings is not None:
            expected["readings"] = readings
        self.members.append({"id": member_id, "kind": kind, "case": case, "expected": expected,
                             "rule": rule_, "source": source, "attack": attack})

    def note(self, member_id: str, note: bytes | str, keys: list[str], verdict: str, rule_: dict[str, str],
             source: dict[str, Any], attack: str, readings: list[dict[str, str]] | None = None,
             kind: str = "note") -> None:
        data = note.encode() if isinstance(note, str) else note
        self.add(member_id, kind, {"noteBase64": b64(data), "verifierKeys": keys}, verdict, rule_, source,
                 attack, readings)

    def checkpoint(self, member_id: str, note: bytes | str, keys: list[str], verdict: str,
                   rule_: dict[str, str], source: dict[str, Any], attack: str,
                   readings: list[dict[str, str]] | None = None) -> None:
        self.note(member_id, note, keys, verdict, rule_, source, attack, readings, kind="checkpoint")


def note_cases(c: Cases) -> None:
    text, peter, enoch = U.SUMDB_TEXT, U.PETER_SIG, U.ENOCH_SIG
    peter_bad = peter[:60] + "ABCD" + peter[60:]
    enoch_bad = enoch[:60] + "ABCD" + enoch[60:]
    c.note("note-c2sp-example", U.FOO_NOTE, [U.FOO_VKEY], ACCEPT,
           rule("signed-note.md", "Verifier keys, Example", "The following verifier key ... verifies the "
                "following signed note"),
           {"kind": "upstream", **C2SP_DOC, "path": "signed-note.md", "test": "Verifier keys, Example"},
           "control: the specification's own example")
    c.note("note-sumdb-peter", text + "\n" + peter, [U.PETER_VKEY], ACCEPT, NO_KNOWN, source_xmod("TestOpen"),
           "control: one Ed25519 signature from the one known key")
    c.note("note-two-signers-one-known", text + "\n" + peter + enoch, [U.PETER_VKEY], ACCEPT, IGNORE_UNKNOWN,
           source_xmod("TestOpen, one signature verified and one not"),
           "a signature from a key the verifier does not hold is ignored, not a failure")
    c.note("note-two-signers-both-known", text + "\n" + peter + enoch, [U.PETER_VKEY, U.ENOCH_VKEY], ACCEPT,
           NO_KNOWN, source_xmod("TestOpen, both verified"), "control: two known keys, both verify")
    c.note("note-no-known-key", text + "\n" + peter + enoch, [U.FOO_VKEY], REJECT, NO_KNOWN,
           source_xmod("TestOpen, both unverified"),
           "two well-formed signatures, neither from a key the verifier holds")
    c.note("note-known-key-bad-signature", text + "\n" + peter_bad, [U.PETER_VKEY], REJECT, NO_KNOWN,
           source_xmod("TestOpen, invalid signature"),
           "the only signature from a known key does not verify (four characters inserted)")
    c.note("note-known-bad-beside-known-good", text + "\n" + peter + enoch_bad, [U.PETER_VKEY, U.ENOCH_VKEY],
           INDETERMINATE,
           rule("signed-note.md", "Signatures", "If a signature from a known key fails to verify, clients SHOULD "
                "reject the whole note."),
           derived("note-two-signers-both-known", "four characters inserted into EnochRoot's signature"),
           "one known key verifies and another known key's signature fails",
           [{"verdict": REJECT, "when": "the verifier follows the SHOULD and rejects a note with any failing "
             "known signature (golang.org/x/mod sumdb/note does)"},
            {"verdict": ACCEPT, "when": "the verifier accepts on the verified known signature; the MUST applies "
             "only when no known signature verifies"}])
    c.note("note-duplicate-and-unknown-lines", text + "\n" + peter + peter + enoch + enoch + enoch_bad,
           [U.PETER_VKEY], ACCEPT, IGNORE_UNKNOWN,
           source_xmod("TestOpen, duplicated verified and unverified signatures"),
           "repeated lines and a corrupted line, all from the known key repeated or from an unknown key")
    c.note("note-unknown-id-same-name", text + "\n" + peter + sig_line(PETER_NAME, b"\x00\x00\x00\x00" + bytes(64)),
           [U.PETER_VKEY], ACCEPT, IGNORE_UNKNOWN,
           derived("note-sumdb-peter", "a second line under the name PeterNeumann with key ID 00000000"),
           "a line sharing the known key's name but not its ID belongs to an unknown key and is ignored")
    c.note("note-unknown-id-only", text + "\n" + sig_line(PETER_NAME, b"\x00\x00\x00\x00" + bytes(64)),
           [U.PETER_VKEY], REJECT, NO_KNOWN,
           derived("note-sumdb-peter", "the only line names PeterNeumann with key ID 00000000"),
           "the known name with another ID is not the known key, so no known signature exists")
    unknown = "".join(sig_line(f"example.com/unknown-{i:02d}", hashlib.sha256(bytes([i])).digest()[:4] + bytes(64))
                      for i in range(15))
    c.note("note-sixteen-signatures", text + "\n" + unknown + peter, [U.PETER_VKEY], ACCEPT,
           rule("signed-note.md", "Format", "Verifiers SHOULD apply a maximum limit to the number of signatures "
                "in a note (or, equivalently, to the overall size of a note), but MUST accept at least up to 16 "
                "signatures."),
           derived("note-sumdb-peter", "fifteen lines from unknown keys before PeterNeumann's line"),
           "a signature limit below 16 rejects a note the specification says must be accepted")
    c.note("note-one-hundred-one-signatures", text + "\n" + peter * 101, [U.PETER_VKEY], INDETERMINATE,
           rule("signed-note.md", "Format", "Verifiers SHOULD apply a maximum limit to the number of signatures "
                "in a note ... but MUST accept at least up to 16 signatures."),
           source_xmod("TestOpen, too many signatures"), "101 copies of one valid signature line",
           [{"verdict": REJECT, "when": "the verifier's limit is below 101 (golang.org/x/mod allows 100)"},
            {"verdict": ACCEPT, "when": "the verifier's limit is 101 or more"}])
    for member_id, msg, attack in (
        ("note-text-only", text, "a text with no blank line and no signature lines"),
        ("note-blank-line-no-signatures", text + "\n", "the blank line is there and no signature line follows"),
        ("note-last-line-no-newline", text + "\n" + peter[:-1], "the signature line does not end in a newline"),
        ("note-line-after-signatures", text + "\n" + peter + "Unexpected line.\n",
         "a line after the signatures that is not a signature line"),
    ):
        c.note(member_id, msg, [U.PETER_VKEY], REJECT, NOTE_FORMAT, source_xmod("TestOpen, invalid encoded message"),
               attack)
    c.note("note-control-character", "\x01" + text + "\n" + peter, [U.PETER_VKEY], REJECT,
           rule("signed-note.md", "Format", "Signed notes MUST be valid UTF-8 and MUST NOT contain any ASCII "
                "control characters (those below U+0020) other than newline."),
           source_xmod("TestOpen, invalid encoded message"), "a U+0001 before the text")
    c.note("note-invalid-utf8", b"\xff" + (text + "\n" + peter).encode(), [U.PETER_VKEY], REJECT,
           rule("signed-note.md", "Format", "Signed notes MUST be valid UTF-8 and MUST NOT contain any ASCII "
                "control characters (those below U+0020) other than newline."),
           source_xmod("TestOpen, invalid encoded message"), "a 0xFF byte before the text")
    c.note("note-key-name-with-space", text + "\n" + peter.replace(PETER_NAME, "Peter Neumann"), [U.PETER_VKEY],
           REJECT,
           rule("signed-note.md", "Format", "Key names MUST be non-empty and MUST NOT contain any Unicode spaces "
                "or plus (U+002B) characters."),
           derived("note-sumdb-peter", "the signature line names 'Peter Neumann'"),
           "a key name with a space, so the line has four space-separated fields")
    c.note("note-signature-noncanonical-base64", text + "\n" + f"{DASH} {PETER_NAME} "
           f"{flip_padding(peter.rstrip(chr(10)).split(' ')[2])}\n", [U.PETER_VKEY], REJECT, CANONICAL_B64,
           derived("note-sumdb-peter", "a padding bit set in the last base64 character of the signature"),
           "the signature decodes, by a lenient decoder, to the same valid bytes")
    multi = "First paragraph.\n\nSecond paragraph after an empty line.\n"
    c.note("note-text-with-empty-line", multi + "\n" + sign_note(multi, PETER_NAME, PETER), [U.PETER_VKEY],
           ACCEPT,
           rule("signed-note.md", "Format", "The note text MAY contain empty lines; the text is separated from "
                "the signatures by the last empty line in the note."),
           generated("sumdb/note's published PeterNeumann private key"),
           "a reader that splits at the first empty line verifies the wrong text")
    wrong_id = PETER_NAME + '+00000000+' + U.PETER_VKEY.split('+', 2)[2]
    c.note("note-vkey-id-not-derived", text + "\n" + peter, [wrong_id], REJECT,
           rule("signed-note.md", "Verifier keys", "The key name and ID MUST match those used in the signatures."),
           derived("note-sumdb-peter", "the verifier key carries PeterNeumann's public key under key ID 00000000"),
           "the signature line's ID c74f20a3 matches no key the verifier holds")
    c.note("note-rekor-ecdsa", U.REKOR_NOTE, [U.REKOR_VKEY], ACCEPT, NO_KNOWN,
           source_formats("note/note_verifier_test.go", "TestNewECDSAVerifier, sigstore works"),
           "control: a Sigstore Rekor checkpoint, ECDSA (0x02)")
    c.note("note-pixel-ecdsa", U.PIXEL_NOTE, [U.PIXEL_VKEY], ACCEPT, NO_KNOWN,
           source_formats("note/note_verifier_test.go", "TestNewECDSAVerifier, pixel works"),
           "control: a Pixel transparency log checkpoint, ECDSA (0x02)")
    c.note("note-rekor-ecdsa-bad-signature", U.REKOR_BAD_SIG_NOTE, [U.REKOR_VKEY], REJECT, NO_KNOWN,
           source_formats("note/note_verifier_test.go", "TestNewECDSAVerifier, invalid signature"),
           "the only known signature is corrupted")


def checkpoint_cases(c: Cases) -> None:
    def signed(body: str) -> str:
        return body + "\n" + sign_note(body, LOG_NAME, LOG)

    gen = generated("the corpus log key (seed SHA-256 of 'vectors-c2sp-witness log key')")
    c.checkpoint("checkpoint-ed25519-log", signed(checkpoint()), [LOG_VKEY], ACCEPT, CP_TEXT, gen,
                 "control: origin, size and root, signed by the log")
    c.checkpoint("checkpoint-ed25519-log-extension", signed(checkpoint(LOG_NAME, CP_SIZE, CP_ROOT, "ext one")),
                 [LOG_VKEY], ACCEPT,
                 rule("tlog-checkpoint.md", "Note text", "Any following lines are extension lines, opaque and "
                      "OPTIONAL."), gen,
                 "an extension line that the log's Ed25519 signature covers")
    c.checkpoint("checkpoint-two-lines", signed(f"{LOG_NAME}\n{CP_SIZE}\n"), [LOG_VKEY], REJECT, CP_TEXT, gen,
                 "a signed note with an origin and a size and no root hash line")
    c.checkpoint("checkpoint-empty-extension-line", signed(checkpoint(LOG_NAME, CP_SIZE, CP_ROOT, "", "ext")),
                 [LOG_VKEY], REJECT,
                 rule("tlog-checkpoint.md", "Note text", "Extension lines, if any, MUST be non-empty."), gen,
                 "an empty line between the root hash and an extension line")
    for member_id, size, attack in (
        ("checkpoint-size-negative", "-1", "a size with a minus sign"),
        ("checkpoint-size-plus-sign", "+20852163", "a size with a plus sign"),
        ("checkpoint-size-hex", "0x13e2c43", "a size in hexadecimal"),
    ):
        c.checkpoint(member_id, signed(checkpoint(LOG_NAME, size)), [LOG_VKEY], REJECT, CP_SIZE_RULE, gen, attack)
    c.checkpoint("checkpoint-root-31-bytes", signed(checkpoint(LOG_NAME, CP_SIZE, b64(unb64(CP_ROOT)[:31]))),
                 [LOG_VKEY], REJECT,
                 rule("tlog-checkpoint.md", "Note text", "The third line is the root hash, the base64 encoding of "
                      "the root of the RFC 6962 Merkle hash tree at the specified tree size."), gen,
                 "a root hash of 31 bytes, which no SHA-256 RFC 6962 tree has")
    c.checkpoint("checkpoint-root-noncanonical-base64",
                 signed(checkpoint(LOG_NAME, CP_SIZE, flip_padding(CP_ROOT))), [LOG_VKEY], REJECT,
                 CP_CANONICAL_B64, gen, "the root hash in non-canonical base64, signed as written")
    body = checkpoint()
    line = sign_note(body, LOG_NAME, LOG)
    c.checkpoint("checkpoint-duplicate-signature-line", body + "\n" + line + line, [LOG_VKEY], INDETERMINATE,
                 rule("tlog-checkpoint.md", "Signatures", "there MUST NOT be multiple signature lines with both the "
                      "same key name and the same key id."), gen,
                 "the log's one valid signature line twice",
                 [{"verdict": REJECT, "when": "the verifier enforces the MUST NOT on the checkpoint it reads"},
                  {"verdict": ACCEPT, "when": "the verifier reads the MUST NOT as binding the signer only and "
                   "accepts the verified line (golang.org/x/mod sumdb/note accepts repeated lines)"}])
    rome_root = "2q1K6aiIJR+F7TyhiWOghoWOjY0/3dVBLsBbAvB4xCw="
    rome_test = "TestVerify"
    c.checkpoint("checkpoint-static-ct-rome", U.ROME_CP, [U.ROME_VKEY], ACCEPT, NO_KNOWN,
                 source_formats("note/note_rfc6962_test.go", f"{rome_test}, works - rome"),
                 "control: a live Static CT checkpoint, RFC 6962 TreeHeadSignature (0x05)")
    c.checkpoint("checkpoint-rome-noncanonical-root", U.ROME_CP.replace("4xCw=", "4xCx=", 1), [U.ROME_VKEY],
                 REJECT, CP_CANONICAL_B64,
                 source_formats("note/note_rfc6962_test.go", f"{rome_test}, non-canonical base64 root hash"),
                 "the TreeHeadSignature covers the decoded hash, so a lenient decoder still verifies it")
    c.checkpoint("checkpoint-rome-leading-zero-size", U.ROME_CP.replace("\n115474666\n", "\n0115474666\n", 1),
                 [U.ROME_VKEY], INDETERMINATE, CP_SIZE_RULE,
                 source_formats("note/note_rfc6962_test.go", f"{rome_test}, leading zero in size"),
                 "the TreeHeadSignature covers the integer, so 0115474666 and 115474666 verify alike",
                 [{"verdict": REJECT, "when": "the verifier reads ASCII decimal as the canonical form without "
                   "leading zeros (transparency-dev/formats does)"},
                  {"verdict": ACCEPT, "when": "the verifier reads any decimal digit string as an ASCII decimal"}])
    c.checkpoint("checkpoint-rome-origin-changed", "B0rked" + U.ROME_CP, [U.ROME_VKEY], REJECT, NO_KNOWN,
                 source_formats("note/note_rfc6962_test.go", f"{rome_test}, invalid signature"),
                 "six bytes before the origin, so the signed tree head no longer matches")
    assert rome_root in U.ROME_CP


def cosignature_cases(c: Cases) -> None:
    gen = generated("transparency-dev/formats' published Wit1 private key, signed here as cosignature/v1 (0x04)")
    body = checkpoint()
    log_line = sign_note(body, LOG_NAME, LOG)
    cosig = cosign_ed25519(body, WIT1_NAME, WIT1, TIMESTAMP)
    ed_rule = rule("tlog-cosignature.md", "Ed25519", "The signature value is computed according to [RFC 8032] over "
                   "the concatenation of the following lines.")
    c.checkpoint("cosig-ed25519", body + "\n" + log_line + cosig, [LOG_VKEY, WIT1_COSIG_VKEY], ACCEPT, ed_rule, gen,
                 "control: a log signature and an Ed25519 checkpoint cosignature, both known")
    c.checkpoint("cosig-ed25519-only-witness-known", body + "\n" + log_line + cosig, [WIT1_COSIG_VKEY], ACCEPT,
                 IGNORE_UNKNOWN, gen, "the verifier holds the witness key alone; the log line is unknown and ignored")
    raw = unb64(cosig.rstrip("\n").split(" ")[2])
    later = raw[:4] + (TIMESTAMP + 1).to_bytes(8, "big") + raw[12:]
    c.checkpoint("cosig-ed25519-timestamp-changed", body + "\n" + sig_line(WIT1_NAME, later), [WIT1_COSIG_VKEY],
                 REJECT, NO_KNOWN, derived("cosig-ed25519", "the 8-byte timestamp raised by one second"),
                 "the timestamp is signed: a cosignature cannot be re-dated")
    ext_body = checkpoint(LOG_NAME, CP_SIZE, CP_ROOT, "ext one")
    c.checkpoint("cosig-ed25519-extension-covered",
                 ext_body + "\n" + cosign_ed25519(ext_body, WIT1_NAME, WIT1, TIMESTAMP), [WIT1_COSIG_VKEY], ACCEPT,
                 ED_COSIG_EXT, gen, "control: the cosignature is computed over the extension line")
    c.checkpoint("cosig-ed25519-extension-added", ext_body + "\n" + cosig, [WIT1_COSIG_VKEY], REJECT, ED_COSIG_EXT,
                 derived("cosig-ed25519", "an extension line added after the witness signed"),
                 "an Ed25519 cosignature over the bare checkpoint does not cover a later extension line")
    c.checkpoint("cosig-ed25519-held-as-plain-ed25519", body + "\n" + cosig, [U.ED_WIT1_VKEY], REJECT, NO_KNOWN,
                 derived("cosig-ed25519", "the verifier holds Wit1's Ed25519 (0x01) verifier key"),
                 "the same public key under type 0x01 has another key ID, so the 0x04 line is from an unknown key")

    torch = source_formats("note/note_cosigv1_test.go", "TestMLDSAVerifyTorchwood (signature generated by "
                           "filippo.io/torchwood)")
    ml_body, ml_name, ml_sig = split_mldsa_cp()
    c.checkpoint("cosig-mldsa44-torchwood", U.MLDSA_W1_CP, [U.MLDSA_W1_VKEY], ACCEPT, MLDSA_STRUCT, torch,
                 "control: an ML-DSA-44 checkpoint cosignature (0x06)")
    stamp = int.from_bytes(ml_sig[4:12], "big")
    moved = ml_sig[:4] + (stamp + 1).to_bytes(8, "big") + ml_sig[12:]
    c.checkpoint("cosig-mldsa44-timestamp-changed", ml_body + "\n" + sig_line(ml_name, moved), [U.MLDSA_W1_VKEY],
                 REJECT, MLDSA_STRUCT, derived("cosig-mldsa44-torchwood", "the 8-byte timestamp raised by one"),
                 "the timestamp is inside CosignedSubtree")
    grown = ml_body.replace("\n15\n", "\n16\n", 1)
    c.checkpoint("cosig-mldsa44-size-changed", grown + "\n" + sig_line(ml_name, ml_sig), [U.MLDSA_W1_VKEY], REJECT,
                 MLDSA_STRUCT, derived("cosig-mldsa44-torchwood", "the tree size changed from 15 to 16"),
                 "end = tree size is inside CosignedSubtree")
    other = "witness.example/w2"
    renamed_vkey = vkey(other, SIG_MLDSA44, MLDSA_PUBLIC)
    renamed = key_id(other, SIG_MLDSA44, MLDSA_PUBLIC) + ml_sig[4:]
    c.checkpoint("cosig-mldsa44-renamed-cosigner", ml_body + "\n" + sig_line(other, renamed), [renamed_vkey], REJECT,
                 rule("tlog-cosignature.md", "Cosignature algorithms", "Moreover, it commits to the cosigner's name"),
                 derived("cosig-mldsa44-torchwood", "the key and line renamed witness.example/w2, key ID recomputed"),
                 "the same ML-DSA-44 public key under another cosigner name: the name is inside CosignedSubtree")
    plus = ml_body.replace("\n15\n", "\n+15\n", 1)
    c.checkpoint("cosig-mldsa44-size-plus-sign", plus + "\n" + sig_line(ml_name, ml_sig), [U.MLDSA_W1_VKEY], REJECT,
                 CP_SIZE_RULE, derived("cosig-mldsa44-torchwood", "the tree size written +15"),
                 "CosignedSubtree carries the integer 15, so a parser that reads +15 as 15 verifies it")
    zero = ml_body.replace("\n15\n", "\n015\n", 1)
    c.checkpoint("cosig-mldsa44-leading-zero-size", zero + "\n" + sig_line(ml_name, ml_sig), [U.MLDSA_W1_VKEY],
                 INDETERMINATE, CP_SIZE_RULE, derived("cosig-mldsa44-torchwood", "the tree size written 015"),
                 "CosignedSubtree carries the integer 15, so 015 and 15 verify alike",
                 [{"verdict": REJECT, "when": "the verifier reads ASCII decimal as the canonical form without "
                   "leading zeros (transparency-dev/formats does)"},
                  {"verdict": ACCEPT, "when": "the verifier reads any decimal digit string as an ASCII decimal"}])
    ext = ml_body + "ext one\n"
    c.checkpoint("cosig-mldsa44-extension-added", ext + "\n" + sig_line(ml_name, ml_sig), [U.MLDSA_W1_VKEY],
                 INDETERMINATE, MLDSA_EXT,
                 derived("cosig-mldsa44-torchwood", "an extension line added after the witness signed"),
                 "the cosignature still verifies and no signature covers the extension line",
                 [{"verdict": ACCEPT, "when": "the verifier checks the signature and ignores extension lines, as "
                   "the cosignature does"},
                  {"verdict": REJECT, "when": "the verifier refuses extension lines that no verified signature "
                   "covers"}])


def subtree_cases(c: Cases) -> None:
    raw_line = U.MLDSA_W1_SUBTREE_SIG
    name, sig = raw_line[len(DASH) + 1:].rstrip("\n").split(" ")
    torch = source_formats("note/note_cosigv1_test.go", "TestMLDSAVerifySubtreeTorchwood (signature generated by "
                           "filippo.io/torchwood)")
    root = b64(hashlib.sha256(b"test").digest())
    sub_rule = rule("tlog-cosignature.md", "Subtree cosignatures", "A subtree cosignature signs over: A log origin, "
                    "identifying the log being cosigned. A subtree of the log, defined by its start and end values. "
                    "A subtree hash, the Merkle Tree hash of the specified subtree of the log.")

    def case(origin: str, start: int, end: int, hash_b64: str, signature: str) -> dict[str, Any]:
        return {"logOrigin": origin, "start": start, "end": end, "hashBase64": hash_b64, "cosignerName": name,
                "signatureBase64": signature, "verifierKey": U.MLDSA_W1_VKEY}

    c.add("subtree-mldsa44-torchwood", "subtree-cosignature", case("example.com/log", 8, 16, root, sig), ACCEPT,
          sub_rule, torch, "control: an ML-DSA-44 subtree cosignature over [8, 16), timestamp zero")
    c.add("subtree-mldsa44-hash-changed", "subtree-cosignature",
          case("example.com/log", 8, 16, b64(hashlib.sha256(b"tesu").digest()), sig), REJECT, sub_rule,
          derived("subtree-mldsa44-torchwood", "the subtree hash is SHA-256 of 'tesu'"), "another subtree hash")
    c.add("subtree-mldsa44-range-changed", "subtree-cosignature", case("example.com/log", 8, 15, root, sig), REJECT,
          sub_rule, derived("subtree-mldsa44-torchwood", "end changed from 16 to 15"),
          "the signature is over [8, 16), not [8, 15)")
    c.add("subtree-mldsa44-origin-changed", "subtree-cosignature", case("example.com/other", 8, 16, root, sig),
          REJECT, sub_rule, derived("subtree-mldsa44-torchwood", "log origin example.com/other"),
          "the log origin is inside CosignedSubtree")


def vkey_cases(c: Cases) -> None:
    shape = rule("signed-note.md", "Verifier keys", "Verifier keys (or vkeys for short) are encoded as text strings "
                 "composed of three parts separated by a plus (U+002B) character: the key name, the hex encoding of "
                 "the key ID, and the base64 encoding of the concatenation of the signature type and the public key "
                 "material.")
    ver = "note/note_verifier_test.go"
    c.add("vkey-two-parts", "vkey", {"vkey": "bananas.sigstore.dev+12344556"}, REJECT, shape,
          source_formats(ver, "TestNewECDSAVerifier, wrong number of parts"), "no key material part")
    c.add("vkey-invalid-base64", "vkey", {"vkey": "rekor.sigstore.dev+12345678+THIS_IS_NOT_BASE64!"}, REJECT, shape,
          source_formats(ver, "TestNewECDSAVerifier, invalid base64"), "key material that is not base64")
    c.add("vkey-noncanonical-base64", "vkey", {"vkey": U.REKOR_VKEY[:-2] + "d="}, REJECT, CANONICAL_B64,
          source_formats(ver, "TestNewECDSAVerifier, non-canonical base64"),
          "'WLc=' written 'WLd=': the same bytes with a padding bit set")
    c.add("vkey-ed25519-control", "vkey", {"vkey": U.PETER_VKEY}, ACCEPT, shape, source_xmod("TestOpen"),
          "control: a well-formed Ed25519 verifier key")
    c.add("vkey-name-with-plus", "vkey", {"vkey": "Peter+Neumann+" + U.PETER_VKEY.split("+", 1)[1]}, REJECT,
          rule("signed-note.md", "Format", "Key names MUST be non-empty and MUST NOT contain any Unicode spaces or "
               "plus (U+002B) characters."),
          derived("vkey-ed25519-control", "the name written Peter+Neumann"), "four plus-separated parts")


def members() -> list[dict[str, Any]]:
    c = Cases()
    note_cases(c)
    checkpoint_cases(c)
    cosignature_cases(c)
    subtree_cases(c)
    vkey_cases(c)
    ids = [m["id"] for m in c.members]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate case id")
    return c.members


def generate(target: Path = HERE) -> None:
    cases = target / "cases"
    if cases.exists():
        shutil.rmtree(cases)
    vectors = []
    for member in members():
        directory = cases / member["id"]
        directory.mkdir(parents=True)
        data = canonical(member["case"])
        (directory / "case.json").write_bytes(data)
        vectors.append({key: member[key] for key in ("id", "kind", "expected", "rule", "source", "attack")}
                       | {"path": f"cases/{member['id']}", "files": {"case.json": hashlib.sha256(data).hexdigest()}})
    manifest: dict[str, Any] = {
        "suite": SUITE,
        "specification": SPEC,
        "corpusDigest": hashlib.sha256(canonical(vectors)).hexdigest(),
        "vectors": vectors,
    }
    verdicts = [entry["expected"]["verdict"] for entry in vectors]
    manifest["counts"] = {word: verdicts.count(word) for word in (ACCEPT, REJECT, INDETERMINATE)}
    (target / "MANIFEST.json").write_bytes(canonical(manifest))


if __name__ == "__main__":
    generate(Path(sys.argv[1]) if len(sys.argv) > 1 else HERE)
