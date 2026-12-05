//! The one reader of a signed catch-record envelope.
//!
//! A catch-record is a DSSE envelope whose payload is the RFC 8785 canonical
//! bytes of one flat JSON record, signed with ed25519 under the payload type
//! [`PAYLOAD_TYPE`]. Every reader of that envelope, in every language, calls
//! this crate (directly, or through a binding) instead of carrying its own copy
//! of the rules. The rules are in `RULES.md` beside this file; each refusal
//! names the rule it enforces ([`Rule`]), and every verdict carries
//! [`POLICY_VERSION`] so a binding can prove which rule set answered.
//!
//! # What a success means, and what it does not
//!
//! [`verify_envelope`] returns an [`AuthenticatedPayload`]: the exact bytes the
//! pinned key signed, which are one JSON object in their own RFC 8785 form, with
//! integers only, printable-ASCII member names and at most two levels of
//! nesting. It does NOT validate the record against its schema or vocabulary
//! (layer R of the rules). A caller reads the record's fields from
//! [`AuthenticatedPayload::payload`] by exact member name and then applies the
//! schema.
//!
//! # Order of checks
//!
//! The layers run in one fixed order, and the first failure is the refusal:
//! E2 (envelope text), E1 (payload type), E4 (base64 spellings), E3
//! (signature), then the payload layers through [`check_payload`]. The order is
//! fixed by data dependency (a signature cannot be checked before its base64 is
//! decoded), so every binding reports the same rule for the same bytes because
//! every binding runs this code.

#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dsse::{Ed25519Verifier, Verifier as _};
use jcs_admit::{Options, Value};

/// The DSSE payload type of a version-2 catch-record.
pub const PAYLOAD_TYPE: &str = "application/vnd.probity.catch-record.v2+json";

/// The rule set this crate implements. Returned with every verdict, so a
/// consumer can refuse an answer given under a rule set it was not built for.
pub const POLICY_VERSION: &str = "catch-record-rules/1";

/// The most signature entries an envelope may carry and still be read (E2).
pub const MAX_SIGNATURES: usize = 1024;

/// The largest envelope text, in bytes, this crate reads (E2). Bounds the heap
/// before any parse. A catch-record envelope is a few kilobytes.
pub const MAX_ENVELOPE_BYTES: usize = 1 << 20;

/// The deepest nesting of the envelope text: envelope, signatures, entry.
const ENVELOPE_DEPTH: usize = 3;

/// The deepest nesting of a payload (P6): the record object, and one array or
/// object inside it.
pub const MAX_PAYLOAD_DEPTH: usize = 2;

/// An ed25519 signature is 64 raw bytes (E3).
const SIGNATURE_LEN: usize = 64;

/// The rule a refusal enforces, as numbered in `RULES.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// The payload type is exactly [`PAYLOAD_TYPE`].
    E1,
    /// The envelope text is one strict DSSE envelope.
    E2,
    /// `signatures[0]` is a 64-byte ed25519 signature that verifies.
    E3,
    /// `payload` and every `sig` are canonical padded standard base64.
    E4,
    /// The payload strings are Unicode scalar values.
    P1,
    /// The payload is one JSON object.
    P2,
    /// The payload bytes are their own RFC 8785 form.
    P3,
    /// Every value is a string, integer, boolean, array or object.
    P4,
    /// Every integer has magnitude at most 2^53 - 1.
    P5,
    /// Nothing is nested deeper than [`MAX_PAYLOAD_DEPTH`].
    P6,
    /// Every member name is printable ASCII.
    N1,
}

impl Rule {
    /// The rule's identifier, as written in `RULES.md` and in the vectors.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::E1 => "E1",
            Self::E2 => "E2",
            Self::E3 => "E3",
            Self::E4 => "E4",
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
            Self::P4 => "P4",
            Self::P5 => "P5",
            Self::P6 => "P6",
            Self::N1 => "N1",
        }
    }
}

impl core::fmt::Display for Rule {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

/// Why an envelope or payload was refused.
///
/// [`Refusal::rule`] is the stable part of the contract. [`Refusal::reason`] is
/// a short fixed text for a person; it is not a contract and a binding must not
/// branch on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    rule: Rule,
    reason: &'static str,
}

impl Refusal {
    const fn new(rule: Rule, reason: &'static str) -> Self {
        Self { rule, reason }
    }

    /// The rule the input broke.
    #[must_use]
    pub const fn rule(&self) -> Rule {
        self.rule
    }

    /// A fixed description of the failure, for a log line.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        self.reason
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({}): {}", self.rule, POLICY_VERSION, self.reason)
    }
}

impl std::error::Error for Refusal {}

/// The bytes a pinned key signed, after every rule of layers E, P and N held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPayload {
    payload: Vec<u8>,
}

impl AuthenticatedPayload {
    /// The exact signed bytes: one JSON object in its RFC 8785 form.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Takes the signed bytes.
    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}

/// The envelope's members after E2, still base64 text.
struct EnvelopeText {
    payload: String,
    payload_type: String,
    sigs: Vec<String>,
}

/// Verifies one catch-record envelope against one pinned ed25519 public key.
///
/// `envelope` is the envelope's JSON text exactly as read (one line of a
/// signed JSON-lines file, or one file), never a re-serialization of a parsed
/// object: rule E2 is about the text.
///
/// # Errors
///
/// A [`Refusal`] naming the first rule, in the order of the module
/// documentation, that the input breaks.
pub fn verify_envelope(
    envelope: &[u8],
    public_key: &[u8; 32],
) -> Result<AuthenticatedPayload, Refusal> {
    let text = read_envelope(envelope)?;
    if text.payload_type != PAYLOAD_TYPE {
        return Err(Refusal::new(
            Rule::E1,
            "payloadType is not the catch-record type",
        ));
    }
    let payload = decode_base64(&text.payload)?;
    let mut first = None;
    for (i, s) in text.sigs.iter().enumerate() {
        let raw = decode_base64(s)?;
        if i == 0 {
            first = Some(raw);
        }
    }
    let Some(sig) = first else {
        return Err(Refusal::new(Rule::E3, "no signature entry"));
    };
    if sig.len() != SIGNATURE_LEN {
        return Err(Refusal::new(Rule::E3, "signatures[0] is not 64 bytes"));
    }
    let key = Ed25519Verifier::from_bytes(public_key)
        .map_err(|_| Refusal::new(Rule::E3, "the pinned key is not an ed25519 point"))?;
    let message = dsse::pae(&text.payload_type, &payload);
    if !key.verify(&message, &sig) {
        return Err(Refusal::new(
            Rule::E3,
            "signatures[0] does not verify under the pinned key",
        ));
    }
    check_payload(&payload)?;
    Ok(AuthenticatedPayload { payload })
}

/// Checks the payload layers (P1 to P6 and N1) of signed bytes.
///
/// For a reader whose envelope is verified by another rule set (an evidence
/// bundle's own envelope reader, for instance) and that holds the payload
/// bytes already. It says nothing about any signature.
///
/// # Errors
///
/// A [`Refusal`] naming the first payload rule the bytes break: first the
/// single parse (whichever of P1, P3, P4, P5 or P6 it meets first in document
/// order), then P2, then a pre-order walk for P4 (null) and N1, then P3
/// (CANON-EQ).
pub fn check_payload(payload: &[u8]) -> Result<(), Refusal> {
    let opts = Options::rfc8785()
        .safe_integers(true)
        .integers_only(true)
        .max_depth(MAX_PAYLOAD_DEPTH);
    let (value, canonical) =
        jcs_admit::admit_value_with(payload, &opts).map_err(payload_refusal)?;
    if !matches!(value, Value::Object(_)) {
        return Err(Refusal::new(Rule::P2, "the payload is not a JSON object"));
    }
    walk(&value)?;
    if canonical != payload {
        return Err(Refusal::new(
            Rule::P3,
            "the payload bytes are not their own RFC 8785 form",
        ));
    }
    Ok(())
}

fn walk(value: &Value) -> Result<(), Refusal> {
    match value {
        Value::Null => Err(Refusal::new(Rule::P4, "null value")),
        Value::Bool(_) | Value::Number(_) | Value::Str(_) => Ok(()),
        Value::Array(items) => items.iter().try_for_each(walk),
        Value::Object(members) => members.iter().try_for_each(|(name, v)| {
            if !name.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(Refusal::new(
                    Rule::N1,
                    "a member name is not printable ASCII",
                ));
            }
            walk(v)
        }),
    }
}

fn payload_refusal(e: jcs_admit::Error) -> Refusal {
    use jcs_admit::Error as J;
    match e {
        J::StringNotScalar { .. } => {
            Refusal::new(Rule::P1, "a string is not Unicode scalar values")
        }
        J::NonIntegerNumber { .. } => Refusal::new(Rule::P4, "a number is not an integer"),
        J::UnsafeInteger { .. } | J::NonFiniteNumber { .. } | J::InexactNumber { .. } => {
            Refusal::new(Rule::P5, "an integer is outside +/-(2^53 - 1)")
        }
        J::TooDeep { .. } => Refusal::new(Rule::P6, "nested deeper than two levels"),
        J::TooLarge { .. } => Refusal::new(Rule::P3, "the payload is larger than the byte cap"),
        // Syntax, trailing content, a repeated member and anything the parser adds
        // later: none of these bytes can be their own RFC 8785 form.
        _ => Refusal::new(Rule::P3, "the payload is not one well-formed JSON document"),
    }
}

/// Decodes canonical padded standard base64 and nothing else (E4).
///
/// The `base64` crate's `STANDARD` engine refuses a missing or extra pad, a
/// non-zero spare bit, whitespace and the URL-safe alphabet, so one byte string
/// has one accepted spelling.
fn decode_base64(s: &str) -> Result<Vec<u8>, Refusal> {
    STANDARD
        .decode(s)
        .map_err(|_| Refusal::new(Rule::E4, "not canonical padded standard base64"))
}

/// Reads the envelope text under the strict DSSE reading rule (E2).
fn read_envelope(bytes: &[u8]) -> Result<EnvelopeText, Refusal> {
    let bad = |reason| Refusal::new(Rule::E2, reason);
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(bad("the envelope is larger than the byte cap"));
    }
    // RFC 8785 admission of the text refuses a repeated member (compared on the
    // decoded name), a string that is not Unicode scalar values, a raw control
    // character, invalid UTF-8, trailing content and nesting past the cap.
    let opts = Options::rfc8785().max_depth(ENVELOPE_DEPTH);
    let (value, _) = jcs_admit::admit_value_with(bytes, &opts)
        .map_err(|_| bad("the envelope is not one strict JSON object"))?;
    let Value::Object(members) = value else {
        return Err(bad("the envelope is not a JSON object"));
    };
    let mut payload = None;
    let mut payload_type = None;
    let mut sigs = None;
    for (name, v) in members {
        match (name.as_str(), v) {
            ("payload", Value::Str(s)) => payload = Some(s),
            ("payloadType", Value::Str(s)) => payload_type = Some(s),
            ("signatures", Value::Array(entries)) => sigs = Some(read_signatures(entries)?),
            ("payload" | "payloadType", _) => {
                return Err(bad("payload or payloadType is not a string"))
            }
            ("signatures", _) => return Err(bad("signatures is not an array")),
            _ => {
                return Err(bad(
                    "the envelope has a member other than payload, payloadType and signatures",
                ))
            }
        }
    }
    match (payload, payload_type, sigs) {
        (Some(payload), Some(payload_type), Some(sigs)) => Ok(EnvelopeText {
            payload,
            payload_type,
            sigs,
        }),
        _ => Err(bad("the envelope lacks payload, payloadType or signatures")),
    }
}

fn read_signatures(entries: Vec<Value>) -> Result<Vec<String>, Refusal> {
    let bad = |reason| Refusal::new(Rule::E2, reason);
    if entries.is_empty() {
        return Err(bad("signatures is empty"));
    }
    if entries.len() > MAX_SIGNATURES {
        return Err(bad("more signature entries than the cap"));
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let Value::Object(members) = entry else {
            return Err(bad("a signature entry is not an object"));
        };
        let mut sig = None;
        for (name, v) in members {
            match (name.as_str(), v) {
                ("sig", Value::Str(s)) => sig = Some(s),
                ("keyid", Value::Str(_) | Value::Null) => {}
                ("sig" | "keyid", _) => {
                    return Err(bad("sig is not a string, or keyid is not a string or null"))
                }
                _ => {
                    return Err(bad(
                        "a signature entry has a member other than keyid and sig",
                    ))
                }
            }
        }
        out.push(sig.ok_or_else(|| bad("a signature entry has no sig"))?);
    }
    Ok(out)
}
