//! Every vector in `vectors/rule-vectors.json` gets its verdict, and every
//! refusal names one of the rules the vector says it breaks.
//!
//! The vectors are written by an independent RFC 8785 implementation and an
//! independent ed25519 signer (see `vectors/generate/gen_vectors.py`), so this
//! test does not grade the crate against its own output.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use catch_record::{check_payload, verify_envelope, Rule, PAYLOAD_TYPE, POLICY_VERSION};
use serde_json::Value;

const VECTORS: &str = include_str!("../vectors/rule-vectors.json");

const ALL_RULES: [Rule; 11] = [
    Rule::E1,
    Rule::E2,
    Rule::E3,
    Rule::E4,
    Rule::P1,
    Rule::P2,
    Rule::P3,
    Rule::P4,
    Rule::P5,
    Rule::P6,
    Rule::N1,
];

fn doc() -> Value {
    serde_json::from_str(VECTORS).expect("vector file is JSON")
}

fn key(doc: &Value) -> [u8; 32] {
    let hex = doc["publicKeyHex"].as_str().expect("publicKeyHex");
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("32-byte key")
}

#[test]
fn the_file_is_for_this_rule_set() {
    let d = doc();
    assert_eq!(d["policyVersion"], POLICY_VERSION);
    assert_eq!(d["payloadType"], PAYLOAD_TYPE);
}

#[test]
fn every_vector_gets_its_verdict_and_a_listed_rule() {
    let d = doc();
    let pk = key(&d);
    let vectors = d["vectors"].as_array().expect("vectors");
    assert!(
        vectors.len() >= 100,
        "the vector file shrank: {}",
        vectors.len()
    );
    let mut failures = Vec::new();
    let mut refused_by = BTreeSet::new();
    for v in vectors {
        let id = v["id"].as_str().expect("id");
        let want = v["want"].as_str().expect("want");
        let rules: BTreeSet<&str> = v["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .map(|r| r.as_str().expect("rule id"))
            .collect();
        let envelope = STANDARD
            .decode(v["envelope_b64"].as_str().expect("envelope_b64"))
            .expect("envelope_b64 decodes");
        match (want, verify_envelope(&envelope, &pk)) {
            ("accept", Ok(ok)) => {
                // What came back is the exact payload the envelope carries.
                let outer: Value =
                    serde_json::from_slice(&envelope).expect("accept vector is JSON");
                let carried = STANDARD
                    .decode(outer["payload"].as_str().expect("payload"))
                    .expect("payload base64");
                if ok.payload() != carried.as_slice() {
                    failures.push(format!(
                        "{id}: returned bytes differ from the signed payload"
                    ));
                }
            }
            ("reject", Err(refusal)) => {
                refused_by.insert(refusal.rule().code());
                if !rules.contains(refusal.rule().code()) {
                    failures.push(format!(
                        "{id}: refused under {} ({}), not one of {rules:?}",
                        refusal.rule(),
                        refusal.reason()
                    ));
                }
            }
            ("accept", Err(refusal)) => {
                failures.push(format!("{id}: want accept, refused: {refusal}"))
            }
            ("reject", Ok(_)) => failures.push(format!("{id}: want reject, accepted")),
            (other, _) => failures.push(format!("{id}: unknown want {other:?}")),
        }
    }
    assert!(
        failures.is_empty(),
        "{} vector(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    // Every rule is the answer for at least one vector, so no rule is untested.
    for rule in ALL_RULES {
        assert!(
            refused_by.contains(rule.code()),
            "no vector is refused under {rule}"
        );
    }
}

#[test]
fn a_flipped_signature_bit_is_refused_for_every_accept_vector() {
    // Each accept vector, with one bit of signatures[0] flipped, must fail E3:
    // the accepts are not accepted for a reason other than the signature.
    let d = doc();
    let pk = key(&d);
    let mut checked = 0;
    for v in d["vectors"].as_array().expect("vectors") {
        if v["want"] != "accept" {
            continue;
        }
        let envelope = STANDARD
            .decode(v["envelope_b64"].as_str().expect("b64"))
            .expect("b64");
        let mut outer: Value = serde_json::from_slice(&envelope).expect("json");
        let sig = outer["signatures"][0]["sig"].as_str().expect("sig");
        let mut raw = STANDARD.decode(sig).expect("sig b64");
        raw[10] ^= 1;
        outer["signatures"][0]["sig"] = Value::String(STANDARD.encode(raw));
        let text = serde_json::to_vec(&outer).expect("ser");
        let refusal = verify_envelope(&text, &pk).expect_err("a flipped bit must not verify");
        assert_eq!(refusal.rule(), Rule::E3, "{}", v["id"]);
        checked += 1;
    }
    assert!(checked >= 20);
}

#[test]
fn check_payload_agrees_with_the_payload_vectors() {
    // check_payload is the payload layer alone; on every vector whose envelope
    // and signature hold, it must give the same verdict as verify_envelope.
    let d = doc();
    let pk = key(&d);
    for v in d["vectors"].as_array().expect("vectors") {
        let envelope = STANDARD
            .decode(v["envelope_b64"].as_str().expect("b64"))
            .expect("b64");
        let full = verify_envelope(&envelope, &pk);
        let payload_rule = match &full {
            Ok(_) => None,
            Err(r) if r.rule().code().starts_with('E') => continue,
            Err(r) => Some(r.rule()),
        };
        let outer: Value = serde_json::from_slice(&envelope).expect("json");
        let payload = STANDARD
            .decode(outer["payload"].as_str().expect("payload"))
            .expect("b64");
        assert_eq!(
            check_payload(&payload).err().map(|r| r.rule()),
            payload_rule,
            "{}",
            v["id"]
        );
    }
}

#[test]
fn a_wrong_pinned_key_refuses_every_accept_vector() {
    let d = doc();
    let mut pk = key(&d);
    pk[0] ^= 1;
    for v in d["vectors"].as_array().expect("vectors") {
        if v["want"] != "accept" {
            continue;
        }
        let envelope = STANDARD
            .decode(v["envelope_b64"].as_str().expect("b64"))
            .expect("b64");
        let refusal = verify_envelope(&envelope, &pk).expect_err("another key must not verify");
        assert_eq!(refusal.rule(), Rule::E3, "{}", v["id"]);
    }
}

#[test]
fn refusals_print_rule_and_version() {
    let refusal = verify_envelope(b"", &[0; 32]).expect_err("empty input");
    assert_eq!(refusal.rule(), Rule::E2);
    let shown = refusal.to_string();
    assert!(shown.starts_with("E2 (catch-record-rules/1): "), "{shown}");
    for rule in ALL_RULES {
        assert_eq!(rule.to_string(), rule.code());
    }
}

#[test]
fn an_oversized_envelope_is_refused_before_parsing() {
    let big = vec![b' '; catch_record::MAX_ENVELOPE_BYTES + 1];
    assert_eq!(
        verify_envelope(&big, &[0; 32]).expect_err("too big").rule(),
        Rule::E2
    );
}

#[test]
fn into_payload_returns_the_bytes() {
    let d = doc();
    let pk = key(&d);
    let first = &d["vectors"][0];
    assert_eq!(first["want"], "accept");
    let envelope = STANDARD
        .decode(first["envelope_b64"].as_str().expect("b64"))
        .expect("b64");
    let ok = verify_envelope(&envelope, &pk).expect("control accepts");
    let copy = ok.payload().to_vec();
    assert_eq!(ok.into_payload(), copy);
}
