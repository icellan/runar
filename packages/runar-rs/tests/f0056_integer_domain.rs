//! F-0056: an integer outside -(2^53-1)..2^53-1 is refused on the envelope
//! wire, by `canonical_json` when it writes and by `verify_envelope` when it
//! reads.
//!
//! Test proves: this SDK gives the answer in the shared vectors. Every envelope
//! in the file is validly signed, so a missing check shows as ok.
//! Test does not prove: the other six SDKs (each replays the same file).

use runar_lang::sdk::{canonical_json, verify_envelope, SignedEnvelope, VerifyEnvelopeOpts};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/sdk-envelope/integer-domain-vectors.json"
    );
    serde_json::from_slice(&std::fs::read(path).expect("read vectors")).expect("parse vectors")
}

#[test]
fn canonical_json_vectors() {
    let f = vectors();
    let list = f["canonical_json"].as_array().unwrap();
    assert!(!list.is_empty());
    for v in list {
        let id = &v["_vector_id"];
        let value: Value = serde_json::from_str(v["input_text"].as_str().unwrap()).unwrap();
        let got = canonical_json(&value);
        if v["expect_refused"] == true {
            assert!(got.is_err(), "{id}: accepted as {got:?}");
        } else {
            assert_eq!(got.as_deref(), Ok(v["expected"].as_str().unwrap()), "{id}");
        }
    }
}

#[test]
fn verify_envelope_vectors() {
    let f = vectors();
    let now_ms = f["verify_now_ms"].as_i64();
    let list = f["verify"].as_array().unwrap();
    assert!(!list.is_empty());
    for v in list {
        let id = &v["_vector_id"];
        let envelope: SignedEnvelope = serde_json::from_value(v["envelope"].clone()).unwrap();
        let r = verify_envelope(VerifyEnvelopeOpts {
            envelope: &envelope,
            expected_keys: None,
            clock_skew_ms: None,
            now_ms,
        });
        assert_eq!(Some(r.ok), v["expect_ok"].as_bool(), "{id}: {:?}", r.reason);
        assert_eq!(r.reason.map(|x| x.as_str()), v["reason"].as_str(), "{id}");
    }
}
