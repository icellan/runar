//! F-0061: an outer envelope field with a wrong type is refused.
//!
//! Test proves: `serde_json::from_str` into `SignedEnvelope` followed by
//! `verify_envelope` gives the answer in the shared vectors. A decode error
//! counts as the refusal. Every signature is valid for the value a converting
//! SDK would read, so a conversion shows as ok.
//! Test does not prove: the other SDKs (each replays the same file, except Zig).

use runar_lang::sdk::{verify_envelope, SignedEnvelope, VerifyEnvelopeOpts};
use serde_json::Value;

#[test]
fn outer_type_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/sdk-envelope/outer-type-vectors.json"
    );
    let f: Value =
        serde_json::from_slice(&std::fs::read(path).expect("read vectors")).expect("parse vectors");
    let list = f["vectors"].as_array().unwrap();
    assert!(!list.is_empty());
    for v in list {
        let id = &v["_vector_id"];
        let expect_ok = v["expect_ok"].as_bool().unwrap();
        let envelope: SignedEnvelope = match serde_json::from_str(v["wire_text"].as_str().unwrap())
        {
            Ok(e) => e,
            Err(e) => {
                assert!(
                    !expect_ok || v["typed_decoder_may_refuse"] == true,
                    "{id}: decode error {e}"
                );
                continue;
            }
        };
        let r = verify_envelope(VerifyEnvelopeOpts {
            envelope: &envelope,
            expected_keys: None,
            clock_skew_ms: None,
            now_ms: f["verify_now_ms"].as_i64(),
        });
        assert_eq!(r.ok, expect_ok, "{id}: {:?}", r.reason);
        assert_eq!(r.reason.map(|x| x.as_str()), v["reason"].as_str(), "{id}");
    }
}
