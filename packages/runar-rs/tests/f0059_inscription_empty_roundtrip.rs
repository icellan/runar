//! F-0059: an inscription envelope with empty data or an empty content type
//! must parse back.
//!
//! `build_inscription_envelope` emits OP_0 (0x00) for an empty field; the
//! reader only understood 0x01..0x4e, so `parse_inscription_envelope`
//! returned None and `strip_inscription_envelope` left the envelope in place.
//!
//! Proves: empty data, empty content type, both empty, and data lengths at
//! each push-opcode boundary (1, 75, 76, 255, 256, 65535, 65536 bytes) are
//! found, parsed back and stripped, also when embedded between other opcodes.
//! Does not prove: 1-byte payloads 0x01..0x10 / 0x81 (F-0060, a separate
//! item); the 1-byte case here uses 0xff / 0xab. Builder bytes are unchanged.

use runar_lang::sdk::{
    build_inscription_envelope, parse_inscription_envelope, strip_inscription_envelope,
};

fn round_trip(content_type: &str, data: &str) {
    let envelope = build_inscription_envelope(content_type, data);
    for script in [envelope.clone(), format!("51{}52", envelope)] {
        let got = parse_inscription_envelope(&script).unwrap_or_else(|| {
            panic!(
                "ct={:?} len={}: parse returned None",
                content_type,
                data.len() / 2
            )
        });
        assert_eq!(got.content_type, content_type);
        assert_eq!(got.data, data);
    }
    assert_eq!(
        strip_inscription_envelope(&format!("51{}52", envelope)),
        "5152"
    );
}

#[test]
fn f0059_empty_data() {
    assert_eq!(
        build_inscription_envelope("text/plain", ""),
        "0063036f7264510a746578742f706c61696e000068"
    );
    round_trip("text/plain", "");
}

#[test]
fn f0059_empty_content_type() {
    assert_eq!(
        build_inscription_envelope("", "0a0b"),
        "0063036f7264510000020a0b68"
    );
    round_trip("", "0a0b");
}

#[test]
fn f0059_both_empty() {
    assert_eq!(build_inscription_envelope("", ""), "0063036f72645100000068");
    round_trip("", "");
}

#[test]
fn f0059_push_boundaries() {
    for n in [1usize, 75, 76, 255, 256, 65535, 65536] {
        round_trip("application/octet-stream", &"ff".repeat(n));
        round_trip("", &"ab".repeat(n));
    }
}

/// F-0059 negative: a push opcode that is not two hex digits is not OP_0.
/// `u8::from_str_radix("+0", 16)` is `Ok(0)`.
/// Proves: an envelope whose content-type or data push byte is non-hex is not
/// found or parsed and strip returns the input unchanged. Does not prove:
/// non-hex bytes in PUSHDATA length fields are rejected.
#[test]
fn f0059_non_hex_push_opcode_does_not_parse() {
    for s in [
        "0063036f726451zz00zz68",
        "0063036f7264510z000068",
        "0063036f726451 0000068",
        "0063036f726451+0000068",
    ] {
        assert!(parse_inscription_envelope(s).is_none(), "{:?} parsed", s);
        assert_eq!(strip_inscription_envelope(s), s, "{:?} stripped", s);
    }
}
