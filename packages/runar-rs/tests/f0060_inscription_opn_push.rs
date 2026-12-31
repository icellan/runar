//! F-0060: a 1-byte inscription field is built as `01 <byte>` in all seven
//! SDKs and read back in that form and as OP_1..OP_16 / OP_1NEGATE.
//!
//! The Go, Java and Zig builders used to write a 1-byte value in
//! {0x01..0x10, 0x81} with the MINIMALDATA opcode (0x51..0x60 / 0x4f).
//! Envelopes with that form stay readable.
//!
//! Proves: for each of the 17 values, an envelope whose data field or content
//! type field is the OP_N opcode parses to exactly what the direct-push form
//! parses to and is stripped cleanly; OP_RESERVED (0x50) and OP_NOP (0x61)
//! are still not pushes; every 1-byte value 0x00..0xff this tier builds
//! round-trips; the builder writes `01 <byte>` for each of the 17 values. Does
//! not prove: the other six SDKs (each asserts the same bytes). from_utxo is not
//! exercised here (it keeps the chain script verbatim and calls the same
//! parser; the TS and Go tests cover that path).

use runar_lang::sdk::{
    build_inscription_envelope, parse_inscription_envelope, strip_inscription_envelope,
};

const HEAD: &str = "0063036f726451"; // OP_FALSE OP_IF PUSH3 "ord" OP_1
const CT: &str = "0a746578742f706c61696e"; // PUSH10 "text/plain"
const DATA: &str = "026869"; // PUSH2 "hi"

fn opn() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = (1..=16u8)
        .map(|n| (format!("{:02x}", 0x50 + n), format!("{:02x}", n)))
        .collect();
    v.push(("4f".to_string(), "81".to_string()));
    v
}

#[test]
fn f0060_opn_data_field() {
    for (op, b) in opn() {
        let opn = format!("{HEAD}{CT}00{op}68");
        let direct = format!("{HEAD}{CT}0001{b}68");
        for s in [&direct, &opn] {
            let got = parse_inscription_envelope(s).unwrap_or_else(|| panic!("{s}: None"));
            assert_eq!(got.content_type, "text/plain");
            assert_eq!(got.data, b);
        }
        assert_eq!(strip_inscription_envelope(&format!("51{opn}52")), "5152");
    }
}

#[test]
fn f0060_opn_content_type_field() {
    for (op, b) in opn() {
        let opn = format!("{HEAD}{op}00{DATA}68");
        let want = parse_inscription_envelope(&format!("{HEAD}01{b}00{DATA}68"))
            .unwrap_or_else(|| panic!("direct form {b}: None"));
        assert_eq!(parse_inscription_envelope(&opn), Some(want), "op {op}");
        assert_eq!(strip_inscription_envelope(&format!("51{opn}52")), "5152");
    }
}

#[test]
fn f0060_neighbours_are_not_pushes() {
    for op in ["50", "61"] {
        for s in [format!("{HEAD}{CT}00{op}68"), format!("{HEAD}{op}00{DATA}68")] {
            assert_eq!(parse_inscription_envelope(&s), None, "{s}");
            assert_eq!(strip_inscription_envelope(&s), s);
        }
    }
}

#[test]
fn f0060_every_one_byte_value_round_trips() {
    for i in 0..=255u8 {
        let b = format!("{:02x}", i);
        let got = parse_inscription_envelope(&build_inscription_envelope("text/plain", &b))
            .unwrap_or_else(|| panic!("data {b}: None"));
        assert_eq!(got.content_type, "text/plain");
        assert_eq!(got.data, b);
    }
}

#[test]
fn f0060_builder_pushes_the_byte() {
    for (_, b) in opn() {
        assert_eq!(
            build_inscription_envelope("text/plain", &b),
            format!("{HEAD}{CT}0001{b}68")
        );
        if b == "81" {
            continue; // not a UTF-8 string, so not a content type
        }
        let ct = char::from(u8::from_str_radix(&b, 16).unwrap()).to_string();
        assert_eq!(
            build_inscription_envelope(&ct, "6869"),
            format!("{HEAD}01{b}00{DATA}68")
        );
    }
}
