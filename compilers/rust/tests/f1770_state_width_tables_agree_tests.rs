//! F-1770: a stack lowerer keeps several hand-written copies of the fixed-width
//! table: the state reader, the pinned state-section length, the two state
//! writers, and the constructor-slot growth. If one drifts, a contract deploys and
//! its funds lock. This compiles one contract per fixed-width type and reads the
//! width each copy put in the script, so a drift in any copy fails here.
//!
//! Byte patterns, where <n> is the minimal push of n, and rest is the state after `v`:
//!   reader        OP_SIZE <w+rest> OP_SUB OP_SPLIT OP_NIP <w> OP_SPLIT
//!   state length  OP_SIZE <1+w+rest> OP_NUMEQUALVERIFY
//!   writer        <w> OP_NUM2BIN (numeric), or OP_SIZE <w> OP_NUMEQUALVERIFY
//!   slot growth   OP_DUP <4-byte code-part length> OP_BIN2NUM OP_NUMEQUAL
//!                 OP_VERIFY; the length exceeds the template by the push header
//!                 plus w minus the one-byte placeholder
//!
//! Does not prove: that the script runs on chain, that other tiers agree (the
//! conformance suite does that), or anything about the push-data framed types
//! (ByteString, Sig, SigHashPreimage), which have no fixed width.

use runar_compiler_rust::compile_from_source_str;

const STATE: &str = "import { StatefulSmartContract } from 'runar-lang';
class WidthTie extends StatefulSmartContract {
  v: @T;
  tail: bigint;
  constructor(v: @T, tail: bigint) { super(v, tail); this.v = v; this.tail = tail; }
  public update(next: @T) { this.v = next;@O }
}
";
const SLOT: &str = "import { StatefulSmartContract, assert } from 'runar-lang';
class WidthTieSlot extends StatefulSmartContract {
  readonly k: @T;
  note: ByteString;
  constructor(k: @T, note: ByteString) { super(k, note); this.k = k; this.note = note; }
  public update(next: @T, note: ByteString) { assert(this.k === next); this.note = note; }
}
";

fn hex_of(source: &str, typ: &str, extra: &str) -> String {
    let src = source.replace("@T", typ).replace("@O", extra);
    compile_from_source_str(&src, Some("WidthTie.runar.ts"))
        .unwrap_or_else(|e| panic!("{typ} does not compile: {e}"))
        .script
}

fn push(n: usize) -> String {
    match n {
        0..=16 => format!("{:02x}", 0x50 + n),
        17..=127 => format!("01{n:02x}"),
        _ => format!("02{n:02x}00"),
    }
}

fn count(hex: &str, needle: &str) -> usize {
    hex.matches(needle).count()
}

#[test]
fn f1770_state_width_tables_agree() {
    // (type, declared width, is a raw byte type; else a script number)
    for (typ, width, raw) in [
        ("bigint", 8usize, false),
        ("RabinSig", 8usize, false),
        ("RabinPubKey", 8usize, false),
        ("boolean", 1usize, false),
        ("PubKey", 33usize, true),
        ("Addr", 20usize, true),
        ("Ripemd160", 20usize, true),
        ("Sha256", 32usize, true),
        ("Point", 64usize, true),
        ("P256Point", 64usize, true),
        ("P384Point", 96usize, true),
    ] {
        let w = push(width);
        for extra in ["", " this.addOutput(1000n, next, this.tail);"] {
            // The state after `v` is `tail` and, in the mutate-only contract, the 32-byte _spentOutpointHash.
            let rest = if extra.is_empty() { 8 + 32 } else { 8 };
            let hex = hex_of(STATE, typ, extra);
            let reader = format!("82{}947f77{w}7f", push(width + rest));
            // The control has every other occurrence of these patterns and none for `v`.
            // (OP_SIZE 40 .. 32 OP_SPLIT also slices hashOutputs out of the preimage, so a
            // plain `at least one` would miss a drifted Sha256 reader.)
            let control = hex_of(STATE, if typ == "PubKey" { "Addr" } else { "PubKey" }, extra);
            let added = |needle: &str| count(&hex, needle) as i64 - count(&control, needle) as i64;
            assert_eq!(added(&reader), 1, "{typ}{extra}: state reader width");
            let pin = format!("82{}9d", push(1 + width + rest));
            assert_eq!(count(&hex, &pin), 1, "{typ}{extra}: pinned state length");
            if raw {
                // One check at method entry, one in the writer.
                assert_eq!(added(&format!("82{w}9d")), 2, "{typ}{extra}: state writer width");
            } else {
                assert_eq!(added(&format!("{w}80")), 1, "{typ}{extra}: state writer width");
            }
        }

        let hex = hex_of(SLOT, typ, "");
        // OP_DUP PUSH4 <le32> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY
        let at = hex
            .match_indices("7604")
            .map(|(i, _)| i + 4)
            .find(|&i| hex.get(i + 8..i + 14) == Some("819c69"))
            .unwrap_or_else(|| panic!("{typ}: no code-part length pin"));
        let pinned = u32::from_str_radix(&hex[at..at + 8], 16).unwrap().swap_bytes() as usize;
        let want = match (raw, width) {
            (false, _) => 0,
            (true, w) if w <= 75 => w,
            (true, w) => w + 1, // OP_PUSHDATA1
        };
        assert_eq!(pinned - hex.len() / 2, want, "{typ}: constructor slot growth");
    }
}
