//! F-0166 (CL-BUG-038): ByteString indexing `data[i]` must read the byte
//! UNSIGNED (0..255) on chain, the way the source and TestContract read it.
//!
//! A bare OP_BIN2NUM decodes the one-byte string sign-magnitude, so 0x80 read
//! as -0 and 0x81..0xff as -1..-127: `assert(data[0n] < 100n)` ACCEPTED
//! data = ff. The fix pads `<00> OP_CAT` before OP_BIN2NUM.
//!
//! What this proves: the Rust tier's compiled bytes, executed on the bsv-sdk
//! `Spend` interpreter, reject the high-bit bytes the source rejects, read
//! 0xff as 255 (not -127) at a non-zero index, and keep the low-byte
//! controls; and the locking script is byte-identical to the TS, Go and
//! Python pins (packages/runar-testing/src/__tests__/
//! f0166-bytestring-index-unsigned-vm.test.ts).
//! What it does not prove: anything about Ruby, Zig or Java (they refuse the
//! construct), nor an explicit `bigint` type for `data[i]` in the typechecker.

use bsv::script::locking_script::LockingScript;
use bsv::script::spend::{Spend, SpendParams};
use bsv::script::unlocking_script::UnlockingScript;
use runar_compiler_rust::compile_from_source_str;

const GUARD_SRC: &str = "import { SmartContract, assert, ByteString } from 'runar-lang';

export class ByteIdx extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString): void {
    const v: bigint = data[0n];
    assert(v < 100n);
  }
}
";

const EQ_SRC: &str = "import { SmartContract, assert, ByteString } from 'runar-lang';

export class ByteIdxEq extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString, want: bigint): void {
    const v: bigint = data[1n];
    assert(v === want);
  }
}
";

/// OP_0 OP_SPLIT OP_NIP OP_1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM <100>
/// OP_LESSTHAN. Before F-0166: 007f77517f758101649f.
const GUARD_HEX: &str = "007f77517f7501007e8101649f";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn compile(src: &str) -> String {
    compile_from_source_str(src, Some("ByteIdx.runar.ts"))
        .expect("compile")
        .script
}

/// Minimal push of a short (< 76 byte) item; the empty item is OP_0.
fn push(out: &mut Vec<u8>, item: &[u8]) {
    if item.is_empty() {
        out.push(0x00);
    } else {
        out.push(item.len() as u8);
        out.extend_from_slice(item);
    }
}

/// `pushes` are hex items (script numbers already encoded minimally).
fn spend(lock_hex: &str, pushes: &[&str]) -> bool {
    let mut unlock = Vec::new();
    for p in pushes {
        push(&mut unlock, &hex(p));
    }
    let params = SpendParams {
        locking_script: LockingScript::from_binary(&hex(lock_hex)),
        unlocking_script: UnlockingScript::from_binary(&unlock),
        source_txid: "0".repeat(64),
        source_output_index: 0,
        source_satoshis: 0,
        transaction_version: 1,
        transaction_lock_time: 0,
        transaction_sequence: 0xffff_ffff,
        other_inputs: Vec::new(),
        other_outputs: Vec::new(),
        input_index: 0,
    };
    matches!(Spend::new(params).validate(), Ok(true))
}

#[test]
fn f0166_pinned_hex_matches_ts_go_python() {
    assert_eq!(compile(GUARD_SRC), GUARD_HEX);
}

#[test]
fn f0166_guard_reads_byte_unsigned() {
    let lock = compile(GUARD_SRC);
    let cases: &[(&str, bool)] = &[
        ("ff00", false), // the attack: read -127 < 100 before the fix
        ("c800", false), // 200
        ("8000", false), // 128 (read -0 before)
        ("0000", true),
        ("0500", true),
        ("6300", true),  // 99
        ("6400", false), // 100
        ("7f00", false), // 127
    ];
    for (data, accepts) in cases {
        assert_eq!(spend(&lock, &[data]), *accepts, "data={}", data);
    }
}

#[test]
fn f0166_value_at_nonzero_index() {
    let lock = compile(EQ_SRC);
    // (data, want as minimal script-number hex, accepts)
    let cases: &[(&str, &str, bool)] = &[
        ("aaffbb", "ff00", true),  // 255
        ("aaffbb", "ff", false),   // -127, the old decode
        ("aa80bb", "8000", true),  // 128
        ("aa80bb", "", false),     // 0; old: -0 == 0
        ("aac8bb", "c800", true),  // 200
        ("aa7fbb", "7f", true),    // 127
        ("aa00bb", "", true),      // 0
    ];
    for (data, want, accepts) in cases {
        assert_eq!(spend(&lock, &[data, want]), *accepts, "data={} want={}", data, want);
    }
}
