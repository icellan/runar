//! F-0199: the operators of a contract run as native Rust, rewritten by
//! `native_contract!`, against the shared table
//! `packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json`
//! (derived on @bsv/sdk Spend, cross-checked on go-sdk).
//!
//! Proves: every row whose operands fit `i64` gives the script's bytes and its
//! numeric reading, chained rows and results wider than `i64` included, or
//! panics where the script fails; the same for literals, `~`, assignments,
//! state and outputs.
//! Does not prove: rows with an operand wider than `i64`, which a contract
//! cannot spell with `Bigint`, and anything about code outside the macro, which
//! keeps Rust's operators.

use std::panic;

use runar_lang::prelude::*;
use runar_lang::script_operators::stack_bytes;

#[path = "common/quiet_panics.rs"]
mod quiet_panics;

runar_lang::native_contract! {
    mod contract {
        use super::*;

        /// One native operator per arm. Rust code for this file, not a contract
        /// the Rúnar compiler accepts.
        #[runar_lang::stateful_contract]
        #[derive(Clone)]
        pub struct Ops {
            pub count: Bigint,
            pub cells: [Bigint; 2],
        }

        impl Ops {
            pub fn apply(&self, op: &str, a: Bigint, b: Bigint) -> Bigint {
                if op == "add" { a + b }
                else if op == "sub" { a - b }
                else if op == "mul" { a * b }
                else if op == "div" { a / b }
                else if op == "mod" { a % b }
                else if op == "shl" { a << b }
                else if op == "shr" { a >> b }
                else if op == "and" { a & b }
                else if op == "or" { a | b }
                else if op == "xor" { a ^ b }
                else if op == "eq" { if a == b { 1 } else { 0 } }
                else if op == "ne" { if a != b { 1 } else { 0 } }
                else if op == "lt" { if a < b { 1 } else { 0 } }
                else if op == "le" { if a <= b { 1 } else { 0 } }
                else if op == "gt" { if a > b { 1 } else { 0 } }
                else if op == "ge" { if a >= b { 1 } else { 0 } }
                else if op == "safediv" { safediv(a, b) }
                else if op == "safemod" { safemod(a, b) }
                else if op == "divmod" { divmod(a, b) }
                else { unmapped(op) }
            }
            pub fn apply_unary(&self, op: &str, a: Bigint) -> Bigint {
                if op == "neg" { -a }
                else if op == "not" { ~a }
                else if op == "abs" { abs(a) }
                else { unmapped(op) }
            }
            pub fn at_size(&self, a: Bigint, size: Bigint) -> ByteString { num2bin(a, size as usize) }
            pub fn packed(&self, a: Bigint) -> ByteString { pack(a) }
            pub fn at_size_by_ref(&self, a: Bigint) -> ByteString { num2bin(&a, 8) }
            pub fn plus_zero(&self, a: Bigint) -> Bigint { a + 0 }

            pub fn literals(&self) -> Bigint { 5 & 256 }
            pub fn more_literals(&self) -> [Bigint; 3] { [~5, -7 / 2, 1 + 2 * 3 - 4 / 2] }
            pub fn abs_of_raw(&self) -> Bigint { abs(self.count >> 1) }
            pub fn cell_at_raw(&self) -> Bigint { self.cells[(self.count >> 1) as usize] }
            pub fn asserts(&self) { assert_eq!(self.count >> 1, 0, "own message"); }
            pub fn big(&self, a: BigintBig, b: BigintBig) -> BigintBig { (a.clone() * b.clone()) & (a * b) }

            pub fn assigned(&self, mut a: Bigint, n: Bigint) -> Bigint {
                a <<= n;
                a >>= n;
                a >>= n;
                a |= 256;
                for _i in 0..2 {
                    a += 1;
                }
                a -= 1;
                a
            }

            pub fn halve(&mut self) { self.count >>= 1; }
            pub fn restore(&mut self) { self.count = self.count | 5; }
            pub fn or_zero(&mut self) { self.count = self.count | 0; }
            pub fn both(&mut self) { self.count = (self.count >> 1) | 5; }
            pub fn outer(&mut self) { self.halve(); self.count = self.count | 5; }
            pub fn halve_cell(&mut self) { self.cells[0] >>= 1; }
            pub fn emit(&mut self) { self.add_output(self.count >> 1, self.count >> 1, [self.count >> 1, 7]); }
            pub fn double(&mut self) { self.count *= 2; }
            pub fn average(&mut self, b: Bigint) { self.count = (self.count + b) / 2; }
        }
    }
}
use contract::*;

fn unmapped(op: &str) -> Bigint {
    eprintln!("unmapped operator {op}");
    std::process::exit(1)
}

fn ops(count: Bigint) -> Ops {
    Ops { count, cells: [1, 1] }
}

/// The value, or the panic message.
fn attempt<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    quiet_panics::quiet(|| panic::catch_unwind(panic::AssertUnwindSafe(f))).map_err(|e| {
        e.downcast_ref::<String>().cloned().or(e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap()
    })
}

fn refused<R>(want: &str, f: impl FnOnce() -> R) {
    match attempt(f) {
        Err(e) if e.contains(want) => {}
        Err(e) => panic!("want {want:?}, got {e:?}"),
        Ok(_) => panic!("want {want:?}, but it was accepted"),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Rows where a builtin's result does not fit its `i64` return type. The script
/// succeeds and the native run panics.
const BUILTIN_REFUSES: [&str; 3] = [
    "-9223372036854775808 abs",
    "-9223372036854775808 -1 safediv",
    "-9223372036854775808 -1 divmod",
];

#[test]
fn every_row_matches_the_script() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../runar-zig/src/fixtures/f0199-native-operators-onchain.json");
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut checked, mut wide, mut bad) = (0, 0, Vec::new());
    let c = ops(0);
    for r in doc["rows"].as_array().unwrap() {
        let rpn: Vec<&str> = r["rpn"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
        let (name, bytes) = (rpn.join(" "), r["bytes"].as_str().unwrap());
        let is_int = |t: &str| t.trim_start_matches('-').bytes().all(|b| b.is_ascii_digit());
        if rpn.iter().any(|t| is_int(t) && t.parse::<i64>().is_err()) {
            wide += 1;
            continue;
        }
        let packs = rpn.last() == Some(&"pack");
        let sized = packs || rpn.last() == Some(&"num2bin");
        let body = if sized { &rpn[..rpn.len() - 1] } else { &rpn[..] };
        let eval = || {
            let mut s: Vec<i64> = Vec::new();
            for t in body {
                if let Ok(n) = t.parse() {
                    s.push(n);
                    continue;
                }
                let b = s.pop().unwrap();
                let v = if ["neg", "not", "abs"].contains(t) {
                    c.apply_unary(t, b)
                } else {
                    c.apply(t, s.pop().unwrap(), b)
                };
                s.push(v);
            }
            s
        };
        if sized {
            let got = attempt(|| {
                let s = eval();
                if packs { hex(&c.packed(s[0])) } else { hex(&c.at_size(s[0], s[1])) }
            }).unwrap_or("abort".into());
            if got != bytes {
                bad.push(format!("{name}: native {got}, script {bytes}"));
            }
        } else {
            let got = attempt(|| hex(&stack_bytes(eval()[0]))).unwrap_or("abort".into());
            let num = attempt(|| bin2num_big(&stack_bytes(c.plus_zero(eval()[0]))).to_string()).unwrap_or("abort".into());
            let want = r["num"].as_str().unwrap_or("abort");
            let refused = BUILTIN_REFUSES.contains(&name.as_str());
            if refused != (got == "abort" && bytes != "abort") || !refused && (got != bytes || num != want) {
                bad.push(format!("{name}: native {got} ({num}), script {bytes} ({want})"));
            }
        }
        checked += 1;
    }
    assert_eq!(bad, Vec::<String>::new());
    assert_eq!((checked, wide), (250, 5));
}

#[test]
fn literals_assignments_and_messages() {
    let c = ops(1);
    refused("OP_AND", || c.literals());
    assert_eq!(c.more_literals(), [-122, -3, 5]);
    // ff00 -> fe00 -> 7f00 -> 3f80; 3f80 | 0001 = 3f81 = -0x13f; + 2 - 1.
    assert_eq!(c.assigned(255, 1), -0x13e);
    assert_eq!(c.at_size_by_ref(-2), [2, 0, 0, 0, 0, 0, 0, 0x80]);
    for f in [Ops::abs_of_raw, Ops::cell_at_raw] {
        refused("non-minimally encoded", || f(&c));
    }
    refused("non-minimally encoded", || c.asserts());
    refused("own message", || ops(2).asserts());
    let big = |n: &str| n.parse::<BigintBig>().unwrap();
    assert_eq!(c.big(big("9223372036854775808"), big("4")), big("36893488147419103232"));
}

/// `packages/runar-sdk/src/__tests__/f0199-state-boundary-two-spends.test.ts`
/// proves these verdicts with two chained transactions.
#[test]
fn state_is_a_minimal_number_in_the_next_spend() {
    let mut c = ops(1);
    c.halve();
    assert_eq!(c.count, 0);
    refused("OP_OR", || c.clone().restore());
    c.or_zero();
    assert_eq!(c.count, 0);
    for f in [Ops::both, Ops::outer] {
        let mut c = ops(1);
        f(&mut c);
        assert_eq!(c.count, 5);
    }
    let mut c = ops(1);
    c.halve_cell();
    assert_eq!(c.cells, [0, 1]);
    c.emit();
    assert_eq!(Ops::take_outputs(), [OpsOutput { satoshis: 0, count: 0, cells: [0, 7] }]);
}

#[test]
fn numbers_wider_than_i64() {
    let mut c = ops(i64::MAX);
    c.average(i64::MAX); // the sum does not fit, the result does
    assert_eq!(c.count, i64::MAX);
    refused("does not fit i64", || c.double());
    let reserved = -0x6b3f_9d21_c470_0000 + 7;
    refused("reserve", || ops(reserved).double());
    refused("reserve", || ops(1).average(reserved));
}
