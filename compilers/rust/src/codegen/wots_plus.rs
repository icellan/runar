//! verifyWOTSPlus: RFC 8391 WOTS+ (WOTSP-SHA2_256) verification with the XMSS
//! L-tree, for the Rúnar Rust stack lowerer. Op-for-op port of the TS
//! reference `packages/runar-compiler/src/passes/wots-plus-codegen.ts` — see
//! that file for the scheme, the stack layout and the size notes.
//!
//! Stack on entry: `[..., msg(32), sig(2144), pubkey(104)]` (pubkey on top),
//! pubkey = pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32).
//! Stack on exit:  `[..., bool]`.

use num_bigint::BigInt;
use super::stack::{PushValue, StackOp};

const N: i64 = 32;
const LEN: usize = 67;
const LEN1: usize = 64;
const SIG_BYTES: i64 = 67 * 32; // 2144
const ADDRESS_BYTES: i64 = 20;

fn op(code: &str) -> StackOp { StackOp::Opcode(code.into()) }
fn int(n: i64) -> StackOp { StackOp::Push(PushValue::Int(BigInt::from(n))) }
fn bytes(b: Vec<u8>) -> StackOp { StackOp::Push(PushValue::Bytes(b)) }
fn be4(x: usize) -> Vec<u8> { (x as u32).to_be_bytes().to_vec() }
fn adrs_tail(a: usize, b: usize) -> Vec<u8> {
    let mut v = be4(a);
    v.extend(be4(b));
    v.extend([0u8, 0, 0]);
    v
}
fn step_tail(step: usize) -> Vec<u8> {
    let mut v = be4(step);
    v.extend([0u8, 0, 0]);
    v
}

/// One WOTS+ chain. Entry: `Z P sig csum endpts digit`; exit: `Z P sigRest csum' endpts'`.
fn emit_chain(e: &mut dyn FnMut(StackOp), chain_index: usize) {
    e(op("OP_DUP")); e(int(15)); e(StackOp::Swap); e(op("OP_SUB")); e(op("OP_TOALTSTACK"));
    e(StackOp::Swap); e(op("OP_TOALTSTACK"));
    e(StackOp::Swap); e(op("OP_TOALTSTACK"));
    e(StackOp::Swap); e(int(N)); e(op("OP_SPLIT")); e(op("OP_TOALTSTACK"));
    e(int(2)); e(op("OP_PICK")); e(bytes(be4(chain_index))); e(op("OP_CAT")); e(StackOp::Swap);
    for step in 0..15usize {
        e(int(2)); e(op("OP_PICK"));
        if step == 0 {
            e(op("OP_NOT"));
        } else {
            e(int(step as i64)); e(op("OP_LESSTHANOREQUAL"));
        }
        e(StackOp::If {
            then_ops: vec![
                op("OP_OVER"), bytes(step_tail(step)), op("OP_CAT"),
                op("OP_DUP"), bytes(vec![0]), op("OP_CAT"), op("OP_SHA256"),
                StackOp::Swap, bytes(vec![1]), op("OP_CAT"), op("OP_SHA256"),
                op("OP_ROT"), op("OP_XOR"), op("OP_CAT"),
                int(4), op("OP_PICK"), StackOp::Swap, op("OP_CAT"), op("OP_SHA256"),
            ],
            else_ops: vec![],
            then_locs: Vec::new(),
            else_locs: Vec::new(),
        });
    }
    e(op("OP_NIP")); e(op("OP_NIP"));
    for _ in 0..4 { e(op("OP_FROMALTSTACK")); }
    e(op("OP_ROT")); e(op("OP_ADD"));
    e(StackOp::Swap); e(int(3)); e(op("OP_ROLL")); e(op("OP_CAT"));
}

/// XMSS L-tree over the 67 chain ends. Entry: `PL "" buf`; exit: `PL "" root`.
fn emit_ltree(e: &mut dyn FnMut(StackOp)) {
    let mut len = LEN;
    let mut height = 0usize;
    while len > 1 {
        for index in 0..len / 2 {
            e(int(64)); e(op("OP_SPLIT")); e(op("OP_TOALTSTACK"));
            e(int(2)); e(op("OP_PICK")); e(bytes(adrs_tail(height, index))); e(op("OP_CAT"));
            e(op("OP_DUP")); e(bytes(vec![1])); e(op("OP_CAT")); e(op("OP_SHA256"));
            e(StackOp::Swap); e(op("OP_DUP")); e(bytes(vec![2])); e(op("OP_CAT")); e(op("OP_SHA256"));
            e(StackOp::Swap); e(bytes(vec![0])); e(op("OP_CAT")); e(op("OP_SHA256"));
            e(op("OP_TOALTSTACK"));
            e(op("OP_CAT")); e(op("OP_XOR"));
            e(op("OP_FROMALTSTACK")); e(StackOp::Swap); e(op("OP_CAT"));
            e(int(0)); e(int(31)); e(op("OP_NUM2BIN")); e(int(1)); e(op("OP_CAT"));
            e(StackOp::Swap); e(op("OP_CAT")); e(op("OP_SHA256"));
            e(op("OP_CAT")); e(op("OP_FROMALTSTACK"));
        }
        if len % 2 == 1 { e(op("OP_CAT")); } else { e(StackOp::Drop); }
        e(op("OP_0")); e(StackOp::Swap);
        len = (len + 1) / 2;
        height += 1;
    }
}

/// `verifyWOTSPlus(msg, sig, pubkey) -> bool`.
pub fn emit_verify_wots_plus(e: &mut dyn FnMut(StackOp)) {
    // No pubkey gate: the bytes after offset 72 are the leaf, compared at the
    // end against a 32-byte root, so any other length already fails.
    e(op("OP_ROT")); e(op("OP_SIZE")); e(int(N)); e(op("OP_EQUALVERIFY"));
    e(op("OP_ROT")); e(op("OP_ROT"));
    e(int(N)); e(op("OP_SPLIT"));
    e(int(ADDRESS_BYTES)); e(op("OP_SPLIT"));
    e(int(ADDRESS_BYTES)); e(op("OP_SPLIT"));
    e(op("OP_TOALTSTACK"));
    e(int(0)); e(int(32)); e(op("OP_NUM2BIN")); e(int(3)); e(op("OP_ROLL"));
    e(int(0)); e(int(31)); e(op("OP_NUM2BIN")); e(int(3)); e(op("OP_CAT"));
    e(StackOp::Swap); e(op("OP_CAT"));
    e(op("OP_ROT")); e(op("OP_OVER")); e(StackOp::Swap); e(op("OP_CAT")); e(op("OP_TOALTSTACK"));
    e(op("OP_ROT")); e(op("OP_CAT"));
    e(op("OP_2SWAP"));
    e(op("OP_SIZE")); e(int(SIG_BYTES)); e(op("OP_EQUALVERIFY"));

    e(int(0)); e(op("OP_0")); e(int(3)); e(op("OP_ROLL"));
    let nb = N as usize;
    for b in 0..nb {
        let last = b == nb - 1;
        if !last { e(int(1)); e(op("OP_SPLIT")); e(StackOp::Swap); }
        e(int(0)); e(int(1)); e(op("OP_NUM2BIN")); e(op("OP_CAT")); e(op("OP_BIN2NUM"));
        e(op("OP_DUP")); e(int(16)); e(op("OP_DIV")); e(StackOp::Swap); e(int(16)); e(op("OP_MOD"));
        if !last {
            e(op("OP_TOALTSTACK")); e(StackOp::Swap); e(op("OP_TOALTSTACK"));
        } else {
            e(op("OP_TOALTSTACK"));
        }
        emit_chain(e, 2 * b);
        if !last {
            e(op("OP_FROMALTSTACK")); e(op("OP_FROMALTSTACK")); e(StackOp::Swap); e(op("OP_TOALTSTACK"));
        } else {
            e(op("OP_FROMALTSTACK"));
        }
        emit_chain(e, 2 * b + 1);
        if !last { e(op("OP_FROMALTSTACK")); }
    }

    e(StackOp::Swap);
    e(op("OP_DUP")); e(int(16)); e(op("OP_MOD")); e(op("OP_TOALTSTACK"));
    e(op("OP_DUP")); e(int(16)); e(op("OP_DIV")); e(int(16)); e(op("OP_MOD")); e(op("OP_TOALTSTACK"));
    e(int(256)); e(op("OP_DIV")); e(int(16)); e(op("OP_MOD")); e(op("OP_TOALTSTACK"));
    for c in 0..3usize {
        e(op("OP_TOALTSTACK")); e(int(0)); e(op("OP_FROMALTSTACK")); e(op("OP_FROMALTSTACK"));
        emit_chain(e, LEN1 + c);
        e(StackOp::Swap); e(StackOp::Drop);
    }
    e(StackOp::Swap); e(StackOp::Drop);
    e(op("OP_ROT")); e(op("OP_ROT")); e(op("OP_2DROP"));

    e(op("OP_FROMALTSTACK")); e(StackOp::Swap); e(op("OP_0")); e(StackOp::Swap);
    emit_ltree(e);
    e(op("OP_FROMALTSTACK")); e(op("OP_EQUAL"));
    e(op("OP_NIP")); e(op("OP_NIP"));
}
