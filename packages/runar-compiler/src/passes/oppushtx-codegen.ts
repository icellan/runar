/**
 * OP_PUSH_TX on-chain signature derivation (BUG-100 fix).
 *
 * The insecure legacy `checkPreimage` accepted a witness signature over the
 * *real* spending transaction and checked it against pubkey G with OP_CHECKSIG,
 * never reading the pushed preimage — so the preimage was decoupled from the tx
 * (a spender could pay themselves while presenting a forged continuation
 * preimage). This module derives the ECDSA signature *from the preimage on
 * chain*, so OP_CHECKSIG passes only when hash256(preimage) equals the real tx
 * sighash — restoring the binding.
 *
 * The Any-S construction (k=1, r=Gx, d=Gx⁻¹ mod n ⇒ s=z+1 mod n, low-S by
 * (r,n−s) malleation) is 422 bytes; see the block comment above
 * `anySBindingBytes` for the derivation and each optimization. A method may opt
 * into the 376-byte `@bindingVariant all` form (no mod-n, no low-S), which is
 * only spendable when the spending tx has nVersion > 1. The emitted Script is
 * run through the BSV interpreter in oppushtx-binding.test.ts.
 */

import type { StackOp } from '../ir/index.js';
import type { BindingVariant } from '../ir/anf-ir.js';
import { emitMethod } from './06-emit.js';

// SIGHASH_ALL | SIGHASH_FORKID — default when a method declares no @sighash.
const SIGHASH_FLAG_DEFAULT = 0x41;

// ————————————————————————————————————————————————————————————————————————————
// Any-S PushTx construction (422 bytes).
//
// Technique credit: Brendan Lee — the "Any-S" OP_PUSH_TX signing context from
// the BitcoinSX `std.sxLib` `#signCtx` primitive, adapted to this compiler's
// interface (preimage in → preimage out, sighash flag baked at compile time).
//
// Differences from the first construction (k=2, d=1, ~760 bytes; removed), and why each saves bytes/ops:
//   1. k=1 instead of k=2  ⇒ k⁻¹ = 1, so s = z + r·d mod n needs NO OP_MUL and
//      no 33-byte k⁻¹ push. r = Gx also has MSB 0x79 < 0x80, so its DER field
//      needs no 0x00 sign pad (34 bytes vs 35).
//   2. d = Gx⁻¹ mod n instead of d=1 ⇒ r·d ≡ 1 (mod n), so the addend is a
//      single OP_1ADD (C=1, ports #170; original design brendan-elas, #167).
//      The previous form used d = 2²⁴⁸·Gx⁻¹ and built 2²⁴⁸ on-stack in 6
//      bytes (OP_0 <0x1f> OP_NUM2BIN OP_1 OP_CAT); C=1 is 6 bytes shorter
//      (428 → 422). The verifying pubkey becomes P = d·G (ANYS_PUBKEY_C1_HEX
//      below; d is public — binding never relied on the key being secret,
//      only on the sig being derived from the preimage on-chain).
//   3. Byte reversal as 31×(OP_1 OP_SPLIT) then 31×(OP_SWAP OP_CAT) — 4 bytes
//      per element vs 7 in an accumulator loop.
//   4. mod n + low-S as a two-level branch (19 bytes, ≤1 OP_MOD, 0 OP_MUL)
//      instead of branchless arithmetic on two more 33-byte constants. Uses
//      the standard ECDSA malleation (r, n−s) ≡ (r, s) for the high-S fixup.
//   5. s is reversed straight out of its minimal script-number encoding via
//      31×(OP_SIZE OP_0NOTEQUAL OP_SPLIT) — minimal LE encoding of a positive
//      number IS the DER integer byte-reversed (a shorter magnitude with its
//      top bit set keeps its 0x00 sign byte, which is the DER sign pad;
//      minimality ⇒ no other leading zeros), so the first construction's NUM2BIN(32) /
//      strip-zeros dance disappears. Splitting an exhausted (empty) remainder
//      degrades to zero-length splits, so short s values need no branch.
//
// The tail is `01<flag> 7e 21<ANYS_PUBKEY_C1> ad`, preserving the fixed-position
// sighash-flag patching every tier relies on.
// ————————————————————————————————————————————————————————————————————————————

// Compressed P = d·G for d = 2²⁴⁸·Gx⁻¹ mod n (C = 2²⁴⁸). No longer emitted: the
// binding moved to the C=1 key below. Kept as the anchor of the BitcoinSX
// `signCtx1Byte` family (C = 2²⁴⁸, top-byte add) the construction came from.
export const ANYS_PUBKEY_HEX = '02b405d7f0322a89d0f9f3a98e6f938fdc1c969a8d1382a2bf66a71ae74a1e83b0';
// Compressed P = d·G for d = Gx⁻¹ mod n (C = 1): the sig (Gx, z+1), and its
// low-S malleation (Gx, n−(z+1)), ECDSA-verify against this key for every z
// except the degenerate z ≡ −1. Checked in binding-variant.test.ts.
export const ANYS_PUBKEY_C1_HEX = '038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218';
// Curve order n as a 33-byte little-endian script number (0x00 sign byte last).
const N_LE_HEX = '414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff00';
// DER: 0x02 0x20 || Gx (r-field, no sign pad) || 0x02 (opening tag of s-field).
const R_DER_S_TAG_HEX = '022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179802';

const OP = {
  OP_0: 0x00, OP_1: 0x51, OP_2: 0x52, OP_IF: 0x63, OP_ELSE: 0x67, OP_ENDIF: 0x68,
  OP_NIP: 0x77, OP_OVER: 0x78, OP_SWAP: 0x7c, OP_TUCK: 0x7d, OP_CAT: 0x7e,
  OP_SPLIT: 0x7f, OP_NUM2BIN: 0x80, OP_BIN2NUM: 0x81, OP_SIZE: 0x82,
  OP_0NOTEQUAL: 0x92, OP_ADD: 0x93, OP_SUB: 0x94, OP_DIV: 0x96, OP_MOD: 0x97,
  OP_PICK: 0x79, OP_2MUL: 0x8d, OP_MUL: 0x95, OP_1ADD: 0x8b,
  OP_LESSTHAN: 0x9f, OP_DUP: 0x76, OP_HASH256: 0xaa, OP_CHECKSIGVERIFY: 0xad,
} as const;

export type { BindingVariant } from '../ir/anf-ir.js';

/**
 * Assemble the Any-S binding blob (fixed bytes; opcode-level, no emitter).
 *
 * Both variants derive s ≡ z + 1 and verify against the C=1 key; they differ
 * only in the fixup applied before DER encoding:
 *
 *  - `'lowS'` (default, 422 B): s = lowS((z + 1) mod n). Canonical s ≤ n/2, so
 *    the sig passes the LOW_S and minimal-number rules that apply when the
 *    spending tx has nVersion = 1 — the version every Rúnar SDK builds. A
 *    genuine spend fails only at z = n − 1 (s = 0): probability 2⁻²⁵⁶.
 *  - `'all'` (opt-in via `@bindingVariant all`, 376 B): s = z + 1 as-is, no
 *    mod-n and no low-S. s is high about half the time and `00 cat` leaves a
 *    non-minimal number about half the time, so the blob is REJECTED at
 *    nVersion = 1. It is only spendable when the spending tx has nVersion > 1,
 *    where @bsv/sdk relaxes those rules. The compiler cannot see the spend's
 *    nVersion; the author owns that guarantee, and no Rúnar SDK builds such a
 *    transaction. Otherwise a genuine spend fails only when z + 1 ≥ n:
 *    probability (2²⁵⁶ − n + 1)/2²⁵⁶ ≈ 2⁻¹²⁸.
 *
 * Only the exact value `'all'` selects the compact form; anything else emits
 * the default, so a malformed variant can never fail open to `all`.
 */
function anySBindingBytes(sighashFlag: number, variant: BindingVariant = 'lowS'): Uint8Array {
  const compact = variant === 'all';
  const b: number[] = [];
  const op = (...codes: number[]) => b.push(...codes);
  const pushHex = (hex: string) => {
    const data = hex.match(/../g)!.map((h) => parseInt(h, 16));
    if (data.length >= 0x4c) throw new Error('unexpected long push');
    b.push(data.length, ...data);
  };

  // [preimage] → [preimage, digest]
  op(OP.OP_DUP, OP.OP_HASH256);
  // reverse 32-byte digest: fan out, then cat back (top-down ⇒ reversed)
  for (let i = 0; i < 31; i++) op(OP.OP_1, OP.OP_SPLIT);
  for (let i = 0; i < 31; i++) op(OP.OP_SWAP, OP.OP_CAT);
  // little-endian digest + 0x00 sign byte → z as a positive script number.
  if (!compact) {
    // OP_BIN2NUM is load-bearing: the 0x00 is a redundant leading zero whenever
    // the digest's top byte is < 0x80 (about half the time), and OP_1ADD
    // refuses that non-minimal number at nVersion = 1.
    pushHex('00'); op(OP.OP_CAT, OP.OP_BIN2NUM, OP.OP_1ADD); // s0 = z + 1
    // s = s0 mod n, then low-S: s' = s + (s > n/2)·(n − 2s)  — BRANCHLESS, like
    // the first construction: no OP_IF, so static analyzers (which enumerate
    // execution paths, and must agree on them across tiers) see the same path
    // structure as before. (s>n/2 ⇒ s' = n−s, the standard ECDSA malleation.)
    pushHex(N_LE_HEX);
    op(OP.OP_TUCK, OP.OP_MOD);                        // [n, s]
    op(OP.OP_OVER, OP.OP_2, OP.OP_DIV);               // [n, s, n/2]
    op(OP.OP_OVER, OP.OP_LESSTHAN);                   // [n, s, hi]
    op(OP.OP_2, OP.OP_PICK, OP.OP_2, OP.OP_PICK);     // [n, s, hi, n, s]
    op(OP.OP_2MUL, OP.OP_SUB);                        // [n, s, hi, n-2s]
    op(OP.OP_MUL, OP.OP_ADD);                         // [n, s']
    op(OP.OP_NIP);                                    // [s']
  } else {
    // 'all': s = z + 1, no BIN2NUM, no mod n, no low-S (nVersion > 1 only).
    pushHex('00'); op(OP.OP_CAT, OP.OP_1ADD);
  }
  // s (minimal LE script number) → big-endian DER magnitude: fan out one byte
  // while the remainder is non-empty (empty splits once exhausted). The split
  // length is SIZE(remainder) != 0, NOT remainder != 0: when the magnitude is
  // ≤ 30 bytes with its top bit set, the encoding ends in a 0x00 sign byte and
  // the remainder reaches exactly [0x00], a non-minimal zero that OP_0NOTEQUAL
  // refuses at nVersion = 1 (≈2⁻¹⁷ of genuine spends failed with the former
  // `DUP OP_0NOTEQUAL OP_SPLIT`). OP_SIZE never reads it as a number, and the
  // 0x00 lands in front as the DER sign pad. Same length as the DUP form.
  // low-S ⇒ s ≤ 32 bytes (31 fan-outs); 'all' can carry a 0x00 sign byte and
  // reach 33 bytes (32 fan-outs).
  const fan = compact ? 32 : 31;
  for (let i = 0; i < fan; i++) op(OP.OP_SIZE, OP.OP_0NOTEQUAL, OP.OP_SPLIT);
  for (let i = 0; i < fan; i++) op(OP.OP_SWAP, OP.OP_CAT);
  // sig = 0x30 ‖ totLen ‖ 0x02 0x20 Gx ‖ 0x02 ‖ len(s) ‖ s ‖ flag
  op(OP.OP_SIZE, OP.OP_SWAP, OP.OP_CAT);          // len(s) ‖ s
  pushHex(R_DER_S_TAG_HEX); op(OP.OP_SWAP, OP.OP_CAT);
  op(OP.OP_SIZE, OP.OP_SWAP, OP.OP_CAT);          // totLen ‖ fields
  pushHex('30'); op(OP.OP_SWAP, OP.OP_CAT);
  pushHex((sighashFlag & 0xff).toString(16).padStart(2, '0')); op(OP.OP_CAT);
  // verify against P = Gx⁻¹·G; abort unless hash256(preimage) == real tx sighash
  pushHex(ANYS_PUBKEY_C1_HEX);
  op(OP.OP_CHECKSIGVERIFY);
  return new Uint8Array(b);
}

/**
 * Emit the on-chain preimage-binding check (Any-S construction).
 *
 * Precondition:  the preimage byte-string is on top of the stack.
 * Postcondition: the same preimage is on top of the stack (unchanged); the
 * derived ECDSA signature has been verified against P = d·G with
 * OP_CHECKSIGVERIFY, aborting the script unless hash256(preimage) == the real
 * tx sighash. Net stack effect: 0 (preimage in → preimage out).
 *
 * Emitted as a single opaque `raw_bytes` op — the construction is a FIXED byte
 * sequence, byte-identical across all seven compiler tiers and peephole-proof
 * (the peephole must NOT rewrite inside the delicate DER/ECDSA assembly).
 * These bytes are the single source of truth; the six non-TS tiers pin the
 * same constant hex (CHECK_PREIMAGE_BINDING_HEX), with the cross-tier
 * conformance suite as guard.
 */
export function emitCheckPreimageBinding(
  emit: (op: StackOp) => void,
  sighashFlag: number = SIGHASH_FLAG_DEFAULT,
  variant: BindingVariant = 'lowS',
): void {
  emit({ op: 'raw_bytes', bytes: anySBindingBytes(sighashFlag, variant), in_arity: 1, out_arity: 1 });
}

export function checkPreimageBindingBytes(
  sighashFlag: number = SIGHASH_FLAG_DEFAULT,
  variant: BindingVariant = 'lowS',
): Uint8Array {
  const ops: StackOp[] = [];
  emitCheckPreimageBinding((op) => ops.push(op), sighashFlag, variant);
  const { scriptHex } = emitMethod({ name: 'checkPreimageBinding', ops, maxStackDepth: 200 });
  const out = new Uint8Array(scriptHex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(scriptHex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const bytesToHex = (u: Uint8Array): string => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');

/** Hex of the default (lowS) construction — the value the other 6 tiers must pin. */
export const CHECK_PREIMAGE_BINDING_HEX: string = bytesToHex(checkPreimageBindingBytes());

/** Hex of the `@bindingVariant all` construction (nVersion > 1 only), pinned cross-tier. */
export const CHECK_PREIMAGE_BINDING_ALL_HEX: string = bytesToHex(checkPreimageBindingBytes(SIGHASH_FLAG_DEFAULT, 'all'));

/**
 * Emit the on-chain preimage binding as a single opaque raw_bytes op. Net stack
 * effect is 0 (preimage in → preimage out), declared as in=1/out=1 so the static
 * analyzer keeps the depth consistent.
 */
export function emitCheckPreimageBindingRaw(
  emit: (op: StackOp) => void,
  sighashFlag: number = SIGHASH_FLAG_DEFAULT,
  variant: BindingVariant = 'lowS',
): void {
  emit({ op: 'raw_bytes', bytes: checkPreimageBindingBytes(sighashFlag, variant), in_arity: 1, out_arity: 1 });
}
