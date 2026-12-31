// ---------------------------------------------------------------------------
// runar-lang/preimage.ts — SigHash preimage parsing utilities
// ---------------------------------------------------------------------------
// Bitcoin SV's sighash preimage is the serialized data that gets double-
// SHA-256'd to produce the digest that OP_CHECKSIG verifies.  These helper
// functions extract individual fields from the preimage so contract authors
// can enforce constraints on the transaction spending the UTXO.
//
// Preimage layout (BIP-143 / Bitcoin SV):
//   Offset  Bytes  Field
//   ──────  ─────  ─────────────────────────────
//        0      4  nVersion
//        4     32  hashPrevouts
//       36     32  hashSequence
//       68     36  outpoint (txid 32 + vout 4)
//      104   var   scriptCode (varint-prefixed)
//      var      8  amount (satoshis, LE int64)
//      var      4  nSequence
//      var     32  hashOutputs
//      var      4  nLocktime
//      var      4  sighashType
// ---------------------------------------------------------------------------

import type { ByteString, Sha256, SigHashPreimage } from './types.js';

// ---------------------------------------------------------------------------
// Internal helper
// ---------------------------------------------------------------------------

function compilerStub(name: string): never {
  throw new Error(
    `${name}() cannot be called at runtime — compile this contract with the Rúnar compiler.`,
  );
}

// ---------------------------------------------------------------------------
// Preimage verification
// ---------------------------------------------------------------------------

/**
 * Verify that `txPreimage` is the valid sighash preimage for the current
 * transaction input.  The compiler emits the necessary OP_CHECKSIG /
 * OP_HASH256 sequence to verify this on-chain.
 *
 * @returns `true` if the preimage is valid for the executing input.
 */
export function checkPreimage(_txPreimage: SigHashPreimage): boolean {
  return compilerStub('checkPreimage');
}

// ---------------------------------------------------------------------------
// Field extractors
// ---------------------------------------------------------------------------

/**
 * Extract the 4-byte transaction version (nVersion) from the preimage.
 * Preimage bytes [0..4).
 *
 * Returns the UNSIGNED 32-bit little-endian field (0 .. 4294967295). The
 * compiled script zero-pads before `OP_BIN2NUM`, so a value with the high bit
 * of the last byte set is not read as a negative script number.
 */
export function extractVersion(_txPreimage: SigHashPreimage): bigint {
  return compilerStub('extractVersion');
}

/**
 * Extract the 32-byte hashPrevouts from the preimage.
 * Preimage bytes [4..36).
 */
export function extractHashPrevouts(_txPreimage: SigHashPreimage): Sha256 {
  return compilerStub('extractHashPrevouts');
}

/**
 * Extract the 32-byte hashSequence from the preimage.
 * Preimage bytes [36..68).
 */
export function extractHashSequence(_txPreimage: SigHashPreimage): Sha256 {
  return compilerStub('extractHashSequence');
}

/**
 * Extract the 36-byte outpoint (prev txid + vout index) being spent.
 * Preimage bytes [68..104).
 */
export function extractOutpoint(_txPreimage: SigHashPreimage): ByteString {
  return compilerStub('extractOutpoint');
}

/**
 * Extract the output index (vout) of the outpoint being spent: preimage bytes
 * [100..104), little-endian. Despite the name, it is not the position of the
 * input in the spending transaction.
 */
export function extractInputIndex(_txPreimage: SigHashPreimage): bigint {
  return compilerStub('extractInputIndex');
}

/**
 * Extract the scriptCode field from the preimage, INCLUDING its CompactSize
 * length prefix.  The result is `CompactSize(len) || scriptCode`, i.e.
 * preimage[104 .. length-52]: a 1-byte prefix for scripts shorter than 253
 * bytes, `0xfd` plus 2 little-endian bytes up to 65535 bytes, and `0xfe` plus
 * 4 bytes above that.  Strip the prefix yourself before comparing the script
 * bytes (a contract whose script is 253..65535 bytes sees a `0xfd` first byte
 * and a 3-byte prefix).
 *
 * The length is not known when the contract is compiled; the compiler emits
 * run-time splits relative to the end of the preimage and does not resolve any
 * offset at compile time.
 */
export function extractScriptCode(_txPreimage: SigHashPreimage): ByteString {
  return compilerStub('extractScriptCode');
}

/**
 * Extract the 8-byte input amount (satoshis, little-endian int64).
 * Located immediately after the scriptCode field.
 */
export function extractAmount(_txPreimage: SigHashPreimage): bigint {
  return compilerStub('extractAmount');
}

/**
 * Extract the 4-byte nSequence of the current input.
 * Located immediately after the amount field.
 *
 * Returns the UNSIGNED 32-bit little-endian field (0 .. 4294967295) — so
 * `0xfffffffe` is 4294967294 and the finality sentinel `0xffffffff` is
 * 4294967295, not the negative script numbers a bare `OP_BIN2NUM` would give.
 * To make a locktime gate consensus-enforced, assert
 * `extractSequence(p) !== 0xffffffffn`; `<= 0xffffffffn` is a tautology.
 */
export function extractSequence(_txPreimage: SigHashPreimage): bigint {
  return compilerStub('extractSequence');
}

/**
 * Extract the 32-byte hashOutputs from the preimage.
 * Located after nSequence.
 */
export function extractOutputHash(_txPreimage: SigHashPreimage): Sha256 {
  return compilerStub('extractOutputHash');
}

/**
 * Extract the full serialized outputs referenced by hashOutputs.
 *
 * NOTE: This is an alias that returns the hashOutputs digest.  To enforce
 * constraints on individual outputs the contract should reconstruct the
 * expected outputs and compare the hash.
 */
export function extractOutputs(_txPreimage: SigHashPreimage): Sha256 {
  return compilerStub('extractOutputs');
}

/**
 * Extract the 4-byte nLocktime from the preimage.
 * Located after hashOutputs.
 *
 * Returns the UNSIGNED 32-bit little-endian field (0 .. 4294967295), so
 * Unix-time locktimes at or beyond 2^31 (after 2038) compare correctly.
 *
 * POLARITY — this is a NOT-BEFORE, and it is chosen by the SPENDER.
 * Consensus asserts only that the chain has already reached `nLockTime`
 * (and only when the transaction is non-final — see {@link extractSequence}).
 * Nothing bounds it from above. So:
 *
 * - `extractLocktime(p) >= T` is sound: the spend cannot confirm before T.
 *   Pair it with `extractSequence(p) !== 0xffffffffn` or consensus ignores
 *   nLockTime altogether and the gate is script-only theatre.
 * - ...and pin the DOMAIN. Consensus reads an nLockTime below 500000000 as a
 *   block height and one at or above it as a Unix timestamp, so a height gate
 *   `>= T` is passed at once by any timestamp-domain locktime. Assert
 *   `extractLocktime(p) < 500000000n` next to a height gate (or
 *   `>= 500000000n` for a timestamp gate). That pin is a check on the
 *   field's unit, not on time, so the next point does not apply to it. The
 *   compiler refuses a lower-bound compare on a path that carries no pin.
 * - `extractLocktime(p) < T` proves NOTHING about the current height. A
 *   spender at height T+1000 simply stamps a stale `nLockTime` of T-1 and
 *   the node mines it. Do not use this field to close a window.
 *
 * A contract that genuinely needs "before T" needs a time source it can read
 * as state — an oracle or a tick — not the spending transaction's own
 * locktime. See `examples/ts/auction/Auction.runar.ts`.
 */
export function extractLocktime(_txPreimage: SigHashPreimage): bigint {
  return compilerStub('extractLocktime');
}

/**
 * Extract the 4-byte sighash type from the end of the preimage.
 *
 * Returns the UNSIGNED 32-bit little-endian field (0 .. 4294967295).
 */
export function extractSigHashType(_txPreimage: SigHashPreimage): bigint {
  return compilerStub('extractSigHashType');
}

// ---------------------------------------------------------------------------
// Intent sub-covenant intrinsics (BSVM Phase 13)
// ---------------------------------------------------------------------------
// These are witness-bridge wrappers — pure source-level sugar that the
// compiler desugars into existing primitives plus auto-injected method
// parameters. The runtime stubs throw so test harnesses that mistakenly
// execute them off-chain surface a clear error. See
// docs/cross-covenant-pattern.md for the on-chain semantics.

/**
 * Prove the spender knows a byte string whose hash matches `expectedScriptHash`,
 * and return those bytes for further inspection.
 *
 * **This does NOT verify an input of the spending transaction, and it is not a
 * co-spend (W6 / GhostInput).** `inputIndex` is a compile-time LABEL: the
 * compiler uses it to name a hidden witness parameter
 * `_prevOutScript_<inputIndex>`, which the unlocking script fills in, and then
 * emits `hash256(witness) === expectedScriptHash`. There is no vin lookup, no
 * parent transaction, no outpoint comparison and no input-count check anywhere
 * in the emitted script. A transaction with a SINGLE input satisfies a contract
 * that calls `extractPrevOutputScript(1n, ...)`, because nothing ever looks for
 * a second input.
 *
 * Locking scripts are public, so "knows the bytes" is free for anyone who can
 * read the chain. Use this only where a hash preimage is genuinely what you
 * want — matching an intent TEMPLATE, say — never as evidence that some other
 * covenant is being spent alongside you.
 *
 * For the strong construction — binding a SPECIFIC companion input of the
 * current transaction by parsing its parent tx, hash-bound to the spending tx
 * through the BIP-143 preimage — see the worked example pair in
 * `examples/ts/companion-verifier/` (`AttributedToken.runar.ts` +
 * `CompanionVerifier.runar.ts`). That pattern binds a UTXO; this intrinsic
 * binds a string.
 *
 * `inputIndex` MUST be a compile-time integer literal, because the parameter
 * name is built from it at compile time.
 *
 * Two forms:
 * - 2-arg: emits `hash256(witness) === expectedScriptHash`, pinning the
 *   witness byte-for-byte.
 * - 3-arg: emits `hash256(substr(witness, 0, prefixLen)) === expectedScriptPrefixHash`,
 *   pinning only the policy prefix and leaving the pushdata tail free
 *   to vary. `prefixLen` MUST also be a compile-time integer literal.
 *   Required for intent-template matching where each successor UTXO has
 *   a unique tail (BSVM Mode 3 permissionless step-in).
 */
export function extractPrevOutputScript(
  _inputIndex: bigint,
  _expectedScriptHash: ByteString,
  _prefixLen?: bigint,
): ByteString {
  return compilerStub('extractPrevOutputScript');
}

/**
 * Assert that the transaction's output at `outputIndex` is a standard
 * 34-byte P2PKH output paying exactly `amount` satoshis to `pubkeyHash`.
 * `outputIndex` MUST be a compile-time integer literal. Only valid in
 * StatefulSmartContract methods (relies on the auto-injected txPreimage).
 *
 * The compiler auto-injects `_serialisedOutputs` once per method,
 * emits a one-shot `hash256(_serialisedOutputs) === extractOutputHash(txPreimage)`
 * check, and per call asserts the 34-byte substring at offset
 * `outputIndex * 34` equals the expected P2PKH bytes.
 *
 * **v1 accepts `outputIndex` 0 and nothing else** (W2 / OutputInception).
 * `outputIndex * 34` is the START of output `outputIndex` only if every
 * earlier output is exactly 34 bytes, and a transaction guarantees no such
 * thing: an output is `value[8] ‖ CompactSize(len) ‖ script[len]`, and the
 * spender picks output 0's length. For `outputIndex = 1` an attacker builds
 * output 0 as a 78-byte OP_RETURN whose payload carries the promised 34-byte
 * P2PKH serialisation starting at global offset 34, and points the real output
 * 1 at themselves. The witness still hashes to `hashOutputs` — it IS the real
 * output set — so the script is satisfied and the payment is not made.
 *
 * Offset 0 has no such gap: it is a genuine output boundary, so matching 34
 * bytes there forces output 0 to BE the expected P2PKH. Asserting an output
 * beyond the first needs a CompactSize walk from byte 0, which the v1 codegen
 * does not emit; the compiler refuses the call rather than emitting a check
 * that can be satisfied without the payment.
 */
export function requireOutputP2PKH(
  _outputIndex: bigint,
  _pubkeyHash: ByteString,
  _amount: bigint,
): void {
  return compilerStub('requireOutputP2PKH');
}

/**
 * `extractLocktime(this.txPreimage)`, pinned to the block-height domain: every
 * call also asserts the value is `< 500000000` (an nLockTime at or above that
 * is a Unix timestamp), so a spend whose nLockTime is a timestamp fails the
 * script. That makes `currentBlockHeight() >= H` a sound height gate on its
 * own, with no explicit domain pin (D26 does not apply to it). Only valid in
 * StatefulSmartContract methods; one pin is emitted per call.
 *
 * THE NAME IS STILL MISLEADING and is kept only for source compatibility. This
 * does NOT read the chain height. It reads the spending transaction's own
 * `nLockTime` — a number the spender writes — so the other caveats in
 * {@link extractLocktime} apply: it is a NOT-BEFORE, it is only
 * consensus-enforced on a non-final transaction (pair a gate with
 * `extractSequence(this.txPreimage) !== 0xffffffffn`), and comparing it
 * UPWARDS (`currentBlockHeight() < T`) proves nothing at all. A timestamp
 * gate must use {@link extractLocktime}: `currentBlockHeight() >= N` with
 * N >= 500000000 can never pass.
 */
export function currentBlockHeight(): bigint {
  return compilerStub('currentBlockHeight');
}

/**
 * The satoshis the spending transaction puts in this contract's NEXT state
 * UTXO — a read-only view of the compiler-injected `_newAmount` witness.
 *
 * Only valid in a public `StatefulSmartContract` method that continues
 * through the default single-output continuation (it mutates state or emits
 * a data output, and never calls `addOutput`/`addRawOutput`). The compiler
 * already asserts `continuationAmount() >= extractAmount(this.txPreimage)`
 * there, so the contract's value can grow (a deposit paid by a funding input)
 * but never shrink. Use it to state a stricter rule, e.g.
 * `assert(continuationAmount() === extractAmount(this.txPreimage) + bet)`.
 * It is a value, not a variable: it cannot be assigned.
 */
export function continuationAmount(): bigint {
  return compilerStub('continuationAmount');
}
