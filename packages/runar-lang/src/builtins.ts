// ---------------------------------------------------------------------------
// runar-lang/builtins.ts — Built-in functions mapped to Bitcoin Script opcodes
// ---------------------------------------------------------------------------
// These functions exist so that contract authors can write readable TypeScript
// that the Rúnar compiler translates into the corresponding opcodes.  The
// runtime implementations are intentionally stubs — you cannot *execute* a
// smart contract outside of the Bitcoin VM.  The sole exception is `assert`,
// which works at runtime for testing convenience.
// ---------------------------------------------------------------------------

import type {
  ByteString,
  PubKey,
  Sig,
  Ripemd160,
  Sha256,
  RabinPubKey,
  RabinSig,
  Point,
  P256Point,
  P384Point,
} from './types.js';

// ---------------------------------------------------------------------------
// Internal helper
// ---------------------------------------------------------------------------

function compilerStub(name: string): never {
  throw new Error(
    `${name}() cannot be called at runtime — compile this contract with the Rúnar compiler.`,
  );
}

// ---------------------------------------------------------------------------
// Cryptographic hash functions
// ---------------------------------------------------------------------------

/**
 * SHA-256 hash.
 * Compiles to: `OP_SHA256`
 */
export function sha256(_data: ByteString): Sha256 {
  return compilerStub('sha256');
}

/**
 * Alias for `sha256`. Provides an explicitly-named spelling so cross-format
 * contract sources that reference the `Sha256Hash` identifier (resolved by
 * every parser to the `sha256` builtin) have a matching export on the TS
 * side too. Compiles to `OP_SHA256`.
 */
export function Sha256Hash(_data: ByteString): Sha256 {
  return compilerStub('sha256');
}

/**
 * RIPEMD-160 hash.
 * Compiles to: `OP_RIPEMD160`
 */
export function ripemd160(_data: ByteString): Ripemd160 {
  return compilerStub('ripemd160');
}

/**
 * Hash160 = RIPEMD-160(SHA-256(data)).
 * Compiles to: `OP_HASH160`
 */
export function hash160(_data: ByteString): Ripemd160 {
  return compilerStub('hash160');
}

/**
 * Hash256 = SHA-256(SHA-256(data)).
 * Compiles to: `OP_HASH256`
 */
export function hash256(_data: ByteString): Sha256 {
  return compilerStub('hash256');
}

/**
 * One round of SHA-256 compression.
 * Takes a 32-byte intermediate state and a 64-byte message block,
 * returns the 32-byte updated state.
 * Compiled to inlined SHA-256 compression opcodes (~3000 ops).
 *
 * SECURITY — this exposes SHA-256's internal state, i.e. the length-extension
 * primitive. Do NOT build a keyed MAC as `sha256(key || msg)`: an attacker who
 * knows `sha256(key || msg)` and `len(key || msg)` can compute
 * `sha256(key || msg || pad || suffix)` with `sha256Compress`/`sha256Finalize`
 * without knowing `key`. Use HMAC (or BLAKE3, which is length-extension
 * resistant) for authentication.
 */
export function sha256Compress(_state: ByteString, _block: ByteString): ByteString {
  return compilerStub('sha256Compress');
}

/**
 * Finalize a partial SHA-256 hash.
 * Takes the intermediate state, remaining message bytes (0 to 119 bytes),
 * and the total message bit length. Applies SHA-256 padding and runs
 * the final 1-2 compression rounds.
 *
 * The script aborts unless the bit length is `8 * len(remaining)` plus 512 for
 * each block already compressed into the state. It cannot check that count.
 */
export function sha256Finalize(_state: ByteString, _remaining: ByteString, _msgBitLen: bigint): ByteString {
  return compilerStub('sha256Finalize');
}

/**
 * BLAKE3 single-block compression.
 * Takes a 32-byte chaining value and a 64-byte message block.
 * Returns the 32-byte hash output.
 * Compiled to inlined BLAKE3 compression opcodes.
 */
export function blake3Compress(_chainingValue: ByteString, _block: ByteString): ByteString {
  return compilerStub('blake3Compress');
}

/**
 * Full BLAKE3 hash for messages up to 64 bytes.
 * Uses the IV as the chaining value, applies zero-padding,
 * and returns the 32-byte hash.
 */
export function blake3Hash(_message: ByteString): ByteString {
  return compilerStub('blake3Hash');
}

// ---------------------------------------------------------------------------
// Signature verification
// ---------------------------------------------------------------------------

/**
 * Verify an ECDSA signature against a public key.
 * Compiles to: `OP_CHECKSIG`
 */
export function checkSig(_sig: Sig, _pubkey: PubKey): boolean {
  return compilerStub('checkSig');
}

/**
 * Verify m-of-n multi-signature.
 * Compiles to: `OP_CHECKMULTISIG`
 *
 * @param sigs   - Array of signatures (length = m).
 * @param pubkeys - Array of public keys (length = n).
 */
export function checkMultiSig(_sigs: Sig[], _pubkeys: PubKey[]): boolean {
  return compilerStub('checkMultiSig');
}

// ---------------------------------------------------------------------------
// Byte-string operations
// ---------------------------------------------------------------------------

/**
 * Length of a byte string in bytes.
 * Compiles to: `OP_SIZE`
 */
export function len(_data: ByteString): bigint {
  return compilerStub('len');
}

/**
 * Concatenate two byte strings.
 * Compiles to: `OP_CAT`
 */
export function cat(_a: ByteString, _b: ByteString): ByteString {
  return compilerStub('cat');
}

/**
 * Extract a substring.
 * Compiles to: `<start> OP_SPLIT OP_NIP <len> OP_SPLIT OP_DROP`. Aborts if
 * `start` or `len` is negative or goes past the end.
 *
 * @param data  - Source byte string.
 * @param start - Zero-based byte offset.
 * @param len   - Number of bytes to extract.
 */
export function substr(_data: ByteString, _start: bigint, _len: bigint): ByteString {
  return compilerStub('substr');
}

/**
 * Take the leftmost `len` bytes.
 * Compiles to: `OP_SPLIT OP_DROP` (keep left part).
 */
export function left(_data: ByteString, _len: bigint): ByteString {
  return compilerStub('left');
}

/**
 * Returns the rightmost `len` bytes of a byte string.
 * Compiles to: `OP_SIZE <len> OP_SUB OP_SPLIT OP_NIP`
 * (computes split offset from end, keeps right part).
 */
export function right(_data: ByteString, _len: bigint): ByteString {
  return compilerStub('right');
}

/**
 * Returns the bytes of `data` from `index` onwards — the RIGHT half of the
 * split at `index`. Aborts if `index` is negative or past the end.
 * Compiles to: `OP_SPLIT OP_NIP`
 *
 * `OP_SPLIT` leaves two items on the stack, but `split` is single-valued and
 * the left half is dropped. Rúnar has no tuple type and no surface parser
 * accepts array destructuring, so a pair return would be unnameable in all
 * nine surfaces. Use `left(data, index)` for the other half —
 * `left(d, i)` and `split(d, i)` are the two sides of the same cut.
 *
 * This used to be declared as `[ByteString, ByteString]`, which disagreed with
 * the language: `spec/grammar.md` and every one of the seven typecheckers gives
 * `split` a single `ByteString` return.
 */
export function split(_data: ByteString, _index: bigint): ByteString {
  return compilerStub('split');
}

/**
 * Reverse byte order of a byte string.
 * Useful for endianness conversions (e.g. txid display vs internal order).
 * Compiled via a sequence of OP_SPLIT / OP_SWAP / OP_CAT operations.
 */
export function reverseBytes(_data: ByteString): ByteString {
  return compilerStub('reverseBytes');
}

// ---------------------------------------------------------------------------
// Conversion
// ---------------------------------------------------------------------------

/**
 * Convert a number to a byte string of a given byte length (little-endian).
 * Compiles to: `OP_NUM2BIN`
 */
export function num2bin(_value: bigint, _byteLen: bigint): ByteString {
  return compilerStub('num2bin');
}

/**
 * Convert a byte string (little-endian) to a script number.
 * Compiles to: `OP_BIN2NUM`
 */
export function bin2num(_data: ByteString): bigint {
  return compilerStub('bin2num');
}

/**
 * Convert a number to a byte string of a given byte length (little-endian).
 * Another name for {@link num2bin}. Compiles to: `OP_NUM2BIN`
 */
export function int2str(_value: bigint, _byteLen: bigint): ByteString {
  return compilerStub('int2str');
}

/**
 * The minimal script-number encoding of `value`, as Bitcoin Script pushes it:
 * little-endian, sign in the top bit, no padding, and empty for 0. The result
 * is minimal for ANY argument, including an unlocking argument the spender
 * pushed with padding. Use `num2bin` for a fixed width.
 * Compiles to: `OP_BIN2NUM OP_SIZE OP_NUM2BIN`
 */
export function pack(_value: bigint): ByteString {
  return compilerStub('pack');
}

/**
 * Decode a script number of any width. The inverse of `pack`; the same
 * operation as `bin2num`.
 * Compiles to: `OP_BIN2NUM`
 */
export function unpack(_data: ByteString): bigint {
  return compilerStub('unpack');
}

// ---------------------------------------------------------------------------
// Assertion
// ---------------------------------------------------------------------------

/**
 * Assert a condition. If the condition is `false`, script execution fails.
 * Compiles to: `OP_VERIFY` (or `OP_EQUALVERIFY`, etc. when fused).
 *
 * Unlike the other builtins, `assert` **works at runtime** so that unit
 * tests can exercise contract logic without the compiler.
 */
export function assert(condition: boolean, message?: string): asserts condition {
  if (!condition) {
    throw new Error(message ?? 'assert failed');
  }
}

/**
 * Fail the script unless `condition` is true. Despite the name it does not end
 * the method: the statements after it still run.
 * Compiles to: `OP_VERIFY`, the same as `assert`. A public method cannot end
 * with it.
 */
export function exit(_condition: boolean): void {
  return compilerStub('exit');
}

// ---------------------------------------------------------------------------
// Math
// ---------------------------------------------------------------------------

/**
 * Absolute value.
 * Compiles to: `OP_ABS`
 */
export function abs(_value: bigint): bigint {
  return compilerStub('abs');
}

/**
 * Minimum of two values.
 * Compiles to: `OP_MIN`
 */
export function min(_a: bigint, _b: bigint): bigint {
  return compilerStub('min');
}

/**
 * Maximum of two values.
 * Compiles to: `OP_MAX`
 */
export function max(_a: bigint, _b: bigint): bigint {
  return compilerStub('max');
}

/**
 * Returns `true` if `min <= value < max`.
 * Compiles to: `OP_WITHIN`
 */
export function within(_value: bigint, _min: bigint, _max: bigint): boolean {
  return compilerStub('within');
}

/**
 * Safe division — asserts the divisor is non-zero before dividing.
 * Compiles to: `OP_DUP OP_0NOTEQUAL OP_VERIFY OP_DIV`
 */
export function safediv(_a: bigint, _b: bigint): bigint {
  return compilerStub('safediv');
}

/**
 * Safe modulo — asserts the divisor is non-zero before taking modulo.
 * Compiles to: `OP_DUP OP_0NOTEQUAL OP_VERIFY OP_MOD`
 */
export function safemod(_a: bigint, _b: bigint): bigint {
  return compilerStub('safemod');
}

/**
 * Clamp a value to the range [lo, hi].
 * Compiles to: `<lo> OP_MAX <hi> OP_MIN`
 */
export function clamp(_value: bigint, _lo: bigint, _hi: bigint): bigint {
  return compilerStub('clamp');
}

/**
 * Sign of a number: returns -1, 0, or 1.
 * Guards against division by zero when value is 0.
 * Compiles to: `OP_DUP OP_IF OP_DUP OP_ABS OP_SWAP OP_DIV OP_ENDIF`
 */
export function sign(_value: bigint): bigint {
  return compilerStub('sign');
}

/**
 * Exponentiation, `base ** exp`, for `0 <= exp <= 32`.
 *
 * The compiler unrolls 32 conditional `OP_MUL`s, so 32 is the largest exponent
 * it can compute. That bound is ENFORCED, not documented: an exponent outside
 * `0 <= exp <= 32` makes the script FAIL (`OP_VERIFY`) rather than silently
 * return `base ** 32`. A constant exponent outside the range is left unfolded
 * for the same reason, so it fails identically whether or not the constant
 * folder ran.
 */
export function pow(_base: bigint, _exp: bigint): bigint {
  return compilerStub('pow');
}

/**
 * Multiply then divide: `(a * b) / c`.
 * Useful for ratio calculations without intermediate overflow concern.
 * Compiles to: `OP_MUL OP_DIV`
 */
export function mulDiv(_a: bigint, _b: bigint, _c: bigint): bigint {
  return compilerStub('mulDiv');
}

/**
 * Calculate a percentage in basis points: `(amount * bps) / 10000`.
 * Compiles to: `OP_MUL <10000> OP_DIV`
 */
export function percentOf(_amount: bigint, _bps: bigint): bigint {
  return compilerStub('percentOf');
}

/**
 * Integer square root via Newton's method (bounded iterations).
 */
export function sqrt(_n: bigint): bigint {
  return compilerStub('sqrt');
}

/**
 * Greatest common divisor via Euclidean algorithm, bounded to 256 rounds. The
 * script aborts when the operands need more; every pair of which one operand is
 * below 2^177 fits (F-0049).
 */
export function gcd(_a: bigint, _b: bigint): bigint {
  return compilerStub('gcd');
}

/**
 * Division returning quotient.
 * Compiles to: `OP_2DUP OP_DIV OP_ROT OP_ROT OP_MOD OP_DROP`
 */
export function divmod(_a: bigint, _b: bigint): bigint {
  return compilerStub('divmod');
}

/**
 * Exact floor(log2(n)) for every n > 0, with no width cap; the script aborts
 * for n <= 0. Compiles to a branch-free read of the operand's minimal
 * Script-number encoding (OP_SIZE plus a scan of the top byte) (N-103).
 */
export function log2(_n: bigint): bigint {
  return compilerStub('log2');
}

/**
 * Convert a number to a boolean: 0n is false, non-zero is true.
 * Compiles to: `OP_0NOTEQUAL`
 */
export function bool(_value: bigint): boolean {
  return compilerStub('bool');
}

// ---------------------------------------------------------------------------
// Rabin signature verification (oracle support)
// ---------------------------------------------------------------------------

/**
 * Verify a Rabin signature.
 *
 * This is NOT a single opcode — the compiler emits an inlined Rabin
 * verification script that checks
 * `(sig^2 + padding) mod pubkey == SHA-256(msg) mod pubkey`: one squaring
 * (OP_MUL), OP_ADD, OP_MOD and a numeric comparison (OP_NUMEQUAL). Operands
 * and digest are read as unsigned little-endian integers; the script aborts
 * unless 0 <= padding < 65536 and sig < pubkey. See `oracle/rabin.ts`.
 */
export function verifyRabinSig(
  _msg: ByteString,
  _sig: RabinSig,
  _padding: ByteString,
  _pubkey: RabinPubKey,
): boolean {
  return compilerStub('verifyRabinSig');
}

// ---------------------------------------------------------------------------
// Post-quantum signature verification (hash-based)
// ---------------------------------------------------------------------------

/**
 * Verify a WOTS+ (Winternitz One-Time Signature) signature.
 *
 * Uses SHA-256 with w=16, n=32. The compiler emits an inlined verification
 * script that extracts base-16 digits from the message hash, computes a
 * checksum, verifies 67 hash chains, and compares the reconstructed public
 * key.
 *
 * Signature size: 2,144 bytes (67 chains x 32 bytes).
 * Public key size: 64 bytes — `pubSeed(32) || pkRoot(32)`.
 * Estimated script size: ~12 KB.
 *
 * SECURITY: a WOTS+ key must never sign twice. Two signatures under one key
 * can be enough for a third party to forge another, and the script cannot
 * detect reuse. Fund a locking script only once and never re-sign a pending
 * spend; no compiler or SDK enforces this.
 *
 * @param msg    - The message to verify.
 * @param sig    - WOTS+ signature (2,144 bytes).
 * @param pubkey - WOTS+ public key (64 bytes: `pubSeed(32) || pkRoot(32)`).
 *                 R-248: this said 32 bytes. The codegen splits the argument
 *                 into two 32-byte halves (`wots-codegen.ts`: "Split 64-byte
 *                 pubkey into pubSeed(32) and pkRoot(32)") and the interpreter
 *                 rejects a 32-byte key outright — see the "rejects
 *                 wrong-length public key (32 bytes)" case in
 *                 `runar-testing/src/crypto/__tests__/wots.test.ts`.
 */
export function verifyWOTS(
  _msg: ByteString,
  _sig: ByteString,
  _pubkey: ByteString,
): boolean {
  return compilerStub('verifyWOTS');
}

/**
 * Verify an RFC 8391 WOTS+ signature (WOTSP-SHA2_256: n=32, w=16) against
 * an XMSS leaf.
 *
 * Unlike {@link verifyWOTS}, this is the RFC scheme byte for byte (checked
 * against the RFC's reference implementation, xmss-reference): F and PRF are
 * the RFC's keyed, bitmasked hashes over a full 32-byte ADRS, and the public
 * key commits to the XMSS L-tree leaf of the 67 chain ends, so a key from an
 * XMSS tree verifies as-is.
 *
 * Signature size: 2,144 bytes (67 chains x 32 bytes).
 * Script size: ~40 KB (three SHA-256 per chain step, plus the L-tree).
 *
 * One-time use: each key can securely sign only one message.
 *
 * Use it under `assert(...)`. A malformed input makes the SCRIPT FAIL rather
 * than return false: a msg that is not 32 bytes, a sig that is not 2,144
 * bytes, or a pubkey shorter than 72 bytes aborts the spend. (A pubkey of any
 * other wrong length returns false.) So `!verifyWOTSPlus(...)` is not a
 * "bad signature" branch for those inputs — the off-chain interpreter and the
 * native runtimes return false for all of them, the compiled script aborts.
 * Both fail closed.
 *
 * @param msg    - The 32-byte digest that was signed. It is NOT hashed
 *                 in-script (verifyWOTS hashes its message; this does not).
 * @param sig    - WOTS+ signature (exactly 2,144 bytes).
 * @param pubkey - Exactly 104 bytes:
 *                 `pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32)`,
 *                 where each address is ADRS words 0..4 (layer, tree, type,
 *                 OTS / L-tree index), big-endian, and `leaf` is the XMSS
 *                 L-tree root of the WOTS+ public key.
 */
export function verifyWOTSPlus(
  _msg: ByteString,
  _sig: ByteString,
  _pubkey: ByteString,
): boolean {
  return compilerStub('verifyWOTSPlus');
}

/**
 * Verify an SLH-DSA-SHA2-128s (SPHINCS+) signature.
 * NIST FIPS 205, 128-bit security, small signatures (7,856 bytes).
 *
 * Verifies the FIPS 205 internal interface: `msg` is hashed as given, so a
 * standard pure-mode signature over `msg` does not verify.
 */
export function verifySLHDSA_SHA2_128s(_msg: ByteString, _sig: ByteString, _pubkey: ByteString): boolean {
  return compilerStub('verifySLHDSA_SHA2_128s');
}

/**
 * Verify an SLH-DSA-SHA2-128f (SPHINCS+) signature.
 * NIST FIPS 205, 128-bit security, fast signatures (17,088 bytes).
 *
 * Verifies the FIPS 205 internal interface: `msg` is hashed as given, so a
 * standard pure-mode signature over `msg` does not verify.
 */
export function verifySLHDSA_SHA2_128f(_msg: ByteString, _sig: ByteString, _pubkey: ByteString): boolean {
  return compilerStub('verifySLHDSA_SHA2_128f');
}

/**
 * Verify a signature in the repo's SHA-256-only SLH-DSA variant with the
 * FIPS 205 SLH-DSA-SHA2-192s parameter shapes (small signatures, 16,224 bytes).
 *
 * NOT FIPS 205 conformant: FIPS 205 hashes this parameter set with SHA-512,
 * which Bitcoin Script cannot express (no OP_SHA512, #137). A standard
 * SLH-DSA-SHA2-192s signature will not verify here.
 *
 * Verifies the FIPS 205 internal interface: `msg` is hashed as given, so a
 * standard pure-mode signature over `msg` does not verify.
 */
export function verifySLHDSA_SHA2_192s(_msg: ByteString, _sig: ByteString, _pubkey: ByteString): boolean {
  return compilerStub('verifySLHDSA_SHA2_192s');
}

/**
 * Verify a signature in the repo's SHA-256-only SLH-DSA variant with the
 * FIPS 205 SLH-DSA-SHA2-192f parameter shapes (fast signatures, 35,664 bytes).
 *
 * NOT FIPS 205 conformant: FIPS 205 hashes this parameter set with SHA-512,
 * which Bitcoin Script cannot express (no OP_SHA512, #137). A standard
 * SLH-DSA-SHA2-192f signature will not verify here.
 *
 * Verifies the FIPS 205 internal interface: `msg` is hashed as given, so a
 * standard pure-mode signature over `msg` does not verify.
 */
export function verifySLHDSA_SHA2_192f(_msg: ByteString, _sig: ByteString, _pubkey: ByteString): boolean {
  return compilerStub('verifySLHDSA_SHA2_192f');
}

/**
 * Verify a signature in the repo's SHA-256-only SLH-DSA variant with the
 * FIPS 205 SLH-DSA-SHA2-256s parameter shapes (small signatures, 29,792 bytes).
 *
 * NOT FIPS 205 conformant: FIPS 205 hashes this parameter set with SHA-512,
 * which Bitcoin Script cannot express (no OP_SHA512, #137). A standard
 * SLH-DSA-SHA2-256s signature will not verify here.
 *
 * Verifies the FIPS 205 internal interface: `msg` is hashed as given, so a
 * standard pure-mode signature over `msg` does not verify.
 */
export function verifySLHDSA_SHA2_256s(_msg: ByteString, _sig: ByteString, _pubkey: ByteString): boolean {
  return compilerStub('verifySLHDSA_SHA2_256s');
}

/**
 * Verify a signature in the repo's SHA-256-only SLH-DSA variant with the
 * FIPS 205 SLH-DSA-SHA2-256f parameter shapes (fast signatures, 49,856 bytes).
 *
 * NOT FIPS 205 conformant: FIPS 205 hashes this parameter set with SHA-512,
 * which Bitcoin Script cannot express (no OP_SHA512, #137). A standard
 * SLH-DSA-SHA2-256f signature will not verify here.
 *
 * Verifies the FIPS 205 internal interface: `msg` is hashed as given, so a
 * standard pure-mode signature over `msg` does not verify.
 */
export function verifySLHDSA_SHA2_256f(_msg: ByteString, _sig: ByteString, _pubkey: ByteString): boolean {
  return compilerStub('verifySLHDSA_SHA2_256f');
}

// ---------------------------------------------------------------------------
// Elliptic curve point operations (secp256k1)
// ---------------------------------------------------------------------------

/**
 * Add two elliptic curve points.
 * Compiled to inlined affine point addition using modular arithmetic opcodes.
 */
export function ecAdd(_a: Point, _b: Point): Point {
  return compilerStub('ecAdd');
}

/**
 * Scalar multiplication of a point by an integer.
 * Compiled to a 257-iteration double-and-add ladder using Jacobian coordinates.
 */
export function ecMul(_p: Point, _k: bigint): Point {
  return compilerStub('ecMul');
}

/**
 * Scalar multiplication of the generator point G by an integer.
 * Equivalent to `ecMul(EC_G, k)` but the generator is hardcoded.
 */
export function ecMulGen(_k: bigint): Point {
  return compilerStub('ecMulGen');
}

/**
 * Negate an elliptic curve point: returns (x, p - y).
 */
export function ecNegate(_p: Point): Point {
  return compilerStub('ecNegate');
}

/**
 * Check if a point lies on the secp256k1 curve: y² ≡ x³ + 7 (mod p), and that
 * both coordinates are canonical (x < p, y < p). A non-canonical encoding of a
 * valid point gives `false`, so each point that passes has one encoding.
 */
export function ecOnCurve(_p: Point): boolean {
  return compilerStub('ecOnCurve');
}

/**
 * Modular reduction: `((value % mod) + mod) % mod`.
 * Ensures non-negative result for use with EC group order.
 */
export function ecModReduce(_value: bigint, _mod: bigint): bigint {
  return compilerStub('ecModReduce');
}

/**
 * Encode a point as a 33-byte compressed public key (02/03 prefix + x).
 * Aborts unless x < p and y < p. Does not check that the point is on the curve.
 */
export function ecEncodeCompressed(_p: Point): ByteString {
  return compilerStub('ecEncodeCompressed');
}

/**
 * Construct a Point from two bigint coordinates (x, y).
 * Each coordinate is encoded as a 32-byte big-endian unsigned integer.
 */
export function ecMakePoint(_x: bigint, _y: bigint): Point {
  return compilerStub('ecMakePoint');
}

/**
 * Extract the x-coordinate from a Point as a bigint.
 * Aborts unless x < p and y < p. Does not check that the point is on the curve.
 */
export function ecPointX(_p: Point): bigint {
  return compilerStub('ecPointX');
}

/**
 * Extract the y-coordinate from a Point as a bigint.
 * Aborts unless x < p and y < p. Does not check that the point is on the curve.
 */
export function ecPointY(_p: Point): bigint {
  return compilerStub('ecPointY');
}

// ---------------------------------------------------------------------------
// Elliptic curve point operations (P-256 / NIST P-256 / secp256r1)
// ---------------------------------------------------------------------------

/**
 * Add two P-256 curve points.
 * Compiled to inlined affine point addition using modular arithmetic opcodes.
 */
export function p256Add(_a: P256Point, _b: P256Point): P256Point {
  return compilerStub('p256Add');
}

/**
 * Scalar multiplication of a P-256 point by an integer.
 * Compiled to double-and-add using Jacobian coordinates.
 */
export function p256Mul(_p: P256Point, _k: bigint): P256Point {
  return compilerStub('p256Mul');
}

/**
 * Scalar multiplication of the P-256 generator point by an integer.
 * Equivalent to `p256Mul(P256_G, k)` but the generator is hardcoded.
 */
export function p256MulGen(_k: bigint): P256Point {
  return compilerStub('p256MulGen');
}

/**
 * Negate a P-256 curve point: returns (x, p - y).
 */
export function p256Negate(_p: P256Point): P256Point {
  return compilerStub('p256Negate');
}

/**
 * Check if a point lies on the P-256 curve: y² ≡ x³ - 3x + b (mod p).
 */
export function p256OnCurve(_p: P256Point): boolean {
  return compilerStub('p256OnCurve');
}

/**
 * Encode a P-256 point as a 33-byte compressed public key (02/03 prefix + x).
 * Aborts unless x < p and y < p. Does not check that the point is on the curve.
 */
export function p256EncodeCompressed(_p: P256Point): ByteString {
  return compilerStub('p256EncodeCompressed');
}

/**
 * Verify an ECDSA signature over P-256 (secp256r1).
 *
 * @param msg    - Raw message bytes; SHA-256 hashed internally (same as verifyWOTS).
 * @param sig    - 64-byte raw signature (r[32] || s[32]).
 * @param pubkey - 33-byte compressed P-256 public key.
 */
export function verifyECDSA_P256(_msg: ByteString, _sig: ByteString, _pubkey: ByteString): boolean {
  return compilerStub('verifyECDSA_P256');
}

// ---------------------------------------------------------------------------
// Elliptic curve point operations (P-384 / NIST P-384 / secp384r1)
// ---------------------------------------------------------------------------

/**
 * Add two P-384 curve points.
 * Compiled to inlined affine point addition using modular arithmetic opcodes.
 */
export function p384Add(_a: P384Point, _b: P384Point): P384Point {
  return compilerStub('p384Add');
}

/**
 * Scalar multiplication of a P-384 point by an integer.
 * Compiled to double-and-add using Jacobian coordinates.
 */
export function p384Mul(_p: P384Point, _k: bigint): P384Point {
  return compilerStub('p384Mul');
}

/**
 * Scalar multiplication of the P-384 generator point by an integer.
 * Equivalent to `p384Mul(P384_G, k)` but the generator is hardcoded.
 */
export function p384MulGen(_k: bigint): P384Point {
  return compilerStub('p384MulGen');
}

/**
 * Negate a P-384 curve point: returns (x, p - y).
 */
export function p384Negate(_p: P384Point): P384Point {
  return compilerStub('p384Negate');
}

/**
 * Check if a point lies on the P-384 curve: y² ≡ x³ - 3x + b (mod p).
 */
export function p384OnCurve(_p: P384Point): boolean {
  return compilerStub('p384OnCurve');
}

/**
 * Encode a P-384 point as a 49-byte compressed public key (02/03 prefix + x).
 * Aborts unless x < p and y < p. Does not check that the point is on the curve.
 */
export function p384EncodeCompressed(_p: P384Point): ByteString {
  return compilerStub('p384EncodeCompressed');
}

/**
 * Verify an ECDSA signature over P-384 (secp384r1).
 *
 * @param msg    - Raw message bytes; SHA-256 hashed internally (same as verifyWOTS).
 * @param sig    - 96-byte raw signature (r[48] || s[48]).
 * @param pubkey - 49-byte compressed P-384 public key.
 */
export function verifyECDSA_P384(_msg: ByteString, _sig: ByteString, _pubkey: ByteString): boolean {
  return compilerStub('verifyECDSA_P384');
}

// ---------------------------------------------------------------------------
// Baby Bear field arithmetic (p = 2^31 - 2^27 + 1 = 2013265921)
// ---------------------------------------------------------------------------

/**
 * Baby Bear field addition: (a + b) mod p.
 * Used by SP1 STARK FRI verification.
 * Compiles to: `OP_ADD <p> OP_MOD`
 */
export function bbFieldAdd(_a: bigint, _b: bigint): bigint {
  return compilerStub('bbFieldAdd');
}

/**
 * Baby Bear field subtraction: (a - b + p) mod p.
 * Used by SP1 STARK FRI verification.
 */
export function bbFieldSub(_a: bigint, _b: bigint): bigint {
  return compilerStub('bbFieldSub');
}

/**
 * Baby Bear field multiplication: (a * b) mod p.
 * Used by SP1 STARK FRI verification.
 * Products are at most ~2^62, within BSV script number limits.
 */
export function bbFieldMul(_a: bigint, _b: bigint): bigint {
  return compilerStub('bbFieldMul');
}

/**
 * Baby Bear field multiplicative inverse: a^(p-2) mod p.
 * Uses Fermat's little theorem. ~30 squarings + ~27 multiplies.
 * Used by SP1 STARK FRI verification.
 */
export function bbFieldInv(_a: bigint): bigint {
  return compilerStub('bbFieldInv');
}

// ---------------------------------------------------------------------------
// Baby Bear quartic extension field (degree-4 over BabyBear, W = 11)
// ---------------------------------------------------------------------------
// The extension is F[X]/(X^4 - 11) where F is the Baby Bear base field.
// Elements are (a0, a1, a2, a3) with each component a base field element.
// SP1/Plonky3 uses this for FRI challenge sampling and DEEP quotient evaluation.
//
// Extension addition/subtraction are component-wise — use bbFieldAdd/bbFieldSub.
// These builtins handle multiplication and inverse which involve cross-terms.
// Each function returns one component of the result (index 0-3).
// ---------------------------------------------------------------------------

/**
 * Component 0 of Baby Bear quartic extension multiplication.
 * r0 = a0*b0 + 11*(a1*b3 + a2*b2 + a3*b1) mod p
 */
export function bbExt4Mul0(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint, _b0: bigint, _b1: bigint, _b2: bigint, _b3: bigint): bigint {
  return compilerStub('bbExt4Mul0');
}

/**
 * Component 1 of Baby Bear quartic extension multiplication.
 * r1 = a0*b1 + a1*b0 + 11*(a2*b3 + a3*b2) mod p
 */
export function bbExt4Mul1(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint, _b0: bigint, _b1: bigint, _b2: bigint, _b3: bigint): bigint {
  return compilerStub('bbExt4Mul1');
}

/**
 * Component 2 of Baby Bear quartic extension multiplication.
 * r2 = a0*b2 + a1*b1 + a2*b0 + 11*(a3*b3) mod p
 */
export function bbExt4Mul2(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint, _b0: bigint, _b1: bigint, _b2: bigint, _b3: bigint): bigint {
  return compilerStub('bbExt4Mul2');
}

/**
 * Component 3 of Baby Bear quartic extension multiplication.
 * r3 = a0*b3 + a1*b2 + a2*b1 + a3*b0 mod p
 */
export function bbExt4Mul3(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint, _b0: bigint, _b1: bigint, _b2: bigint, _b3: bigint): bigint {
  return compilerStub('bbExt4Mul3');
}

/**
 * Component 0 of Baby Bear quartic extension inverse.
 * Uses tower-of-quadratic-extensions algorithm.
 */
export function bbExt4Inv0(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint): bigint {
  return compilerStub('bbExt4Inv0');
}

/**
 * Component 1 of Baby Bear quartic extension inverse.
 */
export function bbExt4Inv1(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint): bigint {
  return compilerStub('bbExt4Inv1');
}

/**
 * Component 2 of Baby Bear quartic extension inverse.
 */
export function bbExt4Inv2(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint): bigint {
  return compilerStub('bbExt4Inv2');
}

/**
 * Component 3 of Baby Bear quartic extension inverse.
 */
export function bbExt4Inv3(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint): bigint {
  return compilerStub('bbExt4Inv3');
}

// ---------------------------------------------------------------------------
// KoalaBear field arithmetic (p = 2^31 - 2^24 + 1 = 2,130,706,433)
// ---------------------------------------------------------------------------
// The KoalaBear prime field, used by SP1 v6 STARK proofs (StackedBasefold).
// Identical structure to BabyBear but different prime (0x7f000001 vs 0x78000001).
// Extension field uses irreducible x^4 - 3 (W=3, vs BabyBear's W=11).
// ---------------------------------------------------------------------------

/**
 * KoalaBear field addition: (a + b) mod p.
 * Used by SP1 v6 StackedBasefold verification.
 * Compiles to: `OP_ADD <p> OP_MOD`
 */
export function kbFieldAdd(_a: bigint, _b: bigint): bigint {
  return compilerStub('kbFieldAdd');
}

/**
 * KoalaBear field subtraction: (a - b + p) mod p.
 * Used by SP1 v6 StackedBasefold verification.
 */
export function kbFieldSub(_a: bigint, _b: bigint): bigint {
  return compilerStub('kbFieldSub');
}

/**
 * KoalaBear field multiplication: (a * b) mod p.
 * Used by SP1 v6 StackedBasefold verification.
 * Products are at most ~2^62, within BSV script number limits.
 */
export function kbFieldMul(_a: bigint, _b: bigint): bigint {
  return compilerStub('kbFieldMul');
}

/**
 * KoalaBear field multiplicative inverse: a^(p-2) mod p.
 * Uses Fermat's little theorem. ~30 squarings + ~29 multiplies.
 * Used by SP1 v6 StackedBasefold verification.
 */
export function kbFieldInv(_a: bigint): bigint {
  return compilerStub('kbFieldInv');
}

// ---------------------------------------------------------------------------
// KoalaBear quartic extension field (degree-4 over KoalaBear, W = 3)
// ---------------------------------------------------------------------------
// The extension is F[X]/(X^4 - 3) where F is the KoalaBear base field.
// Elements are (a0, a1, a2, a3) with each component a base field element.
// SP1 v6 uses this for Basefold challenge sampling and evaluation.
//
// Extension addition/subtraction are component-wise — use kbFieldAdd/kbFieldSub.
// These builtins handle multiplication and inverse which involve cross-terms.
// Each function returns one component of the result (index 0-3).
// ---------------------------------------------------------------------------

/**
 * Component 0 of KoalaBear quartic extension multiplication.
 * r0 = a0*b0 + 3*(a1*b3 + a2*b2 + a3*b1) mod p
 */
export function kbExt4Mul0(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint, _b0: bigint, _b1: bigint, _b2: bigint, _b3: bigint): bigint {
  return compilerStub('kbExt4Mul0');
}

/**
 * Component 1 of KoalaBear quartic extension multiplication.
 * r1 = a0*b1 + a1*b0 + 3*(a2*b3 + a3*b2) mod p
 */
export function kbExt4Mul1(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint, _b0: bigint, _b1: bigint, _b2: bigint, _b3: bigint): bigint {
  return compilerStub('kbExt4Mul1');
}

/**
 * Component 2 of KoalaBear quartic extension multiplication.
 * r2 = a0*b2 + a1*b1 + a2*b0 + 3*(a3*b3) mod p
 */
export function kbExt4Mul2(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint, _b0: bigint, _b1: bigint, _b2: bigint, _b3: bigint): bigint {
  return compilerStub('kbExt4Mul2');
}

/**
 * Component 3 of KoalaBear quartic extension multiplication.
 * r3 = a0*b3 + a1*b2 + a2*b1 + a3*b0 mod p
 */
export function kbExt4Mul3(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint, _b0: bigint, _b1: bigint, _b2: bigint, _b3: bigint): bigint {
  return compilerStub('kbExt4Mul3');
}

/**
 * Component 0 of KoalaBear quartic extension inverse.
 * Uses tower-of-quadratic-extensions algorithm.
 */
export function kbExt4Inv0(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint): bigint {
  return compilerStub('kbExt4Inv0');
}

/**
 * Component 1 of KoalaBear quartic extension inverse.
 */
export function kbExt4Inv1(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint): bigint {
  return compilerStub('kbExt4Inv1');
}

/**
 * Component 2 of KoalaBear quartic extension inverse.
 */
export function kbExt4Inv2(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint): bigint {
  return compilerStub('kbExt4Inv2');
}

/**
 * Component 3 of KoalaBear quartic extension inverse.
 */
export function kbExt4Inv3(_a0: bigint, _a1: bigint, _a2: bigint, _a3: bigint): bigint {
  return compilerStub('kbExt4Inv3');
}

// ---------------------------------------------------------------------------
// BN254 field arithmetic (p = 21888242871839275222246405745257275088696311157297823662689037894645226208583)
// ---------------------------------------------------------------------------
// The BN254 (alt_bn128) prime field, used for Groth16 SNARK verification.
// 254-bit prime, requires multi-limb script arithmetic.
// ---------------------------------------------------------------------------

/**
 * BN254 field addition: (a + b) mod p.
 */
export function bn254FieldAdd(_a: bigint, _b: bigint): bigint {
  return compilerStub('bn254FieldAdd');
}

/**
 * BN254 field subtraction: (a - b + p) mod p.
 */
export function bn254FieldSub(_a: bigint, _b: bigint): bigint {
  return compilerStub('bn254FieldSub');
}

/**
 * BN254 field multiplication: (a * b) mod p.
 */
export function bn254FieldMul(_a: bigint, _b: bigint): bigint {
  return compilerStub('bn254FieldMul');
}

/**
 * BN254 field multiplicative inverse: a^(p-2) mod p.
 */
export function bn254FieldInv(_a: bigint): bigint {
  return compilerStub('bn254FieldInv');
}

/**
 * BN254 field negation: (p - a) mod p.
 */
export function bn254FieldNeg(_a: bigint): bigint {
  return compilerStub('bn254FieldNeg');
}

// ---------------------------------------------------------------------------
// BN254 G1 curve operations (y^2 = x^3 + 3)
// ---------------------------------------------------------------------------

/**
 * BN254 G1 point addition.
 *
 * The point at infinity O is 64 zero bytes: `P + O` is `P`, and `P + (-P)` is
 * O. There is no on-curve check on the operands; use {@link bn254G1OnCurve} on
 * a point that the spender supplies.
 */
export function bn254G1Add(_p1: Point, _p2: Point): Point {
  return compilerStub('bn254G1Add');
}

/**
 * BN254 G1 scalar multiplication.
 *
 * The script fails unless the point is on the curve or is the point at
 * infinity O (64 zero bytes). The scalar is reduced modulo the curve order;
 * `0 * P` and `k * O` are O.
 */
export function bn254G1ScalarMul(_p: Point, _s: bigint): Point {
  return compilerStub('bn254G1ScalarMul');
}

/**
 * BN254 G1 point negation: (x, p-y).
 */
export function bn254G1Negate(_p: Point): Point {
  return compilerStub('bn254G1Negate');
}

/**
 * BN254 G1 on-curve check: y^2 == x^3 + 3 mod p.
 */
export function bn254G1OnCurve(_p: Point): boolean {
  return compilerStub('bn254G1OnCurve') as unknown as boolean;
}

// ---------------------------------------------------------------------------
// BN254 optimal-ate pairing (Go-tier codegen; see CLAUDE.md on EVM/STARK scope)
// ---------------------------------------------------------------------------

/**
 * BN254 optimal-ate pairing of one (G1, G2) pair. G1 is a Point; the G2 point
 * is passed as its four Fp limbs (x0, x1, y0, y1).
 *
 * No compiler accepts a call: the result is twelve Fp limbs, which no Rúnar
 * type can hold, so the Go compiler refuses it (F-0159), and the others do not
 * support it. Use {@link bn254MultiPairing4} to check a pairing equation.
 */
export function bn254Pairing(
  _p: Point, _qx0: bigint, _qx1: bigint, _qy0: bigint, _qy1: bigint,
): bigint {
  return compilerStub('bn254Pairing');
}

/**
 * BN254 multi-pairing check over three (G1, G2) pairs plus a precomputed
 * Fp12 factor passed as twelve Fp limbs (`_pre0`..`_pre11`, in gnark order
 * C0.B0.A0 .. C1.B2.A1). True when
 * finalExp(MillerLoop(p1,q1) * MillerLoop(p2,q2) * MillerLoop(p3,q3) * pre) == 1,
 * so `pre` is a Miller-loop output (e.g. MillerLoop(alpha, -beta) of a Groth16
 * verification key), not a GT element.
 *
 * The script checks nothing else about `pre`: whoever chooses it can cancel
 * the Miller loop of any three points. The Go compiler cannot yet enforce
 * that the twelve limbs are deploy-time constants, so it REFUSES every call
 * to this builtin, from source and from IR (F-0160); the other compilers do
 * not provide it at all. Use bn254MultiPairing4 with the fixed pair (e.g.
 * alpha, -beta) passed as readonly properties instead.
 */
export function bn254MultiPairing3(
  _p1: Point, _q1x0: bigint, _q1x1: bigint, _q1y0: bigint, _q1y1: bigint,
  _p2: Point, _q2x0: bigint, _q2x1: bigint, _q2y0: bigint, _q2y1: bigint,
  _p3: Point, _q3x0: bigint, _q3x1: bigint, _q3y0: bigint, _q3y1: bigint,
  _pre0: bigint, _pre1: bigint, _pre2: bigint, _pre3: bigint, _pre4: bigint, _pre5: bigint,
  _pre6: bigint, _pre7: bigint, _pre8: bigint, _pre9: bigint, _pre10: bigint, _pre11: bigint,
): boolean {
  return compilerStub('bn254MultiPairing3') as unknown as boolean;
}

/**
 * BN254 multi-pairing check over four (G1, G2) pairs:
 * e(p1,q1) * e(p2,q2) * e(p3,q3) * e(p4,q4) == 1 in GT (Groth16 equation).
 */
export function bn254MultiPairing4(
  _p1: Point, _q1x0: bigint, _q1x1: bigint, _q1y0: bigint, _q1y1: bigint,
  _p2: Point, _q2x0: bigint, _q2x1: bigint, _q2y0: bigint, _q2y1: bigint,
  _p3: Point, _q3x0: bigint, _q3x1: bigint, _q3y0: bigint, _q3y1: bigint,
  _p4: Point, _q4x0: bigint, _q4x1: bigint, _q4y0: bigint, _q4y1: bigint,
): boolean {
  return compilerStub('bn254MultiPairing4') as unknown as boolean;
}

// ---------------------------------------------------------------------------
// Go-tier STARK / Groth16 builtins (see CLAUDE.md on EVM/STARK scope)
// ---------------------------------------------------------------------------

/** SP1 FRI verifier (Go-tier codegen). Signature from Go's typecheck table. */
export function verifySP1FRI(
  _proof: ByteString, _publicValues: ByteString, _vkHash: ByteString,
): boolean {
  return compilerStub('verifySP1FRI') as unknown as boolean;
}

/**
 * Poseidon2 (KoalaBear) Merkle root: 8 leaf limbs, the leaf index, the depth,
 * then 8 sibling limbs per level (8*depth + 10 bigint arguments in total).
 */
export function merkleRootPoseidon2KB(..._args: bigint[]): bigint {
  return compilerStub('merkleRootPoseidon2KB');
}

/**
 * Raw witness-assisted Groth16 entry. Refused by the (Go-only) compiler —
 * it never sees the public inputs, so it accepts a proof of any statement
 * (GK-BUG-006). Use assertGroth16WitnessAssistedWithMSM.
 */
export function assertGroth16WitnessAssisted(): void {
  compilerStub('assertGroth16WitnessAssisted');
}

/**
 * Mode-3 witness-assisted Groth16 verification entry (MSM-binding); takes
 * no arguments. Bind the statement with vk.json pinnedPublicInputs or
 * groth16PublicInput(i) assertions.
 */
export function assertGroth16WitnessAssistedWithMSM(): void {
  compilerStub('assertGroth16WitnessAssistedWithMSM');
}

/** Reads one of the 5 SP1 public-input scalars left by the Groth16 entry. */
export function groth16PublicInput(_index: bigint): bigint {
  return compilerStub('groth16PublicInput');
}

// ---------------------------------------------------------------------------
// Merkle proof verification
// ---------------------------------------------------------------------------

/**
 * Compute Merkle root from a leaf and authentication path using SHA-256.
 *
 * @param _leaf  - 32-byte leaf hash
 * @param _proof - Concatenated 32-byte sibling hashes (depth * 32 bytes)
 * @param _index - Leaf position (determines left/right at each level)
 * @param _depth - Number of levels (MUST be a compile-time constant)
 * @returns The computed 32-byte Merkle root
 */
export function merkleRootSha256(
  _leaf: ByteString,
  _proof: ByteString,
  _index: bigint,
  _depth: bigint,
): ByteString {
  return compilerStub('merkleRootSha256');
}

/**
 * Compute Merkle root from a leaf and authentication path using Hash256 (double SHA-256).
 * Same as merkleRootSha256 but uses OP_HASH256 instead of OP_SHA256.
 * Standard Bitcoin Merkle tree format.
 *
 * @param _leaf  - 32-byte leaf hash
 * @param _proof - Concatenated 32-byte sibling hashes (depth * 32 bytes)
 * @param _index - Leaf position (determines left/right at each level)
 * @param _depth - Number of levels (MUST be a compile-time constant)
 * @returns The computed 32-byte Merkle root
 */
export function merkleRootHash256(
  _leaf: ByteString,
  _proof: ByteString,
  _index: bigint,
  _depth: bigint,
): ByteString {
  return compilerStub('merkleRootHash256');
}
