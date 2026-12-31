//! Prelude — import everything needed for Rúnar contract development.
//!
//! ```ignore
//! use runar::prelude::*;
//! ```

use sha2::{Digest, Sha256 as Sha256Hasher};

// Re-export macros so `use runar::prelude::*` gets them too.
pub use runar_lang_macros::{contract, sighash, stateful_contract, unsafe_contract};

// ---------------------------------------------------------------------------
// Scalar types — type aliases so Rust arithmetic operators work directly
// ---------------------------------------------------------------------------

/// Rúnar integer (maps to Bitcoin Script numbers).
pub type Int = i64;

/// Alias for Int.
///
/// A Bitcoin Script number is an arbitrary-width byte string and Rúnar's own
/// `bigint` is arbitrary precision by specification, so this alias is NARROWER
/// than the type it stands for. It stays `i64` deliberately: `Bigint` and `Int`
/// are the same type here, every `.runar.rs` parser maps `Bigint`, `Int`,
/// `i64`, `u64`, `i128`, `u128` and `BigintBig` to the same `bigint` primitive,
/// and which one a contract spells is therefore a matter of taste. The values
/// contracts actually declare `Bigint` are satoshi counts, loop indices and
/// board cells; making all of them heap-allocated arbitrary precision to serve
/// the handful of places that genuinely need 256 bits would cost every one of
/// them `Copy` — `self.count + 1` on a borrowed field stops compiling — for no
/// gain.
///
/// Use [`BigintBig`] where the width is real. The functions that cannot
/// represent a value in an `i64` now REFUSE it rather than truncate, so the
/// narrowness is loud instead of silent; see [`bin2num`] and [`num2bin`].
pub type Bigint = i64;

/// Arbitrary-precision Rúnar integer — the honest width of a Script number.
///
/// Reach for this wherever a value can exceed `i64`: a secp256k1 coordinate
/// (256 bits), the output of `bin2num` on a wide push, the input to `num2bin`
/// at a width past eight bytes. Every `.runar.rs` parser maps the spelling
/// `BigintBig` to the same `bigint` primitive as `Bigint`, so reaching for it
/// changes the emitted Script by not one byte.
///
/// Unlike the Go tier's `BigintBig` (`*big.Int`, where `==` silently degrades
/// to pointer identity and every operator needs a helper function),
/// `num_bigint::BigInt` implements `Add`/`Sub`/`Mul`/`PartialEq`/`PartialOrd`,
/// so `a == b` and `a + b` keep working and keep meaning what they say. The Go
/// tier needs `BigintBigEqual`; this tier does not.
pub type BigintBig = num_bigint::BigInt;

// ---------------------------------------------------------------------------
// Byte-string types
// ---------------------------------------------------------------------------

/// A public key (compressed or uncompressed).
pub type PubKey = Vec<u8>;

/// A DER-encoded signature.
pub type Sig = Vec<u8>;

/// A 20-byte address (typically hash160 of a public key).
pub type Addr = Vec<u8>;

/// An arbitrary byte sequence.
pub type ByteString = Vec<u8>;

/// A 32-byte SHA-256 hash.
pub type Sha256 = Vec<u8>;

/// A 32-byte SHA-256 hash digest. Alias of [`Sha256`] for cross-language
/// parity with Go, where the identifier `Sha256` must name a function
/// (mapped to OP_SHA256 in Script) and the TYPE is exposed as
/// `Sha256Digest` to avoid the type-vs-call ambiguity. Rust doesn't suffer
/// from the same ambiguity (the function is `sha256` in snake_case), so
/// both names remain available here and `Sha256` stays canonical.
pub type Sha256Digest = Sha256;

/// A 20-byte RIPEMD-160 hash.
pub type Ripemd160 = Vec<u8>;

/// Sighash preimage for transaction validation.
pub type SigHashPreimage = Vec<u8>;

/// A Rabin signature.
pub type RabinSig = Vec<u8>;

/// A Rabin public key.
pub type RabinPubKey = Vec<u8>;

/// A 64-byte EC point (x[32] || y[32], big-endian, no prefix).
pub type Point = Vec<u8>;

// ---------------------------------------------------------------------------
// Output snapshot (for stateful contracts with add_output)
// ---------------------------------------------------------------------------

/// A recorded output from `add_output`.
#[derive(Debug, Clone)]
pub struct OutputSnapshot {
    pub satoshis: Bigint,
    pub values: Vec<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Real crypto verification (ECDSA, Rabin) + mocked checkPreimage
// ---------------------------------------------------------------------------

/// Real ECDSA verification over the fixed TEST_MESSAGE.
///
/// Verifies the given DER-encoded signature against the compressed public
/// key using secp256k1 over the canonical test message
/// `"runar-test-message-v1"`. Handles optional trailing sighash byte.
pub fn check_sig(sig: &[u8], pk: &[u8]) -> bool {
    crate::ecdsa::ecdsa_verify(sig, pk)
}

/// Real ordered multi-sig ECDSA verification over the fixed TEST_MESSAGE.
///
/// Matches OP_CHECKMULTISIG: the `m` signatures must each verify against a
/// distinct key, in order, as a subsequence of the `n >= m` keys (keys that are
/// skipped are never revisited). Same walk as the Go mock `CheckMultiSig`.
pub fn check_multi_sig(sigs: &[&[u8]], pks: &[&[u8]]) -> bool {
    if sigs.len() > pks.len() {
        return false;
    }
    let mut pk_idx = 0;
    for sig in sigs {
        let mut matched = false;
        while pk_idx < pks.len() {
            let ok = crate::ecdsa::ecdsa_verify(sig, pks[pk_idx]);
            pk_idx += 1;
            if ok {
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
    }
    true
}

/// Always returns `true` in test mode (preimage verification is mocked).
pub fn check_preimage(_preimage: &[u8]) -> bool {
    true
}

/// Real Rabin signature verification.
///
/// Equation: `(sig^2 + padding) mod n == SHA256(msg) mod n`
/// where all byte slices are interpreted as unsigned little-endian big integers.
pub fn verify_rabin_sig(msg: &[u8], sig: &[u8], padding: &[u8], pk: &[u8]) -> bool {
    crate::rabin::rabin_verify(msg, sig, padding, pk)
}

/// Real WOTS+ signature verification using SHA-256 hash chains.
pub fn verify_wots(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    crate::wots::wots_verify_impl(msg, sig, pk)
}

/// Real RFC 8391 WOTS+ verification against an XMSS leaf (`verifyWOTSPlus`).
/// `msg` is the 32-byte digest; `pk` is the 104-byte public key.
pub fn verify_wots_plus(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    crate::wots_plus::wots_plus_verify(msg, sig, pk)
}

// SLH-DSA (SPHINCS+) verification. 128s/128f are FIPS 205; the 192/256 sets
// below are a SHA-256-only variant, not FIPS 205 (SHA-512 needed, #137).

/// Real SLH-DSA-SHA2-128s verification (FIPS 205).
pub fn verify_slh_dsa_sha2_128s(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    crate::slh_dsa::slh_verify(&crate::slh_dsa::SLH_SHA2_128S, msg, sig, pk)
}

/// Real SLH-DSA-SHA2-128f verification (FIPS 205).
pub fn verify_slh_dsa_sha2_128f(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    crate::slh_dsa::slh_verify(&crate::slh_dsa::SLH_SHA2_128F, msg, sig, pk)
}

/// SLH-DSA verification at the SLH-DSA-SHA2-192s parameter shapes, SHA-256 only:
/// not FIPS 205 (which needs SHA-512 here, #137); matches the on-chain verifier.
pub fn verify_slh_dsa_sha2_192s(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    crate::slh_dsa::slh_verify(&crate::slh_dsa::SLH_SHA2_192S, msg, sig, pk)
}

/// SLH-DSA verification at the SLH-DSA-SHA2-192f parameter shapes, SHA-256 only:
/// not FIPS 205 (which needs SHA-512 here, #137); matches the on-chain verifier.
pub fn verify_slh_dsa_sha2_192f(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    crate::slh_dsa::slh_verify(&crate::slh_dsa::SLH_SHA2_192F, msg, sig, pk)
}

/// SLH-DSA verification at the SLH-DSA-SHA2-256s parameter shapes, SHA-256 only:
/// not FIPS 205 (which needs SHA-512 here, #137); matches the on-chain verifier.
pub fn verify_slh_dsa_sha2_256s(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    crate::slh_dsa::slh_verify(&crate::slh_dsa::SLH_SHA2_256S, msg, sig, pk)
}

/// SLH-DSA verification at the SLH-DSA-SHA2-256f parameter shapes, SHA-256 only:
/// not FIPS 205 (which needs SHA-512 here, #137); matches the on-chain verifier.
pub fn verify_slh_dsa_sha2_256f(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    crate::slh_dsa::slh_verify(&crate::slh_dsa::SLH_SHA2_256F, msg, sig, pk)
}

// ---------------------------------------------------------------------------
// EC (elliptic curve) functions — real secp256k1 arithmetic for testing.
// In compiled Bitcoin Script, these map to EC codegen opcodes.
// ---------------------------------------------------------------------------

pub use crate::ec::{
    ec_add, ec_encode_compressed, ec_make_point, ec_mod_reduce, ec_mul, ec_mul_gen,
    ec_negate, ec_on_curve, ec_point_x, ec_point_y,
};

pub use crate::wots::{wots_keygen, wots_sign, WotsKeyPair};
pub use crate::wots_plus::{wots_plus_keygen, wots_plus_sign, WotsPlusKeyPair};

// ---------------------------------------------------------------------------
// P-256 (NIST P-256 / secp256r1) off-chain helpers for testing
// ---------------------------------------------------------------------------

pub use crate::p256::{p256_keygen, p256_sign, verify_ecdsa_p256, P256KeyPair};

// ---------------------------------------------------------------------------
// P-384 (NIST P-384 / secp384r1) off-chain helpers for testing
// ---------------------------------------------------------------------------

pub use crate::p384::{p384_keygen, p384_sign, verify_ecdsa_p384, P384KeyPair};

pub use crate::slh_dsa::{
    slh_keygen, slh_sign, slh_verify, SlhKeyPair, SlhParams,
    SLH_SHA2_128S, SLH_SHA2_128F, SLH_SHA2_192S, SLH_SHA2_192F,
    SLH_SHA2_256S, SLH_SHA2_256F,
};

pub use crate::ecdsa::{
    sign_test_message, pub_key_from_priv_key, ecdsa_verify,
    TEST_MESSAGE, TEST_MESSAGE_DIGEST,
};

pub use crate::test_keys::{TestKeyPair, ALICE, BOB, CHARLIE};

pub use crate::rabin::rabin_sign_trivial;

// ---------------------------------------------------------------------------
// Real hash functions
// ---------------------------------------------------------------------------

/// RIPEMD160(SHA256(data)) — produces a 20-byte address.
pub fn hash160(data: &[u8]) -> Addr {
    let sha = Sha256Hasher::digest(data);
    let mut hasher = ripemd::Ripemd160::new();
    hasher.update(&sha);
    hasher.finalize().to_vec()
}

/// SHA256(SHA256(data)) — produces a 32-byte hash.
pub fn hash256(data: &[u8]) -> Sha256 {
    let h1 = Sha256Hasher::digest(data);
    let h2 = Sha256Hasher::digest(&h1);
    h2.to_vec()
}

/// Single SHA-256 hash.
pub fn sha256(data: &[u8]) -> Sha256 {
    Sha256Hasher::digest(data).to_vec()
}

/// Alias for `sha256`. Provides the PascalCase / explicitly-named spelling
/// so cross-format contract sources that use the `Sha256Hash` identifier
/// (resolved by every parser back to the `sha256` builtin) have a matching
/// runtime function on the Rust side too.
pub fn sha256_hash(data: &[u8]) -> Sha256 {
    sha256(data)
}

/// Single RIPEMD-160 hash.
pub fn ripemd160(data: &[u8]) -> Ripemd160 {
    let mut hasher = ripemd::Ripemd160::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

// ---------------------------------------------------------------------------
// BLAKE3 single-block compression (real implementation)
// ---------------------------------------------------------------------------
//
// Matches the Rúnar codegen which hardcodes blockLen=64, counter=0,
// flags=11 (CHUNK_START | CHUNK_END | ROOT). All seven runtimes (TS, Go,
// Rust, Python, Zig, Ruby, Java) MUST produce byte-identical output for the
// same inputs — the cross-language test vectors are pinned in
// `packages/runar-py/tests/test_blake3.py` and mirrored in this crate's
// unit tests below.
//
// This is *not* a generic BLAKE3 hash of an arbitrary-length message: the
// emitted Bitcoin Script can only express a single compression invocation,
// so the off-chain runtime intentionally exposes the same restricted
// primitive. For message sizes ≤ 64 bytes `blake3_hash` applies zero-padding
// before calling the compression function with the IV as chaining value.

/// BLAKE3 initialization vector (8 u32 words, little-endian when serialized).
const BLAKE3_IV_WORDS: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

/// BLAKE3 message word permutation between rounds.
const BLAKE3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn blake3_rotr32(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32 - n))
}

#[inline]
fn blake3_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = blake3_rotr32(s[d] ^ s[a], 16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = blake3_rotr32(s[b] ^ s[c], 12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = blake3_rotr32(s[d] ^ s[a], 8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = blake3_rotr32(s[b] ^ s[c], 7);
}

fn blake3_round(s: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(s, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(s, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(s, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(s, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(s, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(s, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(s, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(s, 3, 4, 9, 14, m[14], m[15]);
}

fn blake3_iv_bytes() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in BLAKE3_IV_WORDS.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn blake3_compress_impl(cv: &[u8], block: &[u8], block_len: u32) -> [u8; 32] {
    // N-161: refuse wrong operand sizes, matching the on-chain F-114 guard
    // and the TS interpreter (no silent pad / truncate).
    assert!(cv.len() == 32, "blake3Compress: chaining value must be 32 bytes, got {}", cv.len());
    assert!(block.len() == 64, "blake3Compress: block must be 64 bytes, got {}", block.len());
    let cv_buf = cv;
    let blk_buf = block;

    let mut h = [0u32; 8];
    for i in 0..8 {
        h[i] = u32::from_le_bytes([
            cv_buf[i * 4],
            cv_buf[i * 4 + 1],
            cv_buf[i * 4 + 2],
            cv_buf[i * 4 + 3],
        ]);
    }
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([
            blk_buf[i * 4],
            blk_buf[i * 4 + 1],
            blk_buf[i * 4 + 2],
            blk_buf[i * 4 + 3],
        ]);
    }

    let mut state: [u32; 16] = [
        h[0], h[1], h[2], h[3],
        h[4], h[5], h[6], h[7],
        BLAKE3_IV_WORDS[0], BLAKE3_IV_WORDS[1], BLAKE3_IV_WORDS[2], BLAKE3_IV_WORDS[3],
        0,         // counter low
        0,         // counter high
        block_len, // blockLen (real message length for blake3Hash; 64 for full-block compress)
        11,        // flags = CHUNK_START | CHUNK_END | ROOT
    ];

    let mut msg = m;
    for r in 0..7 {
        blake3_round(&mut state, &msg);
        if r < 6 {
            let mut permuted = [0u32; 16];
            for (i, &p) in BLAKE3_MSG_PERM.iter().enumerate() {
                permuted[i] = msg[p];
            }
            msg = permuted;
        }
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        let w = state[i] ^ state[i + 8];
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// BLAKE3 single-block compression with hardcoded blockLen=64, counter=0,
/// flags=11. `chaining_value` should be 32 bytes and `block` 64 bytes; both
/// are interpreted as 8 / 16 little-endian u32 words (standard BLAKE3). Output
/// is 32 little-endian bytes. Matches the on-chain codegen.
pub fn blake3_compress(chaining_value: &[u8], block: &[u8]) -> ByteString {
    blake3_compress_impl(chaining_value, block, 64).to_vec()
}

/// BLAKE3 hash for messages up to 64 bytes. Equivalent to
/// `blake3_compress(IV, zero_pad(message, 64))` with the real message length as
/// block_len. Matches the on-chain codegen.
pub fn blake3_hash(message: &[u8]) -> ByteString {
    let cv = blake3_iv_bytes();
    // The compiled script aborts on >64 bytes (OP_NUM2BIN with a negative
    // padding size), so the mock must fail too rather than truncate.
    assert!(
        message.len() <= 64,
        "blake3Hash: message must be <= 64 bytes, got {}",
        message.len()
    );
    let mut padded = [0u8; 64];
    let n = message.len();
    padded[..n].copy_from_slice(message);
    blake3_compress_impl(&cv, &padded, n as u32).to_vec()
}

// ---------------------------------------------------------------------------
// Real SHA-256 compression (FIPS 180-4 Section 6.2.2)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Real SHA-256 single-block compression function (FIPS 180-4 Section 6.2.2).
///
/// Takes a 32-byte state (8 big-endian u32 words) and a 64-byte block,
/// returns the 32-byte updated state.
pub fn sha256_compress(state: &[u8], block: &[u8]) -> ByteString {
    assert!(state.len() == 32, "sha256_compress: state must be 32 bytes");
    assert!(block.len() == 64, "sha256_compress: block must be 64 bytes");

    // Parse state as 8 big-endian u32 words
    let mut h = [0u32; 8];
    for i in 0..8 {
        h[i] = u32::from_be_bytes(state[i * 4..i * 4 + 4].try_into().unwrap());
    }

    // Parse block as 16 big-endian u32 words
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }

    // W-expansion for t = 16..64
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }

    // Initialize working variables
    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];
    let mut f = h[5];
    let mut g = h[6];
    let mut hh = h[7];

    // 64 rounds
    for t in 0..64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[t])
            .wrapping_add(w[t]);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    // Compute final hash values
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);

    // Encode as big-endian bytes
    let mut result = vec![0u8; 32];
    for i in 0..8 {
        result[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    result
}

/// Real SHA-256 finalize function.
///
/// Takes the current 32-byte state, remaining unprocessed bytes, and the
/// total message bit length. Applies SHA-256 padding (append 0x80, zero-pad,
/// append 64-bit big-endian bit length) and runs the final 1-2 compression rounds.
pub fn sha256_finalize(state: &[u8], remaining: &[u8], msg_bit_len: i64) -> ByteString {
    assert!(state.len() == 32, "sha256_finalize: state must be 32 bytes");
    // The compiled script's two-block path pads to 120 bytes, so it accepts
    // 0..=119 bytes of `remaining` and aborts on more (F-142).
    assert!(remaining.len() <= 119, "sha256_finalize: remaining must be 0-119 bytes");
    // GK-BUG-013: the compiled script refuses a msgBitLen outside [0, 2^64)
    // (the 9th byte of its 9-byte OP_NUM2BIN form must be 0x00). An i64 cannot
    // reach 2^64, so only a negative needs refusing; `as u64` below would wrap it.
    assert!(
        msg_bit_len >= 0,
        "sha256_finalize: msgBitLen must be in [0, 2^64), got {}",
        msg_bit_len
    );
    // F-0389: the state sits on a 64-byte block boundary, so the total length is
    // 512*k + 8*len(remaining), k >= 0. The compiled script aborts on any other.
    let excess = msg_bit_len - remaining.len() as i64 * 8;
    assert!(
        excess >= 0 && excess % 512 == 0,
        "sha256_finalize: msgBitLen must be 8 * remaining length plus a multiple of 512, got {}",
        msg_bit_len
    );

    let rem_len = remaining.len();

    // Padded buffer: remaining + 0x80 + zeros + 8-byte big-endian bit length.
    // One 64-byte block if remaining + 1 + 8 <= 64, otherwise two.
    let total = if rem_len < 56 { 64 } else { 128 };
    let mut padded = [0u8; 128];
    padded[..rem_len].copy_from_slice(remaining);
    padded[rem_len] = 0x80;
    let bit_len = msg_bit_len as u64;
    padded[total - 8..total].copy_from_slice(&bit_len.to_be_bytes());

    let mut result = sha256_compress(state, &padded[..64]);
    if total == 128 {
        result = sha256_compress(&result, &padded[64..128]);
    }
    result
}

// ---------------------------------------------------------------------------
// Mock preimage extraction functions
// ---------------------------------------------------------------------------

thread_local! {
    static MOCK_LOCKTIME: std::cell::Cell<Int> = const { std::cell::Cell::new(0) };
    static MOCK_SEQUENCE: std::cell::Cell<Int> = const { std::cell::Cell::new(0xfffffffe) };
}

/// Returns 0 in test mode, unless a test has set another value with
/// [`set_mock_locktime`].
///
/// A placeholder: no preimage is read, so a passing native test says nothing about
/// the real transaction's value (docs/testing-guide.md).
pub fn extract_locktime(_p: &[u8]) -> Int {
    MOCK_LOCKTIME.with(|c| c.get())
}

/// Sets what [`extract_locktime`] and [`current_block_height`] return in test
/// mode on this thread and returns the previous value.
pub fn set_mock_locktime(locktime: Int) -> Int {
    MOCK_LOCKTIME.with(|c| c.replace(locktime))
}

/// Returns 10000 in test mode — the mock input amount every other tier's
/// `extract_amount` stub returns, and the default of [`continuation_amount`].
///
/// A placeholder: no preimage is read, so a passing native test says nothing about
/// the real transaction's value (docs/testing-guide.md).
pub fn extract_amount(_p: &[u8]) -> Int {
    10000
}

/// Returns 0xfffffffe in test mode, unless a test has set another value with
/// [`set_mock_sequence`]. That is
/// the SDK's own non-final default (`resolveInputSequence`), the value the
/// TypeScript TestContract interpreter returns, and the value all the SDK ANF
/// interpreters return. It used to be 0xffffffff, the FINALITY SENTINEL — the
/// one value that makes a #131 finality guard fail off-chain and makes
/// nLockTime a consensus no-op on-chain (W7).
///
/// A placeholder: no preimage is read, so a passing native test says nothing about
/// the real transaction's value (docs/testing-guide.md).
pub fn extract_sequence(_p: &[u8]) -> Int {
    MOCK_SEQUENCE.with(|c| c.get())
}

/// Sets what [`extract_sequence`] returns in test mode on this thread and
/// returns the previous value. 0xffffffff is a final input, for which nLockTime
/// is not enforced.
pub fn set_mock_sequence(sequence: Int) -> Int {
    MOCK_SEQUENCE.with(|c| c.replace(sequence))
}

/// Returns the preimage's hashOutputs field in test mode: the 32 bytes
/// ending 8 bytes before the end (end-relative, matching the compiled
/// opcode sequence OP_SIZE 40 OP_SUB OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP).
/// Falls back to 32 zero bytes when the preimage is unset or shorter than
/// 40 bytes.
/// N-246: this used to echo the leading 32 bytes (nVersion + most of
/// hashPrevouts in a real preimage), ported from the TS/Java fix (N-245/N-188).
pub fn extract_output_hash(p: &[u8]) -> ByteString {
    if p.len() >= 40 {
        p[p.len() - 40..p.len() - 8].to_vec()
    } else {
        vec![0u8; 32]
    }
}

/// Returns `hash256([0u8; 72])` in test mode.
/// This is consistent with passing `all_prevouts = [0u8; 72]` in tests,
/// since `extract_outpoint` also returns 36 zero bytes.
pub fn extract_hash_prevouts(_p: &[u8]) -> Sha256 {
    hash256(&vec![0u8; 72])
}

/// Returns 36 zero bytes in test mode.
pub fn extract_outpoint(_p: &[u8]) -> ByteString {
    vec![0u8; 36]
}

/// Empty scriptCode in test mode. Honest merge is pinned by Spend, not native mocks.
pub fn extract_script_code(_p: &[u8]) -> ByteString {
    vec![]
}

/// Returns a mock state script (empty bytes).
pub fn get_state_script<T>(_contract: &T) -> ByteString {
    vec![]
}

// ---------------------------------------------------------------------------
// Intent sub-covenant intrinsics (BSVM Phase 13)
//
// Witness-bridge wrappers that compile down to standard primitives +
// auto-injected method params on-chain. Under `cargo test` the witnesses are
// the ones a test sets on its thread, and the same assertions run (F-0977:
// these used to return an empty value or do nothing). See
// docs/cross-covenant-pattern.md.
// ---------------------------------------------------------------------------

thread_local! {
    static MOCK_PREV_OUTPUT_SCRIPTS: std::cell::RefCell<std::collections::HashMap<i64, ByteString>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
    static MOCK_SERIALISED_OUTPUTS: std::cell::RefCell<ByteString> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Sets the script that [`extract_prev_output_script`] checks and returns for
/// `input_index` on this thread, and returns the previous one. Without it the
/// script is empty.
pub fn set_mock_prev_output_script(input_index: i64, script: ByteString) -> ByteString {
    MOCK_PREV_OUTPUT_SCRIPTS.with(|m| m.borrow_mut().insert(input_index, script)).unwrap_or_default()
}

/// Sets the serialised transaction outputs that [`require_output_p2pkh`] checks
/// on this thread, and returns the previous value. Without it there are none.
pub fn set_mock_serialised_outputs(outputs: ByteString) -> ByteString {
    MOCK_SERIALISED_OUTPUTS.with(|c| c.replace(outputs))
}

fn mock_prev_output_script(input_index: i64) -> ByteString {
    MOCK_PREV_OUTPUT_SCRIPTS.with(|m| m.borrow().get(&input_index).cloned()).unwrap_or_default()
}

/// The script set with [`set_mock_prev_output_script`], asserted to hash
/// (hash256) to `expected_script_hash` as the compiled script does. It is not
/// checked to be the script of any real input; neither does the compiled
/// script. `input_index` MUST be an integer literal in source — the Rúnar
/// typechecker rejects non-literal indices.
pub fn extract_prev_output_script(input_index: i64, expected_script_hash: &[u8]) -> ByteString {
    let witness = mock_prev_output_script(input_index);
    assert!(
        hash256(&witness) == expected_script_hash,
        "extract_prev_output_script: the witness does not hash to the expected value"
    );
    witness
}

/// The 3-arg prefix-hash form of `extract_prev_output_script`: only the first
/// `prefix_len` bytes of the script are hashed. Both `input_index` and
/// `prefix_len` MUST be integer literals in source — the Rúnar typechecker
/// rejects non-literal values. Used for intent-template matching where each
/// successor UTXO has a unique pushdata tail (BSVM Mode 3 permissionless
/// step-in).
pub fn extract_prev_output_script_prefix(
    input_index: i64,
    expected_script_prefix_hash: ByteString,
    prefix_len: i64,
) -> ByteString {
    let witness = mock_prev_output_script(input_index);
    let prefix = usize::try_from(prefix_len).ok().and_then(|n| witness.get(..n));
    assert!(
        prefix.is_some_and(|p| hash256(p) == expected_script_prefix_hash),
        "extract_prev_output_script: the witness prefix does not hash to the expected value"
    );
    witness
}

/// Asserts that the outputs set with [`set_mock_serialised_outputs`] start with
/// a P2PKH output that pays `amount` to `pubkey_hash`. `output_index` MUST be
/// an integer literal in source, and the compiler accepts 0 only. The compiled
/// script also binds the outputs to the preimage's hashOutputs, which needs a
/// preimage and is not modelled here.
pub fn require_output_p2pkh(output_index: i64, pubkey_hash: ByteString, amount: i64) {
    assert!(
        output_index == 0 && pubkey_hash.len() == 20,
        "require_output_p2pkh: the output index must be 0 and the hash 20 bytes"
    );
    let expected = [&num2bin(&amount, 8)[..], b"\x19\x76\xa9\x14", &pubkey_hash, b"\x88\xac"].concat();
    assert!(
        MOCK_SERIALISED_OUTPUTS.with(|c| c.borrow().starts_with(&expected)),
        "require_output_p2pkh: output 0 is not the expected P2PKH output"
    );
}

/// The locktime-as-height shorthand: `extract_locktime(tx_preimage)`, asserted
/// to be below 500000000 (a block height, not a timestamp).
pub fn current_block_height() -> i64 {
    let height = extract_locktime(&[]);
    assert!(height < 500000000, "current_block_height: nLockTime {height} is a timestamp");
    height
}

/// Test-mode stub for the read-only view of the satoshis the call puts in the
/// next state UTXO (F-024 / R14). On-chain the compiler lowers it to the
/// injected `_newAmount` witness, which it has already bound to
/// `>= extract_amount(tx_preimage)`. Returns 10000 off-chain — the mock input
/// amount the other tiers' `extract_amount` stubs return (an honest
/// continuation) — unless a test has set another value with
/// [`set_mock_continuation_amount`].
pub fn continuation_amount() -> i64 {
    MOCK_CONTINUATION_AMOUNT.with(|c| c.get())
}

thread_local! {
    static MOCK_CONTINUATION_AMOUNT: std::cell::Cell<i64> = const { std::cell::Cell::new(10000) };
}

/// Sets what [`continuation_amount`] returns in test mode on this thread and
/// returns the previous value. [`extract_amount`] stays 10000, so a native test
/// of an author rule such as
/// `continuation_amount() == extract_amount(&self.tx_preimage) + bet` sets
/// 10000 + bet for the paying call and anything else for a non-paying one
/// (N-027).
pub fn set_mock_continuation_amount(amount: i64) -> i64 {
    MOCK_CONTINUATION_AMOUNT.with(|c| c.replace(amount))
}

// ---------------------------------------------------------------------------
// asm — the raw-script escape hatch (UnsafeSmartContract only)
// ---------------------------------------------------------------------------

/// Structured argument for the `asm` compiler intrinsic. The Rúnar Rust-DSL
/// frontend intercepts `asm(...)` calls at parse time and lowers them to a
/// `raw_script` ANF node; this struct only exists so native `cargo test`
/// compilation of contract source succeeds.
#[derive(Debug, Clone)]
pub struct AsmArgs {
    /// An even-length hex string of the raw Bitcoin Script opcode bytes to
    /// embed verbatim. The compiler does not re-encode or validate the
    /// semantics of these bytes — only that the string is valid hex with an
    /// even length.
    pub body: String,
    /// The number of stack items the embedded bytes consume on entry.
    pub in_arity: i64,
    /// The number of stack items the embedded bytes leave on exit.
    pub out_arity: i64,
}

/// Embeds a raw Bitcoin Script byte sequence in a contract method. Only
/// callable from inside a contract marked `#[runar::unsafe_contract]` — the
/// Rúnar compiler enforces this. The Rust-DSL surface spelling is the
/// positional form `asm(body, in_arity, out_arity)`; the compiler normalises
/// every frontend to the same `raw_script` ANF node.
///
/// This runtime stub panics: `asm` is a compile-time intrinsic and cannot be
/// executed off-chain.
pub fn asm(_body: &str, _in_arity: i64, _out_arity: i64) {
    panic!("asm() cannot be called at runtime — compile this contract with the Rúnar compiler");
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

/// Returns a substring of a byte string starting at `start` with the given `length`.
pub fn substr(data: &[u8], start: i64, length: i64) -> ByteString {
    let s = start as usize;
    let l = length as usize;
    data[s..s + l].to_vec()
}

/// The length of a byte string in bytes — `OP_SIZE`.
///
/// `OP_SIZE` pushes the size of the top element and cannot fail, so neither can
/// this.
pub fn len(data: &[u8]) -> Int {
    data.len() as Int
}

/// The bytes of `data` from `index` onwards — the RIGHT half of the cut.
///
/// `split` is SINGLE-VALUED. `spec/grammar.md` declares
/// `split(data: ByteString, index: bigint): ByteString` and every tier emits
/// `OP_SPLIT OP_NIP`, dropping the left half at the split site; `left(data,
/// index)` is the other side of the same cut. A Rust mock returning a tuple or
/// a pair would reintroduce a defect that was closed in `runar-lang` and
/// `runar-java`, and no `.runar.rs` surface could name the pair anyway —
/// Rúnar has no tuple type and no surface parser accepts destructuring.
///
/// `OP_SPLIT` FAILS when the position is negative or past the end of the
/// element; it does not clamp. So this panics there rather than returning a
/// value the emitted script can never produce. `index == len(data)` is legal
/// and yields the empty byte string.
pub fn split(data: &[u8], index: Int) -> ByteString {
    let n = split_position(data, index, "split");
    data[n..].to_vec()
}

/// The first `length` bytes of `data` — `OP_SPLIT OP_DROP`.
///
/// Fails on the same positions `OP_SPLIT` fails on; see [`split`].
pub fn left(data: &[u8], length: Int) -> ByteString {
    let n = split_position(data, length, "left");
    data[..n].to_vec()
}

/// The last `length` bytes of `data` — `<size> <length> OP_SUB OP_SPLIT OP_NIP`.
///
/// The emitted cut is at `size - length`, so the same bounds apply: a `length`
/// that is negative or larger than the element makes `OP_SPLIT` fail.
pub fn right(data: &[u8], length: Int) -> ByteString {
    let n = split_position(data, length, "right");
    data[data.len() - n..].to_vec()
}

/// The cut position shared by `split`, `left` and `right`, with the bound
/// `OP_SPLIT` itself enforces.
fn split_position(data: &[u8], index: Int, who: &str) -> usize {
    assert!(
        index >= 0 && (index as u128) <= data.len() as u128,
        "runar: {who} position {index} is outside a {}-byte value — OP_SPLIT fails on a \
         position below zero or past the end of the element, it does not clamp",
        data.len()
    );
    index as usize
}

/// The maximum number of bytes `reverseBytes` can reverse.
///
/// Every tier lowers `reverseBytes` to a bounded unrolled loop of exactly this
/// many peel-one-byte iterations (`compilers/rust/src/codegen/stack.rs`
/// `lower_reverse_bytes` and its six peers), then drops whatever is left. So
/// past 520 bytes the SCRIPT returns the reverse of the first 520 bytes and
/// silently discards the rest; it is the classic Bitcoin element-size bound.
pub const REVERSE_BYTES_MAX: usize = 520;

/// `data` with its bytes in the opposite order — `reverseBytes`.
///
/// Panics past [`REVERSE_BYTES_MAX`]. The emitted loop is unrolled a fixed 520
/// times and drops the unconsumed remainder, so for a longer value the script
/// produces the reverse of the first 520 bytes — reversing the whole thing here
/// would hand the caller a value on-chain execution cannot produce, which is
/// the failure mode `num2bin` had.
pub fn reverse_bytes(data: &[u8]) -> ByteString {
    assert!(
        data.len() <= REVERSE_BYTES_MAX,
        "runar: reverseBytes cannot reverse {} bytes — every tier unrolls exactly {} \
         peel-one-byte iterations and drops the remainder, so the script would return the \
         reverse of only the first {} bytes",
        data.len(),
        REVERSE_BYTES_MAX,
        REVERSE_BYTES_MAX
    );
    let mut out = data.to_vec();
    out.reverse();
    out
}

/// A `ByteString` from its hex spelling — `toByteString`.
///
/// `spec/grammar.md` makes `toByteString '(' StringLiteral ')'` the
/// ByteStringLiteral production: the hex is the VALUE, and at script level the
/// builtin is the identity on bytes already pushed. This mock is therefore the
/// hex decoder, and it is strict for the same reason the grammar is — an odd
/// number of digits or a non-hex character has no byte string to denote.
pub fn to_byte_string(hex: &str) -> ByteString {
    assert!(
        hex.len() % 2 == 0,
        "runar: toByteString('{hex}') has an odd number of hex digits — a ByteString \
         literal denotes whole bytes"
    );
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_digit(pair[0], hex);
        let lo = hex_digit(pair[1], hex);
        out.push(hi << 4 | lo);
    }
    out
}

fn hex_digit(c: u8, whole: &str) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!(
            "runar: toByteString('{whole}') contains '{}', which is not a hex digit",
            c as char
        ),
    }
}

/// Fixed-width little-endian sign-magnitude encoding — `int2str`.
///
/// `int2str` and `num2bin` are the SAME builtin: every frontend maps both
/// spellings to `int2str`/`num2bin` and every tier emits `OP_NUM2BIN` for them
/// (`compilers/rust/src/codegen/stack.rs` `builtin_opcodes`). Despite the name
/// there is no radix and no decimal string; `byte_len` is a WIDTH in bytes.
/// It delegates to [`num2bin`] so the two spellings cannot drift apart, and
/// inherits its refusal when the width is too small for the value.
pub fn int2str(value: Int, byte_len: Int) -> ByteString {
    assert!(
        byte_len >= 0,
        "runar: int2str width {byte_len} is negative — OP_NUM2BIN fails on a negative size"
    );
    num2bin(&value, byte_len as usize)
}

/// The `int_2_str` spelling of [`int2str`].
///
/// `compilers/rust/src/frontend/parser_rustmacro.rs` maps `int_2_str` and
/// `int2str` to the one `int2str` builtin, so a contract may spell it either
/// way and both must answer identically. Two spellings, one emitter, and
/// nothing but `tests/mock_script_agreement.rs` compares them.
pub fn int_2_str(value: Int, byte_len: Int) -> ByteString {
    int2str(value, byte_len)
}

/// Converts an integer to a byte string of the specified length
/// using Bitcoin Script's little-endian signed magnitude encoding.
/// Accepts a reference to match Rúnar contract calling convention.
///
/// `length` must be wide enough for the value INCLUDING its sign bit, or this
/// panics, exactly as `OP_NUM2BIN` fails. It used to fill `length` bytes
/// low-first and drop the rest, which is not what the opcode does: OP_NUM2BIN
/// has no wrap-around, it FAILS when the number does not fit the size. The
/// truncated bytes were a value the emitted script could never produce and
/// nothing told the caller — `num2bin(1000, 1)` returned `e8`.
///
/// The sign occupies a bit, so 255 needs two bytes and 127 needs one. In
/// particular `i64::MIN` needs NINE bytes, not eight: in eight the sign bit and
/// the top magnitude bit are the same bit, so clearing the sign to read the
/// magnitude leaves zero and the push decodes as 0 rather than as -2^63.
///
/// See [`num2bin_big`] for values past `i64`.
///
/// `v` is taken by value or by reference (`num2bin(0, 1)` and `num2bin(&x, 1)`
/// both compile), so a `.runar.rs` contract can spell the call either way and
/// still be valid native Rust (F-057).
pub fn num2bin(v: impl std::borrow::Borrow<Bigint>, length: usize) -> ByteString {
    num2bin_big(&BigintBig::from(*v.borrow()), length)
}

/// The arbitrary-precision form of [`num2bin`].
///
/// The `.runar.rs` parsers lower `num2bin_big` to the same `num2bin` builtin as
/// `num2bin`, so reaching for it costs no script bytes.
pub fn num2bin_big(v: &BigintBig, length: usize) -> ByteString {
    let mut buf = vec![0u8; length];
    if v.sign() == num_bigint::Sign::NoSign {
        return buf;
    }
    let (_, mag) = v.clone().into_parts();
    let be = mag.to_bytes_be();
    // Minimal sign-magnitude width: the magnitude bytes, plus one more when the
    // top magnitude byte already uses the bit the sign needs.
    let need = be.len() + usize::from(be[0] & 0x80 != 0);
    assert!(
        need <= length,
        "runar: num2bin cannot encode {v} in {length} byte(s) — it needs {need}; \
         OP_NUM2BIN fails on a size too small for the number, it does not wrap"
    );
    for (i, b) in be.iter().enumerate() {
        buf[be.len() - 1 - i] = *b;
    }
    if v.sign() == num_bigint::Sign::Minus {
        buf[length - 1] |= 0x80;
    }
    buf
}

/// Converts a byte string (Bitcoin Script LE signed-magnitude) back to an integer.
/// Inverse of `num2bin`.
///
/// A decoded value outside `i64` PANICS. It used to shift the decoded bytes
/// into a `u64` and cast, so a push wider than eight bytes silently lost
/// everything above bit 63: `bin2num` of 123456789012345678901234567890 in
/// sixteen bytes returned -4362896299872285998 while `OP_BIN2NUM` left the
/// whole value on the stack. The caller got a number, it was the wrong number,
/// and the doc comment said only "Inverse of num2bin".
///
/// The boundary is the VALUE, not the push width: Script numbers are not
/// required to be minimally encoded, a sixteen-byte push of 1000 is 1000, and
/// the emitted opcodes accept it — so this decodes it and returns 1000.
///
/// Use [`bin2num_big`] for the wide answer.
///
/// `data` is anything byte-like, owned or borrowed, so `bin2num(cat(a, b))`
/// compiles as native Rust as well as Rúnar (F-057).
pub fn bin2num(data: impl AsRef<[u8]>) -> Bigint {
    let r = bin2num_big(data.as_ref());
    i64::try_from(&r).unwrap_or_else(|_| {
        panic!(
            "runar: bin2num decoded {r}, which does not fit i64 — OP_BIN2NUM has no such \
             limit; use bin2num_big, which the .runar.rs parsers lower to the same bin2num \
             builtin"
        )
    })
}

/// The arbitrary-precision form of [`bin2num`].
///
/// The `.runar.rs` parsers lower `bin2num_big` to the same `bin2num` builtin as
/// `bin2num`, so reaching for it costs no script bytes.
pub fn bin2num_big(data: &[u8]) -> BigintBig {
    if data.is_empty() {
        return BigintBig::from(0);
    }
    let last = data[data.len() - 1];
    let negative = (last & 0x80) != 0;
    let mut le = data.to_vec();
    let n = le.len() - 1;
    le[n] = last & 0x7f;
    le.reverse();
    let magnitude = BigintBig::from_bytes_be(num_bigint::Sign::Plus, &le);
    if negative {
        -magnitude
    } else {
        magnitude
    }
}

/// The MINIMAL script-number encoding of `v`: little-endian, sign in the top
/// bit, no padding, and empty for 0. Compiles to
/// `OP_BIN2NUM OP_SIZE OP_NUM2BIN`, so the result is minimal even for an
/// unlocking argument the spender padded. Use [`num2bin`] for a fixed width.
pub fn pack(v: impl std::borrow::Borrow<Bigint>) -> ByteString {
    let v = *v.borrow();
    if v == 0 {
        return Vec::new();
    }
    // Magnitude bits plus the sign bit, rounded up to whole bytes.
    let bits = 64 - v.unsigned_abs().leading_zeros() as usize;
    num2bin(v, bits / 8 + 1)
}

/// Decodes a script number of any width: the inverse of [`pack`] and the same
/// operation as [`bin2num`], including its panic on a value outside `i64`.
pub fn unpack(data: impl AsRef<[u8]>) -> Bigint {
    bin2num(data)
}

/// Concatenates two byte strings.
///
/// Either side may be owned or borrowed, so `cat(substr(x, 0, 1), pad)` compiles
/// as native Rust as well as Rúnar (F-057).
pub fn cat(a: impl AsRef<[u8]>, b: impl AsRef<[u8]>) -> ByteString {
    let mut result = a.as_ref().to_vec();
    result.extend_from_slice(b.as_ref());
    result
}

// ---------------------------------------------------------------------------
// Math functions
// ---------------------------------------------------------------------------

/// Safe division — panics if b is zero.
pub fn safediv(a: Int, b: Int) -> Int {
    assert!(b != 0, "safediv: division by zero");
    a / b
}

/// Safe modulo — panics if b is zero.
pub fn safemod(a: Int, b: Int) -> Int {
    assert!(b != 0, "safemod: modulo by zero");
    // `i64::MIN % -1` panics in Rust; the script's remainder is 0 (F-0199).
    a.wrapping_rem(b)
}

/// Clamp value to [lo, hi]. The compiled script is `<value> <lo> OP_MAX <hi>
/// OP_MIN`, i.e. min(max(value, lo), hi), so with lo > hi, hi wins (N-030).
pub fn clamp(value: Int, lo: Int, hi: Int) -> Int {
    value.max(lo).min(hi)
}

/// Sign of a number: -1, 0, or 1.
pub fn sign(n: Int) -> Int {
    if n > 0 { 1 } else if n < 0 { -1 } else { 0 }
}

/// Exponentiation for non-negative exponents. Panics on i64 overflow.
pub fn pow(base: Int, exp: Int) -> Int {
    assert!(exp >= 0, "pow: negative exponent");
    // The compiled script guards `OP_DUP 0 33 OP_WITHIN OP_VERIFY` and ABORTS
    // for any exponent above 32, even where the power is trivial (F-134).
    assert!(exp <= 32, "pow: exponent outside the supported domain (exp > 32)");
    let mut result: Int = 1;
    for _ in 0..exp {
        result = result.checked_mul(base).unwrap_or_else(|| {
            panic!("runar: i64 overflow in {} * {} — Bitcoin Script supports arbitrary precision but Rust tests use i64", result, base)
        });
    }
    result
}

/// (a * b) / c — panics on i64 overflow in a*b.
pub fn mul_div(a: Int, b: Int, c: Int) -> Int {
    assert!(c != 0, "mulDiv: division by zero");
    let product = a.checked_mul(b).unwrap_or_else(|| {
        panic!("runar: i64 overflow in {} * {} — Bitcoin Script supports arbitrary precision but Rust tests use i64", a, b)
    });
    product / c
}

/// (amount * bps) / 10000 — basis point percentage. Panics on i64 overflow.
pub fn percent_of(amount: Int, bps: Int) -> Int {
    let product = amount.checked_mul(bps).unwrap_or_else(|| {
        panic!("runar: i64 overflow in {} * {} — Bitcoin Script supports arbitrary precision but Rust tests use i64", amount, bps)
    });
    product / 10000
}

/// Integer square root via Newton's method. The Newton sum is taken in i128,
/// so every i64 input has its exact floor root (sqrt(i64::MAX) is 3037000499
/// on-chain; the i64 sum overflowed there, N-030).
pub fn sqrt(n: Int) -> Int {
    assert!(n >= 0, "sqrt: negative input");
    if n == 0 { return 0; }
    let mut guess = n;
    for _ in 0..256 {
        let next = ((guess as i128 + (n / guess) as i128) / 2) as Int;
        if next >= guess { break; }
        guess = next;
    }
    guess
}

/// Greatest common divisor via Euclidean algorithm.
/// Panics if either argument is i64::MIN (|MIN| overflows i64).
pub fn gcd(mut a: Int, mut b: Int) -> Int {
    a = a.checked_abs().unwrap_or_else(|| {
        panic!("runar: i64 overflow in gcd — |i64::MIN| not representable; Bitcoin Script supports arbitrary precision but Rust tests use i64")
    });
    b = b.checked_abs().unwrap_or_else(|| {
        panic!("runar: i64 overflow in gcd — |i64::MIN| not representable; Bitcoin Script supports arbitrary precision but Rust tests use i64")
    });
    while b != 0 { let t = b; b = a % b; a = t; }
    a
}

/// Division returning quotient.
pub fn divmod(a: Int, b: Int) -> Int {
    assert!(b != 0, "divmod: division by zero");
    a / b
}

/// Exact floor(log2(n)); the compiled script aborts for n <= 0 (N-103).
pub fn log2(n: Int) -> Int {
    assert!(n > 0, "log2: non-positive input");
    let mut bits: Int = 0;
    let mut val = n;
    while val > 1 { val >>= 1; bits += 1; }
    bits
}

/// Boolean cast — returns true if n is non-zero.
pub fn bool_cast(n: Int) -> bool {
    n != 0
}

/// Boolean cast — returns true if n is non-zero. Alias of `bool_cast` so that
/// Rúnar contracts calling the `bool` builtin compile as native Rust. The name
/// `bool` lives in the value namespace and does not collide with the primitive
/// `bool` type in the type namespace.
pub fn bool(n: Int) -> bool {
    bool_cast(n)
}

/// Absolute value.
/// Panics if n is i64::MIN (|i64::MIN| is 2^63, which overflows i64),
/// consistently in debug and release — matches `gcd`'s overflow handling.
pub fn abs(n: Int) -> Int {
    n.checked_abs().unwrap_or_else(|| {
        panic!("runar: i64 overflow in abs — |i64::MIN| not representable; Bitcoin Script supports arbitrary precision but Rust tests use i64")
    })
}

/// Smaller of two values.
pub fn min(a: Int, b: Int) -> Int {
    if a < b { a } else { b }
}

/// Larger of two values.
pub fn max(a: Int, b: Int) -> Int {
    if a > b { a } else { b }
}

/// Half-open range check: `lo <= value && value < hi` (min inclusive, max
/// exclusive), matching Bitcoin Script's OP_WITHIN.
pub fn within(value: Int, lo: Int, hi: Int) -> bool {
    value >= lo && value < hi
}

// ---------------------------------------------------------------------------
// Baby Bear field arithmetic (p = 2^31 - 2^27 + 1 = 2013265921)
// ---------------------------------------------------------------------------

const BB_P: i64 = 2013265921;

/// Baby Bear field addition: (a + b) mod p.
pub fn bb_field_add(a: i64, b: i64) -> i64 {
    (a + b) % BB_P
}

/// Baby Bear field subtraction: (a - b + p) mod p.
pub fn bb_field_sub(a: i64, b: i64) -> i64 {
    ((a - b) % BB_P + BB_P) % BB_P
}

/// Baby Bear field multiplication: (a * b) mod p.
pub fn bb_field_mul(a: i64, b: i64) -> i64 {
    (a * b) % BB_P
}

/// Baby Bear field inverse via Fermat's little theorem: a^(p-2) mod p.
pub fn bb_field_inv(a: i64) -> i64 {
    let mut result: i64 = 1;
    let mut base = ((a % BB_P) + BB_P) % BB_P;
    let mut exp = BB_P - 2;
    while exp > 0 {
        if exp & 1 == 1 {
            result = (result * base) % BB_P;
        }
        base = (base * base) % BB_P;
        exp >>= 1;
    }
    result
}

// ---------------------------------------------------------------------------
// Baby Bear quartic extension field (x^4 - W, W = 11)
// ---------------------------------------------------------------------------
//
// Mirrors packages/runar-go/runar.go BbExt4Mul{0..3}/BbExt4Inv{0..3} and
// the compiler codegen used by the `babybear-ext4` conformance fixture.

const BB_EXT4_W: i64 = 11;

pub fn bb_ext4_mul0(
    a0: i64, a1: i64, a2: i64, a3: i64,
    b0: i64, b1: i64, b2: i64, b3: i64,
) -> i64 {
    let r = bb_field_mul(a0, b0);
    let t = bb_field_add(bb_field_mul(a1, b3),
        bb_field_add(bb_field_mul(a2, b2), bb_field_mul(a3, b1)));
    bb_field_add(r, bb_field_mul(BB_EXT4_W, t))
}

pub fn bb_ext4_mul1(
    a0: i64, a1: i64, a2: i64, a3: i64,
    b0: i64, b1: i64, b2: i64, b3: i64,
) -> i64 {
    let r = bb_field_add(bb_field_mul(a0, b1), bb_field_mul(a1, b0));
    let t = bb_field_add(bb_field_mul(a2, b3), bb_field_mul(a3, b2));
    bb_field_add(r, bb_field_mul(BB_EXT4_W, t))
}

pub fn bb_ext4_mul2(
    a0: i64, a1: i64, a2: i64, a3: i64,
    b0: i64, b1: i64, b2: i64, b3: i64,
) -> i64 {
    let r = bb_field_add(bb_field_mul(a0, b2),
        bb_field_add(bb_field_mul(a1, b1), bb_field_mul(a2, b0)));
    bb_field_add(r, bb_field_mul(BB_EXT4_W, bb_field_mul(a3, b3)))
}

pub fn bb_ext4_mul3(
    a0: i64, a1: i64, a2: i64, a3: i64,
    b0: i64, b1: i64, b2: i64, b3: i64,
) -> i64 {
    bb_field_add(
        bb_field_mul(a0, b3),
        bb_field_add(
            bb_field_mul(a1, b2),
            bb_field_add(bb_field_mul(a2, b1), bb_field_mul(a3, b0)),
        ),
    )
}

fn bb_ext4_inv_all(a0: i64, a1: i64, a2: i64, a3: i64) -> (i64, i64, i64, i64) {
    let (c0, c1, c2, c3) = (a0, bb_field_sub(0, a1), a2, bb_field_sub(0, a3));
    let p0 = bb_ext4_mul0(a0, a1, a2, a3, c0, c1, c2, c3);
    let p2 = bb_ext4_mul2(a0, a1, a2, a3, c0, c1, c2, c3);
    let norm_sq = bb_field_sub(bb_field_mul(p0, p0),
        bb_field_mul(BB_EXT4_W, bb_field_mul(p2, p2)));
    let norm_inv = bb_field_inv(norm_sq);
    let inv0 = bb_field_mul(p0, norm_inv);
    let inv2 = bb_field_sub(0, bb_field_mul(p2, norm_inv));
    (
        bb_field_add(bb_field_mul(c0, inv0), bb_field_mul(BB_EXT4_W, bb_field_mul(c2, inv2))),
        bb_field_add(bb_field_mul(c1, inv0), bb_field_mul(BB_EXT4_W, bb_field_mul(c3, inv2))),
        bb_field_add(bb_field_mul(c0, inv2), bb_field_mul(c2, inv0)),
        bb_field_add(bb_field_mul(c1, inv2), bb_field_mul(c3, inv0)),
    )
}

pub fn bb_ext4_inv0(a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    bb_ext4_inv_all(a0, a1, a2, a3).0
}
pub fn bb_ext4_inv1(a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    bb_ext4_inv_all(a0, a1, a2, a3).1
}
pub fn bb_ext4_inv2(a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    bb_ext4_inv_all(a0, a1, a2, a3).2
}
pub fn bb_ext4_inv3(a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    bb_ext4_inv_all(a0, a1, a2, a3).3
}

// ---------------------------------------------------------------------------
// Merkle proof verification
// ---------------------------------------------------------------------------

/// Compute a Merkle root using SHA-256 as the hash function.
///
/// `leaf` is a 32-byte hash, `proof` is `depth * 32` concatenated sibling
/// hashes, `index` determines left/right at each level.
/// Panics where the compiler or the compiled script refuses: a depth outside
/// 1..64, an index outside `[0, 2^depth)`, or a proof that is not `depth * 32`
/// bytes (F-0896). The script does not check the leaf length, so neither does this.
pub fn merkle_root_sha256(leaf: &[u8], proof: &[u8], index: i64, depth: i64) -> ByteString {
    merkle_root_impl("merkleRootSha256", leaf, proof, index, depth, sha256)
}

/// Compute a Merkle root using Hash256 (double SHA-256) as the hash function.
pub fn merkle_root_hash256(leaf: &[u8], proof: &[u8], index: i64, depth: i64) -> ByteString {
    merkle_root_impl("merkleRootHash256", leaf, proof, index, depth, hash256)
}

fn merkle_root_impl(
    name: &str,
    leaf: &[u8],
    proof: &[u8],
    index: i64,
    depth: i64,
    hash_fn: fn(&[u8]) -> ByteString,
) -> ByteString {
    assert!((1..=64).contains(&depth), "{name}: depth must be between 1 and 64, got {depth}");
    // A non-negative i64 is always below 2^63, so depth 63 and 64 need no upper check.
    assert!(
        index >= 0 && (depth >= 63 || index >> depth == 0),
        "{name}: index {index} is outside [0, 2^{depth})"
    );
    assert!(
        proof.len() == depth as usize * 32,
        "{name}: proof is {} bytes, expected exactly {} (32 * depth)",
        proof.len(),
        depth * 32
    );
    let mut current = leaf.to_vec();
    for i in 0..depth {
        let start = (i as usize) * 32;
        let sibling = &proof[start..start + 32];
        let bit = (index >> i) & 1;
        let preimage = if bit == 1 {
            let mut p = sibling.to_vec();
            p.extend_from_slice(&current);
            p
        } else {
            let mut p = current.clone();
            p.extend_from_slice(sibling);
            p
        };
        current = hash_fn(&preimage);
    }
    current
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/// Returns a dummy signature for testing.
pub fn mock_sig() -> Sig {
    vec![0u8; 72]
}

/// Returns a dummy compressed public key for testing.
pub fn mock_pub_key() -> PubKey {
    let mut pk = vec![0u8; 33];
    pk[0] = 0x02;
    pk
}

/// Returns a dummy sighash preimage for testing.
pub fn mock_preimage() -> SigHashPreimage {
    vec![0u8; 181]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_sig_real_ecdsa() {
        let sig = ALICE.sign_test_message();
        assert!(check_sig(&sig, ALICE.pub_key));
    }

    #[test]
    fn test_check_sig_rejects_wrong_key() {
        let sig = ALICE.sign_test_message();
        assert!(!check_sig(&sig, BOB.pub_key));
    }

    #[test]
    fn test_check_multi_sig_real() {
        let alice_sig = ALICE.sign_test_message();
        let bob_sig = BOB.sign_test_message();
        assert!(check_multi_sig(
            &[alice_sig.as_slice(), bob_sig.as_slice()],
            &[ALICE.pub_key, BOB.pub_key],
        ));
    }

    #[test]
    fn test_check_multi_sig_rejects_wrong_order() {
        let alice_sig = ALICE.sign_test_message();
        let bob_sig = BOB.sign_test_message();
        // Wrong order: alice sig checked against bob key
        assert!(!check_multi_sig(
            &[alice_sig.as_slice(), bob_sig.as_slice()],
            &[BOB.pub_key, ALICE.pub_key],
        ));
    }

    // F-0720: OP_CHECKMULTISIG takes m signatures matched IN ORDER against a
    // subsequence of n keys (m <= n). The 2-of-3 shapes below failed before
    // the fix because the mock demanded equal counts.
    #[test]
    fn test_check_multi_sig_2_of_3_skips_unused_key() {
        let alice_sig = ALICE.sign_test_message();
        let charlie_sig = CHARLIE.sign_test_message();
        assert!(check_multi_sig(
            &[alice_sig.as_slice(), charlie_sig.as_slice()],
            &[ALICE.pub_key, BOB.pub_key, CHARLIE.pub_key],
        ));
    }

    #[test]
    fn test_check_multi_sig_2_of_3_every_in_order_pair_accepted() {
        let a = ALICE.sign_test_message();
        let b = BOB.sign_test_message();
        let c = CHARLIE.sign_test_message();
        let keys = [ALICE.pub_key, BOB.pub_key, CHARLIE.pub_key];
        assert!(check_multi_sig(&[a.as_slice(), b.as_slice()], &keys));
        assert!(check_multi_sig(&[a.as_slice(), c.as_slice()], &keys));
        assert!(check_multi_sig(&[b.as_slice(), c.as_slice()], &keys));
    }

    #[test]
    fn test_check_multi_sig_m_less_than_n_rejects_wrong_order() {
        let alice_sig = ALICE.sign_test_message();
        let charlie_sig = CHARLIE.sign_test_message();
        // Keys are consumed in order, so a later key cannot be revisited.
        assert!(!check_multi_sig(
            &[charlie_sig.as_slice(), alice_sig.as_slice()],
            &[ALICE.pub_key, BOB.pub_key, CHARLIE.pub_key],
        ));
    }

    #[test]
    fn test_check_multi_sig_rejects_more_sigs_than_keys() {
        let a = ALICE.sign_test_message();
        let b = BOB.sign_test_message();
        assert!(!check_multi_sig(
            &[a.as_slice(), b.as_slice(), a.as_slice()],
            &[ALICE.pub_key, BOB.pub_key],
        ));
    }

    #[test]
    fn test_check_multi_sig_rejects_sig_matching_no_remaining_key() {
        let a = ALICE.sign_test_message();
        let b = BOB.sign_test_message();
        // BOB's signature has no matching key among the keys given.
        assert!(!check_multi_sig(
            &[a.as_slice(), b.as_slice()],
            &[ALICE.pub_key, CHARLIE.pub_key],
        ));
    }

    #[test]
    fn test_check_preimage_always_true() {
        assert!(check_preimage(&mock_preimage()));
    }

    // N-246: extract_output_hash must return the preimage's actual
    // hashOutputs field, not the leading 32 bytes (which cover nVersion +
    // most of hashPrevouts in a real BIP-143 preimage). Mirrors the landed
    // TS fix (N-245, packages/runar-lang/src/runtime/preimage.ts) and the
    // Java fix (N-188, Preimage.extractOutputHash).
    //
    // build_preimage_hex_n246 lays out a syntactically valid BIP-143
    // preimage with a zero-length scriptCode, so every field lands at its
    // fixed offset:
    //   version(4) hashPrevouts(32) hashSequence(32) outpoint(36)
    //   scriptCodeLen(1=0x00) amount(8) sequence(4) hashOutputs(32)
    //   locktime(4) sighashType(4)
    fn build_preimage_hex_n246(hash_prevouts_byte: &str, hash_outputs_byte: &str) -> String {
        let version = "01000000";
        let hash_prevouts = hash_prevouts_byte.repeat(32);
        let hash_sequence = "00".repeat(32);
        let outpoint = "00".repeat(36);
        let script_code_len = "00";
        let amount = "1027000000000000"; // 10000 satoshis, LE int64
        let sequence = "feffffff";
        let hash_outputs = hash_outputs_byte.repeat(32);
        let locktime = "00000000";
        let sighash_type = "41000000";
        format!(
            "{version}{hash_prevouts}{hash_sequence}{outpoint}{script_code_len}{amount}{sequence}{hash_outputs}{locktime}{sighash_type}"
        )
    }

    fn decode_hex_n246(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    // Proves extract_output_hash reads the end-relative hashOutputs window
    // (bytes[len-40..len-8]), matching the compiled opcode sequence
    // (OP_SIZE 40 OP_SUB OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP), instead of
    // echoing bytes[0..32] (nVersion + most of hashPrevouts). Does not
    // prove anything about on-chain behaviour, which this mock never
    // touches.
    #[test]
    fn test_extract_output_hash_returns_hash_outputs_n246() {
        let preimage = decode_hex_n246(&build_preimage_hex_n246("aa", "bb"));
        let result = extract_output_hash(&preimage);
        assert_eq!(result, vec![0xbbu8; 32], "want hashOutputs");
        assert_ne!(
            result,
            vec![0xaau8; 32],
            "must not echo the leading bytes (version + hashPrevouts)"
        );
    }

    #[test]
    fn test_hash160_produces_20_bytes() {
        assert_eq!(hash160(b"hello").len(), 20);
    }

    #[test]
    fn test_hash160_deterministic() {
        assert_eq!(hash160(b"test data"), hash160(b"test data"));
    }

    #[test]
    fn test_hash256_produces_32_bytes() {
        assert_eq!(hash256(b"hello").len(), 32);
    }

    #[test]
    fn test_hash256_deterministic() {
        assert_eq!(hash256(b"test data"), hash256(b"test data"));
    }

    #[test]
    fn test_sha256_produces_32_bytes() {
        assert_eq!(sha256(b"hello").len(), 32);
    }

    #[test]
    fn test_ripemd160_produces_20_bytes() {
        assert_eq!(ripemd160(b"hello").len(), 20);
    }

    #[test]
    fn test_num2bin_zero() {
        assert_eq!(num2bin(&0, 4), vec![0, 0, 0, 0]);
    }

    #[test]
    fn test_num2bin_positive() {
        assert_eq!(num2bin(&42, 4)[0], 42);
    }

    #[test]
    fn test_num2bin_negative() {
        let result = num2bin(&-42, 4);
        assert_eq!(result[0], 42);
        assert!(result[3] & 0x80 != 0);
    }

    #[test]
    fn test_mock_sig_length() {
        assert_eq!(mock_sig().len(), 72);
    }

    #[test]
    fn test_mock_pub_key_length() {
        let pk = mock_pub_key();
        assert_eq!(pk.len(), 33);
        assert_eq!(pk[0], 0x02);
    }

    // -----------------------------------------------------------------------
    // Overflow boundary tests — i64 limitation detection
    // -----------------------------------------------------------------------

    #[test]
    fn test_pow_small_values() {
        assert_eq!(pow(2, 10), 1024);
        assert_eq!(pow(3, 0), 1);
    }

    #[test]
    #[should_panic(expected = "i64 overflow")]
    fn test_pow_overflow() {
        pow(i64::MAX, 2);
    }

    #[test]
    fn test_mul_div_small_values() {
        assert_eq!(mul_div(100, 3, 2), 150);
    }

    #[test]
    #[should_panic(expected = "i64 overflow")]
    fn test_mul_div_overflow() {
        mul_div(i64::MAX, 2, 1);
    }

    #[test]
    fn test_percent_of_small_values() {
        assert_eq!(percent_of(10000, 2500), 2500);
    }

    #[test]
    #[should_panic(expected = "i64 overflow")]
    fn test_percent_of_overflow() {
        percent_of(i64::MAX, 5000);
    }

    #[test]
    fn test_gcd_small_values() {
        assert_eq!(gcd(12, 8), 4);
    }

    #[test]
    #[should_panic(expected = "i64 overflow")]
    fn test_gcd_min_panics() {
        gcd(i64::MIN, 1);
    }

    // N-289: `abs(i64::MIN)` is `|-(-2^63)| = 2^63`, which does not fit i64 —
    // the naive `if n < 0 { -n } else { n }` relied on Rust's unchecked
    // negation, which panics with "attempt to negate with overflow" in a
    // debug build (overflow-checks on) and silently WRAPS to i64::MIN itself
    // (still negative) in a release build (overflow-checks off) — a release
    // binary's `abs()` could return a negative number. This test pins the
    // behaviour to a single, deliberate, debug/release-independent panic
    // (`checked_abs`, matching the `gcd` fix above), not Rust's implicit
    // overflow panic that only `should_panic(expected = "i64 overflow")`
    // would catch in a debug build and silently wrap past in release.
    #[test]
    fn test_abs_small_values() {
        assert_eq!(abs(-7), 7);
        assert_eq!(abs(7), 7);
        assert_eq!(abs(0), 0);
    }

    #[test]
    #[should_panic(expected = "i64 overflow")]
    fn test_abs_min_panics() {
        abs(i64::MIN);
    }

    // -----------------------------------------------------------------------
    // safediv
    // -----------------------------------------------------------------------

    #[test]
    fn test_safediv_positive() {
        // 10 / 3 truncates toward zero in Rust
        assert_eq!(safediv(10, 3), 3);
    }

    #[test]
    fn test_safediv_truncates_toward_zero() {
        // Rust integer division truncates toward zero: -7 / 2 == -3 (not -4)
        assert_eq!(safediv(-7, 2), -3);
    }

    #[test]
    #[should_panic(expected = "safediv: division by zero")]
    fn test_safediv_by_zero_panics() {
        safediv(42, 0);
    }

    // -----------------------------------------------------------------------
    // safemod
    // -----------------------------------------------------------------------

    #[test]
    fn test_safemod_positive() {
        assert_eq!(safemod(10, 3), 1);
    }

    #[test]
    fn test_safemod_negative() {
        // Rust % follows the sign of the dividend: -7 % 2 == -1
        assert_eq!(safemod(-7, 2), -1);
    }

    // -----------------------------------------------------------------------
    // clamp
    // -----------------------------------------------------------------------

    #[test]
    fn test_clamp_within_range() {
        assert_eq!(clamp(5, 0, 10), 5);
    }

    #[test]
    fn test_clamp_below() {
        assert_eq!(clamp(-1, 0, 10), 0);
    }

    #[test]
    fn test_clamp_above() {
        assert_eq!(clamp(15, 0, 10), 10);
    }

    // -----------------------------------------------------------------------
    // sign
    // -----------------------------------------------------------------------

    #[test]
    fn test_sign_positive() {
        assert_eq!(sign(42), 1);
    }

    #[test]
    fn test_sign_negative() {
        assert_eq!(sign(-42), -1);
    }

    #[test]
    fn test_sign_zero() {
        assert_eq!(sign(0), 0);
    }

    // -----------------------------------------------------------------------
    // sqrt
    // -----------------------------------------------------------------------

    #[test]
    fn test_sqrt_perfect_square() {
        assert_eq!(sqrt(9), 3);
    }

    #[test]
    fn test_sqrt_non_perfect() {
        // floor(sqrt(10)) == 3
        assert_eq!(sqrt(10), 3);
    }

    // -----------------------------------------------------------------------
    // log2
    // -----------------------------------------------------------------------

    #[test]
    fn test_log2_power_of_two() {
        assert_eq!(log2(8), 3);
    }

    #[test]
    fn test_log2_non_power() {
        // floor(log2(9)) == 3
        assert_eq!(log2(9), 3);
    }

    // -----------------------------------------------------------------------
    // SHA-256 compress / finalize
    // -----------------------------------------------------------------------

    /// Decode a hex string to bytes.
    fn hex_decode(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "hex string must have even length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Encode bytes as a lowercase hex string.
    fn hex_encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn test_sha256_compress_abc() {
        let state = hex_decode("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19");
        let block = hex_decode(
            "6162638000000000000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000000000000018"
        );
        let result = sha256_compress(&state, &block);
        assert_eq!(
            hex_encode(&result),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_sha256_finalize_abc() {
        let state = hex_decode("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19");
        let result = sha256_finalize(&state, b"abc", 24);
        assert_eq!(
            hex_encode(&result),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_sha256_finalize_empty() {
        let state = hex_decode("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19");
        let result = sha256_finalize(&state, b"", 0);
        assert_eq!(
            hex_encode(&result),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_sha256_finalize_cross_verify() {
        let state = hex_decode("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19");
        for msg in &["", "abc", "hello world"] {
            let finalized = sha256_finalize(&state, msg.as_bytes(), (msg.len() * 8) as i64);
            let hashed = sha256(msg.as_bytes());
            assert_eq!(finalized, hashed, "mismatch for {:?}", msg);
        }
    }

    // F-142: the compiled script accepts `remaining` of 0..=119 bytes (its
    // two-block path pads to 120, `sha256-codegen.ts`), and every other tier
    // matches it. Rust used to refuse 65..=119 and panic out of bounds at 64.
    //
    // Proves: for a non-trivial chained state (one compressed 64-byte block)
    // and every boundary length of the tail, `sha256_finalize` equals standard
    // SHA-256 of `first_block || tail` (the `sha2` crate), and 120 is refused
    // like the script refuses it (OP_NUM2BIN with a negative size).
    // Does not prove: anything about the compiled script itself. The pinned
    // 64- and 100-byte digests were computed with Python's hashlib and
    // confirmed against the TS interpreter's sha256Finalize and the compiled
    // script (ScriptExecutionContract) for the same inputs, but that
    // cross-check is not re-run by this test.
    fn chained_state_and_first_block() -> (Vec<u8>, Vec<u8>) {
        let iv = hex_decode("6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19");
        let first: Vec<u8> = (0u8..64).collect();
        (sha256_compress(&iv, &first), first)
    }

    #[test]
    fn test_sha256_finalize_boundary_lengths_match_standard_sha256() {
        let (state, first) = chained_state_and_first_block();
        for &n in &[0usize, 1, 55, 56, 63, 64, 65, 100, 118, 119] {
            let tail: Vec<u8> = (0..n).map(|i| (0xA0u8).wrapping_add(i as u8)).collect();
            let got = sha256_finalize(&state, &tail, ((64 + n) * 8) as i64);
            let mut whole = first.clone();
            whole.extend_from_slice(&tail);
            assert_eq!(hex_encode(&got), hex_encode(&sha256(&whole)), "remaining len {}", n);
        }
    }

    #[test]
    fn test_sha256_finalize_two_block_pinned_vectors() {
        let (state, _) = chained_state_and_first_block();
        let got64 = sha256_finalize(&state, &[0xAAu8; 64], (128 * 8) as i64);
        assert_eq!(
            hex_encode(&got64),
            "9f6646b1217fe9821f199d32a46d850ce31d4feb3d2e29b1b911f24e8d5a5035"
        );
        let got100 = sha256_finalize(&state, &[0xDDu8; 100], (164 * 8) as i64);
        assert_eq!(
            hex_encode(&got100),
            "a32228afd99c6b52f473666cdb10d2b22b9b4e10ce22cc14ba59a994c84e3029"
        );
    }

    #[test]
    #[should_panic(expected = "sha256_finalize: remaining must be 0-119 bytes")]
    fn test_sha256_finalize_rejects_120_bytes() {
        let (state, _) = chained_state_and_first_block();
        sha256_finalize(&state, &[0u8; 120], (184 * 8) as i64);
    }

    // -- BLAKE3 single-block compression -------------------------------------
    //
    // The expected hex strings below are the official BLAKE3 reference digests
    // (standard little-endian BLAKE3, single block, real message length as
    // block_len — see BUG-101). They are pinned in
    // `conformance/runtime-vectors/hashes.json` and mirrored by every other
    // tier. Any divergence is a cross-compiler regression.

    #[test]
    fn test_blake3_hash_matches_cross_language_reference() {
        let cases: &[(&[u8], &str)] = &[
            (b"", "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
            (b"abc", "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
            (b"hello world", "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24"),
        ];
        for (msg, expected) in cases {
            let got = blake3_hash(msg);
            assert_eq!(
                hex_encode(&got),
                *expected,
                "blake3_hash({:?}) mismatch",
                msg,
            );
        }
    }

    #[test]
    fn test_blake3_compress_not_zero_stub() {
        // Guards against regression back to the all-zero stub.
        let out = blake3_compress(&[0u8; 32], &[0u8; 64]);
        assert_eq!(out.len(), 32);
        assert_ne!(out, vec![0u8; 32], "blake3_compress(0,0) returned zero stub");
    }

    #[test]
    fn test_blake3_hash_equivalent_to_compression_with_iv() {
        // For a full 64-byte message, blake3_hash(msg) == blake3_compress(IV, msg):
        // both use block_len=64 and the IV as chaining value. (For messages
        // shorter than 64 bytes the two now differ — blake3_hash uses the real
        // message length as block_len, blake3_compress the constant 64 — which is
        // the BUG-101 fix that makes blake3_hash match standard BLAKE3.)
        let cv = blake3_iv_bytes();
        let msg: Vec<u8> = (0u8..64).collect();
        let direct = blake3_compress(&cv, &msg);
        let via_hash = blake3_hash(&msg);
        assert_eq!(direct, via_hash, "64-byte block mismatch");

        // Sanity: a short message diverges because block_len differs.
        let short = b"abc";
        let mut padded = vec![0u8; 64];
        padded[..short.len()].copy_from_slice(short);
        assert_ne!(
            blake3_compress(&cv, &padded),
            blake3_hash(short),
            "short message must differ: block_len 64 vs real length"
        );
    }

    // F-128: the compiled blake3Hash script aborts on a message longer than
    // 64 bytes (`64 - len` goes negative and OP_NUM2BIN refuses a negative
    // size), so the mock must fail too instead of hashing the first 64 bytes.
    // Proves: blake3_hash panics for 65/100/128-byte input and is unchanged at
    // exactly 64 bytes. Does not prove the script behaviour itself (pinned by
    // execution in packages/runar-testing blake3.test.ts).
    #[test]
    fn test_blake3_hash_rejects_messages_longer_than_64_bytes() {
        for n in [65usize, 100, 128] {
            let msg = vec![0xcdu8; n];
            let r = std::panic::catch_unwind(|| blake3_hash(&msg));
            assert!(
                r.is_err(),
                "blake3_hash({} bytes) returned a digest; the on-chain script aborts on >64 bytes",
                n
            );
        }
        let msg64 = vec![0xcdu8; 64];
        assert_eq!(blake3_hash(&msg64), blake3_compress(&blake3_iv_bytes(), &msg64));
    }

    // N-161: the compiled blake3Compress script aborts (F-114 operand-size
    // guard) unless cv is exactly 32 bytes and block exactly 64 bytes; the mock
    // used to zero-pad / truncate and return a digest.
    // Proves: blake3_compress panics for 31/33-byte cv and 63/65-byte block.
    // Does not prove the script behaviour itself (pinned by execution in
    // packages/runar-testing f114-compress-operand-size-vm.test.ts).
    #[test]
    fn test_blake3_compress_rejects_wrong_operand_sizes() {
        for (cv_len, blk_len) in [(31usize, 64usize), (33, 64), (32, 63), (32, 65)] {
            let cv = vec![0x11u8; cv_len];
            let blk = vec![0x22u8; blk_len];
            let r = std::panic::catch_unwind(|| blake3_compress(&cv, &blk));
            assert!(
                r.is_err(),
                "blake3_compress(cv={} bytes, block={} bytes) returned a digest; the on-chain script aborts",
                cv_len,
                blk_len
            );
        }
    }

    #[test]
    fn test_blake3_compress_determinism() {
        let cv: Vec<u8> = (0u8..32).collect();
        let block: Vec<u8> = (0u8..64).collect();
        let a = blake3_compress(&cv, &block);
        let b = blake3_compress(&cv, &block);
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }
}
