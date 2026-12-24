//! OP_PUSH_TX helper for checkPreimage contracts.
//!
//! Computes the BIP-143 sighash preimage and OP_PUSH_TX signature for contracts
//! that use checkPreimage() (both stateful and stateless).
//!
//! The OP_PUSH_TX technique uses private key k=1 (public key = generator point G).
//! The on-chain script derives the signature from the preimage, so both must be
//! provided in the unlocking script.

use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Sha256, Digest};
use std::sync::atomic::{AtomicUsize, Ordering};

/// SIGHASH_ALL | SIGHASH_FORKID — the default BSV sighash type.
const SIGHASH_ALL_FORKID: u32 = 0x41;

/// Compute the OP_PUSH_TX DER signature and BIP-143 preimage for a contract input.
///
/// Returns `(sig_hex, preimage_hex)` where `sig_hex` includes the sighash byte.
pub fn compute_op_push_tx(
    tx_hex: &str,
    input_index: usize,
    subscript: &str,
    satoshis: i64,
) -> Result<(String, String), String> {
    compute_op_push_tx_with_code_sep(tx_hex, input_index, subscript, satoshis, -1)
}

/// Like `compute_op_push_tx` but supports OP_CODESEPARATOR.
/// When `code_separator_index` >= 0, the scriptCode in the BIP-143 preimage uses only
/// the portion of subscript after the OP_CODESEPARATOR byte offset.
///
/// Uses the default `ALL|FORKID` (0x41) sighash mode. Callers honouring a
/// `@sighash` directive use [`compute_op_push_tx_with_code_sep_sighash`].
pub fn compute_op_push_tx_with_code_sep(
    tx_hex: &str,
    input_index: usize,
    subscript: &str,
    satoshis: i64,
    code_separator_index: i64,
) -> Result<(String, String), String> {
    compute_op_push_tx_with_code_sep_sighash(
        tx_hex,
        input_index,
        subscript,
        satoshis,
        code_separator_index,
        SIGHASH_ALL_FORKID,
    )
}

/// Like [`compute_op_push_tx_with_code_sep`] but builds the BIP-143 preimage
/// under the given `sig_hash_type` (issue #123). The mode drives which preimage
/// fields are zeroed (hashPrevouts under ANYONECANPAY, hashSequence unless pure
/// ALL, hashOutputs under NONE / restricted to the same-index output under
/// SINGLE) AND the sighash flag byte appended to the DER signature. Must match
/// the method's declared `@sighash` mode or the on-chain OP_PUSH_TX binding
/// fails to verify.
pub fn compute_op_push_tx_with_code_sep_sighash(
    tx_hex: &str,
    input_index: usize,
    subscript: &str,
    satoshis: i64,
    code_separator_index: i64,
    sig_hash_type: u32,
) -> Result<(String, String), String> {
    let preimage = op_push_tx_preimage_bytes(
        tx_hex, input_index, subscript, satoshis, code_separator_index, sig_hash_type,
    )?;

    // Double-SHA256 for the sighash
    let sighash = sha256d(&preimage);

    // Sign with k=1 private key
    let mut key_bytes = [0u8; 32];
    key_bytes[31] = 1;
    let signing_key = SigningKey::from_slice(&key_bytes)
        .map_err(|e| format!("compute_op_push_tx: create k=1 key: {}", e))?;

    let (sig, _) = signing_key
        .sign_prehash(&sighash)
        .map_err(|e| format!("compute_op_push_tx: sign: {}", e))?;
    OP_PUSH_TX_SIGN_COUNT.fetch_add(1, Ordering::Relaxed);

    // Normalize to low-S
    let normalized = sig.normalize_s();

    // DER encode + append sighash byte
    let der = normalized.to_der();
    let mut result = der.as_bytes().to_vec();
    result.push((sig_hash_type & 0xff) as u8);

    let sig_hex = bytes_to_hex(&result);
    let preimage_hex = bytes_to_hex(&preimage);

    Ok((sig_hex, preimage_hex))
}

/// Number of k=1 OP_PUSH_TX ECDSA signatures computed by this process (N-253).
/// A test observability hook: it lets a test assert that a code path which
/// only needs the preimage does not sign.
#[doc(hidden)]
pub static OP_PUSH_TX_SIGN_COUNT: AtomicUsize = AtomicUsize::new(0);

/// N-253: the BIP-143 preimage hex [`compute_op_push_tx_with_code_sep_sighash`]
/// returns, WITHOUT the k=1 ECDSA signature -- same arguments, same validation,
/// same bytes. Post-BUG-100 the OP_PUSH_TX signature is derived on-chain from
/// the preimage and the unlocking script has no slot for one, so the stateful
/// `prepare_call` path uses this instead of signing and discarding a signature.
pub fn compute_op_push_tx_preimage_with_code_sep_sighash(
    tx_hex: &str,
    input_index: usize,
    subscript: &str,
    satoshis: i64,
    code_separator_index: i64,
    sig_hash_type: u32,
) -> Result<String, String> {
    let preimage = op_push_tx_preimage_bytes(
        tx_hex, input_index, subscript, satoshis, code_separator_index, sig_hash_type,
    )?;
    Ok(bytes_to_hex(&preimage))
}

fn op_push_tx_preimage_bytes(
    tx_hex: &str,
    input_index: usize,
    subscript: &str,
    satoshis: i64,
    code_separator_index: i64,
    sig_hash_type: u32,
) -> Result<Vec<u8>, String> {
    // R-178: an out-of-range code_separator_index used to leave the subscript
    // UNTRIMMED and sign it anyway — a wrong scriptCode, with no error, from a
    // fund-moving primitive. Reject it instead: there is no correct signature
    // for a separator offset that is not in the script.
    // N-041: the subscript is the locking script of the UTXO being spent (e.g.
    // a provider's contract UTXO). An empty one can never match the script the
    // node executes, so refuse it.
    if subscript.is_empty() {
        return Err(format!(
            "compute_op_push_tx: refusing to build a preimage for input {} with an empty subscript (scriptCode)",
            input_index
        ));
    }
    // F-0321: a negative amount used to be cast `as u64` below and committed to
    // the preimage as an amount near 2^64.
    if satoshis < 0 {
        return Err(format!("compute_op_push_tx: satoshis {} is negative", satoshis));
    }
    // F-0321: the sighash type must be one byte with the FORKID bit set. A type
    // without FORKID (e.g. 0x01) can never satisfy a BSV node, and a value above
    // 0xff used to be signed with its appended flag byte masked (0x141 -> 0x41).
    if sig_hash_type > 0xff || sig_hash_type & 0x40 == 0 {
        return Err(format!(
            "compute_op_push_tx: sighash type 0x{:x} is not a one-byte FORKID type",
            sig_hash_type
        ));
    }
    // F-0322: -1 is the only "no separator" value. Anything below it used to be
    // treated as "no separator" too, signing the untrimmed subscript.
    if code_separator_index < -1 {
        return Err(format!(
            "compute_op_push_tx: code_separator_index {} is negative (use -1 for no separator)",
            code_separator_index
        ));
    }
    let mut effective_subscript = subscript.to_string();
    if code_separator_index >= 0 {
        // F-0322: compare before any arithmetic. `((idx as usize) + 1) * 2`
        // overflowed for an index near i64::MAX (debug panic, release wrap).
        if code_separator_index as u64 >= (subscript.len() / 2) as u64 {
            return Err(format!(
                "compute_op_push_tx: code_separator_index {} is past the end of the \
                 subscript ({} bytes)",
                code_separator_index,
                subscript.len() / 2
            ));
        }
        let trim_pos = ((code_separator_index as usize) + 1) * 2;
        if trim_pos > subscript.len() {
            return Err(format!(
                "compute_op_push_tx: code_separator_index {} is past the end of the \
                 subscript ({} bytes)",
                code_separator_index,
                subscript.len() / 2
            ));
        }
        effective_subscript = subscript[trim_pos..].to_string();

        // N-155: a code_separator_index pointing at the LAST byte of the
        // subscript passes the "past the end" check above (trim_pos == len,
        // not >) but trims effective_subscript down to the empty string --
        // the same unsignable condition the empty-subscript check above
        // exists to catch, just reached a different way. Refuse it too, with
        // the same message.
        if effective_subscript.is_empty() {
            return Err(format!(
                "compute_op_push_tx: refusing to build a preimage for input {} with an empty subscript (scriptCode)",
                input_index
            ));
        }

        // X-0043: an in-range index that is not an OP_CODESEPARATOR trims the
        // subscript at a place the node never does, so the preimage commits to
        // a scriptCode the node never computes. The index must be one of the
        // separators the opcode walk finds (a 0xab inside push data is data).
        if !super::contract::find_codesep_offsets(subscript)
            .contains(&(code_separator_index as usize))
        {
            return Err(format!(
                "compute_op_push_tx: code_separator_index {} is not an OP_CODESEPARATOR in the subscript",
                code_separator_index
            ));
        }
    }

    let tx_bytes = hex_to_bytes(tx_hex)?;
    let tx = parse_raw_tx(&tx_bytes)?;

    if input_index >= tx.inputs.len() {
        return Err(format!(
            "compute_op_push_tx: input index {} out of range ({} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }

    let subscript_bytes = hex_to_bytes(&effective_subscript)?;

    // Compute BIP-143 preimage (raw bytes, not hashed)
    let preimage = bip143_preimage(&tx, input_index, &subscript_bytes, satoshis as u64, sig_hash_type);
    Ok(preimage)
}

// ---------------------------------------------------------------------------
// BIP-143 preimage computation (returns raw bytes, not hashed)
// ---------------------------------------------------------------------------

pub(crate) fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

/// The SDK's one BIP-143 preimage builder. F-137: `LocalSigner` and
/// `WalletSigner` used to carry their own copies that skipped the issue-#123
/// per-flag zeroing below and signed the wrong digest for every flag other than
/// ALL|FORKID; they now call this.
pub(crate) fn bip143_preimage(
    tx: &ParsedTx,
    input_index: usize,
    subscript: &[u8],
    satoshis: u64,
    sig_hash_type: u32,
) -> Vec<u8> {
    // Issue #123: BIP-143 zeroes specific digest fields under relaxed modes.
    const ZERO32: [u8; 32] = [0u8; 32];
    let base = sig_hash_type & 0x1f;
    let acp = (sig_hash_type & 0x80) != 0;

    // hashPrevouts = SHA256d(all outpoints). ANYONECANPAY zeroes it (only this
    // input is signed).
    let hash_prevouts = if acp {
        ZERO32
    } else {
        let mut prevouts_data = Vec::new();
        for inp in &tx.inputs {
            prevouts_data.extend_from_slice(&inp.prev_txid_bytes);
            prevouts_data.extend_from_slice(&inp.prev_output_index.to_le_bytes());
        }
        sha256d(&prevouts_data)
    };

    // hashSequence = SHA256d(all sequences). Zeroed under anything but pure ALL
    // (NONE / SINGLE / ANYONECANPAY all clear it).
    let hash_sequence = if base == 0x01 && !acp {
        let mut sequence_data = Vec::new();
        for inp in &tx.inputs {
            sequence_data.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        sha256d(&sequence_data)
    } else {
        ZERO32
    };

    // hashOutputs by sighash base:
    //   ALL    -> hash256(all outputs)
    //   SINGLE -> hash256(the single output at THIS input's index), or ZERO32
    //             when input_index >= outputs.len (matches BIP-143)
    //   NONE   -> 32 zero bytes (no outputs committed)
    let hash_outputs = if base == 0x02 {
        ZERO32
    } else if base == 0x03 {
        if input_index < tx.outputs.len() {
            let out = &tx.outputs[input_index];
            let mut od = Vec::new();
            od.extend_from_slice(&out.satoshis.to_le_bytes());
            write_var_int(&mut od, out.script.len() as u64);
            od.extend_from_slice(&out.script);
            sha256d(&od)
        } else {
            ZERO32
        }
    } else {
        let mut outputs_data = Vec::new();
        for out in &tx.outputs {
            outputs_data.extend_from_slice(&out.satoshis.to_le_bytes());
            write_var_int(&mut outputs_data, out.script.len() as u64);
            outputs_data.extend_from_slice(&out.script);
        }
        sha256d(&outputs_data)
    };

    // BIP-143 preimage
    let input = &tx.inputs[input_index];
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&input.prev_txid_bytes);
    preimage.extend_from_slice(&input.prev_output_index.to_le_bytes());
    write_var_int(&mut preimage, subscript.len() as u64);
    preimage.extend_from_slice(subscript);
    preimage.extend_from_slice(&satoshis.to_le_bytes());
    preimage.extend_from_slice(&input.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.locktime.to_le_bytes());
    preimage.extend_from_slice(&sig_hash_type.to_le_bytes());

    preimage
}

// ---------------------------------------------------------------------------
// Minimal raw transaction parser (shared with signer.rs / wallet.rs, F-137)
// ---------------------------------------------------------------------------

pub(crate) struct ParsedInput {
    pub(crate) prev_txid_bytes: [u8; 32],
    pub(crate) prev_output_index: u32,
    /// The input's unlocking script (scriptSig). Not part of the BIP-143
    /// preimage; kept for WalletProvider::get_transaction (F-0328: wallet.rs
    /// used to carry its own copy of this parser just to keep this field).
    pub(crate) script: Vec<u8>,
    pub(crate) sequence: u32,
}

pub(crate) struct ParsedOutput {
    pub(crate) satoshis: u64,
    pub(crate) script: Vec<u8>,
}

pub(crate) struct ParsedTx {
    pub(crate) version: u32,
    pub(crate) inputs: Vec<ParsedInput>,
    pub(crate) outputs: Vec<ParsedOutput>,
    pub(crate) locktime: u32,
}

pub(crate) fn parse_raw_tx(bytes: &[u8]) -> Result<ParsedTx, String> {
    let mut offset = 0;

    // F-0328: `n` comes from a varint and can be near u64::MAX, so `*offset + n`
    // overflowed (debug panic; release wrap, then a slice panic). `*offset`
    // never exceeds `bytes.len()`, so this subtraction cannot underflow.
    let read = |offset: &mut usize, n: usize| -> Result<&[u8], String> {
        if n > bytes.len() - *offset {
            return Err("compute_op_push_tx: transaction hex too short".to_string());
        }
        let slice = &bytes[*offset..*offset + n];
        *offset += n;
        Ok(slice)
    };

    let read_u32_le = |offset: &mut usize| -> Result<u32, String> {
        let b = read(offset, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };

    let read_u64_le = |offset: &mut usize| -> Result<u64, String> {
        let b = read(offset, 8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    };

    let read_var_int = |offset: &mut usize| -> Result<u64, String> {
        let first = read(offset, 1)?[0];
        match first {
            0..=0xfc => Ok(first as u64),
            0xfd => {
                let b = read(offset, 2)?;
                Ok(u16::from_le_bytes([b[0], b[1]]) as u64)
            }
            0xfe => {
                let b = read(offset, 4)?;
                Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
            }
            0xff => {
                let b = read(offset, 8)?;
                Ok(u64::from_le_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]))
            }
        }
    };

    let version = read_u32_le(&mut offset)?;

    let input_count = read_var_int(&mut offset)?;
    let mut inputs = Vec::new();
    for _ in 0..input_count {
        let txid_slice = read(&mut offset, 32)?;
        let mut prev_txid_bytes = [0u8; 32];
        prev_txid_bytes.copy_from_slice(txid_slice);
        let prev_output_index = read_u32_le(&mut offset)?;
        let script_len = read_var_int(&mut offset)?;
        let script = read(&mut offset, var_int_len(script_len)?)?.to_vec();
        let sequence = read_u32_le(&mut offset)?;
        inputs.push(ParsedInput {
            prev_txid_bytes,
            prev_output_index,
            script,
            sequence,
        });
    }

    let output_count = read_var_int(&mut offset)?;
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        let satoshis = read_u64_le(&mut offset)?;
        let script_len = read_var_int(&mut offset)?;
        let script = read(&mut offset, var_int_len(script_len)?)?.to_vec();
        outputs.push(ParsedOutput { satoshis, script });
    }

    let locktime = read_u32_le(&mut offset)?;

    Ok(ParsedTx {
        version,
        inputs,
        outputs,
        locktime,
    })
}

/// F-0328: a varint length as usize without truncating on 32-bit targets.
fn var_int_len(n: u64) -> Result<usize, String> {
    usize::try_from(n).map_err(|_| "compute_op_push_tx: transaction hex too short".to_string())
}

fn write_var_int(buf: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        buf.push(n as u8);
    } else if n <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err("odd-length hex string".to_string());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| format!("invalid hex at position {}", i))
        })
        .collect()
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid raw transaction hex with one input and one output.
    /// version(4) + input_count(1) + txid(32) + vout(4) + script_len(1) + sequence(4)
    ///           + output_count(1) + satoshis(8) + script_len(1) + script(1) + locktime(4)
    fn minimal_tx_hex() -> String {
        let mut tx: Vec<u8> = Vec::new();
        // version = 1
        tx.extend_from_slice(&1u32.to_le_bytes());
        // input count = 1
        tx.push(1);
        // prev txid (32 zero bytes)
        tx.extend_from_slice(&[0u8; 32]);
        // prev output index = 0
        tx.extend_from_slice(&0u32.to_le_bytes());
        // scriptSig length = 0
        tx.push(0);
        // sequence = 0xffffffff
        tx.extend_from_slice(&0xffffffffu32.to_le_bytes());
        // output count = 1
        tx.push(1);
        // satoshis = 1000
        tx.extend_from_slice(&1000u64.to_le_bytes());
        // output script: OP_1 (one byte)
        tx.push(1);
        tx.push(0x51);
        // locktime = 0
        tx.extend_from_slice(&0u32.to_le_bytes());
        tx.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// A trivial locking script hex (OP_1 = 0x51).
    fn minimal_subscript() -> &'static str {
        "51"
    }

    /// F-0321 (CL-BUG-238, AG-BUG-079): a negative satoshis value used to be
    /// cast `as u64` and committed to the preimage as 2^64 - 1, and a sighash
    /// type without the FORKID bit (0x01) or above one byte (0x141, whose
    /// appended flag byte was masked to 0x41) was signed. The index is `usize`
    /// here, so the negative-index half of F-0321 cannot occur in this tier.
    /// Proves: both entry points refuse each value; FORKID types still build.
    /// Does not prove: anything about code_separator_index (F-0322).
    #[test]
    fn f0321_hostile_op_push_tx_arguments_are_refused() {
        let tx_hex = minimal_tx_hex();
        let cases: [(i64, u32, &str); 3] = [
            (-1, 0x41, "satoshis"),
            (1000, 0x01, "sighash"),
            (1000, 0x141, "sighash"),
        ];
        for (sats, st, needle) in cases {
            let err = compute_op_push_tx_with_code_sep_sighash(&tx_hex, 0, "51", sats, -1, st)
                .expect_err(&format!("sats={} sighash=0x{:x} was accepted", sats, st));
            assert!(err.contains(needle), "refusal must name {}; got: {}", needle, err);
            assert!(
                compute_op_push_tx_preimage_with_code_sep_sighash(&tx_hex, 0, "51", sats, -1, st)
                    .is_err(),
                "preimage-only path accepted sats={} sighash=0x{:x}",
                sats,
                st
            );
        }
        for st in [0x41u32, 0x42, 0x43, 0xc1, 0xc2, 0xc3] {
            let (sig, _) = compute_op_push_tx_with_code_sep_sighash(&tx_hex, 0, "51", 1000, -1, st)
                .expect("FORKID types must still build");
            assert!(sig.ends_with(&format!("{:02x}", st)));
        }
    }

    /// F-0328 (CL-BUG-361, AG-BUG-079): `read` checked `*offset + n >
    /// bytes.len()` with n taken from a varint that can be u64::MAX, so the
    /// addition overflowed: a debug build panicked, a release build wrapped and
    /// then panicked on the slice. Proves: parse_raw_tx returns Err (no panic)
    /// for a 0xff script-length varint of u64::MAX and of 2^63, through both
    /// parse_raw_tx and compute_op_push_tx.
    #[test]
    fn f0328_hostile_varint_length_is_an_error_not_a_panic() {
        for len_le in ["ffffffffffffffff", "0000000000000080"] {
            let hex = format!("01000000{}{}ff{}", "01", "00".repeat(36), len_le);
            let bytes = hex_to_bytes(&hex).unwrap();
            let r = std::panic::catch_unwind(|| parse_raw_tx(&bytes).is_err());
            assert_eq!(r.ok(), Some(true), "parse_raw_tx panicked or accepted {}", len_le);
            let r = std::panic::catch_unwind(|| compute_op_push_tx(&hex, 0, "51", 1000).is_err());
            assert_eq!(r.ok(), Some(true), "compute_op_push_tx panicked or accepted {}", len_le);
        }
    }

    /// F-0322 (CL-BUG-238 / sdk-b-093, AG-BUG-079): an index below -1 was
    /// treated as "no separator" (untrimmed subscript signed), and
    /// `((idx as usize) + 1) * 2` overflowed for an index near i64::MAX: a
    /// debug build panicked, a release build wrapped the trim position.
    /// Proves: both values are refused, naming code_separator_index, without a
    /// panic; -1 and an in-range index still work.
    /// Does not prove: that the byte at an in-range index is OP_CODESEPARATOR
    /// (0xab). X-0043 added that check; the x0043 test below proves it.
    #[test]
    fn f0322_out_of_domain_code_separator_index_is_refused() {
        let tx_hex = minimal_tx_hex();
        for idx in [-2i64, -100, i64::MIN, i64::MAX, i64::MAX - 1] {
            let r = std::panic::catch_unwind(|| {
                compute_op_push_tx_with_code_sep_sighash(&tx_hex, 0, "ab51", 1000, idx, 0x41)
            });
            let out = r.unwrap_or_else(|_| panic!("code_separator_index {} panicked", idx));
            let err = out.expect_err(&format!("code_separator_index {} was accepted", idx));
            assert!(err.contains("code_separator_index"), "got: {}", err);
        }
        assert!(compute_op_push_tx_with_code_sep(&tx_hex, 0, "ab51", 1000, -1).is_ok());
        assert!(compute_op_push_tx_with_code_sep(&tx_hex, 0, "ab51", 1000, 0).is_ok());
    }

    /// R-178 (CL-BUG-071): an out-of-range code_separator_index used to leave
    /// the subscript UNTRIMMED and sign it — a wrong scriptCode, silently, from
    /// a fund-moving primitive.
    #[test]
    fn r178_out_of_range_code_separator_index_is_refused() {
        let tx_hex = minimal_tx_hex();
        let sub = minimal_subscript(); // "51" — one byte

        for idx in [1i64, 2, 99] {
            let out = compute_op_push_tx_with_code_sep(&tx_hex, 0, sub, 1000, idx);
            let err = match out {
                Ok((sig, _preimage)) => panic!(
                    "code_separator_index {} past the end of a {}-byte subscript was \
                     accepted and signed ({}...)",
                    idx,
                    sub.len() / 2,
                    &sig[..8.min(sig.len())]
                ),
                Err(e) => e,
            };
            assert!(
                err.contains("code_separator_index"),
                "the refusal must name the offending input; got: {}",
                err
            );
        }
    }

    /// Control: an IN-range separator still trims and signs, and the signature
    /// differs from the untrimmed one — which is what makes the silent
    /// fallthrough a wrong answer rather than a harmless one.
    #[test]
    fn r178_in_range_code_separator_index_still_trims() {
        let tx_hex = minimal_tx_hex();
        // Two bytes: OP_CODESEPARATOR (0xab) then OP_1 (0x51).
        let sub = "ab51";

        let trimmed = compute_op_push_tx_with_code_sep(&tx_hex, 0, sub, 1000, 0)
            .expect("an in-range separator must still work");
        let untrimmed = compute_op_push_tx_with_code_sep(&tx_hex, 0, sub, 1000, -1)
            .expect("no separator must still work");
        assert_ne!(
            trimmed.1, untrimmed.1,
            "trimming the subscript must change the preimage"
        );
    }

    /// X-0043: an in-range code_separator_index used to be accepted whether or
    /// not the byte there is an OP_CODESEPARATOR, producing a preimage over a
    /// scriptCode the node never computes. The index must now be one of the
    /// separators the opcode walk (`find_codesep_offsets`) finds.
    /// Proves: a non-separator opcode, and a 0xab inside push data, are
    /// refused on both the signing and the preimage-only path; a real
    /// separator is accepted and the preimage is the one over the bytes after
    /// it.
    /// Does not prove: anything about the callers that compute the index.
    #[test]
    fn x0043_code_separator_index_must_be_a_real_separator() {
        let tx_hex = minimal_tx_hex();
        // P2PKH: byte 0 is OP_DUP (0x76), byte 2 is the push length 0x14.
        let p2pkh = format!("76a914{}88ac", "00".repeat(20));
        for idx in [0i64, 2] {
            let err = compute_op_push_tx_with_code_sep(&tx_hex, 0, &p2pkh, 1000, idx)
                .expect_err(&format!("index {} (not a separator) was accepted", idx));
            assert!(err.contains("is not an OP_CODESEPARATOR"), "got: {}", err);
            let err = compute_op_push_tx_preimage_with_code_sep_sighash(
                &tx_hex, 0, &p2pkh, 1000, idx, 0x41,
            )
            .expect_err(&format!("preimage path, index {} was accepted", idx));
            assert!(err.contains("is not an OP_CODESEPARATOR"), "got: {}", err);
        }

        // 01 ab = push one byte 0xab; byte 1 is 0xab but it is data.
        let err = compute_op_push_tx_with_code_sep(&tx_hex, 0, "01ab51", 1000, 1)
            .expect_err("a 0xab byte inside push data was accepted");
        assert!(err.contains("is not an OP_CODESEPARATOR"), "got: {}", err);

        // 51 ab 51: OP_1 OP_CODESEPARATOR OP_1; the scriptCode is "51".
        let trimmed = compute_op_push_tx_with_code_sep(&tx_hex, 0, "51ab51", 1000, 1)
            .expect("a real separator must be accepted");
        let want = compute_op_push_tx(&tx_hex, 0, "51", 1000).unwrap();
        assert_eq!(trimmed.1, want.1, "preimage must be over the bytes after the separator");
    }

    #[test]
    fn test_returns_der_signature() {
        let tx_hex = minimal_tx_hex();
        let result = compute_op_push_tx(&tx_hex, 0, minimal_subscript(), 1000);
        assert!(result.is_ok(), "expected Ok, got: {:?}", result);
        let (sig_hex, _preimage_hex) = result.unwrap();
        let sig_bytes = (0..sig_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>();
        assert_eq!(sig_bytes[0], 0x30, "DER signature must start with sequence tag 0x30");
    }

    #[test]
    fn test_deterministic() {
        let tx_hex = minimal_tx_hex();
        let sig1 = compute_op_push_tx(&tx_hex, 0, minimal_subscript(), 1000).unwrap().0;
        let sig2 = compute_op_push_tx(&tx_hex, 0, minimal_subscript(), 1000).unwrap().0;
        assert_eq!(sig1, sig2, "same inputs must produce the same signature");
    }

    #[test]
    fn test_preimage_is_nonempty() {
        let tx_hex = minimal_tx_hex();
        let (_sig, preimage) = compute_op_push_tx(&tx_hex, 0, minimal_subscript(), 1000).unwrap();
        assert!(!preimage.is_empty(), "preimage must not be empty");
        // BIP-143 preimage contains several fixed-length fields; for a minimal tx it is at least 156 bytes = 312 hex chars
        assert!(preimage.len() >= 312, "preimage too short: {} hex chars", preimage.len());
    }

    #[test]
    fn test_sighash_byte_appended() {
        // SIGHASH_ALL | SIGHASH_FORKID = 0x41
        let tx_hex = minimal_tx_hex();
        let (sig_hex, _) = compute_op_push_tx(&tx_hex, 0, minimal_subscript(), 1000).unwrap();
        let sig_bytes: Vec<u8> = (0..sig_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(*sig_bytes.last().unwrap(), 0x41, "last byte must be SIGHASH_ALL|FORKID (0x41)");
    }

    fn sig_last_byte(sig_hex: &str) -> u8 {
        let n = sig_hex.len();
        u8::from_str_radix(&sig_hex[n - 2..n], 16).unwrap()
    }

    // Issue #123: the appended sighash byte + the preimage's sighashType field
    // (last 4 bytes, LE) follow the declared @sighash mode.
    #[test]
    fn test_sighash_mode_single_forkid_0x43() {
        let tx_hex = minimal_tx_hex();
        let (sig_hex, preimage_hex) =
            compute_op_push_tx_with_code_sep_sighash(&tx_hex, 0, minimal_subscript(), 1000, -1, 0x43)
                .unwrap();
        assert_eq!(sig_last_byte(&sig_hex), 0x43, "sig must end in SINGLE|FORKID 0x43");
        // sighashType is the final 4 preimage bytes, little-endian → "43000000".
        assert!(
            preimage_hex.ends_with("43000000"),
            "preimage sighashType field must be 0x43 LE, got tail: {}",
            &preimage_hex[preimage_hex.len() - 8..]
        );
    }

    #[test]
    fn test_sighash_mode_anyonecanpay_0xc1() {
        let tx_hex = minimal_tx_hex();
        let (sig_hex, preimage_hex) =
            compute_op_push_tx_with_code_sep_sighash(&tx_hex, 0, minimal_subscript(), 1000, -1, 0xC1)
                .unwrap();
        assert_eq!(sig_last_byte(&sig_hex), 0xC1, "sig must end in ALL|ANYONECANPAY|FORKID 0xC1");
        assert!(preimage_hex.ends_with("c1000000"), "preimage sighashType must be 0xC1 LE");
        // ANYONECANPAY zeroes hashPrevouts (preimage bytes 4..36).
        let bytes: Vec<u8> = (0..preimage_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&preimage_hex[i..i + 2], 16).unwrap())
            .collect();
        assert!(bytes[4..36].iter().all(|&b| b == 0), "hashPrevouts must be zeroed under ANYONECANPAY");
    }

    #[test]
    fn test_sighash_mode_default_still_0x41() {
        let tx_hex = minimal_tx_hex();
        let with_default =
            compute_op_push_tx_with_code_sep_sighash(&tx_hex, 0, minimal_subscript(), 1000, -1, 0x41)
                .unwrap();
        let plain = compute_op_push_tx(&tx_hex, 0, minimal_subscript(), 1000).unwrap();
        assert_eq!(with_default, plain, "explicit 0x41 must equal the default path byte-for-byte");
    }

    #[test]
    fn test_low_s_enforcement() {
        let half_n: [u8; 32] = [
            0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D,
            0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
        ];
        for i in 0..20u8 {
            // Vary the subscript by appending different OP_NOP bytes to change the sighash
            let subscript = format!("51{:02x}", i);
            let tx_hex = minimal_tx_hex();
            let (sig_hex, _) = compute_op_push_tx(&tx_hex, 0, &subscript, 1000).unwrap();
            let sig_bytes: Vec<u8> = (0..sig_hex.len())
                .step_by(2)
                .map(|j| u8::from_str_radix(&sig_hex[j..j + 2], 16).unwrap())
                .collect();
            // Parse DER: 0x30 [total_len] 0x02 [r_len] <r> 0x02 [s_len] <s> [sighash]
            let r_len = sig_bytes[3] as usize;
            let s_offset = 4 + r_len + 1; // skip tag + len + r + 0x02 tag
            let s_len = sig_bytes[s_offset] as usize;
            let s_bytes = &sig_bytes[s_offset + 1..s_offset + 1 + s_len];
            // Strip leading zero padding byte that DER may prepend for sign bit
            let s_trimmed = if s_bytes.len() == 33 && s_bytes[0] == 0 { &s_bytes[1..] } else { s_bytes };
            let mut padded = [0u8; 32];
            let start = 32usize.saturating_sub(s_trimmed.len());
            padded[start..].copy_from_slice(s_trimmed);
            assert!(padded <= half_n, "S exceeds N/2 on iteration {i}");
        }
    }

    #[test]
    fn test_input_index_out_of_range() {
        let tx_hex = minimal_tx_hex();
        let result = compute_op_push_tx(&tx_hex, 99, minimal_subscript(), 1000);
        assert!(result.is_err(), "expected Err for out-of-range input index");
        let msg = result.unwrap_err();
        assert!(msg.contains("out of range"), "error message should mention 'out of range': {msg}");
    }

    #[test]
    fn test_code_separator_trims_subscript() {
        let tx_hex = minimal_tx_hex();
        // subscript "ab51": code_sep_index=0 trims first byte, leaving "51"
        let (sig_with_sep, _) = compute_op_push_tx_with_code_sep(&tx_hex, 0, "ab51", 1000, 0).unwrap();
        let (sig_plain, _) = compute_op_push_tx(&tx_hex, 0, "51", 1000).unwrap();
        assert_eq!(sig_with_sep, sig_plain, "trimmed subscript must produce same signature as plain subscript");
    }

    /// N-041: an empty subscript can never match the script the node
    /// executes, so building a preimage over it is refused. N-155 covers the
    /// companion case below: a non-empty subscript whose separator is its
    /// last byte, which trims down to the same empty condition.
    #[test]
    fn n041_empty_subscript_is_refused() {
        let tx_hex = minimal_tx_hex();
        let err = compute_op_push_tx(&tx_hex, 0, "", 1000).unwrap_err();
        assert!(err.contains("empty subscript"), "{}", err);
        assert!(compute_op_push_tx_with_code_sep(&tx_hex, 0, "51ab51", 1000, 1).is_ok());
    }

    /// N-155: code_separator_index pointing at the LAST byte of the subscript
    /// passes the R-178 "past the end" check (trim_pos == len, not >) but
    /// trims effective_subscript down to the empty string -- the same
    /// unsignable condition as an empty subscript, reached via the separator
    /// offset instead. Proves: compute_op_push_tx_with_code_sep refuses this
    /// case. Does not prove anything about ExternalSigner::sign (it already
    /// rejects any empty string it is handed -- see signer.rs's
    /// n041_external_signer_refuses_empty_subscript) or about callers
    /// upstream that compute the code_separator_index they pass in.
    #[test]
    fn n155_code_separator_on_last_byte_is_refused() {
        let tx_hex = minimal_tx_hex();
        // "51" is one byte (OP_1); code_separator_index 0 is its last (and
        // only) byte, so the trimmed scriptCode is empty.
        let err = compute_op_push_tx_with_code_sep(&tx_hex, 0, "51", 1000, 0).unwrap_err();
        assert!(err.contains("empty subscript"), "{}", err);
    }
}
