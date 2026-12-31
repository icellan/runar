//! Main RunarContract runtime wrapper for deploying and interacting with
//! compiled Rúnar contracts on BSV.

use std::collections::{HashMap, HashSet};
use sha2::{Sha256, Digest};
use bsv::transaction::Transaction as BsvTransaction;
use bsv::transaction::beef::Beef;
use super::types::*;
use super::state::{serialize_state, extract_state_from_script, encode_push_data, find_last_op_return, flatten_fixed_array_state, regroup_fixed_array_state};
use super::oppushtx::compute_op_push_tx_preimage_with_code_sep_sighash;
use super::deployment::{
    build_deploy_transaction, select_utxos,
    encode_varint,
    to_little_endian_32, to_little_endian_64, reverse_hex,
};
use super::calling::{build_call_transaction_ext, call_tx_version, resolve_input_sequence, terminal_fee_bound, CallTxOptions, ContractOutput, AdditionalContractInput, TERMINAL_FEE_FLOOR_SATS};
use super::script_utils::extract_constructor_args;
use super::provider::Provider;
use super::signer::Signer;
use super::errors::{assert_script_hex_under_limit, WitnessValueMissingError, MAX_SCRIPT_BYTES};
use super::unsound_primitives::assert_unsound_primitives_acknowledged;
use super::anf_interpreter;
use super::ordinals::{Inscription, build_inscription_envelope, parse_inscription_envelope};
use crate::prelude::hash160 as compute_hash160;

/// Convert a raw transaction hex string to a BSV SDK Transaction object for broadcasting.
///
/// Detects AtomicBEEF / BEEF magic bytes at the start of the hex stream and
/// parses via `Beef::from_hex` so that wallet-toolbox's `CreateActionResult.tx`
/// (which is AtomicBEEF — see TS canonical at packages/wallet/wallet-toolbox/src/signer/
/// methods/createAction.ts:66 `r.tx = beef.toBinaryAtomic(r.txid)`) is unwrapped
/// with `source_transaction` populated on every input. Treating those bytes as
/// raw tx hex either fails or produces a transaction with empty parent context,
/// forcing every downstream broadcaster to re-fetch parents over HTTP.
///
/// Mirrors TS engine behaviour: `Transaction.fromAtomicBEEF(result.tx)`.
/// Magic bytes (first 4 bytes little-endian u32):
///   - ATOMIC_BEEF = 0x01010101 → hex "01010101"
///   - BEEF_V1     = 0x0100BEEF → hex "efbe0001"
///   - BEEF_V2     = 0x0200BEEF → hex "efbe0002"
/// Raw tx hex starts with the tx version ("01000000" / "02000000"), so the
/// discriminator is unambiguous.
///
/// Exposed (`pub`) so external regression tests can verify the AtomicBEEF
/// detection + parent-chain preservation path.
pub fn hex_to_bsv_tx(hex: &str) -> Result<BsvTransaction, String> {
    if hex.len() >= 8 {
        let prefix = hex[..8].to_ascii_lowercase();
        if prefix == "01010101" || prefix == "efbe0001" || prefix == "efbe0002" {
            let beef = Beef::from_hex(hex).map_err(|e| {
                format!("hex_to_bsv_tx: BEEF magic detected but Beef::from_hex failed: {}", e)
            })?;
            return beef.into_transaction().map_err(|e| {
                format!("hex_to_bsv_tx: BEEF parsed but into_transaction failed: {}", e)
            });
        }
    }
    BsvTransaction::from_hex(hex).map_err(|e| format!("hex_to_bsv_tx: {}", e))
}

/// Normalize a hex-string witness input (optional `0x` prefix, any casing)
/// into a lowercase hex string suitable for `encode_push_data`. Returns an
/// error for odd-length or non-hex inputs.
fn normalize_witness_hex(s: &str) -> Result<String, String> {
    let trimmed = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if trimmed.len() % 2 != 0 {
        return Err(format!(
            "witness value: hex string must have even length (got {})",
            trimmed.len()
        ));
    }
    for c in trimmed.chars() {
        if !c.is_ascii_hexdigit() {
            return Err("witness value: invalid hex characters".to_string());
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Decode the value of every EQUALITY `verify_code_part_len` pin in a compiled
/// script.
///
/// The compiler emits the pin as a fixed-width, unambiguous nine-byte run:
///
/// ```text
///     76 | 04 LL LL LL LL | 81 | 9c | 69
///     OP_DUP  <len LE32>    OP_BIN2NUM  OP_NUMEQUAL  OP_VERIFY
/// ```
///
/// `9c` is OP_NUMEQUAL. Artifacts compiled before N-051 may still carry `a2`
/// (OP_GREATERTHANOREQUAL), a lower bound that extra bytes satisfy, so it is
/// deliberately not returned here.
///
/// Read from the code script this contract really deploys (N-051): a
/// deploy-time pin (`codePartLenSlots`) holds only the compile-time lower
/// bound in the template and is patched to the real code-part length -- the
/// inscription envelope included -- in the built script.
/// R67: BIP-143's `scriptCode` preimage field is a Bitcoin CompactSize-prefixed
/// script (same encoding as a transaction's `scriptSig`/`scriptPubKey`
/// length), which is exactly what `extractScriptCode` extracts on-chain
/// (`05-stack-lower.ts`'s `preimage[104 .. len-52]` spans the varint AND the
/// script bytes together -- there is no separate trim step). Used to build
/// the REAL off-chain `scriptCode` mock passed to the ANF interpreter.
fn compact_size_hex(byte_len: usize) -> String {
    if byte_len < 0xfd {
        format!("{:02x}", byte_len)
    } else if byte_len <= 0xffff {
        format!("fd{:02x}{:02x}", byte_len & 0xff, (byte_len >> 8) & 0xff)
    } else {
        format!(
            "fe{:02x}{:02x}{:02x}{:02x}",
            byte_len & 0xff,
            (byte_len >> 8) & 0xff,
            (byte_len >> 16) & 0xff,
            (byte_len >> 24) & 0xff,
        )
    }
}

fn decode_exact_code_part_len_pins(script_hex: &str) -> Vec<usize> {
    let mut values = Vec::new();
    let bytes = script_hex.as_bytes();
    let mut i = 0;
    while i + 18 <= bytes.len() {
        let seq = &script_hex[i..i + 18];
        i += 2;
        if &seq[0..4] != "7604" {
            continue;
        }
        if &seq[12..14] != "81" {
            continue;
        }
        if &seq[14..16] != "9c" {
            continue;
        }
        if &seq[16..18] != "69" {
            continue;
        }
        let mut value: usize = 0;
        let mut ok = true;
        for b in (0..4).rev() {
            // little-endian
            match usize::from_str_radix(&seq[4 + 2 * b..6 + 2 * b], 16) {
                Ok(n) => value = (value << 8) | n,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            values.push(value);
        }
    }
    values
}

/// N-051 -- write the deployed code-part length into every `codePartLenSlots`
/// field of a spliced code script.
///
/// The compiler cannot know the deployed length of a code part that bakes a
/// variable-width readonly constructor arg (a ByteString, a bigint), so the
/// `SIZE(_codePart)` equality pin carries a 4-byte little-endian field the SDK
/// fills in. The field is fixed-width, so writing it changes no length and no
/// offset. A wrong or missing value is fail-safe on chain (honest spends fail
/// OP_NUMEQUAL); it is never a lower bound.
///
/// * `spliced` -- the template with every OP_0 placeholder substituted
/// * `subs` -- those substitutions as `(TEMPLATE byte offset, encoded hex)`;
///   each replaced one placeholder byte with the encoded bytes
/// * `code_part_len` -- the deployed code-part length in bytes, including any
///   inscription envelope (it is part of `_codePart`)
pub fn patch_code_part_len_slots(
    artifact: &RunarArtifact,
    spliced: &str,
    subs: &[(usize, String)],
    code_part_len: usize,
) -> Result<String, String> {
    let slots = match artifact.code_part_len_slots {
        Some(ref s) if !s.is_empty() => s,
        _ => return Ok(spliced.to_string()),
    };
    if code_part_len > 0x7fff_ffff {
        return Err(format!(
            "patch_code_part_len_slots: code part length {} does not fit the 4-byte pin field",
            code_part_len
        ));
    }
    let le: String = (0..4)
        .map(|i| format!("{:02x}", (code_part_len >> (8 * i)) & 0xff))
        .collect();
    let template = &artifact.script;
    let mut out = spliced.to_string();
    for slot in slots {
        let off = slot.byte_offset;
        // The template must carry `04 <4 bytes> OP_BIN2NUM OP_NUMEQUAL
        // OP_VERIFY` here; anything else means the descriptor does not
        // describe this script.
        let points_at_pin = off >= 1
            && template.get((off - 1) * 2..off * 2) == Some("04")
            && template.get((off + 4) * 2..(off + 7) * 2) == Some("819c69");
        if !points_at_pin {
            return Err(format!(
                "patch_code_part_len_slots: {} codePartLenSlots entry at byteOffset {} \
                 does not point at a verify_code_part_len length field (corrupted or \
                 mismatched artifact)",
                artifact.contract_name, off
            ));
        }
        let mut shift: usize = 0;
        for (sub_offset, encoded) in subs {
            if *sub_offset < off {
                // Encodings are never shorter than the 1-byte placeholder.
                shift += (encoded.len() / 2).saturating_sub(1);
            }
        }
        let at = (off + shift) * 2;
        if at + 8 > out.len() {
            return Err(format!(
                "patch_code_part_len_slots: {} codePartLenSlots entry at byteOffset {} \
                 lies outside the built code script",
                artifact.contract_name, off
            ));
        }
        out.replace_range(at..at + 8, &le);
    }
    Ok(out)
}

/// The well-known ByteString parameter the SDK fills in with the transaction's
/// concatenated outpoints (36 bytes per input) once the input list has
/// converged. It is the ONLY ByteString slot for which an [`SdkValue::Auto`]
/// call arg is a request rather than a mistake.
pub const AUTO_PREVOUTS_PARAM_NAME: &str = "allPrevouts";

/// Is an [`SdkValue::Auto`] arg for `param` the SDK's auto-compute sentinel?
///
/// Mirrors the Zig SDK's name gate (`sdk_contract.zig`): `Auto` for any other
/// ByteString param is a caller error, not a stub request.
/// True for OR-CHECKSIG; false when script looks like OP_CHECKMULTISIG (0xae/af).
fn is_likely_or_checksig(artifact: &RunarArtifact) -> bool {
    // Prefer ASM: it is opcode-accurate, where a hex substring test is not.
    if let Some(asm) = artifact.asm.as_deref() {
        let asm = asm.to_ascii_uppercase();
        if asm.contains("OP_CHECKMULTISIG") {
            return false;
        }
        if asm.contains("OP_BOOLOR") && asm.contains("OP_CHECKSIG") {
            return true;
        }
        // NEW-014: `||` no longer lowers to OP_BOOLOR — it lowers to real
        // OP_IF / OP_ELSE / OP_ENDIF control flow. The NULLFAIL hazard SURVIVES
        // that change: when the FIRST branch fails, its OP_CHECKSIG has already
        // run with a non-empty signature, which is exactly what BIP146 rejects.
        // Short-circuiting removes the hazard only when the first branch
        // succeeds, so the warning must still fire for the branch-shaped form.
        return asm.contains("OP_IF") && asm.contains("OP_CHECKSIG");
    }
    // No ASM (older artifact): fall back to the coarse hex probe. It cannot see
    // the branch-shaped form — OP_IF is 0x63, which matches far too much push
    // data to test for — so this path stays as it was rather than becoming a
    // spam generator.
    let script = artifact.script.to_ascii_lowercase();
    // OP_CHECKMULTISIG = 0xae, OP_CHECKMULTISIGVERIFY = 0xaf
    if script.contains("ae") || script.contains("af") {
        return false;
    }
    // OP_BOOLOR = 0x9b (not 0x9a which is OP_BOOLAND).
    script.contains("9b")
}

fn is_auto_prevouts_param(param: &AbiParam) -> bool {
    param.name == AUTO_PREVOUTS_PARAM_NAME
}

/// Build-time error for an [`SdkValue::Auto`] arg with no auto-resolution rule.
///
/// Silently substituting the allPrevouts stub here produces a transaction that
/// broadcasts and then fails at script execution with an opaque error; failing
/// at build time names the offending parameter instead.
fn auto_non_sig_arg_error(where_: &str, param: &AbiParam, index: usize) -> String {
    format!(
        "{}: SdkValue::Auto for {} param '{}' (index {}): Auto is only resolved for \
         Sig (auto-signed), PubKey (taken from the signer), SigHashPreimage, and the \
         '{}' outpoint slot. Pass an explicit value (SdkValue::Bytes, or \
         SdkValue::Bytes(String::new()) for an empty ByteString)",
        where_, param.param_type, param.name, index, AUTO_PREVOUTS_PARAM_NAME
    )
}

/// Compute the BIP-143 sighash digest — `hash256(preimage)`, i.e.
/// `sha256(sha256(preimage))` — that is ACTUALLY ECDSA-signed by `OP_CHECKSIG`
/// on-chain. Returns an empty string for an empty preimage.
///
/// Deep-review finding C19: `PreparedCall::sighash` previously stored only
/// `sha256(preimage)` (a SINGLE hash). The default `call()` path never reads
/// that field — it re-derives the digest inside `LocalSigner::sign`
/// (`bip143_sighash` -> `sha256d` -> `sign_prehash`) — so the bug stayed
/// invisible there. But the documented multi-signer path hands
/// `PreparedCall::sighash` to an EXTERNAL signer (a BRC-100-style
/// `signHash(digest)` wallet / hardware signer) that ECDSA-signs those 32 bytes
/// DIRECTLY with no further hashing. Handed the single-hashed value, such a
/// signer signs the wrong message and the node's real `OP_CHECKSIG` rejects the
/// spend. Mirrors `computeBip143Sighash` in `packages/runar-sdk/src/contract.ts`.
/// D25: the digest an external signer signs for a user `Sig` argument
/// (`PreparedCall::sighash`). User signatures are ALL|FORKID (the byte every
/// signer appends), so when the method's covenant preimage is built under
/// another mode (SIGHASH_SINGLE is the default for a mutate-only contract)
/// the digest is recomputed over the same tx, subscript and code separator
/// under ALL|FORKID. The covenant's own preimage (`PreparedCall::preimage`)
/// is unchanged. Mirrors the TS reference `userSigDigest` (contract.ts).
fn user_sig_digest(
    covenant_preimage: &str,
    tx_hex: &str,
    subscript: &str,
    satoshis: i64,
    code_sep_idx: i64,
    sig_hash_type: u32,
) -> Result<String, String> {
    if covenant_preimage.is_empty() {
        return Ok(String::new());
    }
    if sig_hash_type == 0x41 {
        return Ok(compute_bip143_sighash(covenant_preimage));
    }
    let all_preimage =
        compute_op_push_tx_preimage_with_code_sep_sighash(tx_hex, 0, subscript, satoshis, code_sep_idx, 0x41)?;
    Ok(compute_bip143_sighash(&all_preimage))
}

/// F-0083: a stateless Sig method with no checkPreimage has no covenant
/// preimage, but its user Sigs still need a digest to sign: BIP-143
/// ALL|FORKID of input 0 over the subscript `call()` signs with (full locking
/// script unless the contract is `parent_stateful`).
/// The `parent_stateful` arm is not reached by any test: a stateful method
/// always carries a covenant preimage, so it never gets here.
/// F-0083/F1: if THIS method may execute an OP_CODESEPARATOR, its Sig needs a
/// post-separator subscript the SDK cannot determine without a covenant
/// preimage — fail closed with no digest.
fn no_covenant_user_sig_digest(
    artifact: &RunarArtifact,
    method_name: &str,
    tx_hex: &str,
    script: &str,
    satoshis: i64,
    code_sep_idx: i64,
    parent_stateful: bool,
) -> Result<String, String> {
    if !parent_stateful {
        let public: Vec<&AbiMethod> = artifact.abi.methods.iter().filter(|m| m.is_public).collect();
        match public.iter().position(|m| m.name == method_name) {
            Some(idx) if !method_may_execute_code_separator(script, public.len(), idx) => {}
            _ => return Ok(String::new()),
        }
    }
    user_sig_digest_at(tx_hex, script, satoshis, if parent_stateful { code_sep_idx } else { -1 })
}

/// The ALL|FORKID digest of input 0 over the script part after the separator at
/// `sep_idx` (-1 = the whole script).
fn user_sig_digest_at(tx_hex: &str, script: &str, satoshis: i64, sep_idx: i64) -> Result<String, String> {
    let pre = compute_op_push_tx_preimage_with_code_sep_sighash(tx_hex, 0, script, satoshis, sep_idx, 0x41)?;
    Ok(compute_bip143_sighash(&pre))
}

fn compute_bip143_sighash(preimage_hex: &str) -> String {
    if preimage_hex.is_empty() {
        return String::new();
    }
    let preimage_bytes: Vec<u8> = (0..preimage_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&preimage_hex[i..i + 2], 16).unwrap_or(0))
        .collect();
    let hash = Sha256::digest(Sha256::digest(&preimage_bytes));
    hash.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Runtime wrapper for a compiled Rúnar contract.
///
/// Handles deployment, method invocation, state tracking, and script
/// construction. Works with any Provider and Signer implementation.
///
/// ```ignore
/// let artifact: RunarArtifact = serde_json::from_str(&json)?;
/// let contract = RunarContract::new(artifact, vec![SdkValue::Int(0)]);
/// let (txid, tx) = contract.deploy(&mut provider, &signer, DeployOptions { satoshis: 10000, .. })?;
/// ```
pub struct RunarContract {
    pub(crate) artifact: RunarArtifact,
    constructor_args: Vec<SdkValue>,
    state: HashMap<String, SdkValue>,
    code_script: Option<String>,
    inscription: Option<Inscription>,
    current_utxo: Option<Utxo>,
    connected_provider: Option<Box<dyn Provider>>,
    connected_signer: Option<Box<dyn Signer>>,
    /// Witness values for intent-covenant intrinsic auto-injected params.
    /// `_prevOutScript_<i>` values are stored per-input-index in
    /// `prev_out_scripts`; `_serialisedOutputs` is stored in
    /// `serialised_outputs`. Both are lowercase hex strings (normalized in
    /// the setters). Read by the call-builder when assembling the unlocking
    /// script for methods that use `extractPrevOutputScript` /
    /// `requireOutputP2PKH`.
    prev_out_scripts: HashMap<usize, String>,
    serialised_outputs: Option<String>,
}

impl std::fmt::Debug for RunarContract {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunarContract")
            .field("contract_name", &self.artifact.contract_name)
            .field("has_utxo", &self.current_utxo.is_some())
            .finish()
    }
}

/// Intent-intrinsic witness params the compiler auto-injects
/// (`extractPrevOutputScript` -> `_prevOutScript_<i>`, `requireOutputP2PKH` ->
/// `_serialisedOutputs`). Their values come from `set_prev_out_script` /
/// `set_serialised_outputs`.
pub(crate) fn is_auto_injected_witness_param(name: &str) -> bool {
    name.starts_with("_prevOutScript_") || name == "_serialisedOutputs"
}

/// Whether the SDK supplies this param itself, so it is never part of the
/// caller's args: the intent witnesses always, plus the stateful continuation
/// params (SigHashPreimage, `_changePKH`, `_changeAmount`, `_newAmount`) on
/// stateful contracts. Single source of truth for `prepare_call`'s arity check
/// and the typed-wrapper codegen.
pub(crate) fn is_sdk_supplied_param(p: &AbiParam, is_stateful: bool) -> bool {
    if is_auto_injected_witness_param(&p.name) {
        return true;
    }
    is_stateful
        && (p.param_type == "SigHashPreimage"
            || p.name == "_changePKH"
            || p.name == "_changeAmount"
            || p.name == "_newAmount")
}

/// F-0182: where a scalar state field's deploy-time value comes from:
/// `Ok(None)` for its `initial_value`, `Ok(Some(i))` for constructor argument
/// `i` (its `ctor_param_index`). A field carrying both, neither, or an index
/// that is not an argument position is malformed, and the error says why.
fn state_field_seed(field: &StateField, arg_count: usize) -> Result<Option<usize>, String> {
    let has_init = field.initial_value.is_some();
    match (has_init, field.ctor_param_index) {
        (true, Some(_)) => Err("carries both initialValue and ctorParamIndex; the artifact is malformed".to_string()),
        (true, None) => Ok(None),
        (false, None) => Err(
            "has neither initialValue nor ctorParamIndex, so the constructor argument that seeds it \
             is unknown (artifact predates ctorParamIndex: recompile the contract)"
                .to_string(),
        ),
        (false, Some(cpi)) => {
            if cpi < 0 || (cpi as u64) >= arg_count as u64 {
                Err(format!(
                    "has ctorParamIndex {}, which is not a constructor argument position (0..{})",
                    cpi,
                    arg_count as i64 - 1
                ))
            } else {
                Ok(Some(cpi as usize))
            }
        }
    }
}

/// Whether `finalize_call` takes `sig_hex`: an empty signature (what
/// OP_CHECKSIG needs to push false under NULLFAIL), or strict DER followed by
/// exactly one sighash-type byte. The type itself and a high S are not judged.
fn is_checksig_format_or_empty(sig_hex: &str) -> bool {
    if sig_hex.is_empty() {
        return true;
    }
    super::anf_interpreter::hex_to_bytes_strict(sig_hex)
        .is_some_and(|sig| super::anf_interpreter::is_strict_der_signature(&sig[..sig.len() - 1]))
}

impl RunarContract {
    /// Create a new RunarContract from an artifact and constructor arguments.
    pub fn new(artifact: RunarArtifact, constructor_args: Vec<SdkValue>) -> Self {
        Self::new_inner(artifact, constructor_args, true)
    }

    /// `new` with the ByteString-family arg check switchable. `from_utxo`
    /// passes `false`: `restore_constructor_args` fills params that have no
    /// constructor slot with an `Int(0)` placeholder, which is an internal
    /// value, not user input (N-330). `false` also marks a restore for the
    /// F-0182 state seeding: unseedable state fields are skipped, not
    /// refused, because `from_utxo` overwrites the state from the chain.
    fn new_inner(artifact: RunarArtifact, constructor_args: Vec<SdkValue>, validate_byte_strings: bool) -> Self {
        let expected = artifact.abi.constructor.params.len();
        if constructor_args.len() != expected {
            panic!(
                "RunarContract: expected {} constructor args for {}, got {}",
                expected, artifact.contract_name, constructor_args.len()
            );
        }

        if validate_byte_strings {
            check_byte_string_ctor_args(&artifact, &constructor_args);
            // F-0162: numeric / boolean params take native values; Auto is refused for every type.
            for (param, arg) in artifact.abi.constructor.params.iter().zip(&constructor_args) {
                if let Some(problem) = typed_arg_problem(&param.param_type, arg, true) {
                    panic!(
                        "RunarContract: constructor arg '{}' ({}) of {} {}",
                        param.name, param.param_type, artifact.contract_name, problem
                    );
                }
            }
            check_pq_pub_key_ctor_args(&artifact, &constructor_args);
        }

        // Initialize state from constructor args for stateful contracts.
        // F-0182: a field with initial_value takes its compile-time default;
        // any other field is seeded from constructor_args[ctor_param_index],
        // the compiler-declared argument position. Neither `index` (a
        // declaration position that counts initialized properties) nor a name
        // match (the constructor parameter may be named differently, e.g.
        // "initialHash" -> "rollingHash", or cross another property)
        // identifies the argument, so a field carrying neither is refused
        // rather than guessed. A restore (validate_byte_strings == false:
        // from_utxo / from_txid) replaces the whole state with what it decodes
        // from the chain, so it seeds what it can and refuses nothing.
        let restoring = !validate_byte_strings;
        let mut state = HashMap::new();
        if let Some(ref state_fields) = artifact.state_fields {
            for field in state_fields {
                // "Both" is checked before the FixedArray branch so the rule
                // is the same for every field shape (and in every tier).
                if field.initial_value.is_some() && field.ctor_param_index.is_some() {
                    if !restoring {
                        panic!(
                            "RunarContract: state field '{}' of {} carries both initialValue and \
                             ctorParamIndex; the artifact is malformed",
                            field.name, artifact.contract_name
                        );
                    }
                    continue;
                }
                if field.fixed_array.is_some() {
                    if let Some(ref init_val) = field.initial_value {
                        if let Some(v) = revive_initial_value(&artifact, field, init_val, restoring) {
                            state.insert(field.name.clone(), v);
                        }
                    } else if !restoring {
                        // A constructor parameter can never be a FixedArray, so
                        // no constructor argument can seed one.
                        panic!(
                            "RunarContract: FixedArray state field '{}' of {} has no array initialValue; \
                             a constructor parameter cannot be a FixedArray, so no constructor argument can seed it",
                            field.name, artifact.contract_name
                        );
                    }
                    continue;
                }
                match state_field_seed(field, constructor_args.len()) {
                    Ok(None) => {
                        // Property has a compile-time default value.
                        // Revive BigInt strings ("0n") that occur when artifacts
                        // are loaded via plain JSON import (without a BigInt reviver).
                        let init_val = field.initial_value.as_ref().expect("seed: initial_value present");
                        if let Some(v) = revive_initial_value(&artifact, field, init_val, restoring) {
                            state.insert(field.name.clone(), v);
                        }
                    }
                    Ok(Some(arg_idx)) => {
                        state.insert(field.name.clone(), constructor_args[arg_idx].clone());
                    }
                    Err(problem) => {
                        if !restoring {
                            panic!(
                                "RunarContract: state field '{}' of {} {}",
                                field.name, artifact.contract_name, problem
                            );
                        }
                    }
                }
            }
        }

        RunarContract {
            artifact,
            constructor_args,
            state,
            code_script: None,
            inscription: None,
            current_utxo: None,
            connected_provider: None,
            connected_signer: None,
            prev_out_scripts: HashMap::new(),
            serialised_outputs: None,
        }
    }

    // -----------------------------------------------------------------------
    // UTXO access
    // -----------------------------------------------------------------------

    /// Returns the current UTXO tracked by this contract, if any.
    pub fn get_utxo(&self) -> Option<&Utxo> {
        self.current_utxo.as_ref()
    }

    // -----------------------------------------------------------------------
    // Connection
    // -----------------------------------------------------------------------

    /// Store a provider and signer on this contract so they don't need to be
    /// passed to every `deploy()` and `call()` invocation.
    pub fn connect(&mut self, provider: Box<dyn Provider>, signer: Box<dyn Signer>) {
        self.connected_provider = Some(provider);
        self.connected_signer = Some(signer);
    }

    // -----------------------------------------------------------------------
    // Intent-intrinsic witness values
    // -----------------------------------------------------------------------

    /// Supply the prev-output locking-script witness for input `input_index`.
    /// Required for methods that call `extractPrevOutputScript(input_index)`,
    /// which the compiler lowers into an auto-injected
    /// `_prevOutScript_<input_index>` ABI param.
    pub fn set_prev_out_script(&mut self, input_index: usize, bytes_hex: &str) -> Result<(), String> {
        let normalized = normalize_witness_hex(bytes_hex)?;
        self.prev_out_scripts.insert(input_index, normalized);
        Ok(())
    }

    /// `&[u8]`-input convenience overload of `set_prev_out_script`.
    pub fn set_prev_out_script_bytes(&mut self, input_index: usize, bytes: &[u8]) {
        let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        self.prev_out_scripts.insert(input_index, hex);
    }

    /// Supply the serialised-outputs witness for the current call. Required
    /// for methods that call `requireOutputP2PKH(...)`, which the compiler
    /// lowers into an auto-injected `_serialisedOutputs` ABI param.
    pub fn set_serialised_outputs(&mut self, bytes_hex: &str) -> Result<(), String> {
        let normalized = normalize_witness_hex(bytes_hex)?;
        self.serialised_outputs = Some(normalized);
        Ok(())
    }

    /// `&[u8]`-input convenience overload of `set_serialised_outputs`.
    pub fn set_serialised_outputs_bytes(&mut self, bytes: &[u8]) {
        let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        self.serialised_outputs = Some(hex);
    }

    /// Build the trailing witness-hex for the auto-injected intent-intrinsic
    /// params of a method, in ABI order (`_prevOutScript_*` first, then
    /// `_serialisedOutputs`). Returns `WitnessValueMissingError` (boxed into
    /// the SDK's `String` error currency) for any auto-injected param the
    /// caller hasn't supplied via `set_prev_out_script` /
    /// `set_serialised_outputs`.
    fn build_intent_witness_hex(&self, method: &AbiMethod) -> Result<String, String> {
        let mut hex_out = String::new();
        for p in &method.params {
            if let Some(rest) = p.name.strip_prefix("_prevOutScript_") {
                let idx: usize = rest.parse().map_err(|_| {
                    format!("malformed auto-injected param name '{}'", p.name)
                })?;
                let val = self.prev_out_scripts.get(&idx).ok_or_else(|| {
                    String::from(WitnessValueMissingError {
                        param_name: p.name.clone(),
                        method_name: method.name.clone(),
                        contract_name: self.artifact.contract_name.clone(),
                    })
                })?;
                hex_out.push_str(&encode_push_data(val));
            } else if p.name == "_serialisedOutputs" {
                let val = self.serialised_outputs.as_ref().ok_or_else(|| {
                    String::from(WitnessValueMissingError {
                        param_name: p.name.clone(),
                        method_name: method.name.clone(),
                        contract_name: self.artifact.contract_name.clone(),
                    })
                })?;
                hex_out.push_str(&encode_push_data(val));
            }
        }
        Ok(hex_out)
    }

    /// Move the connected provider and signer out of `self` for the duration
    /// of one call, so the callee can borrow `self` mutably without aliasing
    /// them. The caller MUST hand both back through `restore_connected` on
    /// every return path. Nothing is taken unless both are connected.
    fn take_connected(&mut self) -> Result<(Box<dyn Provider>, Box<dyn Signer>), String> {
        if self.connected_provider.is_none() {
            return Err("No provider connected. Call connect() first.".to_string());
        }
        match (self.connected_provider.take(), self.connected_signer.take()) {
            (Some(provider), Some(signer)) => Ok((provider, signer)),
            (provider, signer) => {
                self.connected_provider = provider;
                self.connected_signer = signer;
                Err("No signer connected. Call connect() first.".to_string())
            }
        }
    }

    fn restore_connected(&mut self, provider: Box<dyn Provider>, signer: Box<dyn Signer>) {
        self.connected_provider = Some(provider);
        self.connected_signer = Some(signer);
    }

    /// Deploy using the connected provider and signer.
    pub fn deploy_connected(&mut self, options: &DeployOptions) -> Result<(String, TransactionData), String> {
        let (mut provider, signer) = self.take_connected()?;
        let result = self.deploy_inner(&mut *provider, &*signer, options);
        self.restore_connected(provider, signer);
        result
    }

    /// Call a method using the connected provider and signer.
    pub fn call_connected(
        &mut self,
        method_name: &str,
        args: &[SdkValue],
        options: Option<&CallOptions>,
    ) -> Result<(String, TransactionData), String> {
        let (mut provider, signer) = self.take_connected()?;
        let result = self.call_inner(&mut *provider, &*signer, method_name, args, options);
        self.restore_connected(provider, signer);
        result
    }

    /// Prepare a method call using the connected provider and signer.
    pub fn prepare_call_connected(
        &mut self,
        method_name: &str,
        args: &[SdkValue],
        options: Option<&CallOptions>,
    ) -> Result<PreparedCall, String> {
        let (mut provider, signer) = self.take_connected()?;
        let result = self.prepare_call(method_name, args, &mut *provider, &*signer, options);
        self.restore_connected(provider, signer);
        result
    }

    /// Finalize a prepared call using the connected provider.
    pub fn finalize_call_connected(
        &mut self,
        prepared: &PreparedCall,
        signatures: &HashMap<usize, String>,
    ) -> Result<(String, TransactionData), String> {
        let mut provider = self.connected_provider.take().ok_or_else(|| {
            "No provider connected. Call connect() first.".to_string()
        })?;
        let result = self.finalize_call(prepared, signatures, &mut *provider);
        self.connected_provider = Some(provider);
        result
    }

    // -----------------------------------------------------------------------
    // Deployment
    // -----------------------------------------------------------------------

    /// Deploy the contract by creating a UTXO with the locking script.
    ///
    /// Returns a tuple of (txid, Transaction).
    pub fn deploy(
        &mut self,
        provider: &mut dyn Provider,
        signer: &dyn Signer,
        options: &DeployOptions,
    ) -> Result<(String, TransactionData), String> {
        self.deploy_inner(provider, signer, options)
    }

    fn deploy_inner(
        &mut self,
        provider: &mut dyn Provider,
        signer: &dyn Signer,
        options: &DeployOptions,
    ) -> Result<(String, TransactionData), String> {
        // F-0072: the coins that pay are the funding signer's, so look them up
        // at its address and never guess who gets the change.
        super::script_utils::require_change_address(
            "RunarContract.deploy", &options.funding_signer, &options.change_address,
        )?;
        let funding_signer: &dyn Signer = options
            .funding_signer
            .as_ref()
            .map(|fs| fs.as_signer())
            .unwrap_or(signer);
        let address = funding_signer.get_address()?;
        let change_address = options
            .change_address
            .as_deref()
            .unwrap_or(&address);
        super::test_key_guard::assert_no_published_test_key(
            provider.get_network(), &address, change_address, &format!("{}.deploy", self.artifact.contract_name),
        )?;
        // N-051: a malformed `codePartLenSlots` descriptor is an error here,
        // before any funds move, not a panic inside `get_locking_script`.
        if self.code_script.is_none() {
            self.try_build_code_script()?;
        }
        let locking_script = self.get_locking_script();

        // DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        assert_script_hex_under_limit(
            &locking_script, MAX_SCRIPT_BYTES,
            &format!("{}.deploy", self.artifact.contract_name),
        )?;

        // R-062: and refuse to fund a script reaching a builtin the compiler
        // does not claim is sound unless the caller says so here, in the same
        // breath as the money.
        assert_unsound_primitives_acknowledged(
            &self.artifact,
            &options.acknowledge_unsound,
            &format!("{}.deploy", self.artifact.contract_name),
        )?;

        // Fetch fee rate and funding UTXOs
        let fee_rate = provider.get_fee_rate()?;
        let all_utxos = provider.get_utxos(&address)?;
        if all_utxos.is_empty() {
            return Err(format!(
                "RunarContract.deploy: no UTXOs found for address {}",
                address
            ));
        }
        let utxos = select_utxos(&all_utxos, options.satoshis, locking_script.len() / 2, Some(fee_rate), 0, 0);

        // Build the deploy transaction
        let change_script = super::script_utils::try_build_p2pkh_script(change_address)?;
        let (tx_hex, input_count) = build_deploy_transaction(
            &locking_script,
            &utxos,
            options.satoshis,
            change_address,
            &change_script,
            Some(fee_rate),
        )?;

        // Sign all inputs. Funding inputs are signed by funding_signer when set
        // (issue #134): the deploy signer may not own the funding coins.
        // Defaults to the connected signer.
        let mut signed_tx = tx_hex;
        for i in 0..input_count {
            let utxo = &utxos[i];
            let sig = funding_signer.sign(&signed_tx, i, &utxo.script, utxo.satoshis, None)?;
            let pub_key = funding_signer.get_public_key()?;
            // Build P2PKH unlocking script: <sig> <pubkey>
            let unlock_script = format!("{}{}", encode_push_data(&sig), encode_push_data(&pub_key));
            signed_tx = insert_unlocking_script(&signed_tx, i, &unlock_script)?;
        }

        // Broadcast
        let bsv_tx = hex_to_bsv_tx(&signed_tx)?;
        let txid = provider.broadcast(&bsv_tx)?;

        // Track the deployed UTXO
        self.current_utxo = Some(Utxo {
            txid: txid.clone(),
            output_index: 0,
            satoshis: options.satoshis,
            script: locking_script.clone(),
        });

        let tx = provider.get_transaction(&txid).unwrap_or_else(|_| {
            // Fallback: construct a minimal transaction from what we know
            TransactionData {
                txid: txid.clone(),
                version: 1,
                inputs: vec![],
                outputs: vec![TxOutput {
                    satoshis: options.satoshis,
                    script: locking_script,
                }],
                locktime: 0,
                raw: Some(signed_tx),
            }
        });

        Ok((txid, tx))
    }

    // -----------------------------------------------------------------------
    // Method invocation
    // -----------------------------------------------------------------------

    /// Call a public method on the contract (spend the UTXO).
    ///
    /// For stateful contracts, a new UTXO is created with the updated state.
    /// Returns a tuple of (txid, Transaction).
    pub fn call(
        &mut self,
        method_name: &str,
        args: &[SdkValue],
        provider: &mut dyn Provider,
        signer: &dyn Signer,
        options: Option<&CallOptions>,
    ) -> Result<(String, TransactionData), String> {
        self.call_inner(provider, signer, method_name, args, options)
    }

    fn call_inner(
        &mut self,
        provider: &mut dyn Provider,
        signer: &dyn Signer,
        method_name: &str,
        args: &[SdkValue],
        options: Option<&CallOptions>,
    ) -> Result<(String, TransactionData), String> {
        let prepared = self.prepare_call(method_name, args, provider, signer, options)?;
        let mut signatures = HashMap::new();
        let contract_utxo = prepared.contract_utxo.clone();
        for &idx in &prepared.sig_indices {
            // Stateful contracts: checkPreimage is auto-injected at method
            // entry, so the user checkSig executes AFTER the OP_CODESEPARATOR —
            // the sighash must be computed over the subscript trimmed at that
            // separator. Issue #42: the trim must land at the *real* on-chain
            // codesep byte position, which `get_code_sep_index` now recovers via
            // `find_codesep_offsets`.
            // Stateless contracts: the user controls statement order and may
            // place checkSig BEFORE the codesep (e.g. CovenantVault) — those
            // must use the FULL script, so the trim stays gated on the parent
            // class. A stateful contract with ZERO mutable fields (empty
            // state_fields) still injects checkPreimage at entry, so the trim
            // is gated on `parent_stateful` (artifact parent_class), NOT
            // `is_stateful` (issue #44).
            // F-0204: that is the rule for an artifact without
            // `script_code_params`; with the field, each Sig gets the part the
            // compiler recorded for it.
            let subscript = self.sig_subscript(
                &contract_utxo.script, self.find_method_index(method_name), idx, prepared.sig_sep_idx,
            )?;
            let sig = signer.sign(
                &prepared.tx_hex, 0,
                &subscript, contract_utxo.satoshis, None,
            )?;
            signatures.insert(idx, sig);
        }
        // Not finalize_call: that one checks signatures made outside the SDK,
        // and MockSigner returns a placeholder.
        self.finalize_call_and_commit(&prepared, &signatures, &HashMap::new(), provider)
    }

    // -----------------------------------------------------------------------
    // prepare_call / finalize_call — multi-signer support
    // -----------------------------------------------------------------------

    /// Build the transaction for a method call without signing the primary
    /// contract input's Sig params. Returns a `PreparedCall` containing the
    /// BIP-143 sighash that external signers need, plus opaque internals for
    /// `finalize_call()`.
    ///
    /// P2PKH funding inputs and additional contract inputs ARE signed with the
    /// connected signer. Only the primary contract input's Sig params are left
    /// as 72-byte placeholders.
    pub fn prepare_call(
        &mut self,
        method_name: &str,
        args: &[SdkValue],
        provider: &mut dyn Provider,
        signer: &dyn Signer,
        options: Option<&CallOptions>,
    ) -> Result<PreparedCall, String> {
        // D12 SDK-F1/F2: prepare_call never leaves the tracked state changed.
        // The body derives the post-call state into `self.state` (every
        // builder reads it there) and records it in `PreparedCall.state_after`;
        // this snapshot is put back before returning, on success AND on error.
        // finalize_call commits `state_after` only after a successful
        // broadcast, so a failed or abandoned PreparedCall needs no cleanup.
        let state_before = self.state.clone();
        let result = self.prepare_call_inner(method_name, args, provider, signer, options);
        self.state = state_before;
        result
    }

    fn prepare_call_inner(
        &mut self,
        method_name: &str,
        args: &[SdkValue],
        provider: &mut dyn Provider,
        signer: &dyn Signer,
        options: Option<&CallOptions>,
    ) -> Result<PreparedCall, String> {

        // Validate method exists
        let method = self.find_method(method_name).ok_or_else(|| {
            format!(
                "RunarContract.prepareCall: method '{}' not found in {}",
                method_name, self.artifact.contract_name
            )
        })?;

        // Determine if this is a stateful contract
        let is_stateful = self
            .artifact
            .state_fields
            .as_ref()
            .map_or(false, |f| !f.is_empty());
        // parent_stateful gates ONLY the issue-#42/#44 terminal sighash
        // subscript trim. A StatefulSmartContract with zero mutable fields has
        // empty state_fields yet still injects checkPreimage at method entry,
        // so its user checkSig runs after the OP_CODESEPARATOR. parent_class is
        // the authoritative signal; fall back to is_stateful for older artifacts.
        let parent_stateful = match self.artifact.parent_class.as_deref() {
            Some(pc) => pc == "StatefulSmartContract",
            None => is_stateful,
        };

        // For stateful contracts, the compiler injects implicit params into every
        // public method's ABI (SigHashPreimage, and for state-mutating methods:
        // _changePKH and _changeAmount). The SDK auto-computes these.
        let method_needs_change = method.params.iter().any(|p| p.name == "_changePKH");
        let method_needs_new_amount = method.params.iter().any(|p| p.name == "_newAmount");
        // N-038: a SIGHASH_SINGLE stateful method continues the contract but
        // takes no `_changePKH` (BIP-143 SINGLE does not commit the change
        // output), so "has a continuation" is read from the ABI's sighash base
        // + isTerminal, not from the change param alone.
        let method_has_continuation = method_needs_change
            || (method.sig_hash_type.map_or(false, |t| (t & 0x1f) == 0x03)
                && method.is_terminal != Some(true));
        // Whether the unlocking script is prefixed with `_codePart`. New
        // artifacts carry the authoritative `uses_code_part` flag (true for
        // continuation builders AND terminal var-length-state readers — issue
        // #100). Older artifacts lack it; fall back to the legacy rule.
        let method_uses_code_part = method.uses_code_part.unwrap_or(method_needs_change);
        // F-1345: a terminal stateful method has no continuation output.
        // Without `terminal_outputs` the contract value goes back to the caller
        // as change; re-creating the contract here would report e.g. a burn
        // that never happened. Options that describe a continuation are
        // refused. An artifact without the flag keeps the continuation: absent
        // also means "not terminal".
        let is_terminal_method = is_stateful && method.is_terminal == Some(true);
        if let (true, Some(o)) = (is_terminal_method, options) {
            let mut unusable: Vec<&str> = Vec::new();
            if o.outputs.as_ref().map_or(false, |v| !v.is_empty()) {
                unusable.push("CallOptions.outputs");
            }
            if o.new_state.as_ref().map_or(false, |m| !m.is_empty()) {
                unusable.push("CallOptions.new_state");
            }
            if o.satoshis.is_some() {
                unusable.push("CallOptions.satoshis");
            }
            if !unusable.is_empty() {
                return Err(format!(
                    "RunarContract.prepareCall: method '{}' is terminal and has no continuation output, \
                     so {} cannot be used. Pass terminal_outputs to choose the outputs, or omit it to \
                     return the contract value as change.",
                    method_name,
                    unusable.join(", ")
                ));
            }
        }
        // Drop auto-injected continuation params AND intent-intrinsic witness
        // params (`_prevOutScript_<i>`, `_serialisedOutputs`) from the
        // user-facing arg count check. Witness values come from
        // set_prev_out_script / set_serialised_outputs, not from the args slice.
        // Shared with the typed-wrapper codegen (F-245).
        let user_params: Vec<&AbiParam> = method
            .params
            .iter()
            .filter(|p| !is_sdk_supplied_param(p, is_stateful))
            .collect();

        if user_params.len() != args.len() {
            return Err(format!(
                "RunarContract.prepareCall: method '{}' expects {} args, got {}",
                method_name,
                user_params.len(),
                args.len()
            ));
        }

        let current_utxo = self.current_utxo.as_ref().ok_or_else(|| {
            "RunarContract.prepareCall: contract is not deployed. Call deploy() or from_txid() first."
                .to_string()
        })?
        .clone();

        // DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        assert_script_hex_under_limit(
            &current_utxo.script, MAX_SCRIPT_BYTES,
            &format!("{}.call({})", self.artifact.contract_name, method_name),
        )?;

        // F-0072: the coins that pay are the funding signer's, so look them up
        // at its address and never guess who gets the change. A call with
        // terminal_outputs looks up no coins and has no change output.
        if let Some(o) = options.filter(|o| o.terminal_outputs.is_none()) {
            super::script_utils::require_change_address(
                "RunarContract.prepareCall", &o.funding_signer, &o.change_address,
            )?;
        }
        let address = match options.and_then(|o| o.funding_signer.as_ref()) {
            Some(fs) => fs.as_signer().get_address()?,
            None => signer.get_address()?,
        };
        let change_address = options
            .and_then(|o| o.change_address.as_deref())
            .unwrap_or(&address);

        // Detect Sig/PubKey/SigHashPreimage/ByteString params that need auto-compute (user passed Auto)
        let mut resolved_args: Vec<SdkValue> = args.to_vec();
        let mut sig_indices: Vec<usize> = Vec::new();
        let mut preimage_index: Option<usize> = None;
        let mut prevouts_indices: Vec<usize> = Vec::new();
        for (i, param) in user_params.iter().enumerate() {
            if matches!(args[i], SdkValue::Auto) {
                if param.param_type == "Sig" {
                    sig_indices.push(i);
                    // 72-byte placeholder
                    resolved_args[i] = SdkValue::Bytes("00".repeat(72));
                } else if param.param_type == "PubKey" {
                    resolved_args[i] = SdkValue::Bytes(signer.get_public_key()?);
                } else if param.param_type == "SigHashPreimage" {
                    preimage_index = Some(i);
                    // Placeholder preimage (will be replaced after tx construction)
                    resolved_args[i] = SdkValue::Bytes("00".repeat(181));
                } else if param.param_type == "ByteString" {
                    if !is_auto_prevouts_param(param) {
                        return Err(auto_non_sig_arg_error("RunarContract::prepare_call", param, i));
                    }
                    prevouts_indices.push(i);
                    // Placeholder sized to estimated input count (1 primary + N extra + 1 funding)
                    let estimated_inputs = 1 + options.and_then(|o| o.additional_contract_inputs.as_ref()).map_or(0, |v| v.len()) + 1;
                    resolved_args[i] = SdkValue::Bytes("00".repeat(36 * estimated_inputs));
                }
            }
            // EmptySig (issue #106) is intentionally NOT handled here: it is not
            // `Auto`, so it is never added to `sig_indices` and never signed. It
            // stays `SdkValue::EmptySig` in `resolved_args` and `encode_arg`
            // emits OP_0 for it.
        }

        // F-0162: numeric / boolean args take native values, and no Auto
        // survives auto-resolution.
        for (i, param) in user_params.iter().enumerate() {
            if let Some(problem) = method_arg_problem(&param.param_type, &resolved_args[i], true) {
                return Err(format!(
                    "RunarContract.prepareCall: method '{}' arg '{}' ({}) {}",
                    method_name, param.name, param.param_type, problem
                ));
            }
        }

        // N-045 (defence in depth): a fixed-width method arg must have its
        // declared width — a covenant may copy it straight into its state.
        for (i, param) in user_params.iter().enumerate() {
            super::state::check_fixed_width_value(
                &resolved_args[i],
                &param.param_type,
                &format!(
                    "RunarContract.prepareCall: method '{}' arg '{}' (index {})",
                    method_name, param.name, i
                ),
            )?;
        }

        // Soft heuristic (issue #106): warn only for likely OR-CHECKSIG
        // (OP_BOOLOR + OP_CHECKSIG), not genuine multi-sig (OP_CHECKMULTISIG).
        if sig_indices.len() >= 2 && is_likely_or_checksig(&self.artifact) {
            eprintln!(
                "runar-sdk: warning: {}.call('{}') has {} auto-signed Sig slots. \
                 If this is an OR-CHECKSIG method, pass SdkValue::EmptySig for the \
                 non-matching branch(es) to satisfy BIP146 NULLFAIL (issue #106).",
                self.artifact.contract_name, method_name, sig_indices.len(),
            );
        }

        // If any param uses SigHashPreimage, or this is a stateful contract,
        // the compiler injects an implicit _opPushTxSig at the beginning of
        // the unlocking script.
        let needs_op_push_tx = preimage_index.is_some() || is_stateful;

        // F-0204: refuse a method no single digest covers before building anything.
        if !sig_indices.is_empty() {
            self.recorded_separator(self.find_method_index(method_name), "Sig", Some(&sig_indices))?;
        }
        // A preimage the caller supplied needs no lookup. A contract with state
        // fields takes none from the caller: the SDK supplies them all.
        let null_preimages: Vec<usize> = (0..args.len())
            .filter(|&i| user_params[i].param_type == "SigHashPreimage" && matches!(args[i], SdkValue::Auto))
            .collect();
        let preimage_slots = if is_stateful { None } else { Some(null_preimages.as_slice()) };
        let recorded =
            self.recorded_separator(self.find_method_index(method_name), "SigHashPreimage", preimage_slots)?;
        recorded.map(|p| self.separator_offset(p)).transpose()?;

        // Compute method selector (needed for both terminal and non-terminal)
        let mut method_selector_hex = String::new();
        if is_stateful {
            let public_methods: Vec<&AbiMethod> = self
                .artifact
                .abi
                .methods
                .iter()
                .filter(|m| m.is_public)
                .collect();
            if public_methods.len() > 1 {
                if let Some(idx) = public_methods.iter().position(|m| m.name == method_name) {
                    method_selector_hex = encode_script_number(idx as i64);
                }
            }
        }

        // Compute change PKH for stateful methods that need it
        // F-0072: with a funding_signer the caller named who gets the change, and
        // the covenant pays it to that pubkey hash (76a914<pkh>88ac).
        let named_change = options
            .filter(|o| o.funding_signer.is_some() && o.change_pub_key.is_none())
            .and_then(|o| o.change_address.as_deref());
        let change_pkh_hex = if let (true, Some(address)) = (is_stateful && method_needs_change, named_change) {
            super::script_utils::try_build_p2pkh_script(address)?[6..46].to_string()
        } else if is_stateful && method_needs_change {
            let change_pub_key_hex = match options.and_then(|o| o.change_pub_key.as_deref()) {
                Some(k) => k.to_string(),
                None => signer.get_public_key()?,
            };
            // F-0613: the change is paid to this hash. A key that is not one
            // hashes to an address nobody can spend from.
            if !matches!(change_pub_key_hex.len(), 66 | 130) || !super::script_utils::is_hex_bytes(&change_pub_key_hex) {
                return Err(format!(
                    "RunarContract.prepareCall: the change public key must be 33 or 65 bytes of hex, got {:?}",
                    change_pub_key_hex
                ));
            }
            let hash = compute_hash160(&super::script_utils::hex_to_bytes(&change_pub_key_hex));
            let pkh_hex = hash.iter().map(|b| format!("{:02x}", b)).collect::<String>();
            // N-426: refuse before any signing/broadcast when the explicit change
            // address is not the key the covenant's _changePKH enforces.
            if let Some(explicit) = options.and_then(|o| o.change_address.as_deref()) {
                if super::script_utils::try_build_p2pkh_script(explicit)?
                    != super::script_utils::build_p2pkh_script(&pkh_hex)
                {
                    return Err(format!(
                        "RunarContract.prepareCall: {}",
                        super::script_utils::change_address_mismatch_message(explicit)
                    ));
                }
            }
            pkh_hex
        } else {
            String::new()
        };

        // Pre-resolve intent-intrinsic witness hex (returns WitnessValueMissingError
        // — converted into the SDK's String error currency — if a
        // `_prevOutScript_<i>` or `_serialisedOutputs` param wasn't set on the
        // contract). Resolving up-front means the error is raised BEFORE any
        // signing / broadcast work, mirroring the script-size guard above.
        let witness_hex = self.build_intent_witness_hex(&method)?;

        // -------------------------------------------------------------------
        // Terminal method path: exact outputs, no funding, no change
        // -------------------------------------------------------------------
        if let Some(ref terminal_outputs) = options.and_then(|o| o.terminal_outputs.as_ref()) {
            return self.prepare_call_terminal(
                method_name, &mut resolved_args, provider, signer,
                options, terminal_outputs, &current_utxo,
                is_stateful, parent_stateful, needs_op_push_tx, method_needs_change, method_uses_code_part,
                &sig_indices, &prevouts_indices, preimage_index, preimage_slots,
                &method_selector_hex, &change_pkh_hex, &witness_hex,
            );
        }

        // -------------------------------------------------------------------
        // Non-terminal path
        // -------------------------------------------------------------------

        // Initial unlocking script (with placeholders). Intent-witness hex is
        // included (in its ABI slot, before the selector — N-412) so size
        // estimation accounts for the witness pushes; the real unlock is
        // rebuilt by build_stateful_unlock below for stateful methods.
        let unlocking_script = if needs_op_push_tx {
            // Prepend placeholder prefix (optionally _codePart + _opPushTxSig) before user args
            format!(
                "{}{}",
                self.build_stateful_prefix(&"00".repeat(72), method_uses_code_part),
                self.build_unlocking_script_with_witness(method_name, &resolved_args, &witness_hex)?,
            )
        } else {
            self.build_unlocking_script_with_witness(method_name, &resolved_args, &witness_hex)?
        };

        let mut new_locking_script: Option<String> = None;
        let mut new_satoshis: Option<i64> = None;

        // Build contract outputs: multi-output (options.outputs) takes priority,
        // then single continuation (options.new_state), then default.
        let extra_contract_utxos: Vec<Utxo> = options
            .and_then(|o| o.additional_contract_inputs.as_ref())
            .cloned()
            .unwrap_or_default();

        // N-227 Part 2 / N-258: the is_stateful branch below builds a REAL
        // per-input unlock (its own OP_PUSH_TX preimage + signed Sig args) for
        // every extra contract input via build_stateful_unlock. The
        // non-stateful branch does the same (N-258) only for a
        // zero-mutable-field StatefulSmartContract whose preimage the SDK
        // derives (parent_stateful and needs_op_push_tx); there each extra
        // input gets its own preimage and Sig. Any other non-stateful call (a
        // plain SmartContract, or a caller-supplied preimage) has no per-input
        // unlock builder, and shipping the SIZING placeholder as the FINAL
        // unlocking script would broadcast an invalid spend for every input
        // after the primary. Fail closed there.
        if !extra_contract_utxos.is_empty() && !is_stateful && !(parent_stateful && needs_op_push_tx) {
            return Err(format!(
                "RunarContract.call({}): additional_contract_inputs is not supported for this \
                 call — only a StatefulSmartContract (with an SDK-derived preimage) builds a real \
                 unlock for each extra contract input; any other path would ship a placeholder \
                 unlock and the resulting tx would be invalid",
                method_name,
            ));
        }

        // D25: a SIGHASH_SINGLE continuation (the default for a contract whose
        // continuation methods are all mutate-only) commits ONE output per
        // input, at that input's index. A call that spends extra contract
        // inputs into the one continuation (a many-to-one merge) is exactly the
        // twin-input shape SINGLE refuses: every extra input would need its own
        // continuation at its own index, so the tx cannot verify. Fail closed
        // before building it. Text shared with the TS reference (contract.ts).
        if !extra_contract_utxos.is_empty()
            && (self.get_sig_hash_type(self.find_method_index(method_name)) & 0x1f) == 0x03
        {
            return Err(format!(
                "RunarContract.call({}): additionalContractInputs cannot be spent into one \
                 continuation by a SIGHASH_SINGLE method (the default for a contract whose continuation \
                 methods are all mutate-only, D25): SINGLE commits each input to its own output at its own \
                 index. Merge with an addOutput method instead (see FungibleToken.merge), or build each \
                 input's continuation with assembleMultiContractCall",
                method_name,
            ));
        }

        let has_multi_output = options
            .and_then(|o| o.outputs.as_ref())
            .map_or(false, |v| !v.is_empty());

        let mut contract_outputs: Option<Vec<ContractOutput>> = None;

        // Resolve data outputs declared via this.addDataOutput(...).
        // Explicit options.data_outputs wins; otherwise run the ANF
        // interpreter to resolve them. Also keep the computed state so
        // the block below doesn't have to re-run the interpreter.
        let mut resolved_data_outputs: Vec<ContractOutput> = Vec::new();
        let mut auto_computed_state: Option<HashMap<String, SdkValue>> = None;
        // State-class outputs (state continuation + raw) in SOURCE order, from
        // the ANF interpreter. Empty for methods that emit no
        // `this.addRawOutput(...)` (finding G1) — the raw-output branch below is
        // a no-op in that case.
        let mut anf_ordered_outputs: Vec<anf_interpreter::OrderedOutputEntry> = Vec::new();
        if is_stateful {
            if let Some(ref anf) = self.artifact.anf {
                let named_args = build_named_args(&user_params, &resolved_args);
                // FAIL CLOSED (NEW-006). The legacy behaviour was to swallow
                // this and build the continuation from the CURRENT state, which
                // the covenant's hashOutputs binding then rejects — a silent
                // "your call cannot be broadcast", plus silent loss of the
                // method's data / raw outputs. The interpreter is the only
                // thing that knows this method's post-state and its
                // addDataOutput/addRawOutput payloads, so there is nothing to
                // fall back TO: an explicit `new_state` covers only the state
                // field and still leaves the outputs missing.
                // The interpreter knows only the EXPANDED scalar property
                // names, so a grouped FixedArray entry has to be spread over
                // its synthetic leaves first — see `flatten_fixed_array_state`.
                let empty_fields: Vec<StateField> = Vec::new();
                let state_fields: &[StateField] = self
                    .artifact
                    .state_fields
                    .as_deref()
                    .unwrap_or(&empty_fields);
                let flat_state = flatten_fixed_array_state(&self.state, state_fields);
                // F-024 (R14): a default single-output continuation reads its
                // own satoshis (`continuationAmount()` = `_newAmount`) and the
                // spent UTXO's (`extractAmount(txPreimage)`); both are known
                // before the tx is built, and the state the script re-derives
                // must match.
                let mut interp_args = named_args.clone();
                if let Some(utxo) = self.current_utxo.as_ref() {
                    interp_args.insert("txPreimage".to_string(), SdkValue::Int(utxo.satoshis));
                    if method_needs_new_amount {
                        // Same rule the continuation output is sized by below
                        // (no addOutput here, so no ANF-recorded amounts).
                        let names: Vec<&str> = user_params.iter().map(|p| p.name.as_str()).collect();
                        let new_sats = resolve_continuation_satoshis(
                            &names, &resolved_args, options.and_then(|o| o.satoshis), &[], utxo.satoshis,
                        );
                        interp_args.insert("_newAmount".to_string(), SdkValue::Int(new_sats));
                    }
                }
                // R67: extractScriptCode(txPreimage) gets the contract's OWN
                // real codePart (post-OP_CODESEPARATOR, CompactSize-prefixed
                // exactly as the BIP-143 preimage carries it) instead of the
                // historical empty dummy, so a method like
                // FungibleToken::merge that inspects its own scriptCode
                // during off-chain state derivation sees realistic bytes
                // rather than aborting substr on an empty value.
                // get_code_sep_index is the SAME call every other signing
                // path uses to trim the codePart to the post-separator
                // subscript.
                // N-189: trim the SPENT UTXO's locking script (the subscript
                // the primary input's preimage signs), not the bare codePart
                // — BIP-143's scriptCode carries the `OP_RETURN <state>` tail.
                let utxo_script_hex = current_utxo.script.as_str();
                let method_index = self.find_method_index(method_name);
                let code_sep_idx = self.get_code_sep_index(method_index, preimage_slots);
                let script_code_body = if code_sep_idx >= 0 {
                    &utxo_script_hex[(code_sep_idx as usize + 1) * 2..]
                } else {
                    utxo_script_hex
                };
                let script_code_hex = format!(
                    "{}{}",
                    compact_size_hex(script_code_body.len() / 2),
                    script_code_body,
                );
                // D2: extractLocktime / extractSequence / extractOutpoint read
                // the fields of the transaction this call builds -- the same
                // locktime and input sequence build_call_transaction puts on it,
                // and input 0's outpoint (the spent contract UTXO).
                let tx_locktime = options.and_then(|o| o.locktime);
                let tx_sequence = resolve_input_sequence(
                    tx_locktime, options.and_then(|o| o.sequence),
                );
                let outpoint_hex = if current_utxo.txid.len() == 64 {
                    let mut le: String = (0..32).rev().map(|i| &current_utxo.txid[i * 2..i * 2 + 2]).collect();
                    for b in current_utxo.output_index.to_le_bytes() {
                        le.push_str(&format!("{:02x}", b));
                    }
                    Some(le)
                } else {
                    None
                };
                let tx_fields = anf_interpreter::TxFields {
                    script_code: Some(script_code_hex),
                    locktime: Some(tx_locktime.unwrap_or(0) as i64),
                    sequence: Some(tx_sequence as i64),
                    outpoint: outpoint_hex,
                    version: Some(call_tx_version(&self.artifact, method_name) as i64),
                };
                let (state, data_outs, _raw_outs, ordered_outs) =
                    anf_interpreter::compute_new_state_and_data_outputs_with_tx_fields(
                        anf, method_name, &flat_state, &interp_args,
                        &self.constructor_args, &tx_fields,
                    )
                    .map_err(|e| {
                        format!(
                            "RunarContract.call('{}'): the ANF interpreter could not evaluate \
                             the method body, so the state continuation and data outputs this \
                             call would commit cannot be derived. Refusing to broadcast a \
                             transaction built from the pre-call state. Cause: {}",
                            method_name, e
                        )
                    })?;
                // ...and the post-state comes back under those same
                // synthetic names. `serialize_state` reads a FixedArray field
                // from its GROUPED entry ONLY, so without regrouping the
                // continuation commits the pre-call array and the covenant's
                // hashOutputs binding rejects the spend.
                auto_computed_state = Some(regroup_fixed_array_state(&state, state_fields));
                anf_ordered_outputs = ordered_outs;
                resolved_data_outputs = data_outs.into_iter().map(|d| ContractOutput {
                    script: d.script,
                    satoshis: d.satoshis,
                }).collect();
            }
        }
        if let Some(explicit) = options.and_then(|o| o.data_outputs.as_ref()) {
            resolved_data_outputs = explicit.iter().map(|d| ContractOutput {
                script: d.script.clone(),
                satoshis: d.satoshis,
            }).collect();
        }

        // D25: a bind-class contract's every continuation carries the hidden
        // `_spentOutpointHash` = sha256(outpoint this input spends), which the
        // covenant writes itself. A caller-supplied state (CallOptions.outputs /
        // new_state) cannot be expected to know it — left out, serialize_state
        // refuses; copied from state(), it is the PREVIOUS outpoint's hash and
        // the covenant rejects the spend. No other value can ever validate, so
        // it is ALWAYS overwritten here, whatever the caller passed.
        let outpoint_binding: Option<String> = if is_stateful
            && self
                .artifact
                .state_fields
                .as_ref()
                .and_then(|f| f.iter().max_by_key(|f| f.index))
                .map_or(false, |f| f.name == TWIN_BINDING_FIELD)
        {
            Some(spent_outpoint_hash(&current_utxo).ok_or_else(|| {
                format!(
                    "RunarContract.call({}): contract UTXO txid {:?} is not 32 bytes of hex",
                    method_name, current_utxo.txid
                )
            })?)
        } else {
            None
        };
        let with_outpoint_binding = |st: &HashMap<String, SdkValue>| -> HashMap<String, SdkValue> {
            let mut out = st.clone();
            if let Some(ref b) = outpoint_binding {
                out.insert(TWIN_BINDING_FIELD.to_string(), SdkValue::Bytes(b.clone()));
            }
            out
        };

        if is_stateful && has_multi_output {
            // Multi-output: build a locking script for each output
            // N-075: get_code_part_hex() carries the inscription envelope, as the
            // single-output path's get_locking_script() does.
            let code_script = self.get_code_part_hex();
            let state_fields = self.artifact.state_fields.as_ref().unwrap();
            let outputs = options.unwrap().outputs.as_ref().unwrap();
            contract_outputs = Some(
                outputs.iter().map(|out| {
                    let state_hex = serialize_state(state_fields, &with_outpoint_binding(&out.state));
                    ContractOutput {
                        script: format!("{}6a{}", code_script, state_hex),
                        satoshis: out.satoshis,
                    }
                }).collect()
            );
            // F-0448: outputs[0] is the tracked continuation, so its state is
            // the next state.
            let tracked_state = with_outpoint_binding(&outputs[0].state);
            self.merge_state(tracked_state);
        } else if is_stateful && !is_terminal_method {
            // For single-output continuations, the on-chain script uses the input amount
            // (extracted from the preimage). The SDK output must match.
            //
            // R3 fix: when the method declares `outputSatoshis` as an EXPLICIT
            // public user param (e.g. EnergyTag.transfer/split/retire), the
            // contract body uses that value as the continuation output's
            // satoshi amount via `addOutput(outputSatoshis, ...)`. The compiler
            // lowers that into a `hashOutputs` preimage check parameterized on
            // the user-supplied value — so the SDK MUST emit an output with
            // that exact satoshi count or OP_HASH256(serialize(output)) ≠
            // committed hash, OP_EQUALVERIFY fails post-broadcast, ARC HTTP 461.
            //
            // Resolution order (highest priority first):
            //   1. `CallOptions.satoshis` (caller override)
            //   2. User's `outputSatoshis` arg at `resolved_args[user_params position]`
            //      when the method declares it as a public param
            //   3. A single explicit `this.addOutput(<sats>, ...)` recorded by
            //      the ANF interpreter (`anf_ordered_outputs`) — one State entry,
            //      no raw output. Generalizes finding G1 (which read the same
            //      satoshis only on the raw-output-present branch) to the no-raw
            //      single-continuation path.
            //   4. Legacy fallback to `current_utxo.satoshis`
            //
            // Methods with no explicit addOutput (auto-injected continuation)
            // keep the legacy fallback.
            let user_param_names: Vec<&str> =
                user_params.iter().map(|p| p.name.as_str()).collect();
            new_satoshis = Some(resolve_continuation_satoshis(
                &user_param_names,
                &resolved_args,
                options.and_then(|o| o.satoshis),
                &anf_ordered_outputs,
                current_utxo.satoshis,
            ));
            // Apply new state values before building the continuation output.
            // Explicit newState takes priority (backward compat); otherwise
            // auto-compute from ANF IR if available.
            if let Some(new_state) = options.and_then(|o| o.new_state.as_ref()) {
                self.merge_state(with_outpoint_binding(new_state));
            } else if method_has_continuation {
                if let Some(computed) = auto_computed_state.take() {
                    self.merge_state(computed);
                }
            }
            new_locking_script = Some(self.get_locking_script());
            // DoS-bound: also reject pathological continuation scripts BEFORE broadcast.
            if let Some(ref nls) = new_locking_script {
                assert_script_hex_under_limit(
                    nls, MAX_SCRIPT_BYTES,
                    &format!("{}.call({}).continuation", self.artifact.contract_name, method_name),
                )?;
            }
        }

        // Finding G1: a method that calls `this.addRawOutput(...)` folds the raw
        // output(s) into the covenant's continuation hashOutputs IN SOURCE ORDER,
        // interleaved with the state continuation `this.addOutput(...)`. The
        // single-continuation branch above only builds the state continuation, so
        // the built tx's outputs would mismatch hashOutputs and input 0's
        // OP_VERIFY would reject. Rebuild an ORDERED `contract_outputs` from the
        // interpreter's source-ordered output list. Purely additive: absent raw
        // outputs this branch is a no-op and existing behavior is untouched.
        if is_stateful
            && anf_ordered_outputs
                .iter()
                .any(|o| o.kind == anf_interpreter::OrderedOutputKind::Raw)
        {
            let state_count = anf_ordered_outputs
                .iter()
                .filter(|o| o.kind == anf_interpreter::OrderedOutputKind::State)
                .count();
            // Fail closed. The covenant machinery below threads exactly one
            // continuation script/amount, so multi-output calls, multiple
            // continuations, or a missing continuation script are not
            // representable — throw rather than silently drop outputs and strand
            // the funds.
            if has_multi_output
                || state_count >= 2
                || (state_count == 1 && new_locking_script.is_none())
            {
                return Err(format!(
                    "RunarContract.call('{}'): cannot build a transaction that interleaves \
                     raw outputs with {} state continuations; the SDK currently supports raw \
                     outputs alongside a single state continuation only (finding G1).",
                    method_name, state_count,
                ));
            }
            let nls = new_locking_script.clone();
            contract_outputs = Some(
                anf_ordered_outputs
                    .iter()
                    .map(|o| match o.kind {
                        anf_interpreter::OrderedOutputKind::Raw => ContractOutput {
                            script: o.script.clone().unwrap_or_default(),
                            satoshis: o.satoshis,
                        },
                        anf_interpreter::OrderedOutputKind::State => ContractOutput {
                            script: nls.clone().unwrap_or_default(),
                            satoshis: o.satoshis,
                        },
                    })
                    .collect(),
            );
            // Keep the preimage's newAmount (build_stateful_unlock) in step with
            // the continuation output's sats — `this.addOutput(0, ...)` makes it
            // 0, not the input value the single-continuation branch defaulted to.
            if state_count == 1 {
                if let Some(state_entry) = anf_ordered_outputs
                    .iter()
                    .find(|o| o.kind == anf_interpreter::OrderedOutputKind::State)
                {
                    new_satoshis = Some(state_entry.satoshis);
                }
            }
        } else if is_stateful && !has_multi_output {
            // F-0456: the single-continuation branch above can only build one of
            // two or more `addOutput` continuations, and the covenant commits to
            // all of them.
            let state_count = anf_ordered_outputs.len();
            if state_count >= 2 {
                return Err(format!(
                    "RunarContract.call('{}'): the method emits {} state continuations, but \
                     without CallOptions.outputs the SDK builds only one and the covenant \
                     would reject the spend. Pass CallOptions.outputs with one entry per \
                     addOutput, in source order.",
                    method_name, state_count,
                ));
            }
        }

        // Fetch fee rate and funding UTXOs for all contract types.
        // For stateful contracts with change output support, the change output
        // is verified by the on-chain script (hashOutputs check).
        let fee_rate = provider.get_fee_rate()?;
        let change_script_str = super::script_utils::try_build_p2pkh_script(change_address)?;
        // D12 SDK-F3: a UTXO-lookup failure is an error, not "no funding" (which
        // built a zero-fee spend).
        let all_funding_utxos = provider.get_utxos(&address)?;
        // Filter out every contract UTXO this tx spends (the primary and any
        // additional_contract_inputs) from funding UTXOs to avoid duplicate
        // inputs (F-045: a merge's second token UTXO listed at the same
        // address was picked as a P2PKH funding input too).
        let candidate_funding_utxos: Vec<Utxo> = all_funding_utxos
            .into_iter()
            .filter(|u| !(u.txid == current_utxo.txid && u.output_index == current_utxo.output_index))
            .filter(|u| !extra_contract_utxos.iter().any(|x| x.txid == u.txid && x.output_index == u.output_index))
            .collect();

        // Resolve per-input args for additional contract inputs (same Sig/PubKey/ByteString handling as primary args)
        let resolved_per_input_args: Option<Vec<Vec<SdkValue>>> =
            match options.and_then(|o| o.additional_contract_input_args.as_ref()) {
                None => None,
                Some(per_input) => {
                    let mut all: Vec<Vec<SdkValue>> = Vec::with_capacity(per_input.len());
                    for input_args in per_input.iter() {
                        let mut resolved = input_args.clone();
                        for (i, param) in user_params.iter().enumerate() {
                            if i < resolved.len() && matches!(resolved[i], SdkValue::Auto) {
                                if param.param_type == "Sig" {
                                    resolved[i] = SdkValue::Bytes("00".repeat(72));
                                } else if param.param_type == "PubKey" {
                                    // Use the same resolved pubkey as the primary args
                                    resolved[i] = resolved_args[i].clone();
                                } else if param.param_type == "ByteString" {
                                    if !is_auto_prevouts_param(param) {
                                        return Err(auto_non_sig_arg_error(
                                            "RunarContract::prepare_call (additional contract input)",
                                            param,
                                            i,
                                        ));
                                    }
                                    let estimated_inputs = 1 + options.and_then(|o| o.additional_contract_inputs.as_ref()).map_or(0, |v| v.len()) + 1;
                                    resolved[i] = SdkValue::Bytes("00".repeat(36 * estimated_inputs));
                                }
                            }
                            // F-0162: numeric / boolean args take native values.
                            if let Some(problem) = resolved.get(i).and_then(|v| method_arg_problem(&param.param_type, v, false)) {
                                return Err(format!(
                                    "RunarContract.prepareCall (additional contract input): method '{}' arg '{}' ({}) {}",
                                    method_name, param.name, param.param_type, problem
                                ));
                            }
                        }
                        all.push(resolved);
                    }
                    Some(all)
                }
            };

        // Build placeholder unlocking scripts for merge inputs (witness_hex
        // suffixed for sizing — build_stateful_unlock builds the real scripts).
        // Computed BEFORE funding coin-selection so their byte sizes feed the
        // funding fee estimate (findings C2 / C15 below).
        let extra_unlock_placeholders: Vec<String> = extra_contract_utxos.iter().enumerate().map(|(i, _)| {
            let args_for_placeholder = resolved_per_input_args.as_ref()
                .and_then(|v| v.get(i))
                .unwrap_or(&resolved_args);
            format!(
                "{}{}{}",
                self.build_stateful_prefix(&"00".repeat(72), method_uses_code_part),
                self.build_unlocking_script(method_name, args_for_placeholder).unwrap_or_default(),
                witness_hex,
            )
        }).collect();

        // Coin selection for funding inputs (issue #133): don't sweep the whole
        // wallet. Compute how much the funding must cover — the contract's own
        // input value already offsets the contract/data outputs — and pick the
        // smallest largest-first set via select_utxos (the strategy deploy uses).
        let contract_output_base: i64 = match &contract_outputs {
            Some(cos) => cos.iter().map(|o| o.satoshis).sum(),
            None => new_satoshis.unwrap_or(0),
        };
        let contract_output_sats =
            contract_output_base + resolved_data_outputs.iter().map(|o| o.satoshis).sum::<i64>();
        let contract_input_sats =
            current_utxo.satoshis + extra_contract_utxos.iter().map(|u| u.satoshis).sum::<i64>();
        let funding_target = (contract_output_sats - contract_input_sats).max(0);
        // Fee sizing hint for select_utxos: the continuation script length
        // (falls back to the first multi-output script, else 0 for stateless).
        let funding_lock_len = new_locking_script
            .as_ref()
            .map(|s| s.len())
            .or_else(|| contract_outputs.as_ref().and_then(|c| c.first()).map(|o| o.script.len()))
            // A terminal method has no continuation, but its unlock still
            // carries a preimage (and maybe codePart) as long as the spent
            // script (F-1345).
            .unwrap_or(if is_terminal_method { current_utxo.script.len() } else { 0 })
            / 2;
        // C2: contract-input unlock bytes. select_utxos / estimate_deploy_fee
        // otherwise model ONLY the funding inputs (148-byte P2PKH each) +
        // continuation + change — they are blind to the contract input(s) being
        // spent. For a MERGE each covenant input embeds both parent txs as method
        // args (tens of KB), so ignoring them under-provisions the funding;
        // build_call_transaction then sees change <= 0 and DROPS the change
        // output, and the merge covenant — which reconstructs
        // [continuation][P2PKH change] UNCONDITIONALLY — fails its hashOutputs
        // OP_VERIFY. Size the funding fee against the SAME serialized per-input
        // bytes build_call_transaction uses (32 outpoint + 4 index + varint +
        // script + 4 sequence) for the primary contract input plus every extra
        // one. Over-estimating is safe (a little more funding / higher change);
        // under-estimating is the bug.
        let per_input_bytes = |unlock_hex: &str| -> i64 {
            let len = (unlock_hex.len() / 2) as i64;
            let vi = if len < 0xfd { 1 } else if len <= 0xffff { 3 } else if len <= 0xffff_ffff { 5 } else { 9 };
            32 + 4 + vi + len + 4
        };
        // The `unlocking_script` / `extra_unlock_placeholders` above are SIZING
        // placeholders. The REAL unlock build_stateful_unlock emits is larger — it
        // prepends the opSig codePart prefix and appends the BIP-143 preimage
        // (whose scriptCode ≈ the locking script), the change + new-amount pushes,
        // and the method selector. That gap is exactly what would make select_utxos
        // stop one UTXO short, leaving change <= 0. Add a per-contract-input
        // overestimate covering those omitted components: codePart (≈ locking
        // script) + preimage scriptCode (≈ locking script) + a fixed buffer for
        // sig/amount/selector/varint framing. Over-estimating only pulls slightly
        // more funding (bigger change) — always safe.
        let num_contract_inputs = 1 + extra_contract_utxos.len() as i64;
        let per_contract_input_overhead = 2 * funding_lock_len as i64 + 512;
        let contract_input_bytes = per_input_bytes(&unlocking_script)
            + extra_unlock_placeholders.iter().map(|u| per_input_bytes(u)).sum::<i64>()
            + num_contract_inputs * per_contract_input_overhead;
        // C15: size the funding fee against ALL outputs, not just the single
        // continuation that `funding_lock_len` already covers. estimate_deploy_fee
        // counts one output of `funding_lock_len` bytes; add the framing
        // (8 + varint + scriptLen) of every OTHER contract output (extra
        // multi-outputs + raw outputs, finding G1) and every data output so
        // selection does not stop one UTXO short on multi-output / large-data-
        // output calls. Single-output calls net 0. Over-estimating is always safe.
        let output_framing = |byte_len: i64| -> i64 {
            let vi = if byte_len < 0xfd { 1 } else if byte_len <= 0xffff { 3 } else if byte_len <= 0xffff_ffff { 5 } else { 9 };
            8 + vi + byte_len
        };
        let mut all_output_byte_lens: Vec<i64> = Vec::new();
        match &contract_outputs {
            Some(cos) => {
                for o in cos {
                    all_output_byte_lens.push((o.script.len() / 2) as i64);
                }
            }
            None => {
                if let Some(nls) = new_locking_script.as_ref() {
                    all_output_byte_lens.push((nls.len() / 2) as i64);
                }
            }
        }
        for o in &resolved_data_outputs {
            all_output_byte_lens.push((o.script.len() / 2) as i64);
        }
        let total_output_framing: i64 = all_output_byte_lens.iter().map(|&n| output_framing(n)).sum();
        let extra_output_bytes = (total_output_framing - output_framing(funding_lock_len as i64)).max(0);
        let additional_utxos: Vec<Utxo> = if candidate_funding_utxos.is_empty() {
            Vec::new()
        } else {
            select_utxos(
                &candidate_funding_utxos,
                funding_target,
                funding_lock_len,
                Some(fee_rate),
                contract_input_bytes,
                extra_output_bytes,
            )
        };

        // Cap funding inputs when the caller sets max_funding_inputs.
        // select_utxos returns the minimal largest-first set; if that still
        // exceeds the cap the funding can't cover outputs + fee within the
        // budget, so fail loudly instead of broadcasting an underfunded tx.
        if let Some(cap) = options.and_then(|o| o.max_funding_inputs) {
            if additional_utxos.len() > cap {
                return Err(format!(
                    "RunarContract.call({}): funding requires {} input(s) but \
                     max_funding_inputs={}. Increase max_funding_inputs, use \
                     larger UTXOs, or consolidate.",
                    method_name,
                    additional_utxos.len(),
                    cap
                ));
            }
        }

        let change_addr_opt: Option<&str> = Some(change_address);
        let change_script_opt: Option<&str> = Some(&change_script_str);

        let call_tx_options = CallTxOptions {
            contract_outputs: contract_outputs.as_ref().map(|cos| {
                cos.iter().map(|co| ContractOutput { script: co.script.clone(), satoshis: co.satoshis }).collect()
            }),
            additional_contract_inputs: if extra_contract_utxos.is_empty() {
                None
            } else {
                Some(extra_contract_utxos.iter().enumerate().map(|(i, utxo)| {
                    AdditionalContractInput {
                        utxo: utxo.clone(),
                        unlocking_script: extra_unlock_placeholders[i].clone(),
                    }
                }).collect())
            },
            data_outputs: if resolved_data_outputs.is_empty() {
                None
            } else {
                Some(resolved_data_outputs.iter().map(|co| ContractOutput {
                    script: co.script.clone(),
                    satoshis: co.satoshis,
                }).collect())
            },
            // Thread `CallOptions.locktime` through to the tx builder so contracts
            // asserting `extractLocktime(preimage)` can succeed. Default `None` → `0`
            // (legacy behavior preserved).
            locktime: options.and_then(|o| o.locktime),
            // Thread `CallOptions.sequence` (issue #131): a non-zero locktime
            // needs non-final input sequences or consensus ignores nLockTime.
            sequence: options.and_then(|o| o.sequence),
            version: Some(call_tx_version(&self.artifact, method_name)),
        };

        let (tx_hex, input_count, mut change_amount) = build_call_transaction_ext(
            &current_utxo,
            &unlocking_script,
            new_locking_script.as_deref(),
            new_satoshis,
            change_addr_opt,
            change_script_opt,
            if additional_utxos.is_empty() {
                None
            } else {
                Some(&additional_utxos)
            },
            Some(fee_rate),
            Some(&call_tx_options),
        )?;

        // Funding inputs are signed by funding_signer when set (issue #134):
        // the method signer may not own the funding coins. The method's own Sig
        // args stay with the connected signer. Defaults to the connected signer.
        let funding_signer: &dyn Signer = options
            .and_then(|o| o.funding_signer.as_ref())
            .map(|fs| fs.as_signer())
            .unwrap_or(signer);

        // Sign P2PKH funding inputs (after contract inputs)
        let mut signed_tx = tx_hex;
        let p2pkh_start_idx = 1 + extra_contract_utxos.len();
        for i in p2pkh_start_idx..input_count {
            if let Some(utxo) = additional_utxos.get(i - p2pkh_start_idx) {
                let sig = funding_signer.sign(&signed_tx, i, &utxo.script, utxo.satoshis, None)?;
                let pub_key = funding_signer.get_public_key()?;
                let unlock_script = format!("{}{}", encode_push_data(&sig), encode_push_data(&pub_key));
                signed_tx = insert_unlocking_script(&signed_tx, i, &unlock_script)?;
            }
        }

        let mut final_preimage = String::new();

        let method_index = self.find_method_index(method_name);
        let code_sep_idx = self.get_code_sep_index(method_index, preimage_slots);
        let recorded_sig_sep = self.recorded_sig_separator(method_index, &sig_indices)?;
        // The part an extra contract input's Sigs cover.
        let extra_sig_sep_idx = recorded_sig_sep.unwrap_or(code_sep_idx);
        // Issue #123: build the OP_PUSH_TX preimage under the method's declared
        // @sighash mode (default 0x41 = ALL|FORKID).
        let sig_hash_type = self.get_sig_hash_type(method_index);
        // F-0143: gate `_codePart` on the same flag finalize_call uses
        // (`method_uses_code_part`), not on `method_has_continuation`. A terminal
        // var-length-state reader (issue #100) has no continuation yet pushes
        // `_codePart`; sizing the change against an unlock without it made the
        // broadcast tx (which finalize rebuilds WITH it) underpay its fee.
        let code_part_for_prefix = if method_uses_code_part && self.has_code_separator() {
            Some(self.get_code_part_hex())
        } else {
            None
        };

        if is_stateful {
            // Helper closure to build a stateful unlock for a given input.
            // For input_idx===0 (primary), keeps placeholder Sig params.
            // For input_idx>0 (extra), signs with signer.
            let build_stateful_unlock = |tx: &str, input_idx: usize, subscript: &str, sats: i64,
                                          signer: &dyn Signer, sig_indices: &[usize],
                                          prevouts_indices: &[usize],
                                          resolved_args: &mut Vec<SdkValue>,
                                          method_selector_hex: &str,
                                          tx_change_amount: i64| -> Result<(String, String), String> {
                // N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
                let preimage = compute_op_push_tx_preimage_with_code_sep_sighash(tx, input_idx, subscript, sats, code_sep_idx, sig_hash_type)?;

                // Only sign Sig params for extra inputs, not the primary
                if input_idx > 0 {
                    // In stateful contracts, user checkSig is AFTER OP_CODESEPARATOR — trim.
                    for &idx in sig_indices {
                        let sig_subscript = self.sig_subscript(subscript, method_index, idx, extra_sig_sep_idx)?;
                        let real_sig = signer.sign(tx, input_idx, &sig_subscript, sats, None)?;
                        resolved_args[idx] = SdkValue::Bytes(real_sig);
                    }
                }

                // Resolve ByteString params (auto-compute allPrevouts from tx)
                if !prevouts_indices.is_empty() {
                    let all_prevouts_hex = extract_all_prevouts(tx);
                    for &idx in prevouts_indices {
                        resolved_args[idx] = SdkValue::Bytes(all_prevouts_hex.clone());
                    }
                }

                let mut user_args_hex = String::new();
                for arg in resolved_args.iter() {
                    user_args_hex.push_str(&encode_arg(arg));
                }

                // Append change params (PKH + amount) for methods that need them
                let mut change_hex = String::new();
                if method_needs_change && !change_pkh_hex.is_empty() {
                    change_hex.push_str(&super::state::encode_change_pkh(&change_pkh_hex)?);
                    change_hex.push_str(&encode_arg(&SdkValue::Int(tx_change_amount)));
                }

                let mut new_amount_hex = String::new();
                if method_needs_new_amount {
                    new_amount_hex.push_str(&encode_arg(&SdkValue::Int(new_satoshis.unwrap_or(current_utxo.satoshis))));
                }

                // Build prefix: optionally _codePart (BUG-100: no op_sig pushed —
                // the signature is derived on-chain from the preimage).
                let mut prefix = String::new();
                if let Some(ref cp) = code_part_for_prefix {
                    prefix.push_str(&encode_push_data(cp));
                }

                let unlock = format!(
                    "{}{}{}{}{}{}{}",
                    prefix,
                    user_args_hex,
                    change_hex,
                    new_amount_hex,
                    encode_push_data(&preimage),
                    witness_hex,
                    method_selector_hex,
                );

                Ok((unlock, preimage))
            };

            // First pass: build unlocking scripts with current tx layout
            let (input0_unlock, _) = build_stateful_unlock(
                &signed_tx, 0, &current_utxo.script, current_utxo.satoshis,
                signer, &sig_indices, &prevouts_indices, &mut resolved_args, &method_selector_hex,
                change_amount,
            )?;

            let mut extra_unlocks: Vec<String> = Vec::new();
            for (i, mu) in extra_contract_utxos.iter().enumerate() {
                let mut args_for_input = resolved_per_input_args.as_ref()
                    .and_then(|v| v.get(i))
                    .cloned()
                    .unwrap_or_else(|| resolved_args.clone());
                let (unlock, _) = build_stateful_unlock(
                    &signed_tx, i + 1, &mu.script, mu.satoshis,
                    signer, &sig_indices, &prevouts_indices, &mut args_for_input, &method_selector_hex,
                    change_amount,
                )?;
                extra_unlocks.push(unlock);
            }

            // Rebuild TX with real unlocking scripts (sizes may differ from placeholders)
            let rebuild_options = CallTxOptions {
                contract_outputs: contract_outputs.as_ref().map(|cos| {
                    cos.iter().map(|co| ContractOutput { script: co.script.clone(), satoshis: co.satoshis }).collect()
                }),
                additional_contract_inputs: if extra_contract_utxos.is_empty() {
                    None
                } else {
                    Some(extra_contract_utxos.iter().enumerate().map(|(i, utxo)| {
                        AdditionalContractInput {
                            utxo: utxo.clone(),
                            unlocking_script: extra_unlocks[i].clone(),
                        }
                    }).collect())
                },
                data_outputs: if resolved_data_outputs.is_empty() {
                    None
                } else {
                    Some(resolved_data_outputs.iter().map(|co| ContractOutput {
                        script: co.script.clone(),
                        satoshis: co.satoshis,
                    }).collect())
                },
                // Rebuild path must also honor the override: a preimage computed
                // on a rebuilt tx with `locktime = 0` would mismatch what
                // `extractLocktime` sees in the final on-chain tx.
                locktime: options.and_then(|o| o.locktime),
                // Same for sequence — the second-pass preimage must see the
                // final input sequences (issue #131).
                sequence: options.and_then(|o| o.sequence),
                version: Some(call_tx_version(&self.artifact, method_name)),
            };

            let (rebuilt_tx, _, rebuilt_change) = build_call_transaction_ext(
                &current_utxo,
                &input0_unlock,
                new_locking_script.as_deref(),
                new_satoshis,
                change_addr_opt,
                change_script_opt,
                if additional_utxos.is_empty() { None } else { Some(&additional_utxos) },
                Some(fee_rate),
                Some(&rebuild_options),
            )?;
            signed_tx = rebuilt_tx;
            change_amount = rebuilt_change;
            if is_terminal_method && change_amount <= 0 && resolved_data_outputs.is_empty() {
                // F-1345: with no change the tx would have no output at all.
                return Err(format!(
                    "RunarContract.prepareCall: insufficient funds: the inputs of terminal method '{}' \
                     do not cover the fee, so nothing would be returned. Fund the signer address (or pass \
                     funding_signer) and call again.",
                    method_name
                ));
            }

            // Second pass: recompute with final tx (preimage changes with unlock size)
            // N-213/N-253: build_stateful_unlock computes no OP_PUSH_TX
            // signature -- there is no consumer post-BUG-100 (PreparedCall has
            // no op_push_tx_sig field to carry it to).
            let (final_input0_unlock, preimage) = build_stateful_unlock(
                &signed_tx, 0, &current_utxo.script, current_utxo.satoshis,
                signer, &sig_indices, &prevouts_indices, &mut resolved_args, &method_selector_hex,
                change_amount,
            )?;
            final_preimage = preimage;
            signed_tx = insert_unlocking_script(&signed_tx, 0, &final_input0_unlock)?;

            for (i, mu) in extra_contract_utxos.iter().enumerate() {
                let mut args_for_input = resolved_per_input_args.as_ref()
                    .and_then(|v| v.get(i))
                    .cloned()
                    .unwrap_or_else(|| resolved_args.clone());
                let (final_merge_unlock, _) = build_stateful_unlock(
                    &signed_tx, i + 1, &mu.script, mu.satoshis,
                    signer, &sig_indices, &prevouts_indices, &mut args_for_input, &method_selector_hex,
                    change_amount,
                )?;
                signed_tx = insert_unlocking_script(&signed_tx, i + 1, &final_merge_unlock)?;
            }

            // Re-sign P2PKH funding inputs (outputs changed after rebuild) with
            // funding_signer — issue #134.
            for i in p2pkh_start_idx..input_count {
                if let Some(utxo) = additional_utxos.get(i - p2pkh_start_idx) {
                    let sig = funding_signer.sign(&signed_tx, i, &utxo.script, utxo.satoshis, None)?;
                    let pub_key = funding_signer.get_public_key()?;
                    let unlock_script = format!("{}{}", encode_push_data(&sig), encode_push_data(&pub_key));
                    signed_tx = insert_unlocking_script(&signed_tx, i, &unlock_script)?;
                }
            }
        } else if needs_op_push_tx || !sig_indices.is_empty() {
            // Stateless: keep placeholder sigs, compute OP_PUSH_TX
            // N-433: preimage only -- build_stateful_prefix ignores the signature.
            if needs_op_push_tx {
                let preimage_hex = compute_op_push_tx_preimage_with_code_sep_sighash(
                    &signed_tx, 0, &current_utxo.script, current_utxo.satoshis, code_sep_idx, sig_hash_type,
                )?;
                if let Some(idx) = preimage_index {
                    resolved_args[idx] = SdkValue::Bytes(preimage_hex);
                }
            }
            // Don't sign Sig params — keep placeholders
            let mut real_unlocking_script = self.build_unlocking_script_with_witness(method_name, &resolved_args, &witness_hex)?;
            if needs_op_push_tx {
                real_unlocking_script = format!("{}{}", self.build_stateful_prefix("", false), real_unlocking_script);

                let tmp_tx = insert_unlocking_script(&signed_tx, 0, &real_unlocking_script)?;
                let final_pre = compute_op_push_tx_preimage_with_code_sep_sighash(
                    &tmp_tx, 0, &current_utxo.script, current_utxo.satoshis, code_sep_idx, sig_hash_type,
                )?;
                if let Some(idx) = preimage_index {
                    resolved_args[idx] = SdkValue::Bytes(final_pre.clone());
                }
                final_preimage = final_pre;
                real_unlocking_script = format!(
                    "{}{}",
                    self.build_stateful_prefix("", false),
                    self.build_unlocking_script_with_witness(method_name, &resolved_args, &witness_hex)?
                );

                // N-258: a zero-mutable-field StatefulSmartContract merge. Each
                // extra contract input gets a REAL unlock of the same layout as
                // the primary's: its own OP_PUSH_TX preimage (its own outpoint,
                // scriptCode and amount) and its Sig params signed at its own
                // input index over the post-OP_CODESEPARATOR subscript (the
                // contract is parent_stateful, issue #44). Built here once so
                // the rebuild below sizes fee/change against real bytes, and
                // again after it because the rebuild can move the change
                // output that the sighash commits.
                let extra_base_args: Vec<Vec<SdkValue>> = (0..extra_contract_utxos.len())
                    .map(|i| resolved_per_input_args.as_ref()
                        .and_then(|v| v.get(i))
                        .cloned()
                        .unwrap_or_else(|| resolved_args.clone()))
                    .collect();
                let build_extra_unlock = |tx: &str, i: usize| -> Result<String, String> {
                    let mu = &extra_contract_utxos[i];
                    let mut input_args = extra_base_args[i].clone();
                    let extra_pre = compute_op_push_tx_preimage_with_code_sep_sighash(
                        tx, i + 1, &mu.script, mu.satoshis, code_sep_idx, sig_hash_type,
                    )?;
                    for &idx in &sig_indices {
                        let sig_subscript = self.sig_subscript(&mu.script, method_index, idx, extra_sig_sep_idx)?;
                        input_args[idx] = SdkValue::Bytes(signer.sign(tx, i + 1, &sig_subscript, mu.satoshis, None)?);
                    }
                    if let Some(idx) = preimage_index {
                        input_args[idx] = SdkValue::Bytes(extra_pre);
                    }
                    Ok(format!(
                        "{}{}",
                        self.build_stateful_prefix("", false),
                        self.build_unlocking_script_with_witness(method_name, &input_args, &witness_hex)?
                    ))
                };
                let mut extra_real_unlocks: Vec<String> = Vec::with_capacity(extra_contract_utxos.len());
                for i in 0..extra_contract_utxos.len() {
                    extra_real_unlocks.push(build_extra_unlock(&tmp_tx, i)?);
                }

                // N-227 (port of N-085): the BIP-143 scriptCode is everything
                // AFTER the checkPreimage-injected OP_CODESEPARATOR, which can
                // sit right at method entry — for a zero-mutable-field
                // StatefulSmartContract (empty state_fields makes is_stateful
                // false here even though it IS parent_stateful) that leaves
                // almost the ENTIRE locking script as scriptCode. The real
                // preimage — and therefore real_unlocking_script — can end up
                // far bigger than the sizing pass above assumed. The
                // is_stateful branch above already re-derives fee/change from
                // the REAL unlock via a second build_call_transaction_ext
                // call; do the same here so change_amount isn't pinned to the
                // undersized estimate — otherwise the broadcast tx pays less
                // than the fee floor even though its real byte size is larger
                // than what fee/change were computed for.
                let rebuild_options = CallTxOptions {
                    contract_outputs: contract_outputs.as_ref().map(|cos| {
                        cos.iter().map(|co| ContractOutput { script: co.script.clone(), satoshis: co.satoshis }).collect()
                    }),
                    additional_contract_inputs: if extra_contract_utxos.is_empty() {
                        None
                    } else {
                        Some(extra_contract_utxos.iter().enumerate().map(|(i, utxo)| {
                            AdditionalContractInput {
                                utxo: utxo.clone(),
                                unlocking_script: extra_real_unlocks[i].clone(),
                            }
                        }).collect())
                    },
                    data_outputs: if resolved_data_outputs.is_empty() {
                        None
                    } else {
                        Some(resolved_data_outputs.iter().map(|co| ContractOutput {
                            script: co.script.clone(),
                            satoshis: co.satoshis,
                        }).collect())
                    },
                    locktime: options.and_then(|o| o.locktime),
                    sequence: options.and_then(|o| o.sequence),
                    version: Some(call_tx_version(&self.artifact, method_name)),
                };
                let (rebuilt_tx, rebuilt_input_count, rebuilt_change) = build_call_transaction_ext(
                    &current_utxo,
                    &real_unlocking_script,
                    new_locking_script.as_deref(),
                    new_satoshis,
                    change_addr_opt,
                    change_script_opt,
                    if additional_utxos.is_empty() { None } else { Some(&additional_utxos) },
                    Some(fee_rate),
                    Some(&rebuild_options),
                )?;
                signed_tx = rebuilt_tx;
                change_amount = rebuilt_change;

                // Re-sign P2PKH funding inputs (issue #134's funding_signer):
                // build_call_transaction_ext above returned a FRESH tx whose
                // P2PKH funding inputs are blank again.
                let p2pkh_start_idx = 1 + extra_contract_utxos.len();
                for i in p2pkh_start_idx..rebuilt_input_count {
                    if let Some(utxo) = additional_utxos.get(i - p2pkh_start_idx) {
                        let sig = funding_signer.sign(&signed_tx, i, &utxo.script, utxo.satoshis, None)?;
                        let pub_key = funding_signer.get_public_key()?;
                        let unlock_script = format!("{}{}", encode_push_data(&sig), encode_push_data(&pub_key));
                        signed_tx = insert_unlocking_script(&signed_tx, i, &unlock_script)?;
                    }
                }

                // The rebuild may have changed the change output's satoshis,
                // which hashOutputs (and therefore the preimage above)
                // commits to — recompute it against the REBUILT tx before
                // embedding it in the final unlock.
                signed_tx = insert_unlocking_script(&signed_tx, 0, &real_unlocking_script)?;
                let rebuilt_pre = compute_op_push_tx_preimage_with_code_sep_sighash(
                    &signed_tx, 0, &current_utxo.script, current_utxo.satoshis, code_sep_idx, sig_hash_type,
                )?;
                if let Some(idx) = preimage_index {
                    resolved_args[idx] = SdkValue::Bytes(rebuilt_pre.clone());
                }
                final_preimage = rebuilt_pre;
                real_unlocking_script = format!(
                    "{}{}",
                    self.build_stateful_prefix("", false),
                    self.build_unlocking_script_with_witness(method_name, &resolved_args, &witness_hex)?
                );

                // N-258: re-derive every extra input's preimage and Sig
                // against the rebuilt tx (its change output is final now).
                for i in 0..extra_contract_utxos.len() {
                    let unlock = build_extra_unlock(&signed_tx, i)?;
                    signed_tx = insert_unlocking_script(&signed_tx, i + 1, &unlock)?;
                }
            }
            signed_tx = insert_unlocking_script(&signed_tx, 0, &real_unlocking_script)?;
            if final_preimage.is_empty() && needs_op_push_tx {
                if let Some(idx) = preimage_index {
                    if let SdkValue::Bytes(ref p) = resolved_args[idx] {
                        final_preimage = p.clone();
                    }
                }
            }
        }

        // Compute sighash from preimage (C19: the true BIP-143 digest external
        // signers must sign — hash256(preimage), NOT sha256(preimage)).
        // D25: user Sigs are ALL|FORKID, so under another covenant mode the
        // digest is recomputed over the same tx under ALL|FORKID.
        let mut sighash = user_sig_digest(
            &final_preimage, &signed_tx, &current_utxo.script, current_utxo.satoshis,
            code_sep_idx, sig_hash_type,
        )?;
        if let Some(sep) = recorded_sig_sep {
            sighash = user_sig_digest_at(&signed_tx, &current_utxo.script, current_utxo.satoshis, sep)?;
        } else if final_preimage.is_empty() && !sig_indices.is_empty() {
            sighash = no_covenant_user_sig_digest(
                &self.artifact, method_name, &signed_tx, &current_utxo.script, current_utxo.satoshis, code_sep_idx, parent_stateful,
            )?;
        }

        // Convert contract_outputs to ContractOutputEntry for PreparedCall
        let prepared_contract_outputs: Vec<ContractOutputEntry> = contract_outputs
            .as_ref()
            .map(|cos| cos.iter().map(|co| ContractOutputEntry {
                script: co.script.clone(),
                satoshis: co.satoshis,
            }).collect())
            .unwrap_or_default();

        Ok(PreparedCall {
            sighash,
            preimage: final_preimage,
            tx_hex: signed_tx,
            sig_indices,
            method_name: method_name.to_string(),
            resolved_args,
            method_selector_hex,
            is_stateful,
            parent_stateful,
            is_terminal: false,
            needs_op_push_tx,
            method_needs_change,
            method_uses_code_part,
            change_pkh_hex,
            change_amount,
            method_needs_new_amount,
            new_amount: new_satoshis.unwrap_or(current_utxo.satoshis),
            preimage_index,
            contract_utxo: current_utxo.clone(),
            new_locking_script: new_locking_script.unwrap_or_default(),
            new_satoshis: new_satoshis.unwrap_or(0),
            has_multi_output,
            contract_outputs: prepared_contract_outputs,
            code_sep_idx,
            sig_sep_idx: recorded_sig_sep.unwrap_or(if parent_stateful { code_sep_idx } else { -1 }),
            intent_witness_hex: witness_hex,
            state_after: Some(self.state.clone()),
        })
    }

    /// Complete a prepared call by injecting external signatures and broadcasting.
    ///
    /// `prepared`   — The `PreparedCall` returned by `prepare_call()`.
    /// `signatures` — Map from arg index to DER signature hex (with sighash byte).
    ///                Each key must be one of `prepared.sig_indices`. Anything
    ///                but strict DER plus one sighash byte, or an empty
    ///                signature, is refused before anything is broadcast.
    pub fn finalize_call(
        &mut self,
        prepared: &PreparedCall,
        signatures: &HashMap<usize, String>,
        provider: &mut dyn Provider,
    ) -> Result<(String, TransactionData), String> {
        self.finalize_call_with_late_args(prepared, signatures, &HashMap::new(), provider)
    }

    /// `finalize_call` using the connected provider, with late arguments.
    pub fn finalize_call_with_late_args_connected(
        &mut self,
        prepared: &PreparedCall,
        signatures: &HashMap<usize, String>,
        late_args: &HashMap<usize, String>,
    ) -> Result<(String, TransactionData), String> {
        let mut provider = self.connected_provider.take().ok_or_else(|| {
            "No provider connected. Call connect() first.".to_string()
        })?;
        let result =
            self.finalize_call_with_late_args(prepared, signatures, late_args, &mut *provider);
        self.connected_provider = Some(provider);
        result
    }

    /// `finalize_call` plus late arguments: a map from user-arg index to hex,
    /// for byte-string arguments whose value is only known after signing (for
    /// example a WOTS+ signature over sha256 of the ECDSA signature). Each was
    /// passed to `prepare_call` as a hex placeholder of the SAME byte length,
    /// so the transaction size, and so the fee, is unchanged; the unlocking
    /// script is not covered by the sighash, so `signatures` still hold. Sig
    /// and SigHashPreimage slots, non-byte-string params, non-hex values and a
    /// length change are refused before anything is broadcast, so the caller
    /// can fix the map and finalize the same `PreparedCall` again.
    pub fn finalize_call_with_late_args(
        &mut self,
        prepared: &PreparedCall,
        signatures: &HashMap<usize, String>,
        late_args: &HashMap<usize, String>,
        provider: &mut dyn Provider,
    ) -> Result<(String, TransactionData), String> {
        self.check_late_args(prepared, late_args)?;
        for idx in &prepared.sig_indices {
            // F-247 reports a missing one.
            if signatures.get(idx).is_some_and(|sig| !is_checksig_format_or_empty(sig)) {
                return Err(format!(
                    "RunarContract.finalize_call: signature for argument {} of method '{}' is not strict DER \
                     followed by one sighash-type byte (an empty signature is allowed). OP_CHECKSIG aborts on \
                     it; nothing was broadcast",
                    idx, prepared.method_name
                ));
            }
        }
        self.finalize_call_and_commit(prepared, signatures, late_args, provider)
    }

    /// `finalize_call_with_late_args` without its input checks.
    fn finalize_call_and_commit(
        &mut self,
        prepared: &PreparedCall,
        signatures: &HashMap<usize, String>,
        late_args: &HashMap<usize, String>,
        provider: &mut dyn Provider,
    ) -> Result<(String, TransactionData), String> {
        // Only a PreparedCall that still spends the tracked UTXO owns the
        // state: a repeat of one that was already committed must not touch it.
        let owns_state = self.current_utxo.as_ref().map_or(false, |u| {
            u.txid == prepared.contract_utxo.txid && u.output_index == prepared.contract_utxo.output_index
        });
        let result = self.finalize_call_once(prepared, signatures, late_args, provider);
        if !owns_state {
            return result;
        }
        // D12 SDK-F1/F2: prepare_call left the tracked state untouched, so a
        // failed finalize has nothing to undo (restoring `state_before` here
        // would clobber a different PreparedCall's commit). Only a successful
        // broadcast commits the post-call state the transaction carries.
        if let (Ok(_), Some(after)) = (&result, &prepared.state_after) {
            self.state = after.clone();
        }
        result
    }

    /// Validate `finalize_call_with_late_args`' late arguments against the
    /// prepared call: each index names a user-visible byte-string param (not
    /// Sig / SigHashPreimage) whose prepare-time value was a hex placeholder
    /// of the same byte length.
    fn check_late_args(&self, prepared: &PreparedCall, late_args: &HashMap<usize, String>) -> Result<(), String> {
        if late_args.is_empty() {
            return Ok(());
        }
        let where_ = "RunarContract.finalize_call: late argument";
        let method = self.find_method(&prepared.method_name).ok_or_else(|| {
            format!("{}: method '{}' not found in the ABI", where_, prepared.method_name)
        })?;
        let user_params: Vec<&AbiParam> = method
            .params
            .iter()
            .filter(|p| !is_sdk_supplied_param(p, prepared.is_stateful))
            .collect();
        let is_hex = |v: &str| v.len().is_multiple_of(2) && v.bytes().all(|b| b.is_ascii_hexdigit());
        let mut indices: Vec<&usize> = late_args.keys().collect();
        indices.sort();
        for &idx in indices {
            let value = &late_args[&idx];
            let param = match user_params.get(idx) {
                Some(p) if idx < prepared.resolved_args.len() => p,
                _ => {
                    return Err(format!(
                        "{} {}: method '{}' has no argument at that index",
                        where_, idx, prepared.method_name
                    ))
                }
            };
            let ty = param.param_type.as_str();
            if ty == "Sig" || ty == "SigHashPreimage" || prepared.sig_indices.contains(&idx) {
                return Err(format!(
                    "{} {} ('{}'): {} slots are filled by the signatures map or the SDK, not by late arguments",
                    where_, idx, param.name, ty
                ));
            }
            if !BYTE_STRING_CTOR_TYPES.contains(&ty) {
                return Err(format!(
                    "{} {} ('{}'): only byte-string params can be supplied late, this one is {}",
                    where_, idx, param.name, ty
                ));
            }
            if !is_hex(value) {
                return Err(format!(
                    "{} {} ('{}'): value must be an even-length hex string",
                    where_, idx, param.name
                ));
            }
            let placeholder = match &prepared.resolved_args[idx] {
                SdkValue::Bytes(h) if is_hex(h) => h,
                _ => {
                    return Err(format!(
                        "{} {} ('{}'): prepare_call must have been given a hex placeholder for it",
                        where_, idx, param.name
                    ))
                }
            };
            if placeholder.len() != value.len() {
                return Err(format!(
                    "{} {} ('{}'): must have the same byte length as its prepare_call placeholder \
                     ({} bytes), got {}. A different length changes the transaction size the fee \
                     was computed for",
                    where_, idx, param.name, placeholder.len() / 2, value.len() / 2
                ));
            }
        }
        Ok(())
    }

    fn finalize_call_once(
        &mut self,
        prepared: &PreparedCall,
        signatures: &HashMap<usize, String>,
        late_args: &HashMap<usize, String>,
        provider: &mut dyn Provider,
    ) -> Result<(String, TransactionData), String> {
        // F-247: every declared sig_indices slot MUST be covered by
        // `signatures`. A missing entry would otherwise leave
        // resolved_args[idx] at the 72-zero-byte placeholder stubbed in by
        // prepare_call — a well-formed but all-zero signature push that
        // would silently reach provider.broadcast below instead of being
        // refused up front.
        let missing_sig_indices: Vec<usize> = prepared
            .sig_indices
            .iter()
            .copied()
            .filter(|idx| !signatures.contains_key(idx))
            .collect();
        if !missing_sig_indices.is_empty() {
            return Err(format!(
                "RunarContract.finalize_call: missing signature(s) for method '{}' at \
                 sig_indices {:?} (F-247). Every index in prepared.sig_indices must have a \
                 corresponding entry in the signatures map, or finalize_call would broadcast a \
                 72-byte all-zero placeholder signature in its place",
                prepared.method_name, missing_sig_indices
            ));
        }

        // Replace placeholder sigs with real signatures
        let mut resolved_args = prepared.resolved_args.clone();
        for &idx in &prepared.sig_indices {
            if let Some(sig) = signatures.get(&idx) {
                resolved_args[idx] = SdkValue::Bytes(sig.clone());
            }
        }
        // Then the late arguments, validated by finalize_call_with_late_args.
        for (&idx, value) in late_args {
            resolved_args[idx] = SdkValue::Bytes(value.clone());
        }

        // Assemble the primary unlocking script
        let primary_unlock = if prepared.is_stateful {
            let mut args_hex = String::new();
            for arg in &resolved_args {
                args_hex.push_str(&encode_arg(arg));
            }
            let mut change_hex = String::new();
            if prepared.method_needs_change && !prepared.change_pkh_hex.is_empty() {
                change_hex.push_str(&super::state::encode_change_pkh(&prepared.change_pkh_hex)?);
                change_hex.push_str(&encode_arg(&SdkValue::Int(prepared.change_amount)));
            }
            let mut new_amount_hex = String::new();
            if prepared.method_needs_new_amount {
                new_amount_hex.push_str(&encode_arg(&SdkValue::Int(prepared.new_amount)));
            }
            format!(
                "{}{}{}{}{}{}{}",
                // N-213: build_stateful_prefix's first param is accepted for
                // call-site compatibility but ignored (post-BUG-100 no signature
                // is pushed) — pass "" rather than a now-nonexistent
                // prepared.op_push_tx_sig.
                self.build_stateful_prefix("", prepared.method_uses_code_part),
                args_hex,
                change_hex,
                new_amount_hex,
                encode_push_data(&prepared.preimage),
                prepared.intent_witness_hex,
                prepared.method_selector_hex,
            )
        } else if prepared.needs_op_push_tx {
            // Stateless with SigHashPreimage: put preimage into resolvedArgs
            if let Some(idx) = prepared.preimage_index {
                resolved_args[idx] = SdkValue::Bytes(prepared.preimage.clone());
            }
            format!(
                "{}{}",
                self.build_stateful_prefix("", false),
                self.build_unlocking_script_with_witness(&prepared.method_name, &resolved_args, &prepared.intent_witness_hex)?,
            )
        } else {
            self.build_unlocking_script_with_witness(&prepared.method_name, &resolved_args, &prepared.intent_witness_hex)?
        };

        // Insert primary unlock into the transaction
        let final_tx = insert_unlocking_script(&prepared.tx_hex, 0, &primary_unlock)?;

        // Broadcast
        let bsv_tx = hex_to_bsv_tx(&final_tx)?;
        let txid = provider.broadcast(&bsv_tx)?;

        // Update tracked UTXO
        if prepared.is_stateful && prepared.has_multi_output && !prepared.contract_outputs.is_empty() {
            self.current_utxo = Some(Utxo {
                txid: txid.clone(),
                output_index: 0,
                satoshis: prepared.contract_outputs[0].satoshis,
                script: prepared.contract_outputs[0].script.clone(),
            });
        } else if prepared.is_stateful && !prepared.new_locking_script.is_empty() {
            // The state continuation is normally output 0, but a method that also
            // calls `this.addRawOutput(...)` (finding G1) can push raw outputs
            // ahead of it. `contract_outputs`, when populated (the raw-output
            // path), records the real source order and each output's satoshis —
            // so track the continuation at its actual index and value (which may
            // legitimately be 0). Empty `contract_outputs` (the common no-raw
            // case) keeps the legacy index-0 / `new_satoshis`-fallback behavior
            // byte-for-byte unchanged.
            let cont_idx = if !prepared.contract_outputs.is_empty() {
                prepared
                    .contract_outputs
                    .iter()
                    .position(|o| o.script == prepared.new_locking_script)
            } else {
                None
            };
            self.current_utxo = Some(match cont_idx {
                Some(idx) => Utxo {
                    txid: txid.clone(),
                    output_index: idx as u32,
                    satoshis: prepared.contract_outputs[idx].satoshis,
                    script: prepared.new_locking_script.clone(),
                },
                None => Utxo {
                    txid: txid.clone(),
                    output_index: 0,
                    satoshis: if prepared.new_satoshis > 0 { prepared.new_satoshis } else { prepared.contract_utxo.satoshis },
                    script: prepared.new_locking_script.clone(),
                },
            });
        } else if prepared.is_terminal {
            self.current_utxo = None;
        } else {
            self.current_utxo = None;
        }

        let tx = provider.get_transaction(&txid).unwrap_or_else(|_| {
            TransactionData {
                txid: txid.clone(),
                version: call_tx_version(&self.artifact, &prepared.method_name),
                inputs: vec![],
                outputs: vec![],
                locktime: 0,
                raw: Some(final_tx),
            }
        });

        Ok((txid, tx))
    }

    // -----------------------------------------------------------------------
    // Terminal method call (prepare path)
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn prepare_call_terminal(
        &mut self,
        method_name: &str,
        resolved_args: &mut Vec<SdkValue>,
        provider: &dyn Provider,
        signer: &dyn Signer,
        options: Option<&CallOptions>,
        terminal_outputs: &[TerminalOutput],
        current_utxo: &Utxo,
        is_stateful: bool,
        parent_stateful: bool,
        needs_op_push_tx: bool,
        method_needs_change: bool,
        method_uses_code_part: bool,
        sig_indices: &[usize],
        _prevouts_indices: &[usize],
        preimage_index: Option<usize>,
        preimage_slots: Option<&[usize]>,
        method_selector_hex: &str,
        change_pkh_hex: &str,
        witness_hex: &str,
    ) -> Result<PreparedCall, String> {
        // N-271: this builder lays out exactly one contract input (plus an
        // optional fee/funding input below) and never reads
        // options.additional_contract_inputs -- accepting it here would
        // silently spend less than the caller asked for while reporting
        // success. Fail closed instead of dropping the extra UTXOs.
        if options
            .and_then(|o| o.additional_contract_inputs.as_ref())
            .is_some_and(|v| !v.is_empty())
        {
            return Err(format!(
                "RunarContract.call({}): additional_contract_inputs is only supported on the \
                 OP_PUSH_TX call path. Terminal calls spend the contract into a \
                 caller-supplied output set and take a single contract input.",
                method_name,
            ));
        }

        let term_code_sep_idx = self.get_code_sep_index(self.find_method_index(method_name), preimage_slots);
        let recorded_sig_sep = self.recorded_sig_separator(self.find_method_index(method_name), sig_indices)?;
        // Issue #123: terminal calls build the preimage under the method's mode.
        let term_sig_hash_type = self.get_sig_hash_type(self.find_method_index(method_name));

        // Terminal calls (auction `close`, `claim`, `withdraw`) typically assert
        // `extractLocktime(preimage) >= deadline`. Without an override the SDK
        // previously hardcoded `0` → every such call NULLFAILed. Default `None`
        // preserves existing terminal-call behavior for contracts that don't
        // check locktime.
        let terminal_locktime = options.and_then(|o| o.locktime).unwrap_or(0);

        // Sequence (issue #131): all-final inputs make nLockTime a consensus
        // no-op — when a non-zero locktime is set, default to 0xfffffffe so the
        // terminal method's extractLocktime assertion is actually enforced.
        let terminal_sequence_hex = to_little_endian_32(resolve_input_sequence(
            options.and_then(|o| o.locktime),
            options.and_then(|o| o.sequence),
        ));

        // Build placeholder unlocking script (witness_hex in its ABI slot,
        // before the selector — N-412; the real unlock is built by
        // build_unlock below for stateful methods).
        // F-0143: `_codePart` iff the method's ABI says so (issue #100:
        // terminal var-length-state readers push it), as finalize_call does.
        let term_unlock_script = if needs_op_push_tx {
            format!(
                "{}{}",
                self.build_stateful_prefix(&"00".repeat(72), method_uses_code_part),
                self.build_unlocking_script_with_witness(method_name, resolved_args, witness_hex)?,
            )
        } else {
            self.build_unlocking_script_with_witness(method_name, resolved_args, witness_hex)?
        };

        // Optional fee input (issue #118): a plain P2PKH UTXO consumed entirely
        // as the miner fee for a terminal tx whose covenant asserts an exact,
        // change-free output set.
        let fee_utxo = options.and_then(|o| o.fee_utxo.as_ref());

        // Build raw transaction: contract input (+ optional fee input), exact
        // outputs. The fee input's outpoint is present BEFORE the OP_PUSH_TX
        // preimage is computed so hashPrevouts covers it; its scriptSig is an
        // empty placeholder until the tx structure is final (signed below).
        let build_terminal_tx = |unlock: &str| -> String {
            let mut tx = String::new();
            tx.push_str(&to_little_endian_32(call_tx_version(&self.artifact, method_name)));
            let num_inputs = 1 + if fee_utxo.is_some() { 1 } else { 0 };
            tx.push_str(&encode_varint(num_inputs));
            // Input 0: contract UTXO
            tx.push_str(&reverse_hex(&current_utxo.txid));
            tx.push_str(&to_little_endian_32(current_utxo.output_index));
            tx.push_str(&encode_varint((unlock.len() / 2) as u64));
            tx.push_str(unlock);
            tx.push_str(&terminal_sequence_hex);
            // Input 1 (optional): P2PKH fee input with an empty scriptSig for now.
            if let Some(fee) = fee_utxo {
                tx.push_str(&reverse_hex(&fee.txid));
                tx.push_str(&to_little_endian_32(fee.output_index));
                tx.push_str("00"); // empty scriptSig placeholder
                tx.push_str(&terminal_sequence_hex);
            }
            tx.push_str(&encode_varint(terminal_outputs.len() as u64));
            for out in terminal_outputs {
                tx.push_str(&to_little_endian_64(out.satoshis));
                tx.push_str(&encode_varint((out.script_hex.len() / 2) as u64));
                tx.push_str(&out.script_hex);
            }
            tx.push_str(&to_little_endian_32(terminal_locktime)); // locktime
            tx
        };

        let mut term_tx = build_terminal_tx(&term_unlock_script);
        let mut final_preimage = String::new();

        if is_stateful {
            // Build stateful terminal unlock with PLACEHOLDER user sigs
            let build_unlock = |tx: &str, args: &Vec<SdkValue>| -> Result<(String, String), String> {
                // N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
                let preimage = compute_op_push_tx_preimage_with_code_sep_sighash(tx, 0, &current_utxo.script, current_utxo.satoshis, term_code_sep_idx, term_sig_hash_type)?;
                let mut args_hex = String::new();
                for arg in args.iter() {
                    args_hex.push_str(&encode_arg(arg));
                }
                // Terminal: 0 change
                let mut change_hex = String::new();
                if method_needs_change && !change_pkh_hex.is_empty() {
                    change_hex.push_str(&super::state::encode_change_pkh(change_pkh_hex)?);
                    change_hex.push_str(&encode_arg(&SdkValue::Int(0)));
                }
                // F-0143: `_codePart` iff the method's ABI says so, matching
                // finalize_call. BUG-100: no op_sig pushed — the signature is
                // derived on-chain from the preimage.
                let unlock = format!(
                    "{}{}{}{}{}{}",
                    self.build_stateful_prefix("", method_uses_code_part),
                    args_hex,
                    change_hex,
                    encode_push_data(&preimage),
                    witness_hex,
                    method_selector_hex,
                );
                Ok((unlock, preimage))
            };

            // First pass
            let (first_unlock, _) = build_unlock(&term_tx, resolved_args)?;
            term_tx = build_terminal_tx(&first_unlock);

            // Second pass: recompute with final tx
            // N-213/N-253: no OP_PUSH_TX signature is computed — no consumer post-BUG-100.
            let (second_unlock, preimage) = build_unlock(&term_tx, resolved_args)?;
            term_tx = insert_unlocking_script(&term_tx, 0, &second_unlock)?;
            final_preimage = preimage;
        } else if needs_op_push_tx || !sig_indices.is_empty() {
            // Stateless terminal — keep placeholder sigs
            // N-433: preimage only -- build_stateful_prefix ignores the signature.
            if needs_op_push_tx {
                let preimage_hex = compute_op_push_tx_preimage_with_code_sep_sighash(
                    &term_tx, 0, &current_utxo.script, current_utxo.satoshis, term_code_sep_idx, term_sig_hash_type,
                )?;
                if let Some(idx) = preimage_index {
                    resolved_args[idx] = SdkValue::Bytes(preimage_hex);
                }
            }
            // Don't sign Sig params — keep 72-byte placeholders
            let mut real_unlock = self.build_unlocking_script_with_witness(method_name, resolved_args, witness_hex)?;
            if needs_op_push_tx {
                real_unlock = format!("{}{}", self.build_stateful_prefix("", false), real_unlock);
                let tmp_tx = insert_unlocking_script(&term_tx, 0, &real_unlock)?;
                let final_pre = compute_op_push_tx_preimage_with_code_sep_sighash(
                    &tmp_tx, 0, &current_utxo.script, current_utxo.satoshis, term_code_sep_idx, term_sig_hash_type,
                )?;
                if let Some(idx) = preimage_index {
                    resolved_args[idx] = SdkValue::Bytes(final_pre.clone());
                }
                final_preimage = final_pre;
                real_unlock = format!(
                    "{}{}",
                    self.build_stateful_prefix("", false),
                    self.build_unlocking_script_with_witness(method_name, resolved_args, witness_hex)?
                );
            }
            term_tx = insert_unlocking_script(&term_tx, 0, &real_unlock)?;
            if final_preimage.is_empty() && needs_op_push_tx {
                if let Some(idx) = preimage_index {
                    if let SdkValue::Bytes(ref p) = resolved_args[idx] {
                        final_preimage = p.clone();
                    }
                }
            }
        }

        // F-0071: terminal_outputs leave no change, so the rest of the inputs is
        // miner fee. Refuse a fee far above the estimate before anything is signed.
        let fee = current_utxo.satoshis + fee_utxo.map_or(0, |u| u.satoshis)
            - terminal_outputs.iter().map(|o| o.satoshis).sum::<i64>();
        if fee > TERMINAL_FEE_FLOOR_SATS && !options.is_some_and(|o| o.allow_high_fee) {
            // The fee input is still unsigned: 41 of its 148 bytes are in the tx.
            let size_bytes = term_tx.len() / 2 + if fee_utxo.is_some() { 107 } else { 0 };
            let fee_rate = provider.get_fee_rate()?;
            super::deployment::check_fee_rate("RunarContract.prepareCall terminal", Some(fee_rate))?;
            let bound = terminal_fee_bound(size_bytes, fee_rate);
            if fee > bound {
                return Err(format!(
                    "RunarContract.prepareCall({}): refusing to pay {} sats as miner fee; the limit for this \
                     {}-byte transaction is {} sats. A call with terminal_outputs has no change output, so all \
                     input value above the outputs is fee. Add an output for the surplus, use a smaller fee \
                     coin, or set allow_high_fee to pay it.",
                    method_name, fee, size_bytes, bound,
                ));
            }
        }

        // Sign the fee input (issue #118). Its BIP-143 P2PKH sighash covers only
        // hashPrevouts / hashOutputs / its own outpoint — NOT input 0's scriptSig
        // — so it stays valid even though input 0 was finalized above. Owned by
        // funding_signer ?? signer (composes with #134). The fee input sits at
        // index 1 (right after the primary contract input).
        if let Some(fee) = fee_utxo {
            let funding_signer: &dyn Signer = options
                .and_then(|o| o.funding_signer.as_ref())
                .map(|fs| fs.as_signer())
                .unwrap_or(signer);
            let fee_input_idx = 1;
            let fee_sig = funding_signer.sign(&term_tx, fee_input_idx, &fee.script, fee.satoshis, None)?;
            let fee_pubkey = funding_signer.get_public_key()?;
            let fee_script_sig = format!("{}{}", encode_push_data(&fee_sig), encode_push_data(&fee_pubkey));
            term_tx = insert_unlocking_script(&term_tx, fee_input_idx, &fee_script_sig)?;
        }

        // Compute sighash from preimage (C19: the true BIP-143 digest external
        // signers must sign — hash256(preimage), NOT sha256(preimage)).
        // D25: the ALL|FORKID digest for user Sigs (see user_sig_digest).
        let mut sighash = user_sig_digest(
            &final_preimage, &term_tx, &current_utxo.script, current_utxo.satoshis,
            term_code_sep_idx, term_sig_hash_type,
        )?;
        if let Some(sep) = recorded_sig_sep {
            sighash = user_sig_digest_at(&term_tx, &current_utxo.script, current_utxo.satoshis, sep)?;
        } else if final_preimage.is_empty() && !sig_indices.is_empty() {
            sighash = no_covenant_user_sig_digest(
                &self.artifact, method_name, &term_tx, &current_utxo.script, current_utxo.satoshis, term_code_sep_idx, parent_stateful,
            )?;
        }

        Ok(PreparedCall {
            sighash,
            preimage: final_preimage,
            tx_hex: term_tx,
            sig_indices: sig_indices.to_vec(),
            method_name: method_name.to_string(),
            resolved_args: resolved_args.clone(),
            method_selector_hex: method_selector_hex.to_string(),
            is_stateful,
            parent_stateful,
            is_terminal: true,
            needs_op_push_tx,
            method_needs_change,
            method_uses_code_part,
            change_pkh_hex: change_pkh_hex.to_string(),
            change_amount: 0,
            method_needs_new_amount: false,
            new_amount: 0,
            preimage_index,
            contract_utxo: current_utxo.clone(),
            new_locking_script: String::new(),
            new_satoshis: 0,
            has_multi_output: false,
            contract_outputs: vec![],
            code_sep_idx: term_code_sep_idx,
            sig_sep_idx: recorded_sig_sep.unwrap_or(if parent_stateful { term_code_sep_idx } else { -1 }),
            intent_witness_hex: witness_hex.to_string(),
            state_after: None,
        })
    }

    // -----------------------------------------------------------------------
    // State access
    // -----------------------------------------------------------------------

    /// Get the current contract state (for stateful contracts).
    pub fn state(&self) -> &HashMap<String, SdkValue> {
        &self.state
    }

    /// Update state values directly (for stateful contracts).
    pub fn set_state(&mut self, new_state: HashMap<String, SdkValue>) {
        self.merge_state(new_state);
    }

    /// Apply `update` to the tracked state, FixedArray fields in grouped form
    /// only (F-0448). The interpreter boundary prefers the scalar names of a
    /// field (`grid__0`) to its grouped value, so a scalar kept from an earlier
    /// call would hide a grouped value written later. In `update` the grouped
    /// value wins, as in `serialize_state`; scalars without it are folded into
    /// the tracked grouped value.
    fn merge_state(&mut self, update: HashMap<String, SdkValue>) {
        let mut merged = self.state.clone();
        merged.extend(update.iter().map(|(k, v)| (k.clone(), v.clone())));
        for field in self.artifact.state_fields.as_deref().unwrap_or(&[]) {
            let Some(fa) = &field.fixed_array else { continue };
            if !update.contains_key(&field.name) {
                let given = fa.synthetic_names.iter().filter(|n| merged.contains_key(*n)).count();
                let has_grouped = matches!(merged.get(&field.name), Some(SdkValue::Array(_)));
                // An incomplete array with nothing to complete it from stays as
                // it is: regrouping would fill the missing elements with zeros.
                if given == 0 || (given < fa.synthetic_names.len() && !has_grouped) {
                    continue;
                }
                let one = std::slice::from_ref(field);
                // flatten_fixed_array_state refuses a wrong shape.
                let flat = flatten_fixed_array_state(&merged, one);
                if let Some(value) = regroup_fixed_array_state(&flat, one).remove(&field.name) {
                    merged.insert(field.name.clone(), value);
                }
            }
            for name in &fa.synthetic_names {
                merged.remove(name);
            }
        }
        self.state = merged;
    }

    // -----------------------------------------------------------------------
    // Inscription
    // -----------------------------------------------------------------------

    /// Attach a 1sat ordinals inscription to this contract. The inscription
    /// envelope is injected into the locking script between the compiled code
    /// and the state section (if any). Once deployed, the inscription is
    /// immutable -- it persists identically across all state transitions.
    ///
    /// N-043 -- returns `Err` when the envelope would break the contract's own
    /// `SIZE(_codePart)` pin. A stateful contract with a variable-length state
    /// section carries an equality pin on the deployed code-part length, and the
    /// envelope lands INSIDE the code part (see `get_code_part_hex`). The
    /// compiler bakes that number before any inscription exists, so the pinned
    /// length and the real one differ by the envelope's size and every honest
    /// spend aborts at OP_VERIFY -- with the funds already committed. Refusing
    /// here turns a permanent, silent lock into a loud error before a single
    /// satoshi moves.
    pub fn with_inscription(&mut self, inscription: Inscription) -> Result<&mut Self, String> {
        let previous = self.inscription.take();
        self.inscription = Some(inscription);
        if let Err(e) = self.assert_code_part_length_pin_honoured() {
            self.inscription = previous;
            return Err(e);
        }
        Ok(self)
    }

    /// Verify that every equality `verify_code_part_len` pin the compiler baked
    /// into this artifact still describes the code part this contract produces.
    ///
    /// The check is the invariant itself, not a restatement of the compiler's
    /// derivation: it decodes the pinned number straight out of the code this
    /// contract really deploys and compares it to `get_code_part_hex()`. So it
    /// permits every combination that actually works -- a stateless contract or
    /// a fixed-size state layout carries no pin at all, and a deploy-time pin
    /// (N-051 `codePartLenSlots`) is patched to the inscribed length -- and
    /// rejects only the shape that would lock funds: a pin baked at compile
    /// time, which no envelope can satisfy.
    fn assert_code_part_length_pin_honoured(&self) -> Result<(), String> {
        let pinned = decode_exact_code_part_len_pins(&self.try_build_code_script()?);
        if pinned.is_empty() {
            return Ok(());
        }
        let actual = self.get_code_part_hex().len() / 2;
        for value in pinned {
            if value == actual {
                continue;
            }
            return Err(format!(
                "RunarContract::with_inscription: {} pins SIZE(_codePart) == {}, but \
                 with this inscription attached the code part is {} bytes. Deploying \
                 it would make every spend fail OP_VERIFY and lock the contract's \
                 funds permanently. An inscription cannot be attached to a stateful \
                 contract with a variable-length state section: the envelope is part \
                 of the code part, and its length is not known when the pin is compiled",
                self.artifact.contract_name, value, actual,
            ));
        }
        Ok(())
    }

    /// Returns the current inscription, if any.
    pub fn inscription(&self) -> Option<&Inscription> {
        self.inscription.as_ref()
    }

    // -----------------------------------------------------------------------
    // Script construction
    // -----------------------------------------------------------------------

    /// Get the full locking script hex for the contract.
    ///
    /// For stateful contracts this includes the code followed by OP_RETURN and
    /// the serialized state fields. When an inscription is attached and the
    /// script is built from template (not loaded from chain), the inscription
    /// envelope is spliced between the code and the state section.
    pub fn get_locking_script(&self) -> String {
        // Use stored code script from chain if available (reconnected contract).
        // When loaded from chain, code_script already contains the inscription
        // envelope (if any). When built from the template, we splice it in.
        let built_from_template = self.code_script.is_none();
        let mut script = self
            .code_script
            .clone()
            .unwrap_or_else(|| self.build_code_script());

        // Inject inscription envelope between code and state (template-built only;
        // chain-loaded code_script already includes it).
        if built_from_template {
            if let Some(ref insc) = self.inscription {
                script.push_str(&build_inscription_envelope(
                    &insc.content_type,
                    &insc.data,
                ));
            }
        }

        // Append state section for stateful contracts
        if let Some(ref state_fields) = self.artifact.state_fields {
            if !state_fields.is_empty() {
                let state_hex = serialize_state(state_fields, &self.state);
                if !state_hex.is_empty() {
                    script.push_str("6a"); // OP_RETURN
                    script.push_str(&state_hex);
                }
            }
        }

        script
    }

    pub(crate) fn inscription_ref(&self) -> Option<&Inscription> {
        self.inscription.as_ref()
    }

    pub(crate) fn build_code_part_hex_for_spec(&self) -> String {
        let built_from_template = self.code_script.is_none();
        let mut code = self
            .code_script
            .clone()
            .unwrap_or_else(|| self.build_code_script());
        if built_from_template {
            if let Some(ref insc) = self.inscription {
                code.push_str(&build_inscription_envelope(&insc.content_type, &insc.data));
            }
        }
        code
    }

    /// Build the code portion of the locking script from the artifact and
    /// constructor args. This is the script without any state suffix.
    ///
    /// Panics on a malformed `codePartLenSlots` descriptor; `deploy` and
    /// `with_inscription` surface the same failure as an `Err` first.
    fn build_code_script(&self) -> String {
        self.try_build_code_script()
            .unwrap_or_else(|e| panic!("RunarContract: {}", e))
    }

    /// N-223: shared out-of-range guard for every `constructor_args[param_index]`
    /// read in this file. The constructor only checks
    /// `constructor_args.len() == abi.constructor.params.len()` — it never
    /// cross-checks that every `ConstructorSlot`'s `param_index` actually falls
    /// within that range. Before this fix, `try_build_code_script`,
    /// `adjust_code_sep_offset`, and `resolved_code_sep_slot_values` each
    /// indexed `self.constructor_args` directly: a malformed or hostile
    /// artifact's out-of-range `param_index` crashed with a raw Rust
    /// "index out of bounds" panic instead of a named error (this item's
    /// brief: "Go/Rust/Zig/Python crash with a raw index error").
    fn resolve_constructor_arg(&self, param_index: usize) -> Result<&SdkValue, String> {
        self.constructor_args.get(param_index).ok_or_else(|| {
            format!(
                "constructorSlots entry for {} has out-of-range paramIndex {} (constructorArgs has {} entries)",
                self.artifact.contract_name,
                param_index,
                self.constructor_args.len()
            )
        })
    }

    /// Fallible core of [`Self::build_code_script`].
    fn try_build_code_script(&self) -> Result<String, String> {
        let mut script = self.artifact.script.clone();

        let has_constructor_slots = self
            .artifact
            .constructor_slots
            .as_ref()
            .map_or(false, |s| !s.is_empty());
        let has_code_sep_slots = self
            .artifact
            .code_sep_index_slots
            .as_ref()
            .map_or(false, |s| !s.is_empty());
        // F-0141: a codePartLenSlots-only artifact still needs its length pins
        // patched; skipping this block deployed the template placeholder and
        // made every spend fail (matches Java ContractScript.buildCodeScript).
        let has_code_part_len_slots = self
            .artifact
            .code_part_len_slots
            .as_ref()
            .map_or(false, |s| !s.is_empty());

        if has_constructor_slots || has_code_sep_slots || has_code_part_len_slots {
            // Build a unified list of all template slot substitutions, then process
            // them in descending byte-offset order so each splice doesn't invalidate
            // the positions of earlier (higher-offset) entries.
            let mut subs: Vec<(usize, String)> = Vec::new();

            // Constructor arg slots: replace OP_0 placeholder with encoded arg
            if let Some(ref slots) = self.artifact.constructor_slots {
                for slot in slots {
                    subs.push((
                        slot.byte_offset,
                        encode_arg(self.resolve_constructor_arg(slot.param_index)?),
                    ));
                }
            }

            // CodeSepIndex slots: replace OP_0 placeholder with encoded adjusted
            // codeSeparatorIndex.
            if has_code_sep_slots {
                let resolved = self.resolved_code_sep_slot_values();
                for rs in &resolved {
                    subs.push((
                        rs.0,
                        encode_script_number(rs.1 as i64),
                    ));
                }
            }

            // Sort descending by byte offset and apply
            subs.sort_by(|a, b| b.0.cmp(&a.0));
            for (byte_offset, encoded) in &subs {
                let hex_offset = byte_offset * 2;
                let before = &script[..hex_offset];
                let after = &script[hex_offset + 2..];
                script = format!("{}{}{}", before, encoded, after);
            }

            // N-051: the deploy-time code-part length pins. The inscription
            // envelope, when present, is part of `_codePart` (see
            // `get_code_part_hex`).
            let envelope_len = self
                .inscription
                .as_ref()
                .map_or(0, |insc| build_inscription_envelope(&insc.content_type, &insc.data).len() / 2);
            let code_part_len = script.len() / 2 + envelope_len;
            return patch_code_part_len_slots(&self.artifact, &script, &subs, code_part_len);
        }
        // R84: no fallback append for args without a constructor slot. A
        // ctor arg with no corresponding constructor_slots entry means the
        // property it initializes was eliminated by DCE (never read by any
        // surviving method), so there is no placeholder in the compiled
        // template for it to fill — appending it would deploy a script that
        // is not the one the compiler produced (and fails the consensus
        // clean-stack rule on spend; see packages/runar-sdk's
        // n013-dce-eliminated-ctor-args.test.ts). Matches the Java SDK,
        // which never had this fallback.

        Ok(script)
    }

    /// Build the unlocking script for a method call.
    ///
    /// The unlocking script pushes the method arguments onto the stack in
    /// order, followed by a method selector (the method index as a Script
    /// number) if the contract has multiple public methods.
    pub fn build_unlocking_script(
        &self,
        method_name: &str,
        args: &[SdkValue],
    ) -> Result<String, String> {
        self.build_unlocking_script_with_witness(method_name, args, "")
    }

    /// `build_unlocking_script` with the method's pre-encoded intent-witness
    /// pushes (`build_intent_witness_hex`) placed after the args and before
    /// the selector. N-412: the auto-injected `_prevOutScript_<i>` /
    /// `_serialisedOutputs` params are the LAST ABI params, so the script
    /// reads them directly beneath the selector — the slot the stateful
    /// unlock gives them too (after the preimage, before the selector).
    fn build_unlocking_script_with_witness(
        &self,
        method_name: &str,
        args: &[SdkValue],
        witness_hex: &str,
    ) -> Result<String, String> {
        let mut script = String::new();

        // Push each argument
        for arg in args {
            script.push_str(&encode_arg(arg));
        }
        script.push_str(witness_hex);

        // If there are multiple public methods, push the method selector
        let public_methods: Vec<&AbiMethod> = self
            .artifact
            .abi
            .methods
            .iter()
            .filter(|m| m.is_public)
            .collect();

        if public_methods.len() > 1 {
            let method_index = public_methods
                .iter()
                .position(|m| m.name == method_name)
                .ok_or_else(|| {
                    format!(
                        "buildUnlockingScript: public method '{}' not found",
                        method_name
                    )
                })?;
            script.push_str(&encode_script_number(method_index as i64));
        }

        Ok(script)
    }

    // -----------------------------------------------------------------------
    // Reconnection
    // -----------------------------------------------------------------------

    /// Reconnect to an existing deployed contract from a UTXO.
    ///
    /// Parses the on-chain script to extract the code portion, inscription
    /// envelope (if any), and state (for stateful contracts). The returned
    /// contract is ready for method calls.
    pub fn from_utxo(
        artifact: RunarArtifact,
        utxo: &Utxo,
    ) -> Result<Self, String> {
        // N-320: the script is untrusted. Refuse anything that is not whole
        // bytes of ASCII hex before any reader slices it — the N-317 rule.
        if !crate::sdk::script_utils::is_hex_bytes(&utxo.script) {
            return Err("RunarContract::from_utxo: script is not an even-length hex string".to_string());
        }
        // Recover the real constructor args baked into the deployed script
        // (issue #119). Filling zeros made restored stateful spends compute the
        // wrong state continuation and codesep/OP_PUSH_TX offset — unspendable.
        let restored_args = restore_constructor_args(&artifact, &utxo.script)?;

        let mut contract = RunarContract::new_inner(artifact, restored_args, false);

        // Store the code portion of the on-chain script.
        // Use opcode-aware walking to find the real OP_RETURN (not a 0x6a
        // byte inside push data).
        if let Some(ref state_fields) = contract.artifact.state_fields {
            if !state_fields.is_empty() {
                // Stateful: code is everything before the last OP_RETURN
                let last_op_return = find_last_op_return(&utxo.script);
                contract.code_script = Some(
                    last_op_return
                        .map(|pos| utxo.script[..pos].to_string())
                        .unwrap_or_else(|| utxo.script.clone()),
                );
            } else {
                contract.code_script = Some(utxo.script.clone());
            }
        } else {
            // Stateless: the full on-chain script IS the code
            contract.code_script = Some(utxo.script.clone());
        }

        // Detect inscription envelope in the code portion. Keep it in code_script
        // (do NOT strip) so that stateful continuation outputs preserve it.
        if let Some(ref cs) = contract.code_script {
            if let Some(insc) = parse_inscription_envelope(cs) {
                contract.inscription = Some(insc);
            }
        }

        // Set the current UTXO
        contract.current_utxo = Some(utxo.clone());

        // Extract state if this is a stateful contract.
        //
        // FAILS CLOSED (C2). `utxo.script` is a locking script any third party
        // can construct, and the state decoded from it is what the next `call`
        // commits to in the continuation output. A blob that does not decode
        // EXACTLY as the artifact's `state_fields` describe is an error, not a
        // panic and not constructor-initial values dressed up as live state.
        if let Some(ref state_fields) = contract.artifact.state_fields {
            if !state_fields.is_empty() {
                match extract_state_from_script(&contract.artifact, &utxo.script) {
                    Ok(Some(state)) => contract.state = state,
                    // N-320 (C10, as in TS): no state section at all is a
                    // refusal, not constructor-initial values presented as
                    // live on-chain state.
                    Ok(None) => {
                        return Err(format!(
                            "RunarContract::from_utxo: no state section (OP_RETURN) in the script, but {} declares {} state field(s)",
                            contract.artifact.contract_name,
                            state_fields.len()
                        ))
                    }
                    Err(e) => return Err(format!("RunarContract::from_utxo: {e}")),
                }
            }
        }

        // F-0308: a script of another contract would put foreign code into the
        // next continuation.
        if !crate::sdk::script_utils::is_deployed_from_artifact(&contract.artifact, &utxo.script)? {
            return Err(format!(
                "RunarContract::from_utxo: the script was not produced from the artifact {}",
                contract.artifact.contract_name
            ));
        }

        Ok(contract)
    }

    /// Reconnect to an existing deployed contract from its deployment transaction.
    pub fn from_txid(
        artifact: RunarArtifact,
        txid: &str,
        output_index: usize,
        provider: &dyn Provider,
    ) -> Result<Self, String> {
        let tx = provider.get_transaction(txid)?;

        if output_index >= tx.outputs.len() {
            return Err(format!(
                "RunarContract.fromTxId: output index {} out of range (tx has {} outputs)",
                output_index,
                tx.outputs.len()
            ));
        }

        let output = &tx.outputs[output_index];

        RunarContract::from_utxo(artifact, &Utxo {
            txid: txid.to_string(),
            output_index: output_index as u32,
            satoshis: output.satoshis,
            script: output.script.clone(),
        })
    }

    // -----------------------------------------------------------------------
    // Private helpers
    // -----------------------------------------------------------------------

    fn find_method(&self, name: &str) -> Option<AbiMethod> {
        self.artifact
            .abi
            .methods
            .iter()
            .find(|m| m.name == name && m.is_public)
            .cloned()
    }

    /// Get the code script hex (locking script without state) for use as _codePart.
    /// Returns the code portion that the on-chain contract uses for output reconstruction.
    /// Includes the inscription envelope if one is attached -- this is required for
    /// stateful contracts where the on-chain hashOutputs verification includes
    /// the envelope as part of the codePart.
    fn get_code_part_hex(&self) -> String {
        if let Some(ref cs) = self.code_script {
            return cs.clone();
        }
        let mut code = self.build_code_script();
        if let Some(ref insc) = self.inscription {
            code.push_str(&build_inscription_envelope(&insc.content_type, &insc.data));
        }
        code
    }

    /// Adjust code separator byte offset for constructor arg and codeSepIndex
    /// slot substitution. Both slot types replace OP_0 (1 byte) with encoded
    /// push data, shifting subsequent byte offsets.
    fn adjust_code_sep_offset(&self, base_offset: usize) -> usize {
        let mut shift: isize = 0;
        if let Some(ref slots) = self.artifact.constructor_slots {
            for slot in slots {
                if slot.byte_offset < base_offset {
                    let encoded = encode_arg(
                        self.resolve_constructor_arg(slot.param_index)
                            .unwrap_or_else(|e| panic!("RunarContract: {}", e)),
                    );
                    shift += (encoded.len() / 2) as isize - 1;
                }
            }
        }
        // Account for codeSepIndex slot expansions
        for (template_offset, adjusted_value) in self.resolved_code_sep_slot_values() {
            if template_offset < base_offset {
                let encoded = encode_script_number(adjusted_value as i64);
                shift += (encoded.len() / 2) as isize - 1;
            }
        }
        (base_offset as isize + shift) as usize
    }

    /// Resolve the adjusted codeSep index values for all codeSepIndex slots,
    /// processing them in ascending template byte-offset order so that each
    /// slot's value correctly accounts for earlier slots' expansions.
    fn resolved_code_sep_slot_values(&self) -> Vec<(usize, usize)> {
        let slots = match self.artifact.code_sep_index_slots {
            Some(ref s) if !s.is_empty() => s,
            _ => return Vec::new(),
        };

        // Sort by template byte offset ascending (left-to-right in the script)
        let mut sorted = slots.clone();
        sorted.sort_by_key(|s| s.byte_offset);

        let mut result: Vec<(usize, usize)> = Vec::new();

        for slot in &sorted {
            // Compute the fully-adjusted codeSep index: constructor expansion +
            // expansion from earlier codeSepIndex slots that precede this slot's codeSepIndex.
            let mut shift: isize = 0;
            if let Some(ref cs_slots) = self.artifact.constructor_slots {
                for cs in cs_slots {
                    if cs.byte_offset < slot.code_sep_index {
                        let encoded = encode_arg(
                            self.resolve_constructor_arg(cs.param_index)
                                .unwrap_or_else(|e| panic!("RunarContract: {}", e)),
                        );
                        shift += (encoded.len() / 2) as isize - 1;
                    }
                }
            }
            for &(prev_offset, prev_value) in &result {
                if prev_offset < slot.code_sep_index {
                    let prev_encoded = encode_script_number(prev_value as i64);
                    shift += (prev_encoded.len() / 2) as isize - 1;
                }
            }
            result.push((
                slot.byte_offset,
                (slot.code_sep_index as isize + shift) as usize,
            ));
        }

        result
    }

    /// F-0204 / F-0250: the `script_code_params` separator that all of the
    /// method's params of `param_type` share; `None` when the artifact records
    /// none. When they do not share one: an error if a single digest cannot
    /// cover them, which for Sigs means that every path in `script_code_paths`
    /// checks two parts. Otherwise a spend takes one of the other paths: the
    /// result is the part they share, or `None` when it depends on the branch,
    /// which the SDK cannot see. `slots` limits this to the params
    /// at these arg indices (the params the SDK supplies itself come after the
    /// user's, so an arg index is a param index).
    fn recorded_separator(
        &self,
        method_index: usize,
        param_type: &str,
        slots: Option<&[usize]>,
    ) -> Result<Option<i64>, String> {
        let Some(entries) = &self.artifact.script_code_params else { return Ok(None) };
        let Some(method) = self.artifact.abi.methods.iter().filter(|m| m.is_public).nth(method_index) else {
            return Ok(None);
        };
        let mut parts: HashMap<&str, i64> = HashMap::new();
        for (i, p) in method.params.iter().enumerate() {
            if p.param_type != param_type || slots.is_some_and(|s| !s.contains(&i)) {
                continue;
            }
            for e in entries.iter().filter(|e| e.method == method.name && e.param == p.name) {
                parts.insert(&p.name, e.separator);
            }
        }
        let separators: HashSet<i64> = parts.values().copied().collect();
        if separators.len() < 2 && !separators.contains(&-2) {
            return Ok(separators.into_iter().next());
        }
        if param_type == "Sig" && !separators.contains(&-2) {
            let needed = |params: &[String]| -> HashSet<i64> {
                params.iter().filter_map(|p| parts.get(p.as_str()).copied()).collect()
            };
            let paths = self.artifact.script_code_paths.iter().flatten().filter(|p| p.method == method.name);
            let single: Vec<HashSet<i64>> = paths.map(|p| needed(&p.params)).filter(|n| n.len() <= 1).collect();
            if let Some(first) = single.first() {
                let same = single.iter().all(|n| n == first);
                return Ok(if same { first.iter().next().copied() } else { None });
            }
        }
        Err(format!(
            "RunarContract: method '{}' checks its {} params against more than one part of the \
             locking script (before and after an OP_CODESEPARATOR), so no single digest covers them; \
             refusing to build the call (F-0204)",
            method.name, param_type
        ))
    }

    /// The part of `script` that the Sig at arg index `sig_index` covers: the
    /// one recorded for it, else what follows the separator at `fallback`
    /// (-1 = the whole script).
    fn sig_subscript(&self, script: &str, method_index: usize, sig_index: usize, fallback: i64) -> Result<String, String> {
        let sep_idx = self.recorded_sig_separator(method_index, &[sig_index])?.unwrap_or(fallback);
        let start = usize::try_from(sep_idx).map_or(0, |i| (i + 1) * 2);
        Ok(script.get(start..).unwrap_or(script).to_string())
    }

    /// Byte offset, in the deployed script, of the separator at this position
    /// in `code_separator_indices`.
    fn separator_offset(&self, position: i64) -> Result<i64, String> {
        let offset = usize::try_from(position).ok().and_then(|i| match &self.code_script {
            Some(code_script) => find_codesep_offsets(code_script).get(i).copied(),
            None => {
                let template = self.artifact.code_separator_indices.as_ref()?.get(i)?;
                Some(self.adjust_code_sep_offset(*template))
            }
        });
        offset.map(|o| o as i64).ok_or_else(|| {
            format!(
                "RunarContract: scriptCodeParams names OP_CODESEPARATOR {position}, which the script does not have (F-0204)"
            )
        })
    }

    /// The separator offset whose following script part the method's user Sigs
    /// cover (-1 = the whole script), or `None` when the artifact does not
    /// record it or there is no Sig to sign (the caller passed every signature).
    fn recorded_sig_separator(&self, method_index: usize, sig_indices: &[usize]) -> Result<Option<i64>, String> {
        if sig_indices.is_empty() {
            return Ok(None);
        }
        match self.recorded_separator(method_index, "Sig", Some(sig_indices))? {
            Some(position) if position != -1 => self.separator_offset(position).map(Some),
            whole_or_none => Ok(whole_or_none),
        }
    }

    /// Get the byte offset of the `OP_CODESEPARATOR` the method's covenant
    /// preimage starts after, or -1 if there is none.
    ///
    /// F-0250: the artifact's `script_code_params` names it. The lookup by
    /// method index below is for artifacts without that field:
    /// `code_separator_indices` has one entry per emitted separator, not one
    /// per method.
    ///
    /// When `code_script` is set (i.e., the contract is loaded from chain, OR
    /// the deploy script has already been built from real constructor args),
    /// we walk the actual script and return the true on-chain byte position.
    /// This is required because `from_txid` populates `constructor_args` with
    /// dummy `SdkValue::Int(0)` placeholders — the real arg bytes are already
    /// baked into the on-chain locking script — so `adjust_code_sep_offset()`
    /// computes a shift of zero and returns the wrong offset whenever the
    /// `OP_CODESEPARATOR` sits after constructor slots that expand at deploy
    /// time (e.g. PubKey args = 1 → 34 bytes). The symptom of using the wrong
    /// offset is NULLFAIL at `OP_CHECKSIG` for terminal methods.
    ///
    /// Falls back to the legacy template-adjusted offset for synthetic /
    /// unit-test paths that have no `code_script` available.
    ///
    /// `preimage_slots`: see [`Self::recorded_separator`].
    fn get_code_sep_index(&self, method_index: usize, preimage_slots: Option<&[usize]>) -> i64 {
        // `prepare_call` has already refused a method with no single part, and a
        // separator the script does not have.
        if let Ok(Some(position)) = self.recorded_separator(method_index, "SigHashPreimage", preimage_slots) {
            if let Ok(offset) = self.separator_offset(position) {
                return offset;
            }
        }
        if let Some(ref code_script) = self.code_script {
            if let Some(ref indices) = self.artifact.code_separator_indices {
                let real_offsets = find_codesep_offsets(code_script);
                if method_index < indices.len() && method_index < real_offsets.len() {
                    return real_offsets[method_index] as i64;
                }
            }
            if self.artifact.code_separator_index.is_some() {
                let real_offsets = find_codesep_offsets(code_script);
                if let Some(&off) = real_offsets.first() {
                    return off as i64;
                }
            }
        }

        if let Some(ref indices) = self.artifact.code_separator_indices {
            if method_index < indices.len() {
                return self.adjust_code_sep_offset(indices[method_index]) as i64;
            }
        }
        if let Some(idx) = self.artifact.code_separator_index {
            return self.adjust_code_sep_offset(idx) as i64;
        }
        -1
    }

    /// Whether the artifact has OP_CODESEPARATOR.
    fn has_code_separator(&self) -> bool {
        self.artifact.code_separator_index.is_some()
            || self.artifact.code_separator_indices.as_ref().map_or(false, |v| !v.is_empty())
    }

    /// Build the prefix for a stateful unlocking script: optionally _codePart.
    ///
    /// BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
    /// preimage (see codegen emit_check_preimage_binding), so NO signature is
    /// pushed here — the unlocking script carries only _codePart (if needed) and
    /// the preimage. The `op_sig_hex` parameter is retained for call-site
    /// compatibility but ignored.
    fn build_stateful_prefix(&self, op_sig_hex: &str, needs_code_part: bool) -> String {
        let _ = op_sig_hex;
        let mut prefix = String::new();
        if needs_code_part && self.has_code_separator() {
            prefix.push_str(&encode_push_data(&self.get_code_part_hex()));
        }
        prefix
    }

    /// The script the preimage param `param` of `method_name` carries: the code
    /// part and `tail`, from after the OP_CODESEPARATOR the method checks it at.
    /// `Err` when the artifact does not say which one that is. The lookup by
    /// method index is for artifacts without `script_code_params`. It can name the
    /// wrong separator when there are more than one per method (stateful) or one
    /// in all (stateless).
    pub(crate) fn preimage_script(&self, method_name: &str, param: &str, tail: &str) -> Result<String, String> {
        let artifact = &self.artifact;
        let methods: Vec<&AbiMethod> = artifact.abi.methods.iter().filter(|m| m.is_public).collect();
        let index = (methods.iter().position(|m| m.name == method_name))
            .ok_or_else(|| format!("the artifact has no public method '{method_name}'"))?;
        let slots: Vec<usize> = methods[index].params.iter().position(|p| p.name == param).into_iter().collect();
        let separator = match self.recorded_separator(index, "SigHashPreimage", Some(&slots))? {
            Some(position) => self.separator_offset(position)?,
            None => {
                let stateful = match artifact.parent_class.as_deref() {
                    Some(class) => class == "StatefulSmartContract",
                    None => artifact.state_fields.as_ref().is_some_and(|f| !f.is_empty()),
                };
                let limit = if stateful { methods.len() } else { 1 };
                if artifact.script_code_params.as_ref().is_some_and(|p| !p.is_empty())
                    || artifact.code_separator_indices.as_ref().is_some_and(|i| i.len() > limit)
                {
                    return Err(format!(
                        "the artifact does not record which part of the script '{method_name}' checks '{param}' against\
                         ; compile the contract again with a current compiler"
                    ));
                }
                self.get_code_sep_index(index, Some(&slots))
            }
        };
        Ok((self.get_code_part_hex() + tail).split_off((separator + 1) as usize * 2))
    }

    /// Find the public method index for a method name, or 0 if not found.
    fn find_method_index(&self, name: &str) -> usize {
        let public_methods: Vec<&AbiMethod> = self.artifact.abi.methods.iter().filter(|m| m.is_public).collect();
        public_methods.iter().position(|m| m.name == name).unwrap_or(0)
    }

    /// Issue #123: the declared `@sighash` mode for the public method at
    /// `method_index`, or the default `ALL|FORKID` (0x41). Same public-method
    /// index convention as [`get_code_sep_index`]. The OP_PUSH_TX preimage MUST
    /// be built under this flag or the on-chain binding fails to verify.
    fn get_sig_hash_type(&self, method_index: usize) -> u32 {
        self.artifact
            .abi
            .methods
            .iter()
            .filter(|m| m.is_public)
            .nth(method_index)
            .and_then(|m| m.sig_hash_type)
            .map(|v| (v & 0xff) as u32)
            .unwrap_or(0x41)
    }
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

/// Walk a hex-encoded script and return the byte offsets of every
/// `OP_CODESEPARATOR` (`0xab`) that sits at a real opcode boundary
/// (i.e., not inside push-data).
///
/// Used by `get_code_sep_index` to recover the true on-chain byte offsets
/// when the in-memory constructor args don't reflect what was actually
/// baked into the locking script (e.g. after `from_txid` populates dummy
/// `Int(0)` placeholders).
pub(crate) fn find_codesep_offsets(script_hex: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let len = script_hex.len();
    while off + 2 <= len {
        let op = u8::from_str_radix(&script_hex[off..off + 2], 16).unwrap_or(0);
        let byte_pos = off / 2;
        if op == 0xab {
            out.push(byte_pos);
            off += 2;
        } else if (0x01..=0x4b).contains(&op) {
            off += 2 + (op as usize) * 2;
        } else if op == 0x4c {
            if off + 4 > len { break; }
            let push_len = u8::from_str_radix(&script_hex[off + 2..off + 4], 16).unwrap_or(0) as usize;
            off += 4 + push_len * 2;
        } else if op == 0x4d {
            if off + 6 > len { break; }
            let lo = u8::from_str_radix(&script_hex[off + 2..off + 4], 16).unwrap_or(0) as usize;
            let hi = u8::from_str_radix(&script_hex[off + 4..off + 6], 16).unwrap_or(0) as usize;
            let push_len = lo | (hi << 8);
            off += 6 + push_len * 2;
        } else if op == 0x4e {
            if off + 10 > len { break; }
            let b0 = u8::from_str_radix(&script_hex[off + 2..off + 4], 16).unwrap_or(0) as usize;
            let b1 = u8::from_str_radix(&script_hex[off + 4..off + 6], 16).unwrap_or(0) as usize;
            let b2 = u8::from_str_radix(&script_hex[off + 6..off + 8], 16).unwrap_or(0) as usize;
            let b3 = u8::from_str_radix(&script_hex[off + 8..off + 10], 16).unwrap_or(0) as usize;
            let push_len = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
            off += 10 + push_len * 2;
        } else {
            off += 2;
        }
    }
    out
}

/// Extract all input outpoints from a raw tx hex as a concatenated hex string.
/// Each outpoint is txid (32 bytes LE) + vout (4 bytes LE) = 36 bytes.
fn extract_all_prevouts(tx_hex: &str) -> String {
    let bytes: Vec<u8> = (0..tx_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&tx_hex[i..i + 2], 16).unwrap_or(0))
        .collect();
    let mut offset = 4; // skip version (4 bytes)
    // Read varint for input count
    let (input_count, varint_size) = read_varint_bytes(&bytes, offset);
    offset += varint_size;

    let mut prevouts = String::new();
    for _ in 0..input_count {
        // txid (32 bytes) + vout (4 bytes) = 36 bytes of outpoint
        for b in &bytes[offset..offset + 36] {
            prevouts.push_str(&format!("{:02x}", b));
        }
        offset += 36; // skip outpoint
        // Read script length varint
        let (script_len, vsize) = read_varint_bytes(&bytes, offset);
        offset += vsize;
        offset += script_len as usize; // skip script
        offset += 4; // skip sequence
    }
    prevouts
}

fn read_varint_bytes(bytes: &[u8], offset: usize) -> (u64, usize) {
    let first = bytes[offset];
    if first < 0xfd {
        (first as u64, 1)
    } else if first == 0xfd {
        let val = (bytes[offset + 1] as u64) | ((bytes[offset + 2] as u64) << 8);
        (val, 3)
    } else if first == 0xfe {
        let val = (bytes[offset + 1] as u64)
            | ((bytes[offset + 2] as u64) << 8)
            | ((bytes[offset + 3] as u64) << 16)
            | ((bytes[offset + 4] as u64) << 24);
        (val, 5)
    } else {
        // 0xff: 8-byte varint (unlikely for tx input counts)
        (0, 9)
    }
}

/// Resolve the satoshi amount for a stateful contract's continuation output
/// at the moment the SDK builds the spending transaction.
///
/// Resolution order (highest priority first):
///   1. `options.satoshis` (caller override via `CallOptions`)
///   2. User's `outputSatoshis` arg at the matching position in
///      `resolved_args` when the method declares it as a public param
///   3. An explicit single `this.addOutput(<sats>, ...)` recorded by the ANF
///      interpreter (`ordered_outputs`) — see below
///   4. Legacy fallback to `current_utxo_satoshis`
///
/// Rung 3 honors an explicit `this.addOutput(<sats>, ...)` state continuation:
/// the ANF interpreter records that amount in `ordered_outputs` (one
/// `OrderedOutputKind::State` entry per addOutput). A method with a single
/// explicit addOutput and NO raw output must build its continuation at that
/// amount, not default to the spent input's value — otherwise the covenant's
/// hashOutputs binding rejects the spend and funds are stranded. Finding G1
/// reads the same satoshis but only on the raw-output-present branch; this
/// generalizes it to the no-raw single-continuation path. With no explicit
/// addOutput (the auto-injected continuation) `ordered_outputs` is empty and the
/// input-value default is kept. Multiple outputs, or a lone raw output, also
/// fall through to the legacy default — those layouts are handled elsewhere.
///
/// This is extracted from `RunarContract::prepare_call_terminal` so external
/// regression tests can assert the rung priority directly without standing up
/// a full stateful-contract deploy + call cycle.
pub fn resolve_continuation_satoshis(
    user_param_names: &[&str],
    resolved_args: &[SdkValue],
    options_satoshis: Option<i64>,
    ordered_outputs: &[anf_interpreter::OrderedOutputEntry],
    current_utxo_satoshis: i64,
) -> i64 {
    let user_outputs_satoshis = user_param_names
        .iter()
        .position(|n| *n == "outputSatoshis")
        .and_then(|i| match resolved_args.get(i) {
            Some(SdkValue::Int(v)) => Some(*v),
            _ => None,
        });
    let state_entry_count = ordered_outputs
        .iter()
        .filter(|o| o.kind == anf_interpreter::OrderedOutputKind::State)
        .count();
    let single_explicit_state_sats = if ordered_outputs.len() == 1 && state_entry_count == 1 {
        ordered_outputs
            .iter()
            .find(|o| o.kind == anf_interpreter::OrderedOutputKind::State)
            .map(|o| o.satoshis)
    } else {
        None
    };
    options_satoshis
        .or(user_outputs_satoshis)
        .or(single_explicit_state_sats)
        .unwrap_or(current_utxo_satoshis)
}

/// Constructor param types whose arg is spliced into the locking script as a
/// push of hex-decoded bytes.
/// D25 hidden state field (mirrors the compiler's TWIN_BINDING_FIELD).
const TWIN_BINDING_FIELD: &str = "_spentOutpointHash";

/// sha256 of a spent outpoint as BIP-143 serializes it (txid in wire order ||
/// vout u32 LE), hex. None when the txid is not 32 bytes of hex.
fn spent_outpoint_hash(u: &Utxo) -> Option<String> {
    if u.txid.len() != 64 || !u.txid.is_ascii() {
        return None;
    }
    let mut wire = (0..32)
        .map(|i| u8::from_str_radix(&u.txid[2 * i..2 * i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    wire.reverse();
    wire.extend_from_slice(&u.output_index.to_le_bytes());
    Some(Sha256::digest(&wire).iter().map(|b| format!("{:02x}", b)).collect())
}

const BYTE_STRING_CTOR_TYPES: &[&str] = &[
    "ByteString", "PubKey", "Sig", "Addr", "Ripemd160", "Sha256",
    "Point", "P256Point", "P384Point", "SigHashPreimage",
];

/// D12 PQ-F1: the public-key length each post-quantum verifier's compiled
/// script splits its pk operand into: WOTS+ pubSeed(32)||pkRoot(32), SLH-DSA
/// PK.seed(n)||PK.root(n) (FIPS 205; n = 16 / 24 / 32).
fn pq_pub_key_len(func: &str) -> Option<usize> {
    match func {
        "verifyWOTS" => Some(64),
        "verifyWOTSPlus" => Some(104),
        "verifySLHDSA_SHA2_128s" | "verifySLHDSA_SHA2_128f" => Some(32),
        "verifySLHDSA_SHA2_192s" | "verifySLHDSA_SHA2_192f" => Some(48),
        "verifySLHDSA_SHA2_256s" | "verifySLHDSA_SHA2_256f" => Some(64),
        _ => None,
    }
}

/// PQ-F1: refuse a constructor arg that flows straight (as a property load)
/// into a post-quantum verifier's public-key operand with the wrong length for
/// the parameter set. Such a key deploys fine, and then the owner's valid
/// signature is refused forever. The params come from the artifact's
/// `pqPubKeyParams` (stateless artifacts included); an artifact that predates
/// the field falls back to the same walk over its ANF (stateful only). Keys
/// supplied at spend time (e.g. hash-committed) cannot be checked. Same
/// message in all seven SDKs.
fn check_pq_pub_key_ctor_args(artifact: &RunarArtifact, args: &[SdkValue]) {
    let derived;
    let params: &[PqPubKeyParam] = match artifact.pq_pub_key_params.as_ref() {
        Some(p) => p,
        None => {
            let Some(anf) = artifact.anf.as_ref() else { return };
            let names: Vec<String> = artifact.abi.constructor.params.iter().map(|p| p.name.clone()).collect();
            derived = pq_pub_key_params_from_anf(anf, &names);
            &derived
        }
    };
    for p in params {
        if let Some(SdkValue::Bytes(h)) = args.get(p.index) {
            if h.len() % 2 == 0 && h.len() / 2 != p.length {
                panic!(
                    "RunarContract: constructor arg '{}' is the {} public key and must be exactly {} bytes, got {}. \
                     A locking script built from it would refuse every valid signature, so the output could never be spent (PQ-F1)",
                    p.name, p.scheme, p.length, h.len() / 2
                );
            }
        }
    }
}

/// `pqPubKeyParams` derived from an artifact's ANF exactly as the compilers do
/// (packages/runar-ir-schema/src/pq-pubkey.ts): every method, nested if / loop
/// bodies, `@ref:` aliases, pk = the verifier call's third arg, kept to
/// constructor params, deduplicated, sorted by (index, scheme).
fn pq_pub_key_params_from_anf(anf: &super::anf_interpreter::ANFProgram, ctor_names: &[String]) -> Vec<PqPubKeyParam> {
    fn walk<'a>(
        bindings: &mut dyn Iterator<Item = (&'a str, &'a serde_json::Value)>,
        props: &mut HashMap<String, String>,
        ctor_names: &[String],
        out: &mut Vec<PqPubKeyParam>,
    ) {
        for (name, v) in bindings {
            match v.get("kind").and_then(|k| k.as_str()).unwrap_or("") {
                "load_prop" => {
                    if let Some(p) = v.get("name").and_then(|n| n.as_str()) {
                        props.insert(name.to_string(), p.to_string());
                    }
                }
                "load_const" => {
                    if let Some(t) = v.get("value").and_then(|x| x.as_str()).and_then(|s| s.strip_prefix("@ref:")) {
                        if let Some(p) = props.get(t).cloned() {
                            props.insert(name.to_string(), p);
                        }
                    }
                }
                "call" => {
                    let func = v.get("func").and_then(|f| f.as_str()).unwrap_or("");
                    let pk = v.get("args").and_then(|a| a.as_array()).and_then(|a| a.get(2)).and_then(|r| r.as_str());
                    if let (Some(length), Some(prop)) = (pq_pub_key_len(func), pk.and_then(|r| props.get(r))) {
                        if let Some(index) = ctor_names.iter().position(|n| n == prop) {
                            if !out.iter().any(|e| &e.name == prop && e.scheme == func) {
                                out.push(PqPubKeyParam { index, name: prop.clone(), scheme: func.to_string(), length });
                            }
                        }
                    }
                }
                _ => {}
            }
            for nested in ["then", "else", "body"] {
                if let Some(arr) = v.get(nested).and_then(|x| x.as_array()) {
                    let mut inner = arr
                        .iter()
                        .filter_map(|b| Some((b.get("name")?.as_str()?, b.get("value")?)));
                    walk(&mut inner, props, ctor_names, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    for m in &anf.methods {
        let mut props = HashMap::new();
        let mut it = m.body.iter().map(|b| (b.name.as_str(), &b.value));
        walk(&mut it, &mut props, ctor_names, &mut out);
    }
    out.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.scheme.cmp(&b.scheme)));
    out
}

/// N-329: refuse a ByteString-family constructor arg that is not an
/// even-length hex string. `encode_arg` treats every `SdkValue::Bytes` as hex,
/// so raw bytes (e.g. 20 raw Addr bytes) were emitted as a push header
/// followed by non-hex text: a corrupt locking script with no error. Panics
/// (the constructor's existing refusal style) with the diagnostic shared by
/// the TS/Go/Python/Ruby/Java/Rust tiers; Zig returns an error tag.
fn check_byte_string_ctor_args(artifact: &RunarArtifact, args: &[SdkValue]) {
    fn leaf_type(t: &str) -> &str {
        let mut cur = t.trim();
        while let Some(inner) = cur.strip_prefix("FixedArray<").and_then(|r| r.strip_suffix('>')) {
            match inner.rfind(',') {
                Some(i) => cur = inner[..i].trim(),
                None => break,
            }
        }
        cur
    }
    // N-330: only `Bytes` (hex) is a ByteString-family value, and an `Array`
    // only for a FixedArray param. Int / BigInt / Bool would be encoded as a
    // script number or OP_0/OP_1; Auto / EmptySig are call-arg markers.
    // N-073: a hex leaf of a fixed-width type must also have its declared
    // width; the N-045 message is returned in `width_err`.
    fn visit(v: &SdkValue, fixed_array: bool, bad: &mut bool, leaf: &str, what: &str, width_err: &mut Option<String>) {
        match v {
            SdkValue::Bytes(hex) => {
                if !super::script_utils::is_hex_bytes(hex) {
                    *bad = true;
                } else if width_err.is_none() {
                    if let Err(e) = super::state::check_fixed_width_value(v, leaf, what) {
                        *width_err = Some(e);
                    }
                }
            }
            SdkValue::Array(items) if fixed_array => {
                items.iter().for_each(|i| visit(i, true, bad, leaf, what, width_err))
            }
            _ => *bad = true,
        }
    }
    for (param, arg) in artifact.abi.constructor.params.iter().zip(args) {
        let leaf = leaf_type(&param.param_type);
        if !BYTE_STRING_CTOR_TYPES.contains(&leaf) {
            continue;
        }
        let mut bad = false;
        let mut width_err = None;
        let what = format!("RunarContract: constructor arg '{}'", param.name);
        visit(arg, param.param_type.trim().starts_with("FixedArray<"), &mut bad, leaf, &what, &mut width_err);
        if bad {
            panic!(
                "RunarContract: constructor arg '{}' ({}) of {} must be an even-length hex string",
                param.name, param.param_type, artifact.contract_name
            );
        }
        if let Some(e) = width_err {
            panic!("{}", e);
        }
    }
}

/// F-0162: param types whose arg is encoded as a Script number / as OP_0 or OP_1.
const NUMERIC_ARG_TYPES: &[&str] = &["bigint", "int", "RabinSig", "RabinPubKey"];
const BOOLEAN_ARG_TYPES: &[&str] = &["boolean", "bool"];

/// F-0162: check a constructor / method arg against its numeric or boolean
/// ABI type. `encode_arg` dispatches on the value, not the type, and pushes
/// every `SdkValue::Bytes` as hex: `Bytes("800001")` for a bigint deadline was
/// baked as 03 80 00 01 (65664), and a Rabin modulus passed as `Bytes` became
/// raw bytes. A numeric param takes `Int` / `BigInt`, a boolean param `Bool`
/// (bool/int cross-typing is byte-identical and left alone); `Bytes`, `Auto`,
/// `EmptySig` and a non-FixedArray `Array` are refused, never parsed. With
/// `refuse_auto_all`, an unresolved `Auto` (this tier's null) is refused for
/// every type (callers that auto-resolve `Auto` slots run this after resolving
/// them). FixedArray leaves are checked one by one. Returns the problem, or
/// None. Same rule in all seven SDKs.
fn typed_arg_problem(param_type: &str, value: &SdkValue, refuse_auto_all: bool) -> Option<&'static str> {
    let mut leaf = param_type.trim();
    let fixed_array = leaf.starts_with("FixedArray<");
    while let Some(inner) = leaf.strip_prefix("FixedArray<").and_then(|r| r.strip_suffix('>')) {
        match inner.rfind(',') {
            Some(i) => leaf = inner[..i].trim(),
            None => break,
        }
    }
    fn check(v: &SdkValue, leaf: &str, fixed_array: bool, refuse_auto_all: bool) -> Option<&'static str> {
        if let (true, SdkValue::Array(items)) = (fixed_array, v) {
            return items.iter().find_map(|x| check(x, leaf, fixed_array, refuse_auto_all));
        }
        let native = matches!(v, SdkValue::Int(_) | SdkValue::BigInt(_) | SdkValue::Bool(_));
        if NUMERIC_ARG_TYPES.contains(&leaf) {
            return (!native).then_some("must be an integer (SdkValue::Int or SdkValue::BigInt), not bytes or another value");
        }
        if BOOLEAN_ARG_TYPES.contains(&leaf) {
            return (!native).then_some("must be a boolean (SdkValue::Bool), not bytes or another value");
        }
        (refuse_auto_all && matches!(v, SdkValue::Auto)).then_some("must not be SdkValue::Auto")
    }
    check(value, leaf, fixed_array, refuse_auto_all)
}

/// [`typed_arg_problem`] for a method arg, plus F-0613: `encode_arg` pushes
/// every `SdkValue::Bytes` as hex, so text that is not hex would become a
/// corrupt push. Constructor args have the same rule in
/// `check_byte_string_ctor_args`.
fn method_arg_problem(param_type: &str, value: &SdkValue, refuse_auto_all: bool) -> Option<&'static str> {
    fn hex_ok(v: &SdkValue) -> bool {
        match v {
            SdkValue::Bytes(h) => super::script_utils::is_hex_bytes(h),
            SdkValue::Array(items) => items.iter().all(hex_ok),
            _ => true,
        }
    }
    typed_arg_problem(param_type, value, refuse_auto_all)
        .or_else(|| (!hex_ok(value)).then_some("must be an even-length hex string"))
}

/// Encode an argument value as a Bitcoin Script push data element.
pub(crate) fn encode_arg(value: &SdkValue) -> String {
    match value {
        SdkValue::Int(n) => encode_script_number(*n),
        SdkValue::BigInt(n) => encode_bigint_script_number(n),
        SdkValue::Bool(b) => {
            if *b {
                "51".to_string() // OP_TRUE
            } else {
                "00".to_string() // OP_FALSE
            }
        }
        SdkValue::Bytes(hex) => {
            if hex.is_empty() {
                "00".to_string() // OP_0
            } else {
                encode_push_data(hex)
            }
        }
        SdkValue::EmptySig => "00".to_string(), // OP_0 — empty signature push (issue #106)
        SdkValue::Auto => {
            panic!("encode_arg: SdkValue::Auto should be resolved before encoding")
        }
        SdkValue::Array(_) => {
            panic!("encode_arg: SdkValue::Array must be flattened before encoding")
        }
    }
}

/// F-0083/F1: may public method `method_index` execute an OP_CODESEPARATOR of
/// `script_hex`? False only when every separator provably sits inside ANOTHER
/// public method's dispatch branch (`OP_DUP <k> OP_NUMEQUAL OP_IF OP_DROP ..
/// OP_ELSE` for k < n-1, `<n-1> OP_NUMEQUALVERIFY .. OP_ENDIF` for the last).
/// Separators outside every branch (e.g. a prologue), a single-method script,
/// a malformed push or an unrecognised dispatch shape all answer true, so the
/// caller fails closed.
fn method_may_execute_code_separator(script_hex: &str, num_public: usize, method_index: usize) -> bool {
    let b: Vec<u8> = match (0..script_hex.len())
        .step_by(2)
        .map(|i| script_hex.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect::<Option<Vec<u8>>>()
    {
        Some(v) if script_hex.len() % 2 == 0 => v,
        _ => return true,
    };
    let mut ops: Vec<(u8, usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let o = b[i];
        let (hdr, n) = match o {
            0x01..=0x4b => (1, o as usize),
            0x4c if i + 1 < b.len() => (2, b[i + 1] as usize),
            0x4d if i + 2 < b.len() => (3, b[i + 1] as usize | (b[i + 2] as usize) << 8),
            0x4e if i + 4 < b.len() => (5, u32::from_le_bytes([b[i + 1], b[i + 2], b[i + 3], b[i + 4]]) as usize),
            0x4c..=0x4e | 0x65 | 0x66 => return true, // truncated push / OP_VERIF / OP_VERNOTIF
            _ => (1, 0),
        };
        let e = i + hdr + n;
        if e > b.len() {
            return true;
        }
        ops.push((o, i, e));
        i = e;
    }
    let seps: Vec<usize> = ops.iter().enumerate().filter(|(_, o)| o.0 == 0xab).map(|(j, _)| j).collect();
    if seps.is_empty() {
        return false;
    }
    if num_public <= 1 {
        return true;
    }
    let eq = |j: usize, h: &str| j < ops.len() && script_hex[ops[j].1 * 2..ops[j].2 * 2] == *h;
    let body_end = |from: usize| -> Option<usize> {
        let mut depth = 0usize;
        for j in from..ops.len() {
            match ops[j].0 {
                0x63 | 0x64 => depth += 1,
                0x68 if depth == 0 => return Some(j),
                0x68 => depth -= 1,
                0x67 if depth == 0 => return Some(j),
                _ => {}
            }
        }
        None
    };
    let mut others: Vec<(usize, usize)> = Vec::new();
    let mut p = 0usize;
    while p < ops.len() && (ops[p].0 == 0x61 || ops[p].0 == 0xab) {
        p += 1; // OP_NOP / OP_CODESEPARATOR prologue
    }
    for k in 0..num_public - 1 {
        if !(eq(p, "76") && eq(p + 1, &encode_script_number(k as i64)) && eq(p + 2, "9c") && eq(p + 3, "63") && eq(p + 4, "75")) {
            return true;
        }
        match body_end(p + 5) {
            Some(end) if ops[end].0 == 0x67 => {
                if k != method_index {
                    others.push((p + 5, end));
                }
                p = end + 1;
            }
            _ => return true,
        }
    }
    if !(eq(p, &encode_script_number((num_public - 1) as i64)) && eq(p + 1, "9d")) {
        return true;
    }
    match body_end(p + 2) {
        Some(end) if ops[end].0 == 0x68 => {
            if num_public - 1 != method_index {
                others.push((p + 2, end));
            }
        }
        _ => return true,
    }
    seps.iter().any(|&j| !others.iter().any(|&(a, z)| j >= a && j < z))
}

/// Encode an integer as a Bitcoin Script number opcode or push data.
pub(crate) fn encode_script_number(n: i64) -> String {
    if n == 0 {
        return "00".to_string(); // OP_0
    }
    if n >= 1 && n <= 16 {
        // OP_1 through OP_16
        return format!("{:02x}", 0x50 + n as u8);
    }
    if n == -1 {
        return "4f".to_string(); // OP_1NEGATE
    }

    let negative = n < 0;
    let mut abs_val = if negative { -(n as i128) } else { n as i128 } as u64;
    let mut bytes = Vec::new();

    while abs_val > 0 {
        bytes.push((abs_val & 0xff) as u8);
        abs_val >>= 8;
    }

    if (bytes.last().unwrap() & 0x80) != 0 {
        bytes.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        let last = bytes.len() - 1;
        bytes[last] |= 0x80;
    }

    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    encode_push_data(&hex)
}

/// Encode an arbitrary-precision BigInt as a Bitcoin Script number push.
/// Uses LE sign-magnitude encoding, same as encode_script_number but for
/// values that may exceed i64 range.
pub(crate) fn encode_bigint_script_number(n: &num_bigint::BigInt) -> String {
    use num_bigint::Sign;

    if n.sign() == Sign::NoSign {
        return "00".to_string(); // OP_0
    }

    // Check if it fits in i64 for the common small-number opcodes
    if let Ok(small) = i64::try_from(n.clone()) {
        return encode_script_number(small);
    }

    let negative = n.sign() == Sign::Minus;
    let (_, magnitude_bytes) = n.to_bytes_be();

    // Convert big-endian magnitude to little-endian sign-magnitude
    let mut bytes: Vec<u8> = magnitude_bytes.into_iter().rev().collect();

    // Add sign bit
    if (bytes.last().unwrap() & 0x80) != 0 {
        bytes.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        let last = bytes.len() - 1;
        bytes[last] |= 0x80;
    }

    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    encode_push_data(&hex)
}

/// Insert an unlocking script into a raw transaction at a specific input index.
fn insert_unlocking_script(
    tx_hex: &str,
    input_index: usize,
    unlock_script: &str,
) -> Result<String, String> {
    let mut pos = 0;

    // Skip version (4 bytes = 8 hex chars)
    pos += 8;

    // Read input count
    let (input_count, ic_len) = read_varint_hex(tx_hex, pos);
    pos += ic_len;

    if input_index >= input_count as usize {
        return Err(format!(
            "insertUnlockingScript: input index {} out of range ({} inputs)",
            input_index, input_count
        ));
    }

    for i in 0..input_count as usize {
        // Skip prevTxid (32 bytes = 64 hex chars)
        pos += 64;
        // Skip prevOutputIndex (4 bytes = 8 hex chars)
        pos += 8;

        // Read scriptSig length
        let (script_len, sl_len) = read_varint_hex(tx_hex, pos);

        if i == input_index {
            // Build the replacement: new varint length + new script data
            let new_script_byte_len = unlock_script.len() / 2;
            let new_var_int = encode_varint(new_script_byte_len as u64);

            let before = &tx_hex[..pos];
            let after = &tx_hex[pos + sl_len + script_len as usize * 2..];
            return Ok(format!("{}{}{}{}", before, new_var_int, unlock_script, after));
        }

        // Skip this input's scriptSig + sequence (4 bytes = 8 hex chars)
        pos += sl_len + script_len as usize * 2 + 8;
    }

    Err(format!(
        "insertUnlockingScript: input index {} out of range",
        input_index
    ))
}

/// Read a Bitcoin varint from a hex string at the given position.
/// Returns the decoded value and the number of hex characters consumed.
fn read_varint_hex(hex: &str, pos: usize) -> (u64, usize) {
    let first = u8::from_str_radix(&hex[pos..pos + 2], 16).unwrap_or(0);
    if first < 0xfd {
        (first as u64, 2)
    } else if first == 0xfd {
        let lo = u8::from_str_radix(&hex[pos + 2..pos + 4], 16).unwrap_or(0) as u64;
        let hi = u8::from_str_radix(&hex[pos + 4..pos + 6], 16).unwrap_or(0) as u64;
        (lo | (hi << 8), 6)
    } else if first == 0xfe {
        let b0 = u8::from_str_radix(&hex[pos + 2..pos + 4], 16).unwrap_or(0) as u64;
        let b1 = u8::from_str_radix(&hex[pos + 4..pos + 6], 16).unwrap_or(0) as u64;
        let b2 = u8::from_str_radix(&hex[pos + 6..pos + 8], 16).unwrap_or(0) as u64;
        let b3 = u8::from_str_radix(&hex[pos + 8..pos + 10], 16).unwrap_or(0) as u64;
        (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24), 10)
    } else {
        // 0xff -- 8-byte varint; handle low 4 bytes
        let b0 = u8::from_str_radix(&hex[pos + 2..pos + 4], 16).unwrap_or(0) as u64;
        let b1 = u8::from_str_radix(&hex[pos + 4..pos + 6], 16).unwrap_or(0) as u64;
        let b2 = u8::from_str_radix(&hex[pos + 6..pos + 8], 16).unwrap_or(0) as u64;
        let b3 = u8::from_str_radix(&hex[pos + 8..pos + 10], 16).unwrap_or(0) as u64;
        (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24), 18)
    }
}

/// Revive a state field's compile-time `initialValue` for `RunarContract::new`.
/// A value that does not fit the declared type is refused (the artifact is
/// malformed); a restore (`from_utxo` / `from_tx_id`) replaces the state from
/// the chain, so there it is skipped rather than refused.
fn revive_initial_value(
    artifact: &RunarArtifact,
    field: &StateField,
    value: &serde_json::Value,
    restoring: bool,
) -> Option<SdkValue> {
    match revive_json_value(value, &field.field_type) {
        Ok(v) => Some(v),
        Err(_) if restoring => None,
        Err(problem) => panic!(
            "RunarContract: state field '{}' of {} has an initialValue that does not fit its type {}: {}",
            field.name, artifact.contract_name, field.field_type, problem
        ),
    }
}

/// Split `FixedArray<Elem, N>` into `(Elem, N)`; `None` for any other type.
fn split_fixed_array_type(t: &str) -> Option<(&str, usize)> {
    let inner = t.trim().strip_prefix("FixedArray<")?.strip_suffix('>')?;
    let mut depth = 0i32;
    for (i, ch) in inner.char_indices().rev() {
        match ch {
            '>' => depth += 1,
            '<' => depth -= 1,
            ',' if depth == 0 => {
                let n = inner[i + 1..].trim().parse::<usize>().ok()?;
                return Some((inner[..i].trim(), n));
            }
            _ => {}
        }
    }
    None
}

/// Revive a JSON `initialValue` against its declared type. Integers may be
/// JSON numbers or BigInt strings ("0n", "-42n") as the TS compiler writes
/// them; booleans are JSON booleans; byte-string types are hex strings; a
/// FixedArray is a JSON array of exactly its length, revived element-wise
/// (F-0208). Anything else is an error, never a silent 0.
fn revive_json_value(value: &serde_json::Value, field_type: &str) -> Result<SdkValue, String> {
    if field_type.trim_start().starts_with("FixedArray<") {
        let (elem, len) = split_fixed_array_type(field_type)
            .ok_or_else(|| format!("cannot parse the FixedArray type {field_type:?}"))?;
        let items = value
            .as_array()
            .ok_or_else(|| format!("expected an array of {len} elements, got {value}"))?;
        if items.len() != len {
            return Err(format!("expected an array of {len} elements, got {} in {value}", items.len()));
        }
        return items
            .iter()
            .map(|v| revive_json_value(v, elem))
            .collect::<Result<Vec<_>, _>>()
            .map(SdkValue::Array);
    }
    match (field_type, value) {
        ("int" | "bigint" | "RabinSig" | "RabinPubKey", serde_json::Value::String(s)) => {
            let num_str = s.strip_suffix('n').unwrap_or(s);
            let digits = num_str.strip_prefix('-').unwrap_or(num_str);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("{value} is not an integer"));
            }
            match num_str.parse::<i64>() {
                Ok(n) => Ok(SdkValue::Int(n)),
                Err(_) => num_str
                    .parse::<num_bigint::BigInt>()
                    .map(SdkValue::BigInt)
                    .map_err(|_| format!("{value} is not an integer")),
            }
        }
        ("int" | "bigint" | "RabinSig" | "RabinPubKey", serde_json::Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                Ok(SdkValue::Int(i))
            } else if let Some(u) = n.as_u64() {
                Ok(SdkValue::BigInt(num_bigint::BigInt::from(u)))
            } else {
                Err(format!("{value} is not an integer"))
            }
        }
        ("bool" | "boolean", serde_json::Value::Bool(b)) => Ok(SdkValue::Bool(*b)),
        ("int" | "bigint" | "RabinSig" | "RabinPubKey" | "bool" | "boolean", _) => {
            Err(format!("{value} is not a {field_type}"))
        }
        (_, serde_json::Value::String(s)) => Ok(SdkValue::Bytes(s.clone())),
        _ => Err(format!("{value} is not a hex string")),
    }
}

/// Recover the positional constructor argument list from a deployed locking
/// script, so a restored contract (`from_utxo` / `from_tx_id`) operates on the
/// real baked-in values rather than `0` placeholders (issue #119).
///
/// `extract_constructor_args` returns a name→value map keyed by ABI param name;
/// `abi.constructor.params` is already ordered by paramIndex, so mapping over it
/// yields the positional list the constructor expects. Params that carry no
/// constructor slot (mutable state fields — their value lives in the OP_RETURN
/// state section, restored separately by `extract_state_from_script`) are absent
/// from the map and fall back to `0`, matching the prior placeholder behaviour.
fn restore_constructor_args(artifact: &RunarArtifact, script_hex: &str) -> Result<Vec<SdkValue>, String> {
    let params = &artifact.abi.constructor.params;
    if params.is_empty() {
        return Ok(Vec::new());
    }
    // F-238: propagate a malformed-script rejection rather than swallowing it
    // with `.unwrap_or_default()` — a truncated/corrupt provider script must
    // fail `from_utxo` / `from_tx_id`, not silently restore 0-placeholders.
    let extracted = extract_constructor_args(artifact, script_hex)?;
    Ok(params
        .iter()
        .map(|p| extracted.get(&p.name).cloned().unwrap_or(SdkValue::Int(0)))
        .collect())
}

/// Build a named-args map from user ABI params and resolved arg values.
fn build_named_args(
    user_params: &[&AbiParam],
    resolved_args: &[SdkValue],
) -> HashMap<String, SdkValue> {
    let mut named = HashMap::new();
    for (i, param) in user_params.iter().enumerate() {
        if let Some(val) = resolved_args.get(i) {
            named.insert(param.name.clone(), val.clone());
        }
    }
    named
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::provider::MockProvider;
    use super::super::signer::MockSigner;
    use super::super::state::serialize_state;

    fn make_artifact(script: &str, abi: Abi) -> RunarArtifact {
        RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Test".to_string(),
            parent_class: None,
            abi,
            script: script.to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        }
    }

    /// The issue #106 OR-CHECKSIG gate must recognise BOTH lowerings of `||`.
    ///
    /// It went blind once already: the gate tested for OP_BOOLOR, and NEW-014
    /// stopped the compiler emitting that opcode, so the NULLFAIL warning
    /// silently never fired. The `OP_CHECKMULTISIG` row is the counterweight: a
    /// gate that warns on everything is as useless as one that warns on nothing.
    #[test]
    fn or_checksig_gate_sees_both_lowerings() {
        let cases: &[(&str, bool)] = &[
            ("OP_DUP OP_BOOLOR OP_CHECKSIG", true),
            ("OP_IF OP_CHECKSIG OP_ELSE OP_CHECKSIG OP_ENDIF", true),
            ("OP_IF OP_CHECKSIG OP_CHECKMULTISIG", false),
            ("OP_IF OP_DUP OP_ELSE OP_DROP OP_ENDIF", false),
            ("OP_DUP OP_HASH160 OP_CHECKSIG", false),
            ("op_if op_checksig op_endif", true),
        ];
        for (asm, want) in cases {
            let mut artifact = make_artifact("5100", simple_abi());
            artifact.asm = Some((*asm).to_string());
            assert_eq!(
                super::is_likely_or_checksig(&artifact),
                *want,
                "asm = {asm:?}"
            );
        }
        // No ASM: falls back to the coarse hex probe, which cannot see the
        // branch-shaped form. Documented limit, pinned so it stays deliberate.
        let artifact = make_artifact("5100", simple_abi());
        assert!(!super::is_likely_or_checksig(&artifact));
    }

    fn simple_abi() -> Abi {
        Abi {
            constructor: AbiConstructor { params: vec![] },
            methods: vec![],
        }
    }

    fn abi_with_methods(methods: Vec<AbiMethod>) -> Abi {
        Abi {
            constructor: AbiConstructor { params: vec![] },
            methods,
        }
    }

    fn make_tx(txid: &str, outputs: Vec<TxOutput>) -> TransactionData {
        TransactionData {
            txid: txid.to_string(),
            version: 1,
            inputs: vec![TxInput {
                txid: "00".repeat(32),
                output_index: 0,
                script: String::new(),
                sequence: 0xffff_ffff,
            }],
            outputs,
            locktime: 0,
            raw: None,
        }
    }

    // -----------------------------------------------------------------------
    // Constructor arg validation
    // -----------------------------------------------------------------------

    #[test]
    #[should_panic(expected = "expected 1 constructor args")]
    fn panics_on_wrong_constructor_arg_count() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Test".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam {
                        name: "x".to_string(),
                        param_type: "bigint".to_string(), fixed_array: None ,
                    }],
                },
                methods: vec![],
            },
            script: "51".to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };
        RunarContract::new(artifact, vec![]);
    }

    // -----------------------------------------------------------------------
    // Constructor slot splicing
    // -----------------------------------------------------------------------

    #[test]
    fn splices_addr_at_correct_offset() {
        let pub_key_hash = "18f5bdad6dac9a0a5044a970edf2897d67a7562d";
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "P2PKH".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam {
                        name: "pubKeyHash".to_string(),
                        param_type: "Addr".to_string(), fixed_array: None ,
                    }],
                },
                methods: vec![AbiMethod {
                    name: "unlock".to_string(),
                    params: vec![],
                    is_public: true, is_terminal: None, uses_code_part: None,
                    sig_hash_type: None,
                    binding_variant: None,
                }],
            },
            script: "76a90088ac".to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: Some(vec![ConstructorSlot {
                param_index: 0,
                byte_offset: 2,
                fixed_value_byte_length: None,
            }]),
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(
            artifact,
            vec![SdkValue::Bytes(pub_key_hash.to_string())],
        );
        let ls = contract.get_locking_script();

        // Expected: 76 a9 14 <20 bytes> 88 ac
        assert_eq!(ls, format!("76a914{}88ac", pub_key_hash));
    }

    #[test]
    fn splices_multiple_constructor_args() {
        let pk1 = "aa".repeat(33);
        let pk2 = "bb".repeat(33);
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "TwoKeys".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![
                        AbiParam { name: "pk1".to_string(), param_type: "PubKey".to_string(), fixed_array: None },
                        AbiParam { name: "pk2".to_string(), param_type: "PubKey".to_string(), fixed_array: None },
                    ],
                },
                methods: vec![AbiMethod { name: "unlock".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,}],
            },
            script: "007c00ac".to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: Some(vec![
                ConstructorSlot { param_index: 0, byte_offset: 0, fixed_value_byte_length: None },
                ConstructorSlot { param_index: 1, byte_offset: 2, fixed_value_byte_length: None },
            ]),
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(
            artifact,
            vec![SdkValue::Bytes(pk1.clone()), SdkValue::Bytes(pk2.clone())],
        );
        let ls = contract.get_locking_script();

        // 21 = 33 in hex (length prefix for 33 bytes)
        let expected = format!("21{}7c21{}ac", pk1, pk2);
        assert_eq!(ls, expected);
    }

    // R84: a ctor arg with no constructor_slots entry used to fall back to
    // being appended to the end of the script ("backward compat" for
    // pre-slot-splicing artifacts). That shape — constructor_slots absent,
    // abi.constructor.params non-empty — is byte-identical to what TODAY's
    // compiler emits when every ctor-needed property is eliminated by DCE
    // (no method ever reads it), so the old fallback silently deployed a
    // script that was NOT the compiled template: the appended bytes leave
    // extra items on the stack and the spend fails the consensus
    // clean-stack rule (proved against the real @bsv/sdk Spend oracle in
    // packages/runar-sdk/src/__tests__/n013-dce-eliminated-ctor-args.test.ts).
    // R84: drop the fallback, matching the Java SDK, which never had it — an
    // arg with no slot is simply not spliced anywhere, and the deployed
    // script equals the template.
    #[test]
    fn no_slot_arg_is_not_appended() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Test".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam {
                        name: "pubKeyHash".to_string(),
                        param_type: "Addr".to_string(), fixed_array: None ,
                    }],
                },
                methods: vec![AbiMethod { name: "unlock".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,}],
            },
            script: "76a90088ac".to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let pub_key_hash = "ab".repeat(20);
        let contract = RunarContract::new(
            artifact,
            vec![SdkValue::Bytes(pub_key_hash.clone())],
        );
        let ls = contract.get_locking_script();

        // New behavior (R84): nothing is appended; the deployed script is
        // exactly the compiled template.
        assert_eq!(ls, "76a90088ac");
    }

    #[test]
    fn splices_bigint_constructor_arg() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Test".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam {
                        name: "threshold".to_string(),
                        param_type: "bigint".to_string(), fixed_array: None ,
                    }],
                },
                methods: vec![AbiMethod { name: "check".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,}],
            },
            script: "009c69".to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: Some(vec![ConstructorSlot { param_index: 0, byte_offset: 0, fixed_value_byte_length: None }]),
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(artifact, vec![SdkValue::Int(1000)]);
        let ls = contract.get_locking_script();

        // 1000 = 0x03E8 -> LE: e8 03 -> push 2 bytes: 02 e8 03
        assert_eq!(ls, "02e8039c69");
    }

    #[test]
    fn does_not_corrupt_legitimate_op0() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Test".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam { name: "x".to_string(), param_type: "bigint".to_string(), fixed_array: None }],
                },
                methods: vec![AbiMethod { name: "check".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,}],
            },
            script: "00930088".to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: Some(vec![ConstructorSlot { param_index: 0, byte_offset: 2, fixed_value_byte_length: None }]),
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(artifact, vec![SdkValue::Int(42)]);
        let ls = contract.get_locking_script();

        // 42 = 0x2a -> 01 2a
        assert_eq!(ls, "0093012a88");
    }

    // -----------------------------------------------------------------------
    // Unlocking script — method selector
    // -----------------------------------------------------------------------

    #[test]
    fn no_selector_for_single_public_method() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "unlock".to_string(), params: vec![AbiParam { name: "sig".to_string(), param_type: "Sig".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        let sig = "aa".repeat(72);
        let script = contract.build_unlocking_script("unlock", &[SdkValue::Bytes(sig.clone())]).unwrap();
        // 72 bytes = 0x48 push prefix
        assert_eq!(script, format!("48{}", sig));
    }

    #[test]
    fn selector_op0_for_index_0() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "release".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
            AbiMethod { name: "refund".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        let script = contract.build_unlocking_script("release", &[]).unwrap();
        assert_eq!(script, "00"); // OP_0
    }

    #[test]
    fn selector_op1_for_index_1() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "release".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
            AbiMethod { name: "refund".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        let script = contract.build_unlocking_script("refund", &[]).unwrap();
        assert_eq!(script, "51"); // OP_1
    }

    #[test]
    fn selector_skips_private_methods() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "release".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
            AbiMethod { name: "_helper".to_string(), params: vec![], is_public: false, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
            AbiMethod { name: "refund".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        // 'refund' is public method index 1 (skipping private)
        let script = contract.build_unlocking_script("refund", &[]).unwrap();
        assert_eq!(script, "51"); // OP_1
    }

    #[test]
    fn unlocking_script_unknown_method() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "release".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
            AbiMethod { name: "refund".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert!(contract.build_unlocking_script("nonexistent", &[]).is_err());
    }

    // -----------------------------------------------------------------------
    // Argument encoding
    // -----------------------------------------------------------------------

    #[test]
    fn encodes_bigint_0_as_op0() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "n".to_string(), param_type: "bigint".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Int(0)]).unwrap(), "00");
    }

    #[test]
    fn encodes_bigint_1_to_16_as_opcodes() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "n".to_string(), param_type: "bigint".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Int(1)]).unwrap(), "51");
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Int(5)]).unwrap(), "55");
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Int(16)]).unwrap(), "60");
    }

    #[test]
    fn encodes_neg1_as_op1negate() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "n".to_string(), param_type: "bigint".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Int(-1)]).unwrap(), "4f");
    }

    #[test]
    fn encodes_1000_as_push_data() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "n".to_string(), param_type: "bigint".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Int(1000)]).unwrap(), "02e803");
    }

    #[test]
    fn encodes_neg42_with_sign_bit() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "n".to_string(), param_type: "bigint".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Int(-42)]).unwrap(), "01aa");
    }

    #[test]
    fn encodes_20_byte_hex_with_14_prefix() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "h".to_string(), param_type: "Addr".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        let addr = "aa".repeat(20);
        let script = contract.build_unlocking_script("check", &[SdkValue::Bytes(addr.clone())]).unwrap();
        assert_eq!(script, format!("14{}", addr));
    }

    #[test]
    fn encodes_33_byte_hex_with_21_prefix() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "pk".to_string(), param_type: "PubKey".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        let pubkey = "bb".repeat(33);
        let script = contract.build_unlocking_script("check", &[SdkValue::Bytes(pubkey.clone())]).unwrap();
        assert_eq!(script, format!("21{}", pubkey));
    }

    #[test]
    fn encodes_bool_true() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "flag".to_string(), param_type: "bool".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Bool(true)]).unwrap(), "51");
    }

    #[test]
    fn encodes_bool_false() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "check".to_string(), params: vec![AbiParam { name: "flag".to_string(), param_type: "bool".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.build_unlocking_script("check", &[SdkValue::Bool(false)]).unwrap(), "00");
    }

    // -----------------------------------------------------------------------
    // Args with method selector
    // -----------------------------------------------------------------------

    #[test]
    fn args_then_selector() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "release".to_string(), params: vec![AbiParam { name: "sig".to_string(), param_type: "Sig".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
            AbiMethod { name: "refund".to_string(), params: vec![AbiParam { name: "sig".to_string(), param_type: "Sig".to_string(), fixed_array: None }], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        let sig = "cc".repeat(71);
        let script = contract.build_unlocking_script("release", &[SdkValue::Bytes(sig.clone())]).unwrap();
        // sig push: 71 bytes = 0x47, then method index 0 -> OP_0 (0x00)
        assert_eq!(script, format!("47{}00", sig));
    }

    #[test]
    fn three_methods_correct_indices() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "a".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
            AbiMethod { name: "b".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
            AbiMethod { name: "c".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.build_unlocking_script("a", &[]).unwrap(), "00");
        assert_eq!(contract.build_unlocking_script("b", &[]).unwrap(), "51");
        assert_eq!(contract.build_unlocking_script("c", &[]).unwrap(), "52");
    }

    // -----------------------------------------------------------------------
    // Deploy / call lifecycle
    // -----------------------------------------------------------------------

    #[test]
    fn deploy_broadcasts_transaction() {
        let artifact = make_artifact("51", simple_abi());
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        let (txid, _tx) = contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        assert_eq!(txid.len(), 64);
        assert_eq!(provider.get_broadcasted_txs().len(), 1);
    }

    #[test]
    fn deploy_tracks_utxo_for_call() {
        let artifact = make_artifact(
            "51",
            abi_with_methods(vec![AbiMethod {
                name: "spend".to_string(),
                params: vec![],
                is_public: true, is_terminal: None, uses_code_part: None,
                sig_hash_type: None,
                binding_variant: None,
            }]),
        );
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        // Call should succeed (not throw "not deployed")
        let result = contract.call("spend", &[], &mut provider, &signer, None);
        assert!(result.is_ok());
    }

    /// NEW-006 (b): an ANF interpreter failure must FAIL CLOSED.
    ///
    /// The legacy behaviour swallowed the error and built the stateful
    /// continuation from the CURRENT (pre-call) state, which the covenant's
    /// hashOutputs binding then rejects — a silent "your call cannot be
    /// broadcast", plus silent loss of the method's data / raw outputs. There
    /// is nothing to fall back TO: the interpreter is the only thing that
    /// knows the post-state and the output payloads.
    ///
    /// The artifact here advertises `spend` in its ABI but omits it from the
    /// ANF, so the interpreter provably cannot evaluate the body.
    #[test]
    fn call_fails_closed_when_anf_interpreter_cannot_evaluate() {
        let mut artifact = make_artifact(
            "51",
            abi_with_methods(vec![AbiMethod {
                name: "spend".to_string(),
                params: vec![],
                is_public: true, is_terminal: None, uses_code_part: None,
                sig_hash_type: None,
                binding_variant: None,
            }]),
        );
        // F-0182: the ABI has no constructor params, so `count` cannot be
        // seeded from an argument; it carries an initial value instead (a
        // field with neither is refused at construction).
        artifact.state_fields = Some(vec![StateField {
            name: "count".to_string(),
            field_type: "bigint".to_string(),
            index: 0,
            ctor_param_index: None,
            initial_value: Some(serde_json::json!(0)),
            fixed_array: None,
        }]);
        artifact.anf = Some(anf_interpreter::ANFProgram {
            contract_name: "Test".to_string(),
            properties: vec![anf_interpreter::ANFProperty {
                name: "count".to_string(),
                prop_type: "bigint".to_string(),
                readonly: false,
                initial_value: None,
            }],
            // The ABI advertises `spend`; the ANF does not describe it.
            methods: vec![],
        });

        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        let broadcast_count_after_deploy = provider.get_broadcasted_txs().len();

        let err = contract
            .call("spend", &[], &mut provider, &signer, None)
            .expect_err(
                "call() returned Ok having built the continuation from the PRE-CALL state \
                 (the interpreter could not evaluate the body)",
            );
        assert!(
            err.contains("ANF interpreter could not evaluate"),
            "expected a fail-closed diagnostic naming the interpreter, got: {}",
            err
        );
        assert!(err.contains("spend"), "error must name the method: {}", err);
        // Nothing beyond the deploy may reach the network.
        assert_eq!(provider.get_broadcasted_txs().len(), broadcast_count_after_deploy);
    }

    #[test]
    fn deploy_fails_no_utxos() {
        let artifact = make_artifact("51", simple_abi());
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::testnet();

        let result = contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        });
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("no UTXOs"));
    }

    // Row 332: Error on insufficient funds — a UTXO that is too small to
    // cover both the requested satoshis and the fee must be reported as an
    // `Err` VALUE carrying the needed and available amounts, not a panic.
    //
    // R-043: this test previously asserted `#[should_panic(expected =
    // "insufficient funds")]`, i.e. it encoded the bug (a library crate
    // aborting its caller's process on the single most predictable runtime
    // condition in a deployment path) as intended behaviour. `deploy` returns
    // `Result`, the Go tier returns an error for the same condition, and a
    // caller must be able to handle it and keep running — so the assertion is
    // inverted here.
    #[test]
    fn deploy_fails_insufficient_funds() {
        let artifact = make_artifact("51", simple_abi());
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::testnet();
        let address = signer.get_address().unwrap();
        // Add a UTXO that is far too small (1 satoshi) to fund a 50_000-sat deployment.
        provider.add_utxo(&address, Utxo {
            txid: "cc".repeat(32),
            output_index: 0,
            satoshis: 1,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        let result = contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        });

        // The caller gets a VALUE back, so this line is reached at all.
        let err = result.expect_err("deploy must return Err on insufficient funds, not panic");
        assert!(
            err.contains("insufficient funds"),
            "error should name the condition, got: {err}"
        );
        // The error must carry both amounts: need = 50_000 + fee(21) = 50_021,
        // have = the single 1-satoshi UTXO.
        assert!(
            err.contains("50021"),
            "error should carry the needed amount (50021), got: {err}"
        );
        assert!(
            err.contains("have 1"),
            "error should carry the available amount (1), got: {err}"
        );

        // Nothing was signed or broadcast, and the caller can continue.
        assert!(provider.get_broadcasted_txs().is_empty());
    }

    #[test]
    fn call_fails_not_deployed() {
        let artifact = make_artifact(
            "51",
            abi_with_methods(vec![AbiMethod {
                name: "spend".to_string(),
                params: vec![],
                is_public: true, is_terminal: None, uses_code_part: None,
                sig_hash_type: None,
                binding_variant: None,
            }]),
        );
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::testnet();

        let result = contract.call("spend", &[], &mut provider, &signer, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not deployed"));
    }

    // -----------------------------------------------------------------------
    // F-0005: the `*_connected` methods must not alias `&mut self`
    // -----------------------------------------------------------------------
    //
    // What these prove: `contract.rs` reaches the connected provider/signer
    // without any raw-pointer escape hatch (source assertion, the red test),
    // and the connected path still deploys, calls, prepares and finalizes,
    // stays connected after both a success and an error, and reports the
    // same "not connected" errors. Run under Miri
    // (`cargo +nightly miri test --lib f0005`) they also exercise all four
    // methods under Stacked / Tree Borrows.
    //
    // What they do NOT prove: spendability (synthetic OP_TRUE artifact,
    // MockSigner, always-ack provider — SDK wiring only), nor that the
    // connection survives a PANIC inside the callee (it does not: the boxes
    // are restored on return, not by a drop guard).

    fn f0005_spend_artifact() -> RunarArtifact {
        make_artifact(
            "51",
            abi_with_methods(vec![AbiMethod {
                name: "spend".to_string(),
                params: vec![],
                is_public: true, is_terminal: None, uses_code_part: None,
                sig_hash_type: None,
                binding_variant: None,
            }]),
        )
    }

    fn f0005_connected_contract() -> RunarContract {
        let mut contract = RunarContract::new(f0005_spend_artifact(), vec![]);
        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        for txid_byte in ["aa", "bb", "cc"] {
            provider.add_utxo(&address, Utxo {
                txid: txid_byte.repeat(32),
                output_index: 0,
                satoshis: 100_000,
                script: format!("76a914{}88ac", "00".repeat(20)),
            });
        }
        contract.connect(Box::new(provider), Box::new(signer));
        contract
    }

    fn f0005_deploy_options() -> DeployOptions {
        DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }
    }

    /// The red test: before the fix `contract.rs` held four blocks that
    /// turned `self.connected_provider` / `self.connected_signer` into raw
    /// pointers and dereferenced them while `&mut self` was reborrowed.
    #[test]
    fn f0005_contract_rs_has_no_raw_pointer_escape_hatch() {
        // Built at compile time so this test's own source never matches.
        let keyword = concat!("un", "safe");
        let source = include_str!("contract.rs");
        let offenders: Vec<String> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| {
                let code = line.split("//").next().unwrap_or("");
                code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .any(|word| word == keyword)
            })
            .map(|(i, line)| format!("contract.rs:{}: {}", i + 1, line.trim()))
            .collect();
        assert!(
            offenders.is_empty(),
            "contract.rs must reach the connected provider/signer through safe borrows:\n{}",
            offenders.join("\n")
        );
    }

    /// Guard (green before and after the fix): deploy + call over the
    /// connected pair, and the pair is still connected afterwards.
    #[test]
    fn f0005_deploy_and_call_connected_keep_the_connection() {
        let mut contract = f0005_connected_contract();

        let (txid, _tx) = contract.deploy_connected(&f0005_deploy_options()).unwrap();
        assert_eq!(txid.len(), 64);
        assert_eq!(contract.get_utxo().unwrap().txid, txid);
        assert!(contract.connected_provider.is_some());
        assert!(contract.connected_signer.is_some());

        let (call_txid, _tx) = contract.call_connected("spend", &[], None).unwrap();
        assert_eq!(call_txid.len(), 64);
        assert!(contract.connected_provider.is_some());
        assert!(contract.connected_signer.is_some());
    }

    /// Guard: prepare + finalize over the connected pair.
    #[test]
    fn f0005_prepare_and_finalize_connected_keep_the_connection() {
        let mut contract = f0005_connected_contract();
        contract.deploy_connected(&f0005_deploy_options()).unwrap();

        let prepared = contract.prepare_call_connected("spend", &[], None).unwrap();
        assert!(contract.connected_provider.is_some());
        assert!(contract.connected_signer.is_some());

        let (txid, _tx) = contract
            .finalize_call_connected(&prepared, &HashMap::new())
            .unwrap();
        assert_eq!(txid.len(), 64);
        assert!(contract.connected_provider.is_some());
        assert!(contract.connected_signer.is_some());
    }

    /// Guard: prepare + finalize with late arguments over the connected
    /// provider, and the pair is still connected afterwards.
    #[test]
    fn f0005_finalize_with_late_args_connected_keeps_the_connection() {
        let mut contract = f0005_connected_contract();
        contract.deploy_connected(&f0005_deploy_options()).unwrap();

        let prepared = contract.prepare_call_connected("spend", &[], None).unwrap();
        let (txid, _tx) = contract
            .finalize_call_with_late_args_connected(&prepared, &HashMap::new(), &HashMap::new())
            .unwrap();
        assert_eq!(txid.len(), 64);
        assert!(contract.connected_provider.is_some());
        assert!(contract.connected_signer.is_some());
    }

    /// Guard: an `Err` from the callee must not drop the connection.
    #[test]
    fn f0005_connection_survives_a_failing_connected_call() {
        let mut contract = f0005_connected_contract();

        // Not deployed yet, so the call is refused.
        let err = contract.call_connected("spend", &[], None).unwrap_err();
        assert!(err.contains("not deployed"), "{}", err);
        assert!(contract.connected_provider.is_some());
        assert!(contract.connected_signer.is_some());

        let err = contract.prepare_call_connected("spend", &[], None).unwrap_err();
        assert!(err.contains("not deployed"), "{}", err);
        assert!(contract.connected_provider.is_some());
        assert!(contract.connected_signer.is_some());

        // The same pair still deploys and calls afterwards.
        contract.deploy_connected(&f0005_deploy_options()).unwrap();
        contract.call_connected("spend", &[], None).unwrap();
    }

    /// Guard: the "not connected" errors are unchanged.
    #[test]
    fn f0005_connected_methods_require_connect() {
        let mut contract = RunarContract::new(f0005_spend_artifact(), vec![]);
        let no_provider = "No provider connected. Call connect() first.";

        assert_eq!(contract.deploy_connected(&f0005_deploy_options()).unwrap_err(), no_provider);
        assert_eq!(contract.call_connected("spend", &[], None).unwrap_err(), no_provider);
        assert_eq!(
            contract.prepare_call_connected("spend", &[], None).unwrap_err(),
            no_provider
        );

        // finalize needs a PreparedCall; build one over an explicit pair.
        let mut other = f0005_connected_contract();
        other.deploy_connected(&f0005_deploy_options()).unwrap();
        let prepared = other.prepare_call_connected("spend", &[], None).unwrap();
        assert_eq!(
            contract.finalize_call_connected(&prepared, &HashMap::new()).unwrap_err(),
            no_provider
        );
    }

    #[test]
    fn call_fails_unknown_method() {
        let artifact = make_artifact(
            "51",
            abi_with_methods(vec![AbiMethod {
                name: "spend".to_string(),
                params: vec![],
                is_public: true, is_terminal: None, uses_code_part: None,
                sig_hash_type: None,
                binding_variant: None,
            }]),
        );
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        let result = contract.call("nonexistent", &[], &mut provider, &signer, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not found"));
    }

    #[test]
    fn call_fails_wrong_arg_count() {
        let artifact = make_artifact(
            "51",
            abi_with_methods(vec![AbiMethod {
                name: "transfer".to_string(),
                params: vec![
                    AbiParam { name: "to".to_string(), param_type: "Addr".to_string(), fixed_array: None },
                    AbiParam { name: "amount".to_string(), param_type: "bigint".to_string(), fixed_array: None },
                ],
                is_public: true, is_terminal: None, uses_code_part: None,
                sig_hash_type: None,
                binding_variant: None,
            }]),
        );
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        let result = contract.call(
            "transfer",
            &[SdkValue::Bytes("deadbeef".repeat(5))],
            &mut provider,
            &signer,
            None,
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("expects 2 args, got 1"));
    }

    // -----------------------------------------------------------------------
    // fromTxId
    // -----------------------------------------------------------------------

    #[test]
    fn from_txid_stateful_extracts_state() {
        let state_fields = vec![
            StateField { name: "count".to_string(), field_type: "bigint".to_string(), index: 0, ctor_param_index: Some(0), initial_value: None, fixed_array: None },
            StateField { name: "active".to_string(), field_type: "bool".to_string(), index: 1, ctor_param_index: Some(1), initial_value: None, fixed_array: None },
        ];

        let code_hex = "76a988ac";
        let state_values = {
            let mut m = HashMap::new();
            m.insert("count".to_string(), SdkValue::Int(42));
            m.insert("active".to_string(), SdkValue::Bool(true));
            m
        };
        let state_hex = serialize_state(&state_fields, &state_values);
        let full_script = format!("{}6a{}", code_hex, state_hex);

        let mut provider = MockProvider::testnet();
        let fake_txid = "aa".repeat(32);
        provider.add_transaction(make_tx(
            &fake_txid,
            vec![TxOutput { satoshis: 10_000, script: full_script }],
        ));

        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Test".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![
                        AbiParam { name: "count".to_string(), param_type: "bigint".to_string(), fixed_array: None },
                        AbiParam { name: "active".to_string(), param_type: "bool".to_string(), fixed_array: None },
                    ],
                },
                methods: vec![],
            },
            script: code_hex.to_string(),
            asm: None,
            state_fields: Some(state_fields),
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::from_txid(artifact, &fake_txid, 0, &provider).unwrap();
        assert_eq!(contract.state()["count"], SdkValue::Int(42));
        assert_eq!(contract.state()["active"], SdkValue::Bool(true));
    }

    #[test]
    fn from_txid_stateless() {
        let mut provider = MockProvider::testnet();
        let fake_txid = "aa".repeat(32);
        provider.add_transaction(make_tx(
            &fake_txid,
            vec![TxOutput { satoshis: 5_000, script: "51".to_string() }],
        ));

        let artifact = make_artifact(
            "51",
            abi_with_methods(vec![AbiMethod {
                name: "spend".to_string(),
                params: vec![],
                is_public: true, is_terminal: None, uses_code_part: None,
                sig_hash_type: None,
                binding_variant: None,
            }]),
        );

        let contract = RunarContract::from_txid(artifact, &fake_txid, 0, &provider).unwrap();
        assert!(contract.state().is_empty());
    }

    #[test]
    fn from_txid_out_of_range() {
        let mut provider = MockProvider::testnet();
        let fake_txid = "aa".repeat(32);
        provider.add_transaction(make_tx(
            &fake_txid,
            vec![TxOutput { satoshis: 5_000, script: "51".to_string() }],
        ));

        let artifact = make_artifact("51", simple_abi());
        let result = RunarContract::from_txid(artifact, &fake_txid, 5, &provider);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("out of range"));
    }

    #[test]
    fn from_txid_unknown_txid() {
        let provider = MockProvider::testnet();
        let artifact = make_artifact("51", simple_abi());
        let unknown_txid = "ff".repeat(32);
        let result = RunarContract::from_txid(artifact, &unknown_txid, 0, &provider);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not found"));
    }

    // -----------------------------------------------------------------------
    // State access
    // -----------------------------------------------------------------------

    #[test]
    fn set_state_updates_values() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Test".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam { name: "count".to_string(), param_type: "bigint".to_string(), fixed_array: None }],
                },
                methods: vec![],
            },
            script: "51".to_string(),
            asm: None,
            state_fields: Some(vec![StateField { name: "count".to_string(), field_type: "bigint".to_string(), index: 0, ctor_param_index: Some(0), initial_value: None, fixed_array: None }]),
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let mut contract = RunarContract::new(artifact, vec![SdkValue::Int(0)]);
        assert_eq!(contract.state()["count"], SdkValue::Int(0));

        let mut new_state = HashMap::new();
        new_state.insert("count".to_string(), SdkValue::Int(42));
        contract.set_state(new_state);
        assert_eq!(contract.state()["count"], SdkValue::Int(42));
    }

    // -----------------------------------------------------------------------
    // State initialization with mismatched param/field names
    // -----------------------------------------------------------------------

    #[test]
    fn initializes_state_by_ctor_param_index_not_name() {
        // Constructor param "initialHash" maps to state field "rollingHash" by
        // ctor_param_index (F-0182: the compiler-declared argument position)
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Test".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![
                        AbiParam { name: "genesisOutpoint".to_string(), param_type: "ByteString".to_string(), fixed_array: None },
                        AbiParam { name: "initialHash".to_string(), param_type: "ByteString".to_string(), fixed_array: None },
                        AbiParam { name: "metadata".to_string(), param_type: "ByteString".to_string(), fixed_array: None },
                    ],
                },
                methods: vec![],
            },
            script: "51".to_string(),
            asm: None,
            state_fields: Some(vec![
                StateField { name: "genesisOutpoint".to_string(), field_type: "ByteString".to_string(), index: 0, ctor_param_index: Some(0), initial_value: None, fixed_array: None },
                StateField { name: "rollingHash".to_string(), field_type: "ByteString".to_string(), index: 1, ctor_param_index: Some(1), initial_value: None, fixed_array: None },
                StateField { name: "metadata".to_string(), field_type: "ByteString".to_string(), index: 2, ctor_param_index: Some(2), initial_value: None, fixed_array: None },
            ]),
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(
            artifact,
            vec![
                SdkValue::Bytes("aabb".to_string()),
                SdkValue::Bytes("ccdd".to_string()),
                SdkValue::Bytes("eeff".to_string()),
            ],
        );
        assert_eq!(contract.state()["genesisOutpoint"], SdkValue::Bytes("aabb".to_string()));
        assert_eq!(contract.state()["rollingHash"], SdkValue::Bytes("ccdd".to_string()));
        assert_eq!(contract.state()["metadata"], SdkValue::Bytes("eeff".to_string()));
    }

    // -----------------------------------------------------------------------
    // Artifact JSON parsing
    // -----------------------------------------------------------------------

    #[test]
    fn parse_artifact_json() {
        let json = r#"{
            "version": "runar-v0.1.0",
            "contractName": "P2PKH",
            "abi": {
                "constructor": { "params": [{"name": "pubKeyHash", "type": "Addr"}] },
                "methods": [{"name": "unlock", "params": [{"name": "sig", "type": "Sig"}, {"name": "pubKey", "type": "PubKey"}], "isPublic": true}]
            },
            "script": "76a90088ac",
            "stateFields": [{"name": "count", "type": "bigint", "index": 0}],
            "constructorSlots": [{"paramIndex": 0, "byteOffset": 2}]
        }"#;

        let artifact: RunarArtifact = serde_json::from_str(json).unwrap();
        assert_eq!(artifact.contract_name, "P2PKH");
        assert_eq!(artifact.abi.constructor.params.len(), 1);
        assert_eq!(artifact.abi.constructor.params[0].name, "pubKeyHash");
        assert_eq!(artifact.abi.methods.len(), 1);
        assert_eq!(artifact.abi.methods[0].name, "unlock");
        assert!(artifact.abi.methods[0].is_public);
        assert_eq!(artifact.script, "76a90088ac");
        assert_eq!(artifact.state_fields.as_ref().unwrap().len(), 1);
        assert_eq!(artifact.constructor_slots.as_ref().unwrap().len(), 1);
        assert_eq!(artifact.constructor_slots.as_ref().unwrap()[0].byte_offset, 2);
    }

    // -----------------------------------------------------------------------
    // Terminal method call tests
    // -----------------------------------------------------------------------

    #[test]
    fn terminal_call_sets_utxo_to_none() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "cancel".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        let payout_script = format!("76a914{}88ac", "bb".repeat(20));
        let (txid, _tx) = contract.call("cancel", &[], &mut provider, &signer, Some(&CallOptions {
            terminal_outputs: Some(vec![TerminalOutput {
                script_hex: payout_script,
                satoshis: 49_000,
            }]),
            ..Default::default()
        })).unwrap();

        assert_eq!(txid.len(), 64);
        assert!(contract.get_utxo().is_none());
    }

    #[test]
    fn terminal_call_subsequent_call_fails() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "spend".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 10_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        contract.call("spend", &[], &mut provider, &signer, Some(&CallOptions {
            terminal_outputs: Some(vec![TerminalOutput {
                script_hex: format!("76a914{}88ac", "cc".repeat(20)),
                satoshis: 9_000,
            }]),
            ..Default::default()
        })).unwrap();

        // Subsequent call should fail
        let result = contract.call("spend", &[], &mut provider, &signer, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not deployed"));
    }

    #[test]
    fn terminal_call_multiple_outputs() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "settle".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 20_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        let (txid, _) = contract.call("settle", &[], &mut provider, &signer, Some(&CallOptions {
            terminal_outputs: Some(vec![
                TerminalOutput { script_hex: format!("76a914{}88ac", "aa".repeat(20)), satoshis: 10_000 },
                TerminalOutput { script_hex: format!("76a914{}88ac", "bb".repeat(20)), satoshis: 9_000 },
            ]),
            ..Default::default()
        })).unwrap();

        assert_eq!(txid.len(), 64);
        assert!(contract.get_utxo().is_none());
    }

    #[test]
    fn terminal_call_tx_structure() {
        let artifact = make_artifact("51", abi_with_methods(vec![
            AbiMethod { name: "cancel".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
        ]));
        let mut contract = RunarContract::new(artifact, vec![]);

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });

        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        contract.call("cancel", &[], &mut provider, &signer, Some(&CallOptions {
            terminal_outputs: Some(vec![TerminalOutput {
                script_hex: format!("76a914{}88ac", "dd".repeat(20)),
                satoshis: 49_000,
            }]),
            ..Default::default()
        })).unwrap();

        let broadcasted = provider.get_broadcasted_txs();
        // Deploy + terminal call = 2 broadcasts
        assert_eq!(broadcasted.len(), 2);

        let term_tx_hex = &broadcasted[1];
        // Version should be 01000000
        assert_eq!(&term_tx_hex[0..8], "01000000");
        // Input count should be 1
        assert_eq!(&term_tx_hex[8..10], "01");
    }

    // -------------------------------------------------------------------
    // BigInt values from JSON without reviver ("0n" strings)
    // -------------------------------------------------------------------

    #[test]
    fn bigint_constructor_revives_0n_initial_value_from_json() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Counter".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor { params: vec![] },
                methods: vec![],
            },
            script: "51".to_string(),
            asm: None,
            state_fields: Some(vec![StateField {
                name: "count".to_string(),
                field_type: "bigint".to_string(),
                index: 0,
                ctor_param_index: None,
                initial_value: Some(serde_json::Value::String("0n".to_string())), fixed_array: None ,
            }]),
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.state.get("count"), Some(&SdkValue::Int(0)));
    }

    #[test]
    fn bigint_constructor_revives_1000n_initial_value_from_json() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Counter".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor { params: vec![] },
                methods: vec![],
            },
            script: "51".to_string(),
            asm: None,
            state_fields: Some(vec![StateField {
                name: "amount".to_string(),
                field_type: "bigint".to_string(),
                index: 0,
                ctor_param_index: None,
                initial_value: Some(serde_json::Value::String("1000n".to_string())), fixed_array: None ,
            }]),
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.state.get("amount"), Some(&SdkValue::Int(1000)));
    }

    #[test]
    fn bigint_constructor_revives_negative_n_initial_value_from_json() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Counter".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor { params: vec![] },
                methods: vec![],
            },
            script: "51".to_string(),
            asm: None,
            state_fields: Some(vec![StateField {
                name: "offset".to_string(),
                field_type: "bigint".to_string(),
                index: 0,
                ctor_param_index: None,
                initial_value: Some(serde_json::Value::String("-42n".to_string())), fixed_array: None ,
            }]),
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(artifact, vec![]);
        assert_eq!(contract.state.get("offset"), Some(&SdkValue::Int(-42)));
    }

    #[test]
    fn bigint_end_to_end_get_locking_script_with_0n_initial_values() {
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Counter".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor { params: vec![] },
                methods: vec![],
            },
            script: "51".to_string(),
            asm: None,
            state_fields: Some(vec![StateField {
                name: "count".to_string(),
                field_type: "bigint".to_string(),
                index: 0,
                ctor_param_index: None,
                initial_value: Some(serde_json::Value::String("0n".to_string())), fixed_array: None ,
            }]),
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let contract = RunarContract::new(artifact, vec![]);
        let script = contract.get_locking_script();
        // Should be valid hex, no crash
        assert!(script.chars().all(|c| c.is_ascii_hexdigit()));
        // Should contain OP_RETURN separator
        assert!(script.contains("6a"));
    }

    // -----------------------------------------------------------------------
    // Inscription integration
    // -----------------------------------------------------------------------

    fn utf8_to_hex(s: &str) -> String {
        s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn hex_to_utf8(hex: &str) -> String {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn make_stateful_artifact(script: &str) -> RunarArtifact {
        RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Counter".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam { name: "count".to_string(), param_type: "bigint".to_string(), fixed_array: None }],
                },
                methods: vec![AbiMethod {
                    name: "increment".to_string(),
                    params: vec![],
                    is_public: true,
                    is_terminal: None, uses_code_part: None,
                    sig_hash_type: None,
                    binding_variant: None,
                }],
            },
            script: script.to_string(),
            asm: None,
            state_fields: Some(vec![StateField {
                name: "count".to_string(), field_type: "bigint".to_string(), index: 0,
                ctor_param_index: Some(0),
                initial_value: None, fixed_array: None,
            }]),
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        }
    }

    #[test]
    fn with_inscription_stores_inscription() {
        let artifact = make_artifact("51", simple_abi());
        let mut contract = RunarContract::new(artifact, vec![]);
        assert!(contract.inscription().is_none());

        contract.with_inscription(Inscription {
            content_type: "image/png".to_string(),
            data: "ff00ff".to_string(),
        })
            .expect("with_inscription");
        let insc = contract.inscription().unwrap();
        assert_eq!(insc.content_type, "image/png");
        assert_eq!(insc.data, "ff00ff");
    }

    #[test]
    fn with_inscription_returns_self_for_chaining() {
        let artifact = make_artifact("51", simple_abi());
        let mut contract = RunarContract::new(artifact, vec![]);
        contract.with_inscription(Inscription {
            content_type: "text/plain".to_string(),
            data: "".to_string(),
        })
            .expect("with_inscription");
        // If it compiles and the inscription is set, chaining works
        assert!(contract.inscription().is_some());
    }

    #[test]
    fn get_locking_script_includes_inscription_stateless() {
        let artifact = make_artifact("aabbccdd", simple_abi());
        let mut contract = RunarContract::new(artifact, vec![]);
        let data = utf8_to_hex("Hello!");
        contract.with_inscription(Inscription {
            content_type: "text/plain".to_string(),
            data: data.clone(),
        })
            .expect("with_inscription");

        let locking_script = contract.get_locking_script();

        // Should end with the inscription envelope
        let envelope = super::super::ordinals::build_inscription_envelope("text/plain", &data);
        assert!(locking_script.ends_with(&envelope));

        // Should be parseable
        let parsed = super::super::ordinals::parse_inscription_envelope(&locking_script).unwrap();
        assert_eq!(parsed.content_type, "text/plain");
        assert_eq!(parsed.data, data);
    }

    #[test]
    fn get_locking_script_without_inscription_unchanged() {
        let artifact = make_artifact("aabbccdd", simple_abi());
        let a = RunarContract::new(artifact.clone(), vec![]);
        let b = RunarContract::new(artifact, vec![]);
        assert_eq!(a.get_locking_script(), b.get_locking_script());
    }

    #[test]
    fn get_locking_script_stateful_places_envelope_between_code_and_state() {
        let artifact = make_stateful_artifact("aabbccdd");
        let mut contract = RunarContract::new(artifact, vec![SdkValue::Int(0)]);
        let json_data = utf8_to_hex(r#"{"p":"bsv-20","op":"deploy","tick":"TEST","max":"1000"}"#);
        contract.with_inscription(Inscription {
            content_type: "application/bsv-20".to_string(),
            data: json_data.clone(),
        })
            .expect("with_inscription");

        let locking_script = contract.get_locking_script();
        let envelope = super::super::ordinals::build_inscription_envelope("application/bsv-20", &json_data);

        // Script structure: code + envelope + OP_RETURN + state
        let code_end = locking_script.find(&envelope).expect("envelope not found in locking script");
        assert!(code_end > 0); // envelope follows code

        let after_envelope = &locking_script[code_end + envelope.len()..];
        assert!(after_envelope.starts_with("6a")); // OP_RETURN follows envelope
    }

    #[test]
    fn from_utxo_detects_inscription_stateless() {
        let artifact = make_artifact("aabbccdd", simple_abi());
        let mut original = RunarContract::new(artifact.clone(), vec![]);
        original.with_inscription(Inscription {
            content_type: "image/png".to_string(),
            data: "deadbeef".to_string(),
        })
            .expect("with_inscription");

        let locking_script = original.get_locking_script();
        let reconnected = RunarContract::from_utxo(artifact, &Utxo {
            txid: "00".repeat(32),
            output_index: 0,
            satoshis: 1,
            script: locking_script,
        })
        .expect("from_utxo");

        let insc = reconnected.inscription().unwrap();
        assert_eq!(insc.content_type, "image/png");
        assert_eq!(insc.data, "deadbeef");
    }

    #[test]
    fn from_utxo_restores_real_constructor_args_issue_119() {
        // A constructor param `tag` baked into a slot at byte offset 0. Restore
        // must read the real value from the deployed script, not fill a 0
        // placeholder (which made restored stateful spends unspendable).
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Restorable".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam {
                        name: "tag".to_string(),
                        param_type: "bigint".to_string(),
                        fixed_array: None,
                    }],
                },
                methods: vec![],
            },
            script: "0093".to_string(), // template: OP_0 placeholder + OP_ADD
            asm: None,
            state_fields: None,
            constructor_slots: Some(vec![ConstructorSlot { param_index: 0, byte_offset: 0, fixed_value_byte_length: None }]),
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };
        // Deployed script bakes tag = 42 at the slot (push 1 byte 0x2a).
        let reconnected = RunarContract::from_utxo(artifact, &Utxo {
            txid: "00".repeat(32),
            output_index: 0,
            satoshis: 1,
            script: "012a93".to_string(),
        })
        .expect("from_utxo");
        assert_eq!(reconnected.constructor_args, vec![SdkValue::Int(42)]);
    }

    #[test]
    fn from_utxo_detects_inscription_and_state_stateful() {
        let artifact = make_stateful_artifact("aabbccdd");
        let mut original = RunarContract::new(artifact.clone(), vec![SdkValue::Int(7)]);
        original.with_inscription(Inscription {
            content_type: "text/plain".to_string(),
            data: utf8_to_hex("my counter"),
        })
            .expect("with_inscription");

        let locking_script = original.get_locking_script();
        let reconnected = RunarContract::from_utxo(artifact, &Utxo {
            txid: "00".repeat(32),
            output_index: 0,
            satoshis: 1,
            script: locking_script,
        })
        .expect("from_utxo");

        // Inscription round-trips
        let insc = reconnected.inscription().unwrap();
        assert_eq!(insc.content_type, "text/plain");
        assert_eq!(insc.data, utf8_to_hex("my counter"));

        // State round-trips
        assert_eq!(reconnected.state()["count"], SdkValue::Int(7));
    }

    #[test]
    fn from_utxo_produces_identical_locking_script_stateful() {
        let artifact = make_stateful_artifact("aabbccdd");
        let mut original = RunarContract::new(artifact.clone(), vec![SdkValue::Int(99)]);
        original.with_inscription(Inscription {
            content_type: "text/plain".to_string(),
            data: utf8_to_hex("persisted"),
        })
            .expect("with_inscription");

        let locking_script = original.get_locking_script();
        let reconnected = RunarContract::from_utxo(artifact, &Utxo {
            txid: "00".repeat(32),
            output_index: 0,
            satoshis: 1,
            script: locking_script.clone(),
        })
        .expect("from_utxo");

        // Reconnected contract should produce the same locking script
        assert_eq!(reconnected.get_locking_script(), locking_script);
    }

    #[test]
    fn from_utxo_no_inscription_sets_none() {
        let artifact = make_artifact("aabbccdd", simple_abi());
        let contract = RunarContract::new(artifact.clone(), vec![]);
        let locking_script = contract.get_locking_script();

        let reconnected = RunarContract::from_utxo(artifact, &Utxo {
            txid: "00".repeat(32),
            output_index: 0,
            satoshis: 1,
            script: locking_script,
        })
        .expect("from_utxo");

        assert!(reconnected.inscription().is_none());
    }

    #[test]
    fn from_utxo_hostile_state_is_an_error() {
        let artifact = make_stateful_artifact("00");
        let err = RunarContract::from_utxo(
            artifact,
            &Utxo {
                txid: "00".repeat(32),
                output_index: 0,
                satoshis: 1,
                script: "6a55".to_string(),
            },
        )
        .expect_err("hostile state must be an error, not a panic or a live contract");
        assert!(
            err.to_lowercase().contains("from_utxo"),
            "error must name from_utxo: {err}"
        );
    }

    #[test]
    fn from_txid_detects_inscription() {
        let artifact = make_artifact("aabbccdd", simple_abi());
        let mut original = RunarContract::new(artifact.clone(), vec![]);
        original.with_inscription(Inscription {
            content_type: "text/plain".to_string(),
            data: utf8_to_hex("via txid"),
        })
            .expect("with_inscription");

        let locking_script = original.get_locking_script();
        let fake_txid = "bb".repeat(32);
        let mut provider = MockProvider::testnet();
        provider.add_transaction(make_tx(
            &fake_txid,
            vec![TxOutput { satoshis: 1, script: locking_script }],
        ));

        let reconnected = RunarContract::from_txid(artifact, &fake_txid, 0, &provider).unwrap();
        let insc = reconnected.inscription().unwrap();
        assert_eq!(insc.content_type, "text/plain");
        assert_eq!(insc.data, utf8_to_hex("via txid"));
    }

    #[test]
    fn bsv20_integration_with_contract() {
        let artifact = make_artifact("aabbccdd", simple_abi());
        let mut contract = RunarContract::new(artifact, vec![]);
        let inscription = super::super::ordinals::bsv20_deploy("RUNAR", "21000000", None, None);
        contract.with_inscription(inscription)
            .expect("with_inscription");

        let locking_script = contract.get_locking_script();
        let parsed = super::super::ordinals::parse_inscription_envelope(&locking_script).unwrap();

        assert_eq!(parsed.content_type, "application/bsv-20");
        let json_str = hex_to_utf8(&parsed.data);
        assert!(json_str.contains(r#""p":"bsv-20""#));
        assert!(json_str.contains(r#""op":"deploy""#));
        assert!(json_str.contains(r#""tick":"RUNAR""#));
    }

    // -----------------------------------------------------------------------
    // Issue #42: terminal-method sighash subscript byte-walker
    // -----------------------------------------------------------------------

    #[test]
    fn find_codesep_offsets_returns_real_byte_position() {
        // Push-data contains a 0xab byte that MUST be skipped; only the real
        // OP_CODESEPARATOR at an opcode boundary should be reported:
        //   51            OP_1
        //   02 ab cd      push 2 bytes (0xab inside push-data, must be ignored)
        //   ab            OP_CODESEPARATOR  <- real, byte offset 4
        //   ac            OP_CHECKSIG
        let script = "5102abcdabac";
        let offsets = find_codesep_offsets(script);
        assert_eq!(offsets, vec![4], "must find only the real OP_CODESEPARATOR, skipping push-data");
    }

    #[test]
    fn find_codesep_offsets_handles_pushdata1() {
        // 4c (OP_PUSHDATA1) 02 (len) abab (data, contains 0xab) ab (real codesep)
        let script = "4c02ababab";
        let offsets = find_codesep_offsets(script);
        // OP_PUSHDATA1 consumes bytes 0..3 (4c 02 ab ab), real codesep at byte 4.
        assert_eq!(offsets, vec![4]);
    }

    #[test]
    fn sighash_subscript_trimmed_at_real_codesep_byte_position() {
        // Issue #42 root cause: the user-sig subscript for a stateful terminal
        // method (e.g. Auction.close) must be trimmed at the *real* on-chain
        // OP_CODESEPARATOR byte position. The byte-walker recovers it correctly
        // even when push-data contains a stray 0xab byte that a naive scan would
        // mistake for the separator.
        let full_script = "5102abcdabac"; // real codesep at byte index 4
        let code_sep_idx: i64 = *find_codesep_offsets(full_script).first().unwrap() as i64;
        assert_eq!(code_sep_idx, 4);

        // Replicate the trim used before signing (gated on is_stateful at the
        // call site; here we exercise the offset arithmetic only).
        let mut subscript = full_script.to_string();
        if code_sep_idx >= 0 {
            let trim_pos = ((code_sep_idx as usize) + 1) * 2;
            if trim_pos <= subscript.len() {
                subscript = subscript[trim_pos..].to_string();
            }
        }
        // Only the OP_CHECKSIG (ac) after the separator remains.
        assert_eq!(subscript, "ac");
    }

    #[test]
    fn code_sep_offset_is_byte_walked_independent_of_constructor_args_issue_132() {
        // Issue #132: when code_script is set, the OP_CODESEPARATOR offset used
        // for OP_PUSH_TX must be byte-walked from the real script, NOT derived
        // from the in-memory constructor_args (which are placeholders on the
        // restore path). Two contracts sharing the same real code_script — one
        // with real args, one with 0 placeholders — must resolve the SAME
        // per-method code-sep offset, so their OP_PUSH_TX scriptCode matches.
        let artifact = RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: "Restorable".to_string(),
            parent_class: Some("StatefulSmartContract".to_string()),
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam {
                        name: "tag".to_string(),
                        param_type: "bigint".to_string(),
                        fixed_array: None,
                    }],
                },
                methods: vec![
                    AbiMethod { name: "bump".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
                    AbiMethod { name: "bump_two".to_string(), params: vec![], is_public: true, is_terminal: None, uses_code_part: None,  sig_hash_type: None, binding_variant: None,},
                ],
            },
            // Real on-chain code with two OP_CODESEPARATORs (0xab) at byte
            // offsets 1 and 3. A constructor slot at offset 0 would shift these
            // under adjust_code_sep_offset, but the byte-walk ignores args.
            script: "51ab52ab".to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: Some(vec![ConstructorSlot { param_index: 0, byte_offset: 0, fixed_value_byte_length: None }]),
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: Some(1),
            code_separator_indices: Some(vec![1, 3]),
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };

        let mut real = RunarContract::new(artifact.clone(), vec![SdkValue::Int(500)]);
        real.code_script = Some("51ab52ab".to_string());
        let mut placeholder = RunarContract::new(artifact, vec![SdkValue::Int(0)]);
        placeholder.code_script = Some("51ab52ab".to_string());

        // Byte-walked offsets: method 0 -> 1, method 1 -> 3, independent of args.
        assert_eq!(real.get_code_sep_index(0, None), 1);
        assert_eq!(real.get_code_sep_index(1, None), 3);
        assert_eq!(placeholder.get_code_sep_index(0, None), real.get_code_sep_index(0, None));
        assert_eq!(placeholder.get_code_sep_index(1, None), real.get_code_sep_index(1, None));
    }

    // -----------------------------------------------------------------------
    // N-043 — an ordinals inscription must not break the code-part length pin
    // -----------------------------------------------------------------------
    //
    // A stateful contract with a variable-length state section carries an
    // EQUALITY pin on the deployed code-part length, emitted as a fixed-width
    // nine-byte run:
    //
    //     76 | 04 LL LL LL LL | 81 | (9c | a2) | 69
    //     OP_DUP  <len LE32>    OP_BIN2NUM  cmp  OP_VERIFY
    //
    // `get_code_part_hex` concatenates the inscription envelope INTO the code
    // part, so attaching one makes the real code part longer than the pinned
    // number and every honest spend aborts at OP_VERIFY with the funds already
    // committed.
    //
    // Each template below is a 10-byte script — `OP_1` followed by the nine-byte
    // pin run — except the unpinned one. The inscription is a two-byte
    // `text/plain` payload whose envelope is exactly 23 bytes, so an inscribed
    // code part is 10 + 23 = 33 bytes.

    /// Exact pin of 10: correct WITHOUT an envelope, violated by one. Refuse.
    const PIN_TEMPLATE_EXACT_10: &str = "5176040a000000819c69";
    /// Exact pin of 33 (0x21): correct WITH the envelope attached. Accept — and
    /// a decoder that reads the length big-endian gets 0x21000000 here and
    /// wrongly refuses.
    const PIN_TEMPLATE_EXACT_33: &str = "51760421000000819c69";
    /// LOWER-BOUND pin (a2 = OP_GREATERTHANOREQUAL) of 10: extra bytes satisfy
    /// it, so it must never trigger a refusal.
    const PIN_TEMPLATE_LOWER_BOUND_10: &str = "5176040a00000081a269";
    /// No pin at all (a bare P2PKH template). Accept.
    const PIN_TEMPLATE_NONE: &str = "76a90088ac";

    fn pin_fixture_contract(script: &str) -> RunarContract {
        RunarContract::new(make_artifact(script, simple_abi()), vec![])
    }

    fn pin_fixture_inscription() -> Inscription {
        Inscription {
            content_type: "text/plain".to_string(),
            data: "6869".to_string(),
        }
    }

    #[test]
    fn with_inscription_refuses_when_envelope_breaks_exact_pin() {
        let mut contract = pin_fixture_contract(PIN_TEMPLATE_EXACT_10);

        let err = contract
            .with_inscription(pin_fixture_inscription())
            .expect_err("an exact pin of 10 cannot survive a 23-byte envelope");

        // Assert the REASON, not merely that something failed: a test that
        // accepts any error passes when an unrelated one fires.
        for want in ["pins SIZE(_codePart) == 10", "code part is 33 bytes", "inscription"] {
            assert!(err.contains(want), "refusal message missing {want:?}:\n  {err}");
        }

        // The contract must be left un-inscribed rather than half-mutated.
        assert!(contract.inscription().is_none(), "refused attach left the inscription applied");
        assert_eq!(contract.get_code_part_hex().len() / 2, 10);
    }

    /// Control: a pin whose value already accounts for the envelope is honoured,
    /// so the attach must be ACCEPTED. Also pins the little-endian decode.
    #[test]
    fn with_inscription_accepts_when_exact_pin_matches_inscribed_length() {
        let mut contract = pin_fixture_contract(PIN_TEMPLATE_EXACT_33);

        contract
            .with_inscription(pin_fixture_inscription())
            .expect("pin equals the inscribed code-part length, must be accepted");

        assert!(contract.inscription().is_some());
        assert_eq!(contract.get_code_part_hex().len() / 2, 33);
    }

    /// Control 1 (mandatory): a LOWER-BOUND pin is satisfied by the extra bytes,
    /// so an inscription must still be accepted. Guarding `a2` would turn this
    /// fix into an outage for every lower-bound contract.
    #[test]
    fn with_inscription_accepts_lower_bound_pin() {
        let mut contract = pin_fixture_contract(PIN_TEMPLATE_LOWER_BOUND_10);

        contract
            .with_inscription(pin_fixture_inscription())
            .expect("a lower-bound pin must not be guarded");

        assert!(contract.inscription().is_some());
    }

    /// Control 2 (mandatory): a contract with no pin at all (stateless, or a
    /// fixed-size state layout) must still accept an inscription.
    #[test]
    fn with_inscription_accepts_unpinned_contract() {
        let mut contract = pin_fixture_contract(PIN_TEMPLATE_NONE);

        contract
            .with_inscription(pin_fixture_inscription())
            .expect("an unpinned contract must accept an inscription");

        assert!(contract.inscription().is_some());
    }

    // -----------------------------------------------------------------------
    // N-223 — out-of-range constructorSlots paramIndex
    // -----------------------------------------------------------------------
    //
    // The constructor only checks `constructor_args.len() ==
    // abi.constructor.params.len()` — it never cross-checks that every
    // ConstructorSlot's param_index actually falls within that range. Before
    // this fix, every `self.constructor_args[slot.param_index]` read in this
    // file (try_build_code_script, adjust_code_sep_offset,
    // resolved_code_sep_slot_values) indexed the Vec directly: a malformed or
    // hostile artifact's out-of-range param_index crashed with a raw Rust
    // "index out of bounds" panic instead of a named error (this item's
    // brief: "Go/Rust/Zig/Python crash with a raw index error").
    //
    // Parity target: TS N-081 / N-223
    // (packages/runar-sdk/src/__tests__/constructor-slots.test.ts).

    #[test]
    #[should_panic(expected = "paramIndex")]
    fn n223_build_code_script_refuses_out_of_range_param_index() {
        // Exactly 1 constructor arg below (matching the 1 ABI param), but the
        // slot references param_index 1 -- out of range.
        let artifact = RunarArtifact {
            constructor_slots: Some(vec![ConstructorSlot { param_index: 1, byte_offset: 0, fixed_value_byte_length: None }]),
            ..make_artifact(
                "009c69", // OP_0(slot) OP_NUMEQUAL OP_VERIFY
                Abi {
                    constructor: AbiConstructor {
                        params: vec![AbiParam {
                            name: "threshold".to_string(),
                            param_type: "bigint".to_string(),
                            fixed_array: None,
                        }],
                    },
                    methods: vec![],
                },
            )
        };
        let contract = RunarContract::new(artifact, vec![SdkValue::Int(1000)]);
        let _ = contract.get_locking_script();
    }

    #[test]
    #[should_panic(expected = "paramIndex")]
    fn n223_adjust_code_sep_offset_refuses_out_of_range_param_index_without_build_code_script() {
        // get_code_sep_index falls straight to adjust_code_sep_offset when
        // code_script is None -- this never calls try_build_code_script at
        // all, proving the gap the primary-site fix alone does not cover.
        let artifact = RunarArtifact {
            constructor_slots: Some(vec![ConstructorSlot { param_index: 1, byte_offset: 0, fixed_value_byte_length: None }]),
            code_separator_index: Some(2),
            code_separator_indices: Some(vec![2]),
            ..make_artifact(
                "00ab9c69", // OP_0(slot) OP_CODESEPARATOR OP_NUMEQUAL OP_VERIFY
                Abi {
                    constructor: AbiConstructor {
                        params: vec![AbiParam {
                            name: "threshold".to_string(),
                            param_type: "bigint".to_string(),
                            fixed_array: None,
                        }],
                    },
                    methods: vec![],
                },
            )
        };
        let contract = RunarContract::new(artifact, vec![SdkValue::Int(1000)]);
        let _ = contract.get_code_sep_index(0, None);
    }

    /// N-075: the multi-output continuation path (`CallOptions.outputs`) built
    /// each output from the bare code script and dropped the 1sat inscription
    /// envelope that the single-output path (`get_locking_script`) keeps.
    ///
    /// Proves: with an inscription attached, every multi-output script is
    /// byte-identical to the single-output locking script for the same state.
    /// Does NOT prove: a full spend validating under a script interpreter, nor
    /// the same fix in the other SDKs.
    #[test]
    fn n075_multi_output_continuation_keeps_inscription_envelope() {
        let artifact = make_stateful_artifact("aabbccdd");
        let inscription = Inscription {
            content_type: "text/plain".to_string(),
            data: utf8_to_hex("hello"),
        };
        let mut contract = RunarContract::new(artifact.clone(), vec![SdkValue::Int(0)]);
        contract.with_inscription(inscription.clone()).expect("with_inscription");

        let signer = MockSigner::new();
        let mut provider = MockProvider::always_ack("testnet");
        let address = signer.get_address().unwrap();
        provider.add_utxo(&address, Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 500_000,
            script: format!("76a914{}88ac", "00".repeat(20)),
        });
        contract.deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        }).unwrap();

        let mut state7 = std::collections::HashMap::new();
        state7.insert("count".to_string(), SdkValue::Int(7));
        let mut state9 = std::collections::HashMap::new();
        state9.insert("count".to_string(), SdkValue::Int(9));
        let options = CallOptions {
            outputs: Some(vec![
                OutputSpec { satoshis: 2000, state: state7 },
                OutputSpec { satoshis: 2000, state: state9 },
            ]),
            ..Default::default()
        };
        let prepared = contract
            .prepare_call("increment", &[], &mut provider, &signer, Some(&options))
            .unwrap();

        assert_eq!(prepared.contract_outputs.len(), 2);
        for (i, count) in [7i64, 9].iter().enumerate() {
            let mut reference = RunarContract::new(artifact.clone(), vec![SdkValue::Int(*count)]);
            reference.with_inscription(inscription.clone()).expect("with_inscription");
            assert_eq!(prepared.contract_outputs[i].script, reference.get_locking_script());
        }
    }
}
