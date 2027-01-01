//! Lightweight ANF interpreter for auto-computing state transitions.
//!
//! Given a compiled artifact's ANF IR, the current contract state, and
//! method arguments, this interpreter walks the ANF bindings and computes
//! the new state.  It handles `update_prop` nodes to track state mutations,
//! while skipping on-chain-only operations like `check_preimage`,
//! `deserialize_state`, and `get_state_script`. It also resolves
//! `add_data_output` and `add_raw_output` bindings into the result envelope
//! so callers building the broadcast transaction off-chain can splice them
//! in at the correct index.
//!
//! This enables the SDK to auto-compute `newState` for stateful contract
//! calls, so callers don't need to duplicate contract logic.

use std::collections::HashMap;
use serde::Deserialize;
use sha2::{Sha256, Digest as Sha256Digest};
use ripemd::Ripemd160;
use k256::ecdsa::{Signature as K256Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use super::errors::MAX_SCRIPT_BYTES;
use super::types::{RunarArtifact, SdkValue};

// ---------------------------------------------------------------------------
// ANF types (deserialized from artifact JSON)
// ---------------------------------------------------------------------------

/// The top-level ANF program attached to a compiled artifact.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ANFProgram {
    pub contract_name: String,
    pub properties: Vec<ANFProperty>,
    pub methods: Vec<ANFMethod>,
}

/// A contract property in the ANF IR.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ANFProperty {
    pub name: String,
    #[serde(rename = "type")]
    pub prop_type: String,
    #[serde(default)]
    pub readonly: bool,
    #[serde(default)]
    pub initial_value: Option<serde_json::Value>,
}

/// A method in the ANF IR.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ANFMethod {
    pub name: String,
    pub params: Vec<ANFParam>,
    pub body: Vec<ANFBinding>,
    #[serde(default)]
    pub is_public: bool,
}

/// A method parameter.
#[derive(Debug, Clone, Deserialize)]
pub struct ANFParam {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: String,
}

/// A single let-binding in the ANF body.
#[derive(Debug, Clone, Deserialize)]
pub struct ANFBinding {
    pub name: String,
    pub value: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Internal value representation
// ---------------------------------------------------------------------------

/// Internal interpreter value — richer than SdkValue to handle booleans
/// and undefined results from skipped operations.
#[derive(Debug, Clone)]
enum Val {
    Int(i64),
    Bool(bool),
    Bytes(String),
    /// N-259: an `array_literal` binding's element values, in order.
    /// N-275: also produced by `Val::from_sdk` when a caller passes a
    /// pre-built list directly as a method arg (`SdkValue::Array`), without
    /// going through an `array_literal` binding. Its only consumer is
    /// `checkMultiSig`; it never reaches state or outputs.
    Array(Vec<Val>),
    /// N-163: a caller-supplied `SdkValue::BigInt` outside i64. Carried
    /// unchanged (back to state as the same `BigInt`, into `verifyRabinSig`),
    /// and refused wherever the interpreter would have to compute with it
    /// (`refuses_wide` guards) — it used to be read as 0.
    Wide(num_bigint::BigInt),
    Undefined,
}

impl Val {
    fn from_sdk(v: &SdkValue) -> Self {
        match v {
            SdkValue::Int(n) => Val::Int(*n),
            // N-163: outside i64 -> `Wide`, never 0.
            SdkValue::BigInt(n) => match i64::try_from(n) {
                Ok(i) => Val::Int(i),
                Err(_) => Val::Wide(n.clone()),
            },
            SdkValue::Bool(b) => Val::Bool(*b),
            SdkValue::Bytes(s) => Val::Bytes(s.clone()),
            SdkValue::Auto => Val::Undefined,
            // EmptySig is a signature slot (issue #106); its value never feeds
            // state/data-output computation, so treat it as Undefined like Auto.
            SdkValue::EmptySig => Val::Undefined,
            // N-275: a caller may pass a pre-built sig/pk list directly as a
            // method arg (not via an `array_literal` ANF binding) — e.g.
            // `args["sigs"] = SdkValue::Array([..])` for `checkMultiSig`, as
            // TS/Java accept. Map element-wise instead of discarding to
            // Undefined, which made `verify_multi_sig_real` see non-Array
            // operands and answer `false` for every such call (fail-closed
            // on a VALID multisig). `FixedArray` state fields still flatten
            // to scalar slots before reaching here (see `fixed_array`
            // handling elsewhere); this arm only matters for values that
            // reach `Val::from_sdk` as an actual `SdkValue::Array`.
            SdkValue::Array(items) => Val::Array(items.iter().map(Val::from_sdk).collect()),
        }
    }

    fn to_sdk(&self) -> SdkValue {
        match self {
            Val::Int(n) => SdkValue::Int(*n),
            Val::Bool(b) => SdkValue::Bool(*b),
            Val::Bytes(s) => SdkValue::Bytes(s.clone()),
            Val::Wide(n) => SdkValue::BigInt(n.clone()),
            // An array never reaches state or outputs (N-259); like Undefined.
            Val::Array(_) | Val::Undefined => SdkValue::Int(0),
        }
    }

    fn to_i64(&self) -> i64 {
        match self {
            Val::Int(n) => *n,
            Val::Bool(b) => if *b { 1 } else { 0 },
            // F-0161 (N1): a ByteString read as a number. A digit-only string
            // (optionally `n`-suffixed) is read as decimal, as the TS and Ruby
            // interpreters read it; anything else used to become 0, a value
            // the script never computes. It is flagged here and refused by
            // `eval_bindings` through the usual refusal channel.
            Val::Bytes(s) => match parse_decimal_bytes(s) {
                Some(n) => n,
                None => {
                    NON_NUMERIC_READ.with(|f| f.set(true));
                    0
                }
            },
            // Unreached: every numeric consumer refuses a `Wide` first (N-163).
            Val::Wide(_) => 0,
            Val::Array(_) | Val::Undefined => 0,
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            Val::Int(n) => *n != 0,
            Val::Bool(b) => *b,
            Val::Bytes(s) => !s.is_empty() && s != "0" && s != "false",
            // Outside i64, so never zero.
            Val::Wide(_) => true,
            Val::Array(_) | Val::Undefined => false,
        }
    }

    fn as_hex(&self) -> String {
        match self {
            Val::Bytes(s) => s.clone(),
            Val::Int(_) | Val::Bool(_) | Val::Array(_) | Val::Wide(_) | Val::Undefined => String::new(),
        }
    }

    fn is_bytes(&self) -> bool {
        matches!(self, Val::Bytes(_))
    }

    /// N-163: a `Wide` value, or an array holding one.
    fn is_wide(&self) -> bool {
        match self {
            Val::Wide(_) => true,
            Val::Array(items) => items.iter().any(Val::is_wide),
            _ => false,
        }
    }
}

thread_local! {
    /// F-0161 (N1): set by `Val::to_i64` when a ByteString that is not a
    /// decimal number is read as a number. `to_i64` has dozens of callers and
    /// no error channel, so it records the refusal here; `eval_bindings`
    /// turns it into an `Err` after the binding that read it. Cleared at the
    /// start of every `run_method` and whenever it is reported.
    static NON_NUMERIC_READ: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `Some(n)` for `-?[0-9]+n?` within i64 (the TS / Ruby reading of a numeric
/// string), `None` otherwise.
fn parse_decimal_bytes(s: &str) -> Option<i64> {
    let t = s.strip_suffix('n').unwrap_or(s);
    let digits = t.strip_prefix('-').unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse::<i64>().ok()
}

/// Parse a serde_json::Value into a Val.
fn json_to_val(v: &serde_json::Value) -> Val {
    match v {
        serde_json::Value::Number(n) => {
            Val::Int(n.as_i64().unwrap_or(0))
        }
        serde_json::Value::Bool(b) => Val::Bool(*b),
        serde_json::Value::String(s) => {
            // BigInt sigil: "42n" → Int(42). Matches the TS reference's
            // BigIntLiteral serialisation.
            if let Some(stripped) = s.strip_suffix('n') {
                if let Ok(n) = stripped.parse::<i64>() {
                    return Val::Int(n);
                }
                // N-282: outside i64 -> `Wide` (same value N-163 gives a
                // caller-supplied `SdkValue::BigInt`), never 0. A literal that
                // isn't valid decimal at all (shouldn't happen for a
                // compiler-emitted ANF literal) falls through to `Bytes`.
                if let Ok(n) = stripped.parse::<num_bigint::BigInt>() {
                    return Val::Wide(n);
                }
            }
            // Any other JSON string is a ByteString literal. (The
            // upstream compiler always emits integers as JSON numbers
            // and ByteString hex literals as JSON strings; an earlier
            // `s.parse::<i64>()` fallback here mis-parsed all-digit hex
            // literals like "3030" as integers, breaking conformance
            // fixtures whose hex payload happens to contain only
            // digits.)
            Val::Bytes(s.clone())
        }
        serde_json::Value::Null => Val::Undefined,
        _ => Val::Undefined,
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// A data output resolved from `this.addDataOutput(...)` in the method body.
/// The SDK emits these between state outputs and the change output so the
/// tx's hashOutputs matches the compile-time continuation-hash constant.
#[derive(Debug, Clone)]
pub struct DataOutputEntry {
    pub satoshis: i64,
    pub script: String,
}

/// A raw output resolved from `this.addRawOutput(satoshis, scriptBytes)` in
/// the method body. `script` is the **caller-supplied** locking-script bytes
/// (hex-encoded), in contrast to `DataOutputEntry.script`, which is the hex
/// payload that becomes part of an `OP_RETURN` data output. The simulator
/// does not introspect these bytes — it surfaces them so a caller building
/// the broadcast transaction off-chain can splice them in at the correct
/// position. Entries appear in declaration order, after the state output
/// and after `data_outputs`.
#[derive(Debug, Clone)]
pub struct RawOutputEntry {
    pub satoshis: i64,
    pub script: String,
}

/// Discriminates a state-class output as either the auto-generated state
/// continuation (`this.addOutput(...)`) or a caller-supplied raw output
/// (`this.addRawOutput(...)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderedOutputKind {
    State,
    Raw,
}

/// A single state-class output in the exact SOURCE order the method body emits
/// it, capturing the interleaving of `this.addOutput(...)` (state continuation)
/// and `this.addRawOutput(...)` (caller-supplied script). The compiler folds
/// these into the continuation `hashOutputs` in this same order (see
/// `04-anf-lower.ts` — `add_output` and `add_raw_output` share one
/// `addOutputRefs` list), so a transaction builder MUST emit them in this order
/// or the on-chain state-check OP_VERIFY rejects (finding G1). `script` is
/// populated for `Raw` entries only; `State` entries take the freshly computed
/// continuation locking script from the caller. Data outputs
/// (`add_data_output`) are NOT included here — they are always emitted after
/// every state-class output, in their own `data_outputs` list.
#[derive(Debug, Clone)]
pub struct OrderedOutputEntry {
    pub kind: OrderedOutputKind,
    pub satoshis: i64,
    pub script: Option<String>,
}

/// Returned by [`execute_strict`] when an `assert(...)` predicate evaluates
/// to a falsy value during strict-mode interpretation.
///
/// Carries the contract method name plus the ANF binding name (e.g. `t17`,
/// `t8`) so a developer can pinpoint the exact failing guard. The `Display`
/// impl renders the same string the TS / Go / Java / Zig SDKs produce so
/// cross-tier diffing on the wire is byte-stable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionFailureError {
    pub method_name: String,
    pub binding_name: String,
}

impl std::fmt::Display for AssertionFailureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "assert failed in {}: binding '{}' evaluated to false",
            self.method_name, self.binding_name
        )
    }
}

impl std::error::Error for AssertionFailureError {}

/// Per-evaluation strict-mode handle. `None` (lenient) skips assert checks;
/// `Some` (strict) enforces them, returning [`AssertionFailureError`] on the
/// first falsy `assert(predicate)`.
///
/// When `real_crypto` is `Some`, the crypto built-ins (`checkSig`,
/// `checkMultiSig`, `checkPreimage`) verify against the supplied 32-byte
/// sighash instead of mock-returning `true`. Used by
/// [`execute_on_chain_authoritative`].
#[derive(Debug, Clone)]
pub(crate) struct StrictCtx {
    pub(crate) method_name: String,
    pub(crate) real_crypto: Option<OnChainCryptoContext>,
    /// When `Some`, intent-intrinsic witness bytes
    /// (`_prevOutScript_<i>` / `_serialisedOutputs`) and preimage-derived
    /// intrinsics (`extractLocktime`, `extractOutputHash`, etc.) consult
    /// this context instead of returning the bare zero-byte defaults.
    /// Used by [`execute_with_witness`] to port the TS
    /// AST-interpreter intent-intrinsic semantics into the Rust ANF
    /// interpreter.
    pub(crate) witness: Option<IntentWitnessContext>,
    /// F-164 (round 2): identity set (by raw pointer address of the
    /// binding's `serde_json::Value` — `Value` doesn't implement `Hash`/
    /// `Eq` in a way that distinguishes structurally-identical-but-distinct
    /// nodes, so this is the identity-equivalent of the TS reference's
    /// `Set<ANFValue>` object-reference check) of the auto-injected
    /// prologue's two assert VALUE nodes (checkPreimage's assert + the
    /// sighash-type assert). Populated by `run_method` only in plain
    /// strict mode (`real_crypto.is_none()`); left empty for
    /// `execute_on_chain_authoritative`, which keeps enforcing both for
    /// real. Safe only while the owning `ANFMethod.body` outlives the
    /// walk and is never reallocated — true for every call site here.
    pub(crate) mocked_prologue_asserts: std::collections::HashSet<usize>,
    /// The argument whose hash256 is the sighash, once `bind_preimage` has
    /// checked its scriptCode.
    pub(crate) preimage: Option<Vec<u8>>,
    /// A `checkPreimage` of that argument has passed in this run.
    pub(crate) preimage_checked: std::cell::Cell<bool>,
    /// A non-empty signature has been checked in this run.
    pub(crate) signed: std::cell::Cell<bool>,
}

/// Rust port of the TS reference's `detectAutoInjectedPrologueAsserts`
/// (packages/runar-sdk/src/anf-interpreter.ts) — see that function's doc
/// comment for the full rationale. Structural (shape/position-based, NOT
/// binding-name-based) detection of the fixed 8-binding sequence
/// `compilers/rust/src/frontend/anf_lower.rs`'s stateful-prologue emitter
/// injects at the START of every public StatefulSmartContract method:
///
/// ```text
/// [0] load_param txPreimage
/// [1] check_preimage(preimage: [0])
/// [2] assert([1])                              <- mocked in strict mode
/// [3] load_param txPreimage
/// [4] call extractSigHashType([3])
/// [5] load_const <declared sighash mode>
/// [6] bin_op === ([4], [5])
/// [7] assert([6])                              <- mocked in strict mode
/// ```
///
/// This sequence can only appear at index 0 of a method body — the compiler
/// emits it before a single line of developer code, so a user-written
/// assert (even one that also calls `extractSigHashType`) is lowered AFTER
/// it, at a later index, and is never matched here.
///
/// We don't mark these two ANF nodes with the existing
/// `isAutoInjectedStateCheck` field the way the exit-time continuation-hash
/// assert is marked: that field is part of the serialized ANF IR, and
/// setting it on the prologue asserts would add a key to
/// `conformance/tests/*/expected-ir.json` for every stateful fixture — a
/// compiler-golden move this item must not cause.
fn detect_auto_injected_prologue_asserts(body: &[ANFBinding]) -> std::collections::HashSet<usize> {
    let mut result = std::collections::HashSet::new();
    if body.len() < 8 {
        return result;
    }
    let (b0, b1, b2, b3, b4, b5, b6, b7) = (
        &body[0], &body[1], &body[2], &body[3], &body[4], &body[5], &body[6], &body[7],
    );
    fn str_field<'a>(v: &'a serde_json::Value, field: &str) -> Option<&'a str> {
        v.get(field).and_then(|x| x.as_str())
    }
    fn kind_of(v: &serde_json::Value) -> Option<&str> {
        str_field(v, "kind")
    }
    fn is_load_tx_preimage(b: &ANFBinding) -> bool {
        kind_of(&b.value) == Some("load_param") && str_field(&b.value, "name") == Some("txPreimage")
    }
    if !is_load_tx_preimage(b0) {
        return result;
    }
    if kind_of(&b1.value) != Some("check_preimage") || str_field(&b1.value, "preimage") != Some(b0.name.as_str()) {
        return result;
    }
    if kind_of(&b2.value) != Some("assert") || str_field(&b2.value, "value") != Some(b1.name.as_str()) {
        return result;
    }
    if !is_load_tx_preimage(b3) {
        return result;
    }
    let args4_ok = b4
        .value
        .get("args")
        .and_then(|a| a.as_array())
        .and_then(|a| a.first())
        .and_then(|a| a.as_str())
        == Some(b3.name.as_str());
    if kind_of(&b4.value) != Some("call") || str_field(&b4.value, "func") != Some("extractSigHashType") || !args4_ok {
        return result;
    }
    if kind_of(&b5.value) != Some("load_const") {
        return result;
    }
    if kind_of(&b6.value) != Some("bin_op")
        || str_field(&b6.value, "op") != Some("===")
        || str_field(&b6.value, "left") != Some(b4.name.as_str())
        || str_field(&b6.value, "right") != Some(b5.name.as_str())
    {
        return result;
    }
    if kind_of(&b7.value) != Some("assert") || str_field(&b7.value, "value") != Some(b6.name.as_str()) {
        return result;
    }
    result.insert(&b2.value as *const serde_json::Value as usize);
    result.insert(&b7.value as *const serde_json::Value as usize);
    result
}

/// Per-method witness bytes + mock preimage fields consumed by the
/// intent-intrinsic ANF lowerings (`extractPrevOutputScript`,
/// `requireOutputP2PKH`, `currentBlockHeight`).
///
/// The TS reference interpreter exposes equivalent state via
/// `TestContract.setPrevOutScript`, `TestContract.setSerialisedOutputs`,
/// `TestContract.setMockPreimage`, and `TestContract.setMockPreimageBytes`.
/// This struct is the Rust-tier port of that channel — populate it before
/// calling [`execute_with_witness`].
#[derive(Debug, Clone, Default)]
pub struct IntentWitnessContext {
    /// Mock preimage integer fields (`locktime`, `amount`, `version`,
    /// `sequence`). Consulted by `extractLocktime` / `extractAmount` /
    /// `extractVersion` / `extractSequence` intrinsic calls.
    pub mock_preimage: HashMap<String, i64>,
    /// Mock preimage byte fields (`outputHash`, `hashPrevouts`,
    /// `hashSequence`, `outpoint`). Consulted by `extractOutputHash` /
    /// `extractOutputs` / `extractHashPrevouts` / `extractHashSequence` /
    /// `extractOutpoint`.
    pub mock_preimage_bytes: HashMap<String, Vec<u8>>,
    /// Witness bytes for the auto-injected `_prevOutScript_<input_index>`
    /// param (the desugar of `extractPrevOutputScript(inputIndex, ...)`).
    pub prev_out_scripts: HashMap<usize, Vec<u8>>,
    /// Witness bytes for the auto-injected `_serialisedOutputs` param
    /// (the desugar of `requireOutputP2PKH(...)`).
    pub serialised_outputs: Option<Vec<u8>>,
}

impl IntentWitnessContext {
    /// Construct a context pre-populated with the same defaults the TS
    /// reference uses (`locktime=0, amount=10000, version=1,
    /// sequence=0xfffffffe`).
    pub fn new() -> Self {
        let mut mock_preimage: HashMap<String, i64> = HashMap::new();
        mock_preimage.insert("locktime".to_string(), 0);
        mock_preimage.insert("amount".to_string(), 10000);
        mock_preimage.insert("version".to_string(), 1);
        mock_preimage.insert("sequence".to_string(), 0xfffffffei64);
        Self {
            mock_preimage,
            mock_preimage_bytes: HashMap::new(),
            prev_out_scripts: HashMap::new(),
            serialised_outputs: None,
        }
    }

    /// Set the previous-output-script witness bytes for `input_index`.
    /// Mirrors `TestContract.setPrevOutScript(inputIndex, bytes)` in the
    /// TS reference.
    pub fn set_prev_out_script(&mut self, input_index: usize, bytes: &[u8]) {
        self.prev_out_scripts.insert(input_index, bytes.to_vec());
    }

    /// Set the serialised-outputs witness bytes. Mirrors
    /// `TestContract.setSerialisedOutputs(bytes)` in the TS reference.
    pub fn set_serialised_outputs(&mut self, bytes: &[u8]) {
        self.serialised_outputs = Some(bytes.to_vec());
    }

    /// Set one preimage integer field (`locktime`, `amount`, `version`,
    /// `sequence`).
    pub fn set_mock_preimage_field(&mut self, key: &str, value: i64) {
        self.mock_preimage.insert(key.to_string(), value);
    }

    /// Set one preimage byte field (`outputHash`, `hashPrevouts`,
    /// `hashSequence`, `outpoint`).
    pub fn set_mock_preimage_bytes_field(&mut self, key: &str, value: &[u8]) {
        self.mock_preimage_bytes.insert(key.to_string(), value.to_vec());
    }
}

/// Failure mode for [`execute_with_witness`].
///
/// Carries either an `assert(...)` failure (with method + binding name) or a
/// missing-witness diagnostic produced when the contract's ANF references a
/// `_prevOutScript_<i>` / `_serialisedOutputs` synthetic param the caller
/// did not supply via [`IntentWitnessContext::set_prev_out_script`] /
/// [`IntentWitnessContext::set_serialised_outputs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentInterpreterError {
    Assertion(AssertionFailureError),
    MissingWitness(String),
    /// Driver-level error (method not found, etc.) — surfaced as a string
    /// to match the existing `compute_new_state` error shape.
    Driver(String),
}

impl std::fmt::Display for IntentInterpreterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IntentInterpreterError::Assertion(a) => write!(f, "{}", a),
            IntentInterpreterError::MissingWitness(m) => write!(f, "{}", m),
            IntentInterpreterError::Driver(d) => write!(f, "{}", d),
        }
    }
}

impl std::error::Error for IntentInterpreterError {}

/// Required cryptographic context for [`execute_on_chain_authoritative`].
///
/// `sighash` is the 32-byte BIP-143 sighash digest the on-chain VM would
/// verify signatures against (and that the caller would have signed with
/// `LocalSigner::sign(...)` before broadcasting). The interpreter:
///
///  - verifies `checkSig(sig, pk)` by parsing `pk` as a SEC1 secp256k1 point
///    (compressed 33 bytes or uncompressed 65 bytes), parsing `sig` as DER
///    (with optional trailing sighash type byte stripped), and running ECDSA
///    verification via `k256::ecdsa::VerifyingKey::verify_prehash`. Any
///    mismatch returns `false`, which then trips the enclosing `assert(...)`
///    and yields an [`AssertionFailureError`].
///  - verifies `checkMultiSig(sigs, pks)` as `OP_CHECKMULTISIG` does: last
///    signature against last key first, the same encoding gates on every
///    examined pair, NULLFAIL on a failing check with a non-empty signature
///    (N-259, see `verify_multi_sig_real`).
///  - verifies `checkPreimage(preimage)` by computing
///    `SHA256(SHA256(preimage))` and comparing it to `sighash` byte-for-byte
///    — the on-chain `OP_PUSH_TX` semantic.
#[derive(Debug, Clone)]
pub struct OnChainCryptoContext {
    /// 32-byte BIP-143 sighash.
    pub sighash: [u8; 32],
    /// The artifact the ANF belongs to. Needed when the method calls
    /// `checkPreimage`, as every stateful method does: with the constructor args
    /// it gives the script the preimage must carry. `None` refuses such a call.
    pub artifact: Option<RunarArtifact>,
}

impl OnChainCryptoContext {
    /// Construct a context from a hex-encoded 32-byte sighash. Returns
    /// `Err` if the hex is malformed or does not decode to exactly 32
    /// bytes.
    pub fn from_hex(hex: &str) -> Result<Self, String> {
        let bytes = hex_to_bytes_strict(hex)
            .ok_or_else(|| format!("OnChainCryptoContext::from_hex: invalid hex string"))?;
        if bytes.len() != 32 {
            return Err(format!(
                "OnChainCryptoContext::from_hex: expected 32 bytes, got {}",
                bytes.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self { sighash: arr, artifact: None })
    }

    /// The context with the artifact set.
    pub fn with_artifact(mut self, artifact: RunarArtifact) -> Self {
        self.artifact = Some(artifact);
        self
    }
}

/// Compute the new state after executing a contract method.
///
/// Returns the updated state (merged with `current_state`).
///
/// `constructor_args` provides deploy-time values for readonly properties
/// that are not in `current_state` (which only contains mutable fields).
/// Without these, readonly fields used in method arithmetic evaluate to 0.
pub fn compute_new_state(
    anf: &ANFProgram,
    method_name: &str,
    current_state: &HashMap<String, SdkValue>,
    args: &HashMap<String, SdkValue>,
    constructor_args: &[SdkValue],
) -> Result<HashMap<String, SdkValue>, String> {
    compute_new_state_and_data_outputs(anf, method_name, current_state, args, constructor_args)
        .map(|(state, _, _, _)| state)
}

/// Compute the new state AND resolved data / raw outputs after executing a
/// contract method. See [`compute_new_state`] for state semantics; data
/// outputs come from `this.addDataOutput(...)` calls and raw outputs come
/// from `this.addRawOutput(...)` calls, both in declaration order.
///
/// The fourth tuple element is the ordered state-class output list (state
/// continuation + raw markers) in SOURCE order — see [`OrderedOutputEntry`]
/// (finding G1). The SDK call path uses it to emit `this.addRawOutput(...)`
/// outputs at the correct index so the built tx matches the covenant
/// `hashOutputs`. The strict/on-chain wrappers below drop it (they never build
/// a transaction).
pub fn compute_new_state_and_data_outputs(
    anf: &ANFProgram,
    method_name: &str,
    current_state: &HashMap<String, SdkValue>,
    args: &HashMap<String, SdkValue>,
    constructor_args: &[SdkValue],
) -> Result<(HashMap<String, SdkValue>, Vec<DataOutputEntry>, Vec<RawOutputEntry>, Vec<OrderedOutputEntry>), String> {
    compute_new_state_and_data_outputs_with_script_code(
        anf, method_name, current_state, args, constructor_args, None,
    )
}

/// R67: like [`compute_new_state_and_data_outputs`], but additionally
/// supplies the REAL off-chain `scriptCode` that `extractScriptCode(txPreimage)`
/// returns on-chain -- the contract's own codePart, CompactSize-prefixed
/// exactly as the BIP-143 preimage carries it. `contract.rs`'s `prepare_call`
/// computes it from `get_code_part_hex()` trimmed at the OP_CODESEPARATOR
/// offset and calls this function instead of the plain one above. A separate
/// (additive) function rather than a new parameter on the existing one, so
/// every other caller (tests, `compute_new_state`) keeps its exact arity.
///
/// Deliberately NOT threaded through `StrictCtx`/`witness`: that context is
/// gated on `strict.is_some()`, which ALSO turns on full assert enforcement
/// (see `run_method`'s "lenient mode skips asserts" invariant) -- `scriptCode`
/// must reach `extractScriptCode` in LENIENT mode without flipping that.
pub fn compute_new_state_and_data_outputs_with_script_code(
    anf: &ANFProgram,
    method_name: &str,
    current_state: &HashMap<String, SdkValue>,
    args: &HashMap<String, SdkValue>,
    constructor_args: &[SdkValue],
    script_code: Option<&str>,
) -> Result<(HashMap<String, SdkValue>, Vec<DataOutputEntry>, Vec<RawOutputEntry>, Vec<OrderedOutputEntry>), String> {
    // Lenient mode: any assert() in the body is skipped — the on-chain
    // script handles enforcement, and `run_method` cannot return an
    // AssertionFailureError when `strict = None`.
    let tx = TxFields { script_code: script_code.map(str::to_string), ..Default::default() };
    compute_new_state_and_data_outputs_with_tx_fields(anf, method_name, current_state, args, constructor_args, &tx)
}

/// D2: the fields of the transaction `prepare_call` builds, read by the
/// preimage extractors during lenient state derivation: the contract's own
/// scriptCode (R67, `extractScriptCode`), the tx's nVersion
/// (`extractVersion`) and nLockTime
/// (`extractLocktime`), input 0's nSequence (`extractSequence`) and outpoint,
/// txid little-endian || vout u32 LE, as hex (`extractOutpoint`). A `None`
/// field keeps the historical dummy.
#[derive(Debug, Clone, Default)]
pub struct TxFields {
    pub script_code: Option<String>,
    pub locktime: Option<i64>,
    pub sequence: Option<i64>,
    pub outpoint: Option<String>,
    pub version: Option<i64>,
}

/// Like [`compute_new_state_and_data_outputs_with_script_code`], with every
/// [`TxFields`] value the caller knows.
pub fn compute_new_state_and_data_outputs_with_tx_fields(
    anf: &ANFProgram,
    method_name: &str,
    current_state: &HashMap<String, SdkValue>,
    args: &HashMap<String, SdkValue>,
    constructor_args: &[SdkValue],
    tx: &TxFields,
) -> Result<(HashMap<String, SdkValue>, Vec<DataOutputEntry>, Vec<RawOutputEntry>, Vec<OrderedOutputEntry>), String> {
    match run_method(anf, method_name, current_state, args, constructor_args, None, Some(tx)) {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(s)) => Err(s),
        // Unreachable: lenient mode never produces strict assertion failures.
        Err(af) => Err(format!("unexpected strict assertion in lenient mode: {}", af)),
    }
}

/// Strict-mode counterpart of [`compute_new_state_and_data_outputs`]: walks
/// the same ANF body but returns
/// `Err(AssertionFailureError)` on the first `assert(predicate)` whose
/// predicate is falsy. Crypto built-ins (`checkSig`, `checkMultiSig`,
/// `checkPreimage`) still mock-return `true`; only explicit `assert(...)`
/// predicates are enforced.
///
/// Non-assertion interpreter errors (e.g. `methodName` not present in the
/// ANF IR) panic in strict mode to keep the public signature the spec
/// requires (`Result<_, AssertionFailureError>`); driver-level validation
/// is expected to make those impossible. Real driver errors (missing IR,
/// malformed input) are surfaced by the conformance driver before this
/// function is ever called.
pub fn execute_strict(
    anf: &ANFProgram,
    method_name: &str,
    current_state: &HashMap<String, SdkValue>,
    args: &HashMap<String, SdkValue>,
    constructor_args: &[SdkValue],
) -> Result<(HashMap<String, SdkValue>, Vec<DataOutputEntry>, Vec<RawOutputEntry>), AssertionFailureError> {
    let strict = StrictCtx {
        method_name: method_name.to_string(),
        real_crypto: None,
        witness: None,
        mocked_prologue_asserts: std::collections::HashSet::new(),
        preimage: None,
        preimage_checked: Default::default(),
        signed: Default::default(),
    };
    match run_method(
        anf,
        method_name,
        current_state,
        args,
        constructor_args,
        Some(&strict),
        None,
    ) {
        Ok(Ok((state, data_outputs, raw_outputs, _ordered))) => Ok((state, data_outputs, raw_outputs)),
        Ok(Err(s)) => panic!("execute_strict: interpreter error: {}", s),
        Err(af) => Err(af),
    }
}

/// Like [`execute_strict`] but also performs real cryptographic verification
/// of `checkSig`, `checkMultiSig`, and `checkPreimage` against the supplied
/// `sighash`. Returns `Err(AssertionFailureError)` when any `assert(...)`
/// (including the implicit one wrapping a failed crypto built-in) fires.
///
/// F-0227: pass the BIP-143 preimage as `args["txPreimage"]`, a hex
/// `SdkValue::Bytes`. Every `extract*` builtin reads it. The state in its
/// scriptCode must be `current_state`, and the code in it must be that of
/// `ctx.artifact` with `constructor_args`, from after the OP_CODESEPARATOR the
/// method checks the preimage at; anything else is refused, with the reason in the error's `binding_name`. So is a method that creates a
/// continuation: its output scripts cannot be rebuilt here, so the preimage's
/// hashOutputs cannot be checked.
///
/// The `ctx` parameter is mandatory and carries the sighash, so it is
/// impossible to call this entry point accidentally without supplying the
/// cryptographic inputs the verification needs.
///
/// Mirrors the TypeScript reference's `executeOnChainAuthoritative` and the
/// equivalent Java SDK `executeOnChainAuthoritative` / Zig SDK
/// `executeOnChainAuthoritative` entry points.
pub fn execute_on_chain_authoritative(
    anf: &ANFProgram,
    method_name: &str,
    current_state: &HashMap<String, SdkValue>,
    args: &HashMap<String, SdkValue>,
    constructor_args: &[SdkValue],
    ctx: &OnChainCryptoContext,
) -> Result<(HashMap<String, SdkValue>, Vec<DataOutputEntry>, Vec<RawOutputEntry>), AssertionFailureError> {
    let strict = StrictCtx {
        method_name: method_name.to_string(),
        real_crypto: Some(ctx.clone()),
        witness: None,
        mocked_prologue_asserts: std::collections::HashSet::new(),
        preimage: None,
        preimage_checked: Default::default(),
        signed: Default::default(),
    };
    match run_method(
        anf,
        method_name,
        current_state,
        args,
        constructor_args,
        Some(&strict),
        None,
    ) {
        Ok(Ok((state, data_outputs, raw_outputs, _ordered))) => Ok((state, data_outputs, raw_outputs)),
        Ok(Err(s)) => panic!("execute_on_chain_authoritative: interpreter error: {}", s),
        Err(af) => Err(af),
    }
}

/// Execute a contract method in strict mode with intent-intrinsic witness
/// support — the Rust-tier port of the TS reference's AST-interpreter
/// path for `extractPrevOutputScript` / `requireOutputP2PKH` /
/// `currentBlockHeight` (see
/// `packages/runar-testing/src/__tests__/intent-intrinsics-interpreter.test.ts`
/// for the canonical fixtures this entry point mirrors).
///
/// Concretely, before walking the ANF body:
///   - `witness.prev_out_scripts[i]` is injected into `args` under the
///     synthetic param name `_prevOutScript_<i>` (as a `Bytes` hex value).
///   - `witness.serialised_outputs` is injected as `_serialisedOutputs`.
///   - `extractLocktime`, `extractAmount`, `extractVersion`,
///     `extractSequence`, `extractOutputHash`, `extractOutputs`,
///     `extractHashPrevouts`, `extractHashSequence`, and `extractOutpoint`
///     consult [`IntentWitnessContext`] instead of returning the bare
///     zero-byte defaults.
///
/// Returns `Err(IntentInterpreterError::MissingWitness)` if the contract
/// ANF references a witness param the caller did not supply,
/// `Err(IntentInterpreterError::Assertion)` if any `assert(predicate)`
/// fires (e.g. `hash256(_prevOutScript_0) !== expectedHash`), and
/// `Err(IntentInterpreterError::Driver)` for genuine interpreter errors
/// (method not found, etc.).
pub fn execute_with_witness(
    anf: &ANFProgram,
    method_name: &str,
    current_state: &HashMap<String, SdkValue>,
    args: &HashMap<String, SdkValue>,
    constructor_args: &[SdkValue],
    witness: &IntentWitnessContext,
) -> Result<(HashMap<String, SdkValue>, Vec<DataOutputEntry>, Vec<RawOutputEntry>), IntentInterpreterError> {
    // Find the method first so we can scan its params for synthetic
    // witness names. Method-not-found surfaces as Driver(_).
    let method = anf
        .methods
        .iter()
        .find(|m| m.name == method_name && m.is_public)
        .ok_or_else(|| {
            IntentInterpreterError::Driver(format!(
                "execute_with_witness: method '{}' not found in ANF IR",
                method_name
            ))
        })?;

    // Merge witness bytes into args under the synthetic param names. If a
    // synthetic param is declared on the method but missing from the
    // witness context, surface MissingWitness with the same diagnostic
    // shape the TS reference produces.
    let mut merged_args = args.clone();
    for p in &method.params {
        if let Some(rest) = p.name.strip_prefix("_prevOutScript_") {
            if let Ok(idx) = rest.parse::<usize>() {
                match witness.prev_out_scripts.get(&idx) {
                    Some(bytes) => {
                        merged_args.insert(
                            p.name.clone(),
                            SdkValue::Bytes(bytes_to_hex(bytes)),
                        );
                    }
                    None => {
                        return Err(IntentInterpreterError::MissingWitness(format!(
                            "extractPrevOutputScript({}) requires witness bytes. \
                             Call IntentWitnessContext::set_prev_out_script({}, bytes) \
                             before invoking method '{}'.",
                            idx, idx, method_name
                        )));
                    }
                }
            }
        } else if p.name == "_serialisedOutputs" {
            match &witness.serialised_outputs {
                Some(bytes) => {
                    merged_args.insert(
                        p.name.clone(),
                        SdkValue::Bytes(bytes_to_hex(bytes)),
                    );
                }
                None => {
                    return Err(IntentInterpreterError::MissingWitness(format!(
                        "requireOutputP2PKH requires serialised-outputs witness bytes. \
                         Call IntentWitnessContext::set_serialised_outputs(bytes) \
                         before invoking method '{}'.",
                        method_name
                    )));
                }
            }
        }
    }

    // Strip the auto-injected stateful-continuation assert at the END of
    // the method body. The TS AST interpreter never sees this assertion
    // (it lives in ANF lowering, not in the AST), so porting the
    // intent-intrinsic tests requires us to skip it here as well —
    // otherwise the `hash256(cat(stateOutput, changeOutput)) ===
    // preimage.outputHash` check fires a spurious assertion failure (we
    // have no realistic continuation hash in simulation).
    //
    // Marker-based recognition: the lowering pass
    // (`compilers/rust/src/frontend/anf_lower.rs`) sets
    // `isAutoInjectedStateCheck=true` on the compiler-emitted assert and
    // only on that assert. Developer-written covenant asserts with the
    // identical IR shape (`assert(hash256(...) === extractOutputHash(...))`)
    // carry the absent/false marker and are preserved. Strip the
    // dependent bin_op + hash chain isn't necessary — those bindings
    // become dead code and are evaluated harmlessly.
    let mut anf_clone = anf.clone();
    if let Some(m) = anf_clone
        .methods
        .iter_mut()
        .find(|mm| mm.name == method_name && mm.is_public)
    {
        if let Some(last) = m.body.last() {
            let kind_is_assert =
                last.value.get("kind").and_then(|k| k.as_str()) == Some("assert");
            let marker_set = last
                .value
                .get("isAutoInjectedStateCheck")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if kind_is_assert && marker_set {
                m.body.pop();
            }
        }
    }

    let strict = StrictCtx {
        method_name: method_name.to_string(),
        real_crypto: None,
        witness: Some(witness.clone()),
        mocked_prologue_asserts: std::collections::HashSet::new(),
        preimage: None,
        preimage_checked: Default::default(),
        signed: Default::default(),
    };
    match run_method(
        &anf_clone,
        method_name,
        current_state,
        &merged_args,
        constructor_args,
        Some(&strict),
        None,
    ) {
        Ok(Ok((state, data_outputs, raw_outputs, _ordered))) => Ok((state, data_outputs, raw_outputs)),
        Ok(Err(s)) => Err(IntentInterpreterError::Driver(s)),
        Err(af) => Err(IntentInterpreterError::Assertion(af)),
    }
}

/// Shared entry-point for both lenient and strict modes.
///
/// Outer `Result`: strict-mode assertion failure (`Err`) vs successful
/// strict / any lenient walk (`Ok`).
/// Inner `Result`: real interpreter errors (e.g. method not found).
fn run_method(
    anf: &ANFProgram,
    method_name: &str,
    current_state: &HashMap<String, SdkValue>,
    args: &HashMap<String, SdkValue>,
    constructor_args: &[SdkValue],
    strict: Option<&StrictCtx>,
    // R67: the real off-chain scriptCode for `extractScriptCode`, independent
    // of `strict`/`witness` (see `compute_new_state_and_data_outputs_with_script_code`'s
    // doc comment for why it can't be threaded through `StrictCtx`).
    script_code: Option<&TxFields>,
) -> Result<
    Result<(HashMap<String, SdkValue>, Vec<DataOutputEntry>, Vec<RawOutputEntry>, Vec<OrderedOutputEntry>), String>,
    AssertionFailureError,
> {
    // Find the public method
    let method = match anf
        .methods
        .iter()
        .find(|m| m.name == method_name && m.is_public)
    {
        Some(m) => m,
        None => {
            return Ok(Err(format!(
                "compute_new_state: method '{}' not found in ANF IR",
                method_name
            )));
        }
    };

    // F-0161 (N1): no stale non-numeric-read flag from an earlier call.
    NON_NUMERIC_READ.with(|f| f.set(false));

    let mut env: HashMap<String, Val> = HashMap::new();

    // Load properties: mutable fields from current_state, non-initialized fields
    // from constructor_args (matched by constructor param index, which excludes
    // initialized properties).
    let ctor_idx: std::collections::HashMap<String, usize> = {
        let mut map = std::collections::HashMap::new();
        let mut ci = 0usize;
        for p in &anf.properties {
            if p.initial_value.is_none() {
                map.insert(p.name.clone(), ci);
                ci += 1;
            }
        }
        map
    };
    for prop in &anf.properties {
        // A readonly property is part of the script, so on chain the state cannot
        // set it: its initial value or constructor arg wins.
        let fixed = strict.is_some_and(|c| c.real_crypto.is_some())
            && prop.readonly
            && (prop.initial_value.is_some() || ctor_idx.get(&prop.name).is_some_and(|i| *i < constructor_args.len()));
        if let Some(sv) = current_state.get(&prop.name).filter(|_| !fixed) {
            env.insert(prop.name.clone(), Val::from_sdk(sv));
        } else if let Some(ref init) = prop.initial_value {
            env.insert(prop.name.clone(), json_to_val(init));
        } else if let Some(&idx) = ctor_idx.get(&prop.name) {
            if idx < constructor_args.len() {
                env.insert(prop.name.clone(), Val::from_sdk(&constructor_args[idx]));
            }
        }
    }

    // Load method params (skip implicit ones)
    let implicit: &[&str] = &["_changePKH", "_changeAmount", "_newAmount", "txPreimage"];
    for param in &method.params {
        // F-024 (R14): a caller that knows the continuation's satoshis binds
        // `_newAmount` (what `continuationAmount()` reads), and one that knows
        // the spent UTXO's satoshis passes them as an INTEGER `txPreimage`
        // (a real preimage is bytes), which `extractAmount` then returns.
        let caller_bound = match param.name.as_str() {
            "_newAmount" => args.contains_key("_newAmount"),
            "txPreimage" => match args.get("txPreimage") {
                Some(SdkValue::Int(_)) => true,
                // F-0227: on-chain mode takes the real preimage, as hex.
                Some(SdkValue::Bytes(_)) => strict.is_some_and(|c| c.real_crypto.is_some()),
                _ => false,
            },
            _ => false,
        };
        if implicit.contains(&param.name.as_str()) && !caller_bound {
            continue;
        }
        // N-360: a property-named public param the method reassigns is bound
        // in the ANF under its `<name>@local` slot; the caller's args (and the
        // ABI) use the source name.
        let bound = args
            .get(&param.name)
            .or_else(|| param.name.strip_suffix("@local").and_then(|source| args.get(source)));
        if let Some(sv) = bound {
            env.insert(param_slot(anf, &param.name), Val::from_sdk(sv));
        }
    }

    // Track state mutations, data outputs, and raw outputs.
    // `raw_outputs` holds entries from `add_raw_output` ANF kinds, which the
    // simulator does NOT introspect (the script is caller-supplied). They
    // are surfaced in the result envelope so an off-chain transaction
    // builder can splice them in at the correct index.
    let mut state_delta: HashMap<String, Val> = HashMap::new();
    let mut data_outputs: Vec<DataOutputEntry> = Vec::new();
    let mut raw_outputs: Vec<RawOutputEntry> = Vec::new();
    // State-class outputs (state continuation + raw) in SOURCE order (finding
    // G1). Threaded alongside `raw_outputs` so an off-chain tx builder can emit
    // them at the covenant-required index.
    let mut ordered_outputs: Vec<OrderedOutputEntry> = Vec::new();

    // Per-binding raw stack bytes for byte-array-op results (& | ^ << >> ~).
    // Keyed by binding name; lets a chained op read the real (possibly
    // non-minimal) length of a prior op's result instead of re-minimizing its
    // numeric value. `env` stays pure (decoded `Val`s) so state serialization
    // is unaffected. Mirrors the TS SDK interpreter's `scriptBytes` map.
    let mut script_bytes: HashMap<String, Vec<u8>> = HashMap::new();

    // F-164 (round 2): compute the mocked-prologue-assert identity set once
    // per method, for plain strict mode only (on-chain mode keeps enforcing
    // both prologue asserts for real, unchanged). Each `StrictCtx` is
    // freshly constructed per top-level call (execute_strict et al.), so
    // cloning + overwriting the field here is safe.
    let mut strict_with_prologue: Option<StrictCtx> = strict.cloned();
    if let Some(c) = strict_with_prologue.as_mut() {
        if c.real_crypto.is_none() {
            c.mocked_prologue_asserts = detect_auto_injected_prologue_asserts(&method.body);
        } else {
            c.preimage = bind_preimage(c, method, anf, &env, constructor_args, &mut script_bytes)?;
        }
    }
    let effective_strict: Option<&StrictCtx> = strict_with_prologue.as_ref();

    // Walk bindings — strict-mode assert failures bubble up through `?`.
    eval_bindings(
        &method.body,
        &mut env,
        &mut state_delta,
        &mut data_outputs,
        &mut raw_outputs,
        &mut ordered_outputs,
        anf,
        effective_strict,
        &mut script_bytes,
        script_code,
    )?;

    // Merge delta into current_state
    let mut result = current_state.clone();
    for (k, v) in state_delta {
        result.insert(k, v.to_sdk());
    }
    Ok(Ok((result, data_outputs, raw_outputs, ordered_outputs)))
}

// ---------------------------------------------------------------------------
// Binding evaluation
// ---------------------------------------------------------------------------

fn eval_bindings(
    bindings: &[ANFBinding],
    env: &mut HashMap<String, Val>,
    state_delta: &mut HashMap<String, Val>,
    data_outputs: &mut Vec<DataOutputEntry>,
    raw_outputs: &mut Vec<RawOutputEntry>,
    ordered_outputs: &mut Vec<OrderedOutputEntry>,
    anf: &ANFProgram,
    strict: Option<&StrictCtx>,
    script_bytes: &mut HashMap<String, Vec<u8>>,
    script_code: Option<&TxFields>,
) -> Result<(), AssertionFailureError> {
    for binding in bindings.iter() {
        let val = eval_value(
            &binding.value,
            env,
            state_delta,
            data_outputs,
            raw_outputs,
            ordered_outputs,
            anf,
            strict,
            &binding.name,
            script_bytes,
            script_code,
        )?;
        // F-0161 (N1): this binding read a non-numeric ByteString as a number.
        if NON_NUMERIC_READ.with(|f| f.replace(false)) {
            return Err(AssertionFailureError {
                method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                binding_name: format!(
                    "{} (ANF interpreter: a ByteString that is not a number was read as one; it is not a number \
                     and cannot be read as one)",
                    binding.name
                ),
            });
        }
        // A ByteString that an operation makes is not the argument whose name it takes.
        if matches!(val, Val::Bytes(_)) && matches!(binding.value["kind"].as_str(), Some("call" | "bin_op" | "unary_op")) {
            script_bytes.remove(&binding.name);
        }
        env.insert(binding.name.clone(), val);
    }
    Ok(())
}

/// The `env` / `script_bytes` key of parameter `name`. A property and a parameter
/// of one name are two values on chain, so the parameter gets a key of its own:
/// `load_param` and `load_prop` must not read each other's value.
fn param_slot(anf: &ANFProgram, name: &str) -> String {
    if anf.properties.iter().any(|p| p.name == name) {
        format!("{name}@param")
    } else {
        name.to_string()
    }
}

fn eval_value(
    value: &serde_json::Value,
    env: &mut HashMap<String, Val>,
    state_delta: &mut HashMap<String, Val>,
    data_outputs: &mut Vec<DataOutputEntry>,
    raw_outputs: &mut Vec<RawOutputEntry>,
    ordered_outputs: &mut Vec<OrderedOutputEntry>,
    anf: &ANFProgram,
    strict: Option<&StrictCtx>,
    binding_name: &str,
    script_bytes: &mut HashMap<String, Vec<u8>>,
    script_code: Option<&TxFields>,
) -> Result<Val, AssertionFailureError> {
    // F-0161 (TS F-145): a binding with no kind is not modelled either; it
    // used to evaluate to `Undefined` and reach state as 0.
    let kind = match value.get("kind").and_then(|k| k.as_str()) {
        Some(k) => k,
        None => return Err(not_modelled(strict, binding_name, "the ANF binding kind ''".to_string())),
    };

    let result = match kind {
        "load_param" => {
            let name = param_slot(anf, &str_field(value, "name"));
            // F-0202: a private helper's parameter slot holds the caller's
            // stack item, so its raw bytes (seeded under the param name by the
            // `method_call` arm) follow the load. A public method's params have
            // no entry: this clears.
            alias_script_bytes(script_bytes, &name, binding_name);
            env.get(&name).cloned().unwrap_or(Val::Undefined)
        }

        "load_prop" => {
            let name = str_field(value, "name");
            // F-0488: the property slot keeps the exact bytes `update_prop`
            // left there.
            alias_script_bytes(script_bytes, &name, binding_name);
            env.get(&name).cloned().unwrap_or(Val::Undefined)
        }

        "load_const" => {
            let raw = &value["value"];
            if let Some(s) = raw.as_str() {
                // Handle @ref: aliases
                if let Some(target) = s.strip_prefix("@ref:") {
                    // This binding IS the target's stack slot, so it inherits
                    // the target's real (possibly non-minimal) bytes — and
                    // drops any stale entry when the target has none.
                    alias_script_bytes(script_bytes, target, binding_name);
                    return Ok(env.get(target).cloned().unwrap_or(Val::Undefined));
                }
            }
            json_to_val(raw)
        }

        "bin_op" => {
            let op = str_field(value, "op");
            let left_name = str_field(value, "left");
            let right_name = str_field(value, "right");
            let result_type = value.get("resultType").and_then(|v| v.as_str()).unwrap_or("");
            let left = env.get(&left_name).cloned().unwrap_or(Val::Undefined);
            let right = env.get(&right_name).cloned().unwrap_or(Val::Undefined);
            if left.is_wide() || right.is_wide() {
                return Err(wide_refusal(strict, binding_name));
            }
            // F-0161 (TS F-145): an operator `eval_bin_op` does not model is
            // refused, naming it, instead of evaluating to `Int(0)`.
            if let Some(what) = bin_op_not_modelled(&op, &left, &right, result_type) {
                return Err(not_modelled(strict, binding_name, what));
            }

            // Numeric byte-array ops (& | ^ << >>) thread the operands' real
            // stack bytes so chained expressions match the deployed script: a
            // shift/bitwise result can be non-minimal (e.g. `2 << 8` -> [0x00]),
            // and the next length-sensitive op must see that real length.
            // ByteString ops (result_type "bytes" / Bytes operands) fall through
            // to eval_bin_op, which keeps the minimal-operand path for the rest.
            let is_numeric_byte_op = matches!(op.as_str(), "&" | "|" | "^" | "<<" | ">>")
                && result_type != "bytes"
                && !left.is_bytes()
                && !right.is_bytes();
            if is_numeric_byte_op {
                let ab = script_bytes
                    .get(&left_name)
                    .cloned()
                    .unwrap_or_else(|| encode_script_num(left.to_i64()));
                let rb = if op == "<<" || op == ">>" {
                    // Shift count is read as a number on-chain — only `ab`'s
                    // length matters. But being read AS A NUMBER means the count
                    // itself must be minimally encoded, or the shift aborts.
                    if assert_minimal_numeric_operand(script_bytes, &right_name, &right).is_err() {
                        return Err(AssertionFailureError {
                            method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                            binding_name: binding_name.to_string(),
                        });
                    }
                    script_num_shift_bytes(&op, &ab, right.to_i64())
                } else {
                    let bb = script_bytes
                        .get(&right_name)
                        .cloned()
                        .unwrap_or_else(|| encode_script_num(right.to_i64()));
                    script_num_bitwise_bytes(&op, &ab, &bb)
                };
                match rb {
                    Ok(bytes) => {
                        let decoded = decode_script_num(&bytes);
                        script_bytes.insert(binding_name.to_string(), bytes);
                        Val::Int(decoded)
                    }
                    // A byte-array op that aborts on-chain (length mismatch or
                    // negative shift) fails the spend; surface it through the
                    // interpreter's rejection channel just like a false assert.
                    Err(_) => {
                        return Err(AssertionFailureError {
                            method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                            binding_name: binding_name.to_string(),
                        });
                    }
                }
            } else {
                // Numeric consumers decode BOTH operands with fRequireMinimal,
                // so a threaded non-minimal intermediate (e.g. the 1-byte
                // [0x00] that `1 >> 1` leaves) aborts the script rather than
                // silently re-minimising to 0. Byte-typed ops are exempt: they
                // never carry threaded bytes and OP_CAT/OP_EQUAL impose no
                // numeric decode.
                let is_bytes_path =
                    result_type == "bytes" || (left.is_bytes() && right.is_bytes());
                if is_numeric_consumer_op(&op) && !is_bytes_path {
                    let non_minimal =
                        assert_minimal_numeric_operand(script_bytes, &left_name, &left).is_err()
                            || assert_minimal_numeric_operand(script_bytes, &right_name, &right)
                                .is_err();
                    if non_minimal {
                        return Err(AssertionFailureError {
                            method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                            binding_name: binding_name.to_string(),
                        });
                    }
                }
                // A byte-array bitwise/shift op that aborts on-chain (length
                // mismatch or negative shift) fails the spend; surface it through
                // the interpreter's rejection channel just like a false assert.
                eval_bin_op(&op, &left, &right, result_type).map_err(|_| AssertionFailureError {
                    method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                    binding_name: binding_name.to_string(),
                })?
            }
        }

        "unary_op" => {
            let op = str_field(value, "op");
            let operand_name = str_field(value, "operand");
            // F-0161 (B2): every compiler emits `result_type`; `resultType` is
            // kept only as a fallback.
            let result_type = value
                .get("result_type")
                .or_else(|| value.get("resultType"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let operand = env.get(&operand_name).cloned().unwrap_or(Val::Undefined);
            if operand.is_wide() {
                return Err(wide_refusal(strict, binding_name));
            }
            // F-0161 (TS F-145): an operator `eval_unary_op` does not model is
            // refused, naming it, instead of passing the operand through.
            if let Some(what) = unary_op_not_modelled(&op, result_type, operand.is_bytes()) {
                return Err(not_modelled(strict, binding_name, what));
            }
            // OP_INVERT threads the operand's real stack bytes so `~(2<<8)`
            // inverts the non-minimal [0x00] the shift left (-> -127), not the
            // minimal empty encoding of 0 (-> 0). Mirrors the bin_op threading.
            if op == "~" && result_type != "bytes" && !operand.is_bytes() {
                let ab = script_bytes
                    .get(&operand_name)
                    .cloned()
                    .unwrap_or_else(|| encode_script_num(operand.to_i64()));
                let rb = script_num_invert_bytes(&ab);
                let decoded = decode_script_num(&rb);
                script_bytes.insert(binding_name.to_string(), rb);
                Val::Int(decoded)
            } else {
                // Every other unary op reads its operand as a script NUMBER
                // (`-` -> OP_NEGATE) or coerces it to a boolean (`!` ->
                // OP_NOT), both fRequireMinimal decodes. `~` never reaches
                // here on the numeric path — it is a byte op and must keep
                // accepting non-minimal bytes.
                if assert_minimal_numeric_operand(script_bytes, &operand_name, &operand).is_err() {
                    return Err(AssertionFailureError {
                        method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                        binding_name: binding_name.to_string(),
                    });
                }
                // N-281: `-i64::MIN` has no i64 representation; `eval_unary_op`'s
                // native `-v` would panic (debug) or wrap (release) instead of
                // returning the on-chain value. Same rejection channel as the
                // N-163 `*` / math-builtin overflow refusals above.
                if op == "-" && operand.to_i64() == i64::MIN {
                    return Err(AssertionFailureError {
                        method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                        binding_name: binding_name.to_string(),
                    });
                }
                eval_unary_op(&op, &operand, result_type)
            }
        }

        "call" => {
            let func = str_field(value, "func");
            let arg_names = str_array_field(value, "args");
            let args: Vec<Val> = arg_names.iter()
                .map(|n| env.get(n).cloned().unwrap_or(Val::Undefined))
                .collect();
            // N-163: `verifyRabinSig` is the one builtin that legitimately
            // takes values outside i64 (Rabin keys / signatures), and it does
            // no integer math here. Every other builtin would compute with a
            // `Wide` argument as 0.
            // D11: `sha256Finalize` takes its msgBitLen as an integer in
            // [0, 2^64), so a value in [2^63, 2^64) arrives `Wide`; it does
            // its own range check below instead of the blanket refusal.
            if func != "verifyRabinSig" && func != "sha256Finalize" && args.iter().any(Val::is_wide) {
                return Err(wide_refusal(strict, binding_name));
            }
            // X-0044: `verifyRabinSig` reads each operand's STACK BYTES (the
            // script appends 0x00 and applies OP_BIN2NUM, F-144), so it takes
            // the threaded bytes and skips the minimal-operand gate below:
            // OP_CAT does not require a minimal encoding.
            if func == "verifyRabinSig" {
                return verify_rabin_sig_val(&arg_names, &args, script_bytes).map_err(|msg| AssertionFailureError {
                    method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                    binding_name: format!("{} ({})", binding_name, msg),
                });
            }
            // F-0712: verifyWOTS as the compiled script computes it. Its
            // operands are ByteStrings, so the minimal-operand gate below does
            // not apply. A script abort takes the same channel as Rabin's.
            if func == "verifyWOTS" {
                return verify_wots_val(&args).map_err(|msg| AssertionFailureError {
                    method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                    binding_name: format!("{} ({})", binding_name, msg),
                });
            }
            // The single funnel every numeric builtin (`abs`, `min`, `max`,
            // `within`, `safediv`, `clamp`, `sign`, `bool`, ...) reads its
            // operands through. A bigint argument is exactly what those builtins
            // decode with fRequireMinimal on chain. The only ByteString with an
            // entry here is the bound preimage, which the gate skips, so gating
            // every argument costs nothing and cannot miss a builtin.
            // `pack` is exempt (#320): it opens with OP_BIN2NUM, which normalises.
            for (name, arg) in arg_names.iter().zip(args.iter()).filter(|_| func != "pack") {
                if assert_minimal_numeric_operand(script_bytes, name, arg).is_err() {
                    return Err(AssertionFailureError {
                        method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                        binding_name: binding_name.to_string(),
                    });
                }
            }
            // D11: the compiled script's partial-SHA-256 finalize. It used to
            // fall through to the `Undefined` default (a state field derived
            // from it read as 0). What the script refuses (F-114 state size,
            // F-142 remaining length, GK-BUG-013 msgBitLen domain) is refused
            // through the abort channel, the shared diagnostic in the binding
            // name as N-163's refusal carries its reason.
            if func == "sha256Finalize" {
                return sha256_finalize_val(&args).map_err(|msg| AssertionFailureError {
                    method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                    binding_name: format!("{} ({})", binding_name, msg),
                });
            }
            // D16: one SHA-256 block compression. It used to fall through to
            // the `Undefined` default. What the script refuses (F-114: a state
            // that is not 32 bytes or a block that is not 64) takes the same
            // abort channel as sha256Finalize.
            if func == "sha256Compress" {
                return sha256_compress_val(&args).map_err(|msg| AssertionFailureError {
                    method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                    binding_name: format!("{} ({})", binding_name, msg),
                });
            }
            // Strict mode: a `call(assert, x)` lowering path enforces the
            // predicate the same way the dedicated `assert` ANF node does.
            if let Some(ctx) = strict {
                if func == "assert" {
                    let predicate = args.first().cloned().unwrap_or(Val::Undefined);
                    if !predicate.is_truthy() {
                        return Err(AssertionFailureError {
                            method_name: ctx.method_name.clone(),
                            binding_name: binding_name.to_string(),
                        });
                    }
                    return Ok(Val::Undefined);
                }
            }
            // A math builtin whose compiled script ABORTS on these operands
            // (zero divisor, the pow exponent guard, sqrt of a negative) fails
            // the spend; surface it through the rejection channel instead of
            // letting `eval_call` invent a value (F-134).
            if math_builtin_aborts(&func, &args)
                || split_builtin_aborts(&func, &args)
                || byte_builtin_aborts(&func, &args)
            {
                return Err(AssertionFailureError {
                    method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                    binding_name: binding_name.to_string(),
                });
            }
            // N-163: not an on-chain abort — the script computes the value,
            // but it lies outside the i64 this interpreter represents. Refuse
            // through the same channel rather than return a wrapped value.
            if math_builtin_overflows_i64(&func, &args) {
                return Err(AssertionFailureError {
                    method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                    binding_name: binding_name.to_string(),
                });
            }
            // F-0227: on-chain mode reads every field from the preimage, never
            // a mock.
            if strict.is_some_and(|c| c.real_crypto.is_some()) {
                if let Some(field) = preimage_field_spec(&func) {
                    let bytes = split_preimage(&func, args.first()).map_err(|r| on_chain_refusal(strict, binding_name, r))?;
                    let hex = bytes_to_hex(&bytes);
                    return Ok(match field.2 {
                        'u' => Val::Int(bin2num_i64(&(hex + "00"))),
                        's' => Val::Int(bin2num_i64(&hex)),
                        _ => Val::Bytes(hex),
                    });
                }
            }
            // F-0161 (TS A-3 / F-145): FAIL CLOSED on a builtin `eval_call`
            // does not model. It used to evaluate to `Undefined`, so a state
            // field or data output derived from it (EC, NIST P-256/P-384,
            // SLH-DSA, WOTS, Rabin, BLAKE3, ...) was silently 0.
            if !builtin_is_modelled(&func) {
                return Err(not_modelled(
                    strict,
                    binding_name,
                    format!(
                        "the builtin '{}'. Its result cannot be computed off-chain, so any state \
                         field or data output derived from it would be silently wrong",
                        func
                    ),
                ));
            }
            let real_crypto = strict.and_then(|c| c.real_crypto.as_ref());
            if let Some(rc) = real_crypto.filter(|_| func == "checkPreimage") {
                let bound = arg_names.first().is_some_and(|n| script_bytes.contains_key(n));
                return strict
                    .map_or(Ok(false), |ctx| check_bound_preimage(args.first(), bound, rc, ctx, &serde_json::Value::Null))
                    .map(Val::Bool)
                    .map_err(|r| on_chain_refusal(strict, binding_name, r));
            }
            if let Some(ctx) = strict.filter(|_| real_crypto.is_some() && matches!(func.as_str(), "checkSig" | "checkMultiSig")) {
                check_signature_digest(args.first(), ctx).map_err(|r| on_chain_refusal(strict, binding_name, r))?;
            }
            // N-197: OP_CHECKSIG ABORTS on a malformed signature or public-key
            // encoding; it does not push false. Answering false let
            // `checkSig(a, A) || checkSig(b, B)` take the other arm and accept a
            // spend the chain aborts on. Surfaced through the same rejection
            // channel as the OP_SPLIT / math aborts above.
            if real_crypto.is_some() && func == "checkSig" {
                let sig = args.first().cloned().unwrap_or(Val::Undefined);
                let pk = args.get(1).cloned().unwrap_or(Val::Undefined);
                if check_sig_encoding_error(&sig, &pk).is_some() {
                    return Err(AssertionFailureError {
                        method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                        binding_name: binding_name.to_string(),
                    });
                }
            }
            let witness = strict.and_then(|c| c.witness.as_ref());
            // N-259: on-chain checkMultiSig runs OP_CHECKMULTISIG as Spend does
            // (`verify_multi_sig_real`); an abort (malformed encoding of an
            // examined pair, NULLFAIL, N > M) takes the same rejection channel
            // as the N-197 gate above.
            let result = match real_crypto.filter(|_| func == "checkMultiSig") {
                Some(rc) => {
                    let sigs = args.first().cloned().unwrap_or(Val::Undefined);
                    let pks = args.get(1).cloned().unwrap_or(Val::Undefined);
                    match verify_multi_sig_real(&sigs, &pks, &rc.sighash) {
                        Some(ok) => Val::Bool(ok),
                        None => {
                            return Err(AssertionFailureError {
                                method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                                binding_name: binding_name.to_string(),
                            });
                        }
                    }
                }
                None => eval_call(&func, &args, real_crypto, witness, script_code),
            };
            // N-198: NULLFAIL (BIP146). On a node, a NON-EMPTY signature that
            // does not verify aborts the script; only an empty one pushes
            // false. So the arm of `checkSig(a, A) || checkSig(b, B)` that must
            // fail takes an empty signature (EMPTY_SIG, issue #106). `Spend`
            // has no NULLFAIL. Same rejection channel as the N-197 gate above.
            if real_crypto.is_some() && func == "checkSig" && matches!(result, Val::Bool(false)) {
                let sig = args.first().cloned().unwrap_or(Val::Undefined);
                if val_to_bytes(&sig).is_some_and(|b| !b.is_empty()) {
                    return Err(AssertionFailureError {
                        method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                        binding_name: binding_name.to_string(),
                    });
                }
            }
            result
        }

        "method_call" => {
            let method_name = str_field(value, "method");
            let arg_names = str_array_field(value, "args");
            let call_args: Vec<Val> = arg_names.iter()
                .map(|n| env.get(n).cloned().unwrap_or(Val::Undefined))
                .collect();
            // Look up private method in ANF program
            if let Some(method) = anf.methods.iter().find(|m| m.name == method_name && !m.is_public) {
                let mut child_env: HashMap<String, Val> = HashMap::new();
                // Copy property values from caller env
                for prop in &anf.properties {
                    if let Some(v) = env.get(&prop.name) {
                        child_env.insert(prop.name.clone(), v.clone());
                    }
                }
                // A helper reads `this.txPreimage` as `load_prop txPreimage`,
                // but it is not a property, so carry the caller's binding (the
                // F-024 integer input amount) or `extractAmount` in the helper
                // answers the placeholder (ports #172).
                if let Some(v) = env.get("txPreimage") {
                    child_env.insert("txPreimage".to_string(), v.clone());
                }
                // Map params to args. F-0202: a private method has its own
                // binding-name scope, so it gets its own side map, never the
                // caller's; the raw stack bytes of each argument cross the
                // boundary under the parameter's name.
                // F-0488: so do the bytes of each property, in both directions.
                let mut child_script_bytes: HashMap<String, Vec<u8>> = HashMap::new();
                copy_property_script_bytes(anf, script_bytes, &mut child_script_bytes);
                for (i, param) in method.params.iter().enumerate() {
                    let slot = param_slot(anf, &param.name);
                    if let Some(arg_val) = call_args.get(i) {
                        child_env.insert(slot.clone(), arg_val.clone());
                    }
                    match arg_names.get(i).and_then(|n| script_bytes.get(n)) {
                        Some(raw) => {
                            child_script_bytes.insert(slot, raw.clone());
                        }
                        None => {
                            child_script_bytes.remove(&slot);
                        }
                    }
                }
                eval_bindings(&method.body, &mut child_env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf, strict, &mut child_script_bytes, script_code)?;
                // The call's value IS the helper's last binding: carry its raw
                // bytes out, or clear a stale entry under this binding's name.
                match method.body.last().and_then(|b| child_script_bytes.get(&b.name).cloned()) {
                    Some(raw) => {
                        script_bytes.insert(binding_name.to_string(), raw);
                    }
                    None => {
                        script_bytes.remove(binding_name);
                    }
                }
                // Copy property updates back to caller env
                copy_property_script_bytes(anf, &child_script_bytes, script_bytes);
                for prop in &anf.properties {
                    if let Some(v) = child_env.get(&prop.name) {
                        env.insert(prop.name.clone(), v.clone());
                    }
                }
                // Return last binding's value
                if let Some(last) = method.body.last() {
                    child_env.get(&last.name).cloned().unwrap_or(Val::Undefined)
                } else {
                    Val::Undefined
                }
            } else {
                // F-0161 (TS F-145): fail closed. No private method of that
                // name exists in the ANF, so its return value and any state it
                // would mutate are unknown.
                return Err(AssertionFailureError {
                    method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
                    binding_name: format!(
                        "{} (ANF interpreter cannot resolve method_call '{}': no private method of that name in the ANF IR)",
                        binding_name, method_name
                    ),
                });
            }
        }

        "if" => {
            let cond_name = str_field(value, "cond");
            let cond = env.get(&cond_name).cloned().unwrap_or(Val::Undefined);
            let branch_key = if cond.is_truthy() { "then" } else { "else" };
            if let Some(branch_json) = value.get(branch_key).and_then(|v| v.as_array()) {
                let bindings: Vec<ANFBinding> = branch_json.iter()
                    .filter_map(|b| serde_json::from_value(b.clone()).ok())
                    .collect();
                // Create child env for the branch
                let mut child_env = env.clone();
                eval_bindings(&bindings, &mut child_env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf, strict, script_bytes, script_code)?;
                // Copy new bindings back
                for (k, v) in &child_env {
                    env.insert(k.clone(), v.clone());
                }
                // Return last binding's value — this binding aliases that
                // slot, so it inherits its raw stack bytes.
                if let Some(last) = bindings.last() {
                    alias_script_bytes(script_bytes, &last.name, binding_name);
                    child_env.get(&last.name).cloned().unwrap_or(Val::Undefined)
                } else {
                    Val::Undefined
                }
            } else {
                Val::Undefined
            }
        }

        "loop" => {
            let count = value.get("count").and_then(|v| v.as_i64()).unwrap_or(0);
            let iter_var = str_field(value, "iterVar");
            // Iteration `i` binds `iterVar = start + i*step` (issue #121). Older
            // ANF payloads without start/step describe zero-start counting-up
            // loops. `start` may be a JSON number or a `Nn` decimal string.
            let start = value.get("start").map(|v| json_to_val(v).to_i64()).unwrap_or(0);
            let step = value.get("step").and_then(|v| v.as_i64()).unwrap_or(1);
            let body_json = value.get("body").and_then(|v| v.as_array());
            let mut last_val = Val::Undefined;
            if let Some(body_arr) = body_json {
                let bindings: Vec<ANFBinding> = body_arr.iter()
                    .filter_map(|b| serde_json::from_value(b.clone()).ok())
                    .collect();
                for i in 0..count {
                    env.insert(iter_var.clone(), Val::Int(start + i * step));
                    let mut loop_env = env.clone();
                    eval_bindings(&bindings, &mut loop_env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf, strict, script_bytes, script_code)?;
                    // Copy loop bindings back
                    for (k, v) in &loop_env {
                        env.insert(k.clone(), v.clone());
                    }
                    if let Some(last) = bindings.last() {
                        // This binding aliases the body's last slot.
                        alias_script_bytes(script_bytes, &last.name, binding_name);
                        last_val = loop_env.get(&last.name).cloned().unwrap_or(Val::Undefined);
                    }
                }
            }
            last_val
        }

        "assert" => {
            // Lenient mode: skip; the on-chain script enforces.
            // Strict mode: enforce — falsy predicate returns
            // AssertionFailureError, propagated up via `?`.
            if let Some(ctx) = strict {
                // Marker-based skip: the auto-injected stateful-continuation
                // `assert(hash256(_) === extractOutputHash(_))` carries
                // `isAutoInjectedStateCheck: true` (set in
                // `compilers/rust/src/frontend/anf_lower.rs`). The on-chain
                // VM is authoritative for that check; off-chain we have no
                // realistic continuation hash. Developer-written covenant
                // asserts with the identical IR shape carry no marker and
                // ARE enforced (see BUG-002). Pre-existing gap found while
                // fixing F-164 (round 2): this plain-strict path never
                // checked the marker at all (only `execute_with_witness`
                // did, via a clone-and-pop-last-binding trick) — invisible
                // until round 2 unblocked the entry prologue far enough to
                // actually reach this exit assert. TS/Go/Python already
                // check it here; this ports the same check to Rust.
                if value
                    .get("isAutoInjectedStateCheck")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    // F-0227: on-chain mode must not skip a check it cannot make.
                    if ctx.real_crypto.is_some() {
                        return Err(on_chain_refusal(
                            strict,
                            binding_name,
                            "the continuation outputs cannot be rebuilt off-chain, so their hash cannot be \
                             checked against the preimage hashOutputs"
                                .to_string(),
                        ));
                    }
                    return Ok(Val::Undefined);
                }
                // F-164 (round 2): the auto-injected prologue's
                // checkPreimage assert and sighash-type assert (detected
                // structurally — see detect_auto_injected_prologue_asserts)
                // are mocked in plain strict mode, matching PROTOCOL.md's
                // documented "crypto built-ins still mock-return true"
                // contract. Never populated for
                // execute_on_chain_authoritative (run_method only sets it
                // when real_crypto is None), so on-chain mode keeps
                // enforcing both for real.
                let is_mocked_prologue_assert = ctx
                    .mocked_prologue_asserts
                    .contains(&(value as *const serde_json::Value as usize));
                if is_mocked_prologue_assert {
                    return Ok(Val::Undefined);
                }
                let pred_ref = str_field(value, "value");
                let predicate = env.get(&pred_ref).cloned().unwrap_or(Val::Undefined);
                if !predicate.is_truthy() {
                    return Err(AssertionFailureError {
                        method_name: ctx.method_name.clone(),
                        binding_name: binding_name.to_string(),
                    });
                }
            }
            Val::Undefined
        }

        "update_prop" => {
            let name = str_field(value, "name");
            let val_name = str_field(value, "value");
            let new_val = env.get(&val_name).cloned().unwrap_or(Val::Undefined);
            env.insert(name.clone(), new_val.clone());
            // F-0488: the script renames the value's slot to the property; no
            // re-encoding happens until the state is serialized at the end.
            alias_script_bytes(script_bytes, &val_name, &name);
            state_delta.insert(name, new_val);
            Val::Undefined
        }

        "add_output" => {
            // Map stateValues to mutable properties (declaration order)
            let state_values = str_array_field(value, "stateValues");
            if !state_values.is_empty() {
                let mutable_props: Vec<&ANFProperty> = anf.properties.iter()
                    .filter(|p| !p.readonly)
                    .collect();
                for (i, sv_name) in state_values.iter().enumerate() {
                    if let Some(prop) = mutable_props.get(i) {
                        let val = env.get(sv_name).cloned().unwrap_or(Val::Undefined);
                        // env is NOT written: only update_prop changes a property
                        // (#197); a later load_prop must not see this output's value.
                        state_delta.insert(prop.name.clone(), val);
                    }
                }
            }
            // Record the state continuation output in SOURCE order (finding G1):
            // a method may interleave raw outputs around it, and the on-chain
            // covenant folds them into hashOutputs in exactly this order.
            let sat_ref = str_field(value, "satoshis");
            if env.get(&sat_ref).is_some_and(Val::is_wide) {
                return Err(wide_refusal(strict, binding_name));
            }
            let sats = env.get(&sat_ref).map(|v| v.to_i64()).unwrap_or(0);
            ordered_outputs.push(OrderedOutputEntry {
                kind: OrderedOutputKind::State,
                satoshis: sats,
                script: None,
            });
            Val::Undefined
        }

        "add_data_output" => {
            // Resolve the two arg refs from env and record the data output.
            let sat_ref = str_field(value, "satoshis");
            let script_ref = str_field(value, "scriptBytes");
            if env.get(&sat_ref).is_some_and(Val::is_wide) {
                return Err(wide_refusal(strict, binding_name));
            }
            let sats = env.get(&sat_ref).map(|v| v.to_i64()).unwrap_or(0);
            let script_hex = env.get(&script_ref).map(|v| v.as_hex()).unwrap_or_default();
            data_outputs.push(DataOutputEntry { satoshis: sats, script: script_hex });
            Val::Undefined
        }

        "add_raw_output" => {
            // `addRawOutput(satoshis, scriptBytes)`. The simulator does not
            // introspect the script bytes (they're caller-supplied raw
            // locking script); it simply forwards them in the result
            // envelope so an off-chain transaction builder can emit the
            // output at the correct index.
            let sat_ref = str_field(value, "satoshis");
            let script_ref = str_field(value, "scriptBytes");
            if env.get(&sat_ref).is_some_and(Val::is_wide) {
                return Err(wide_refusal(strict, binding_name));
            }
            let sats = env.get(&sat_ref).map(|v| v.to_i64()).unwrap_or(0);
            let script_hex = env.get(&script_ref).map(|v| v.as_hex()).unwrap_or_default();
            raw_outputs.push(RawOutputEntry { satoshis: sats, script: script_hex.clone() });
            // Also record in the ordered state-class output list so a tx builder
            // can emit it at the correct source-order index (finding G1).
            ordered_outputs.push(OrderedOutputEntry {
                kind: OrderedOutputKind::Raw,
                satoshis: sats,
                script: Some(script_hex),
            });
            Val::Undefined
        }

        // F-164: mirrors the "checkPreimage" call-path case above (mock
        // true unless a real-crypto context is active) — same mock/real
        // split, regardless of whether a witness context is also present.
        "check_preimage" => {
            match strict.and_then(|c| c.real_crypto.as_ref().map(|rc| (c, rc))) {
                Some((ctx, rc)) => {
                    let preimage = str_field(value, "preimage");
                    let bound = script_bytes.contains_key(&preimage);
                    check_bound_preimage(env.get(&preimage), bound, rc, ctx, value)
                        .map(Val::Bool)
                        .map_err(|r| on_chain_refusal(strict, binding_name, r))?
                }
                None => Val::Bool(true),
            }
        }
        // `bind_preimage` has compared the state in the preimage with
        // `current_state`.
        "deserialize_state" | "get_state_script" => Val::Undefined,

        // N-259: the element values, in order. Its only consumer is
        // `checkMultiSig`, which lenient mode mocks to true and on-chain mode
        // verifies over these lists; `Undefined` here made on-chain
        // `checkMultiSig` answer false for every input, a valid multisig
        // included.
        "array_literal" => Val::Array(
            str_array_field(value, "elements")
                .iter()
                .map(|r| env.get(r).cloned().unwrap_or(Val::Undefined))
                .collect(),
        ),

        // F-0161 (TS F-145): an opaque asm span. With out_arity 0 it produces
        // no value (a check, like a lenient-mode assert); with out_arity >= 1
        // its result cannot be computed off-chain, so it is refused.
        "raw_script" => {
            if strict.is_some_and(|c| c.real_crypto.is_some()) {
                let reason = "an asm() span of the method cannot be checked off-chain";
                return Err(on_chain_refusal(strict, binding_name, reason.to_string()));
            }
            let out_arity = &value["out_arity"];
            if out_arity.as_u64() == Some(0) {
                Val::Undefined
            } else {
                return Err(not_modelled(
                    strict,
                    binding_name,
                    format!(
                        "the ANF binding kind 'raw_script' (out_arity {}). Its result cannot be computed off-chain",
                        out_arity
                    ),
                ));
            }
        }

        // F-0161 (TS F-145): FAIL CLOSED. This returned `Undefined`, which let
        // an ANF kind this interpreter does not model flow into state as 0.
        other => {
            return Err(not_modelled(
                strict,
                binding_name,
                format!("the ANF binding kind '{}'. Its result cannot be computed off-chain", other),
            ));
        }
    };

    Ok(result)
}

/// F-0161: the refusal for a construct this interpreter does not model. It
/// takes the same channel as every other refusal here (N-163's
/// `wide_refusal`, the F-134 aborts): an `AssertionFailureError` carrying the
/// reason in its binding name, which lenient callers receive as an `Err`.
fn not_modelled(strict: Option<&StrictCtx>, binding_name: &str, what: String) -> AssertionFailureError {
    AssertionFailureError {
        method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
        binding_name: format!("{} (ANF interpreter does not model {})", binding_name, what),
    }
}

/// F-0227: a check of the compiled script that on-chain mode cannot reproduce,
/// or whose reproduction disagrees with the preimage. Same channel as
/// `not_modelled`.
fn on_chain_refusal(strict: Option<&StrictCtx>, binding_name: &str, reason: String) -> AssertionFailureError {
    AssertionFailureError {
        method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
        binding_name: format!("{} (on-chain check refused: {})", binding_name, reason),
    }
}

/// F-0227: where the compiled extractors split each field out of the BIP-143
/// preimage, as `(offset, length, kind)`. A negative offset counts from the
/// end; length 0 is scriptCode, which runs from byte 104 to 52 bytes before the
/// end. Kind `u` is a zero-padded OP_BIN2NUM, `s` a plain one, `b` bytes.
fn preimage_field_spec(func: &str) -> Option<(isize, usize, char)> {
    Some(match func {
        "extractVersion" => (0, 4, 'u'),
        "extractHashPrevouts" => (4, 32, 'b'),
        "extractHashSequence" => (36, 32, 'b'),
        "extractOutpoint" => (68, 36, 'b'),
        "extractInputIndex" => (100, 4, 's'),
        "extractScriptCode" => (104, 0, 'b'),
        "extractAmount" => (-52, 8, 's'),
        "extractSequence" => (-44, 4, 'u'),
        "extractOutputHash" | "extractOutputs" => (-40, 32, 'b'),
        "extractLocktime" => (-8, 4, 'u'),
        "extractSigHashType" => (-4, 4, 'u'),
        _ => return None,
    })
}

/// The bytes `func` splits out of the preimage; `Err` where the script's
/// OP_SPLIT aborts.
fn split_preimage(func: &str, preimage: Option<&Val>) -> Result<Vec<u8>, String> {
    let bytes = preimage
        .and_then(val_to_bytes)
        .ok_or_else(|| format!("{func}: on-chain mode aborts: the preimage must be hex"))?;
    let (offset, length, _) = preimage_field_spec(func).ok_or_else(|| format!("{func}: not a preimage field"))?;
    let n = bytes.len() as isize;
    let start = if offset < 0 { n + offset } else { offset };
    let end = if length == 0 { n - 52 } else { start + length as isize };
    if start < 0 || end < start || end > n {
        return Err(format!("{func}: preimage of {n} bytes is too short; OP_SPLIT aborts"));
    }
    Ok(bytes[start as usize..end as usize].to_vec())
}

/// The script in a scriptCode, as hex; `None` when its CompactSize length is
/// wrong.
fn script_code_script(script_code: &[u8]) -> Option<String> {
    let first = *script_code.first()?;
    let size = match first {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        _ => 0,
    };
    let script = script_code.get(1 + size..)?;
    let length = if size == 0 {
        u64::from(first)
    } else {
        script_code[1..1 + size].iter().rev().fold(0u64, |n, b| (n << 8) | u64::from(*b))
    };
    if length != script.len() as u64 {
        return None;
    }
    Some(bytes_to_hex(script))
}

/// Refuse unless the scriptCode of every SigHashPreimage argument whose hash256
/// is the sighash is this contract's: the state of the call, and the code the
/// artifact and `constructor_args` give, from where the method checks that
/// argument. Each one gets an entry in `script_bytes`, which follows the value
/// through aliases, branches and helpers; no other ByteString has one. Returns the
/// preimage.
fn bind_preimage(
    strict: &StrictCtx,
    method: &ANFMethod,
    anf: &ANFProgram,
    env: &HashMap<String, Val>,
    constructor_args: &[SdkValue],
    script_bytes: &mut HashMap<String, Vec<u8>>,
) -> Result<Option<Vec<u8>>, AssertionFailureError> {
    let Some(rc) = strict.real_crypto.as_ref() else { return Ok(None) };
    let mut bound = None;
    for param in method.params.iter().filter(|p| p.param_type == "SigHashPreimage") {
        let slot = param_slot(anf, &param.name);
        let Some(preimage) = env.get(&slot).filter(|v| verify_preimage_real(v, &rc.sighash)) else { continue };
        let check = || -> Result<(), String> {
            let script = script_code_script(&split_preimage("extractScriptCode", Some(preimage))?);
            let tail = if anf.properties.iter().any(|p| !p.readonly) {
                format!("6a{}", check_preimage_state(script.as_deref(), anf, env)?)
            } else {
                String::new()
            };
            check_preimage_script(script.as_deref(), &tail, rc, constructor_args, &strict.method_name, &param.name)
        };
        check().map_err(|r| on_chain_refusal(Some(strict), &param.name, r))?;
        bound = val_to_bytes(preimage);
        script_bytes.extend(bound.clone().map(|bytes| (slot, bytes)));
    }
    Ok(bound)
}

/// Refuse unless `script` is the script of the artifact with `constructor_args`
/// and the state in `tail`, from after the OP_CODESEPARATOR the method checks
/// its preimage at. An inscription in it is data, not code: it is taken over.
fn check_preimage_script(
    script: Option<&str>,
    tail: &str,
    rc: &OnChainCryptoContext,
    constructor_args: &[SdkValue],
    method_name: &str,
    preimage_param: &str,
) -> Result<(), String> {
    let artifact = rc.artifact.as_ref().ok_or(
        "the artifact is needed to compare the preimage's scriptCode with the contract's script",
    )?;
    // RunarContract panics on constructor args the artifact cannot take.
    let expected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut contract = super::contract::RunarContract::new(artifact.clone(), constructor_args.to_vec());
        if let Some(inscription) = super::ordinals::parse_inscription_envelope(script.unwrap_or("")) {
            contract.with_inscription(inscription)?;
        }
        contract.preimage_script(method_name, preimage_param, tail)
    }))
    .unwrap_or_else(|p| {
        let text = p.downcast_ref::<String>().cloned();
        Err(text.or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default())
    })
    .map_err(|e| format!("the contract's script cannot be built: {e}"))?;
    if !script.is_some_and(|s| s.eq_ignore_ascii_case(&expected)) {
        return Err("the preimage's scriptCode is not the script of this contract".to_string());
    }
    Ok(())
}

/// Why `check_signature_digest` and `check_bound_preimage` refuse.
const OTHER_DIGEST: &str = "a signature covers another digest than the supplied sighash: \
     it is checked at another point of the script than the preimage, or has another sighash type";

/// On chain each check hashes the transaction with the script from the last
/// OP_CODESEPARATOR on, and a signature brings its own sighash type. This mode has
/// one digest: that of the preimage, where the method checks it. Refuse a
/// non-empty signature that has another one, before that check or of another type.
/// Without a preimage the type is unknown and is not checked.
fn check_signature_digest(sigs: Option<&Val>, ctx: &StrictCtx) -> Result<(), String> {
    let sigs = match sigs {
        Some(Val::Array(items)) => items.as_slice(),
        Some(sig) => std::slice::from_ref(sig),
        None => &[],
    };
    for sig_type in sigs.iter().filter_map(val_to_bytes).filter_map(|sig| sig.last().copied()) {
        ctx.signed.set(true);
        if ctx.preimage.as_ref().is_some_and(|p| !(ctx.preimage_checked.get() && has_sighash_type(p, sig_type))) {
            return Err(OTHER_DIGEST.to_string());
        }
    }
    Ok(())
}

/// The last four bytes of a BIP-143 preimage are its sighash type, little-endian.
fn has_sighash_type(preimage: &[u8], sighash_type: u8) -> bool {
    preimage.ends_with(&[sighash_type, 0, 0, 0])
}

/// `checkPreimage` on chain: false when the hash differs, or the sighash type is
/// not the one the script appends to its signature (`node`, the `check_preimage`
/// value: `sighashFlag`, default 0x41). `bound`: the operand is an argument that
/// `bind_preimage` compared with the contract's script. Equal bytes from elsewhere
/// are not enough: this check may cover another part of it.
fn check_bound_preimage(
    preimage: Option<&Val>,
    bound: bool,
    rc: &OnChainCryptoContext,
    ctx: &StrictCtx,
    node: &serde_json::Value,
) -> Result<bool, String> {
    if ctx.signed.get() {
        return Err(OTHER_DIGEST.to_string());
    }
    let Some(bytes) = preimage.filter(|p| verify_preimage_real(p, &rc.sighash)).and_then(val_to_bytes) else {
        return Ok(false);
    };
    if !bound {
        return Err("the preimage is not a SigHashPreimage argument of the method, so its scriptCode was not checked".to_string());
    }
    if !has_sighash_type(&bytes, node["sighashFlag"].as_u64().unwrap_or(0x41) as u8) {
        return Ok(false);
    }
    if node["bindingVariant"] == "all" && i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) <= 1 {
        return Err("the method has @bindingVariant all, so it needs a transaction with nVersion greater than 1".to_string());
    }
    ctx.preimage_checked.set(true);
    Ok(true)
}

/// Refuse unless the state section of the script, after its last OP_RETURN, is the
/// serialization of the mutable properties the interpreter runs with. The whole
/// section is compared: with a variable-length field, another state's bytes can
/// end with the caller's. Returns the section.
fn check_preimage_state(script: Option<&str>, anf: &ANFProgram, env: &HashMap<String, Val>) -> Result<String, String> {
    let section = script.and_then(|s| super::state::find_last_op_return(s).map(|at| &s[at + 2..]));
    let mut fields = Vec::new();
    let mut values = HashMap::new();
    for (index, p) in anf.properties.iter().filter(|p| !p.readonly).enumerate() {
        fields.push(super::types::StateField {
            name: p.name.clone(),
            field_type: p.prop_type.clone(),
            index,
            ctor_param_index: None,
            initial_value: None,
            fixed_array: None,
        });
        match env.get(&p.name) {
            Some(v) if !matches!(v, Val::Undefined | Val::Array(_)) => values.insert(p.name.clone(), v.to_sdk()),
            _ => return Err(format!("the current state cannot be serialized: no value for '{}'", p.name)),
        };
    }
    // serialize_state panics on a value it cannot encode.
    let state = std::panic::catch_unwind(|| super::state::serialize_state(&fields, &values))
        .map_err(|_| "the current state cannot be serialized".to_string())?;
    if !section.is_some_and(|s| s.eq_ignore_ascii_case(&state)) {
        return Err("the preimage's scriptCode does not carry the state the call runs with".to_string());
    }
    Ok(state)
}

/// F-0161: `Some(reason)` when `eval_bin_op` has no arm for `op` on these
/// operands. Must list exactly the operators `eval_bin_op` handles.
fn bin_op_not_modelled(op: &str, left: &Val, right: &Val, result_type: &str) -> Option<String> {
    if result_type == "bytes" || (left.is_bytes() && right.is_bytes()) {
        if matches!(op, "+" | "==" | "===" | "!=" | "!==" | "&" | "|" | "^") {
            return None;
        }
        return Some(format!("the binary operator '{}' on ByteString operands", op));
    }
    if matches!(
        op,
        "+" | "-" | "*" | "/" | "%" | "==" | "===" | "!=" | "!==" | "<" | "<=" | ">" | ">="
            | "&&" | "||" | "&" | "|" | "^" | "<<" | ">>"
    ) {
        return None;
    }
    Some(format!("the binary operator '{}' on numeric operands", op))
}

/// F-0161: `Some(reason)` when `eval_unary_op` has no arm for `op`. Must list
/// exactly the operators `eval_unary_op` handles.
///
/// A ByteString operand selects bytes mode too (F-0161 B2): only `~` is
/// modelled on one.
fn unary_op_not_modelled(op: &str, result_type: &str, operand_is_bytes: bool) -> Option<String> {
    if result_type == "bytes" || operand_is_bytes {
        return if op == "~" { None } else { Some(format!("the unary operator '{}' on ByteString operands", op)) };
    }
    if matches!(op, "-" | "!" | "~") {
        None
    } else {
        Some(format!("the unary operator '{}' on numeric operands", op))
    }
}

/// F-0161: the builtins `eval_call` has an arm for, plus the compiler
/// scaffolding pseudo-functions (`computeStateOutput`, `buildChangeOutput`,
/// `super`) whose `Undefined` is the correct off-chain answer (the TS A-3
/// carve-out). `sha256Compress` / `sha256Finalize` are handled before
/// `eval_call` is reached. Must stay in step with `eval_call`.
fn builtin_is_modelled(func: &str) -> bool {
    matches!(
        func,
        "checkSig" | "checkMultiSig" | "checkPreimage"
            | "sha256" | "hash256" | "hash160" | "ripemd160"
            | "assert"
            | "num2bin" | "int2str" | "bin2num" | "pack" | "unpack" | "cat" | "substr" | "reverseBytes" | "len"
            | "__array_access"
            | "left" | "right" | "split"
            | "abs" | "min" | "max" | "within" | "safediv" | "safemod" | "clamp" | "sign"
            | "pow" | "sqrt" | "gcd" | "divmod" | "log2" | "bool" | "mulDiv" | "percentOf"
            | "bbFieldMul" | "merkleRootSha256"
            | "extractLocktime" | "extractAmount" | "extractScriptCode" | "extractVersion"
            | "extractSequence" | "extractSigHashType" | "extractOutputHash" | "extractOutputs"
            | "extractHashPrevouts" | "extractHashSequence" | "extractOutpoint"
            | "computeStateOutput" | "buildChangeOutput" | "super"
            // X-0044: computed in `eval_value`'s `call` arm (it needs the
            // threaded stack bytes), so it never reaches `eval_call`.
            | "verifyRabinSig"
            // F-0712: likewise computed in `eval_value`'s `call` arm.
            | "verifyWOTS"
    )
}

// ---------------------------------------------------------------------------
// Script-number byte-array bitwise / shift semantics
// ---------------------------------------------------------------------------
//
// OP_AND/OP_OR/OP_XOR/OP_INVERT/OP_LSHIFT/OP_RSHIFT operate on the RAW BYTES of
// the operands' minimal script-number encoding, not on their numeric value.
// The interpreter models script numbers as `i64`, so these helpers encode to
// minimal bytes, apply the byte op, and decode back — reproducing exactly what
// the deployed Bitcoin Script does. AND/OR/XOR fail on unequal length and
// shifts fail on a negative count, matching the on-chain opcodes (`Err(())`).
// Mirrors packages/runar-testing/src/vm/utils.ts scriptNumber* helpers.

/// X-0044: the exact stack bytes of a `verifyRabinSig` operand. A numeric
/// value is its threaded byte-op bytes when it has them, else its minimal
/// Script-number encoding (a `Wide` value included); a ByteString is its raw
/// bytes (a digit-only hex padding such as "10" is bytes, never decimal).
fn rabin_operand_bytes(name: &str, v: &Val, script_bytes: &HashMap<String, Vec<u8>>) -> Result<Vec<u8>, String> {
    if let Some(raw) = script_bytes.get(name) {
        return Ok(raw.clone());
    }
    match v {
        Val::Int(n) => Ok(encode_script_num(*n)),
        Val::Bool(b) => Ok(encode_script_num(i64::from(*b))),
        Val::Wide(n) => Ok(encode_script_num_big(n)),
        Val::Bytes(s) => hex_to_bytes_strict(s)
            .ok_or_else(|| format!("verifyRabinSig: operand {:?} is not hex-encoded bytes", s)),
        Val::Array(_) | Val::Undefined => Err(format!("verifyRabinSig: operand '{}' is not a value", name)),
    }
}

/// X-0044: `verifyRabinSig` as the compiled script computes it:
/// `(sig^2 + padding) mod n == SHA256(msg) mod n`, with sig, padding and n
/// read as unsigned little-endian integers of their stack bytes (F-144).
///
/// Round 2 (review B1): where the compiled script ABORTS this returns `Err`
/// (the abort channel), in every mode, instead of answering false. The script
/// aborts at exactly two OP_VERIFY gates, in this order (measured on the real
/// Spend engine): padding >= 65536 (BUG-010) and sig >= n (F-368; n = 0
/// always trips it). Answering false let `!verifyRabinSig(..)` and the
/// any-of-N `||` pattern report a spend valid that the chain rejects.
fn verify_rabin_sig_val(names: &[String], args: &[Val], script_bytes: &HashMap<String, Vec<u8>>) -> Result<Val, String> {
    if names.len() != 4 || args.len() != 4 {
        return Err(format!("verifyRabinSig: expected 4 operands, got {}", names.len()));
    }
    let mut ops = Vec::with_capacity(4);
    for (name, v) in names.iter().zip(args.iter()) {
        ops.push(rabin_operand_bytes(name, v, script_bytes)?);
    }
    let unsigned = |b: &[u8]| num_bigint::BigUint::from_bytes_le(b);
    if unsigned(&ops[2]) >= num_bigint::BigUint::from(65536u32) {
        return Err("verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)".to_string());
    }
    if unsigned(&ops[1]) >= unsigned(&ops[3]) {
        return Err("verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)".to_string());
    }
    Ok(Val::Bool(crate::rabin::rabin_verify(&ops[0], &ops[1], &ops[2], &ops[3])))
}

/// F-0712: `verifyWOTS` (the legacy, non-RFC WOTS+) as the compiled script
/// computes it. Where the script ABORTS this returns `Err` (the abort channel)
/// instead of answering false: the public key is OP_SPLIT at 32 (a shorter key
/// aborts) and the signature size is pinned to 2144 by OP_SIZE /
/// OP_EQUALVERIFY (R-135). Otherwise the verdict is OP_EQUAL of the recomputed
/// root against pk[32..], so a key of any other length (at least 32) is a
/// plain false, which is what `wots_verify_impl` answers for it.
fn verify_wots_val(args: &[Val]) -> Result<Val, String> {
    if args.len() != 3 {
        return Err(format!("verifyWOTS: expected 3 operands, got {}", args.len()));
    }
    let mut ops = Vec::with_capacity(3);
    for (name, v) in ["msg", "sig", "pubkey"].iter().zip(args.iter()) {
        let bytes = match v {
            Val::Bytes(h) => hex_to_bytes_strict(h),
            _ => None,
        };
        ops.push(bytes.ok_or_else(|| format!("verifyWOTS: {} must be hex-encoded bytes", name))?);
    }
    if ops[2].len() < 32 {
        return Err(format!(
            "verifyWOTS: public key is {} bytes, shorter than the 32-byte pubSeed split, the script aborts here (OP_SPLIT)",
            ops[2].len()
        ));
    }
    if ops[1].len() != 67 * 32 {
        return Err(format!(
            "verifyWOTS: signature is {} bytes, not 2144, the script aborts here (OP_EQUALVERIFY)",
            ops[1].len()
        ));
    }
    Ok(Val::Bool(crate::wots::wots_verify_impl(&ops[0], &ops[1], &ops[2])))
}

/// Minimal Script-number encoding of an arbitrary-width integer.
pub(crate) fn encode_script_num_big(n: &num_bigint::BigInt) -> Vec<u8> {
    let mut out = n.magnitude().to_bytes_le();
    if out == [0u8] || out.is_empty() {
        return Vec::new();
    }
    let negative = n.sign() == num_bigint::Sign::Minus;
    let last = *out.last().unwrap();
    if last & 0x80 != 0 {
        out.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

/// Encode an `i64` as minimal little-endian sign-magnitude script-number bytes.
/// `0` -> empty vector.
fn encode_script_num(n: i64) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let negative = n < 0;
    let mut abs: u128 = (n as i128).unsigned_abs();
    let mut bytes: Vec<u8> = Vec::new();
    while abs > 0 {
        bytes.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    let last = *bytes.last().unwrap();
    if last & 0x80 != 0 {
        // High bit of the top byte would read as the sign bit — add a byte.
        bytes.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        let idx = bytes.len() - 1;
        bytes[idx] = last | 0x80;
    }
    bytes
}

/// Decode minimal little-endian sign-magnitude script-number bytes to `i64`.
/// Empty -> 0. Reuses the tier's existing `bin2num_i64` decoder.
fn decode_script_num(bytes: &[u8]) -> i64 {
    bin2num_i64(&bytes_to_hex(bytes))
}

// The *_bytes helpers below operate on RAW stack bytes (the exact byte array a
// value would occupy on the deployed script's stack), NOT a value's minimal
// encoding. This matters for CHAINED expressions: a shift/bitwise RESULT can be
// a NON-minimal byte array (e.g. `2 << 8` leaves a 1-byte 0x00, whose minimal
// encoding is empty). When that result feeds a length-sensitive `& | ^` (or
// another shift), the deployed script sees the real length, so the interpreter
// threads the real bytes too (see the `script_bytes` side map in `eval_value`).
// Deriving the minimal encoding of the numeric value per-op instead would abort
// where the chain spends (and spend where the chain aborts) — a funds-relevant
// divergence. Mirrors packages/runar-sdk/src/anf-interpreter.ts scriptNumber*Bytes.

/// Carry a binding's raw stack bytes across an ALIAS — a binding whose value IS
/// another binding's slot: the `load_const "@ref:<name>"` every local rebind
/// lowers to, an `if` adopting its taken arm's last value, a `loop` adopting its
/// body's. Without this, a chained length-sensitive op re-minimizes the aliased
/// value and disagrees with the deployed script (NEW-006: `2 << 8` is a 1-byte
/// `0x00` on the stack but `[]` when re-minimized from `0`).
///
/// The same holds for `update_prop` and `load_prop` (F-0488): `05-stack-lower.ts`
/// renames or copies the stack slot in every one of these cases and never emits
/// an `OP_BIN2NUM`. Mirrors the TS SDK interpreter's `aliasScriptBytes`.
///
/// CLEARS when the source has no entry: the alias target is a freshly pushed,
/// minimal value, so a stale entry left by an earlier binding of the SAME name
/// (`let m0 = 2 << 8; m0 = 300;`) would otherwise be read as this slot's width.
fn alias_script_bytes(script_bytes: &mut HashMap<String, Vec<u8>>, from: &str, to: &str) {
    match script_bytes.get(from).cloned() {
        Some(bytes) => {
            script_bytes.insert(to.to_string(), bytes);
        }
        None => {
            script_bytes.remove(to);
        }
    }
}

/// Copy (or clear) the raw stack bytes of every property across a helper-call
/// boundary.
fn copy_property_script_bytes(
    anf: &ANFProgram,
    from: &HashMap<String, Vec<u8>>,
    to: &mut HashMap<String, Vec<u8>>,
) {
    for prop in &anf.properties {
        match from.get(&prop.name) {
            Some(bytes) => {
                to.insert(prop.name.clone(), bytes.clone());
            }
            None => {
                to.remove(&prop.name);
            }
        }
    }
}

/// OP_AND / OP_OR / OP_XOR on raw stack bytes. `Err` (carrying the same message
/// the deployed opcode fails with) on a length mismatch.
pub(crate) fn script_num_bitwise_bytes(op: &str, av: &[u8], bv: &[u8]) -> Result<Vec<u8>, String> {
    if av.len() != bv.len() {
        let name = match op {
            "&" => "OP_AND",
            "|" => "OP_OR",
            _ => "OP_XOR",
        };
        return Err(format!("{}: operands must be same length", name));
    }
    Ok(av
        .iter()
        .zip(bv.iter())
        .map(|(x, y)| match op {
            "&" => x & y,
            "|" => x | y,
            _ => x ^ y, // "^"
        })
        .collect())
}

/// OP_INVERT: flip every bit of the operand's raw stack bytes (length-preserving).
pub(crate) fn script_num_invert_bytes(av: &[u8]) -> Vec<u8> {
    av.iter().map(|b| !b).collect()
}

/// OP_LSHIFT / OP_RSHIFT on raw stack bytes as a big-endian bit string,
/// preserving byte length (LSHIFT masks off overflow MSBs). `shift` is the
/// numeric shift count (read as a number on-chain, so only `val`'s bytes are
/// length-significant). `Err` on a negative shift. Uses `BigUint` so the shift
/// math is exact for the full script-number range (matches the TS BigInt ref).
pub(crate) fn script_num_shift_bytes(op: &str, val: &[u8], shift: i64) -> Result<Vec<u8>, String> {
    if shift < 0 {
        return Err(if op == "<<" {
            "OP_LSHIFT: negative shift".to_string()
        } else {
            "OP_RSHIFT: negative shift".to_string()
        });
    }
    if val.is_empty() || shift == 0 {
        return Ok(val.to_vec());
    }
    // F-0680: a count at or past the operand's bit length shifts every bit out
    // (OP_LSHIFT masks back to `val.len()` bytes, OP_RSHIFT drops them), so the
    // result is all zeros. Without this the BigUint below held `shift` bits, and
    // the count is caller- or chain-chosen (2^40 asks for ~128 GiB).
    if shift as u64 >= (val.len() as u64) * 8 {
        return Ok(vec![0u8; val.len()]);
    }
    let n = shift as usize;
    let mut num = num_bigint::BigUint::from(0u32);
    for &byte in val {
        num = (num << 8usize) | num_bigint::BigUint::from(byte);
    }
    if op == "<<" {
        let bit_len = val.len() * 8;
        let mask = (num_bigint::BigUint::from(1u32) << bit_len) - num_bigint::BigUint::from(1u32);
        num = (num << n) & mask;
    } else {
        num >>= n;
    }
    let ff = num_bigint::BigUint::from(0xffu32);
    let mut result = vec![0u8; val.len()];
    for i in (0..val.len()).rev() {
        result[i] = (&num & &ff).to_bytes_le().first().copied().unwrap_or(0);
        num >>= 8usize;
    }
    Ok(result)
}

// i64 -> i64 wrappers (minimal operands) — used by the single-op fall-through
// in `eval_bin_op` / `eval_unary_op`. The interpreter's chained path uses the
// *_bytes helpers directly so it can thread non-minimal intermediates via the
// `script_bytes` side map.

/// OP_AND / OP_OR / OP_XOR on two script-number-valued `i64`s. `Err(())` on a
/// length mismatch, exactly like the on-chain opcodes.
fn script_num_bitwise(op: &str, a: i64, b: i64) -> Result<i64, ()> {
    let bytes = script_num_bitwise_bytes(op, &encode_script_num(a), &encode_script_num(b))
        .map_err(|_| ())?;
    Ok(decode_script_num(&bytes))
}

/// OP_INVERT: flip every bit of the operand's minimal script-number bytes.
fn script_num_invert(a: i64) -> i64 {
    decode_script_num(&script_num_invert_bytes(&encode_script_num(a)))
}

/// OP_LSHIFT / OP_RSHIFT: shift the operand's minimal bytes as a big-endian bit
/// string, preserving byte length (LSHIFT masks off overflow MSBs). `Err(())` on
/// a negative shift, like the on-chain opcodes.
fn script_num_shift(op: &str, a: i64, shift: i64) -> Result<i64, ()> {
    let bytes = script_num_shift_bytes(op, &encode_script_num(a), shift).map_err(|_| ())?;
    Ok(decode_script_num(&bytes))
}

/// Whether a bin_op consumes its operands NUMERICALLY, i.e. lowers to an opcode
/// that decodes them with `fRequireMinimal = true`: OP_ADD/OP_SUB/OP_MUL/OP_DIV/
/// OP_MOD, OP_NUMEQUAL(VERIFY)/OP_NUMNOTEQUAL and the relational ops. The
/// byte-array ops `& | ^` and a shift's VALUE operand are deliberately absent —
/// they take raw bytes and only require equal length. `&&`/`||` cast to bool,
/// which imposes no minimal-encoding requirement either.
fn is_numeric_consumer_op(op: &str) -> bool {
    matches!(
        op,
        "+" | "-" | "*" | "/" | "%" | "==" | "===" | "!=" | "!==" | "<" | "<=" | ">" | ">="
    )
}

/// `Err(())` if `name`'s threaded stack bytes are a NON-minimal encoding of its
/// decoded value — the exact case a numeric consumer rejects on chain
/// ("non-minimally encoded script number"). Only byte-array ops thread bytes, so
/// a ref absent from the side map is minimal by construction and always passes.
///
/// Without this, `1 >> 1` (which leaves the 1-byte `[0x00]`, NOT the empty
/// minimal zero) is re-minimised to `0` by the numeric path: the interpreter
/// reports a VALID spend for a script that aborts on chain, leaving the UTXO
/// permanently unspendable.
fn assert_minimal_numeric_operand(
    script_bytes: &HashMap<String, Vec<u8>>,
    name: &str,
    val: &Val,
) -> Result<(), ()> {
    match script_bytes.get(name) {
        // The bound preimage: a ByteString, not a script number.
        Some(_) if val.is_bytes() => Ok(()),
        Some(raw) if raw.as_slice() != encode_script_num(val.to_i64()).as_slice() => Err(()),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Binary operations
// ---------------------------------------------------------------------------

fn eval_bin_op(op: &str, left: &Val, right: &Val, result_type: &str) -> Result<Val, ()> {
    // Bytes mode
    if result_type == "bytes" || (left.is_bytes() && right.is_bytes()) {
        let lh = left.as_hex();
        let rh = right.as_hex();
        return Ok(match op {
            "+" => Val::Bytes(format!("{}{}", lh, rh)),
            // F-0626: OP_EQUAL compares bytes, so hex case must not matter.
            "==" | "===" => Val::Bool(lh.eq_ignore_ascii_case(&rh)),
            "!=" | "!==" => Val::Bool(!lh.eq_ignore_ascii_case(&rh)),
            // D12 BM-F4: OP_AND / OP_OR / OP_XOR on ByteStrings are byte-wise
            // over equal-length operands and abort on a length mismatch. This
            // used to return "", a value the script never produces.
            "&" | "|" | "^" => {
                let (a, b) = (hex_to_bytes(&lh), hex_to_bytes(&rh));
                if a.len() != b.len() || a.len() * 2 != lh.len() || b.len() * 2 != rh.len() {
                    return Err(());
                }
                let out: Vec<u8> = a.iter().zip(b.iter()).map(|(x, y)| match op {
                    "&" => x & y,
                    "|" => x | y,
                    _ => x ^ y,
                }).collect();
                Val::Bytes(bytes_to_hex(&out))
            }
            // Not modelled on ByteString operands: refuse rather than invent.
            _ => return Err(()),
        });
    }

    let l = left.to_i64();
    let r = right.to_i64();

    Ok(match op {
        // N-281 (sibling of N-163): refuse a sum/difference outside i64
        // rather than wrap it (`wrapping_add`/`wrapping_sub`).
        "+" => return l.checked_add(r).map(Val::Int).ok_or(()),
        "-" => return l.checked_sub(r).map(Val::Int).ok_or(()),
        // N-163: refuse a product outside i64 rather than wrap it.
        "*" => return l.checked_mul(r).map(Val::Int).ok_or(()),
        // N-102: OP_DIV / OP_MOD abort the script on a zero divisor, so there
        // is no post-state to compute. `i64::MIN / -1` (2^63) is outside i64:
        // refuse it too. `i64::MIN % -1` is 0 on chain (`wrapping_rem`).
        "/" => return l.checked_div(r).map(Val::Int).ok_or(()),
        "%" if r == 0 => return Err(()),
        "%" => Val::Int(l.wrapping_rem(r)),
        "==" | "===" => Val::Bool(l == r),
        "!=" | "!==" => Val::Bool(l != r),
        "<" => Val::Bool(l < r),
        "<=" => Val::Bool(l <= r),
        ">" => Val::Bool(l > r),
        ">=" => Val::Bool(l >= r),
        "&&" => Val::Bool(left.is_truthy() && right.is_truthy()),
        "||" => Val::Bool(left.is_truthy() || right.is_truthy()),
        // OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT act on the operands' minimal
        // script-number bytes, not their numeric value. `Err(())` (length
        // mismatch / negative shift) aborts the spend, like the opcode.
        "&" | "|" | "^" => return script_num_bitwise(op, l, r).map(Val::Int),
        "<<" | ">>" => return script_num_shift(op, l, r).map(Val::Int),
        // F-0161: not modelled; refuse rather than invent 0 (the binding site
        // names the operator via `bin_op_not_modelled` first).
        _ => return Err(()),
    })
}

// ---------------------------------------------------------------------------
// Unary operations
// ---------------------------------------------------------------------------

fn eval_unary_op(op: &str, operand: &Val, result_type: &str) -> Val {
    if result_type == "bytes" {
        if op == "~" {
            let hex = operand.as_hex();
            let inverted: String = (0..hex.len() / 2)
                .map(|i| {
                    let byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
                    format!("{:02x}", !byte)
                })
                .collect();
            return Val::Bytes(inverted);
        }
        return operand.clone();
    }

    let v = operand.to_i64();
    match op {
        "-" => Val::Int(-v),
        "!" => Val::Bool(!operand.is_truthy()),
        // OP_INVERT flips the operand's minimal script-number bytes, not
        // native !v (e.g. ~5 == -122, not -6).
        "~" => Val::Int(script_num_invert(v)),
        _ => Val::Int(v),
    }
}

// ---------------------------------------------------------------------------
// Built-in function calls
// ---------------------------------------------------------------------------

/// True when the compiled script for this math builtin ABORTS on these
/// operands: OP_DIV/OP_MOD by zero (`safediv`, `safemod`, `divmod`, `mulDiv`),
/// `pow`'s `OP_DUP 0 33 OP_WITHIN OP_VERIFY` exponent guard, `sqrt`'s
/// `n >= 0` guard and `log2`'s `n > 0` guard (N-103). (`sqrt`'s `n < 2^495`
/// guard is out of i64 reach.)
fn math_builtin_aborts(func: &str, args: &[Val]) -> bool {
    let arg = |i: usize| args.get(i).map(|v| v.to_i64()).unwrap_or(0);
    match func {
        "safediv" | "safemod" | "divmod" => arg(1) == 0,
        "mulDiv" => arg(2) == 0,
        "pow" => !(0..=32).contains(&arg(1)),
        "sqrt" => arg(0) < 0,
        "log2" => arg(0) <= 0,
        _ => false,
    }
}

/// D16: `sha256Compress(state, block)` as the compiled script computes it,
/// or the shared diagnostic for an input the script refuses (F-114).
fn sha256_compress_val(args: &[Val]) -> Result<Val, String> {
    let arg = |i: usize| args.get(i).cloned().unwrap_or(Val::Undefined);
    let state = hex_to_bytes(&arg(0).as_hex());
    let block = hex_to_bytes(&arg(1).as_hex());
    if state.len() != 32 {
        return Err(format!("sha256Compress: state must be 32 bytes, got {}", state.len()));
    }
    if block.len() != 64 {
        return Err(format!("sha256Compress: block must be 64 bytes, got {}", block.len()));
    }
    Ok(Val::Bytes(bytes_to_hex(&crate::prelude::sha256_compress(&state, &block))))
}

/// D11: `sha256Finalize(state, remaining, msgBitLen)` as the compiled script
/// computes it, or the shared diagnostic for an input the script refuses.
fn sha256_finalize_val(args: &[Val]) -> Result<Val, String> {
    let arg = |i: usize| args.get(i).cloned().unwrap_or(Val::Undefined);
    let state = hex_to_bytes(&arg(0).as_hex());
    let remaining = hex_to_bytes(&arg(1).as_hex());
    let bit_len: num_bigint::BigInt = match arg(2) {
        Val::Int(n) => n.into(),
        Val::Wide(n) => n,
        _ => return Err("sha256Finalize: msgBitLen must be a bigint".to_string()),
    };
    if state.len() != 32 {
        return Err(format!("sha256Finalize: state must be 32 bytes, got {}", state.len()));
    }
    if remaining.len() > 119 {
        return Err(format!("sha256Finalize: remaining must be 0-119 bytes, got {}", remaining.len()));
    }
    let bit_len_u64 = u64::try_from(&bit_len)
        .map_err(|_| format!("sha256Finalize: msgBitLen must be in [0, 2^64), got {}", bit_len))?;
    // F-0389: 512*k + 8*len(remaining), k >= 0.
    if !matches!(bit_len_u64.checked_sub(remaining.len() as u64 * 8), Some(d) if d % 512 == 0) {
        return Err(format!(
            "sha256Finalize: msgBitLen must be 8 * remaining length plus a multiple of 512, got {}",
            bit_len
        ));
    }
    let blocks = if remaining.len() + 1 + 8 <= 64 { 1 } else { 2 };
    let mut padded = vec![0u8; blocks * 64];
    padded[..remaining.len()].copy_from_slice(&remaining);
    padded[remaining.len()] = 0x80;
    let end = padded.len();
    padded[end - 8..].copy_from_slice(&bit_len_u64.to_be_bytes());
    let mut out = state;
    for i in 0..blocks {
        out = crate::prelude::sha256_compress(&out, &padded[i * 64..(i + 1) * 64]);
    }
    Ok(Val::Bytes(bytes_to_hex(&out)))
}

/// N-163: the refusal for a `Wide` value used where the interpreter would
/// have to compute with it. Same channel as the math aborts; the binding name
/// carries the reason, since `AssertionFailureError` has no other field.
fn wide_refusal(strict: Option<&StrictCtx>, binding_name: &str) -> AssertionFailureError {
    AssertionFailureError {
        method_name: strict.map(|c| c.method_name.clone()).unwrap_or_default(),
        binding_name: format!("{} (integer outside the i64 range this interpreter supports)", binding_name),
    }
}

/// N-163: true when this math builtin's (non-aborting) result lies outside
/// i64, so `eval_call` could only return a wrapped/truncated value. Callers
/// check `math_builtin_aborts` first, so divisors are non-zero and the `pow`
/// exponent is in 0..=32 here.
fn math_builtin_overflows_i64(func: &str, args: &[Val]) -> bool {
    let arg = |i: usize| args.get(i).map(|v| v.to_i64()).unwrap_or(0);
    match func {
        // N-281: `abs(i64::MIN)` has no i64 representation (`-i64::MIN`
        // overflows); `eval_call`'s `v.abs()` would panic (debug) or wrap
        // (release) rather than return the on-chain value.
        "abs" => arg(0) == i64::MIN,
        "pow" => (0..arg(1)).try_fold(1i64, |acc, _| acc.checked_mul(arg(0))).is_none(),
        "mulDiv" => {
            let c = args.get(2).map(|v| v.to_i64()).unwrap_or(1) as i128;
            c != 0 && i64::try_from((arg(0) as i128 * arg(1) as i128) / c).is_err()
        }
        "percentOf" => i64::try_from((arg(0) as i128 * arg(1) as i128) / 10000).is_err(),
        // D12 BM-F7: gcd(i64::MIN, 0) is 2^63, outside i64.
        "gcd" => gcd_u64(arg(0), arg(1)) > i64::MAX as u64,
        // D12 BM-F2: bin2num of a value outside i64 (any ByteString may carry
        // one, e.g. a 32-byte hash) cannot be represented; it used to wrap.
        "bin2num" | "unpack" => bin2num_checked(&args.first().map(|v| v.as_hex()).unwrap_or_default()).is_none(),
        _ => false,
    }
}

/// Euclid on |a|, |b| in u64, so i64::MIN neither panics nor wraps.
fn gcd_u64(a: i64, b: i64) -> u64 {
    let (mut a, mut b) = (a.unsigned_abs(), b.unsigned_abs());
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a
}

/// Byte length of `n`'s minimal script-number encoding.
fn minimal_num_len(n: i64) -> i64 {
    let mag = n.unsigned_abs();
    if mag == 0 {
        return 0;
    }
    let bits = 64 - mag.leading_zeros() as i64;
    (bits + 7) / 8 + if bits % 8 == 0 { 1 } else { 0 }
}

/// D12: byte builtins whose compiled script aborts (or has no faithful
/// off-chain result) on these operands.
/// - reverseBytes: the script reverses only the first 520 bytes and drops the
///   rest, so a longer input is refused.
/// - num2bin / int2str (BM-F5): OP_NUM2BIN aborts on a negative size or one
///   narrower than the value's minimal encoding; it does not truncate.
fn byte_builtin_aborts(func: &str, args: &[Val]) -> bool {
    match func {
        "reverseBytes" => args.first().map(|v| v.as_hex().len() / 2).unwrap_or(0) > 520,
        "num2bin" | "int2str" => {
            let n = args.first().map(|v| v.to_i64()).unwrap_or(0);
            let w = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            // F-0680: also refuse a width no script can hold. OP_NUM2BIN pushes
            // `w` bytes; the SDK's own script-size limit bounds what a spend can
            // contain, and without a cap `w` (caller- or chain-chosen) decides
            // how much memory this process allocates.
            w < 0 || w < minimal_num_len(n) || w > MAX_SCRIPT_BYTES as i64
        }
        _ => false,
    }
}

/// Exact script-number decode (sign-magnitude LE, sign = bit 7 of the LAST
/// byte), or `None` when the value lies outside i64.
fn bin2num_checked(hex: &str) -> Option<i64> {
    let mut bytes = hex_to_bytes(hex);
    let Some(last) = bytes.last_mut() else { return Some(0) };
    let negative = *last & 0x80 != 0;
    *last &= 0x7f;
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.len() > 8 {
        return None;
    }
    let mut mag: u64 = 0;
    for b in bytes.iter().rev() {
        mag = (mag << 8) | *b as u64;
    }
    if mag > i64::MAX as u64 {
        return None;
    }
    Some(if negative { -(mag as i64) } else { mag as i64 })
}

/// F-274: `left`/`right` compile to an OP_SPLIT-based script that ABORTS
/// whenever the computed split position is outside `[0, size(data)]` --
/// `left` splits at `length` directly, `right` splits at
/// `size(data) - length` (05-stack-lower.ts: BUILTIN_OPCODES.left,
/// lowerRight). A negative or past-the-end `length` must fail the spend, not
/// return a clamped value.
///
/// N-171 (sibling of F-274): `split` is a bare OP_SPLIT and binds the RIGHT
/// half -- same bound, `index` in place of `length`.
///
/// R67: `substr` compiles to `<data> <start> OP_SPLIT OP_NIP <length>
/// OP_SPLIT OP_DROP` -- TWO chained OP_SPLITs, the second against the
/// REMAINDER `size(data) - start`. It ABORTS whenever `start` is outside
/// [0, size(data)] or `length` is outside [0, size(data) - start], which
/// collapses to: start<0, length<0, or start+length>size(data). `substr`
/// used to be excluded here because its one caller via `extractScriptCode`
/// (`FungibleToken::merge`) got an empty dummy scriptCode, turning a
/// realistic `substr(sc, ...)` into a POSITIVE overflow this check would
/// have to reject. `extractScriptCode` now returns the contract's own REAL
/// codePart (`contract.rs`'s `prepare_call`), so `substr` can be fully
/// abort-faithful too.
fn split_builtin_aborts(func: &str, args: &[Val]) -> bool {
    match func {
        "left" | "right" | "split" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let length = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            length < 0 || length * 2 > hex.len() as i64
        }
        "substr" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let start = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            let length = args.get(2).map(|v| v.to_i64()).unwrap_or(0);
            start < 0 || length < 0 || (start + length) * 2 > hex.len() as i64
        }
        // F-1420: `data[i]` needs a byte AT `i`, so the length itself is out.
        "__array_access" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let index = args.get(1).map(|v| v.to_i64()).unwrap_or(-1);
            index < 0 || index >= (hex.len() / 2) as i64
        }
        _ => false,
    }
}

fn eval_call(
    func: &str,
    args: &[Val],
    real_crypto: Option<&OnChainCryptoContext>,
    witness: Option<&IntentWitnessContext>,
    script_code: Option<&TxFields>,
) -> Val {
    match func {
        // Crypto — mocked unless real-crypto context is present.
        "checkSig" => {
            if let Some(rc) = real_crypto {
                let sig = args.first().cloned().unwrap_or(Val::Undefined);
                let pk  = args.get(1).cloned().unwrap_or(Val::Undefined);
                Val::Bool(verify_ecdsa_real(&sig, &pk, &rc.sighash))
            } else {
                Val::Bool(true)
            }
        }
        "checkMultiSig" => {
            if let Some(rc) = real_crypto {
                let sigs = args.first().cloned().unwrap_or(Val::Undefined);
                let pks  = args.get(1).cloned().unwrap_or(Val::Undefined);
                // Not reached in real-crypto mode: the call-binding site runs
                // `verify_multi_sig_real` itself and turns its abort (`None`)
                // into an AssertionFailureError. Kept total for safety.
                Val::Bool(verify_multi_sig_real(&sigs, &pks, &rc.sighash) == Some(true))
            } else {
                Val::Bool(true)
            }
        }
        // On-chain mode answers it in `eval_value`.
        "checkPreimage" => Val::Bool(true),

        // Crypto — real hashes
        "sha256" => hash_fn_sha256(&args.first().map(|a| a.as_hex()).unwrap_or_default()),
        "hash256" => hash_fn_hash256(&args.first().map(|a| a.as_hex()).unwrap_or_default()),
        "hash160" => hash_fn_hash160(&args.first().map(|a| a.as_hex()).unwrap_or_default()),
        "ripemd160" => hash_fn_ripemd160(&args.first().map(|a| a.as_hex()).unwrap_or_default()),

        // Assert — skip
        "assert" => Val::Undefined,

        // Byte operations
        // D12 BM-F4: int2str compiles to OP_NUM2BIN, exactly like num2bin; it
        // used to fall through to `Undefined`. Width bounds are checked by
        // `byte_builtin_aborts`.
        "num2bin" | "int2str" => {
            let n = args.first().map(|a| a.to_i64()).unwrap_or(0);
            let len = args.get(1).map(|a| a.to_i64()).unwrap_or(0) as usize;
            Val::Bytes(num2bin_hex(n, len))
        }
        // #320: OP_BIN2NUM OP_SIZE OP_NUM2BIN, the minimal encoding of the value.
        "pack" => Val::Bytes(bytes_to_hex(&encode_script_num(
            args.first().map(|a| a.to_i64()).unwrap_or(0),
        ))),
        "bin2num" | "unpack" => {
            let hex = args.first().map(|a| a.as_hex()).unwrap_or_default();
            // In range: `math_builtin_overflows_i64` refused the rest (BM-F2).
            Val::Int(bin2num_checked(&hex).unwrap_or(0))
        }
        "cat" => {
            let a = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let b = args.get(1).map(|v| v.as_hex()).unwrap_or_default();
            Val::Bytes(format!("{}{}", a, b))
        }
        // R67: bounds already verified by `split_builtin_aborts` above.
        "substr" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let start = args.get(1).map(|v| v.to_i64()).unwrap_or(0) as usize;
            let len = args.get(2).map(|v| v.to_i64()).unwrap_or(0) as usize;
            Val::Bytes(hex[start * 2..start * 2 + len * 2].to_string())
        }
        // F-1420: `data[i]`, the unsigned value of one byte. Bounds already
        // verified by `split_builtin_aborts` above.
        "__array_access" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let at = args.get(1).map(|v| v.to_i64()).unwrap_or(0) as usize * 2;
            i64::from_str_radix(&hex[at..at + 2], 16).map_or(Val::Undefined, Val::Int)
        }
        "reverseBytes" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let mut pairs: Vec<&str> = Vec::new();
            let mut i = 0;
            while i + 2 <= hex.len() {
                pairs.push(&hex[i..i + 2]);
                i += 2;
            }
            pairs.reverse();
            Val::Bytes(pairs.join(""))
        }
        "len" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            Val::Int((hex.len() / 2) as i64)
        }
        // F-274: bounds already verified by `split_builtin_aborts` above.
        "left" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let length = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            Val::Bytes(hex[..(length * 2) as usize].to_string())
        }
        "right" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let length = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            Val::Bytes(hex[hex.len() - (length * 2) as usize..].to_string())
        }
        // N-171 (sibling of F-274): bounds already verified by
        // `split_builtin_aborts` above. `split` binds the RIGHT half from
        // `index` onwards -- a bare OP_SPLIT, unmodelled before this (fell
        // through to the `default` arm's wrong value).
        "split" => {
            let hex = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let index = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            Val::Bytes(hex[(index * 2) as usize..].to_string())
        }

        // Math builtins
        "abs" => {
            let v = args.first().map(|a| a.to_i64()).unwrap_or(0);
            Val::Int(v.abs())
        }
        "min" => {
            let a = args.first().map(|v| v.to_i64()).unwrap_or(0);
            let b = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            Val::Int(a.min(b))
        }
        "max" => {
            let a = args.first().map(|v| v.to_i64()).unwrap_or(0);
            let b = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            Val::Int(a.max(b))
        }
        "within" => {
            let x = args.first().map(|v| v.to_i64()).unwrap_or(0);
            let lo = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            let hi = args.get(2).map(|v| v.to_i64()).unwrap_or(0);
            Val::Bool(x >= lo && x < hi)
        }
        "safediv" => {
            let a = args.first().map(|v| v.to_i64()).unwrap_or(0);
            let b = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            Val::Int(if b == 0 { 0 } else { a / b })
        }
        "safemod" => {
            let a = args.first().map(|v| v.to_i64()).unwrap_or(0);
            let b = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            Val::Int(if b == 0 { 0 } else { a % b })
        }
        "clamp" => {
            let v = args.first().map(|a| a.to_i64()).unwrap_or(0);
            let lo = args.get(1).map(|a| a.to_i64()).unwrap_or(0);
            let hi = args.get(2).map(|a| a.to_i64()).unwrap_or(0);
            Val::Int(v.max(lo).min(hi))
        }
        "sign" => {
            let v = args.first().map(|a| a.to_i64()).unwrap_or(0);
            Val::Int(if v > 0 { 1 } else if v < 0 { -1 } else { 0 })
        }
        "pow" => {
            let base = args.first().map(|a| a.to_i64()).unwrap_or(0);
            let exp = args.get(1).map(|a| a.to_i64()).unwrap_or(0);
            if exp < 0 {
                Val::Int(0)
            } else {
                let mut result: i64 = 1;
                for _ in 0..exp {
                    result = result.wrapping_mul(base);
                }
                Val::Int(result)
            }
        }
        "sqrt" => {
            let v = args.first().map(|a| a.to_i64()).unwrap_or(0);
            if v <= 0 {
                Val::Int(0)
            } else {
                // Integer square root via Newton's method, in i128 so that
                // v = i64::MAX does not overflow `x + 1` (N-030).
                let v = v as i128;
                let mut x = v;
                let mut y = (x + 1) / 2;
                while y < x {
                    x = y;
                    y = (x + v / x) / 2;
                }
                Val::Int(x as i64)
            }
        }
        // D12 BM-F7: `.abs()` of i64::MIN panicked (debug) / wrapped
        // (release). The 2^63 result is refused by `math_builtin_overflows_i64`.
        "gcd" => Val::Int(gcd_u64(
            args.first().map(|v| v.to_i64()).unwrap_or(0),
            args.get(1).map(|v| v.to_i64()).unwrap_or(0),
        ) as i64),
        "divmod" => {
            let a = args.first().map(|v| v.to_i64()).unwrap_or(0);
            let b = args.get(1).map(|v| v.to_i64()).unwrap_or(0);
            Val::Int(if b == 0 { 0 } else { a / b })
        }
        "log2" => {
            let v = args.first().map(|a| a.to_i64()).unwrap_or(0);
            if v <= 0 {
                Val::Int(0)
            } else {
                let mut bits: i64 = 0;
                let mut x = v;
                while x > 1 {
                    x >>= 1;
                    bits += 1;
                }
                Val::Int(bits)
            }
        }
        "bool" => {
            let truthy = args.first().map(|a| a.is_truthy()).unwrap_or(false);
            // GK-BUG-010: `bool(x): boolean` in runar-lang, so Val::Bool --
            // a boolean state field assigned from it must serialize as one.
            Val::Bool(truthy)
        }
        "mulDiv" => {
            let a = args.first().map(|v| v.to_i64()).unwrap_or(0) as i128;
            let b = args.get(1).map(|v| v.to_i64()).unwrap_or(0) as i128;
            let c = args.get(2).map(|v| v.to_i64()).unwrap_or(1) as i128;
            Val::Int(if c == 0 { 0 } else { ((a * b) / c) as i64 })
        }
        "percentOf" => {
            let a = args.first().map(|v| v.to_i64()).unwrap_or(0) as i128;
            let b = args.get(1).map(|v| v.to_i64()).unwrap_or(0) as i128;
            Val::Int(((a * b) / 10000) as i64)
        }

        // Preimage intrinsics. When a witness context is supplied (via
        // `execute_with_witness`), route through it so the desugared
        // intent-intrinsic ANF chains see real preimage-derived values;
        // otherwise fall back to the legacy zero-byte / zero-int defaults
        // existing simulation callers rely on.
        "extractLocktime" => Val::Int(
            witness
                .and_then(|w| w.mock_preimage.get("locktime").copied())
                .or_else(|| script_code.and_then(|t| t.locktime))
                .unwrap_or(0),
        ),
        // F-024 (R14): an integer `txPreimage` is the caller-supplied input amount.
        "extractAmount" if matches!(args.first(), Some(Val::Int(_))) => args[0].clone(),
        "extractAmount" => match witness {
            Some(w) => Val::Int(w.mock_preimage.get("amount").copied().unwrap_or(10000)),
            // Pre-witness simulation kept this as a 32-zero byte string;
            // preserve that to avoid breaking existing callers.
            None => Val::Bytes("00".repeat(32)),
        },
        // R67: the contract's own real codePart when the caller supplied it
        // (see `compute_new_state_and_data_outputs_with_script_code`'s doc
        // comment) -- `contract.rs`'s `prepare_call` always supplies it now.
        // Falls back to the historical empty dummy for a bare
        // `compute_new_state` call with no script_code (e.g. a hand-built
        // ANF probe in a test).
        "extractScriptCode" => Val::Bytes(script_code.and_then(|t| t.script_code.clone()).unwrap_or_default()),
        "extractVersion" => Val::Int(
            witness
                .and_then(|w| w.mock_preimage.get("version").copied())
                .or_else(|| script_code.and_then(|t| t.version))
                .unwrap_or(1),
        ),
        "extractSequence" => Val::Int(
            witness
                .and_then(|w| w.mock_preimage.get("sequence").copied())
                .or_else(|| script_code.and_then(|t| t.sequence))
                .unwrap_or(0xfffffffei64),
        ),
        // GAP-302: the auto-injected stateful covenant pins the sighash type
        // to SIGHASH_ALL | FORKID (0x41). The interpreter mocks a valid
        // preimage (checkPreimage passes), so report the canonical pinned
        // type here too -- otherwise the pin assert spuriously fails.
        "extractSigHashType" => Val::Int(
            witness
                .and_then(|w| w.mock_preimage.get("sigHashType").copied())
                .unwrap_or(0x41),
        ),
        "extractOutputHash" | "extractOutputs" => match witness {
            Some(w) => Val::Bytes(bytes_to_hex(
                w.mock_preimage_bytes
                    .get("outputHash")
                    .map(|v| v.as_slice())
                    .unwrap_or(&[0u8; 32]),
            )),
            None => Val::Bytes("00".repeat(32)),
        },
        "extractHashPrevouts" => Val::Bytes(bytes_to_hex(
            witness
                .and_then(|w| w.mock_preimage_bytes.get("hashPrevouts"))
                .map(|v| v.as_slice())
                .unwrap_or(&[0u8; 32]),
        )),
        "extractHashSequence" => Val::Bytes(bytes_to_hex(
            witness
                .and_then(|w| w.mock_preimage_bytes.get("hashSequence"))
                .map(|v| v.as_slice())
                .unwrap_or(&[0u8; 32]),
        )),
        "extractOutpoint" => match (witness.and_then(|w| w.mock_preimage_bytes.get("outpoint")), script_code.and_then(|t| t.outpoint.clone())) {
            (Some(b), _) => Val::Bytes(bytes_to_hex(b)),
            (None, Some(h)) => Val::Bytes(h),
            (None, None) => Val::Bytes("00".repeat(36)),
        },

        // Baby Bear (p = 2^31 - 2^27 + 1), as the TS reference models it:
        // StateCovenant.advanceState needs it to derive its continuation
        // state. i128 so the product cannot wrap; `%` truncates like JS bigint.
        "bbFieldMul" => {
            let a = args.first().map(|v| v.to_i64()).unwrap_or(0) as i128;
            let b = args.get(1).map(|v| v.to_i64()).unwrap_or(0) as i128;
            Val::Int(((a * b) % 2_013_265_921) as i64)
        }
        // Port of the TS reference's merkleRootSha256(leaf, proof, index,
        // depth): fold `depth` 32-byte siblings from `proof`, bit i of `index`
        // choosing which side the sibling goes on.
        "merkleRootSha256" => {
            let mut current = args.first().map(|v| v.as_hex()).unwrap_or_default();
            let proof = args.get(1).map(|v| v.as_hex()).unwrap_or_default();
            let index = args.get(2).map(|v| v.to_i64()).unwrap_or(0);
            let depth = args.get(3).map(|v| v.to_i64()).unwrap_or(0);
            for i in 0..depth.max(0) {
                let start = ((i as usize) * 64).min(proof.len());
                let end = ((i as usize + 1) * 64).min(proof.len());
                let sibling = &proof[start..end];
                let bit = if i < 64 { (index >> i) & 1 } else { if index < 0 { 1 } else { 0 } };
                let preimage = if bit == 1 { format!("{}{}", sibling, current) } else { format!("{}{}", current, sibling) };
                current = hash_fn_sha256(&preimage).as_hex();
            }
            Val::Bytes(current)
        }

        // Compiler scaffolding pseudo-functions (TS A-3 carve-out): the SDK
        // rebuilds these outputs itself, so `Undefined` is the correct answer.
        "computeStateOutput" | "buildChangeOutput" | "super" => Val::Undefined,

        // Unreached: the binding site refuses any builtin
        // `builtin_is_modelled` does not list (F-0161).
        _ => Val::Undefined,
    }
}

// ---------------------------------------------------------------------------
// Real ECDSA / preimage verification (used by execute_on_chain_authoritative)
// ---------------------------------------------------------------------------

/// Coerce a `Val` to a byte vector. Hex string accepted; other shapes return
/// `None` so the caller can fail the verify cleanly.
fn val_to_bytes(v: &Val) -> Option<Vec<u8>> {
    match v {
        Val::Bytes(s) => hex_to_bytes_strict(s),
        _ => None,
    }
}

/// Strict hex decoder — returns `None` on odd length or non-hex characters.
/// Used by [`OnChainCryptoContext::from_hex`] and the byte-coercion helper
/// for the crypto built-ins; we want a parse failure to surface as `false`
/// from the verify (which then trips the enclosing `assert`), not as a
/// silent truncation like the lenient `hex_to_bytes` below does.
pub(crate) fn hex_to_bytes_strict(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i + 2 <= bytes.len() {
        let hi = hex_digit(bytes[i])?;
        let lo = hex_digit(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

/// Strip a trailing sighash type byte from a DER-encoded ECDSA signature
/// blob, if present (Bitcoin convention). Returns the original slice when
/// the input does not look like DER+hashtype.
fn strip_sighash_byte(sig_bytes: &[u8]) -> &[u8] {
    if sig_bytes.len() < 2 || sig_bytes[0] != 0x30 {
        return sig_bytes;
    }
    let declared = sig_bytes[1] as usize;
    let expected_pure_der = declared + 2;
    if sig_bytes.len() == expected_pure_der + 1 {
        &sig_bytes[..expected_pure_der]
    } else {
        sig_bytes
    }
}

/// secp256k1 group order n, halved (n >> 1): the BIP-62 low-S bound.
const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Strict DER (BIP66) for a bare ECDSA signature: the SEQUENCE length covers
/// exactly r and s, both INTEGERs are non-empty, non-negative and minimally
/// encoded, and nothing follows s.
pub(crate) fn is_strict_der_signature(der: &[u8]) -> bool {
    let n = der.len();
    if !(8..=72).contains(&n) || der[0] != 0x30 || der[1] as usize != n - 2 {
        return false;
    }
    let r_len = der[3] as usize;
    if der[2] != 0x02 || r_len == 0 || 5 + r_len >= n {
        return false;
    }
    let s_len = der[5 + r_len] as usize;
    if der[4 + r_len] != 0x02 || s_len == 0 || r_len + s_len + 6 != n {
        return false;
    }
    let canonical = |b: &[u8]| b[0] & 0x80 == 0 && !(b.len() > 1 && b[0] == 0x00 && b[1] & 0x80 == 0);
    canonical(&der[4..4 + r_len]) && canonical(&der[6 + r_len..])
}

/// N-197: why `OP_CHECKSIG` would ABORT the whole script on these operands, or
/// `None` when it would run and push a boolean. Mirrors `@bsv/sdk` `Spend`'s
/// `checkSignatureEncoding` then `checkPublicKeyEncoding` (version-1 rules): a
/// non-empty signature must be strict DER (BIP66) with a low S; the public key
/// -- checked even when the signature is empty -- must be 33 bytes behind
/// 0x02/0x03 or 65 bytes behind 0x04 and decode to a curve point. An empty
/// signature, or a well-formed one that does not verify, is not an encoding
/// abort (`Spend` has no NULLFAIL; it pushes false); the `checkSig` call site
/// applies NULLFAIL after verification (N-198). A non-empty signature is in
/// checksig format, DER followed by exactly one sighash-type byte, as `Spend`
/// requires: bare DER with no sighash byte aborts (N-255).
/// Operands that are not bytes at all are left to `verify_ecdsa_real`.
fn check_sig_encoding_error(sig_val: &Val, pk_val: &Val) -> Option<&'static str> {
    let sig = val_to_bytes(sig_val)?;
    let pk = val_to_bytes(pk_val)?;
    if !sig.is_empty() {
        if sig.len() < 2 || sig.len() != sig[1] as usize + 3 {
            return Some("the signature is not strict DER");
        }
        let der = &sig[..sig.len() - 1];
        if !is_strict_der_signature(der) {
            return Some("the signature is not strict DER");
        }
        let r_len = der[3] as usize;
        let s_bytes = &der[6 + r_len..];
        let first_nz = s_bytes.iter().position(|&b| b != 0);
        let low_s = match first_nz {
            None => false,
            Some(i) => {
                let s = &s_bytes[i..];
                s.len() < 32 || (s.len() == 32 && s <= &SECP256K1_HALF_N[..])
            }
        };
        if !low_s {
            return Some("the signature does not have a low S value");
        }
    }
    let shape_ok = match pk.first() {
        Some(0x02) | Some(0x03) => pk.len() == 33,
        Some(0x04) => pk.len() == 65,
        _ => false,
    };
    if !shape_ok {
        return Some("the public key is not a 33-byte compressed or 65-byte uncompressed key");
    }
    if VerifyingKey::from_sec1_bytes(&pk).is_err() {
        return Some("the public key is not a point on secp256k1");
    }
    None
}

/// Verify an ECDSA signature against a 32-byte sighash digest using `k256`
/// secp256k1. Pubkey is SEC1 (compressed 33 bytes or uncompressed 65 bytes);
/// signature is DER with an optional trailing sighash type byte stripped.
/// Returns `false` on any decode error so the enclosing assert fires (and
/// surfaces as `AssertionFailureError`, not a verify-error propagated to
/// the caller). The `checkSig` call site first applies
/// `check_sig_encoding_error` and aborts on a malformed encoding, as
/// `OP_CHECKSIG` does (N-197); so does `checkMultiSig`, per examined pair
/// (N-259).
///
/// Note on the digest: ECDSA-verifies against the supplied `sighash`
/// directly, with no extra SHA-256 layer. This mirrors the on-chain
/// `OP_CHECKSIG` semantic (sig is signed over the BIP-143 sighash, the
/// VM ECDSA-verifies sig against that 32-byte digest), and matches the
/// cross-tier real-crypto fixture convention used by every SDK driver.
fn verify_ecdsa_real(sig_val: &Val, pk_val: &Val, sighash: &[u8; 32]) -> bool {
    let sig_bytes = match val_to_bytes(sig_val) { Some(b) => b, None => return false };
    let pk_bytes  = match val_to_bytes(pk_val)  { Some(b) => b, None => return false };
    let der = strip_sighash_byte(&sig_bytes);
    let sig = match K256Signature::from_der(der) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let vk = match VerifyingKey::from_sec1_bytes(&pk_bytes) {
        Ok(k) => k,
        Err(_) => return false,
    };
    vk.verify_prehash(sighash.as_ref(), &sig).is_ok()
}

/// N-259: `OP_CHECKMULTISIG` as `@bsv/sdk` `Spend` runs it over the compiled
/// layout `0 <sig1..sigN> N <pk1..pkM> M`. The LAST signature is examined
/// against the LAST key first and both lists are walked toward the first. Each
/// examined pair passes the N-197 encoding gates first and a malformed one
/// aborts (a pair never reached is never checked); a signature that verifies
/// consumes its key, a key is consumed either way, and the check fails once
/// fewer keys remain than signatures. N > M aborts, as in `Spend`. NULLFAIL
/// (BIP146, N-198): a failing check with ANY non-empty signature aborts on a
/// node (`Spend` has no NULLFAIL); only an all-empty one yields `false`.
///
/// Returns `Some(result)`, or `None` where the script aborts. Operands that
/// are not arrays yield `Some(false)`.
fn verify_multi_sig_real(sigs: &Val, pks: &Val, sighash: &[u8; 32]) -> Option<bool> {
    let (sigs, pks) = match (sigs, pks) {
        (Val::Array(s), Val::Array(p)) => (s, p),
        _ => return Some(false),
    };
    if sigs.len() > pks.len() {
        return None;
    }
    let non_empty = |v: &Val| val_to_bytes(v).is_some_and(|b| !b.is_empty());
    let mut nsigs = sigs.len();
    let mut nkeys = pks.len();
    let mut success = true;
    while success && nsigs > 0 {
        let (sig, pk) = (&sigs[nsigs - 1], &pks[nkeys - 1]);
        if check_sig_encoding_error(sig, pk).is_some() {
            return None;
        }
        if non_empty(sig) && verify_ecdsa_real(sig, pk, sighash) {
            nsigs -= 1;
        }
        nkeys -= 1;
        if nsigs > nkeys {
            success = false; // fewer keys left than signatures
        }
    }
    if !success && sigs.iter().any(non_empty) {
        return None;
    }
    Some(success)
}

/// Verify that `SHA256(SHA256(preimage)) == sighash` — the on-chain
/// `OP_PUSH_TX` semantic for `checkPreimage`.
fn verify_preimage_real(preimage_val: &Val, sighash: &[u8; 32]) -> bool {
    let pre_bytes = match val_to_bytes(preimage_val) { Some(b) => b, None => return false };
    let first = Sha256::digest(&pre_bytes);
    let second = Sha256::digest(&first);
    let actual: &[u8] = &second[..];
    actual == &sighash[..]
}

// ---------------------------------------------------------------------------
// Hash helpers
// ---------------------------------------------------------------------------

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let mut i = 0;
    while i + 2 <= hex.len() {
        if let Ok(b) = u8::from_str_radix(&hex[i..i + 2], 16) {
            bytes.push(b);
        }
        i += 2;
    }
    bytes
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hash_fn_sha256(hex: &str) -> Val {
    let data = hex_to_bytes(hex);
    let result = Sha256::digest(&data);
    Val::Bytes(bytes_to_hex(&result))
}

fn hash_fn_hash256(hex: &str) -> Val {
    let data = hex_to_bytes(hex);
    let first = Sha256::digest(&data);
    let second = Sha256::digest(&first);
    Val::Bytes(bytes_to_hex(&second))
}

fn hash_fn_hash160(hex: &str) -> Val {
    let data = hex_to_bytes(hex);
    let sha = Sha256::digest(&data);
    let ripe = Ripemd160::digest(&sha);
    Val::Bytes(bytes_to_hex(&ripe))
}

fn hash_fn_ripemd160(hex: &str) -> Val {
    let data = hex_to_bytes(hex);
    let result = Ripemd160::digest(&data);
    Val::Bytes(bytes_to_hex(&result))
}

// ---------------------------------------------------------------------------
// Numeric encoding helpers
// ---------------------------------------------------------------------------

/// `num2bin(n, byte_len)` — exactly what OP_NUM2BIN computes (NEW-013).
///
/// The order of the two steps below is load-bearing. This used to set the sign
/// bit on the last MAGNITUDE byte and pad zeros AFTER it, so `num2bin(-1, 2)`
/// produced `8100` while the script produces `0180`. The result is the bytes
/// the SDK puts in the call transaction, so the wrong order built continuations
/// the deployed script rejects — and six of the seven SDKs shared the mistake,
/// which is why tier-vs-tier parity never caught it.
///
/// The engine pads FIRST and then puts the sign bit on the new most-significant
/// byte.
fn num2bin_hex(n: i64, byte_len: usize) -> String {
    // 1. Minimal BSV script-number encoding: little-endian magnitude with the
    //    sign in bit 7 of the top byte, growing one byte when magnitude data
    //    already occupies that bit.
    let negative = n < 0;
    let mut abs = if negative { (n as i128).unsigned_abs() } else { n as u128 };

    let mut bytes: Vec<u8> = Vec::new();
    while abs > 0 {
        bytes.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if !bytes.is_empty() {
        let last = bytes.len() - 1;
        if bytes[last] & 0x80 != 0 {
            bytes.push(if negative { 0x80 } else { 0x00 });
        } else if negative {
            bytes[last] |= 0x80;
        }
    }

    // 2a. Field too narrow for the value: OP_NUM2BIN rejects this outright
    //     ("impossible encoding"). The interpreter keeps its historical
    //     truncation rather than growing a new failure mode here; an
    //     equal-length encoding is already final and needs no sign-bit move.
    if bytes.len() >= byte_len {
        bytes.truncate(byte_len);
        return bytes_to_hex(&bytes);
    }

    // 2b. Padded: lift the sign bit off the magnitude, zero-extend, and
    //     re-apply it to the byte that is now most significant.
    let mut sign_bit = 0u8;
    if !bytes.is_empty() {
        let last = bytes.len() - 1;
        sign_bit = bytes[last] & 0x80;
        bytes[last] &= 0x7f;
    }
    while bytes.len() < byte_len {
        bytes.push(0x00);
    }
    if sign_bit != 0 {
        bytes[byte_len - 1] |= 0x80;
    }

    bytes_to_hex(&bytes)
}

fn bin2num_i64(hex: &str) -> i64 {
    if hex.is_empty() {
        return 0;
    }
    let mut bytes = hex_to_bytes(hex);
    if bytes.is_empty() {
        return 0;
    }

    let negative = bytes[bytes.len() - 1] & 0x80 != 0;
    if negative {
        let last = bytes.len() - 1;
        bytes[last] &= 0x7f;
    }

    let mut result: i64 = 0;
    for i in (0..bytes.len()).rev() {
        result = (result << 8) | bytes[i] as i64;
    }

    if negative { -result } else { result }
}

// ---------------------------------------------------------------------------
// JSON field helpers
// ---------------------------------------------------------------------------

fn str_field(value: &serde_json::Value, field: &str) -> String {
    value.get(field).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

fn str_array_field(value: &serde_json::Value, field: &str) -> Vec<String> {
    value.get(field)
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_anf(methods: Vec<ANFMethod>) -> ANFProgram {
        ANFProgram {
            contract_name: "Test".to_string(),
            properties: vec![
                ANFProperty {
                    name: "count".to_string(),
                    prop_type: "bigint".to_string(),
                    readonly: false,
                    initial_value: None,
                },
            ],
            methods,
        }
    }

    fn make_increment_method() -> ANFMethod {
        // Simulates: this.count = this.count + 1
        ANFMethod {
            name: "increment".to_string(),
            params: vec![],
            is_public: true,
            body: vec![
                ANFBinding {
                    name: "_t0".to_string(),
                    value: serde_json::json!({ "kind": "load_prop", "name": "count" }),
                },
                ANFBinding {
                    name: "_t1".to_string(),
                    value: serde_json::json!({ "kind": "load_const", "value": 1 }),
                },
                ANFBinding {
                    name: "_t2".to_string(),
                    value: serde_json::json!({
                        "kind": "bin_op",
                        "op": "+",
                        "left": "_t0",
                        "right": "_t1",
                    }),
                },
                ANFBinding {
                    name: "_t3".to_string(),
                    value: serde_json::json!({
                        "kind": "update_prop",
                        "name": "count",
                        "value": "_t2",
                    }),
                },
            ],
        }
    }

    #[test]
    fn test_increment() {
        let anf = make_anf(vec![make_increment_method()]);
        let mut state = HashMap::new();
        state.insert("count".to_string(), SdkValue::Int(0));

        let result = compute_new_state(&anf, "increment", &state, &HashMap::new(), &[]).unwrap();
        assert_eq!(result.get("count"), Some(&SdkValue::Int(1)));
    }

    #[test]
    fn test_increment_twice() {
        let anf = make_anf(vec![make_increment_method()]);
        let mut state = HashMap::new();
        state.insert("count".to_string(), SdkValue::Int(5));

        let result = compute_new_state(&anf, "increment", &state, &HashMap::new(), &[]).unwrap();
        assert_eq!(result.get("count"), Some(&SdkValue::Int(6)));
    }

    // Byte-array (on-chain OP_AND/OP_OR/OP_XOR/OP_INVERT/OP_LSHIFT/OP_RSHIFT)
    // semantics for bigint bitwise/shift. The interpreter models script
    // numbers as i64 but must agree byte-for-byte with the deployed script:
    // ops act on the operands' minimal script-number bytes, NOT their numeric
    // value. AND/OR/XOR abort on length mismatch; shifts abort on a negative
    // count. Mirrors packages/runar-testing vm/utils scriptNumber* helpers.
    /// F-0199: the byte-op helpers against the shared table of native integer
    /// operators, which was derived on @bsv/sdk Spend and cross-checked on
    /// go-sdk. Proves every single byte-op row whose operands fit i64.
    #[test]
    fn f0199_byte_ops_match_the_shared_script_table() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../runar-zig/src/fixtures/f0199-native-operators-onchain.json"
        ))
        .unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mut checked = 0;
        for row in doc["rows"].as_array().unwrap() {
            let rpn: Vec<&str> = row["rpn"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
            let (op, args) = rpn.split_last().unwrap();
            let Ok(args) = args.iter().map(|t| t.parse::<i64>()).collect::<Result<Vec<_>, _>>() else {
                continue;
            };
            let a = encode_script_num(args[0]);
            let got = match *op {
                "not" => Ok(script_num_invert_bytes(&a)),
                "shl" => script_num_shift_bytes("<<", &a, args[1]),
                "shr" => script_num_shift_bytes(">>", &a, args[1]),
                "and" => script_num_bitwise_bytes("&", &a, &encode_script_num(args[1])),
                "or" => script_num_bitwise_bytes("|", &a, &encode_script_num(args[1])),
                "xor" => script_num_bitwise_bytes("^", &a, &encode_script_num(args[1])),
                _ => continue,
            }
            .map_or("abort".to_string(), |b| b.iter().map(|x| format!("{x:02x}")).collect());
            assert_eq!(got, row["bytes"].as_str().unwrap(), "{rpn:?}");
            checked += 1;
        }
        assert!(checked > 80, "only {checked} rows");
    }

    #[test]
    fn test_bitwise_shift_byte_array_semantics() {
        fn bin(op: &str, a: i64, b: i64) -> Result<i64, ()> {
            eval_bin_op(op, &Val::Int(a), &Val::Int(b), "").map(|v| v.to_i64())
        }
        fn inv(a: i64) -> i64 {
            eval_unary_op("~", &Val::Int(a), "").to_i64()
        }

        // Shifts operate on bytes, not value.
        assert_eq!(bin("<<", 255, 1), Ok(254)); // NOT 510
        assert_eq!(bin("<<", 256, 1), Ok(512));
        assert_eq!(bin("<<", 5, 3), Ok(40));
        assert_eq!(bin(">>", 32, 3), Ok(4));
        assert_eq!(bin(">>", 255, 1), Ok(-127));

        // Invert flips the script-number bytes, not native !n.
        assert_eq!(inv(5), -122); // NOT -6
        assert_eq!(inv(255), -32512);
        assert_eq!(inv(0), 0);

        // AND/OR/XOR on equal-length operands.
        assert_eq!(bin("&", 5, 3), Ok(1));
        assert_eq!(bin("&", -1, 5), Ok(1)); // NOT 5

        // Aborts: length mismatch or negative shift fail the spend.
        assert_eq!(bin("&", 255, 1), Err(()));
        assert_eq!(bin("|", 7, 0), Err(()));
        assert_eq!(bin("<<", 5, -1), Err(()));
    }

    // --- CHAINED byte-array semantics (issue: shift/bitwise result is a
    // fixed-length, possibly NON-minimal byte array on-chain; a following
    // length-sensitive op must see those real bytes, not the re-minimized
    // numeric value). These pin the funds-relevant divergences the byte-
    // threading fix closes. Mirrors the TS SDK anf-interpreter fix. ---

    fn b(name: &str, value: serde_json::Value) -> ANFBinding {
        ANFBinding { name: name.to_string(), value }
    }

    /// Build a single-method contract with `body`, run it in lenient mode over
    /// a `count = 0` starting state, and return the merged state (or the abort
    /// error). The body is expected to `update_prop count = <expr result>`.
    fn run_expr(body: Vec<ANFBinding>) -> Result<HashMap<String, SdkValue>, String> {
        let anf = make_anf(vec![ANFMethod {
            name: "run".to_string(),
            params: vec![],
            is_public: true,
            body,
        }]);
        let mut state = HashMap::new();
        state.insert("count".to_string(), SdkValue::Int(0));
        compute_new_state(&anf, "run", &state, &HashMap::new(), &[])
    }

    /// `(2 << 8) | 5`: on-chain OP_LSHIFT leaves [0x00], and
    /// OP_OR([0x00],[0x05]) = [0x05] -> 5. The buggy path re-minimized 0 to
    /// empty, so OP_OR saw a length mismatch and aborted. Must return 5.
    #[test]
    fn test_chained_shift_then_or_returns_5() {
        let result = run_expr(vec![
            b("a", serde_json::json!({ "kind": "load_const", "value": 2 })),
            b("bb", serde_json::json!({ "kind": "load_const", "value": 8 })),
            b("sh", serde_json::json!({ "kind": "bin_op", "op": "<<", "left": "a", "right": "bb" })),
            b("c", serde_json::json!({ "kind": "load_const", "value": 5 })),
            b("r", serde_json::json!({ "kind": "bin_op", "op": "|", "left": "sh", "right": "c" })),
            b("_", serde_json::json!({ "kind": "update_prop", "name": "count", "value": "r" })),
        ])
        .expect("(2<<8)|5 must not abort");
        assert_eq!(result.get("count"), Some(&SdkValue::Int(5)));
    }

    /// `(1 << 8) & 0`: on-chain OP_AND([0x00], []) is a length mismatch -> the
    /// spend aborts. The buggy path computed `0 & 0 = 0` and returned 0
    /// (funds-loss). Must abort.
    #[test]
    fn test_chained_shift_then_and_zero_aborts() {
        let result = run_expr(vec![
            b("a", serde_json::json!({ "kind": "load_const", "value": 1 })),
            b("bb", serde_json::json!({ "kind": "load_const", "value": 8 })),
            b("sh", serde_json::json!({ "kind": "bin_op", "op": "<<", "left": "a", "right": "bb" })),
            b("z", serde_json::json!({ "kind": "load_const", "value": 0 })),
            b("r", serde_json::json!({ "kind": "bin_op", "op": "&", "left": "sh", "right": "z" })),
            b("_", serde_json::json!({ "kind": "update_prop", "name": "count", "value": "r" })),
        ]);
        assert!(result.is_err(), "((1<<8)&0) must abort, got {:?}", result);
    }

    /// The byte helper carries the on-chain OP_AND "same length" diagnostic
    /// that makes the abort above a length-mismatch, not a value miscompute.
    #[test]
    fn test_bitwise_bytes_same_length_message() {
        let err = script_num_bitwise_bytes("&", &[0x00], &[]).unwrap_err();
        assert!(err.contains("same length"), "unexpected message: {}", err);
    }

    /// `~(2 << 8)`: OP_INVERT([0x00]) = [0xff] -> -127. The buggy path inverted
    /// the minimal empty encoding of 0 -> 0.
    #[test]
    fn test_chained_shift_then_invert_returns_neg127() {
        let result = run_expr(vec![
            b("a", serde_json::json!({ "kind": "load_const", "value": 2 })),
            b("bb", serde_json::json!({ "kind": "load_const", "value": 8 })),
            b("sh", serde_json::json!({ "kind": "bin_op", "op": "<<", "left": "a", "right": "bb" })),
            b("r", serde_json::json!({ "kind": "unary_op", "op": "~", "operand": "sh" })),
            b("_", serde_json::json!({ "kind": "update_prop", "name": "count", "value": "r" })),
        ])
        .expect("~(2<<8) must not abort");
        assert_eq!(result.get("count"), Some(&SdkValue::Int(-127)));
    }

    /// `(256 << 8) & 256`: OP_LSHIFT([0x00,0x01],8) = [0x01,0x00] (len 2), and
    /// OP_AND([0x01,0x00],[0x00,0x01]) = [0x00,0x00] -> 0. The buggy path
    /// re-minimized the shift result to 1 ([0x01], len 1) and aborted on the
    /// length mismatch with 256's 2-byte encoding. Must return 0.
    #[test]
    fn test_chained_two_byte_shift_then_and_returns_0() {
        let result = run_expr(vec![
            b("a", serde_json::json!({ "kind": "load_const", "value": 256 })),
            b("bb", serde_json::json!({ "kind": "load_const", "value": 8 })),
            b("sh", serde_json::json!({ "kind": "bin_op", "op": "<<", "left": "a", "right": "bb" })),
            b("c", serde_json::json!({ "kind": "load_const", "value": 256 })),
            b("r", serde_json::json!({ "kind": "bin_op", "op": "&", "left": "sh", "right": "c" })),
            b("_", serde_json::json!({ "kind": "update_prop", "name": "count", "value": "r" })),
        ])
        .expect("(256<<8)&256 must not abort");
        assert_eq!(result.get("count"), Some(&SdkValue::Int(0)));
    }

    // --- ALIAS threading (NEW-006). A binding whose value IS another
    // binding's stack slot — the `load_const "@ref:<temp>"` every local rebind
    // lowers to, an `if` adopting its taken arm's last value, a `loop` adopting
    // its body's — must carry that slot's real stack bytes. Otherwise the next
    // length-sensitive op re-minimizes the aliased value and diverges from the
    // deployed script. Mirrors the TS SDK's `aliasScriptBytes`. ---

    /// PROPAGATE: `let m0 = 2 << 8; m0 | 5`. The shift leaves a NON-minimal
    /// 1-byte [0x00]; the rebind aliases that slot, so OP_OR([0x00],[0x05]) = 5.
    /// Without the alias copy the `|` re-minimizes 0 to empty and aborts on the
    /// length mismatch.
    #[test]
    fn test_alias_carries_shift_bytes_then_or_returns_5() {
        let result = run_expr(vec![
            b("a", serde_json::json!({ "kind": "load_const", "value": 2 })),
            b("bb", serde_json::json!({ "kind": "load_const", "value": 8 })),
            b("sh", serde_json::json!({ "kind": "bin_op", "op": "<<", "left": "a", "right": "bb" })),
            // `let m0 = <sh>` — the alias every local binding/rebind lowers to.
            b("m0", serde_json::json!({ "kind": "load_const", "value": "@ref:sh" })),
            b("c", serde_json::json!({ "kind": "load_const", "value": 5 })),
            b("r", serde_json::json!({ "kind": "bin_op", "op": "|", "left": "m0", "right": "c" })),
            b("_", serde_json::json!({ "kind": "update_prop", "name": "count", "value": "r" })),
        ])
        .expect("(2<<8) aliased then |5 must not abort");
        assert_eq!(result.get("count"), Some(&SdkValue::Int(5)));
    }

    /// CLEAR: `let m0 = 2 << 8; m0 = 300; m0 & 255`. The second rebind aliases a
    /// freshly pushed minimal 300 ([0x2c,0x01]), so OP_AND with 255
    /// ([0xff,0x00]) = [0x2c,0x00] = 44.
    ///
    /// HONEST NOTE: this PASSES against the unfixed interpreter (nothing ever
    /// keys the side map by an alias's own name today). It is the guard that
    /// forces the alias to CLEAR as well as copy: a copy-ONLY fix leaves the
    /// dead 1-byte [0x00] from the shift under `m0` and reads it as the width
    /// of a slot that now holds [0x2c,0x01], which is the worse failure mode.
    #[test]
    fn test_alias_clears_stale_bytes_on_rebind_then_and_returns_44() {
        let result = run_expr(vec![
            b("a", serde_json::json!({ "kind": "load_const", "value": 2 })),
            b("bb", serde_json::json!({ "kind": "load_const", "value": 8 })),
            b("sh", serde_json::json!({ "kind": "bin_op", "op": "<<", "left": "a", "right": "bb" })),
            b("m0", serde_json::json!({ "kind": "load_const", "value": "@ref:sh" })),
            // `m0 = 300` — same binding name, now aliasing a plain constant.
            b("k", serde_json::json!({ "kind": "load_const", "value": 300 })),
            b("m0", serde_json::json!({ "kind": "load_const", "value": "@ref:k" })),
            b("c", serde_json::json!({ "kind": "load_const", "value": 255 })),
            b("r", serde_json::json!({ "kind": "bin_op", "op": "&", "left": "m0", "right": "c" })),
            b("_", serde_json::json!({ "kind": "update_prop", "name": "count", "value": "r" })),
        ])
        .expect("300 & 255 must not abort");
        assert_eq!(result.get("count"), Some(&SdkValue::Int(44)));
    }

    /// PROPAGATE across an `if`: the taken arm's last binding is `2 << 8`, the
    /// `if` node's own binding adopts that slot, and `| 5` must see [0x00].
    #[test]
    fn test_if_result_carries_branch_shift_bytes() {
        let result = run_expr(vec![
            b("t", serde_json::json!({ "kind": "load_const", "value": 1 })),
            b(
                "iff",
                serde_json::json!({
                    "kind": "if",
                    "cond": "t",
                    "then": [
                        { "name": "_a0", "value": { "kind": "load_const", "value": 2 } },
                        { "name": "_a1", "value": { "kind": "load_const", "value": 8 } },
                        { "name": "_a2", "value": { "kind": "bin_op", "op": "<<", "left": "_a0", "right": "_a1" } },
                    ],
                    "else": [],
                }),
            ),
            b("c", serde_json::json!({ "kind": "load_const", "value": 5 })),
            b("r", serde_json::json!({ "kind": "bin_op", "op": "|", "left": "iff", "right": "c" })),
            b("_", serde_json::json!({ "kind": "update_prop", "name": "count", "value": "r" })),
        ])
        .expect("if-result (2<<8) then |5 must not abort");
        assert_eq!(result.get("count"), Some(&SdkValue::Int(5)));
    }

    /// PROPAGATE across a `loop`: the body's last binding is `2 << 8`, the loop
    /// node's own binding adopts that slot, and `| 5` must see [0x00].
    #[test]
    fn test_loop_result_carries_body_shift_bytes() {
        let result = run_expr(vec![
            b(
                "lp",
                serde_json::json!({
                    "kind": "loop",
                    "count": 1,
                    "iterVar": "_i",
                    "body": [
                        { "name": "_b0", "value": { "kind": "load_const", "value": 2 } },
                        { "name": "_b1", "value": { "kind": "load_const", "value": 8 } },
                        { "name": "_b2", "value": { "kind": "bin_op", "op": "<<", "left": "_b0", "right": "_b1" } },
                    ],
                }),
            ),
            b("c", serde_json::json!({ "kind": "load_const", "value": 5 })),
            b("r", serde_json::json!({ "kind": "bin_op", "op": "|", "left": "lp", "right": "c" })),
            b("_", serde_json::json!({ "kind": "update_prop", "name": "count", "value": "r" })),
        ])
        .expect("loop-result (2<<8) then |5 must not abort");
        assert_eq!(result.get("count"), Some(&SdkValue::Int(5)));
    }

    #[test]
    fn test_method_not_found() {
        let anf = make_anf(vec![]);
        let result = compute_new_state(&anf, "nonexistent", &HashMap::new(), &HashMap::new(), &[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_ref_alias() {
        // load_const with @ref: should resolve to the referenced binding
        let anf = make_anf(vec![ANFMethod {
            name: "test".to_string(),
            params: vec![],
            is_public: true,
            body: vec![
                ANFBinding {
                    name: "_t0".to_string(),
                    value: serde_json::json!({ "kind": "load_prop", "name": "count" }),
                },
                ANFBinding {
                    name: "_t1".to_string(),
                    value: serde_json::json!({ "kind": "load_const", "value": "@ref:_t0" }),
                },
                ANFBinding {
                    name: "_t2".to_string(),
                    value: serde_json::json!({ "kind": "load_const", "value": 10 }),
                },
                ANFBinding {
                    name: "_t3".to_string(),
                    value: serde_json::json!({
                        "kind": "bin_op", "op": "+",
                        "left": "_t1", "right": "_t2",
                    }),
                },
                ANFBinding {
                    name: "_t4".to_string(),
                    value: serde_json::json!({
                        "kind": "update_prop", "name": "count", "value": "_t3",
                    }),
                },
            ],
        }]);

        let mut state = HashMap::new();
        state.insert("count".to_string(), SdkValue::Int(7));

        let result = compute_new_state(&anf, "test", &state, &HashMap::new(), &[]).unwrap();
        assert_eq!(result.get("count"), Some(&SdkValue::Int(17)));
    }

    #[test]
    fn test_if_branch() {
        // if (count > 0) { count = count - 1 } else { count = count + 1 }
        let anf = make_anf(vec![ANFMethod {
            name: "test".to_string(),
            params: vec![],
            is_public: true,
            body: vec![
                ANFBinding {
                    name: "_t0".to_string(),
                    value: serde_json::json!({ "kind": "load_prop", "name": "count" }),
                },
                ANFBinding {
                    name: "_t1".to_string(),
                    value: serde_json::json!({ "kind": "load_const", "value": 0 }),
                },
                ANFBinding {
                    name: "_cond".to_string(),
                    value: serde_json::json!({
                        "kind": "bin_op", "op": ">",
                        "left": "_t0", "right": "_t1",
                    }),
                },
                ANFBinding {
                    name: "_if".to_string(),
                    value: serde_json::json!({
                        "kind": "if",
                        "cond": "_cond",
                        "then": [
                            { "name": "_a0", "value": { "kind": "load_prop", "name": "count" } },
                            { "name": "_a1", "value": { "kind": "load_const", "value": 1 } },
                            { "name": "_a2", "value": { "kind": "bin_op", "op": "-", "left": "_a0", "right": "_a1" } },
                            { "name": "_a3", "value": { "kind": "update_prop", "name": "count", "value": "_a2" } },
                        ],
                        "else": [
                            { "name": "_b0", "value": { "kind": "load_prop", "name": "count" } },
                            { "name": "_b1", "value": { "kind": "load_const", "value": 1 } },
                            { "name": "_b2", "value": { "kind": "bin_op", "op": "+", "left": "_b0", "right": "_b1" } },
                            { "name": "_b3", "value": { "kind": "update_prop", "name": "count", "value": "_b2" } },
                        ],
                    }),
                },
            ],
        }]);

        // count > 0: take then branch → decrement
        let mut state = HashMap::new();
        state.insert("count".to_string(), SdkValue::Int(5));
        let result = compute_new_state(&anf, "test", &state, &HashMap::new(), &[]).unwrap();
        assert_eq!(result.get("count"), Some(&SdkValue::Int(4)));

        // count == 0: take else branch → increment
        let mut state2 = HashMap::new();
        state2.insert("count".to_string(), SdkValue::Int(0));
        let result2 = compute_new_state(&anf, "test", &state2, &HashMap::new(), &[]).unwrap();
        assert_eq!(result2.get("count"), Some(&SdkValue::Int(1)));
    }

    #[test]
    fn test_hash_functions() {
        // sha256 of empty input
        let result = hash_fn_sha256("");
        assert!(matches!(result, Val::Bytes(ref s) if s.len() == 64));

        // hash256 of empty input
        let result = hash_fn_hash256("");
        assert!(matches!(result, Val::Bytes(ref s) if s.len() == 64));

        // hash160 of empty input
        let result = hash_fn_hash160("");
        assert!(matches!(result, Val::Bytes(ref s) if s.len() == 40));

        // ripemd160 of empty input
        let result = hash_fn_ripemd160("");
        assert!(matches!(result, Val::Bytes(ref s) if s.len() == 40));
    }

    #[test]
    fn test_num2bin_bin2num_roundtrip() {
        assert_eq!(num2bin_hex(42, 4), "2a000000");
        assert_eq!(bin2num_i64("2a000000"), 42);

        assert_eq!(num2bin_hex(-1, 1), "81");
        assert_eq!(bin2num_i64("81"), -1);

        assert_eq!(num2bin_hex(0, 4), "00000000");
        assert_eq!(bin2num_i64("00000000"), 0);
    }

    #[test]
    fn test_skips_implicit_params() {
        let anf = ANFProgram {
            contract_name: "Test".to_string(),
            properties: vec![ANFProperty {
                name: "count".to_string(),
                prop_type: "bigint".to_string(),
                readonly: false,
                initial_value: None,
            }],
            methods: vec![ANFMethod {
                name: "add".to_string(),
                params: vec![
                    ANFParam { name: "amount".to_string(), param_type: "bigint".to_string() },
                    ANFParam { name: "_changePKH".to_string(), param_type: "Ripemd160".to_string() },
                    ANFParam { name: "_changeAmount".to_string(), param_type: "bigint".to_string() },
                    ANFParam { name: "txPreimage".to_string(), param_type: "SigHashPreimage".to_string() },
                ],
                is_public: true,
                body: vec![
                    ANFBinding {
                        name: "_t0".to_string(),
                        value: serde_json::json!({ "kind": "load_prop", "name": "count" }),
                    },
                    ANFBinding {
                        name: "_t1".to_string(),
                        value: serde_json::json!({ "kind": "load_param", "name": "amount" }),
                    },
                    ANFBinding {
                        name: "_t2".to_string(),
                        value: serde_json::json!({
                            "kind": "bin_op", "op": "+",
                            "left": "_t0", "right": "_t1",
                        }),
                    },
                    ANFBinding {
                        name: "_t3".to_string(),
                        value: serde_json::json!({
                            "kind": "update_prop", "name": "count", "value": "_t2",
                        }),
                    },
                ],
            }],
        };

        let mut state = HashMap::new();
        state.insert("count".to_string(), SdkValue::Int(10));
        let mut args = HashMap::new();
        args.insert("amount".to_string(), SdkValue::Int(5));

        let result = compute_new_state(&anf, "add", &state, &args, &[]).unwrap();
        assert_eq!(result.get("count"), Some(&SdkValue::Int(15)));
    }

    #[test]
    fn test_deserialize_anf_program() {
        let json = r#"{
            "contractName": "Counter",
            "properties": [
                { "name": "count", "type": "bigint", "readonly": false }
            ],
            "methods": [
                {
                    "name": "increment",
                    "params": [],
                    "isPublic": true,
                    "body": [
                        { "name": "_t0", "value": { "kind": "load_prop", "name": "count" } }
                    ]
                }
            ]
        }"#;
        let anf: ANFProgram = serde_json::from_str(json).unwrap();
        assert_eq!(anf.contract_name, "Counter");
        assert_eq!(anf.properties.len(), 1);
        assert_eq!(anf.methods.len(), 1);
        assert_eq!(anf.methods[0].body.len(), 1);
    }

    /// Readonly deploy-time fields must be available in method arithmetic.
    ///
    /// Reproduces a bug where `self.strike_price` (readonly, set at deploy via
    /// constructor args, no compile-time initialValue) evaluated to 0 in
    /// state-mutating methods. The ANF interpreter's environment only contained
    /// mutable fields from `current_state`, missing readonly fields entirely.
    #[test]
    fn test_readonly_constructor_field_in_arithmetic() {
        // Build the ANF from JSON (same format as artifact.anf)
        let json = r#"{
            "contractName": "Settlement",
            "properties": [
                { "name": "strikePrice", "type": "bigint", "readonly": true },
                { "name": "runningTotal", "type": "bigint", "readonly": false }
            ],
            "methods": [{
                "name": "advanceEpoch",
                "params": [{ "name": "delta", "type": "bigint" }],
                "isPublic": true,
                "body": [
                    { "name": "_t0", "value": { "kind": "load_prop", "name": "strikePrice" } },
                    { "name": "_t1", "value": { "kind": "load_prop", "name": "runningTotal" } },
                    { "name": "_t2", "value": { "kind": "bin_op", "op": "*", "left": "_t0", "right": "delta" } },
                    { "name": "_t3", "value": { "kind": "bin_op", "op": "+", "left": "_t1", "right": "_t2" } },
                    { "name": "_t4", "value": { "kind": "update_prop", "name": "runningTotal", "value": "_t3" } }
                ]
            }]
        }"#;
        let anf: ANFProgram = serde_json::from_str(json).unwrap();

        // Mutable state: runningTotal = 1000
        let mut state = HashMap::new();
        state.insert("runningTotal".to_string(), SdkValue::Int(1000));

        // Constructor args in declaration order: [strikePrice=75000, runningTotal=0]
        let constructor_args = vec![
            SdkValue::Int(75000),  // strikePrice (readonly, deploy-time)
            SdkValue::Int(0),      // runningTotal (mutable, initial)
        ];

        let mut args = HashMap::new();
        args.insert("delta".to_string(), SdkValue::Int(2500));

        // Expected: runningTotal = 1000 + 75000 * 2500 = 187,501,000
        let result = compute_new_state(&anf, "advanceEpoch", &state, &args, &constructor_args).unwrap();
        assert_eq!(
            result.get("runningTotal"),
            Some(&SdkValue::Int(187_501_000)),
            "readonly field strikePrice (75000) must be available in method arithmetic"
        );
    }

    /// Verify the bug existed — without constructor_args, readonly fields evaluate to 0.
    #[test]
    fn test_readonly_field_without_constructor_args_is_zero() {
        let json = r#"{
            "contractName": "Settlement",
            "properties": [
                { "name": "strikePrice", "type": "bigint", "readonly": true },
                { "name": "runningTotal", "type": "bigint", "readonly": false }
            ],
            "methods": [{
                "name": "advanceEpoch",
                "params": [{ "name": "delta", "type": "bigint" }],
                "isPublic": true,
                "body": [
                    { "name": "_t0", "value": { "kind": "load_prop", "name": "strikePrice" } },
                    { "name": "_t1", "value": { "kind": "load_prop", "name": "runningTotal" } },
                    { "name": "_t2", "value": { "kind": "bin_op", "op": "*", "left": "_t0", "right": "delta" } },
                    { "name": "_t3", "value": { "kind": "bin_op", "op": "+", "left": "_t1", "right": "_t2" } },
                    { "name": "_t4", "value": { "kind": "update_prop", "name": "runningTotal", "value": "_t3" } }
                ]
            }]
        }"#;
        let anf: ANFProgram = serde_json::from_str(json).unwrap();

        let mut state = HashMap::new();
        state.insert("runningTotal".to_string(), SdkValue::Int(1000));
        let mut args = HashMap::new();
        args.insert("delta".to_string(), SdkValue::Int(2500));

        // Empty constructor_args — strikePrice falls through to Undefined → 0
        let result = compute_new_state(&anf, "advanceEpoch", &state, &args, &[]).unwrap();
        // Without fix: 1000 + 0 * 2500 = 1000 (strikePrice treated as 0)
        assert_eq!(
            result.get("runningTotal"),
            Some(&SdkValue::Int(1000)),
            "without constructor_args, readonly field defaults to 0 (pre-fix behavior)"
        );
    }
}

#[cfg(test)]
mod real_crypto_tests {
    //! Smoke-tests for `execute_on_chain_authoritative`. The deterministic
    //! test vectors are the same `sighash`/`sig`/`pubKey` triple used by
    //! `conformance/anf-interpreter/inputs/real-crypto-p2pkh-pass.json` and
    //! the TS / Java / Zig real-crypto fixtures, so a pass here means the
    //! fixture round-trips cleanly through the Rust SDK.
    use super::*;

    /// Pass fixture: pubKey is the secp256k1 compressed pubkey for the
    /// deterministic test priv key; sig is the canonical DER signature
    /// produced by RFC 6979 ECDSA-sign(sighash, priv) — signed against
    /// the raw 32-byte sighash with no extra hashing, matching the on-chain
    /// `OP_CHECKSIG` semantic. Mirrors
    /// `conformance/anf-interpreter/inputs/real-crypto-p2pkh-pass.json`.
    #[test]
    fn execute_on_chain_authoritative_passes_basic_p2pkh_fixture() {
        let sig_hex = "3045022100c82dc77c9c740a2e7e299898290e1d3586221bcbce0bfc308dad201abeaa8617022026ad5a69f741e6da936ac2cd7e099daff6b1d6f88703e41dc2955c66ccb6f5b7";
        let pk_hex = "02057ffc2b5e380939f86a29693fe6561883c4cce0ec89f215ae417dcdd1fdaa41";
        let sighash_hex = "66f605fe8c48e394c387cf4e64e859926168637caeafe8e98347232a33244588";

        let mut sighash = [0u8; 32];
        sighash.copy_from_slice(&hex_to_bytes_strict(sighash_hex).unwrap());

        let sig = Val::Bytes(sig_hex.to_string());
        let pk = Val::Bytes(pk_hex.to_string());
        assert!(verify_ecdsa_real(&sig, &pk, &sighash));
    }

    /// Fail fixture: same sig + pubKey but sighash is all-zeros, so the
    /// signature does NOT verify; `verify_ecdsa_real` returns false (which
    /// trips the enclosing `assert` and yields `AssertionFailureError`).
    #[test]
    fn execute_on_chain_authoritative_fails_for_wrong_sighash() {
        let sig_hex = "3045022100c82dc77c9c740a2e7e299898290e1d3586221bcbce0bfc308dad201abeaa8617022026ad5a69f741e6da936ac2cd7e099daff6b1d6f88703e41dc2955c66ccb6f5b7";
        let pk_hex = "02057ffc2b5e380939f86a29693fe6561883c4cce0ec89f215ae417dcdd1fdaa41";

        let sig = Val::Bytes(sig_hex.to_string());
        let pk = Val::Bytes(pk_hex.to_string());
        let zero_sighash = [0u8; 32];
        assert!(!verify_ecdsa_real(&sig, &pk, &zero_sighash));
    }

    /// `from_hex` rejects malformed hex and wrong-length inputs.
    #[test]
    fn on_chain_crypto_context_from_hex_validates_input() {
        assert!(OnChainCryptoContext::from_hex("66f605fe8c48e394c387cf4e64e859926168637caeafe8e98347232a33244588").is_ok());
        assert!(OnChainCryptoContext::from_hex("00").is_err());
        assert!(OnChainCryptoContext::from_hex("zz").is_err());
        assert!(OnChainCryptoContext::from_hex("00112233").is_err());
    }

    // NEW-013 — `num2bin` sign-bit placement.
    //
    // The ANF interpreter models what the DEPLOYED SCRIPT computes. For
    // negative values it used to set the sign bit on the last MAGNITUDE byte
    // and pad zeros AFTER it, so `num2bin(-1, 2)` came out `8100` where
    // OP_NUM2BIN yields `0180`. Those bytes go into the call transaction, so a
    // legal method built a continuation the script rejects.
    //
    // Every expectation below is the output of OP_NUM2BIN on the real
    // `@bsv/sdk` Spend interpreter, derived by
    // `conformance/anf-interpreter/num2bin-engine-parity.test.ts`, which
    // re-runs the engine live rather than trusting a table. Do NOT re-stamp
    // these from this implementation's own output — that is precisely how six
    // of seven SDKs agreed on the wrong answer.
    #[test]
    fn num2bin_hex_matches_op_num2bin() {
        // (value, width, expected, why)
        let cases: &[(i64, usize, &str, &str)] = &[
            // Negative, padded — the NEW-013 corner. The sign bit belongs on
            // the byte that is most significant AFTER padding, not before it.
            (-1, 2, "0180", "negative padded"),
            (-1, 4, "01000080", "negative padded"),
            (-1, 8, "0100000000000080", "negative padded"),
            (-5, 4, "05000080", "negative padded"),
            (-1000, 4, "e8030080", "negative padded"),
            (-1000, 8, "e803000000000080", "negative padded"),
            (-255, 3, "ff0080", "negative padded"),
            (-256, 3, "000180", "negative padded"),
            // Negative, exact width — the minimal encoding already fills the
            // field, so it is pushed unchanged and the sign bit does not move.
            (-1, 1, "81", "negative exact width"),
            (-127, 1, "ff", "negative exact width"),
            (-1000, 2, "e883", "negative exact width"),
            (-256, 2, "0081", "negative exact width"),
            // Negative, sign-bit carry — the top magnitude byte already uses
            // bit 7, so the minimal encoding grows a byte before padding.
            (-128, 2, "8080", "negative carry, exact width"),
            (-128, 3, "800080", "negative carry, padded"),
            (-128, 8, "8000000000000080", "negative carry, padded"),
            (-32768, 3, "008080", "negative carry, exact width"),
            (-32768, 4, "00800080", "negative carry, padded"),
            // Positive at the same widths — must be untouched by the fix.
            (1, 1, "01", "positive exact width"),
            (1, 2, "0100", "positive padded"),
            (1, 8, "0100000000000000", "positive padded"),
            (1000, 2, "e803", "positive exact width"),
            (1000, 4, "e8030000", "positive padded"),
            (1000, 8, "e803000000000000", "positive padded"),
            (127, 1, "7f", "positive exact width"),
            (128, 2, "8000", "positive carry, exact width"),
            (128, 3, "800000", "positive carry, padded"),
            (255, 2, "ff00", "positive carry, exact width"),
            // Zero — an all-zero field, no sign bit anywhere.
            (0, 1, "00", "zero"),
            (0, 4, "00000000", "zero"),
            (0, 8, "0000000000000000", "zero"),
        ];

        for (n, width, want, why) in cases {
            assert_eq!(
                &num2bin_hex(*n, *width),
                want,
                "num2bin({}, {}) [{}]",
                n,
                width,
                why
            );
        }

        // Non-vacuity: this table only earns its keep if it can see the pre-fix
        // answer. `8100` is exactly what this function used to return.
        assert_ne!(
            num2bin_hex(-1, 2),
            "8100",
            "num2bin_hex regressed to the pre-fix sign-bit placement"
        );
    }

    // bin2num is the interpreter's own inverse, so a round-trip proves only
    // self-consistency — it held throughout the bug. Kept as a smoke test; it
    // is explicitly NOT the evidence.
    #[test]
    fn num2bin_hex_round_trip_is_smoke_test_only() {
        for n in [-1000i64, -128, -1, 0, 1, 128, 1000] {
            let hex = num2bin_hex(n, 8);
            assert_eq!(bin2num_i64(&hex), n, "round trip of {} through {}", n, hex);
        }
    }

    // N-275 — `Val::from_sdk` mapped `SdkValue::Array(_)` to `Val::Undefined`,
    // so a caller passing a PRE-BUILT sig/pk list as a method arg (as the TS
    // reference's `anf-interpreter-real-crypto.spec.ts` "passes when both
    // sigs verify against a 2-of-2 pubkey set" case does — `{ sigs: [sig1,
    // sig2], pks: [pk1, pk2] }`, a plain array value, not an `array_literal`
    // ANF binding) never reached `Val::Array` at all: the `sigs`/`pks`
    // params landed in `env` as `Undefined`, `verify_multi_sig_real` saw
    // non-Array operands and returned `Some(false)` (its documented
    // "operands that are not arrays yield `Some(false)`" case), and a VALID
    // multisig got rejected by the enclosing `assert` — fail-closed, but
    // wrong: TS and Java accept exactly this call shape.
    //
    // This test drives `execute_on_chain_authoritative` directly with
    // `args["sigs"]` / `args["pks"]` as `SdkValue::Array(..)` (mirroring how
    // an SDK caller passes a pre-built list through `call()`), for a 2-of-3
    // multisig: two real ECDSA signatures (over the method's sighash) by the
    // first two of three keys, supplied in ascending key order — the same
    // order `OP_CHECKMULTISIG` / `verify_multi_sig_real` require.
    //
    // What it proves: a method param whose arg value is `SdkValue::Array`
    // (built outside the ANF body, never through an `array_literal`
    // binding) reaches `checkMultiSig` as a real `Val::Array` and a valid
    // 2-of-3 signature set is accepted, matching the TS reference — and
    // (second assertion) that the elements are mapped THROUGH in order, not
    // that any array makes `checkMultiSig` true: reversing `sigs` to
    // `[sig2, sig1]` against the same `pks` makes the walk compare sig1
    // against pk3 then pk2 (neither matches), so `nsigs(2) > nkeys(1)` and
    // the call aborts (`None` from `verify_multi_sig_real`) exactly as it
    // would for a genuinely wrong signature set.
    // What it does not prove: `array_literal`-built lists (N-259, already
    // covered elsewhere), NULLFAIL/abort behavior for malformed array
    // elements, or `FixedArray` state-field flattening (a different, already
    // -working path that never constructs `SdkValue::Array` at this layer —
    // `contract.rs::encode_arg` panics on an unflattened `SdkValue::Array`,
    // so one can never reach here from that path).
    #[test]
    fn execute_on_chain_authoritative_accepts_2_of_3_multisig_passed_as_array_args() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        fn key_from_byte(last: u8) -> SigningKey {
            let mut bytes = [0u8; 32];
            bytes[31] = last;
            SigningKey::from_bytes(&bytes.into()).unwrap()
        }

        // DER plus a 0x41 sighash-type byte: on-chain mode aborts on bare
        // DER, as OP_CHECKSIG does (N-255).
        fn sign_der_hex(key: &SigningKey, sighash: &[u8; 32]) -> String {
            let (sig, _): (K256Signature, k256::ecdsa::RecoveryId) =
                key.sign_prehash(sighash).unwrap();
            format!("{}41", bytes_to_hex(sig.to_der().as_bytes()))
        }

        let digest = Sha256::digest(b"N-275-multisig-args-test");
        let mut sighash = [0u8; 32];
        sighash.copy_from_slice(&digest);

        let key1 = key_from_byte(1);
        let key2 = key_from_byte(2);
        let key3 = key_from_byte(3);
        let sig1 = sign_der_hex(&key1, &sighash);
        let sig2 = sign_der_hex(&key2, &sighash);
        let pk1 = bytes_to_hex(&key1.verifying_key().to_sec1_bytes());
        let pk2 = bytes_to_hex(&key2.verifying_key().to_sec1_bytes());
        let pk3 = bytes_to_hex(&key3.verifying_key().to_sec1_bytes());

        // unlock(sigs, pks): assert(checkMultiSig(sigs, pks)); value = 1.
        let anf = ANFProgram {
            contract_name: "MultisigGuard".to_string(),
            properties: vec![ANFProperty {
                name: "value".to_string(),
                prop_type: "bigint".to_string(),
                readonly: false,
                initial_value: None,
            }],
            methods: vec![ANFMethod {
                name: "unlock".to_string(),
                params: vec![
                    ANFParam { name: "sigs".to_string(), param_type: "Sig[]".to_string() },
                    ANFParam { name: "pks".to_string(), param_type: "PubKey[]".to_string() },
                ],
                is_public: true,
                body: vec![
                    ANFBinding {
                        name: "sigsArg".to_string(),
                        value: serde_json::json!({ "kind": "load_param", "name": "sigs" }),
                    },
                    ANFBinding {
                        name: "pksArg".to_string(),
                        value: serde_json::json!({ "kind": "load_param", "name": "pks" }),
                    },
                    ANFBinding {
                        name: "msigOk".to_string(),
                        value: serde_json::json!({
                            "kind": "call",
                            "func": "checkMultiSig",
                            "args": ["sigsArg", "pksArg"],
                        }),
                    },
                    ANFBinding {
                        name: "assertMsig".to_string(),
                        value: serde_json::json!({ "kind": "assert", "value": "msigOk" }),
                    },
                    ANFBinding {
                        name: "one".to_string(),
                        value: serde_json::json!({ "kind": "load_const", "value": 1 }),
                    },
                    ANFBinding {
                        name: "upd".to_string(),
                        value: serde_json::json!({
                            "kind": "update_prop",
                            "name": "value",
                            "value": "one",
                        }),
                    },
                ],
            }],
        };

        let mut state = HashMap::new();
        state.insert("value".to_string(), SdkValue::Int(0));

        let mut args = HashMap::new();
        args.insert(
            "sigs".to_string(),
            SdkValue::Array(vec![
                SdkValue::Bytes(sig1.clone()),
                SdkValue::Bytes(sig2.clone()),
            ]),
        );
        args.insert(
            "pks".to_string(),
            SdkValue::Array(vec![
                SdkValue::Bytes(pk1.clone()),
                SdkValue::Bytes(pk2.clone()),
                SdkValue::Bytes(pk3.clone()),
            ]),
        );

        let ctx = OnChainCryptoContext { sighash, artifact: None };

        let (new_state, _, _) =
            execute_on_chain_authoritative(&anf, "unlock", &state, &args, &[], &ctx).expect(
                "a valid 2-of-3 multisig passed via args (SdkValue::Array) must be accepted",
            );
        assert_eq!(new_state.get("value"), Some(&SdkValue::Int(1)));

        // Non-vacuity: the elements are mapped THROUGH in order, not just
        // "any array makes checkMultiSig true". Reversing `sigs` to
        // `[sig2, sig1]` against the same `pks` breaks the ascending-order
        // requirement `OP_CHECKMULTISIG` / `verify_multi_sig_real` enforce
        // (sig1 is examined against pk3 then pk2, neither matches, so
        // `nsigs(2) > nkeys(1)`), and must abort rather than succeed.
        let mut reversed_args = HashMap::new();
        reversed_args.insert(
            "sigs".to_string(),
            SdkValue::Array(vec![SdkValue::Bytes(sig2), SdkValue::Bytes(sig1)]),
        );
        reversed_args.insert(
            "pks".to_string(),
            SdkValue::Array(vec![
                SdkValue::Bytes(pk1),
                SdkValue::Bytes(pk2),
                SdkValue::Bytes(pk3),
            ]),
        );
        // Aborts at the `checkMultiSig` call binding itself (`msigOk`), not
        // the enclosing `assert` — `verify_multi_sig_real` returning `None`
        // short-circuits straight to `Err` (see the `"call"` dispatch arm).
        let err = execute_on_chain_authoritative(&anf, "unlock", &state, &reversed_args, &[], &ctx)
            .expect_err("reversed sig order must not satisfy checkMultiSig");
        assert_eq!(err.binding_name, "msigOk");
    }
}
