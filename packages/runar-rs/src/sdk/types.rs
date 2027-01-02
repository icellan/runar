//! Core types for the Rúnar deployment SDK.

use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use super::anf_interpreter::ANFProgram;
use super::signer::Signer;

/// A shared signer used to sign the P2PKH funding (and terminal fee) inputs of
/// a deploy/call tx (issue #134). A thin `Arc<dyn Signer>` newtype so the option
/// structs keep deriving `Debug`/`Clone`/`Default` even though `Signer` is not
/// `Debug`. Deref to `&dyn Signer` at the sign sites.
#[derive(Clone)]
pub struct FundingSigner(pub Arc<dyn Signer>);

impl FundingSigner {
    /// Borrow the inner signer as a trait object.
    pub fn as_signer(&self) -> &dyn Signer {
        self.0.as_ref()
    }
}

impl std::fmt::Debug for FundingSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FundingSigner(<signer>)")
    }
}

impl<S: Signer + 'static> From<Arc<S>> for FundingSigner {
    fn from(s: Arc<S>) -> Self {
        FundingSigner(s)
    }
}

// ---------------------------------------------------------------------------
// Transaction types
// ---------------------------------------------------------------------------

/// A parsed Bitcoin transaction (data shape for get_transaction return).
#[derive(Debug, Clone)]
pub struct TransactionData {
    pub txid: String,
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub locktime: u32,
    pub raw: Option<String>,
}

/// Backward compatibility alias.
pub type Transaction = TransactionData;

/// A transaction input.
#[derive(Debug, Clone)]
pub struct TxInput {
    pub txid: String,
    pub output_index: u32,
    pub script: String,
    pub sequence: u32,
}

/// A transaction output.
#[derive(Debug, Clone)]
pub struct TxOutput {
    pub satoshis: i64,
    pub script: String,
}

/// An unspent transaction output.
#[derive(Debug, Clone)]
pub struct Utxo {
    pub txid: String,
    pub output_index: u32,
    pub satoshis: i64,
    pub script: String,
}

// ---------------------------------------------------------------------------
// Option types
// ---------------------------------------------------------------------------

/// Options for deploying a contract.
#[derive(Debug, Clone, Default)]
pub struct DeployOptions {
    pub satoshis: i64,
    pub change_address: Option<String>,
    /// The signer whose coins fund the deploy (issue #134). The SDK looks up the
    /// funding UTXOs at this signer's address and signs those inputs with it.
    /// `change_address` is then required: the SDK does not guess who gets the
    /// change (F-0072). `None` → the connected signer.
    pub funding_signer: Option<FundingSigner>,
    /// Builtins the caller accepts despite the compiler not claiming they are
    /// sound (R-062). Required — naming each one — when the artifact declares
    /// `unsound_primitives`; ignored otherwise.
    pub acknowledge_unsound: Vec<String>,
}

/// Options for calling a contract method.
#[derive(Debug, Clone, Default)]
pub struct CallOptions {
    /// Satoshis for the next output (stateful contracts).
    pub satoshis: Option<i64>,
    pub change_address: Option<String>,
    /// New state values for the continuation output (stateful contracts).
    pub new_state: Option<HashMap<String, SdkValue>>,
    /// Multiple continuation outputs for multi-output methods (e.g., transfer).
    /// When provided, replaces the single continuation output from `new_state`.
    pub outputs: Option<Vec<OutputSpec>>,
    /// Additional contract UTXOs as inputs (e.g., merge, swap).
    /// Each input is signed with the same method and args as the primary call,
    /// with OP_PUSH_TX and Sig auto-computed per input.
    pub additional_contract_inputs: Option<Vec<Utxo>>,
    /// Per-input args for additional contract inputs. When provided,
    /// `additional_contract_input_args[i]` overrides args for
    /// `additional_contract_inputs[i]`. Sig params (Auto) are still auto-computed.
    pub additional_contract_input_args: Option<Vec<Vec<SdkValue>>>,
    /// Override the public key used for the change output (hex-encoded).
    /// Defaults to the signer's public key.
    pub change_pub_key: Option<String>,
    /// Terminal outputs for methods that verify exact output structure via
    /// extractOutputHash(). When set, the transaction is built with ONLY
    /// the contract UTXO as input (no funding inputs, no change output).
    /// The fee comes from the contract balance. The contract is considered
    /// fully spent after this call (currentUtxo becomes None).
    pub terminal_outputs: Option<Vec<TerminalOutput>>,
    /// Optional explicit override for data outputs emitted via
    /// `this.addDataOutput(...)` in the method body. When `None`, the SDK
    /// resolves data outputs automatically by running the ANF interpreter
    /// on the method body (the common case). Pass a non-empty `Vec` to
    /// bypass the interpreter.
    pub data_outputs: Option<Vec<ContractDataOutput>>,
    /// Override the call tx's nLockTime field. Defaults to `None` → SDK uses
    /// `0` (legacy behavior, preserves existing contracts). Set to `Some(height)`
    /// for contracts that assert `extractLocktime(preimage) >= deadline`
    /// (e.g., auction `close`/`claim` methods). Threaded through to both the
    /// non-terminal (`build_call_transaction_ext`) and terminal call-tx
    /// build sites.
    pub locktime: Option<u32>,
    /// Override the nSequence written onto EVERY input of the call tx (issue
    /// #131). Zero-config defaults: when `locktime` is set and non-zero,
    /// sequence defaults to `0xfffffffe` (non-final, so consensus actually
    /// enforces nLockTime); otherwise it stays `0xffffffff` (final, legacy).
    /// Set explicitly only for RBF or custom relative-locktime scenarios.
    /// Threaded through the non-terminal and terminal call-tx build sites.
    pub sequence: Option<u32>,
    /// Cap the number of P2PKH funding inputs added to a non-terminal call tx
    /// (issue #133). Funding is chosen by smallest-sufficient, largest-first
    /// selection (the same `select_utxos` strategy deploy uses). If covering
    /// the outputs + fee would need more than this many inputs, the call
    /// returns an error rather than silently sweeping the wallet. `None` → no
    /// cap.
    pub max_funding_inputs: Option<usize>,
    /// The signer whose coins fund the call (issue #134). The SDK looks up the
    /// funding UTXOs at this signer's address and signs those inputs (and
    /// `fee_utxo`) with it. `change_address` is then required, unless
    /// `terminal_outputs` is set: that call has no change output (F-0072). The
    /// covenant of a stateful method pays the change to that address too, so
    /// `change_pub_key` is not needed. The method's own `Sig` args are still
    /// signed by the connected signer. `None` → the connected signer.
    pub funding_signer: Option<FundingSigner>,
    /// A single plain P2PKH UTXO added to a TERMINAL call tx purely to pay the
    /// miner fee (issue #118). A true terminal method pays out the full contract
    /// balance, so fee would be 0 and ARC rejects; the covenant asserts its exact
    /// output set, so no change output can absorb a fee. The fee input is added
    /// BEFORE the OP_PUSH_TX preimage is computed (so hashPrevouts covers it) and
    /// is consumed entirely as fee — no change output is created. Signed with
    /// `funding_signer` ?? the connected signer. The covenant's output
    /// assertions are untouched — only the input side grows.
    pub fee_utxo: Option<Utxo>,
    /// F-0071: a call with `terminal_outputs` has no change output, so all input
    /// value above the outputs is miner fee. The call is refused when that fee
    /// is above max(50,000 sats, 10 * the fee estimate at the provider's rate,
    /// or at 100 sat/KB if that is higher). Set this to pay such a fee on
    /// purpose.
    pub allow_high_fee: bool,
}

/// A data output entry — hex-encoded script + satoshis — for the
/// `CallOptions::data_outputs` fallback API. Same shape as
/// `calling::ContractOutput` but kept in this module so callers can
/// construct options without importing from `calling`.
#[derive(Debug, Clone)]
pub struct ContractDataOutput {
    pub script: String,
    pub satoshis: i64,
}

/// Specification for an exact output in a terminal method call.
#[derive(Debug, Clone)]
pub struct TerminalOutput {
    pub script_hex: String,
    pub satoshis: i64,
}

/// Specification for a single continuation output in multi-output calls.
#[derive(Debug, Clone)]
pub struct OutputSpec {
    pub satoshis: i64,
    pub state: HashMap<String, SdkValue>,
}

// ---------------------------------------------------------------------------
// Artifact types (deserialized from JSON)
// ---------------------------------------------------------------------------

/// A compiled Rúnar contract artifact.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunarArtifact {
    pub version: String,
    pub contract_name: String,
    /// Base class the source contract extends. Authoritative stateful signal
    /// for the issue-#42/#44 terminal sighash subscript trim: a
    /// StatefulSmartContract with zero mutable fields still needs the trim
    /// even though `state_fields` is empty. Older artifacts omit it.
    #[serde(default)]
    pub parent_class: Option<String>,
    pub abi: Abi,
    pub script: String,
    /// Human-readable disassembly of `script`, as the compiler emits it.
    ///
    /// Carried so opcode-level questions can be asked WITHOUT substring-probing
    /// the hex: `script.contains("9b")` matches any byte pair anywhere, push
    /// data included, and even straddles two adjacent opcodes' nibbles. The
    /// issue #106 OR-CHECKSIG gate needs a real answer (see
    /// `is_likely_or_checksig`), and after NEW-014 that question is "does this
    /// script branch around an OP_CHECKSIG", which no coarse hex probe can
    /// answer. Optional: older artifacts, and any producer that omits it, still
    /// deserialize.
    #[serde(default)]
    pub asm: Option<String>,
    #[serde(default)]
    pub state_fields: Option<Vec<StateField>>,
    #[serde(default)]
    pub constructor_slots: Option<Vec<ConstructorSlot>>,
    #[serde(default)]
    pub code_sep_index_slots: Option<Vec<CodeSepIndexSlot>>,
    /// N-051 -- `verify_code_part_len` length fields whose value is only known
    /// at deploy time. The SDK writes the deployed code-part length into each
    /// one (see `patch_code_part_len_slots`). Absent when every pin is exact.
    #[serde(default)]
    pub code_part_len_slots: Option<Vec<CodePartLenSlot>>,
    #[serde(default, rename = "codeSeparatorIndex")]
    pub code_separator_index: Option<usize>,
    #[serde(default, rename = "codeSeparatorIndices")]
    pub code_separator_indices: Option<Vec<usize>>,
    #[serde(default)]
    pub anf: Option<ANFProgram>,
    /// Builtins this script reaches that the compiler does not claim are sound
    /// (R-062). Absent on every ordinary artifact; see
    /// `sdk/unsound_primitives.rs`.
    #[serde(default)]
    pub unsound_primitives: Option<Vec<String>>,
    /// PQ-F1: constructor params passed directly as a post-quantum verifier's
    /// public key, with the exact byte length each needs. `RunarContract::new`
    /// refuses a wrong-length value. Absent on artifacts without PQ keys.
    #[serde(default)]
    pub pq_pub_key_params: Option<Vec<PqPubKeyParam>>,
    /// F-0204: which part of the locking script each Sig and SigHashPreimage
    /// param is checked against. Absent in artifacts written before the field
    /// existed; `call` and `prepare_call` then infer it as before.
    #[serde(default)]
    pub script_code_params: Option<Vec<ScriptCodeParam>>,
    /// F-0204: for a method whose Sig params cover different parts, the Sig
    /// params that one path checks together.
    #[serde(default)]
    pub script_code_paths: Option<Vec<ScriptCodePath>>,
    /// Lean 4 proof certificate attached by `runarVerify` / `--verify-lean`.
    #[serde(default)]
    pub lean_certificate: Option<LeanCertificate>,
}

/// Lean 4 proof certificate attached to a `RunarArtifact`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanCertificate {
    pub theorem: String,
    pub deployment: String,
    pub fold: String,
    pub compiler_axioms: i64,
    #[serde(rename = "nativeDecideInTCB")]
    pub native_decide_in_tcb: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_sha256: Option<String>,
}

/// One entry of `RunarArtifact::script_code_params`: `separator` is the
/// position in `code_separator_indices` of the last OP_CODESEPARATOR executed
/// before the check of `param`, -1 when none was (the whole script), -2 when
/// the param is checked against more than one part (no single digest covers it).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct ScriptCodeParam {
    pub method: String,
    pub param: String,
    pub separator: i64,
}

/// One entry of `RunarArtifact::script_code_paths`. Empty `params`: which Sigs
/// are checked together is not known.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct ScriptCodePath {
    pub method: String,
    pub params: Vec<String>,
}

/// One entry of `RunarArtifact::pq_pub_key_params` (PQ-F1): `index` is the
/// param's position in abi.constructor.params, `scheme` the verifier builtin.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct PqPubKeyParam {
    pub index: usize,
    pub name: String,
    pub scheme: String,
    pub length: usize,
}

/// The ABI (Application Binary Interface) of a contract.
#[derive(Debug, Clone, Deserialize)]
pub struct Abi {
    pub constructor: AbiConstructor,
    pub methods: Vec<AbiMethod>,
}

/// The constructor portion of an ABI.
#[derive(Debug, Clone, Deserialize)]
pub struct AbiConstructor {
    pub params: Vec<AbiParam>,
}

/// A method in the ABI.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbiMethod {
    pub name: String,
    pub params: Vec<AbiParam>,
    pub is_public: bool,
    #[serde(default)]
    pub is_terminal: Option<bool>,
    /// Unlocking script is prefixed with `_codePart` (issue #100).
    #[serde(default)]
    pub uses_code_part: Option<bool>,
    /// Issue #123: the BIP-143 sighash type this method's preimage/covenant is
    /// built under (from a `@sighash` directive), e.g. `0x43` for SINGLE|FORKID.
    /// Absent = default `ALL|FORKID` (0x41); the SDK falls back to 0x41.
    #[serde(default)]
    pub sig_hash_type: Option<i64>,
}

/// A parameter in the ABI.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AbiParam {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: String,
    /// Metadata for expanded FixedArray params. Never set today because
    /// FixedArray is not a legal method/constructor param type, but the
    /// field exists for forward compatibility with auto-generated
    /// constructors that may propagate markers.
    #[serde(default)]
    pub fixed_array: Option<FixedArrayInfo>,
}

/// FixedArray metadata on a state field or ABI param. Present only for
/// state fields that represent an expanded (possibly nested) FixedArray.
/// `synthetic_names` is the flat leaf list in declaration order; the SDK
/// uses it to flatten/unflatten nested Vec/array values.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixedArrayInfo {
    pub element_type: String,
    pub length: usize,
    pub synthetic_names: Vec<String>,
}

/// A state field definition.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StateField {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: String,
    /// Declaration position among ALL (expanded) properties, initialized
    /// ones included. Ordering only: it is not a constructor-argument
    /// position (F-0182).
    pub index: usize,
    /// F-0182: position in `abi.constructor.params` of the argument that
    /// seeds this field at deploy. The compiler sets it exactly when
    /// `initial_value` is absent. Signed so an out-of-range negative value
    /// reaches the seeding check and is refused there; a non-integer JSON
    /// value (`1.5`, `"0"`) is refused at load by serde.
    #[serde(default)]
    pub ctor_param_index: Option<i64>,
    /// Compile-time default value for properties with initializers.
    /// When artifacts are loaded via plain JSON.parse (without a BigInt
    /// reviver), BigInt values appear as strings with an "n" suffix
    /// (e.g. `"0n"`, `"1000n"`).
    #[serde(default)]
    pub initial_value: Option<serde_json::Value>,
    /// Metadata for expanded FixedArray state fields. When present, the
    /// field represents a (possibly nested) array; `fixed_array.length`
    /// and `fixed_array.element_type` describe the outer shape, and
    /// `fixed_array.synthetic_names` enumerates the flattened leaf
    /// property names in declaration order.
    #[serde(default)]
    pub fixed_array: Option<FixedArrayInfo>,
    /// #244: no public method can change this field, so every continuation
    /// the contract builds carries the value over. `false` means "may change,
    /// or not known". It says nothing about raw or data outputs.
    #[serde(default)]
    pub invariant: bool,
}

/// A constructor slot mapping parameter index to byte offset in the script.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConstructorSlot {
    pub param_index: usize,
    pub byte_offset: usize,
    /// When set, the exact number of bytes every deployment pushes at this
    /// slot (`matches_artifact` checks it).
    #[serde(default)]
    pub fixed_value_byte_length: Option<usize>,
}

/// A codeSepIndex slot describing where a codeSeparatorIndex placeholder
/// (OP_0) resides in the template script. The SDK substitutes these at
/// deployment time with the adjusted codeSeparatorIndex value that accounts
/// for constructor arg expansion.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeSepIndexSlot {
    pub byte_offset: usize,
    pub code_sep_index: usize,
}

/// N-051 -- a `verify_code_part_len` length field the SDK patches at deploy
/// time with the deployed code-part length (4 bytes, little-endian).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodePartLenSlot {
    /// Byte offset, in the TEMPLATE script, of the first of the 4 length bytes
    /// (the byte after the `04` push opcode).
    pub byte_offset: usize,
}

// ---------------------------------------------------------------------------
// SDK value type
// ---------------------------------------------------------------------------

/// A value that can be passed to or read from the SDK.
#[derive(Debug, Clone, PartialEq)]
pub enum SdkValue {
    /// An integer (maps to Bitcoin Script numbers).
    Int(i64),
    /// An arbitrary-precision integer for values that exceed i64 range.
    BigInt(num_bigint::BigInt),
    /// A boolean value.
    Bool(bool),
    /// Hex-encoded byte data.
    Bytes(String),
    /// Placeholder for auto-computed Sig or PubKey params.
    /// Pass this as an arg to `call()` for params of type `Sig` or `PubKey` —
    /// the SDK will compute the real value from the signer.
    Auto,
    /// Producer-side marker for the deliberately-empty branch of an
    /// OR-CHECKSIG method (issue #106). Encodes as `OP_0` (a single `0x00`
    /// byte, i.e. an empty signature push) and is SKIPPED by the auto-sig
    /// signing pass — no signature is ever computed for this slot. Pass it for
    /// the non-matching `checkSig(sig, pk)` branch so BIP146 NULLFAIL is
    /// satisfied (the failing CHECKSIG sees an empty sig and returns false
    /// instead of aborting). Coexists with `Auto` at the same call:
    /// `[Auto, EmptySig]` signs only the Auto slot.
    EmptySig,
    /// A (possibly nested) array of values. Used for FixedArray state
    /// fields. The SDK flattens this into positional scalar slots keyed
    /// by `fixed_array.synthetic_names` when serializing state.
    Array(Vec<SdkValue>),
}

impl SdkValue {
    /// Convert to i64. Works for Int and BigInt (if within range).
    /// Panics if the value is not numeric or exceeds i64 range.
    pub fn as_int(&self) -> i64 {
        match self {
            SdkValue::Int(n) => *n,
            SdkValue::BigInt(n) => {
                use num_bigint::ToBigInt;
                let min = i64::MIN.to_bigint().unwrap();
                let max = i64::MAX.to_bigint().unwrap();
                if *n >= min && *n <= max {
                    // Safe to convert: value fits in i64
                    n.to_string().parse::<i64>().unwrap()
                } else {
                    panic!("SdkValue::as_int: BigInt value {} exceeds i64 range", n)
                }
            }
            _ => panic!("SdkValue::as_int called on non-numeric variant"),
        }
    }

    /// Convert to bool, panicking if not a Bool variant.
    pub fn as_bool(&self) -> bool {
        match self {
            SdkValue::Bool(b) => *b,
            _ => panic!("SdkValue::as_bool called on non-Bool variant"),
        }
    }

    /// Convert to hex string, panicking if not a Bytes variant.
    pub fn as_bytes(&self) -> &str {
        match self {
            SdkValue::Bytes(s) => s,
            _ => panic!("SdkValue::as_bytes called on non-Bytes variant"),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Utxo
    // -----------------------------------------------------------------------

    #[test]
    fn utxo_creation_and_field_access() {
        let utxo = Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: "76a914".to_string(),
        };
        assert_eq!(utxo.txid, "aa".repeat(32));
        assert_eq!(utxo.output_index, 0);
        assert_eq!(utxo.satoshis, 100_000);
        assert_eq!(utxo.script, "76a914");
    }

    #[test]
    fn utxo_clone() {
        let utxo = Utxo {
            txid: "bb".repeat(32),
            output_index: 1,
            satoshis: 50_000,
            script: "51".to_string(),
        };
        let cloned = utxo.clone();
        assert_eq!(cloned.txid, utxo.txid);
        assert_eq!(cloned.output_index, utxo.output_index);
        assert_eq!(cloned.satoshis, utxo.satoshis);
        assert_eq!(cloned.script, utxo.script);
    }

    // -----------------------------------------------------------------------
    // TransactionData
    // -----------------------------------------------------------------------

    #[test]
    fn transaction_data_construction_defaults() {
        let tx = TransactionData {
            txid: "cc".repeat(32),
            version: 1,
            inputs: vec![],
            outputs: vec![],
            locktime: 0,
            raw: None,
        };
        assert_eq!(tx.txid, "cc".repeat(32));
        assert_eq!(tx.version, 1);
        assert!(tx.inputs.is_empty());
        assert!(tx.outputs.is_empty());
        assert_eq!(tx.locktime, 0);
        assert!(tx.raw.is_none());
    }

    #[test]
    fn transaction_data_with_inputs_and_outputs() {
        let tx = TransactionData {
            txid: "dd".repeat(32),
            version: 1,
            inputs: vec![TxInput {
                txid: "ee".repeat(32),
                output_index: 0,
                script: "00".to_string(),
                sequence: 0xffffffff,
            }],
            outputs: vec![TxOutput {
                satoshis: 75_000,
                script: "76a914".to_string(),
            }],
            locktime: 500_000,
            raw: Some("0100000001...".to_string()),
        };
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.inputs[0].sequence, 0xffffffff);
        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].satoshis, 75_000);
        assert_eq!(tx.locktime, 500_000);
        assert!(tx.raw.is_some());
    }

    // -----------------------------------------------------------------------
    // RunarArtifact deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn runar_artifact_deserialize_minimal() {
        let json = r#"{
            "version": "0.1.0",
            "contractName": "TestContract",
            "abi": {
                "constructor": { "params": [] },
                "methods": []
            },
            "script": "5151"
        }"#;
        let artifact: RunarArtifact = serde_json::from_str(json).unwrap();
        assert_eq!(artifact.version, "0.1.0");
        assert_eq!(artifact.contract_name, "TestContract");
        assert_eq!(artifact.script, "5151");
        assert!(artifact.abi.constructor.params.is_empty());
        assert!(artifact.abi.methods.is_empty());
        assert!(artifact.state_fields.is_none());
        assert!(artifact.constructor_slots.is_none());
        assert!(artifact.code_separator_index.is_none());
    }

    #[test]
    fn runar_artifact_deserialize_with_methods() {
        let json = r#"{
            "version": "0.1.0",
            "contractName": "Counter",
            "abi": {
                "constructor": {
                    "params": [{ "name": "count", "type": "bigint" }]
                },
                "methods": [{
                    "name": "increment",
                    "params": [],
                    "isPublic": true
                }]
            },
            "script": "00ab"
        }"#;
        let artifact: RunarArtifact = serde_json::from_str(json).unwrap();
        assert_eq!(artifact.abi.constructor.params.len(), 1);
        assert_eq!(artifact.abi.constructor.params[0].name, "count");
        assert_eq!(artifact.abi.constructor.params[0].param_type, "bigint");
        assert_eq!(artifact.abi.methods.len(), 1);
        assert_eq!(artifact.abi.methods[0].name, "increment");
        assert!(artifact.abi.methods[0].is_public);
    }

    #[test]
    fn runar_artifact_deserialize_with_state_fields_and_slots() {
        let json = r#"{
            "version": "0.1.0",
            "contractName": "Stateful",
            "abi": {
                "constructor": { "params": [{ "name": "x", "type": "bigint" }] },
                "methods": [{ "name": "update", "params": [], "isPublic": true }]
            },
            "script": "aabb",
            "stateFields": [{ "name": "x", "type": "bigint", "index": 0 }],
            "constructorSlots": [{ "paramIndex": 0, "byteOffset": 5 }],
            "codeSeparatorIndex": 10,
            "codeSeparatorIndices": [10, 20]
        }"#;
        let artifact: RunarArtifact = serde_json::from_str(json).unwrap();
        let sf = artifact.state_fields.as_ref().unwrap();
        assert_eq!(sf.len(), 1);
        assert_eq!(sf[0].name, "x");
        assert_eq!(sf[0].index, 0);
        let cs = artifact.constructor_slots.as_ref().unwrap();
        assert_eq!(cs.len(), 1);
        assert_eq!(cs[0].param_index, 0);
        assert_eq!(cs[0].byte_offset, 5);
        assert_eq!(artifact.code_separator_index, Some(10));
        assert_eq!(artifact.code_separator_indices, Some(vec![10, 20]));
    }

    // -----------------------------------------------------------------------
    // SdkValue
    // -----------------------------------------------------------------------

    #[test]
    fn sdk_value_int() {
        let v = SdkValue::Int(42);
        assert_eq!(v.as_int(), 42);
    }

    #[test]
    fn sdk_value_bool() {
        let v = SdkValue::Bool(true);
        assert!(v.as_bool());
    }

    #[test]
    fn sdk_value_bytes() {
        let v = SdkValue::Bytes("deadbeef".to_string());
        assert_eq!(v.as_bytes(), "deadbeef");
    }

    #[test]
    fn sdk_value_auto() {
        let v = SdkValue::Auto;
        assert_eq!(v, SdkValue::Auto);
    }

    #[test]
    fn sdk_value_empty_sig() {
        // Issue #106: EmptySig is a distinct unit variant from Auto/Bytes.
        let v = SdkValue::EmptySig;
        assert_eq!(v, SdkValue::EmptySig);
        assert_ne!(SdkValue::EmptySig, SdkValue::Auto);
        assert_ne!(SdkValue::EmptySig, SdkValue::Bytes(String::new()));
    }

    #[test]
    #[should_panic(expected = "non-numeric")]
    fn sdk_value_as_int_panics_on_bool() {
        SdkValue::Bool(true).as_int();
    }

    #[test]
    #[should_panic(expected = "non-Bool")]
    fn sdk_value_as_bool_panics_on_int() {
        SdkValue::Int(1).as_bool();
    }

    #[test]
    #[should_panic(expected = "non-Bytes")]
    fn sdk_value_as_bytes_panics_on_int() {
        SdkValue::Int(1).as_bytes();
    }

    #[test]
    fn sdk_value_equality() {
        assert_eq!(SdkValue::Int(5), SdkValue::Int(5));
        assert_ne!(SdkValue::Int(5), SdkValue::Int(6));
        assert_ne!(SdkValue::Int(1), SdkValue::Bool(true));
    }

    // -----------------------------------------------------------------------
    // DeployOptions / CallOptions
    // -----------------------------------------------------------------------

    #[test]
    fn deploy_options_construction() {
        let opts = DeployOptions {
            satoshis: 1000,
            change_address: Some("maddr".to_string()),
            funding_signer: None,
            acknowledge_unsound: vec![],
        };
        assert_eq!(opts.satoshis, 1000);
        assert_eq!(opts.change_address.as_deref(), Some("maddr"));
    }

    #[test]
    fn call_options_default() {
        let opts = CallOptions::default();
        assert!(opts.satoshis.is_none());
        assert!(opts.change_address.is_none());
        assert!(opts.new_state.is_none());
        assert!(opts.outputs.is_none());
        assert!(opts.terminal_outputs.is_none());
    }
}

// ---------------------------------------------------------------------------
// PreparedCall — result of prepare_call()
// ---------------------------------------------------------------------------

/// Result of `prepare_call()` — contains everything needed for external signing
/// and subsequent `finalize_call()`.
///
/// Public fields (`sighash`, `preimage`, `tx_hex`, `sig_indices`) are for
/// external signer coordination. Other fields are opaque internals consumed
/// by `finalize_call()`.
///
/// N-213: there is deliberately NO `op_push_tx_sig` field. Post-BUG-100 the
/// OP_PUSH_TX signature is derived ON-CHAIN from `preimage` —
/// `build_stateful_prefix`'s signature parameter is accepted for call-site
/// compatibility but ignored (see its `let _ = op_sig_hex;` discard), so
/// there was nothing for an external signer to produce or push here. Mirrors
/// F-369's TS fix.
#[derive(Debug, Clone)]
pub struct PreparedCall {
    /// The digest (hex, 32 bytes) of input 0 under BIP-143 ALL|FORKID,
    /// `sha256(sha256(...))`, that the method's user `Sig` argument(s) sign.
    /// External signers ECDSA-sign these 32 bytes DIRECTLY, with no further
    /// hashing.
    /// It is NOT always `hash256(preimage)`: user signatures are ALL|FORKID, so
    /// when the covenant preimage is built under another mode (SIGHASH_SINGLE,
    /// 0x43, is the default for a mutate-only method) the digest is recomputed
    /// over the same transaction under ALL|FORKID and `preimage` cannot be used
    /// to reproduce it. The two are equal only when the covenant preimage is
    /// itself ALL|FORKID and starts after the same OP_CODESEPARATOR as the
    /// Sig's script part (F-0204, artifact `script_code_params`).
    /// F-0083: with no covenant preimage it is still the input-0 ALL|FORKID
    /// digest for the method's Sig(s), or "" when the method executes an
    /// OP_CODESEPARATOR and the artifact does not record the script part
    /// (subscript unknown; fail closed) or has no Sig.
    pub sighash: String,
    /// Full BIP-143 preimage (hex).
    pub preimage: String,
    /// Built transaction hex (P2PKH funding signed, primary contract input uses placeholder sigs).
    pub tx_hex: String,
    /// User-visible arg positions that need external Sig values.
    pub sig_indices: Vec<usize>,

    // Internal fields — consumed by finalize_call()
    pub(crate) method_name: String,
    pub(crate) resolved_args: Vec<SdkValue>,
    pub(crate) method_selector_hex: String,
    pub(crate) is_stateful: bool,
    /// True when the contract extends StatefulSmartContract (from artifact
    /// `parent_class`), independent of whether it has mutable state fields.
    /// Gates the issue-#42/#44 terminal sighash subscript trim.
    pub(crate) parent_stateful: bool,
    pub(crate) is_terminal: bool,
    pub(crate) needs_op_push_tx: bool,
    pub(crate) method_needs_change: bool,
    /// Unlocking script is prefixed with `_codePart` (issue #100).
    pub(crate) method_uses_code_part: bool,
    pub(crate) change_pkh_hex: String,
    pub(crate) change_amount: i64,
    pub(crate) method_needs_new_amount: bool,
    pub(crate) new_amount: i64,
    pub(crate) preimage_index: Option<usize>,
    pub(crate) contract_utxo: Utxo,
    pub(crate) new_locking_script: String,
    pub(crate) new_satoshis: i64,
    pub(crate) has_multi_output: bool,
    pub(crate) contract_outputs: Vec<ContractOutputEntry>,
    pub(crate) code_sep_idx: i64,
    /// Like `code_sep_idx`, for the script part the user Sigs cover (-1 = the
    /// whole script).
    pub(crate) sig_sep_idx: i64,
    /// Pre-resolved intent-intrinsic witness hex (PUSHDATA-encoded
    /// `_prevOutScript_*` followed by `_serialisedOutputs`, ABI order).
    /// Empty when the method has no auto-injected intent params.
    pub(crate) intent_witness_hex: String,
    /// The post-call state (D12 SDK-F1/F2): `prepare_call` leaves the tracked
    /// state untouched and `finalize_call` commits this on a successful
    /// broadcast (also on a retried finalize of the same PreparedCall).
    /// `None` on the terminal path, which does not touch state.
    pub(crate) state_after: Option<HashMap<String, SdkValue>>,
}

/// A contract output entry stored in PreparedCall (script + satoshis).
#[derive(Debug, Clone)]
pub struct ContractOutputEntry {
    pub script: String,
    pub satoshis: i64,
}
