//! Rúnar Artifact -- the final compiled output of a Rúnar compiler.
//!
//! This is what gets consumed by wallets, SDKs, and deployment tooling.

use serde::{Deserialize, Serialize};

use crate::codegen::emit::{
    CodePartLenSlot, CodeSepIndexSlot, ConstructorSlot, RawScriptSpan, SourceMapping,
};
use crate::ir::{ANFBinding, ANFProgram, ANFProperty, ANFSyntheticArrayLevel, ANFValue};
use crate::script_code_params::{script_code_params, ScriptCodeParam, ScriptCodePath};

// ---------------------------------------------------------------------------
// ABI types
// ---------------------------------------------------------------------------

/// Metadata attached to an expanded FixedArray ABI/state entry so the
/// SDK can flatten/unflatten nested JS arrays back into the underlying
/// synthetic scalar slots. Mirrors the TS `fixedArray` annotation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixedArrayAbiInfo {
    #[serde(rename = "elementType")]
    pub element_type: String,
    pub length: usize,
    #[serde(rename = "syntheticNames")]
    pub synthetic_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ABIParam {
    pub name: String,
    #[serde(rename = "type")]
    pub param_type: String,
    #[serde(rename = "fixedArray", skip_serializing_if = "Option::is_none")]
    pub fixed_array: Option<FixedArrayAbiInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ABIConstructor {
    pub params: Vec<ABIParam>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ABIMethod {
    pub name: String,
    pub params: Vec<ABIParam>,
    #[serde(rename = "isPublic")]
    pub is_public: bool,
    #[serde(rename = "isTerminal", skip_serializing_if = "Option::is_none")]
    pub is_terminal: Option<bool>,
    /// Unlocking script is prefixed with `_codePart` (issue #100).
    #[serde(rename = "usesCodePart", skip_serializing_if = "Option::is_none")]
    pub uses_code_part: Option<bool>,
    /// Issue #123: the BIP-143 sighash type this method's preimage/covenant is
    /// built under (from a `@sighash` directive), e.g. `0x43` for SINGLE|FORKID.
    /// Absent = default `ALL|FORKID` (0x41); the SDK falls back to 0x41 so
    /// existing artifacts are unchanged and older SDKs keep working.
    #[serde(rename = "sigHashType", skip_serializing_if = "Option::is_none")]
    pub sig_hash_type: Option<i64>,
    /// F-0901: `"all"` when the method checks its preimage with the
    /// `@bindingVariant all` construction, which only a transaction with
    /// nVersion > 1 can satisfy, so the SDK builds version 2. Absent = default.
    #[serde(rename = "bindingVariant", skip_serializing_if = "Option::is_none")]
    pub binding_variant: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ABI {
    pub constructor: ABIConstructor,
    pub methods: Vec<ABIMethod>,
}

// ---------------------------------------------------------------------------
// State fields
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateField {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: String,
    /// Declaration position among ALL (expanded) properties, initialized
    /// ones included. Ordering only: it is not a constructor-argument
    /// position (F-0182).
    pub index: usize,
    /// F-0182: position in `abi.constructor.params` of the argument that
    /// seeds this field at deploy: its position among the deploy-time
    /// properties (no `initial_value`), the leaves of one FixedArray counted
    /// once (see `ctor_param_index_of`); for source-compiled contracts the
    /// same list constructor slots'
    /// `param_index` also counts. Present exactly when `initial_value` is
    /// absent.
    #[serde(rename = "ctorParamIndex", skip_serializing_if = "Option::is_none")]
    pub ctor_param_index: Option<usize>,
    #[serde(
        rename = "initialValue",
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::ir::serialize_initial_value"
    )]
    pub initial_value: Option<serde_json::Value>,
    #[serde(rename = "fixedArray", skip_serializing_if = "Option::is_none")]
    pub fixed_array: Option<FixedArrayAbiInfo>,
}

// ---------------------------------------------------------------------------
// Source map
// ---------------------------------------------------------------------------

/// Source-level debug mappings (opcode index to source location).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceMapData {
    pub mappings: Vec<SourceMapping>,
}

/// Optional IR snapshots for debugging / conformance checking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IRDebug {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anf: Option<ANFProgram>,
}

/// One entry of the artifact's `pqPubKeyParams` (PQ-F1): constructor param
/// `index` (position in abi.constructor.params) named `name` is passed directly
/// as the public key of the `scheme` verifier, which needs exactly `length`
/// bytes. Field order is part of the cross-tier wire format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqPubKeyParam {
    pub index: usize,
    pub name: String,
    pub scheme: String,
    pub length: usize,
}

/// Public-key length each post-quantum verifier's compiled script splits its
/// pk operand into: WOTS+ pubSeed(32)||pkRoot(32), SLH-DSA PK.seed(n)||PK.root(n).
fn pq_pub_key_bytes(func: &str) -> Option<usize> {
    match func {
        "verifyWOTS" => Some(64),
        "verifyWOTSPlus" => Some(104),
        "verifySLHDSA_SHA2_128s" | "verifySLHDSA_SHA2_128f" => Some(32),
        "verifySLHDSA_SHA2_192s" | "verifySLHDSA_SHA2_192f" => Some(48),
        "verifySLHDSA_SHA2_256s" | "verifySLHDSA_SHA2_256f" => Some(64),
        _ => None,
    }
}

/// PQ-F1: `pqPubKeyParams` from the final ANF, exactly as the TS reference
/// (packages/runar-ir-schema/src/pq-pubkey.ts): every method, nested if / loop
/// bodies, `@ref:` aliases, pk = the verifier call's third arg; kept to
/// constructor params, deduplicated on (name, scheme), sorted by (index, scheme).
pub fn pq_pub_key_params(program: &ANFProgram, ctor_names: &[String]) -> Vec<PqPubKeyParam> {
    use crate::ir::{ANFBinding, ANFValue};
    use std::collections::{HashMap, HashSet};
    fn walk(
        bindings: &[ANFBinding],
        prop_of: &mut HashMap<String, String>,
        ctor_names: &[String],
        seen: &mut HashSet<(String, String)>,
        out: &mut Vec<PqPubKeyParam>,
    ) {
        for b in bindings {
            match &b.value {
                ANFValue::LoadProp { name, .. } => {
                    prop_of.insert(b.name.clone(), name.clone());
                }
                ANFValue::LoadConst { value } => {
                    if let Some(target) = value.as_str().and_then(|s| s.strip_prefix("@ref:")) {
                        if let Some(p) = prop_of.get(target).cloned() {
                            prop_of.insert(b.name.clone(), p);
                        }
                    }
                }
                ANFValue::Call { func, args } => {
                    if let (Some(len), Some(pk)) = (pq_pub_key_bytes(func), args.get(2)) {
                        if let Some(prop) = prop_of.get(pk) {
                            if let Some(index) = ctor_names.iter().position(|n| n == prop) {
                                if seen.insert((prop.clone(), func.clone())) {
                                    out.push(PqPubKeyParam {
                                        index,
                                        name: prop.clone(),
                                        scheme: func.clone(),
                                        length: len,
                                    });
                                }
                            }
                        }
                    }
                }
                ANFValue::If { then, else_branch, .. } => {
                    walk(then, prop_of, ctor_names, seen, out);
                    walk(else_branch, prop_of, ctor_names, seen, out);
                }
                ANFValue::Loop { body, .. } => walk(body, prop_of, ctor_names, seen, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for m in &program.methods {
        let mut prop_of = HashMap::new();
        walk(&m.body, &mut prop_of, ctor_names, &mut seen, &mut out);
    }
    out.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.scheme.cmp(&b.scheme)));
    out
}

// ---------------------------------------------------------------------------
// Top-level artifact
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunarArtifact {
    pub version: String,
    #[serde(rename = "compilerVersion")]
    pub compiler_version: String,
    #[serde(rename = "contractName")]
    pub contract_name: String,
    /// Base class the source contract extends. Authoritative stateful signal
    /// for the issue-#42/#44 terminal sighash subscript trim (a
    /// StatefulSmartContract with zero mutable fields still needs the trim).
    #[serde(rename = "parentClass", skip_serializing_if = "String::is_empty", default)]
    pub parent_class: String,
    pub abi: ABI,
    pub script: String,
    pub asm: String,
    #[serde(rename = "sourceMap", skip_serializing_if = "Option::is_none")]
    pub source_map: Option<SourceMapData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir: Option<IRDebug>,
    #[serde(rename = "stateFields", skip_serializing_if = "Vec::is_empty")]
    pub state_fields: Vec<StateField>,
    #[serde(rename = "constructorSlots", skip_serializing_if = "Vec::is_empty", default)]
    pub constructor_slots: Vec<ConstructorSlot>,
    #[serde(rename = "codeSepIndexSlots", skip_serializing_if = "Vec::is_empty", default)]
    pub code_sep_index_slots: Vec<CodeSepIndexSlot>,
    /// N-051 — deploy-time `verify_code_part_len` length fields. Omitted when
    /// every pin is exact at compile time.
    #[serde(rename = "codePartLenSlots", skip_serializing_if = "Vec::is_empty", default)]
    pub code_part_len_slots: Vec<CodePartLenSlot>,
    #[serde(rename = "codeSeparatorIndex", skip_serializing_if = "Option::is_none")]
    pub code_separator_index: Option<usize>,
    #[serde(rename = "codeSeparatorIndices", skip_serializing_if = "Option::is_none")]
    pub code_separator_indices: Option<Vec<usize>>,
    #[serde(rename = "rawScriptSpans", skip_serializing_if = "Vec::is_empty", default)]
    pub raw_script_spans: Vec<RawScriptSpan>,
    /// PQ-F1: constructor params passed directly as a post-quantum verifier's
    /// public key, with the exact byte length each needs. Omitted when empty.
    #[serde(rename = "pqPubKeyParams", skip_serializing_if = "Vec::is_empty", default)]
    pub pq_pub_key_params: Vec<PqPubKeyParam>,
    /// F-0204: which part of the locking script each Sig / SigHashPreimage
    /// param is checked against. Absent when empty.
    #[serde(rename = "scriptCodeParams", skip_serializing_if = "Vec::is_empty", default)]
    pub script_code_params: Vec<ScriptCodeParam>,
    /// F-0204: which Sig params of a method one path checks together, for the
    /// methods whose Sig params cover different parts. Absent when empty.
    #[serde(rename = "scriptCodePaths", skip_serializing_if = "Vec::is_empty", default)]
    pub script_code_paths: Vec<ScriptCodePath>,
    #[serde(rename = "buildTimestamp")]
    pub build_timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anf: Option<ANFProgram>,
    /// Lean 4 proof certificate attached by `--verify-lean` / `--verify-lean-direct`.
    #[serde(rename = "leanCertificate", skip_serializing_if = "Option::is_none", default)]
    pub lean_certificate: Option<LeanCertificate>,
}

/// Lean 4 proof certificate emitted by `runarVerify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanCertificate {
    pub theorem: String,
    pub deployment: String,
    pub fold: String,
    #[serde(rename = "compilerAxioms")]
    pub compiler_axioms: i64,
    #[serde(rename = "nativeDecideInTCB")]
    pub native_decide_in_tcb: bool,
    #[serde(rename = "scriptSha256", skip_serializing_if = "Option::is_none")]
    pub script_sha256: Option<String>,
}

// ---------------------------------------------------------------------------
// Assembly
// ---------------------------------------------------------------------------

/// Whether a check_preimage in `body`, or in a private helper it calls, has the
/// `@bindingVariant all` construction (F-0901).
fn uses_all_variant(program: &ANFProgram, body: &[ANFBinding]) -> bool {
    let mut seen: Vec<&str> = Vec::new();
    // N-264: nesting adds up across the helpers, so keep a work list instead of recursing.
    let mut pending: Vec<&[ANFBinding]> = vec![body];
    while let Some(body) = pending.pop() {
        for b in body {
            match &b.value {
                ANFValue::CheckPreimage { binding_variant, .. } if binding_variant.as_deref() == Some("all") => {
                    return true;
                }
                ANFValue::If { then, else_branch, .. } => pending.extend([then.as_slice(), else_branch.as_slice()]),
                ANFValue::Loop { body, .. } => pending.push(body),
                ANFValue::MethodCall { method, .. } if !seen.contains(&method.as_str()) => {
                    seen.push(method);
                    let helpers = program.methods.iter().filter(|m| m.name == *method && !m.is_public);
                    pending.extend(helpers.map(|m| m.body.as_slice()));
                }
                _ => {}
            }
        }
    }
    false
}

const SCHEMA_VERSION: &str = "runar-v1.0.0-rc.1";
/// F-0182: the `abi.constructor.params` position of the argument that seeds
/// the property at `index`: the deploy-time properties (no `initial_value`)
/// declared before it, counting the expanded leaves of one FixedArray
/// (consecutive properties whose outermost chain level names the same base)
/// as ONE grouped parameter. No source frontend makes a FixedArray
/// deploy-time, so the grouping only matters for a hand-built IR.
fn ctor_param_index_of(props: &[crate::ir::ANFProperty], index: usize) -> usize {
    let base = |j: usize| -> Option<&str> {
        props[j]
            .synthetic_array_chain
            .as_ref()
            .and_then(|c| c.first())
            .map(|l| l.base.as_str())
    };
    let mut n = 0;
    for j in 0..index.min(props.len()) {
        if props[j].initial_value.is_some() {
            continue;
        }
        if let Some(b) = base(j) {
            if j > 0 && props[j - 1].initial_value.is_none() && base(j - 1) == Some(b) {
                continue;
            }
        }
        n += 1;
    }
    n
}

const COMPILER_VERSION: &str = "1.0.0-rc.1-rust";

/// Build a RunarArtifact from the compilation products.
pub fn assemble_artifact(
    program: &ANFProgram,
    script_hex: &str,
    script_asm: &str,
    constructor_slots: Vec<ConstructorSlot>,
    code_sep_index_slots: Vec<CodeSepIndexSlot>,
    code_part_len_slots: Vec<CodePartLenSlot>,
    code_separator_index: i64,
    code_separator_indices: Vec<usize>,
    include_anf: bool,
    source_mappings: Vec<SourceMapping>,
    raw_script_spans: Vec<RawScriptSpan>,
    stack_methods: &[crate::codegen::stack::StackMethod],
) -> Result<RunarArtifact, String> {
    // Build constructor params from properties, excluding those with initializers
    // (properties with default values are not constructor parameters).
    // Group contiguous synthetic FixedArray leaves back into a single
    // FixedArray-typed ABI param via the iterative regrouper.
    let ctor_entries: Vec<RegroupEntry> = program
        .properties
        .iter()
        .filter(|p| p.initial_value.is_none())
        .map(regroup_entry_from_property)
        .collect();
    let ctor_regrouped = regroup_synthetic_runs(ctor_entries)?;
    let constructor_params: Vec<ABIParam> = ctor_regrouped
        .iter()
        .map(|e| ABIParam {
            name: e.name.clone(),
            param_type: e.r#type.clone(),
            fixed_array: e.fixed_array.clone(),
        })
        .collect();

    // Build state fields for stateful contracts.
    // Index = declaration position among ALL (expanded) properties,
    // initialized ones included; ordering only. The constructor-argument
    // position is ctor_param_index (F-0182), set below.
    let state_entries: Vec<RegroupEntry> = program
        .properties
        .iter()
        .enumerate()
        .filter(|(_, p)| !p.readonly)
        .map(|(i, p)| {
            let mut e = regroup_entry_from_property(p);
            e.index = Some(i);
            e
        })
        .collect();
    let state_regrouped = regroup_synthetic_runs(state_entries)?;
    let state_fields: Vec<StateField> = state_regrouped
        .iter()
        .map(|e| StateField {
            name: e.name.clone(),
            field_type: e.r#type.clone(),
            index: e.index.unwrap_or(0),
            ctor_param_index: if e.initial_value.is_none() {
                Some(ctor_param_index_of(&program.properties, e.index.unwrap_or(0)))
            } else {
                None
            },
            initial_value: e.initial_value.clone(),
            fixed_array: e.fixed_array.clone(),
        })
        .collect();
    // N-139: statefulness follows parent_class (the TS reference rule for
    // isTerminal and anf), so a StatefulSmartContract with zero mutable fields
    // keeps both. An IR input without parentClass falls back to state_fields.
    let is_stateful = if program.parent_class.is_empty() {
        !state_fields.is_empty()
    } else {
        program.parent_class == "StatefulSmartContract"
    };

    // Build method ABIs (exclude constructor — it's in abi.constructor, not methods)
    let methods: Vec<ABIMethod> = program
        .methods
        .iter()
        .filter(|m| m.name != "constructor")
        .map(|m| {
            // For stateful contracts, mark public methods without _changePKH as terminal
            let is_terminal = if is_stateful && m.is_public {
                let mut has_change = m.params.iter().any(|p| p.name == "_changePKH");
                // N-038: a SIGHASH_SINGLE method continues the contract without
                // declaring `_changePKH` (the change output is not committed),
                // so its continuation is read from the method body instead.
                if !has_change && m.sighash_type.map_or(false, |t| (t & 0x1f) == 0x03) {
                    has_change = crate::stateful_scaffold::shape(program, m).0;
                }
                if !has_change { Some(true) } else { None }
            } else {
                None
            };
            // Propagate the authoritative `_codePart` decision from
            // stack-lowering into the ABI so the SDK supplies `_codePart` for
            // terminal var-length reads (issue #100).
            let uses_code_part = if stack_methods
                .iter()
                .any(|sm| sm.name == m.name && sm.uses_code_part)
            {
                Some(true)
            } else {
                None
            };
            // Issue #123: carry a non-default @sighash mode into the ABI so the
            // SDK builds the BIP-143 preimage under the same flags the covenant
            // expects. Omitted for the default (0x41) → byte-identical artifacts.
            let sig_hash_type = match m.sighash_type {
                Some(v) if m.is_public && v != crate::frontend::sighash_directive::SIGHASH_DEFAULT => {
                    Some(v)
                }
                _ => None,
            };
            ABIMethod {
                name: m.name.clone(),
                params: m
                    .params
                    .iter()
                    .map(|p| ABIParam {
                        // N-360: a reassigned property-named public param is
                        // bound in the ANF under its `<name>@local` slot; the
                        // ABI keeps the source name the caller passes.
                        name: match p.name.strip_suffix("@local") {
                            Some(source) if m.is_public => source.to_string(),
                            _ => p.name.clone(),
                        },
                        param_type: p.param_type.clone(),
                        fixed_array: None,
                    })
                    .collect(),
                is_public: m.is_public,
                is_terminal,
                uses_code_part,
                sig_hash_type,
                binding_variant: (m.is_public && uses_all_variant(program, &m.body))
                    .then(|| "all".to_string()),
            }
        })
        .collect();

    // Timestamp
    let now = chrono_lite_utc_now();

    let cs_index = if code_separator_index >= 0 {
        Some(code_separator_index as usize)
    } else {
        None
    };
    let (script_code_params, script_code_paths) = script_code_params(program, code_separator_indices.len());
    let cs_indices = if code_separator_indices.is_empty() {
        None
    } else {
        Some(code_separator_indices)
    };

    let anf = if include_anf && is_stateful {
        // N-499: the compiler carries 1-based columns internally (diagnostics
        // and the source map subtract one when printing); the artifact's ANF
        // sourceLoc is 0-based like TS, so convert on the embedded copy only.
        let mut embedded = program.clone();
        for m in &mut embedded.methods {
            zero_base_source_columns(&mut m.body);
        }
        Some(embedded)
    } else {
        None
    };

    let source_map = if source_mappings.is_empty() {
        None
    } else {
        Some(SourceMapData {
            mappings: source_mappings,
        })
    };

    // N-152: spec/artifact-format.md section 3.8 - the `ir` debug snapshot is
    // written only on request, and TS/Go/Python/Zig/Ruby/Java never write it
    // by default. It used to be embedded whenever `include_anf` was set, which
    // duplicated the whole ANF program on every artifact (the stateful ones
    // already carry it at top level as `anf`). Nothing reads it.
    let ir = None;

    // PQ-F1: constructor params that are a post-quantum verifier's public key.
    let ctor_names: Vec<String> = constructor_params.iter().map(|p| p.name.clone()).collect();
    let pq_pub_key_params = pq_pub_key_params(program, &ctor_names);

    Ok(RunarArtifact {
        version: SCHEMA_VERSION.to_string(),
        compiler_version: COMPILER_VERSION.to_string(),
        contract_name: program.contract_name.clone(),
        parent_class: program.parent_class.clone(),
        abi: ABI {
            constructor: ABIConstructor {
                params: constructor_params,
            },
            methods,
        },
        script: script_hex.to_string(),
        asm: script_asm.to_string(),
        source_map,
        ir,
        state_fields,
        constructor_slots,
        code_sep_index_slots,
        code_part_len_slots,
        code_separator_index: cs_index,
        code_separator_indices: cs_indices,
        raw_script_spans,
        pq_pub_key_params,
        script_code_params,
        script_code_paths,
        build_timestamp: now,
        anf,
        lean_certificate: None,
    })
}

/// Simple UTC timestamp without pulling in the full chrono crate.
///
/// Honours SOURCE_DATE_EPOCH (https://reproducible-builds.org/specs/source-date-epoch/):
/// when it holds a Unix seconds value, that instant is stamped instead of the
/// clock, so two builds of the same source produce byte-identical artifacts.
/// Without it, the wall clock, exactly as before.
///
/// R-212: the Go tier honoured this and the other six did not, so six of seven
/// artifacts could not be reproduced — and reproducing the artifact is how
/// someone other than the author checks that a published locking script is what
/// the published source compiles to. A malformed value is ignored rather than
/// failing the build: the variable is an environment convention, not input.
fn chrono_lite_utc_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let secs = match std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        Some(pinned) => pinned,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };

    // Convert epoch seconds to a rough ISO-8601 string.
    // This is a simplified implementation; for production use chrono.
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    // Days since epoch to Y-M-D (simplified leap-year-aware calculation)
    let (year, month, day) = epoch_days_to_ymd(days);

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hours, minutes, seconds
    )
}

fn epoch_days_to_ymd(days: u64) -> (u64, u64, u64) {
    // Civil date algorithm from Howard Hinnant
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

// ---------------------------------------------------------------------------
// FixedArray regrouping
// ---------------------------------------------------------------------------
//
// Pass 3b expands FixedArray properties into scalar siblings. The assembler
// re-groups contiguous synthetic runs back into a single `fixedArray`-tagged
// ABI/state entry so SDK callers see the declared array shape.
//
// Grouping is marker-driven: every participating entry must carry a
// `synthetic_array_chain` attached at expansion time. Hand-named properties
// with underscore suffixes will never match and remain as scalars.
//
// The regrouper runs iteratively: each pass collapses one level of the
// innermost FixedArray (popping one entry off the end of every chain) and
// wraps the resulting group's type in an extra FixedArray layer. Repeat until
// no entry has any remaining chain.

#[derive(Debug, Clone)]
struct RegroupEntry {
    name: String,
    r#type: String,
    chain: Vec<ANFSyntheticArrayLevel>,
    initial_value: Option<serde_json::Value>,
    fixed_array: Option<FixedArrayAbiInfo>,
    index: Option<usize>,
}

fn regroup_entry_from_property(prop: &ANFProperty) -> RegroupEntry {
    RegroupEntry {
        name: prop.name.clone(),
        r#type: prop.prop_type.clone(),
        chain: prop
            .synthetic_array_chain
            .as_ref()
            .map(|c| c.clone())
            .unwrap_or_default(),
        initial_value: prop.initial_value.clone(),
        fixed_array: None,
        index: None,
    }
}

/// Iteratively regroup synthetic FixedArray runs until no entry has any
/// remaining chain.
fn regroup_synthetic_runs(entries: Vec<RegroupEntry>) -> Result<Vec<RegroupEntry>, String> {
    let mut current = entries;
    for _ in 0..1024 {
        let (out, changed) = regroup_one_pass(current)?;
        current = out;
        if !changed {
            return Ok(current);
        }
    }
    // F-105: reachable from a hostile --ir chain deeper than the cap, and
    // assembly runs outside every catch_unwind — refuse, never panic.
    Err("regroup_synthetic_runs: exceeded iteration cap (pathological chain nesting?)".to_string())
}

/// Run one pass of the iterative regrouper.
fn regroup_one_pass(entries: Vec<RegroupEntry>) -> Result<(Vec<RegroupEntry>, bool), String> {
    let mut out: Vec<RegroupEntry> = Vec::with_capacity(entries.len());
    let mut changed = false;
    let mut i = 0;
    while i < entries.len() {
        let entry = &entries[i];
        let chain_len = entry.chain.len();
        if chain_len == 0 {
            out.push(entry.clone());
            i += 1;
            continue;
        }
        let marker = &entry.chain[chain_len - 1];
        if marker.index != 0 {
            // R-289: a sibling reaching the head of the loop has no run head
            // before it — the head consumes its whole run and advances past
            // it, so index != 0 here means the chain was not written by pass
            // 3b. Emitting it as a scalar publishes an ABI the SDK reads as N
            // independent fields instead of one array, with no diagnostic.
            return Err(format!(
                "malformed synthetic-array chain on '{}': element {} of '{}' appears without the element 0 that starts its run. Synthetic-array chains are written by the expand-fixed-arrays pass; this IR did not come from it",
                entry.name, marker.index, marker.base
            ));
        }

        // Greedily extend: every follower shares the same innermost
        // `{base, length}`, carries the expected index k, and has the
        // identical current `type`.
        let mut run_indices: Vec<usize> = vec![i];
        let mut k = 1usize;
        let mut j = i + 1;
        while j < entries.len() && k < marker.length {
            let next = &entries[j];
            if next.chain.is_empty() {
                break;
            }
            let m2 = &next.chain[next.chain.len() - 1];
            if m2.base != marker.base
                || m2.length != marker.length
                || m2.index != k
                || next.r#type != entry.r#type
            {
                break;
            }
            run_indices.push(j);
            k += 1;
            j += 1;
        }

        if run_indices.len() != marker.length {
            // R-289: a well-formed expansion always emits all N siblings
            // contiguously, so a short run means the chain was not written by
            // pass 3b. Leaving them ungrouped published an ABI the SDK reads
            // as N independent fields instead of one array — a wrong state
            // layout from an artifact the compiler called valid.
            return Err(format!(
                "malformed synthetic-array chain on '{}': '{}' declares {} elements but the contiguous run has {}. Synthetic-array chains are written by the expand-fixed-arrays pass; this IR did not come from it",
                entry.name,
                marker.base,
                marker.length,
                run_indices.len()
            ));
        }

        let inner_type = entry.r#type.clone();
        let grouped_type = format!("FixedArray<{}, {}>", inner_type, marker.length);

        // Collect synthetic names — leaves contribute their own name,
        // already-grouped children contribute their `synthetic_names`.
        let mut synthetic_names: Vec<String> = Vec::new();
        for &idx in &run_indices {
            let e = &entries[idx];
            if let Some(fa) = &e.fixed_array {
                synthetic_names.extend(fa.synthetic_names.iter().cloned());
            } else {
                synthetic_names.push(e.name.clone());
            }
        }

        // Collapse initial values into a JSON array when every child has one.
        let all_have_init = run_indices.iter().all(|&idx| entries[idx].initial_value.is_some());
        let collapsed_init: Option<serde_json::Value> = if all_have_init {
            Some(serde_json::Value::Array(
                run_indices
                    .iter()
                    .map(|&idx| entries[idx].initial_value.clone().unwrap())
                    .collect(),
            ))
        } else {
            None
        };

        let mut new_chain = entry.chain.clone();
        new_chain.pop();

        let grouped = RegroupEntry {
            name: marker.base.clone(),
            r#type: grouped_type,
            chain: new_chain,
            initial_value: collapsed_init,
            fixed_array: Some(FixedArrayAbiInfo {
                element_type: inner_type,
                length: marker.length,
                synthetic_names,
            }),
            index: entries[run_indices[0]].index,
        };

        out.push(grouped);
        i = j;
        changed = true;
    }
    Ok((out, changed))
}

/// N-499: rewrite every binding's `sourceLoc.column` from the compiler's
/// internal 1-based convention to the artifact's 0-based one, recursing into
/// `if` branches and `loop` bodies.
fn zero_base_source_columns(bindings: &mut [crate::ir::ANFBinding]) {
    use crate::ir::ANFValue;
    for b in bindings {
        if let Some(loc) = b.source_loc.as_mut() {
            loc.column = loc.column.saturating_sub(1);
        }
        match &mut b.value {
            ANFValue::If { then, else_branch, .. } => {
                zero_base_source_columns(then);
                zero_base_source_columns(else_branch);
            }
            ANFValue::Loop { body, .. } => zero_base_source_columns(body),
            _ => {}
        }
    }
}
