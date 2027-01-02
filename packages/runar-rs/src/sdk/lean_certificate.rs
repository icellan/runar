//! Runtime guard for Lean 4 proof certificates (Wave 62 cross-SDK parity).

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::contract::{encode_arg, RunarContract};
use super::types::{FixedArrayInfo, LeanCertificate, RunarArtifact, SdkValue};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployedCoverageLevel {
    DeployedExact,
    DirectStatefulPrefix,
    DirectStateless,
    Template,
}

impl DeployedCoverageLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DeployedExact => "deployed-exact",
            Self::DirectStatefulPrefix => "direct-stateful-prefix",
            Self::DirectStateless => "direct-stateless",
            Self::Template => "template",
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifyLeanCertificateOptions {
    pub require_script_sha256: bool,
    pub expected_fold: Option<String>,
    pub expected_theorem_prefix: Option<String>,
    pub require_direct: bool,
    pub require_exact_locking_script: bool,
    pub allow_stateful_op_return_suffix: bool,
}

impl Default for VerifyLeanCertificateOptions {
    fn default() -> Self {
        Self {
            require_script_sha256: true,
            expected_fold: None,
            expected_theorem_prefix: Some("RunarVerification.".to_string()),
            require_direct: false,
            require_exact_locking_script: false,
            allow_stateful_op_return_suffix: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LeanCertificateVerificationResult {
    pub valid: bool,
    pub reasons: Vec<String>,
    pub certificate: Option<LeanCertificate>,
    pub computed_script_sha256: Option<String>,
    pub scope: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DeployedLockingScriptVerificationResult {
    pub valid: bool,
    pub reasons: Vec<String>,
    pub certificate: Option<LeanCertificate>,
    pub computed_script_sha256: Option<String>,
    pub scope: Option<String>,
    pub template_matched: bool,
    pub exact_locking_script_covered: bool,
    pub coverage_level: Option<DeployedCoverageLevel>,
    pub final_locking_script: Option<String>,
    pub final_locking_script_sha256: Option<String>,
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_even_hex(s: &str) -> bool {
    s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn compute_artifact_script_sha256(script_hex: &str) -> Result<String, String> {
    if !is_even_hex(script_hex) {
        return Err("compute_artifact_script_sha256: artifact.script must be an even-length hex string".to_string());
    }
    let mut bytes = Vec::with_capacity(script_hex.len() / 2);
    let raw = script_hex.as_bytes();
    for i in (0..raw.len()).step_by(2) {
        let hi = (raw[i] as char).to_digit(16).ok_or("invalid hex")?;
        let lo = (raw[i + 1] as char).to_digit(16).ok_or("invalid hex")?;
        bytes.push(((hi << 4) | lo) as u8);
    }
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    Ok(out)
}

pub fn verify_lean_certificate(
    artifact: &RunarArtifact,
    options: &VerifyLeanCertificateOptions,
) -> LeanCertificateVerificationResult {
    let Some(cert) = artifact.lean_certificate.as_ref() else {
        return LeanCertificateVerificationResult {
            valid: false,
            reasons: vec!["artifact.leanCertificate is missing".to_string()],
            certificate: None,
            computed_script_sha256: None,
            scope: None,
        };
    };

    let mut reasons = Vec::new();

    if cert.theorem.trim().is_empty() {
        reasons.push("leanCertificate.theorem must be a non-empty string".to_string());
    } else if let Some(prefix) = options.expected_theorem_prefix.as_deref() {
        if !prefix.is_empty() && !cert.theorem.starts_with(prefix) {
            reasons.push(format!(
                "leanCertificate.theorem must start with \"{}\", got \"{}\"",
                prefix, cert.theorem
            ));
        }
    }

    if cert.deployment != "direct" && cert.deployment != "parametric-ctor" && cert.deployment != "canonical-ctor" {
        reasons.push(format!(
            "leanCertificate.deployment must be \"direct\", \"parametric-ctor\", or \"canonical-ctor\", got {:?}",
            cert.deployment
        ));
    } else if options.require_direct && cert.deployment != "direct" {
        reasons.push(format!(
            "leanCertificate.deployment must be \"direct\" when requireDirect=true, got \"{}\"",
            cert.deployment
        ));
    }

    if cert.fold != "fold-off" && cert.fold != "fold-on" {
        reasons.push(format!(
            "leanCertificate.fold must be \"fold-off\" or \"fold-on\", got {:?}",
            cert.fold
        ));
    } else if let Some(exp) = options.expected_fold.as_deref() {
        if !exp.is_empty() && cert.fold != exp {
            reasons.push(format!(
                "leanCertificate.fold expected \"{}\", got \"{}\"",
                exp, cert.fold
            ));
        }
    }

    if cert.compiler_axioms != 0 {
        reasons.push(format!(
            "leanCertificate.compilerAxioms must be 0, got {}",
            cert.compiler_axioms
        ));
    }

    if cert.native_decide_in_tcb {
        reasons.push("leanCertificate.nativeDecideInTCB must be false, got true".to_string());
    }

    let computed_sha = match compute_artifact_script_sha256(&artifact.script) {
        Ok(h) => Some(h),
        Err(_) => {
            reasons.push("artifact.script must be an even-length hex string".to_string());
            None
        }
    };

    match cert.script_sha256.as_deref() {
        None => {
            if options.require_script_sha256 {
                reasons.push("leanCertificate.scriptSha256 is required but missing".to_string());
            }
        }
        Some(sha) if !is_lower_hex64(sha) => {
            reasons.push(format!(
                "leanCertificate.scriptSha256 must be a 64-character lowercase hex digest, got {:?}",
                sha
            ));
        }
        Some(sha) => {
            if let Some(ref computed) = computed_sha {
                if sha != computed {
                    reasons.push(format!(
                        "leanCertificate.scriptSha256 mismatch: certificate has {}, artifact.script hashes to {}",
                        sha, computed
                    ));
                }
            }
        }
    }

    let scope = if cert.deployment == "direct" {
        "direct".to_string()
    } else {
        "template".to_string()
    };

    LeanCertificateVerificationResult {
        valid: reasons.is_empty(),
        reasons,
        certificate: Some(cert.clone()),
        computed_script_sha256: computed_sha,
        scope: Some(scope),
    }
}

fn classify_coverage_level(
    artifact: &RunarArtifact,
    deployment: &str,
    final_locking_script: &str,
) -> DeployedCoverageLevel {
    if deployment != "direct" {
        return DeployedCoverageLevel::Template;
    }
    let certified_hex = artifact.script.to_ascii_lowercase();
    if final_locking_script == certified_hex {
        return DeployedCoverageLevel::DeployedExact;
    }
    let has_state = artifact
        .state_fields
        .as_ref()
        .map(|sf| !sf.is_empty())
        .unwrap_or(false);
    if has_state && final_locking_script.starts_with(&format!("{}6a", certified_hex)) {
        return DeployedCoverageLevel::DirectStatefulPrefix;
    }
    DeployedCoverageLevel::DirectStateless
}

pub fn verify_contract_instance(
    contract: &RunarContract,
    options: &VerifyLeanCertificateOptions,
) -> DeployedLockingScriptVerificationResult {
    let mut base_opts = options.clone();
    if options.require_exact_locking_script {
        base_opts.require_direct = true;
    }
    let base = verify_lean_certificate(&contract.artifact, &base_opts);
    let mut reasons = base.reasons.clone();
    let template_matched = base.valid;

    let mut final_hex = None;
    let mut final_sha = None;
    let mut exact_covered = false;
    let mut coverage_level = None;

    if base.valid {
        if let Some(ref cert) = base.certificate {
            let rendered = contract.get_locking_script().to_ascii_lowercase();
            let sha = compute_artifact_script_sha256(&rendered).ok();
            let level = classify_coverage_level(&contract.artifact, &cert.deployment, &rendered);
            exact_covered = level == DeployedCoverageLevel::DeployedExact;
            let stateful_allowed = options.allow_stateful_op_return_suffix
                && level == DeployedCoverageLevel::DirectStatefulPrefix;

            if options.require_exact_locking_script && !exact_covered && !stateful_allowed {
                reasons.push(format!(
                    "deployed locking script SHA-256 ({:?}, coverageLevel={}) differs from certified template artifact.script SHA-256 ({:?})",
                    sha,
                    level.as_str(),
                    base.computed_script_sha256
                ));
            }
            final_hex = Some(rendered);
            final_sha = sha;
            coverage_level = Some(level);
        }
    }

    DeployedLockingScriptVerificationResult {
        valid: reasons.is_empty(),
        reasons,
        certificate: base.certificate,
        computed_script_sha256: base.computed_script_sha256,
        scope: base.scope,
        template_matched,
        exact_locking_script_covered: exact_covered,
        coverage_level,
        final_locking_script: final_hex,
        final_locking_script_sha256: final_sha,
    }
}

pub fn verify_deployed_locking_script(
    artifact: &RunarArtifact,
    constructor_args: Vec<SdkValue>,
    options: &VerifyLeanCertificateOptions,
) -> DeployedLockingScriptVerificationResult {
    let mut base_opts = options.clone();
    if options.require_exact_locking_script {
        base_opts.require_direct = true;
    }
    let base = verify_lean_certificate(artifact, &base_opts);
    if !base.valid || base.certificate.is_none() {
        return DeployedLockingScriptVerificationResult {
            valid: false,
            reasons: base.reasons,
            certificate: base.certificate,
            computed_script_sha256: base.computed_script_sha256,
            scope: base.scope,
            template_matched: false,
            exact_locking_script_covered: false,
            coverage_level: None,
            final_locking_script: None,
            final_locking_script_sha256: None,
        };
    }
    let contract = RunarContract::new(artifact.clone(), constructor_args);
    verify_contract_instance(&contract, options)
}

pub fn assert_valid_lean_certificate(
    artifact: &RunarArtifact,
    options: &VerifyLeanCertificateOptions,
) -> Result<LeanCertificate, String> {
    let res = verify_lean_certificate(artifact, options);
    if !res.valid || res.certificate.is_none() {
        return Err(format!("Invalid Lean 4 certificate: {}", res.reasons.join("; ")));
    }
    Ok(res.certificate.unwrap())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanCtorSlotSpec {
    pub param_index: usize,
    pub byte_offset: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanCodeSepSlotSpec {
    pub byte_offset: usize,
    pub code_sep_index: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanCodePartLenSlotSpec {
    pub byte_offset: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanInscriptionSpec {
    pub content_type: String,
    pub data_hex: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanFixedArraySpec {
    pub element_type: String,
    pub length: usize,
    pub synthetic_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanStateFieldSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: String,
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_array: Option<LeanFixedArraySpec>,
}

/// Wave 89: JSON specification consumed directly by `runarVerify --verify-deployed <spec.json>`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeanDeployedVerifySpec {
    pub name: String,
    pub template_hex: String,
    pub deployed_hex: String,
    pub constructor_slots: Vec<LeanCtorSlotSpec>,
    pub code_sep_index_slots: Vec<LeanCodeSepSlotSpec>,
    pub code_part_len_slots: Vec<LeanCodePartLenSlotSpec>,
    pub encoded_constructor_args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inscription: Option<LeanInscriptionSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_fields: Option<Vec<LeanStateFieldSpec>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_values: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Default)]
pub struct BuildLeanDeployedVerifySpecOptions {
    pub name: Option<String>,
    pub deployed_hex: Option<String>,
}

fn unwrap_fixed_array_leaf(ty: &str) -> String {
    let mut cur = ty.trim().to_string();
    while cur.starts_with("FixedArray<") && cur.ends_with('>') {
        let inner = &cur["FixedArray<".len()..cur.len() - 1];
        let mut depth: i32 = 0;
        let mut split_at: Option<usize> = None;
        for (i, ch) in inner.char_indices().rev() {
            match ch {
                '>' => depth += 1,
                '<' => depth -= 1,
                ',' if depth == 0 => {
                    split_at = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let Some(k) = split_at else { break };
        cur = inner[..k].trim().to_string();
    }
    cur
}

fn serialize_state_val_for_spec(val: &SdkValue, leaf_ty: &str) -> Option<serde_json::Value> {
    match val {
        SdkValue::Array(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for it in items {
                arr.push(serialize_state_val_for_spec(it, leaf_ty)?);
            }
            Some(serde_json::Value::Array(arr))
        }
        SdkValue::Int(n) if leaf_ty == "bigint" => Some(serde_json::Value::String(n.to_string())),
        SdkValue::BigInt(n) if leaf_ty == "bigint" => Some(serde_json::Value::String(n.to_string())),
        SdkValue::Bool(b) if leaf_ty == "boolean" => Some(serde_json::Value::Bool(*b)),
        SdkValue::Bytes(s) if leaf_ty != "bigint" && leaf_ty != "boolean" => {
            Some(serde_json::Value::String(s.to_ascii_lowercase()))
        }
        _ => None,
    }
}

pub fn build_lean_deployed_verify_spec(
    contract: &RunarContract,
    constructor_args: &[SdkValue],
    options: &BuildLeanDeployedVerifySpecOptions,
) -> LeanDeployedVerifySpec {
    let artifact = &contract.artifact;
    let computed_deployed = contract.get_locking_script().to_ascii_lowercase();
    let code_part_hex = contract.build_code_part_hex_for_spec().to_ascii_lowercase();
    let deployed_hex = options
        .deployed_hex
        .as_deref()
        .unwrap_or(&computed_deployed)
        .to_ascii_lowercase();

    let state_hex = if computed_deployed.len() > code_part_hex.len()
        && computed_deployed.starts_with(&format!("{}6a", code_part_hex))
    {
        Some(computed_deployed[code_part_hex.len() + 2..].to_string())
    } else {
        None
    };

    let ctor_slots: Vec<LeanCtorSlotSpec> = artifact
        .constructor_slots
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|s| LeanCtorSlotSpec {
            param_index: s.param_index,
            byte_offset: s.byte_offset,
        })
        .collect();
    let cs_slots: Vec<LeanCodeSepSlotSpec> = artifact
        .code_sep_index_slots
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|s| LeanCodeSepSlotSpec {
            byte_offset: s.byte_offset,
            code_sep_index: s.code_sep_index,
        })
        .collect();
    let len_slots: Vec<LeanCodePartLenSlotSpec> = artifact
        .code_part_len_slots
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|s| LeanCodePartLenSlotSpec {
            byte_offset: s.byte_offset,
        })
        .collect();

    let mut max_param_idx: isize = constructor_args.len() as isize - 1;
    for s in &ctor_slots {
        if (s.param_index as isize) > max_param_idx {
            max_param_idx = s.param_index as isize;
        }
    }
    let mut encoded_constructor_args = Vec::new();
    for i in 0..=max_param_idx {
        let idx = i as usize;
        if idx < constructor_args.len() {
            encoded_constructor_args.push(encode_arg(&constructor_args[idx]).to_ascii_lowercase());
        } else {
            encoded_constructor_args.push("00".to_string());
        }
    }

    let inscription = contract.inscription_ref().map(|ins| LeanInscriptionSpec {
        content_type: ins.content_type.clone(),
        data_hex: ins.data.to_ascii_lowercase(),
    });

    let mut state_fields_out: Option<Vec<LeanStateFieldSpec>> = None;
    let mut state_values_out: Option<serde_json::Map<String, serde_json::Value>> = None;
    if state_hex.as_ref().map(|s| !s.is_empty()).unwrap_or(false) {
        if let Some(raw_fields) = artifact.state_fields.as_ref() {
            if !raw_fields.is_empty() {
                let state_map = contract.state();
                let mut sv = serde_json::Map::new();
                let mut all_ok = true;
                for f in raw_fields {
                    let leaf_ty = if f.fixed_array.is_some() {
                        unwrap_fixed_array_leaf(&f.field_type)
                    } else {
                        f.field_type.clone()
                    };
                    if let Some(fa) = f.fixed_array.as_ref() {
                        let mut had_grouped = false;
                        if let Some(v) = state_map.get(&f.name) {
                            match serialize_state_val_for_spec(v, &leaf_ty) {
                                Some(js) => {
                                    sv.insert(f.name.clone(), js);
                                    had_grouped = true;
                                }
                                None => {
                                    all_ok = false;
                                    break;
                                }
                            }
                        }
                        let mut all_synth = true;
                        for sn in &fa.synthetic_names {
                            if let Some(v) = state_map.get(sn) {
                                match serialize_state_val_for_spec(v, &leaf_ty) {
                                    Some(js) => {
                                        sv.insert(sn.clone(), js);
                                    }
                                    None => {
                                        all_ok = false;
                                        break;
                                    }
                                }
                            } else {
                                all_synth = false;
                            }
                        }
                        if !all_ok || (!had_grouped && !all_synth) {
                            all_ok = false;
                            break;
                        }
                    } else if let Some(v) = state_map.get(&f.name) {
                        match serialize_state_val_for_spec(v, &leaf_ty) {
                            Some(js) => {
                                sv.insert(f.name.clone(), js);
                            }
                            None => {
                                all_ok = false;
                                break;
                            }
                        }
                    } else {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok {
                    state_fields_out = Some(
                        raw_fields
                            .iter()
                            .map(|f| LeanStateFieldSpec {
                                name: f.name.clone(),
                                field_type: f.field_type.clone(),
                                index: f.index,
                                fixed_array: f.fixed_array.as_ref().map(|fa: &FixedArrayInfo| {
                                    LeanFixedArraySpec {
                                        element_type: fa.element_type.clone(),
                                        length: fa.length,
                                        synthetic_names: fa.synthetic_names.clone(),
                                    }
                                }),
                            })
                            .collect(),
                    );
                    state_values_out = Some(sv);
                }
            }
        }
    }

    LeanDeployedVerifySpec {
        name: options
            .name
            .clone()
            .unwrap_or_else(|| artifact.contract_name.clone()),
        template_hex: artifact.script.to_ascii_lowercase(),
        deployed_hex,
        constructor_slots: ctor_slots,
        code_sep_index_slots: cs_slots,
        code_part_len_slots: len_slots,
        encoded_constructor_args,
        inscription,
        state_hex,
        state_fields: state_fields_out,
        state_values: state_values_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdk::types::{Abi, AbiConstructor, AbiParam, StateField};

    #[test]
    fn test_shared_lean_certificate_vectors() {
        let vec_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/lean-certificate-vectors.json");
        let raw = std::fs::read_to_string(&vec_path).expect("read shared vectors");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("parse vectors");
        let vectors = parsed["vectors"].as_array().expect("vectors array");
        assert!(!vectors.is_empty());

        for vec in vectors {
            let name = vec["name"].as_str().unwrap();
            let art_val = &vec["artifact"];
            let cert: Option<LeanCertificate> = art_val
                .get("leanCertificate")
                .and_then(|c| serde_json::from_value(c.clone()).ok());
            let art = RunarArtifact {
                version: "runar-v0.4.4".to_string(),
                contract_name: "Test".to_string(),
                parent_class: None,
                abi: Abi {
                    constructor: AbiConstructor { params: vec![] },
                    methods: vec![],
                },
                script: art_val["script"].as_str().unwrap_or("").to_string(),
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
                lean_certificate: cert,
            };
            let o = &vec["options"];
            let mut opts = VerifyLeanCertificateOptions::default();
            if let Some(req) = o.get("requireScriptSha256").and_then(|v| v.as_bool()) {
                opts.require_script_sha256 = req;
            }
            if let Some(fold) = o.get("expectedFold").and_then(|v| v.as_str()) {
                opts.expected_fold = Some(fold.to_string());
            }
            if let Some(dir) = o.get("requireDirect").and_then(|v| v.as_bool()) {
                opts.require_direct = dir;
            }
            let res = verify_lean_certificate(&art, &opts);
            let exp_valid = vec["expectValid"].as_bool().unwrap();
            assert_eq!(res.valid, exp_valid, "vector {}: reasons={:?}", name, res.reasons);
            if let Some(exp_scope) = vec.get("expectScope").and_then(|v| v.as_str()) {
                assert_eq!(res.scope.as_deref(), Some(exp_scope), "vector {} scope", name);
            }
        }
    }

    #[test]
    fn test_deployed_locking_script_coverage_levels() {
        let sha = compute_artifact_script_sha256("51").unwrap();
        let cert = LeanCertificate {
            theorem: "RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees".to_string(),
            deployment: "direct".to_string(),
            fold: "fold-off".to_string(),
            compiler_axioms: 0,
            native_decide_in_tcb: false,
            script_sha256: Some(sha),
        };
        let exact_art = RunarArtifact {
            version: "runar-v0.4.4".to_string(),
            contract_name: "AlwaysTrue".to_string(),
            parent_class: None,
            abi: Abi {
                constructor: AbiConstructor { params: vec![] },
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
            lean_certificate: Some(cert.clone()),
        };
        let mut exact_opts = VerifyLeanCertificateOptions::default();
        exact_opts.require_exact_locking_script = true;
        let dep = verify_deployed_locking_script(&exact_art, vec![], &exact_opts);
        assert!(dep.valid && dep.exact_locking_script_covered);
        assert_eq!(dep.coverage_level, Some(DeployedCoverageLevel::DeployedExact));

        let st_sha = compute_artifact_script_sha256("517551").unwrap();
        let st_art = RunarArtifact {
            version: "runar-v0.4.4".to_string(),
            contract_name: "StatefulCounter".to_string(),
            parent_class: Some("StatefulSmartContract".to_string()),
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam {
                        name: "count".to_string(),
                        param_type: "bigint".to_string(),
                        fixed_array: None,
                    }],
                },
                methods: vec![],
            },
            script: "517551".to_string(),
            asm: None,
            state_fields: Some(vec![StateField {
                name: "count".to_string(),
                field_type: "bigint".to_string(),
                index: 0,
                initial_value: None,
                fixed_array: None,
                ctor_param_index: Some(0),
                invariant: false,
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
            lean_certificate: Some(LeanCertificate {
                script_sha256: Some(st_sha),
                ..cert
            }),
        };
        let strict = verify_deployed_locking_script(&st_art, vec![SdkValue::Int(1)], &exact_opts);
        assert!(!strict.valid);
        assert_eq!(strict.coverage_level, Some(DeployedCoverageLevel::DirectStatefulPrefix));

        exact_opts.allow_stateful_op_return_suffix = true;
        let allowed = verify_deployed_locking_script(&st_art, vec![SdkValue::Int(1)], &exact_opts);
        assert!(allowed.valid);
        assert_eq!(allowed.coverage_level, Some(DeployedCoverageLevel::DirectStatefulPrefix));
    }

    #[test]
    fn test_build_lean_deployed_verify_spec_fixed_array() {
        use crate::sdk::types::{CodePartLenSlot, CodeSepIndexSlot, ConstructorSlot, FixedArrayInfo};
        let tpl_hex = "00ab000400000000819c6951";
        let art = RunarArtifact {
            version: "runar-v0.4.4".to_string(),
            contract_name: "SampleGrid".to_string(),
            parent_class: Some("StatefulSmartContract".to_string()),
            abi: Abi {
                constructor: AbiConstructor {
                    params: vec![AbiParam {
                        name: "tag".to_string(),
                        param_type: "ByteString".to_string(),
                        fixed_array: None,
                    }],
                },
                methods: vec![],
            },
            script: tpl_hex.to_string(),
            asm: None,
            state_fields: Some(vec![StateField {
                name: "grid".to_string(),
                field_type: "FixedArray<FixedArray<bigint, 2>, 2>".to_string(),
                index: 1,
                ctor_param_index: None,
                initial_value: Some(serde_json::json!([[1, 2], [3, 4]])),
                fixed_array: Some(FixedArrayInfo {
                    element_type: "FixedArray<bigint, 2>".to_string(),
                    length: 2,
                    synthetic_names: vec![
                        "grid__0".to_string(),
                        "grid__1".to_string(),
                        "grid__2".to_string(),
                        "grid__3".to_string(),
                    ],
                }),
                invariant: false,
            }]),
            constructor_slots: Some(vec![ConstructorSlot {
                param_index: 0,
                byte_offset: 0,
                fixed_value_byte_length: None,
            }]),
            code_sep_index_slots: Some(vec![CodeSepIndexSlot {
                byte_offset: 2,
                code_sep_index: 1,
            }]),
            code_part_len_slots: Some(vec![CodePartLenSlot { byte_offset: 4 }]),
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            script_code_params: None,
            script_code_paths: None,
            lean_certificate: None,
        };
        let args = vec![SdkValue::Bytes("aabbcc".to_string())];
        let contract = RunarContract::new(art, args.clone());
        let spec = build_lean_deployed_verify_spec(
            &contract,
            &args,
            &BuildLeanDeployedVerifySpecOptions::default(),
        );
        assert_eq!(spec.template_hex, tpl_hex);
        assert_eq!(spec.deployed_hex, contract.get_locking_script().to_ascii_lowercase());
        assert_eq!(spec.encoded_constructor_args, vec!["03aabbcc".to_string()]);
        assert_eq!(
            spec.state_hex.as_deref(),
            Some("0100000000000000020000000000000003000000000000000400000000000000")
        );
        let j = serde_json::to_value(&spec).expect("serialize spec");
        assert_eq!(j["stateValues"]["grid"], serde_json::json!([["1", "2"], ["3", "4"]]));

        // Wave 91: Live end-to-end check against Lean `runarVerify --verify-deployed` when RUNAR_VERIFY_BIN is set.
        if let Ok(bin) = std::env::var("RUNAR_VERIFY_BIN") {
            if !bin.is_empty() {
                let tmp = std::env::temp_dir().join(format!("runar-rs-w91-{}", std::process::id()));
                let _ = std::fs::create_dir_all(&tmp);
                let spec_path = tmp.join("sample-grid.json");
                std::fs::write(&spec_path, serde_json::to_string(&spec).unwrap()).unwrap();
                let out = std::process::Command::new(&bin)
                    .args(["--allow-assembly-only", "--json", "--verify-deployed"])
                    .arg(&spec_path)
                    .output()
                    .expect("run runarVerify");
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert!(out.status.success(), "runarVerify failed: {stdout}");
                assert!(stdout.contains("\"ok\":true") && stdout.contains("\"deployedByteMatch\":true"), "{stdout}");

                let mut tampered = spec.clone();
                tampered.deployed_hex.push_str("51");
                let t_path = tmp.join("sample-grid-tampered.json");
                std::fs::write(&t_path, serde_json::to_string(&tampered).unwrap()).unwrap();
                let t_out = std::process::Command::new(&bin)
                    .args(["--allow-assembly-only", "--json", "--verify-deployed"])
                    .arg(&t_path)
                    .output()
                    .expect("run runarVerify tampered");
                assert!(!t_out.status.success(), "tampered deployedHex should fail");

                let p2pkh_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("..")
                    .join("..")
                    .join("conformance")
                    .join("tests")
                    .join("basic-p2pkh");
                if let (Ok(ir_str), Ok(hex_str)) = (
                    std::fs::read_to_string(p2pkh_dir.join("expected-ir.json")),
                    std::fs::read_to_string(p2pkh_dir.join("expected-script.hex")),
                ) {
                    let tpl = hex_str.trim().to_string();
                    let pkh_arg = "11".repeat(20);
                    let p2pkh_art = RunarArtifact {
                        version: "runar-v0.4.4".to_string(),
                        contract_name: "P2PKH".to_string(),
                        parent_class: Some("SmartContract".to_string()),
                        abi: Abi {
                            constructor: AbiConstructor {
                                params: vec![AbiParam {
                                    name: "pubKeyHash".to_string(),
                                    param_type: "Addr".to_string(),
                                    fixed_array: None,
                                }],
                            },
                            methods: vec![],
                        },
                        script: tpl,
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
                    let p_args = vec![SdkValue::Bytes(pkh_arg)];
                    let p_contract = RunarContract::new(p2pkh_art, p_args.clone());
                    let p_spec = build_lean_deployed_verify_spec(
                        &p_contract,
                        &p_args,
                        &BuildLeanDeployedVerifySpecOptions::default(),
                    );
                    let mut p_json = serde_json::to_value(&p_spec).unwrap();
                    p_json.as_object_mut().unwrap().insert(
                        "ir".to_string(),
                        serde_json::from_str(&ir_str).unwrap(),
                    );
                    let p_path = tmp.join("p2pkh.json");
                    std::fs::write(&p_path, serde_json::to_string(&p_json).unwrap()).unwrap();
                    let p_out = std::process::Command::new(&bin)
                        .args(["--json", "--verify-deployed"])
                        .arg(&p_path)
                        .output()
                        .expect("run runarVerify p2pkh");
                    let p_stdout = String::from_utf8_lossy(&p_out.stdout);
                    assert!(p_out.status.success(), "runarVerify P2PKH failed: {p_stdout}");
                    assert!(
                        p_stdout.contains("\"ok\":true")
                            && p_stdout.contains("\"templateVerified\":true")
                            && p_stdout.contains("\"verificationScope\":\"bound-program-and-assembly\"")
                            && p_stdout.contains("compileHexSafe_complete_cf_acceptAgreesClean"),
                        "expected bound-program-and-assembly cert: {p_stdout}"
                    );
                }
                let _ = std::fs::remove_dir_all(&tmp);
            }
        }
    }
}
