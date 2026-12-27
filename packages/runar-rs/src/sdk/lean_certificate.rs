//! Runtime guard for Lean 4 proof certificates (Wave 62 cross-SDK parity).

use sha2::{Digest, Sha256};

use super::contract::RunarContract;
use super::types::{LeanCertificate, RunarArtifact, SdkValue};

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

    if cert.deployment != "direct" && cert.deployment != "canonical-ctor" {
        reasons.push(format!(
            "leanCertificate.deployment must be \"direct\" or \"canonical-ctor\", got {:?}",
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
}
