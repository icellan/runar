//! F-0481 (CL-BUG-459): everything after a top-level OP_RETURN is data, never
//! executed, but the analyzers matched OP_IF/OP_ENDIF and looked for OP_CHECKSIG
//! in it. A data byte 0x63 gave a false UNBALANCED_IF_ENDIF and lost every path;
//! a data byte 0xac hid a missing signature check.
//!
//! Proves: control flow and signature opcodes after a top-level OP_RETURN do not
//! count, the unreachable opcodes are still reported, and an OP_RETURN inside an
//! OP_IF does not end the script.

use runar_lang::analyzer::{analyze_script, AnalysisResult};

fn has(r: &AnalysisResult, code: &str) -> bool {
    r.findings.iter().any(|f| f.code == code)
}

#[test]
fn bytes_after_a_top_level_return_are_data() {
    for script in ["51ac6a63", "6a68", "6a67", "51635168ac6a6363"] {
        assert!(!has(&analyze_script(script).unwrap(), "UNBALANCED_IF_ENDIF"), "{script}");
    }
    assert_eq!(analyze_script("516a635168").unwrap().paths.len(), 1);

    let r = analyze_script("516aac").unwrap();
    assert!(!r.paths[0].has_check_sig);
    assert!(has(&r, "NO_SIG_CHECK"));
    assert!(has(&r, "UNREACHABLE_AFTER_RETURN"));

    assert!(has(&analyze_script("636a63").unwrap(), "UNBALANCED_IF_ENDIF"));
    assert!(analyze_script("636a68ac").unwrap().paths[0].has_check_sig);
}
