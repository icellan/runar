//! F-0742 (CX-BUG-041) — a `.runar.go` struct that embeds a second Rúnar
//! base is refused at that embedding, in every tier with one sentence.
//!
//! Pre-fix this tier took the last recognized base, while TS and Ruby kept
//! StatefulSmartContract once seen, so `runar.StatefulSmartContract` then
//! `runar.SmartContract` compiled stateless here and stateful there.
//!
//! What this proves: each two-base order (the same base twice included) is a
//! compile error with the shared sentence at the second embedding; a single
//! base compiles. What it does NOT prove: the other tiers
//! (conformance/negatives/f0742-go-second-base-embedding-parity.test.ts), or
//! anything about pointer embeddings or named base fields (F-0273).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn src(bases: &[&str]) -> String {
    let mut s = String::from("package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype A struct {\n");
    for b in bases {
        s.push_str(&format!("\trunar.{}\n", b));
    }
    s.push_str("\tK runar.Bigint `runar:\"readonly\"`\n}\n\nfunc (c *A) Unlock(x runar.Bigint) {\n\trunar.Assert(x == c.K)\n}\n");
    s
}

fn compile(s: &str) -> Result<String, String> {
    compile_from_source_str_with_options(s, Some("A.runar.go"), &CompileOptions::default()).map(|a| a.script)
}

#[test]
fn f0742_second_base_embedding_is_refused() {
    for (a, b) in [
        ("SmartContract", "StatefulSmartContract"),
        ("StatefulSmartContract", "SmartContract"),
        ("SmartContract", "UnsafeSmartContract"),
        ("SmartContract", "SmartContract"),
    ] {
        let want = format!(
            "A.runar.go:7:1: a second Rúnar base embedding 'runar.{}' (after 'runar.{}'); \
             a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract",
            b, a
        );
        match compile(&src(&[a, b])) {
            Ok(hex) => panic!("{} then {}: accepted as {}", a, b, hex),
            Err(e) => assert!(e.contains(&want), "{} then {}: want {:?}, got {}", a, b, want, e),
        }
    }
    assert!(compile(&src(&["SmartContract"])).is_ok());
}
