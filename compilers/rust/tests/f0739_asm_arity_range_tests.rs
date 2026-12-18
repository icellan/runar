//! F-0739 (CX-BUG-033) — a `.runar.ts` asm() arity above 2147483647 is
//! refused at parse, the bound the Go and Zig tiers already apply to every
//! compile-time integer.
//!
//! Pre-fix this tier's TypeScript parser narrowed the SWC literal (an f64 for
//! a numeric literal, a saturating i128 for a bigint) without a range check.
//! `in_arity: 99999999999999999999` then COMPILED, to the same script as the
//! control (`51`), while the other six tiers refused it; 9007199254740993
//! was rounded to 9007199254740992 before stack lowering refused it.
//!
//! What this proves: in_arity and out_arity above the bound, as numeric and
//! bigint literals, are compile errors carrying the shared sentence, and
//! 2147483647 is not refused by the parser (it is refused later by stack
//! lowering, which the control `0` shows compiles).
//! What it does NOT prove: the other tiers
//! (conformance/negatives/f0739-ts-asm-arity-range-parity.test.ts).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn compile(field: &str, v: &str) -> Result<String, String> {
    let args = if field == "in_arity" {
        format!("in_arity: {}, out_arity: 1", v)
    } else {
        format!("in_arity: 0, out_arity: {}", v)
    };
    let src = format!(
        "import {{ UnsafeSmartContract, asm }} from 'runar-lang';\n\n\
         class Anyone extends UnsafeSmartContract {{\n  constructor() {{\n    super();\n  }}\n\n  \
         public unlock() {{\n    asm({{ body: '51', {} }});\n  }}\n}}\n",
        args
    );
    compile_from_source_str_with_options(&src, Some("Anyone.runar.ts"), &CompileOptions::default())
        .map(|a| a.script)
}

#[test]
fn f0739_asm_arity_above_bound_refused() {
    for field in ["in_arity", "out_arity"] {
        for v in ["2147483648", "9007199254740993", "99999999999999999999", "99999999999999999999n"] {
            match compile(field, v) {
                Ok(hex) => panic!("{} {}: accepted as {}", field, v, hex),
                Err(e) => assert!(
                    e.contains(&format!(
                        "asm() {} is out of range for a compile-time integer (maximum 2147483647)",
                        field
                    )),
                    "{} {}: wrong diagnostic: {}",
                    field,
                    v,
                    e
                ),
            }
        }
    }
}

#[test]
fn f0739_asm_arity_bound_itself_passes_the_parser() {
    assert_eq!(compile("in_arity", "0").as_deref(), Ok("51"));
    match compile("in_arity", "2147483647") {
        Ok(hex) => panic!("accepted as {}", hex),
        Err(e) => assert!(!e.contains("out of range for a compile-time integer"), "parser refused the bound: {}", e),
    }
}
