//! F-0264 (CL-BUG-496) — a `.runar.ts` asm() object literal accepts only plain
//! `name: value` entries, and its string body is the source text.
//!
//! Pre-fix this tier skipped every other entry without a diagnostic. With
//! `const in_arity = 2n; asm({ body: '9c', in_arity, out_arity: 1 })` the
//! arity fell back to 0 and the contract compiled to `529c777777` instead of
//! `9c` (OP_NUMEQUAL over a and b). The honest spend a=b=1 failed, and a
//! spender who padded the unlocking script satisfied another predicate.
//!
//! What this proves: shorthand, spread, method, accessor, computed-key and
//! quoted-key entries are compile errors with the TS reference's sentence at
//! the entry, and an escape in a string body or in a `push('..')` argument is
//! refused as non-hex, not decoded. The plain form still compiles to `9c`.
//! What it does NOT prove: anything about the other tiers.

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

fn compile(call: &str) -> Result<String, String> {
    let src = format!(
        "import {{ UnsafeSmartContract, asm }} from 'runar-lang';
class A extends UnsafeSmartContract {{
  constructor() {{ super(); }}
  public unlock(a: bigint, b: bigint) {{
    {call};
  }}
}}
"
    );
    compile_from_source_str_with_options(&src, Some("A.runar.ts"), &CompileOptions::default()).map(|a| a.script)
}

fn assert_refused(call: &str, want: &str) {
    match compile(call) {
        Ok(hex) => panic!("{call}: accepted as {hex}"),
        Err(e) => assert!(e.contains(want), "{call}: want {want:?}, got {e}"),
    }
}

#[test]
fn f0264_entry_that_is_not_a_plain_assignment_is_refused() {
    for (entry, kind) in [
        ("in_arity", "ShorthandPropertyAssignment"),
        ("...{ in_arity: 2 }", "SpreadAssignment"),
        ("in_arity() { return 2n; }", "MethodDeclaration"),
        ("get in_arity() { return 2n; }", "GetAccessor"),
        ("set in_arity(v) { }", "SetAccessor"),
    ] {
        assert_refused(
            &format!("asm({{ body: '9c', {entry}, out_arity: 1 }})"),
            &format!(
                "A.runar.ts:5:22: asm() object-literal entries must be plain property assignments (got '{kind}'). \
                 Shorthand, spread, and method shorthand are not supported."
            ),
        );
    }
}

#[test]
fn f0264_key_that_is_not_a_plain_name_is_refused() {
    assert_refused(
        "asm({ body: '9c', ['in_arity']: 2, out_arity: 1 })",
        "A.runar.ts:5:22: asm() does not accept the '['in_arity']' field",
    );
    assert_refused(
        "asm({ body: '9c', 'in_arity': 2, out_arity: 1 })",
        "A.runar.ts:5:22: asm() does not accept the ''in_arity'' field",
    );
}

#[test]
fn f0264_string_body_is_read_as_source_text() {
    assert_refused(
        r"asm({ body: '\x39\x63', in_arity: 2, out_arity: 1 })",
        "asm() body contains non-hex characters",
    );
    assert_refused(
        r"asm({ body: [push('\x39\x63'), OP_DROP, OP_NUMEQUAL], in_arity: 2, out_arity: 1 })",
        r"push() ByteString argument must be even-length hex (got '\x39\x63')",
    );
}

#[test]
fn f0264_plain_entries_still_compile() {
    for call in [
        "asm({ body: '9c', in_arity: 2, out_arity: 1 })",
        "asm({ body: \"9c\", in_arity: 2n })",
        "asm({ body: `9c`, in_arity: 2, })",
        "asm({ /* c */ body: [OP_NUMEQUAL], /* d */ in_arity: 2 })",
    ] {
        assert_eq!(compile(call).as_deref(), Ok("9c"), "{call}");
    }
    assert_eq!(compile("asm({ body: [push('9c'), OP_DROP, OP_NUMEQUAL], in_arity: 2 })").as_deref(), Ok("019c759c"));
}
