//! Issue #260: a ByteString local rebound after an older binding of the same
//! name, then merged out of an `if`, read the DEAD older value after OP_ENDIF.
//!
//! Mirrors the fixed TypeScript compiler (05-stack-lower.ts, declared-results
//! reconcile in lowerIf). `let s = '30'; ...; s = num2bin(...)` leaves the dead
//! `'30'` slot in the parent stack under the same name. The #149 sink after
//! OP_ENDIF rolled every crossed slot above the merged result — including that
//! dead same-named slot, which then shadowed the result, so
//! `assert(s === expected)` compared against '30'. Silent miscompile.
//!
//! Fix: the #149 sink is gone; after OP_ENDIF, always
//! restore the parent's pre-`if` layout with each stale slot replaced in place
//! by its result. Fail closed if a result is not the shallowest slot of its
//! name. The hexes are the fixed TS compiler's output (fold on and off agree).

use runar_compiler_rust::{compile_from_source_str_with_options, CompileOptions};

const ONE_IF_SOURCE: &str = r#"import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

class I260_oneIf extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, expected: ByteString) {
    let s: ByteString = '30';
    let m: bigint = n / 10n;
    s = num2bin(48n + (n % 10n), 1n);
    if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
    assert(s === expected);
  }
}"#;

const M_FIRST_SOURCE: &str = r#"import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

class I260_mFirst extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, expected: ByteString) {
    let m: bigint = n / 10n;
    let s: ByteString = '30';
    s = num2bin(48n + (n % 10n), 1n);
    if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
    assert(s === expected);
  }
}"#;

const ONE_IF_HEX: &str = "013052795a960130547a5a979351800052797ca06301305a53797c97935180787e5a53797c966e7b757b756776527968537a757b757c537a877777";
const M_FIRST_HEX: &str = "785a9601300130547a5a979351800053797ca06301305a54797c97935180787e5a54797c966e7b757b756776537968547a757b757b7b537a877777";

fn compile_script_hex(source: &str, file_name: &str, disable_constant_folding: bool) -> String {
    let opts = CompileOptions {
        disable_constant_folding,
        ..CompileOptions::default()
    };
    match compile_from_source_str_with_options(source, Some(file_name), &opts) {
        Ok(artifact) => artifact.script,
        Err(e) => panic!("compilation failed: {}", e),
    }
}

#[test]
fn i260_shadowed_merged_local_matches_ts_script() {
    let cases = [
        ("oneIf/fold-on", ONE_IF_SOURCE, "I260_oneIf.runar.ts", false, ONE_IF_HEX),
        ("oneIf/fold-off", ONE_IF_SOURCE, "I260_oneIf.runar.ts", true, ONE_IF_HEX),
        ("mFirst/fold-on", M_FIRST_SOURCE, "I260_mFirst.runar.ts", false, M_FIRST_HEX),
        ("mFirst/fold-off", M_FIRST_SOURCE, "I260_mFirst.runar.ts", true, M_FIRST_HEX),
    ];
    for (label, source, file_name, fold_off, want) in cases {
        let got = compile_script_hex(source, file_name, fold_off);
        assert_eq!(
            got, want,
            "{}: script hex diverged from the fixed TS compiler",
            label
        );
    }
}

// #260 follow-up (#280/#281): a local rebound only inside a NESTED `if` arm or
// loop body of an outer `if` arm is merged out of the outer `if` too, and the
// post-ENDIF in-place restore of the pre-`if` layout runs unconditionally (the
// #149 sink_below repair is gone). Hexes are the fixed TS compiler's output.

const P1_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class I260_p1 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 4n; let v1: bigint = 1n;
    if (n > 7n) {
      if (n > 8n) { v0 = 1n; v0 = 2n; }
      if (n > 9n) { } else { v1 = 1n; v0 = 1n; }
    } else { v1 = 5n; }
    assert(v0 === e0); assert(v1 === e1);
  }
}"#;

const I280_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class I260_i280 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 3n; let v1: bigint = 4n;
    if (v0 > 4n) { } else { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }
    assert(v0 === e0); assert(v1 === e1);
  }
}"#;

const I281_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class I260_i281 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { } else { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }
    assert(v0 === e0); assert(v1 === e1);
  }
}"#;

const P1_HEX: &str = "5451547957a063547958a063515267787668537a75557a59a0635279786751516e7b757b75687b75537a757c7b7b527978547a537a537a537a7b756755765379577a757b7568537a757b757c537a7b7c9d7c9c";

#[test]
fn i260_nested_rebind_merged_matches_ts_script() {
    let cases = [
        ("p1/fold-on", P1_SOURCE, "I260_p1.runar.ts", false, P1_HEX),
        ("p1/fold-off", P1_SOURCE, "I260_p1.runar.ts", true, P1_HEX),
        ("i280/fold-on", I280_SOURCE, "I260_i280.runar.ts", false,
            "5354006378670052777677687b757c537a7b7c9d7c9c77"),
        ("i280/fold-off", I280_SOURCE, "I260_i280.runar.ts", true,
            "53545452797ca06378670052777677687b757c537a7b7c9d7c9c77"),
        ("i281/fold-on", I281_SOURCE, "I260_i281.runar.ts", false,
            "5354547a00a06378675163515567787668537a7576537a7b7b77687b757c537a7b7c9d7c9c"),
        ("i281/fold-off", I281_SOURCE, "I260_i281.runar.ts", true,
            "5354547a00a063786751787ca063517652799367787668537a7576537a7b7b77687b757c537a7b7c9d7c9c"),
    ];
    let mut failures = Vec::new();
    for (label, source, file_name, fold_off, want) in cases {
        let got = compile_script_hex(source, file_name, fold_off);
        if got != want {
            failures.push(format!("{}: want {}\n  got {}", label, want, got));
        }
    }
    assert!(failures.is_empty(), "script hex diverged from the fixed TS compiler:\n{}", failures.join("\n"));
}
