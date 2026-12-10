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
//! Fix: when a result's name occurs >= 2 times in the parent, skip the sink and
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
