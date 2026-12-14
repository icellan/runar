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

// #279: a local the loop body rebinds BEFORE reading it, and that the
// enclosing scope reads AFTER the loop, must survive the final iteration (its
// final value is live past the loop). And (#280 follow-up) an output arm's
// "merges N local variables" refusal counts only the arm's DIRECT rebinds, so
// S3_nestedIf — whose output arm rebinds `a` and `b` only inside a nested
// `if` — compiles. Hexes are the fixed TS compiler's output.

const I279_I279_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class I279_i279 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 0n; let v1: bigint = 4n; let v2: bigint = 0n;
    for (let i = 0n; i < 1n; i++) { v0 = 1n; v1 = v0 + v1; }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}"#;

const I279_R2A_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class I279_r2a extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 1n; let v1: bigint = 2n; let v2: bigint = 3n;
    for (let i = 0n; i < 1n; i++) {
      v2 = 4n; if (n > 8n) { v1 = 5n; } else { v2 = v2 + 3n; } v0 = v2 + v1; v1 = v2 - v0;
    }
    v0 = v1 + 1n;
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}"#;

const I279_R2B_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class I279_r2b extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 1n; let v1: bigint = 2n; let v2: bigint = 3n;
    if (n > 0n) { for (let i = 0n; i < 1n; i++) { for (let j = 0n; j < 1n; j++) { v0 = 2n; } v1 = v0; } }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}"#;

const S3_NESTED_IF_SOURCE: &str = r#"import { StatefulSmartContract, assert } from 'runar-lang';

class S3_nestedIf extends StatefulSmartContract {
  count: bigint;
  tot: bigint;
  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
  public step(n: bigint) {
    let a: bigint = n;
    let b: bigint = 1n;
    if (n > 3n) { if (n > 5n) { a = a + 1n; b = b + 1n; } this.addOutput(60000n, a, b); }
    else { this.addOutput(60000n, n, b); }
  }
}"#;

#[test]
fn i279_loop_final_value_read_after_loop_matches_ts_script() {
    let cases = [
        ("i279/fold-on", I279_I279_SOURCE, "I279_i279.runar.ts", false,
            "005400005176547a937b75567a7b7c9d547a9d7b9c7777"),
        ("i279/fold-off", I279_I279_SOURCE, "I279_i279.runar.ts", true,
            "005400005176547a937b75567a7b7c9d547a9d7b9c7777"),
        ("r2a/fold-on", I279_R2A_SOURCE, "I279_r2a.runar.ts", false,
            "5152530054587a58a063557652797b7567575479787b75687b75547a757c537a537a537a76547a936e94537a7551787c93587a9d567a9d547a7b7c9c777777"),
        ("r2a/fold-off", I279_R2A_SOURCE, "I279_r2a.runar.ts", true,
            "5152530054587a58a063557652797b756753787c935479787b75687b75547a757c537a537a537a76547a936e94537a7551787c93587a9d567a9d547a7b7c9c777777"),
        ("r2b/fold-on", I279_R2B_SOURCE, "I279_r2b.runar.ts", false,
            "515253567a00a06300005277767b756e7b757b75675279527968537a75537a757b557a537a7c9d537a7b7c9d7c9c"),
        ("r2b/fold-off", I279_R2B_SOURCE, "I279_r2b.runar.ts", true,
            "515253567a00a06300005277767b756e7b757b75675279527968537a75537a757b557a537a7c9d537a7b7c9d7c9c"),
        ("nestedIf/fold-on", S3_NESTED_IF_SOURCE, "S3_nestedIf.runar.ts", false,
            "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81557951577953a063577a55a0635152797c93526e7b757b75676e687b757b750360ea005879016a7e537a58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00587a5979016a7e7c58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e7768557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777"),
        ("nestedIf/fold-off", S3_NESTED_IF_SOURCE, "S3_nestedIf.runar.ts", true,
            "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81557951577953a063577a55a0635152797c935152797c936e7b757b75676e687b757b750360ea005879016a7e537a58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00587a5979016a7e7c58807e7b58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e7768557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777"),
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

// review r3 (#279 follow-up): an `if` inside a loop implicitly READS the
// locals one arm rebinds that the other arm does not (the untaken path keeps
// their incoming value), so a read before it — its condition, or an earlier
// read in the body — must not consume them. And an output arm's "reassigns
// local variables read after it" refusal counts only the arm's DIRECT rebinds,
// so S3E — whose output arm rebinds `a` and `b` only inside a nested `if`,
// both read after it — compiles. Hexes are the fixed TS compiler's output.

const I279_COND_REBIND_CARRIED_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class I279_condRebindCarried extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 0n; let v1: bigint = 0n; let v2: bigint = 0n;
    v1 = n + 5n;
    for (let i = 0n; i < 2n; i++) { if (n > 4n) { v1 = n; } const w: bigint = v1; v2 = v2 + w; }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}"#;

const I279_COND_REBIND_AFTER_COND_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class I279_condRebindAfterCond extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 1n; let v1: bigint = 0n; let v2: bigint = 0n;
    v0 = n - 2n;
    for (let i = 0n; i < 1n; i++) { if (v0 > 2n) { v0 = 7n; } }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}"#;

const R3_C1_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class R3_C1 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, p: bigint, e0: bigint, e1: bigint, e2: bigint) {
    let v0: bigint = 4n; let v1: bigint = 4n; let v2: bigint = 0n; if (p >= 8n) { } else { for (let i3 = 0n; i3 < 3n; i3++) { if (n >= 1n) { v1 = i3 - 1n; } const w6: bigint = v1; } }
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}"#;

const S3E_SOURCE: &str = r#"import { StatefulSmartContract, assert } from 'runar-lang';

class S3E extends StatefulSmartContract {
  count: bigint;
  tot: bigint;
  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
  public step(n: bigint, e: bigint) {
    let a: bigint = n;
    let b: bigint = 1n;
    if (n > 3n) { if (n > 5n) { a = a + 1n; b = b + 1n; } this.addOutput(60000n, a, b); }
    else { this.addOutput(60000n, n, b); }
    assert(a + b === e);
  }
}"#;

#[test]
fn r3_if_implicit_read_in_loop_matches_ts_script() {
    let cases = [
        ("condRebindCarried/fold-on", I279_COND_REBIND_CARRIED_SOURCE, "I279_condRebindCarried.runar.ts", false,
            "0000005679559300587954a06358796778687b7576537a7c937b7551587954a063587a67587a75527968537a7576537a7c937b75567a547a7c9d547a7b7c9d7b9c77"),
        ("condRebindCarried/fold-off", I279_COND_REBIND_CARRIED_SOURCE, "I279_condRebindCarried.runar.ts", true,
            "0000005679559300587954a06358796778687b7576537a7c937b7551587954a063587a67587a75527968537a7576537a7c937b75567a547a7c9d547a7b7c9d7b9c77"),
        ("condRebindAfterCond/fold-on", I279_COND_REBIND_AFTER_COND_SOURCE, "I279_condRebindAfterCond.runar.ts", false,
            "510000567a5294005252797ca063576778687b7577567a9d547a7b7c9d7b9c77"),
        ("condRebindAfterCond/fold-off", I279_COND_REBIND_AFTER_COND_SOURCE, "I279_condRebindAfterCond.runar.ts", true,
            "510000567a5294005252797ca063576778687b7577567a9d547a7b7c9d7b9c77"),
        ("r3c1/fold-on", R3_C1_SOURCE, "R3_C1.runar.ts", false,
            "545400567a58a26378577a756700577951a2638c677578687b757651587951a2638c677578687b757652597a51a2638c677578687b757678547a75537a75777b7c687b757c557a537a7c9d537a7b7c9d7c9c"),
        ("r3c1/fold-off", R3_C1_SOURCE, "R3_C1.runar.ts", true,
            "545400567a58a26378577a756700577951a2638c677578687b757651587951a2638c677578687b757652597a51a2638c677578687b757678547a75537a75777b7c687b757c557a537a7c9d537a7b7c9d7c9c"),
        ("s3e/fold-on", S3E_SOURCE, "S3E.runar.ts", false,
            "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686857798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81567951587953a063587a55a0635152797c93526e7b757b75676e687b757b750360ea005979016a7e537958807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00597a5a79016a7e7c58807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e687b7b93577a9d557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777"),
        ("s3e/fold-off", S3E_SOURCE, "S3E.runar.ts", true,
            "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686857798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758260947f77587f7c817c81567951587953a063587a55a0635152797c935152797c936e7b757b75676e687b757b750360ea005979016a7e537958807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670360ea00597a5a79016a7e7c58807e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e687b7b93577a9d557a557a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa537a820128947f7701207f7587777777"),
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

// #260 round 5 + #284: an inlined helper's parameters are bound in two phases
// and its scope is closed at exit (helper-born slots left on the stack are
// renamed out of reach), so a helper that reuses a caller's local name — as a
// local, a parameter, or via an argument spelling an earlier parameter — no
// longer shadows the caller's slot. And a read that would resolve a name to a
// slot older than its newest binding is refused (fail-closed guard). Hexes are
// the fixed TS compiler's output.

const R56_H_LOCALCOLLIDE_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class H_localCollide extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private f(a: bigint): bigint { let x: bigint = a; x = x + 1n; return x * 2n; }
  public v(n: bigint, p: bigint, e: bigint) {
    let x: bigint = p + 3n; const r: bigint = this.f(n); x = x + r;
    assert(x === e);
  }
}"#;

const R56_H_NESTED_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class H_nested extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private f(a: bigint): bigint { a = a + 1n; return a * 3n; }
  private g(b: bigint): bigint { const c: bigint = this.f(b); return c + 1n; }
  public v(n: bigint, p: bigint, e: bigint) {
    let a: bigint = p + 2n; const r: bigint = this.g(n); a = a + r;
    assert(a === e);
  }
}"#;

const R56_H_ARGSPELLSEARLIER_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class H_argSpellsEarlier extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private f(v1: bigint, v0: bigint): bigint { for (let k = 0n; k < 2n; k++) { if (v0 > k) { v1 = v1 + k; } } return v1; }
  public v(n: bigint, p: bigint, e: bigint) {
    let v0: bigint = 1n; let v1: bigint = p + 1n; v1 = this.f(1n, v1); v0 = v1 + n;
    assert(v0 === e);
  }
}"#;

const R56_H_SAMENAMEARG_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class H_sameNameArg extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private f(x: bigint): bigint { x = x + 1n; return x * 2n; }
  public v(n: bigint, p: bigint, e: bigint) {
    let x: bigint = p + n; const r: bigint = this.f(x); x = x + r;
    assert(x === e);
  }
}"#;

const R56_S284_UPDATES_SOURCE: &str = r#"import { StatefulSmartContract, assert } from 'runar-lang';

class S284_updates extends StatefulSmartContract {
  count: bigint;
  tot: bigint;
  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
  private f(a: bigint): bigint { let x: bigint = a; x = x + 1n; this.count = this.count + x; return x * 2n; }
  public v(n: bigint) { let x: bigint = n + 3n; const r: bigint = this.f(n); x = x + r; this.tot = x + this.count; }
}"#;

const R56_REFUSE_NESTREAD_SOURCE: &str = r#"import { SmartContract, assert } from 'runar-lang';

class REFUSE_nestRead extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint) {
    let v0: bigint = 1n; v0 = n - 2n; for (let i = 0n; i < 1n; i++) { const w: bigint = v0 + 0n; for (let j = 0n; j < 1n; j++) { if (n > 100n) { v0 = 7n; } } }
    assert(v0 === e0);
  }
}"#;

#[test]
fn r56_helper_scope_matches_ts_script() {
    let cases = [
        ("H_localCollide/fold-on", R56_H_LOCALCOLLIDE_SOURCE, "H_localCollide.runar.ts", false,
            "7c53937b51787c9352957653797c9376557a9c77777777"),
        ("H_localCollide/fold-off", R56_H_LOCALCOLLIDE_SOURCE, "H_localCollide.runar.ts", true,
            "7c53937b51787c9352957653797c9376557a9c77777777"),
        ("H_nested/fold-on", R56_H_NESTED_SOURCE, "H_nested.runar.ts", false,
            "7c52937b768b53958b52797c9376547a9c777777"),
        ("H_nested/fold-off", R56_H_NESTED_SOURCE, "H_nested.runar.ts", true,
            "7c52937b768b53958b52797c9376547a9c777777"),
        ("H_argSpellsEarlier/fold-on", R56_H_ARGSPELLSEARLIER_SOURCE, "H_argSpellsEarlier.runar.ts", false,
            "517b8b5178006ea0637b7c937c677568517c78a0639367756876557a93547a9c777777"),
        ("H_argSpellsEarlier/fold-off", R56_H_ARGSPELLSEARLIER_SOURCE, "H_argSpellsEarlier.runar.ts", true,
            "517b8b5178006ea0637b7c937c677568517c78a0639367756876557a93547a9c777777"),
        ("H_sameNameArg/fold-on", R56_H_SAMENAMEARG_SOURCE, "H_sameNameArg.runar.ts", false,
            "7c7b9376768b529552797c93537a9c7777"),
        ("H_sameNameArg/fold-off", R56_H_SAMENAMEARG_SOURCE, "H_sameNameArg.runar.ts", true,
            "7c7b9376768b529552797c93537a9c7777"),
        ("S284_updates/fold-on", R56_S284_UPDATES_SOURCE, "S284_updates.runar.ts", false,
            "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f758260947f77587f7c817c8154795393557a51787c9354797893557a75527b7c957654797c9376537993567a755679820134947f77587f758158797ca269537a58807c58807e5579577a7c7558806b5679016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa557a820128947f7701207f75877777777777"),
        ("S284_updates/fold-off", R56_S284_UPDATES_SOURCE, "S284_updates.runar.ts", true,
            "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201119d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f758260947f77587f7c817c8154795393557a51787c9354797893557a75527b7c957654797c9376537993567a755679820134947f77587f758158797ca269537a58807c58807e5579577a7c7558806b5679016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa557a820128947f7701207f75877777777777"),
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

// REFUSE_nestRead: the loop body reads v0 before a nested loop's else-less if
// rebinds it; the read would resolve to a superseded slot, so the compiler
// must refuse rather than emit a script that may use the wrong value.
#[test]
fn r56_superseded_read_refused() {
    for fold_off in [false, true] {
        let opts = CompileOptions {
            disable_constant_folding: fold_off,
            ..CompileOptions::default()
        };
        match compile_from_source_str_with_options(R56_REFUSE_NESTREAD_SOURCE, Some("REFUSE_nestRead.runar.ts"), &opts) {
            Ok(artifact) => panic!("fold-off={}: compiled ({}), want a refusal", fold_off, artifact.script),
            Err(e) => assert!(
                e.contains("older binding of the same name"),
                "fold-off={}: refused for the wrong reason: {}",
                fold_off,
                e
            ),
        }
    }
}
