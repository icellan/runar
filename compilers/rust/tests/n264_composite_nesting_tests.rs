//! N-264: call depth x nesting must not overflow the host stack.
//!
//! Private methods are inlined at every call site, so F-213's per-method
//! nesting bound (128) and N-180's call-depth bound (128) compose
//! multiplicatively: a chain of D helpers that each call the next under K
//! nested ifs is D*K nested ifs after inlining. On a 2 MiB thread stack (Rust's
//! default for spawned threads, where `compile_check` may run) this tier
//! aborted the process at D=8 x 120; the CLI's 8 MiB main thread aborted at
//! D=32 x 120. User decision R106: lower iteratively, with an explicit work
//! stack.
//!
//! The source is remediation-logs/N-180/compgen.py's shape. The pinned digests
//! are sha256 of the script hex Go printed for the same
//! source (at c23deb24d, after the X-0004/X-0005 re-pin): goroutine stacks grow, so
//! Go compiled every depth, and its D=8 output was byte-identical to all six
//! other tiers'.
//!
//! What these tests prove: the library compiles D=32 x 120 (3,840 nested ifs)
//! and the deepest admissible chain D=127 x 120 on a 2 MiB thread stack,
//! byte-identical to Go. A stack overflow aborts this whole test binary rather
//! than failing one test, which is why the item has its own test file.
//!
//! What they do NOT prove: the other tiers (conformance/negatives/
//! n264-composite-nesting-parity.test.ts drives all seven CLIs), nor that Go's
//! deep output is right beyond agreeing with every tier at D=8.

use sha2::{Digest, Sha256};

/// remediation-logs/N-180/compgen.py, verbatim.
fn comp(d: usize, k: usize) -> String {
    let mut s = String::from("import { SmartContract, assert } from 'runar-lang';\nclass P extends SmartContract {\n readonly t: bigint;\n constructor(t: bigint) { super(t); this.t = t; }\n");
    for i in 0..d {
        s.push_str(&format!(" private m{}(x: bigint): bigint {{\n", i));
        s.push_str("  let r: bigint = x;\n");
        for j in 0..k {
            s.push_str(&format!("  if (x > {}n) {{\n", j));
        }
        s.push_str(&format!("  r = this.m{}(x);\n", i + 1));
        for _ in 0..k {
            s.push_str("  }\n");
        }
        s.push_str("  return r;\n }\n");
    }
    s.push_str(&format!(" private m{}(x: bigint): bigint {{ return x; }}\n public verify(a: bigint) {{ assert(this.m0(a) == this.t); }}\n}}\n", d));
    s
}

fn digest_on_2mib_thread(d: usize) -> String {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let file = format!("comp{}k120.runar.ts", d);
            let artifact = runar_compiler_rust::compile_from_source_str(&comp(d, 120), Some(&file))
                .expect("composite chain compiles");
            hex::encode(Sha256::digest(artifact.script.as_bytes()))
        })
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn d32_x_120_compiles_byte_identical_to_go() {
    assert_eq!(
        digest_on_2mib_thread(32),
        // N-216 (2026-10-21): re-pinned to the post-fix Go output (D=32: 30586 -> 30525 B, D=127: 121406 -> 121155 B); the opcode diff vs the 5b75534ec pin is only the branch-reconcile `<k> OP_ROLL` -> OP_SWAP / OP_ROT folds.
        // X-0004/X-0005 (c23deb24d) re-pin: inlined helpers no longer share the caller's stack namespace (x, r, tN collide); D=8 7629 -> 7615 B, D=32 30525 -> 30463 B, D=127 121155 -> 120903 B; the opcode diff is residue-cleanup placement only (ROT/DROP/NIP/DUP); Go, Rust and TS moved identically, and old and new scripts execute as the source on @bsv/sdk Spend. Regenerate: build compilers/go, then `runar-go --source compDk120.runar.ts --hex | tr -d '\n' | shasum -a 256`, with comp(D, 120) as the n264 tests generate it.
        // Restoring the caller's own bindings after an inlined call re-pins it: D=8 7615 -> 7592 B, D=32 30463 -> 30368 B, D=127 120903 -> 120523 B; the new scripts execute as the source on @bsv/sdk Spend.
        "87e116949a48159665604885703cae31d96429dac4ba6870a20f2f9f3edfff6a"
    );
}

#[test]
fn d127_x_120_compiles_byte_identical_to_go() {
    assert_eq!(
        digest_on_2mib_thread(127),
        "47f47568d2ce2d7968d9c8feafb76d25a6cd6771f8fec1b9b697201197c7f827"
    );
}
