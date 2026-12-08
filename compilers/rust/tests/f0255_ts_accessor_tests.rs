//! F-0255 / F-0193: on .runar.ts a get/set accessor is not a contract method.
//! This tier used to take it for one: `public get open() { assert(true); }`
//! became a second spending entry point (76009c637500ac67519d5168, an
//! OP_TRUE arm), and a private getter a helper `this.k()` could call (TS
//! refuses). A body-less `get k(): bigint;` was refused as a method that
//! returns nothing.
//!
//! What this proves: the Rust frontend drops every accessor (get, set,
//! static, with or without a body), keeps the methods around it, and refuses
//! a `public` one with the shared text; a directive on an accessor is
//! reported as lost, as in TS. What it does NOT prove: the other tiers (their
//! own suites and conformance/negatives/f0193-ts-class-member-skip-parity
//! .test.ts, which also compares the scripts), or anything on chain.

use runar_compiler_rust::frontend::ast::Visibility;
use runar_compiler_rust::frontend::parser::parse_source;

const HEAD: &str = "import { SmartContract, assert, checkSig } from 'runar-lang';\n\
import type { PubKey, Sig } from 'runar-lang';\n\
export class Escrow extends SmartContract {\n\
  readonly a: PubKey;\n\
  readonly b: PubKey;\n\
  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }\n\
  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n";
const REFUND: &str = "  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n";

fn src(extra: &str) -> String {
    format!("{}{}{}}}\n", HEAD, extra, REFUND)
}

#[test]
fn f0255_accessors_are_not_methods() {
    for extra in [
        "  get parties(): PubKey { return this.a; }\n",
        "  set parties(v: PubKey) { }\n",
        "  get p(): bigint { return 1n; }\n  set p(v: bigint) { }\n",
        "  private get k(): bigint { return 1n; }\n",
        "  static get k(): bigint { return 1n; }\n",
        "  get k(): bigint;\n",
    ] {
        let r = parse_source(&src(extra), Some("Escrow.runar.ts"));
        let errs: Vec<String> = r.errors.iter().map(|d| d.message.clone()).collect();
        assert!(errs.is_empty(), "{:?}: unexpected errors {:?}", extra, errs);
        let got: Vec<String> = r
            .contract
            .expect("contract")
            .methods
            .iter()
            .map(|m| format!("{}:{}", m.name, if m.visibility == Visibility::Public { "public" } else { "private" }))
            .collect();
        assert_eq!(got, vec!["release:public", "refund:public"], "{:?}", extra);
    }
}

#[test]
fn f0255_public_accessor_is_refused() {
    let want = "accessor 'open' is declared public: a get/set accessor is not a contract method \
                and never a spending entry point; declare a public method instead";
    for extra in [
        "  public get open() { assert(true); }\n",
        "  public set open(v: bigint) { assert(v > 0n); }\n",
    ] {
        let errs: Vec<String> = parse_source(&src(extra), Some("Escrow.runar.ts"))
            .errors
            .into_iter()
            .map(|d| d.message)
            .collect();
        assert!(errs.iter().any(|e| e == want), "{:?}: got {:?}", extra, errs);
    }
}

#[test]
fn f0255_directive_on_accessor_is_lost() {
    let errs: Vec<String> = parse_source(
        &src("  /** @sighash ALL|FORKID */\n  get k(): PubKey { return this.b; }\n"),
        Some("Escrow.runar.ts"),
    )
    .errors
    .into_iter()
    .map(|d| d.message)
    .collect();
    assert!(
        errs.iter().any(|e| e.contains("@sighash directive is not attached to any method")),
        "got {:?}",
        errs
    );
}
