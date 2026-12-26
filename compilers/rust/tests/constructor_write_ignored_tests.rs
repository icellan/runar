//! A constructor write that no compiled contract would carry is refused, and so is
//! any statement in a .runar.go / .runar.rs init() other than `property = value`. The
//! constructor body is not compiled into the locking script, so `c: bigint = 0n` with
//! `this.c = 5n` in the constructor used to deploy 0 without a diagnostic.
//!
//! What this proves, for this tier: a literal, a conditional write, a parameter write and
//! a write in a called method are each refused once, on their own line; a parameter
//! assigned over an initializer and a write to a shadowing local are accepted.
//! What it does not prove: the other tiers, the other surfaces and the compiled bytes
//! (conformance/negatives/constructor-write-ignored-parity.test.ts).

use runar_compiler_rust::frontend::parser::parse_source;
use runar_compiler_rust::frontend::validator::validate;

const SRC: &str = r#"import { StatefulSmartContract, assert } from 'runar-lang';
class P extends StatefulSmartContract {
  k: bigint;
  c: bigint = 0n;
  constructor(k: bigint, c: bigint) {
    super(k, c);
    this.k = k;
    this.c = c;
    BODY
  }
  private reset(): void { this.c = 5n; }
  public u(x: bigint) {
    assert(x > 0n);
    this.c = x;
    this.k = x;
  }
}
"#;

const REFUSED: &str = "this.c = 5n;
    if (k > 3n) { this.c = c; }
    k++;
    this.reset();";
const ACCEPTED: &str = "if (k > 3n) {
      let c: bigint = 1n;
      c = 2n;
    }";

const GO: &str = r#"package contract

import "github.com/icellan/runar/packages/runar-go"

type P struct {
	runar.StatefulSmartContract
	C runar.Int
	K runar.Int
}

func (c *P) init() {
	c.C = 0
	if true { c.K = 5 }
	c.Cc = 5
}

func (c *P) U(x runar.Int) {
	c.C = x
	c.K = x
}
"#;

const RS: &str = r##"use runar::prelude::*;

#[runar::stateful_contract]
pub struct P {
    pub c: Bigint,
    pub k: Bigint,
}

impl P {
    fn init(&mut self) {
        self.c = 0;
        if true { self.k = 5; }
        self.cc = 5;
    }

    pub fn u(&mut self, x: Bigint) {
        self.c = x;
        self.k = x;
    }
}
"##;

const INIT: &str = "init() may contain only 'property = value' assignments to declared properties; any other statement in it would be ignored";

fn sentence(name: &str) -> String {
    format!("The constructor's write to '{}' would be ignored: the constructor body is not compiled into the locking script, and only a top-level assignment of a constructor parameter to a property sets a value. Give the property a literal initializer, or pass the value as a constructor argument.", name)
}

fn diagnostics(source: &str, file: &str) -> Vec<(usize, String)> {
    let res = parse_source(source, Some(file));
    let mut errors = res.errors;
    if errors.is_empty() {
        errors = validate(res.contract.as_ref().expect("contract")).errors;
    }
    let mut out: Vec<(usize, String)> =
        errors.iter().map(|e| (e.loc.as_ref().expect("located").line, e.message.clone())).collect();
    out.sort_by_key(|e| e.0);
    out
}

#[test]
fn ignored_constructor_writes_are_refused() {
    assert_eq!(
        diagnostics(&SRC.replace("BODY", REFUSED), "P.runar.ts"),
        [(9, sentence("c")), (10, sentence("c")), (11, sentence("k")), (12, sentence("c"))]
    );
}

#[test]
fn honoured_constructor_writes_are_accepted() {
    assert!(diagnostics(&SRC.replace("BODY", ACCEPTED), "P.runar.ts").is_empty());
}

#[test]
fn other_statements_in_init_are_refused() {
    assert_eq!(diagnostics(GO, "P.runar.go"), [(13, INIT.to_string()), (14, INIT.to_string())]);
    assert_eq!(diagnostics(RS, "P.runar.rs"), [(12, INIT.to_string()), (13, INIT.to_string())]);
}
