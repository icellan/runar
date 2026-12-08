//! F-0260: a local declaration without an initializer is refused, as the TS
//! reference refuses it ("Variable 'fee' must have an initializer",
//! spec/grammar.md's VariableDeclaration production). On .runar.sol
//! (`int fee;`) and .runar.py (bare annotation `fee: Bigint`) this tier used
//! to default the local to 0, so `require(paid >= fee)` compiled to
//! `paid >= 0` (hex 00a2690000a0): a guard that accepts any non-negative
//! payment.
//!
//! What this proves: the Rust frontend refuses the shape on .runar.sol and
//! .runar.py with the shared text and a source line, still refuses it on
//! .runar.ts, and accepts the same contracts written with an initializer
//! (and a .sol contract PROPERTY without one). What it does NOT prove: the
//! other tiers (their own suites and
//! conformance/negatives/f0260-uninitialised-local-parity.test.ts), or that
//! every legal declaration elsewhere is still accepted.

use runar_compiler_rust::frontend::parser::parse_source;

fn ts(decl: &str) -> String {
    format!(
        "import {{ SmartContract, assert }} from 'runar-lang';\n\
class U extends SmartContract {{\n\
  readonly t: bigint;\n\
  constructor(t: bigint) {{ super(t); this.t = t; }}\n\
  public verify(paid: bigint): void {{\n\
    {}\n\
    assert(paid >= fee);\n\
  }}\n\
}}\n",
        decl
    )
}

fn sol(decl: &str, props: &str) -> String {
    format!(
        "pragma runar ^0.1.0;\n\
contract U is SmartContract {{\n\
    int immutable t;\n\
{}\
    constructor(int _t) {{ t = _t; }}\n\
    function verify(int paid) public {{\n\
        {}\n\
        require(paid >= fee);\n\
    }}\n\
}}\n",
        props, decl
    )
}

fn py(decl: &str) -> String {
    [
        "from runar import SmartContract, Bigint, public, assert_",
        "",
        "class U(SmartContract):",
        "    t: Bigint",
        "",
        "    def __init__(self, t: Bigint):",
        "        super().__init__(t)",
        "        self.t = t",
        "",
        "    @public",
        "    def verify(self, paid: Bigint):",
        &format!("        {}", decl),
        "        assert_(paid >= fee)",
        "",
    ]
    .join("\n")
}

fn refused(label: &str, src: &str, file: &str, name: &str) {
    let want = format!("Variable '{}' must have an initializer", name);
    let r = parse_source(src, Some(file));
    let hit = r.errors.iter().find(|d| d.message == want);
    let msgs: Vec<String> = r.errors.iter().map(|d| d.message.clone()).collect();
    let d = hit.unwrap_or_else(|| panic!("{}: want {:?}, got {:?}", label, want, msgs));
    if file.ends_with(".sol") || file.ends_with(".py") {
        let line = d.loc.as_ref().map(|l| l.line).unwrap_or(0);
        assert!(line > 0, "{}: diagnostic has no source line", label);
    }
}

fn accepted(label: &str, src: &str, file: &str) {
    let r = parse_source(src, Some(file));
    let msgs: Vec<String> = r.errors.iter().map(|d| d.message.clone()).collect();
    assert!(msgs.is_empty(), "{}: unexpected errors {:?}", label, msgs);
    assert!(r.contract.is_some(), "{}: no contract", label);
}

#[test]
fn f0260_ts_uninitialised_local_refused() {
    for decl in ["let fee: bigint;", "let fee;", "var fee: bigint;", "let fee: bigint;\n    fee = paid;"] {
        refused(&format!(".ts {}", decl), &ts(decl), "U.runar.ts", "fee");
    }
    accepted(".ts control", &ts("let fee: bigint = 0n;"), "U.runar.ts");
}

#[test]
fn f0260_sol_uninitialised_local_refused() {
    for decl in ["int fee;", "int fee;\n        fee = paid;"] {
        refused(&format!(".sol {}", decl), &sol(decl, ""), "U.runar.sol", "fee");
    }
    refused(".sol bool ok;", &sol("bool ok;\n        int fee = 0;", ""), "U.runar.sol", "ok");
    accepted(".sol control", &sol("int fee = 0;", ""), "U.runar.sol");
    // A contract PROPERTY without an initializer stays legal.
    accepted(".sol property", &sol("int fee = 0;", "    int count;\n"), "U.runar.sol");
}

#[test]
fn f0260_py_bare_annotation_refused() {
    for decl in ["fee: Bigint", "fee: Bigint\n        fee = paid", "fee = paid\n        fee: Bigint"] {
        refused(&format!(".py {}", decl), &py(decl), "U.runar.py", "fee");
    }
    accepted(".py control", &py("fee: Bigint = 0"), "U.runar.py");
}
