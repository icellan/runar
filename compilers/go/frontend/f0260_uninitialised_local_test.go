package frontend

// F-0260: a local declaration without an initializer (`let fee: bigint;`)
// is refused, as the TS reference refuses it ("Variable 'fee' must have an
// initializer", spec/grammar.md's VariableDeclaration production). This tier
// used to default the local to 0, so `assert(paid >= fee)` compiled to
// `paid >= 0` (hex 00a2690000a0): a guard that accepts any non-negative
// payment.
//
// What this proves: the Go frontend refuses the shape, with the shared text
// and a source line, on .runar.ts (let/var/const, untyped, for-initializer,
// inside an if-body and a private helper), .runar.move (`let x;`,
// `let x: T;`, `let mut x: T;`), .runar.sol (`int x;`, `bool x;`) and
// .runar.py (bare annotation `x: Bigint`), and still accepts the same
// contracts written with an initializer. What it does NOT prove: the other
// tiers (their own suites and
// conformance/negatives/f0260-uninitialised-local-parity.test.ts), or that
// every legal declaration elsewhere is still accepted (the checked-in
// examples and conformance fixtures cover that).

import (
	"strings"
	"testing"
)

func f0260TS(decl string) string {
	return "import { SmartContract, assert } from 'runar-lang';\n" +
		"class U extends SmartContract {\n" +
		"  readonly t: bigint;\n" +
		"  constructor(t: bigint) { super(t); this.t = t; }\n" +
		"  public verify(paid: bigint): void {\n" +
		"    " + decl + "\n" +
		"    assert(paid >= fee);\n" +
		"  }\n" +
		"}\n"
}

func f0260Move(decl string) string {
	return "module U {\n" +
		"    use runar::types::{Int};\n" +
		"    struct U { t: Int, }\n" +
		"    public fun verify(contract: &U, paid: Int) {\n" +
		"        " + decl + "\n" +
		"        assert!(paid >= fee, 0);\n" +
		"    }\n" +
		"}\n"
}

func f0260Sol(decl string) string {
	return "pragma runar ^0.1.0;\n" +
		"contract U is SmartContract {\n" +
		"    int immutable t;\n" +
		"    constructor(int _t) { t = _t; }\n" +
		"    function verify(int paid) public {\n" +
		"        " + decl + "\n" +
		"        require(paid >= fee);\n" +
		"    }\n" +
		"}\n"
}

func f0260Py(decl string) string {
	return "from runar import SmartContract, Bigint, public, assert_\n\n" +
		"class U(SmartContract):\n" +
		"    t: Bigint\n\n" +
		"    def __init__(self, t: Bigint):\n" +
		"        super().__init__(t)\n" +
		"        self.t = t\n\n" +
		"    @public\n" +
		"    def verify(self, paid: Bigint):\n" +
		"        " + decl + "\n" +
		"        assert_(paid >= fee)\n"
}

func f0260Refused(t *testing.T, label, src, file, name string) {
	t.Helper()
	want := "Variable '" + name + "' must have an initializer"
	res := ParseSource([]byte(src), file)
	for _, e := range res.Errors {
		if e.Message == want {
			if e.Loc == nil || e.Loc.Line == 0 {
				t.Errorf("%s: diagnostic has no source line: %+v", label, e)
			}
			return
		}
	}
	var got []string
	for _, e := range res.Errors {
		got = append(got, e.Message)
	}
	t.Errorf("%s: want error %q, got [%s]", label, want, strings.Join(got, "; "))
}

func f0260Accepted(t *testing.T, label, src, file string) {
	t.Helper()
	res := ParseSource([]byte(src), file)
	for _, e := range res.Errors {
		t.Errorf("%s: unexpected error: %s", label, e.Message)
	}
	if res.Contract == nil {
		t.Errorf("%s: no contract", label)
	}
}

func TestF0260_TsUninitialisedLocalRefused(t *testing.T) {
	for _, decl := range []string{
		"let fee: bigint;",
		"let fee;",
		"var fee: bigint;",
		"const fee: bigint;",
		"let fee: bigint;\n    fee = paid;",
		"if (paid > 0n) { let fee: bigint; assert(fee == 0n); }\n    const fee = 1n;",
	} {
		f0260Refused(t, ".ts "+decl, f0260TS(decl), "U.runar.ts", "fee")
	}
	forInit := strings.Replace(f0260TS("const fee = 1n;"), "    const fee = 1n;\n",
		"    for (let i: bigint; i < 2n; i++) { }\n    const fee = 1n;\n", 1)
	f0260Refused(t, ".ts for-initializer", forInit, "U.runar.ts", "i")
	helper := strings.Replace(f0260TS("const fee = 1n;"), "  public verify",
		"  private h(): bigint { let k: bigint; return k; }\n  public verify", 1)
	f0260Refused(t, ".ts private helper", helper, "U.runar.ts", "k")
	f0260Accepted(t, ".ts control", f0260TS("let fee: bigint = 0n;"), "U.runar.ts")
}

func TestF0260_MoveUninitialisedLocalRefused(t *testing.T) {
	for _, decl := range []string{"let fee: Int;", "let fee;", "let mut fee: Int;"} {
		f0260Refused(t, ".move "+decl, f0260Move(decl), "U.runar.move", "fee")
	}
	f0260Accepted(t, ".move control", f0260Move("let fee: Int = 0;"), "U.runar.move")
}

func TestF0260_SolUninitialisedLocalRefused(t *testing.T) {
	for _, decl := range []string{"int fee;", "int fee;\n        fee = paid;"} {
		f0260Refused(t, ".sol "+decl, f0260Sol(decl), "U.runar.sol", "fee")
	}
	boolSrc := strings.Replace(f0260Sol("int fee = 0;"), "        int fee = 0;\n",
		"        bool ok;\n        int fee = 0;\n", 1)
	f0260Refused(t, ".sol bool ok;", boolSrc, "U.runar.sol", "ok")
	f0260Accepted(t, ".sol control", f0260Sol("int fee = 0;"), "U.runar.sol")
	// Contract PROPERTIES without an initializer stay legal.
	f0260Accepted(t, ".sol property", strings.Replace(f0260Sol("int fee = 0;"),
		"    int immutable t;\n", "    int immutable t;\n    int count;\n", 1), "U.runar.sol")
}

func TestF0260_PyBareAnnotationRefused(t *testing.T) {
	for _, decl := range []string{"fee: Bigint", "fee: Bigint\n        fee = paid", "fee = paid\n        fee: Bigint"} {
		f0260Refused(t, ".py "+decl, f0260Py(decl), "U.runar.py", "fee")
	}
	f0260Accepted(t, ".py control", f0260Py("fee: Bigint = 0"), "U.runar.py")
}
