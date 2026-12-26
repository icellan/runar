package frontend

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// A constructor write that no compiled contract would carry is refused, and so is
// any statement in a .runar.go / .runar.rs init() other than `property = value`. The
// constructor body is not compiled into the locking script, so `c: bigint = 0n` with
// `this.c = 5n` in the constructor used to deploy 0 without a diagnostic.
//
// What this proves, for this tier: a literal, a conditional write, a parameter write and
// a write in a called method are each refused once, on their own line; a parameter
// assigned over an initializer and a write to a shadowing local are accepted.
// An output intrinsic, an assert or a discarded built-in call reached from the constructor, and a second constructor are refused; a
// .runar.sol local that hides a property is accepted.
// What it does not prove: the other tiers, the other surfaces and the compiled bytes
// (conformance/negatives/constructor-write-ignored-parity.test.ts).

const ctorWriteSrc = `import { StatefulSmartContract, assert } from 'runar-lang';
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
`

const ctorWriteRefused = `this.c = 5n;
    if (k > 3n) { this.c = c; }
    k++;
    this.reset();`

const ctorWriteAccepted = `if (k > 3n) {
      let c: bigint = 1n;
      c = 2n;
    }`

const ctorWriteGoInit = `package contract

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
`

const ctorWriteRustInit = `use runar::prelude::*;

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
`

func ctorWriteDiagnostics(t *testing.T, source, file string) []string {
	t.Helper()
	res := ParseSource([]byte(source), file)
	errs := res.Errors
	if len(errs) == 0 {
		errs = Validate(res.Contract).Errors
	}
	sort.SliceStable(errs, func(i, j int) bool { return errs[i].Loc.Line < errs[j].Loc.Line })
	out := []string{}
	for _, e := range errs {
		out = append(out, fmt.Sprintf("%d: %s", e.Loc.Line, e.Message))
	}
	return out
}

func expectCtorWriteDiagnostics(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("want:\n%s\ngot:\n%s", strings.Join(want, "\n"), strings.Join(got, "\n"))
	}
}

func ctorWriteSentence(line int, name string) string {
	return fmt.Sprintf("%d: The constructor's write to '%s' would be ignored: the constructor body is not compiled into the locking script, and only a top-level assignment of a constructor parameter to a property sets a value. Give the property a literal initializer, or pass the value as a constructor argument.", line, name)
}

func TestConstructorWriteIgnoredIsRefused(t *testing.T) {
	expectCtorWriteDiagnostics(t,
		ctorWriteDiagnostics(t, strings.Replace(ctorWriteSrc, "BODY", ctorWriteRefused, 1), "P.runar.ts"),
		ctorWriteSentence(9, "c"), ctorWriteSentence(10, "c"), ctorWriteSentence(11, "k"), ctorWriteSentence(12, "c"))
}

func TestConstructorWriteHonouredIsAccepted(t *testing.T) {
	expectCtorWriteDiagnostics(t,
		ctorWriteDiagnostics(t, strings.Replace(ctorWriteSrc, "BODY", ctorWriteAccepted, 1), "P.runar.ts"))
}

func TestInitStatementIgnoredIsRefused(t *testing.T) {
	const init = "init() may contain only 'property = value' assignments to declared properties; any other statement in it would be ignored"
	expectCtorWriteDiagnostics(t, ctorWriteDiagnostics(t, ctorWriteGoInit, "P.runar.go"), "13: "+init, "14: "+init)
	expectCtorWriteDiagnostics(t, ctorWriteDiagnostics(t, ctorWriteRustInit, "P.runar.rs"), "12: "+init, "13: "+init)
}

func TestConstructorOutputIsRefused(t *testing.T) {
	source := strings.Replace(ctorWriteSrc, "BODY", "this.addOutput(1000n, k, c);\n    this.reset();", 1)
	source = strings.Replace(source, "private reset(): void { this.c = 5n; }", "private reset(): void { this.addDataOutput(0n, '6a'); }", 1)
	expectCtorWriteDiagnostics(t, ctorWriteDiagnostics(t, source, "P.runar.ts"),
		"9: The constructor's call to 'addOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method.",
		"10: The constructor's call to 'addDataOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method.")
}

func TestConstructorAssertIsRefused(t *testing.T) {
	source := strings.Replace(ctorWriteSrc, "BODY", "assert(k > 0n);\n    this.reset();", 1)
	source = strings.Replace(source, "this.c = 5n; }", "assert(this.c > 0n); }", 1)
	const message = "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it does not check the deployment arguments. Check them before deploying, or assert the condition in a public method."
	expectCtorWriteDiagnostics(t, ctorWriteDiagnostics(t, source, "P.runar.ts"), "9: "+message, "10: "+message)
}

func TestConstructorDiscardedCallIsRefused(t *testing.T) {
	source := strings.Replace(ctorWriteSrc, "BODY", "safediv(1n, k);\n    this.reset();", 1)
	source = strings.Replace(source, "this.c = 5n; }", "safediv(1n, this.c); }", 1)
	const message = "The constructor's call to 'safediv' would be ignored: the constructor body is not compiled into the locking script, so the call checks nothing. Check the deployment arguments before deploying, or make the call in a public method."
	expectCtorWriteDiagnostics(t, ctorWriteDiagnostics(t, source, "P.runar.ts"), "9: "+message, "10: "+message)
	used := strings.Replace(ctorWriteSrc, "BODY", "let half = safediv(k, 2n);", 1)
	expectCtorWriteDiagnostics(t, ctorWriteDiagnostics(t, used, "P.runar.ts"))
}

func TestSecondConstructorIsRefused(t *testing.T) {
	for _, c := range [][3]string{
		{"sol", "pragma runar ^0.1.0;\ncontract P is SmartContract {\n    int immutable k;\n    int immutable c = 7;\n    constructor(int _k) { k = _k; int c = 1; c = 2; }\n    function m(int x) public { require(x == k + c); }\n}\n", "    constructor(int _k) { k = _k; int c = 1; c = 2; }\n"},
		{"py", "from runar import SmartContract, Bigint, public, assert_\n\nclass P(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def m(self, x: Bigint):\n        assert_(x == self.k)\n", "    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n"},
		{"rb", "require 'runar'\n\nclass P < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public x: Bigint\n  def m(x)\n    assert x == @k\n  end\nend\n", "  def initialize(k)\n    super(k)\n    @k = k\n  end\n"},
		{"zig", "const runar = @import(\"runar\");\n\npub const P = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: i64,\n\n    pub fn init(k: i64) P { return .{ .k = k }; }\n    pub fn m(self: *const P, x: i64) void { runar.assert(x == self.k); }\n};\n", "    pub fn init(k: i64) P { return .{ .k = k }; }\n"},
	} {
		file := "P.runar." + c[0]
		// The .runar.sol source also writes a local that hides a property.
		expectCtorWriteDiagnostics(t, ctorWriteDiagnostics(t, c[1], file))
		res := ParseSource([]byte(strings.Replace(c[1], c[2], c[2]+c[2], 1)), file)
		if len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Message, "duplicate constructor") {
			t.Fatalf("%s: want one 'duplicate constructor', got %v", file, res.Errors)
		}
	}
}
