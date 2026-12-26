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
