package runar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F-1191: ANF lowering refuses contracts that parse, validate and typecheck.
// CompileCheck stopped before it, so it passed a contract that does not compile.
const f1191Loop = `import { SmartContract, assert } from "runar-lang";
export class L extends SmartContract {
  readonly n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public m(x: bigint) {
    let s: bigint = 0n;
    for (let i: bigint = 0n; i > 5n; i++) { s = s + i; }
    assert(s + x === this.n);
  }
}
`

func f1191Check(t *testing.T, source string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "L.runar.ts")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	return CompileCheck(path)
}

func TestF1191CompileCheckRefusesWhatLoweringRefuses(t *testing.T) {
	err := f1191Check(t, f1191Loop)
	if err == nil || !strings.Contains(err.Error(), "For loop counting up") {
		t.Fatalf("want the loop-direction refusal, got %v", err)
	}
	if err := f1191Check(t, strings.Replace(f1191Loop, "i > 5n", "i < 5n", 1)); err != nil {
		t.Fatalf("the same contract with a loop that compiles: %v", err)
	}
}
