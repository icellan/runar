package compiler

import (
	"os"
	"path/filepath"
	"testing"
)

const f0251Mix = `import { StatefulSmartContract, ByteString } from 'runar-lang';
export class Mix extends StatefulSmartContract {
  n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public go(c: boolean, d: ByteString) {
    if (c) {
      this.addOutput(1000n, this.n + 2n);
      this.addDataOutput(0n, d);
    } else {
      this.addOutput(2000n, this.n + 5n);
      this.addOutput(3000n, this.n + 6n);
      this.addDataOutput(1n, d);
    }
  }
}
`

// TestF0251_SourceRoutesCompileMultiOutputArm: An arm that emits three outputs joins them with two cat bindings, named
// after the counter was already synced back to the method. The temporaries after
// the `if` then reused one of those names (t33 in both), and the IR rule that
// the injected scaffolding is bound exactly once refused the program. Only some
// source routes run that rule, so the routes disagreed about this contract.
//
// Proves: CompileFromSource and CompileFromSourceStrWithResult compile the
// contract to one script. Does not prove: the other tiers (their own F-0251
// tests and the f0251 test in conformance/negatives).
func TestF0251_SourceRoutesCompileMultiOutputArm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Mix.runar.ts")
	if err := os.WriteFile(path, []byte(f0251Mix), 0o600); err != nil {
		t.Fatal(err)
	}
	art, err := CompileFromSource(path)
	if err != nil {
		t.Fatalf("CompileFromSource: %v", err)
	}
	res := CompileFromSourceStrWithResult(f0251Mix, "Mix.runar.ts")
	if !res.Success {
		t.Fatalf("CompileFromSourceStrWithResult: %v", res.Diagnostics)
	}
	if art.Script == "" || art.Script != res.ScriptHex {
		t.Fatalf("routes disagree:\n%s\n%s", art.Script, res.ScriptHex)
	}
}
