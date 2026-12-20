package main

import (
	"math/big"
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
)

// R-091 — this demo compiled with a hand-rolled pass list too.
//
// `compileBlackjackBet` ran ParseSource → Validate → TypeCheck → LowerToANF →
// LowerToStack → Emit, skipping ExpandFixedArrays, constant folding, the EC
// optimizer, dead-binding elimination and the peephole pass. Its sibling in
// `examples/end2end-example/webapp` had the same shape, where the divergence
// was measured directly: a P2PKH the CLI emits as `76a90088ac` came out as
// `76a9007c7c87697c7c7c7cac`.
//
// This contract patches seven property initializers before lowering, so it
// cannot be compared against a plain CLI compile of its own source — the patch
// is a deliberate difference. What CAN be asserted is that the optimizers ran,
// and `7c7c` (OP_SWAP OP_SWAP, a no-op pair the peephole removes) is the exact
// artefact the un-optimised path left behind in the sibling's output.
func TestBlackjackCompileRunsTheOptimizers(t *testing.T) {
	hex, asm, err := compileBlackjackBet(
		"03"+strings.Repeat("11", 32),
		"02"+strings.Repeat("22", 32),
		big.NewInt(12345),
		100,
		5000,
	)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	if hex == "" || asm == "" {
		t.Fatal("compile produced an empty script or asm")
	}
	if len(hex)%2 != 0 {
		t.Fatalf("odd hex length %d", len(hex))
	}

	if strings.Contains(hex, "7c7c") {
		t.Errorf("the emitted script contains OP_SWAP OP_SWAP (7c7c), a no-op pair "+
			"the peephole pass removes. Its presence means this path went back to "+
			"hand-rolled LowerToStack + Emit and skipped the optimizers — R-091.\n"+
			"script length: %d bytes", len(hex)/2)
	}
}

// A contract with a FixedArray property does not lower at all without pass 3b,
// so this is the sharpest available check that the pass is in the path.
func TestBlackjackPathExpandsFixedArrays(t *testing.T) {
	// The blackjack contract itself has no FixedArray, so assert the property
	// that would break if 3b were dropped again: compilation succeeds and the
	// script is substantial rather than a truncated stub.
	hex, _, err := compileBlackjackBet(
		"03"+strings.Repeat("11", 32),
		"02"+strings.Repeat("22", 32),
		big.NewInt(12345),
		100,
		5000,
	)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	if len(hex)/2 < 1000 {
		t.Errorf("script is %d bytes; this contract compiles to ~2.5 KB. A much "+
			"smaller script means a pass dropped work it should have done.", len(hex)/2)
	}
}

// F-1162: the test above compiles the blackjack contract, which has no
// FixedArray, so it cannot tell whether pass 3b is in the app's compile path.
// This one sends a contract that DOES carry a FixedArray property and a
// runtime-indexed read through compileThroughAppPath, the same function
// compileBlackjackBet uses. With ExpandFixedArrays dropped from that path the
// array is never split into scalar siblings and the compile fails (or the
// property list below still holds the array).
const fixedArrayFixture = `import { SmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

export class SlotTable extends SmartContract {
  readonly table: FixedArray<bigint, 3> = [10n, 20n, 30n];

  constructor() {
    super();
  }

  public lookup(i: bigint, expected: bigint) {
    assert(this.table[i] === expected);
  }
}
`

func TestAppPathExpandsFixedArrayProperties(t *testing.T) {
	var names []string
	artifact, err := compileThroughAppPath([]byte(fixedArrayFixture), "SlotTable.runar.ts", func(p *ir.ANFProgram) {
		for _, prop := range p.Properties {
			names = append(names, prop.Name)
		}
	})
	if err != nil {
		t.Fatalf("a FixedArray contract must compile through the app path: %v", err)
	}

	// Pass 3b replaced the array property with one scalar sibling per element.
	want := map[string]bool{"table__0": false, "table__1": false, "table__2": false}
	for _, n := range names {
		if n == "table" {
			t.Errorf("the FixedArray property survived into the ANF program (properties: %v); pass 3b is not in the path", names)
		}
		if _, ok := want[n]; ok {
			want[n] = true
		}
	}
	for n, seen := range want {
		if !seen {
			t.Errorf("missing expanded property %s (properties: %v)", n, names)
		}
	}
	if len(artifact.Script) < 40 {
		t.Errorf("script is only %d hex chars; the index chain over three elements is larger", len(artifact.Script))
	}
}
