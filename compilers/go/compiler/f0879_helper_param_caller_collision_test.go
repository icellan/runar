package compiler_test

// F-0879 (CL-GAP-307, DYN-8): the alpha-rename oracles (n007, n016, n046, n079)
// rename locals, block-scoped names and properties, but none renames a private
// helper's PARAMETER to a name that collides with a DIFFERENT variable of the
// caller, and the n051 helpers never collide. The defect that lived in that gap
// compiled `private h(x)` called as `this.h(y)` from a method that also has an
// `x` so that the helper body read the CALLER's `x`: a spend with x=1,y=5
// against `assert(this.h(y)); assert(x === 5n)` was ACCEPTED in all seven tiers
// at the audit commit, while the alpha-renamed spelling (`h(z)`) rejected it
// (locking scripts 5169559c77 colliding vs 51697c559c77 renamed).
//
// What this proves, for the Go tier, fold-on and fold-off: for each shape
// below the colliding spelling compiles to the SAME locking script as the
// alpha-renamed spelling, and BOTH spellings, executed on the go-sdk consensus
// interpreter, give the same verdict on every spend row. The rows are chosen so
// that a helper parameter resolved to the caller's same-named variable flips
// the verdict of at least one of them.
//
// What it does not prove: anything about the other six tiers (each pins its own
// copy of this oracle), helper parameters that are REASSIGNED inside the helper
// (n362 covers that), or the `.runar.py` DYN-22 branch-local rebind surface.

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/icellan/runar/compilers/go/compiler"
)

type f0879Row struct {
	x, y    int64
	accepts bool
}

type f0879Shape struct {
	name string
	// src has %s where the helper's parameter name goes ("x"/"y" collides with a
	// caller variable, "z" is the alpha-renamed spelling).
	src       string
	colliding string
	rows      []f0879Row
}

var f0879Shapes = []f0879Shape{
	{
		// The audit probe, verbatim: the helper ignores its parameter, so a wrong
		// binding is visible only through the caller's stack layout.
		name: "probe: unused helper parameter named like the caller's x",
		src: `class Sh extends SmartContract {
  constructor() { super(); }
  private h(%s: bigint): boolean { return true; }
  public m(x: bigint, y: bigint) {
    assert(this.h(y));
    assert(x === 5n);
  }
}
`,
		colliding: "x",
		rows:      []f0879Row{{5, 1, true}, {5, 5, true}, {1, 5, false}, {0, 0, false}},
	},
	{
		// The helper USES its parameter: capturing the caller's x would make the
		// y=2 row accept, because the caller's x is 5.
		name: "used helper parameter named like the caller's x",
		src: `class Sh extends SmartContract {
  constructor() { super(); }
  private h(%s: bigint): void { assert(%s > 3n); }
  public m(x: bigint, y: bigint) {
    this.h(y);
    assert(x === 5n);
  }
}
`,
		colliding: "x",
		rows:      []f0879Row{{5, 4, true}, {5, 9, true}, {5, 2, false}, {5, 3, false}, {1, 9, false}, {6, 9, false}},
	},
	{
		// The helper's parameter collides with the caller's OTHER parameter and the
		// call passes the first one: `private h(y)` called as `this.h(x)`.
		name: "helper parameter named like the caller's y, called with x",
		src: `class Sh extends SmartContract {
  constructor() { super(); }
  private h(%s: bigint): boolean { return %s === 7n; }
  public m(x: bigint, y: bigint) {
    assert(this.h(x));
    assert(y === 2n);
  }
}
`,
		colliding: "y",
		rows:      []f0879Row{{7, 2, true}, {2, 7, false}, {7, 7, false}, {2, 2, false}},
	},
}

func f0879Source(sh f0879Shape, param string) string {
	n := strings.Count(sh.src, "%s")
	args := make([]any, n)
	for i := range args {
		args[i] = param
	}
	return fmt.Sprintf(sh.src, args...)
}

func f0879Compile(t *testing.T, src string, disableFold bool) (*script.Script, string) {
	t.Helper()
	res := compiler.CompileFromSourceStrWithResult(src, "Sh.runar.ts", compiler.CompileOptions{DisableConstantFolding: disableFold})
	if res.Artifact == nil || res.Artifact.Script == "" {
		var msgs []string
		for _, d := range res.Diagnostics {
			msgs = append(msgs, d.FormatMessage())
		}
		t.Fatalf("compile: %s", strings.Join(msgs, "; "))
	}
	lock, err := script.NewFromHex(res.Artifact.Script)
	if err != nil {
		t.Fatalf("parse locking script: %v", err)
	}
	return lock, res.Artifact.Script
}

func f0879Spend(t *testing.T, lock *script.Script, x, y int64) error {
	t.Helper()
	unlock := &script.Script{}
	for _, v := range []int64{x, y} {
		b := compiler.ScriptNumBytesForTest(big.NewInt(v))
		if err := unlock.AppendPushData(b); err != nil {
			t.Fatal(err)
		}
	}
	return interpreter.NewEngine().Execute(
		interpreter.WithScripts(lock, unlock),
		interpreter.WithAfterGenesis(),
		interpreter.WithAfterChronicle(),
		interpreter.WithForkID(),
	)
}

func TestF0879_HelperParamCollidingWithCallerVariable_AlphaEquivalentAndExecutes(t *testing.T) {
	for _, sh := range f0879Shapes {
		for _, disable := range []bool{true, false} {
			mode := "fold-on"
			if disable {
				mode = "fold-off"
			}
			t.Run(sh.name+"/"+mode, func(t *testing.T) {
				colliding := f0879Source(sh, sh.colliding)
				renamed := f0879Source(sh, "z")
				lockC, hexC := f0879Compile(t, colliding, disable)
				lockR, hexR := f0879Compile(t, renamed, disable)
				if hexC != hexR {
					t.Fatalf("helper parameter %q colliding with a caller variable compiled differently from its alpha-renamed spelling\n colliding: %s\n renamed:   %s", sh.colliding, hexC, hexR)
				}
				for _, r := range sh.rows {
					for _, spelling := range []struct {
						name string
						lock *script.Script
					}{{"colliding", lockC}, {"renamed", lockR}} {
						err := f0879Spend(t, spelling.lock, r.x, r.y)
						if (err == nil) != r.accepts {
							t.Errorf("%s spelling, x=%d y=%d: accepted=%v, want %v (err=%v, script=%s)", spelling.name, r.x, r.y, err == nil, r.accepts, err, hex.EncodeToString(spelling.lock.Bytes()))
						}
					}
				}
			})
		}
	}
}

// Teeth: the probe's locking script is pinned to the value the audit measured
// for the ALPHA-RENAMED spelling (OP_SWAP present), and the audit's recorded
// MISCOMPILE of the colliding spelling (no OP_SWAP: the helper's parameter
// resolved to the caller's x, so the final `x === 5` compares y) is executed
// against the same rows. It ACCEPTS the x=1,y=5 spend that the table rejects,
// which is the evidence that a regression to that script would flip a row.
func TestF0879_ProbeScriptPinnedAndTheRecordedMiscompileIsCaughtByTheRows(t *testing.T) {
	probe := f0879Shapes[0]
	for _, disable := range []bool{true, false} {
		_, h := f0879Compile(t, f0879Source(probe, "x"), disable)
		if h != "51697c559c77" {
			t.Fatalf("probe locking script (fold-off=%v) = %s, want 51697c559c77", disable, h)
		}
	}

	miscompiled, err := script.NewFromHex("5169559c77")
	if err != nil {
		t.Fatal(err)
	}
	caught := 0
	for _, r := range probe.rows {
		accepted := f0879Spend(t, miscompiled, r.x, r.y) == nil
		if accepted != r.accepts {
			caught++
		}
	}
	if caught == 0 {
		t.Fatal("the recorded miscompile 5169559c77 passed every row: the table cannot detect the DYN-8 capture")
	}
}
