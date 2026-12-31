package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	gocompiler "github.com/icellan/runar/compilers/go/compiler"
)

// R-091 — the playground must compile with the OFFICIAL pipeline.
//
// `compileSource` ran ParseSource → Validate → TypeCheck → LowerToANF →
// LowerToStack → Emit by hand. The official pipeline additionally runs
// ExpandFixedArrays (pass 3b), constant folding, the EC optimizer, dead-binding
// elimination and the peephole pass, so the playground showed a script the real
// compiler would never emit.
//
// Measured before the fix, same source:
//
//	CLI         011293009c                                 5 bytes
//	playground  537c7c93547c7c93557c7c93567c7c93007c7c9c  20 bytes
//
// The playground is where people learn what Rúnar compiles to, and a
// FixedArray contract would not merely differ — with pass 3b missing it
// cannot lower at all.
//
// These tests compare the playground path against the library entry point the
// CLI uses, so the two cannot drift apart again.

const foldSensitiveSource = `import { SmartContract, assert } from 'runar-lang';

export class FoldSensitive extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  public verify(seed: bigint) {
    let acc: bigint = seed;
    for (let i = 3n; i < 7n; i++) { acc = acc + i; }
    assert(acc === this.target);
  }
}`

const fixedArraySource = `import { SmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

export class ArrayRead extends SmartContract {
  readonly table: FixedArray<bigint, 4> = [10n, 20n, 30n, 40n];
  constructor() { super(); }
  public lookup(i: bigint, expected: bigint) {
    assert(this.table[i] === expected);
  }
}`

const p2pkhSource = `import { SmartContract, assert, checkSig, hash160 } from 'runar-lang';
import type { Addr, PubKey, Sig } from 'runar-lang';

export class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;
  constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}`

// officialHex compiles through gocompiler.CompileFromSource — the entry point
// `runar-go --source` reaches — not through the *WithResult variant the
// playground itself calls. F-0101: comparing the playground against
// CompileFromSourceStrWithResult compared it against itself, so a refusal the
// CLI made and the WithResult path skipped could never show up here.
func officialHex(t *testing.T, source, fileName string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), fileName)
	if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	artifact, err := gocompiler.CompileFromSource(path)
	if err != nil {
		t.Fatalf("official pipeline failed for %s: %v", fileName, err)
	}
	return artifact.Script
}

// F-0101 (CL-BUG-435 / AG-BUG-034): the playground showed a green "Compiled"
// for contracts `runar-go --source` refuses, because the *WithResult entry
// point it calls skipped the compiler's ANF refusal gate
// (checkIRFrontendRules). Each source below is refused by the CLI; the test
// asserts /api/compile refuses it too, with a 4xx carrying the CLI's message.
//
//   - LtBare: an unpinned block-height gate `extractLocktime(p) >= 800000n` in
//     a private helper called bare. Any timestamp-domain nLockTime passes it
//     at once (D26), so the gate is fail-open.
//   - StNoAssert: a terminal StatefulSmartContract method with no assert, so
//     nothing in the script decides the spend.
//
// Proves: the HTTP handler refuses both, with the same rule text as the CLI.
// Does not prove: every other rule in checkIRFrontendRules is reachable via
// the playground (they share the one gate, covered in compilers/go/compiler).
const ltBareSource = `import { SmartContract, assert, checkPreimage, extractLocktime } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';
export class LtBare extends SmartContract {
  constructor() { super(); }
  private gate(p: SigHashPreimage): void { assert(extractLocktime(p) >= 800000n); }
  public unlock(p: SigHashPreimage) {
    assert(checkPreimage(p));
    gate(p);
    assert(true);
  }
}`

const stNoAssertSource = `import { StatefulSmartContract, assert } from 'runar-lang';
export class StNoAssert extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump(x: bigint) { const y = x + 1n; }
}`

func TestPlaygroundRefusesWhatTheCLIRefuses_F0101(t *testing.T) {
	cases := []struct{ fileName, source, want string }{
		{"LtBare.runar.ts", ltBareSource, "without pinning the locktime domain"},
		{"StNoAssert.runar.ts", stNoAssertSource, "must end with an assert() call"},
	}
	for _, tc := range cases {
		t.Run(tc.fileName, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.fileName)
			if err := os.WriteFile(path, []byte(tc.source), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := gocompiler.CompileFromSource(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("precondition: CLI path must refuse with %q, got %v", tc.want, err)
			}

			code, resp := postCompile(t, map[string]string{"source": tc.source, "filename": tc.fileName})
			if code < 400 || code >= 500 {
				t.Fatalf("/api/compile returned %d for a contract the CLI refuses (scriptHex=%.40v)", code, resp["scriptHex"])
			}
			msg, _ := resp["error"].(string)
			if !strings.Contains(msg, tc.want) {
				t.Errorf("/api/compile error %q does not carry the CLI's refusal %q", msg, tc.want)
			}
		})
	}
}

func TestPlaygroundMatchesOfficialPipeline_FoldSensitive(t *testing.T) {
	want := officialHex(t, foldSensitiveSource, "FoldSensitive.runar.ts")
	got, _, _, _, err := compileSource([]byte(foldSensitiveSource), "FoldSensitive.runar.ts")
	if err != nil {
		t.Fatalf("playground compile failed: %v", err)
	}
	if got != want {
		t.Errorf("playground hex diverges from the CLI on a FOLD-SENSITIVE contract.\n"+
			"  playground: %s (%d bytes)\n"+
			"  official:   %s (%d bytes)\n"+
			"The playground is where people read what Rúnar compiles to; showing an "+
			"unoptimised script teaches the wrong thing about the size and shape of "+
			"the real output.", got, len(got)/2, want, len(want)/2)
	}
}

func TestPlaygroundMatchesOfficialPipeline_FixedArray(t *testing.T) {
	want := officialHex(t, fixedArraySource, "ArrayRead.runar.ts")
	got, _, _, _, err := compileSource([]byte(fixedArraySource), "ArrayRead.runar.ts")
	if err != nil {
		t.Fatalf("playground compile failed — pass 3b (ExpandFixedArrays) is what "+
			"turns a FixedArray property into scalar slots, so without it this "+
			"contract does not lower at all: %v", err)
	}
	if got != want {
		t.Errorf("playground hex diverges from the CLI on a FIXEDARRAY contract.\n"+
			"  playground: %s\n  official:   %s", got, want)
	}
}

func TestPlaygroundMatchesOfficialPipeline_P2PKH(t *testing.T) {
	// The canonical contract. It has nothing for the optimizers to do, so it is
	// the control: if this one ever differs, the divergence is not about passes.
	want := officialHex(t, p2pkhSource, "P2PKH.runar.ts")
	got, _, _, _, err := compileSource([]byte(p2pkhSource), "P2PKH.runar.ts")
	if err != nil {
		t.Fatalf("playground compile failed: %v", err)
	}
	if got != want {
		t.Errorf("playground hex diverges from the CLI on P2PKH.\n  playground: %s\n  official:   %s", got, want)
	}
}
