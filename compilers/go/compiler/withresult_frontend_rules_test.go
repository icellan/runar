package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/frontend"
)

// F-0101 (CL-BUG-435 / AG-BUG-034): CompileFromSourceStrWithResult and
// CompileFromSourceWithResult — the entry points the playground webapp and
// other library callers use — never ran guardUnsoundSP1FriIR or
// checkIRFrontendRules. Only compileFromProgram (reached by CompileFromSource,
// the CLI's --source path, and the --ir paths) did. Two contracts the CLI
// refuses therefore compiled to a script through the *WithResult paths:
//
//   - LtBare: a block-height gate `extractLocktime(p) >= 800000n` in a private
//     helper called bare (`gate(p)`, not `this.gate(p)`). When F-0101 was
//     written the AST-side D26 check missed the bare call and only the
//     ANF-side AssertIRLocktimeDomain inside checkIRFrontendRules caught it;
//     since F-0175 the AST-side check follows the bare call too and refuses
//     it first (with a location). Unrefused, any timestamp-domain nLockTime
//     (>= 500000000) passes the gate at once: a fail-open timelock.
//   - StNoAssert: a terminal StatefulSmartContract method (no state write, no
//     output) with no assert. The AST validator exempts stateful methods from
//     the terminal-assert rule; the ANF-side checkIRTerminalAssert refuses
//     it, because nothing in the lowered body asserts anything — the script's
//     result is whatever the last binding leaves on the stack.
//
// What these tests prove: both *WithResult entry points refuse both
// contracts with the SAME message CompileFromSource gives, and a contract the
// CLI accepts compiles to byte-identical hex through all three entry points.
//
// What they do not prove: that every individual rule inside
// checkIRFrontendRules is reachable from source (most are already enforced
// on the AST and are covered by their own tests), or anything about the
// other six tiers.

const f0101LtBareSource = `import { SmartContract, assert, checkPreimage, extractLocktime } from 'runar-lang';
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

const f0101StNoAssertSource = `import { StatefulSmartContract, assert } from 'runar-lang';
export class StNoAssert extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump(x: bigint) { const y = x + 1n; }
}`

const f0101P2PKHSource = `import { SmartContract, assert, checkSig, hash160 } from 'runar-lang';
import type { Addr, PubKey, Sig } from 'runar-lang';
export class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;
  constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}`

func f0101WriteSource(t *testing.T, fileName, source string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), fileName)
	if err := os.WriteFile(p, []byte(source), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func f0101ErrorMessages(r *CompileResult) []string {
	var msgs []string
	for _, d := range r.Diagnostics {
		if d.Severity == frontend.SeverityError {
			msgs = append(msgs, d.Message)
		}
	}
	return msgs
}

func TestWithResultPaths_RunIRFrontendRules_F0101(t *testing.T) {
	cases := []struct {
		name, fileName, source, wantSubstr string
		// containsOnly: some WithResult error diagnostic must CONTAIN
		// wantSubstr rather than equal the CLI's error. F-0175: the AST-side
		// D26 rule now follows the bare call, so the CLI refuses LtBare at
		// typecheck ("type check errors:\n  <path>:<line>:<col>: ...") while
		// the WithResult diagnostic carries the bare sentence; both still refuse.
		containsOnly bool
	}{
		{"D26 bare-call locktime gate", "LtBare.runar.ts", f0101LtBareSource,
			"without pinning the locktime domain", true},
		{"stateful terminal method without assert", "StNoAssert.runar.ts", f0101StNoAssertSource,
			"must end with an assert() call", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := f0101WriteSource(t, tc.fileName, tc.source)

			// Reference: the CLI path refuses it.
			_, cliErr := CompileFromSource(path)
			if cliErr == nil || !strings.Contains(cliErr.Error(), tc.wantSubstr) {
				t.Fatalf("precondition: CompileFromSource must refuse with %q, got %v", tc.wantSubstr, cliErr)
			}

			for _, entry := range []struct {
				name string
				r    *CompileResult
			}{
				{"CompileFromSourceStrWithResult", CompileFromSourceStrWithResult(tc.source, tc.fileName)},
				{"CompileFromSourceWithResult", CompileFromSourceWithResult(path)},
			} {
				msgs := f0101ErrorMessages(entry.r)
				if entry.r.Success || entry.r.ScriptHex != "" || entry.r.Artifact != nil {
					t.Errorf("%s compiled a contract the CLI refuses: success=%v hex=%.40q",
						entry.name, entry.r.Success, entry.r.ScriptHex)
					continue
				}
				found := false
				for _, m := range msgs {
					if m == cliErr.Error() || (tc.containsOnly && strings.Contains(m, tc.wantSubstr)) {
						found = true
					}
				}
				if !found {
					t.Errorf("%s error diagnostics %q do not carry the CLI's message %q",
						entry.name, msgs, cliErr.Error())
				}
			}
		})
	}
}

func TestWithResultPaths_AcceptedContractHexUnchanged_F0101(t *testing.T) {
	path := f0101WriteSource(t, "P2PKH.runar.ts", f0101P2PKHSource)
	art, err := CompileFromSource(path)
	if err != nil {
		t.Fatalf("CompileFromSource: %v", err)
	}
	for _, entry := range []struct {
		name string
		r    *CompileResult
	}{
		{"CompileFromSourceStrWithResult", CompileFromSourceStrWithResult(f0101P2PKHSource, "P2PKH.runar.ts")},
		{"CompileFromSourceWithResult", CompileFromSourceWithResult(path)},
	} {
		if !entry.r.Success {
			t.Fatalf("%s failed: %q", entry.name, f0101ErrorMessages(entry.r))
		}
		if entry.r.ScriptHex != art.Script {
			t.Errorf("%s hex %s != CompileFromSource hex %s", entry.name, entry.r.ScriptHex, art.Script)
		}
	}
}
