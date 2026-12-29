package contract

import (
	"testing"

	"github.com/icellan/runar/compilers/go/compiler"
	runar "github.com/icellan/runar/packages/runar-go"
)

// Compile-check for the v2 contract: runs the full Go compiler pipeline
// through parse → validate → typecheck → expand → ANF → stack → emit and
// verifies that the result is a valid non-empty Rúnar artifact.
func TestTicTacToeV2_Compile(t *testing.T) {
	if err := runar.CompileCheck("TicTacToe.v2.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

// TestTicTacToeV2_ByteIdenticalToV1 is the acceptance test for the
// FixedArray feature in the Go compiler. It compiles both the
// hand-rolled v1 contract and the v2 FixedArray rewrite through the full
// Go compiler pipeline and asserts that the resulting locking scripts
// are byte-identical and have length 7778. (BUG-100: each of the three public
// methods now carries the fixed on-chain OP_PUSH_TX preimage-binding blob, so
// the script grew from the pre-fix 5087 bytes. #116: the numeric `!=` migration
// to [OP_NUMEQUAL, OP_NOT] added one byte per numeric inequality, growing the
// script from 9425 to 9449. Deep-review C20: makeMove's 9-way position dispatch
// ends in assert(false); the anf-lower fix (liftBranchUpdateProps) re-emits that
// dropped abort as assert(cond0 || ... || cond8), growing the script from 9449
// to 9476. Deep-review C17: `not-not-elim` was an unguarded 2-op rule that
// composed with `PUSH 0; OP_NUMEQUAL -> OP_NOT` to delete `x !== 0n` outright;
// the guarded 3-op rule lets the 9 × `if (this.cN != 0n)` comparisons regain
// their OP_NOT OP_NOT pair, growing the script from 9476 to 9494 — verified
// byte-identical against the fixed TS reference. NEW-014: `&&` / `||` now
// SHORT-CIRCUIT on-chain — checkWinAfterMove is eight
// `v_a == player && v_b == player && v_c == player` chains and `&&` is
// left-associative, so each stops being a pair of OP_BOOLANDs and becomes
// nested OP_IF / OP_ELSE branching, growing the script from 9494 to 9616. The
// growth IS the fix: OP_BOOLAND is a binary stack op, so both operands had to
// be evaluated, and an operand the source meant to skip can abort the script.
// These bytes were EXECUTED before this number moved, not merely agreed on by
// seven tiers — audits/v1-review/claude/repro/NEW-014-tictactoe-spends-at-9616.mts
// plays a full game on the real @bsv/sdk Spend engine and proves that
// moveAndWin on a board with NO line is still REJECTED. Any-S: the binding
// blob itself shrank from 760 to 428 bytes, and TicTacToe is stateful with
// six covenant methods carrying one blob each, so 6 x 332 = 1992 bytes come
// off and the script goes 9616 -> 7624. R-010 (c2846d87): each covenant method
// now AUTHENTICATES its spender-supplied `_codePart` against the executing
// script rather than trusting it, growing the script from 7624 to 7778.
// Attribution is measured, not inferred: compiling this contract with
// packages/runar-compiler/src/passes/05-stack-lower.ts taken from c2846d87^
// gives 7624 and from c2846d87 gives 7778, with nothing else changed. The two
// later commits that touch that file add nothing here — R-054 (96065132) only
// rejects degenerate checkMultiSig thresholds at compile time, and N-043
// (c21b444f) emits its length pin solely on the variable-length-state path,
// which this fixed-state contract never takes.)
//
// The v2 contract uses `Board [9]runar.Bigint`. The expand-fixed-arrays
// pass runs between typecheck and ANF lowering, expanding the array
// property into 9 scalar siblings `board__0..board__8` and rewriting all
// literal-index accesses into direct property accesses. The ANF / stack
// / emit passes see a contract with identical property count and
// declaration order to v1, so the compiled script must match bit-for-bit.
func TestTicTacToeV2_ByteIdenticalToV1(t *testing.T) {
	v1, err := compiler.CompileFromSource("TicTacToe.runar.go")
	if err != nil {
		t.Fatalf("v1 compile failed: %v", err)
	}
	v2, err := compiler.CompileFromSource("TicTacToe.v2.runar.go")
	if err != nil {
		t.Fatalf("v2 compile failed: %v", err)
	}

	if v1.Script == "" || v2.Script == "" {
		t.Fatalf("got empty scripts: v1=%d v2=%d", len(v1.Script), len(v2.Script))
	}

	// Locking script lengths are stored as hex, so byte count = hex/2.
	v1Bytes := len(v1.Script) / 2
	v2Bytes := len(v2.Script) / 2

	// F-024 took it 7796 -> 7832: the injected _newAmount >= extractAmount(txPreimage) check in its two default-continuation methods (the check-stripped ANF re-emits the 7796-byte script exactly).
	// N-027 took it 7832 -> 7849: join's own continuationAmount() == extractAmount(txPreimage) + betAmount rule (+17; the betAmount reference is a 1-byte constructor slot).
	// N-045 took it 7849 -> 7857: the mutable PubKey playerO is width-checked (OP_SIZE 33 OP_NUMEQUALVERIFY, +4) before each of its two continuation commits.
	// N-216 took it 7857 -> 7855: two branch-reconcile `OP_2 OP_ROLL` pairs now fold to OP_ROT.
	// N-376 took it 7855 -> 7801: 18 identity ROT ROT ROT runs dropped by the peephole.
	// N-397 took it 7801 -> 7798: the folder sees through `count = @ref:t`, so countOccupied's first `count + 1n` folds to 1 (OP_OVER OP_SWAP OP_ADD gone).
	// PR B (#180/#213) took it 7762 -> 7804: six entry width gates (+7 each): Join and Move gate their PubKey (it reaches state/comparison, so it is not checkSig-only) and the injected _changePKH; MoveAndWin and MoveAndTie gate their PubKey (their changePKH is an explicit ByteString, no injected one); the two Cancel methods have no fixed-width params.
	// D25 took it 7804 -> 7715: join and move (the only continuation methods; moveAndWin / moveAndTie / cancel* are terminal) are mutate-only, so the contract commits them under SIGHASH_SINGLE|FORKID and drops their change params and change segment (-89). The TS tier emits the same 7715 bytes.
	// F-0097 took it 7715 -> 7729: join also asserts extractAmount(txPreimage) == betAmount, so the deploy must hold exactly the bet (+14).
	// F-0169 took it 7729 -> 7988: the lift no longer flattens an if/else-if property-update chain inside a private helper, so placeMove's position dispatch takes the declared-results path (+259); equals the TS reference.
	// AG-BUG-055 took it 7988 -> 8106: move asserts countOccupied() < 8, so the ninth mark goes through moveAndWin or moveAndTie (+118); equals the TS reference.
	// A SIGHASH_SINGLE contract carries _spentOutpointHash, which took it 8106 -> 8225 (+119); equals the TS reference.
	// An inlined private call no longer leaves the caller's later locals twice on the stack, which took it 8225 -> 8010 (-215); equals the TS reference.
	const expectedBytes = 8010 // caller locals after a call: -215; outpoint field: +119; AG-BUG-055: +118; F-0169: +259; Ports #170: -36 (six C=1 binding blobs); W1: +18 bytes, six 32-bit-extractor zero-pad sites; F-024: +36; N-027: +17; N-045: +8; N-216: -2; N-376: -54; N-397: -3; PR B: +42; D25: -89; F-0097: +14
	if v1Bytes != expectedBytes {
		t.Errorf("v1 script length = %d bytes, want %d", v1Bytes, expectedBytes)
	}
	if v2Bytes != expectedBytes {
		t.Errorf("v2 script length = %d bytes, want %d", v2Bytes, expectedBytes)
	}

	if v1.Script != v2.Script {
		// Print a short prefix diff so failures surface where divergence begins.
		minLen := len(v1.Script)
		if len(v2.Script) < minLen {
			minLen = len(v2.Script)
		}
		diffAt := -1
		for i := 0; i < minLen; i++ {
			if v1.Script[i] != v2.Script[i] {
				diffAt = i
				break
			}
		}
		t.Fatalf("v1 and v2 scripts differ: lengths %d vs %d, first diff at hex offset %d",
			len(v1.Script), len(v2.Script), diffAt)
	}
}
