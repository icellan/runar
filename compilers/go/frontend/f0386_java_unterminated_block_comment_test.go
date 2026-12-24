package frontend

import (
	"strings"
	"testing"
)

// F-0386 (CX-BUG-149): an unterminated .runar.java block comment is reported.
//
// Before the fix the block-comment scan did not record whether it reached
// `*/`; at end of input it fell back to the outer lexer loop with no
// diagnostic, so `/* unterminated` after an otherwise complete contract
// compiled (and the scan's `pos+1 < len` bound left the final rune to be
// lexed as code).
//
// What this proves: the Go tier reports "unterminated block comment" at the
// opening `/*` (line and 0-based column) for several trailing spellings, and
// a closed trailing comment still parses.
// What it does NOT prove: the other tiers (gated by conformance/negatives/
// f0386-java-unterminated-block-comment-parity.test.ts), or anything on
// chain.

const f0386Contract = `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Probe extends SmartContract {
    @Readonly PubKey pk;

    @Public
    void unlock(Sig sig) {
        assertThat(checkSig(sig, pk));
    }
}
`

func TestF0386_UnterminatedBlockCommentReported(t *testing.T) {
	for _, tail := range []string{"/* unterminated", "/* abc *", "/*", "/* a */ /* b"} {
		src := f0386Contract + tail
		col := strings.LastIndex(tail, "/*")
		res := ParseSource([]byte(src), "Probe.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, UnterminatedBlockCommentMsg) && e.Loc != nil &&
				e.Loc.Line == 17 && e.Loc.Column == col {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: want %q at 17:%d, got %+v", tail, UnterminatedBlockCommentMsg, col, res.Errors)
		}
	}
}

func TestF0386_ClosedTrailingCommentParses(t *testing.T) {
	res := ParseSource([]byte(f0386Contract+"/* closed */"), "Probe.runar.java")
	if len(res.Errors) != 0 {
		t.Fatalf("control refused: %v", res.Errors)
	}
}
