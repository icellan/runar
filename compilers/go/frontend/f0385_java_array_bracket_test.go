package frontend

import (
	"strings"
	"testing"
)

// F-0385 (CX-BUG-146): an unsized .runar.java bracket pair needs its `]`.
//
// Before the fix array creation required `[` but treated `]` as optional, so
// `new Sig[{sig1, sig2}` parsed as `new Sig[]{sig1, sig2}`; the type parser
// likewise consumed `[` and then optionally `]`, so `@Readonly PubKey[ pk3;`
// parsed as a PubKey field.
//
// What this proves: the Go tier reports the missing `]` in both positions,
// and `new Sig[]{sig1, sig2}` still parses.
// What it does NOT prove: the other tiers (gated by conformance/negatives/
// f0385-java-array-bracket-parity.test.ts); the separate leniency that the
// Go tier accepts a well-formed bare array field type `PubKey[] pk3;`
// (CL-BUG-308's trailing-`[]` point, not this item); anything on chain.

const f0385Src = `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkMultiSig;

class Arr extends SmartContract {
    @Readonly PubKey pk1;
    @Readonly PubKey pk2;
    @Readonly FIELD3 pk3;

    @Public
    void unlock(Sig sig1, Sig sig2) {
        assertThat(checkMultiSig(NEWSIG{sig1, sig2}, new PubKey[]{this.pk1, this.pk2, this.pk3}));
    }
}
`

func f0385(field3, newSig string) string {
	return strings.NewReplacer("FIELD3", field3, "NEWSIG", newSig).Replace(f0385Src)
}

func TestF0385_MissingClosingBracketRefused(t *testing.T) {
	cases := []struct{ label, src, want string }{
		{"new Sig[{...}", f0385("PubKey", "new Sig["), "expected ']' to close the '[' of an array creation"},
		{"new Sig[ {...}", f0385("PubKey", "new Sig[ "), "expected ']' to close the '[' of an array creation"},
		{"field PubKey[ pk3", f0385("PubKey[", "new Sig[]"), "expected ']' to close the '[' of an array type"},
	}
	for _, c := range cases {
		res := ParseSource([]byte(c.src), "Arr.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %q, got %v", c.label, c.want, res.Errors)
		}
	}
}

func TestF0385_ClosedArrayCreationParses(t *testing.T) {
	res := ParseSource([]byte(f0385("PubKey", "new Sig[]")), "Arr.runar.java")
	if len(res.Errors) != 0 {
		t.Fatalf("control refused: %v", res.Errors)
	}
}
