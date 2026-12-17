package frontend

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// F-0362 (CX-BUG-145): `>>` closing two nested type-argument lists is two
// closing angle brackets, not a shift token.
//
// Before the fix the lexer emitted javaTokShr for `>>` and the type parser,
// the local-declaration lookahead and the array-creation type scan recognised
// only javaTokGt, so a nested FixedArray behaved differently depending on
// whether its two closing brackets were adjacent: `FixedArray<FixedArray<
// BigInteger, 2>> x;` ran off to "expected field or method name" at end of
// file, while the spaced spelling reported the real problem ("FixedArray
// requires 2 type arguments").
//
// In the Rúnar Java subset the only generic is FixedArray<T, N> whose last
// argument is an integer literal, so no VALID program has `>>` in a type:
// both spellings below are refused by every tier before and after the fix
// (conformance/negatives/f0362-java-nested-generic-close-parity.test.ts).
// What this proves: the Go tier now gives the same diagnostics (messages,
// positions stripped) for the adjacent and the spaced spelling of a field and
// of a local declaration, a well-formed nested FixedArray still parses, and
// `>>` in an expression is still a right shift.
// What it does NOT prove: identical diagnostics in the other tiers (several
// still word the two spellings differently; none accepts either).

const f0362Src = `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Gen extends SmartContract {
    @Readonly FIELD arr;

    @Public
    void unlock(BigInteger a) {
        LOCAL
        assertThat((a >> 1) == 0);
    }
}
`

var f0362Pos = regexp.MustCompile(`Gen\.runar\.java:\d+:\d+: `)

func f0362Msgs(field, local string) []string {
	src := strings.NewReplacer("FIELD", field, "LOCAL", local).Replace(f0362Src)
	res := ParseSource([]byte(src), "Gen.runar.java")
	out := []string{}
	for _, e := range res.Errors {
		out = append(out, f0362Pos.ReplaceAllString(e.Message, ""))
	}
	return out
}

func TestF0362_AdjacentAndSpacedClosersAgree(t *testing.T) {
	ok := "FixedArray<FixedArray<BigInteger, 2>, 2>"
	pairs := []struct{ label, adjField, spField, adjLocal, spLocal string }{
		{"field", "FixedArray<FixedArray<BigInteger, 2>>", "FixedArray<FixedArray<BigInteger, 2> >", "", ""},
		{"triple-nested field", "FixedArray<FixedArray<FixedArray<BigInteger, 2>, 2>>", "FixedArray<FixedArray<FixedArray<BigInteger, 2>, 2> >", "", ""},
		{"local", ok, ok, "FixedArray<FixedArray<BigInteger, 2>> b = this.arr;", "FixedArray<FixedArray<BigInteger, 2> > b = this.arr;"},
	}
	for _, c := range pairs {
		adj := f0362Msgs(c.adjField, c.adjLocal)
		sp := f0362Msgs(c.spField, c.spLocal)
		if len(adj) == 0 {
			t.Errorf("%s: adjacent spelling was accepted", c.label)
		}
		if !reflect.DeepEqual(adj, sp) {
			t.Errorf("%s: diagnostics differ\n adjacent: %q\n spaced:   %q", c.label, adj, sp)
		}
	}
}

func TestF0362_WellFormedNestedFixedArrayAndShiftStillParse(t *testing.T) {
	if msgs := f0362Msgs("FixedArray<FixedArray<BigInteger, 2>, 2>", ""); len(msgs) != 0 {
		t.Fatalf("well-formed nested FixedArray refused: %q", msgs)
	}
}

// F-0362 round 2: generic array creation (`new T<...>[]{...}`) is not legal
// Java; every tier now refuses it in both spellings of a nested closer. In Go
// the adjacent spelling used to compile after round 1 (the spaced one already
// did at the parent), with the type arguments ignored.
func TestF0362_GenericArrayCreationRefusedInBothSpellings(t *testing.T) {
	for _, newSig := range []string{
		"new Sig<Foo<Bar>>[]", "new Sig<Foo<Bar> >[]", "new Sig<Bar>[]",
		"new FixedArray<FixedArray<Sig,2>>[]", "new FixedArray<FixedArray<Sig,2> >[]",
	} {
		src := `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Sig;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkMultiSig;

class Gen extends SmartContract {
    @Public
    void unlock(Sig sig1, Sig sig2) {
        assertThat(checkMultiSig(` + newSig + `{sig1, sig2}, new Sig[]{sig1}));
    }
}
`
		res := ParseSource([]byte(src), "Gen.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, JavaGenericNewMsg) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %q, got %v", newSig, JavaGenericNewMsg, res.Errors)
		}
	}
}
