package frontend

import (
	"strings"
	"testing"
)

// F-0360 (CX-BUG-143): tokens in a .runar.java declaration header are parsed,
// not skipped.
//
// Before the fix parseMethod and parseConstructor advanced past ANY token
// between the closing parameter `)` and the body `{` (no `throws` gate), and
// parseClass consumed everything after `implements` up to `{`, including an
// empty list. `void unlock(Sig sig) foo { ... }` therefore compiled.
//
// What this proves: the Go tier reports a stray identifier after a method's
// or constructor's parameter list, a malformed `throws` list and a malformed
// or empty `implements` list, and still accepts well-formed `throws` and
// `implements` clauses.
// What it does NOT prove: the other tiers (gated by conformance/negatives/
// f0360-java-declaration-header-parity.test.ts), or anything on chain.

const f0360Src = `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Probe extends SmartContract IMPL{
    @Readonly PubKey pk;

    Probe(PubKey pk) CTOR{
        super(pk);
        this.pk = pk;
    }

    @Public
    void unlock(Sig sig) METHOD{
        assertThat(checkSig(sig, pk));
    }
}
`

func f0360(impl, ctor, method string) string {
	return strings.NewReplacer("IMPL", impl, "CTOR", ctor, "METHOD", method).Replace(f0360Src)
}

func TestF0360_JavaHeaderStrayTokensRefused(t *testing.T) {
	cases := []struct{ label, src, want string }{
		{"stray identifier after method params", f0360("", "", "foo "), `unexpected token "foo" in the method 'unlock' header`},
		{"stray identifier after constructor params", f0360("", "junk ", ""), `unexpected token "junk" in the constructor header`},
		{"empty throws", f0360("", "", "throws "), "expected a type name"},
		{"throws Foo bar", f0360("", "", "throws Foo bar "), `unexpected token "bar" in the method 'unlock' header`},
		{"throws Foo,", f0360("", "", "throws Foo, "), "expected a type name"},
		{"empty implements", f0360("implements ", "", ""), "expected a type name"},
		{"implements Foo bar", f0360("implements Foo bar ", "", ""), "expected token kind"},
		{"implements Foo,", f0360("implements Foo, ", "", ""), "expected a type name"},
	}
	for _, c := range cases {
		res := ParseSource([]byte(c.src), "Probe.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want a diagnostic containing %q, got %v", c.label, c.want, res.Errors)
		}
	}
}

func TestF0360_JavaWellFormedHeadersAccepted(t *testing.T) {
	for _, src := range []string{
		f0360("", "", ""),
		f0360("implements Foo, java.io.Serializable ", "throws Exception ", "throws Foo, java.lang.Bar "),
	} {
		res := ParseSource([]byte(src), "Probe.runar.java")
		if len(res.Errors) != 0 {
			t.Errorf("control refused: %v", res.Errors)
		}
	}
}

// F-0360 round 2: the type arguments of an `implements` type are parsed, not
// skipped by counting angle brackets (which stepped over braces and
// statements). Malformed lists are refused; well-formed ones, including
// `>>`-closed nested lists, wildcards and array arguments, still parse.
func TestF0360_JavaImplementsTypeArgumentsParsed(t *testing.T) {
	bad := []string{
		"implements Foo<class Bar { } > ",
		"implements Foo<Bar> , Baz<void unlock() { }> ",
		"implements Foo<{> ",
		"implements Foo<; 1+2 > ",
		"implements Foo<Bar>> ",
		"implements Foo<>> ",
		"implements Foo<1+2> ",
		"implements Foo<Bar;> ",
		"implements Foo<Bar>>> ",
		"implements Foo<> ",
		"implements Foo<Bar,> ",
		"implements Foo<? extends> ",
	}
	for _, impl := range bad {
		if res := ParseSource([]byte(f0360(impl, "", "")), "Probe.runar.java"); len(res.Errors) == 0 {
			t.Errorf("%q: accepted", impl)
		}
	}
	good := []string{
		"implements Foo<Bar> ",
		"implements Foo<Bar<Baz>> ",
		"implements Foo<Bar<Baz<Q>>> ",
		"implements Foo<? extends Bar>, Baz<? super Q[], ?> ",
		"implements a.b.Foo<c.D, E> ",
	}
	for _, impl := range good {
		if res := ParseSource([]byte(f0360(impl, "", "")), "Probe.runar.java"); len(res.Errors) != 0 {
			t.Errorf("%q: refused: %v", impl, res.Errors)
		}
	}
}

// F-0360 round 2 (security review): the type-argument parser recurses once
// per nested list; a deep `implements A<A<A<...` must hit the F-213
// parse-nesting cap and be refused, not accepted or overflow.
func TestF0360_DeepImplementsTypeArgumentsHitNestingCap(t *testing.T) {
	const deep = 100000
	impl := "implements " + strings.Repeat("A<", deep) + "A" + strings.Repeat(">", deep) + " "
	res := ParseSource([]byte(f0360(impl, "", "")), "Probe.runar.java")
	found := false
	for _, e := range res.Errors {
		if strings.Contains(e.Message, "source nesting depth exceeds MAX_SOURCE_NESTING") {
			found = true
		}
	}
	if !found {
		t.Fatalf("want the nesting refusal, got %d errors (first: %v)", len(res.Errors), func() any {
			if len(res.Errors) > 0 {
				return res.Errors[0]
			}
			return nil
		}())
	}
}
