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
