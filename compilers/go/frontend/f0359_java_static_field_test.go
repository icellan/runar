package frontend

import (
	"strings"
	"testing"
)

// F-0359 (CX-BUG-142): a `static` field in a .runar.java contract is not a
// contract property.
//
// Before the fix parseClassMember recorded `static` and diagnosed it on
// methods only (N-050); the field branch dropped the flag and returned an
// ordinary PropertyNode. With no explicit constructor, an uninitialized
// `@Readonly static PubKey pk;` therefore became a synthesized constructor
// parameter, and in a StatefulSmartContract `static BigInteger count;` became
// mutable state. javac accepts both (the field lives on the class).
//
// What this proves: the Go tier's .runar.java parser refuses those spellings
// with the shared sentence, and the same contracts without `static` parse
// with the expected property.
// What it does NOT prove: the other tiers (conformance/negatives/
// f0340-java-static-field-parity.test.ts gates all seven), or anything on
// chain.

const f0359Hdr = `import runar.lang.SmartContract;
import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
`

func f0359Stateless(field string) string {
	return f0359Hdr + `
class StaticF extends SmartContract {
    ` + field + `

    @Public
    void unlock(Sig sig) {
        assertThat(checkSig(sig, pk));
    }
}
`
}

func f0359Stateful(field string) string {
	return f0359Hdr + `
class StaticF extends StatefulSmartContract {
    ` + field + `

    @Public
    void inc() {
        this.count = this.count + BigInteger.ONE;
    }
}
`
}

func TestF0359_JavaStaticFieldRefused(t *testing.T) {
	cases := []struct{ label, src, name string }{
		{"uninitialized @Readonly static (synthesized ctor param)", f0359Stateless("@Readonly static PubKey pk;"), "pk"},
		{"static final", f0359Stateless("static final PubKey pk;"), "pk"},
		{"private static", f0359Stateless("private static PubKey pk;"), "pk"},
		{"stateful static state field", f0359Stateful("static BigInteger count;"), "count"},
	}
	for _, c := range cases {
		res := ParseSource([]byte(c.src), "StaticF.runar.java")
		want := "static fields are not allowed in Rúnar contracts; field '" + c.name + "' is declared static"
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %q, got errors %v", c.label, want, res.Errors)
		}
	}
}

func TestF0359_JavaNonStaticFieldControls(t *testing.T) {
	for _, src := range []string{f0359Stateless("@Readonly PubKey pk;"), f0359Stateful("BigInteger count;")} {
		res := ParseSource([]byte(src), "StaticF.runar.java")
		if len(res.Errors) != 0 {
			t.Fatalf("control refused: %v", res.Errors)
		}
		if res.Contract == nil || len(res.Contract.Properties) != 1 {
			t.Fatalf("control: want one property, got %+v", res.Contract)
		}
	}
}
