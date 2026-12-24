package frontend

import (
	"strings"
	"testing"
)

// F-0358 (CX-BUG-141): an ordinary .runar.java method named `constructor` is
// not the constructor.
//
// Before the fix parseConstructor and parseMethod both returned a *MethodNode
// and the class loop classified it by `m.Name == "constructor"`, so with no
// explicit constructor an ordinary `void constructor(...)` became the
// contract's constructor (its body installed as the constructor body), and
// beside an explicit one it raised "more than one constructor".
//
// What this proves: the Go tier refuses the method at its declaration with
// the shared sentence, and even so never installs its body as the
// constructor (the synthesized constructor is kept and the method stays a
// method); a real class-name constructor is still the constructor.
// What it does NOT prove: the other tiers (gated by conformance/negatives/
// f0358-java-method-named-constructor-parity.test.ts), or anything on chain.

const f0358Src = `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Probe extends SmartContract {
    @Readonly PubKey pk;

    void constructor(PubKey pk) {
        super(pk);
        this.pk = pk;
        assertThat(false);
    }

    @Public
    void unlock(Sig sig) {
        assertThat(checkSig(sig, pk));
    }
}
`

func TestF0358_JavaMethodNamedConstructorIsNotTheConstructor(t *testing.T) {
	res := ParseSource([]byte(f0358Src), "Probe.runar.java")
	found := false
	for _, e := range res.Errors {
		if strings.Contains(e.Message, JavaMethodNamedConstructorMsg) {
			found = true
		}
		if strings.Contains(e.Message, "more than one constructor") {
			t.Errorf("unexpected duplicate-constructor diagnostic: %v", e.Message)
		}
	}
	if !found {
		t.Errorf("want %q, got errors %v", JavaMethodNamedConstructorMsg, res.Errors)
	}
	if res.Contract == nil {
		t.Fatal("no contract")
	}
	// The ordinary method's body (three statements ending in assertThat(false))
	// must not be the constructor body.
	if len(res.Contract.Constructor.Body) == 3 {
		t.Errorf("ordinary method body was installed as the constructor: %+v", res.Contract.Constructor.Body)
	}
	kept := false
	for _, m := range res.Contract.Methods {
		if m.Name == "constructor" {
			kept = true
		}
	}
	if !kept {
		t.Errorf("ordinary method named constructor vanished from Methods")
	}
}

func TestF0358_JavaClassNameConstructorStillTheConstructor(t *testing.T) {
	src := strings.Replace(f0358Src, "    void constructor(PubKey pk) {\n        super(pk);\n        this.pk = pk;\n        assertThat(false);\n    }",
		"    Probe(PubKey pk) {\n        super(pk);\n        this.pk = pk;\n    }", 1)
	res := ParseSource([]byte(src), "Probe.runar.java")
	if len(res.Errors) != 0 {
		t.Fatalf("control refused: %v", res.Errors)
	}
	if len(res.Contract.Constructor.Body) != 2 || len(res.Contract.Methods) != 1 {
		t.Fatalf("control: want a 2-statement constructor and 1 method, got %+v", res.Contract)
	}
}
