package frontend

import (
	"strings"
	"testing"
)

// F-0363 (CX-BUG-148): the .runar.java `fromHex("...")` literal fold applies
// only to a Rúnar byte-string type receiver.
//
// Before the fix recogniseLiteralCall folded ANY `<receiver>.fromHex("hex")`
// with a string-literal argument into the bare ByteStringLiteral without
// looking at the receiver, so `Foo.fromHex("02aa")`, `pk.fromHex("02aa")` and
// `this.pk.fromHex("02aa")` compiled exactly like `ByteString.fromHex("02aa")`.
//
// What this proves: the Go tier reports the shared sentence for an unrelated
// receiver and keeps the call (no literal), and still folds `T.fromHex` and
// `runar.lang.types.T.fromHex` for the byte-string types.
// What it does NOT prove: the other tiers (gated by conformance/negatives/
// f0363-java-from-hex-receiver-parity.test.ts), or anything on chain.

func f0363Src(call string) string {
	return `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.ByteString;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
    @Readonly PubKey pk;

    @Public
    void unlock() {
        assertThat(pk.equals(` + call + `));
    }
}
`
}

func TestF0363_FromHexOnUnrelatedReceiverRefused(t *testing.T) {
	for _, call := range []string{`Foo.fromHex("02aa")`, `pk.fromHex("02aa")`, `this.pk.fromHex("02aa")`, `com.example.ByteString.fromHex("02aa")`} {
		res := ParseSource([]byte(f0363Src(call)), "Probe.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, JavaFromHexReceiverMsg) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %q, got %v", call, JavaFromHexReceiverMsg, res.Errors)
		}
	}
}

func TestF0363_FromHexOnByteStringTypesStillFolds(t *testing.T) {
	for _, call := range []string{`ByteString.fromHex("02aa")`, `PubKey.fromHex("02aa")`, `runar.lang.types.ByteString.fromHex("02aa")`} {
		res := ParseSource([]byte(f0363Src(call)), "Probe.runar.java")
		if len(res.Errors) != 0 {
			t.Errorf("%s: refused: %v", call, res.Errors)
		}
	}
}

// F-0363 round 2: a parenthesised receiver is not legal Java (javac:
// "illegal parenthesized expression"); the parentheses used to be dropped
// before the receiver check, so `(ByteString).fromHex("02aa")` folded.
func TestF0363_ParenthesisedFromHexReceiverRefused(t *testing.T) {
	for _, call := range []string{`(ByteString).fromHex("02aa")`, `((ByteString)).fromHex("02aa")`, `(runar.lang.types.ByteString).fromHex("02aa")`} {
		res := ParseSource([]byte(f0363Src(call)), "Probe.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, JavaFromHexReceiverMsg) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %q, got %v", call, JavaFromHexReceiverMsg, res.Errors)
		}
	}
	if res := ParseSource([]byte(f0363Src(`(ByteString.fromHex("02aa"))`)), "Probe.runar.java"); len(res.Errors) != 0 {
		t.Errorf("parenthesised whole call refused: %v", res.Errors)
	}
}

// F-0363 round 3: the fold is decided on the parsed receiver, not on the
// token before `.fromHex`. A parenthesis anywhere in the receiver blocks the
// fold (round 2 only caught one directly before `.fromHex`), and a `fromHex`
// call whose argument is not a string literal is left to the normal call
// path, so a private helper named `fromHex` works through `(this)` (round 2
// refused it).
func TestF0363_ReceiverParenthesisAnywhereAndHelperNamedFromHex(t *testing.T) {
	for _, call := range []string{
		`(runar.lang.types).ByteString.fromHex("02aa")`,
		`(runar.lang).types.ByteString.fromHex("02aa")`,
		`(runar).lang.types.ByteString.fromHex("02aa")`,
	} {
		res := ParseSource([]byte(f0363Src(call)), "Probe.runar.java")
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, JavaFromHexReceiverMsg) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want %q, got %v", call, JavaFromHexReceiverMsg, res.Errors)
		}
	}
	helper := `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
    @Public
    void unlock(BigInteger a) {
        assertThat(CALL > 0);
    }

    private BigInteger fromHex(BigInteger x) {
        return x + 1;
    }
}
`
	for _, call := range []string{"this.fromHex(a)", "(this).fromHex(a)", "((this)).fromHex(a)"} {
		res := ParseSource([]byte(strings.Replace(helper, "CALL", call, 1)), "Probe.runar.java")
		if len(res.Errors) != 0 {
			t.Errorf("%s: helper call refused: %v", call, res.Errors)
		}
	}
}
