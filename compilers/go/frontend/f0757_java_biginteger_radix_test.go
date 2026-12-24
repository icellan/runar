package frontend

import (
	"strings"
	"testing"
)

// F-0757 (CX-BUG-147): `new BigInteger(str, radix)` in .runar.java takes an
// integer-literal radix from 2 to 36 and a closed argument list.
//
// Before the fix the Go tier narrowed the radix token through Int64 and int
// and handed it to big.Int.SetString unchecked: radix 1 or a value past int
// (4294967312L) PANICKED the compiler, radix 0 meant SetString's prefix
// auto-detection (so ("12", 0) folded to 12 where java.math.BigInteger
// throws), radix 37 folded, a bare comma `("12", )` kept the decimal default,
// and the closing parenthesis was optional.
//
// What this proves: each of those shapes now returns a diagnostic (and does
// not panic): radix 0, 1, 37 and 4294967312L with "cannot parse 'new
// BigInteger(...)'" located at the radix, the bare comma with a parse
// error; ("ff", 16) still folds to 255. What it does NOT prove: that a
// missing `)` is diagnosed by THIS check (the enclosing call's `)` is
// consumed in its place, and the enclosing call then fails to close); the
// other tiers (gated by conformance/negatives/
// f0757-java-biginteger-radix-range-parity.test.ts).

func f0757Src(args string) string {
	return `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
    @Public
    void unlock(BigInteger r) { assertThat(r == new BigInteger(` + args + `)); }
}
`
}

func f0757Parse(t *testing.T, args string) (res *ParseResult) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("new BigInteger(%s): the parser panicked: %v", args, r)
		}
	}()
	return ParseSource([]byte(f0757Src(args)), "Probe.runar.java")
}

func TestF0757_JavaBigIntegerRadixOutOfRangeIsDiagnosed(t *testing.T) {
	for _, c := range []struct{ args, col string }{
		{`"12", 0`, ":8:69:"},
		{`"12", 1`, ":8:69:"},
		{`"12", 37`, ":8:69:"},
		{`"12", 4294967312L`, ":8:69:"},
	} {
		res := f0757Parse(t, c.args)
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, "cannot parse 'new BigInteger(") && strings.Contains(e.Message, c.col) {
				found = true
			}
		}
		if !found {
			t.Errorf("new BigInteger(%s): want a located 'cannot parse' diagnostic at %s, got %v", c.args, c.col, res.Errors)
		}
	}
}

func TestF0757_JavaBigIntegerBareCommaIsDiagnosed(t *testing.T) {
	res := f0757Parse(t, `"12", `)
	if len(res.Errors) == 0 {
		t.Errorf(`new BigInteger("12", ) was accepted (folded with the decimal default)`)
	}
}

func TestF0757_JavaBigIntegerLiteralRadixStillFolds(t *testing.T) {
	res := f0757Parse(t, `"ff", 16`)
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", res.Errors)
	}
}
