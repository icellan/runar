package frontend

import (
	"strings"
	"testing"
)

// F-0458 (CL-BUG-374): the string of a .runar.java `new BigInteger(str[, radix])` is
// one optional sign and one or more ASCII digits of the radix, as
// java.math.BigInteger reads it (which also takes non-ASCII digits; no tier does).
// This tier dropped every `_` before it read the digits.
//
// What this proves, for this tier: the listed strings are refused with a `cannot
// parse` diagnostic, and signed, upper-case and leading-zero strings keep their
// value. What it does not prove: the other tiers and the emitted script
// (conformance/negatives/f0458-java-biginteger-string-digits-parity.test.ts).

func TestF0458_JavaBigIntegerStringIsSignAndDigits(t *testing.T) {
	for _, args := range []string{
		`"0x10"`,
		`"0b11"`,
		`"0o17"`,
		`"12L"`,
		`""`,
		`" 16 "`,
		`"1_6"`,
		`"_5"`,
		`"5_"`,
		`"0x1f", 16`,
		`"0b101", 2`,
		`"0o17", 8`,
		`"f_f", 16`,
		`"١٢"`,
		`"１２", 16`,
		`"\u0031", 36`,
		`"\b1", 16`,
	} {
		res := f0757Parse(t, args)
		found := false
		for _, e := range res.Errors {
			found = found || strings.Contains(e.Message, "cannot parse 'new BigInteger(")
		}
		if !found {
			t.Errorf("new BigInteger(%s) was accepted: %v", args, res.Errors)
		}
	}
	for _, c := range []struct{ args, want string }{
		{`"16"`, "16"},
		{`"012"`, "12"},
		{`"+5"`, "5"},
		{`"-5"`, "-5"},
		{`"FF", 16`, "255"},
		{`"0b1", 16`, "177"},
		{`"-ff", 16`, "-255"},
		{`"-101", 2`, "-5"},
		{`"-z", 36`, "-35"},
		{`"-123456789012345678901234567890"`, "-123456789012345678901234567890"},
	} {
		res := f0757Parse(t, c.args)
		if len(res.Errors) != 0 {
			t.Errorf("new BigInteger(%s) was refused: %v", c.args, res.Errors)
			continue
		}
		call := res.Contract.Methods[0].Body[0].(ExpressionStmt).Expr.(CallExpr)
		if got := call.Args[0].(BinaryExpr).Right.(BigIntLiteral).Value.String(); got != c.want {
			t.Errorf("new BigInteger(%s): want %s, got %s", c.args, c.want, got)
		}
	}
}
