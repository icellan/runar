package frontend

import (
	"strings"
	"testing"
)

// F-0277 (CX-BUG-052): fixed-array lengths went through decimal strconv.Atoi
// with the error discarded, so `[0x3]T` had length 0 and `[010]T` length 10
// (Go: 8; a ten-element initializer then compiled in this tier only, while
// every other tier refused it). Slices and named or computed lengths lost the
// array wrapper and typed as the element.
//
// Proves: hex / octal / binary / underscore lengths decode with Go's rules;
// slices and non-literal lengths are refused with an explicit diagnostic.
// Does NOT prove the other tiers (see
// conformance/negatives/f0277-go-array-length-parity.test.ts).
func f0277Src(decl, typ string) string {
	return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" + decl +
		"\ntype A struct {\n\trunar.SmartContract\n\tB " + typ + "runar.Bigint `runar:\"readonly\"`\n}\n\n" +
		"func (c *A) Unlock(x runar.Bigint) {\n\trunar.Assert(x == 1)\n}\n"
}

func TestF0277LiteralLengthsUseGoIntegerRules(t *testing.T) {
	for typ, want := range map[string]int{"[0x3]": 3, "[0X3]": 3, "[010]": 8, "[0o3]": 3, "[0b11]": 3, "[1_0]": 10, "[3]": 3} {
		res := ParseSource([]byte(f0277Src("", typ)), "A.runar.go")
		if len(res.Errors) != 0 {
			t.Errorf("%s: unexpected errors %v", typ, res.ErrorStrings())
			continue
		}
		fa, ok := res.Contract.Properties[0].Type.(FixedArrayType)
		if !ok || fa.Length != want {
			t.Errorf("%s: got %#v, want FixedArrayType of length %d", typ, res.Contract.Properties[0].Type, want)
		}
	}
}

func TestF0277UnsupportedLengthsRefused(t *testing.T) {
	cases := []struct{ decl, typ, want string }{
		{"", "[]", goSliceTypeMessage("[]runar.Bigint")},
		{"const N = 3\n", "[N]", goArrayLengthMessage},
		{"", "[1+2]", goArrayLengthMessage},
	}
	for _, tc := range cases {
		res := ParseSource([]byte(f0277Src(tc.decl, tc.typ)), "A.runar.go")
		if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), tc.want) {
			t.Errorf("%s: want %q, got %v", tc.typ, tc.want, res.ErrorStrings())
		}
	}
}
