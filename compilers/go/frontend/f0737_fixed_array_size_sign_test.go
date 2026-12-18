package frontend

import (
	"strings"
	"testing"
)

// F-0737 (CX-BUG-030, round 2): a .runar.ts FixedArray size is decimal
// digits only in the Go tier too.
//
// strconv.Atoi accepts a sign, so `FixedArray<bigint, +3>` compiled here as
// length 3 (547c9c) while the TS, Rust, Python, Ruby and Java tiers refuse it.
//
// Proves: `+3` and `-3` are refused with the shared sentence; `3` still
// parses to a length-3 array. Does NOT prove the other tiers
// (conformance/negatives/f0737-ts-fixed-array-size-parity.test.ts).
func f0737Src(size string) string {
	return "import { SmartContract, assert, FixedArray } from 'runar-lang';\n\n" +
		"export class A extends SmartContract {\n" +
		"  readonly b: FixedArray<bigint, " + size + "> = [1n, 2n, 3n];\n\n" +
		"  constructor() {\n    super();\n  }\n\n" +
		"  public unlock(x: bigint) {\n    assert(this.b[0] + this.b[2] === x);\n  }\n}\n"
}

func TestF0737SignedFixedArraySizeIsRefused(t *testing.T) {
	for _, size := range []string{"+3", "-3"} {
		res := ParseSource([]byte(f0737Src(size)), "A.runar.ts")
		want := "FixedArray size must be a positive integer literal, got '" + size + "'"
		if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), want) {
			t.Errorf("%s: want an error containing %q, got %v", size, want, res.ErrorStrings())
		}
	}
	ok := ParseSource([]byte(f0737Src("3")), "A.runar.ts")
	if len(ok.ErrorStrings()) != 0 {
		t.Fatalf("control refused: %v", ok.ErrorStrings())
	}
}
