package frontend

import (
	"sort"
	"strings"
	"testing"
)

// F-0319 (CL-BUG-083, AG-BUG-078): `++` / `--` on a `const` local is refused inside
// an expression too. The const-reassignment pass (N-342) only looked at `s++;` as a
// whole statement, so `const s = x; let y = s++;` compiled and advanced a constant.
//
// What this proves, for this tier: a return value, a declaration initializer, a call
// argument, an if condition and an operand are each refused once, at the enclosing
// statement's line; the same program with `let` is accepted.
// What it does not prove: the other tiers and the remaining positions
// (conformance/negatives/f0319-const-nested-increment-parity.test.ts).

const f0319Src = `import { SmartContract, assert } from 'runar-lang';
class P extends SmartContract {
  readonly n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  private h(v: bigint): bigint {
    KW s: bigint = v;
    return s++;
  }
  public u(x: bigint) {
    KW s: bigint = x;
    let y: bigint = s++;
    y = this.h(--s);
    if (-(s--) > 3n) {
      assert(this.n === s++);
    }
    assert(y + s === this.n);
  }
}
`

func f0319Lines(t *testing.T, kw string) []int {
	t.Helper()
	res := ParseSource([]byte(strings.ReplaceAll(f0319Src, "KW", kw)), "P.runar.ts")
	lines := []int{}
	for _, e := range res.Errors {
		if e.Message != ConstReassignMessage("s") || e.Loc == nil {
			t.Fatalf("unexpected diagnostic: %+v", e)
		}
		lines = append(lines, e.Loc.Line)
	}
	sort.Ints(lines)
	return lines
}

func TestF0319_NestedIncrementOfConstIsRefused(t *testing.T) {
	want := []int{7, 11, 12, 13, 14}
	got := f0319Lines(t, "const")
	if len(got) != len(want) {
		t.Fatalf("refused lines: want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("refused lines: want %v, got %v", want, got)
		}
	}
	if got := f0319Lines(t, "let"); len(got) != 0 {
		t.Fatalf("the let twin was refused at %v", got)
	}
}
