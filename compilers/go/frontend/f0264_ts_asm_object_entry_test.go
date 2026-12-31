package frontend

import (
	"fmt"
	"strings"
	"testing"
)

// F-0264 (CL-BUG-496): a .runar.ts asm() object literal accepts only plain
// `name: value` entries. This tier skipped every other entry without a
// diagnostic, so `const in_arity = 2n; asm({ body: '9c', in_arity,
// out_arity: 1 })` fell back to in_arity 0 and compiled to 529c777777 instead
// of 9c: the honest spend failed and a padded unlocking script satisfied
// another predicate.
//
// Proves: shorthand, spread, method and accessor entries are parse errors
// with the TS reference's sentence at the entry; quoted and computed keys stay
// refused; comments between plain entries stay accepted.
// Does NOT prove: anything about the other tiers.
func TestF0264_TSAsmObjectEntries(t *testing.T) {
	parse := func(call string) string {
		src := fmt.Sprintf(`import { UnsafeSmartContract, asm } from 'runar-lang';
class A extends UnsafeSmartContract {
  constructor() { super(); }
  public unlock(a: bigint, b: bigint) {
    %s;
  }
}
`, call)
		var msgs []string
		for _, d := range ParseSource([]byte(src), "A.runar.ts").Errors {
			msgs = append(msgs, d.FormatMessage())
		}
		return strings.Join(msgs, "\n")
	}

	for _, c := range []struct{ entry, kind string }{
		{"in_arity", "ShorthandPropertyAssignment"},
		{"...{ in_arity: 2 }", "SpreadAssignment"},
		{"in_arity() { return 2n; }", "MethodDeclaration"},
		{"get in_arity() { return 2n; }", "GetAccessor"},
		{"set in_arity(v) { }", "SetAccessor"},
	} {
		want := "A.runar.ts:5:22: asm() object-literal entries must be plain property assignments (got '" + c.kind +
			"'). Shorthand, spread, and method shorthand are not supported."
		if got := parse("asm({ body: '9c', " + c.entry + ", out_arity: 1 })"); !strings.Contains(got, want) {
			t.Errorf("%s: want %q, got %q", c.entry, want, got)
		}
	}
	for _, key := range []string{"['in_arity']", "'in_arity'"} {
		want := "asm() does not accept the '" + key + "' field"
		if got := parse("asm({ body: '9c', " + key + ": 2, out_arity: 1 })"); !strings.Contains(got, want) {
			t.Errorf("%s: want %q, got %q", key, want, got)
		}
	}
	for _, call := range []string{
		"asm({ body: '9c', in_arity: 2, out_arity: 1 })",
		"asm({ /* c */ body: '9c', // d\n in_arity: 2, })",
	} {
		if got := parse(call); got != "" {
			t.Errorf("%s: refused: %s", call, got)
		}
	}
}
