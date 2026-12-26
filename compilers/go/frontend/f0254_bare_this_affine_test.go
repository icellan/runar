package frontend

import (
	"strings"
	"testing"
)

// F-0254: on .runar.py and .runar.rb a scalar `this.sig` reads the contract
// property, but as a MemberExpr, which the affine rule did not track, so a Sig
// property could be consumed twice.
//
// Proves: this tier refuses the second use whichever use is spelled
// `this.sig`. Does not prove: the other surfaces and tiers, or that one use
// is accepted (see conformance/negatives/f0254-bare-this-affine-parity.test.ts).
const f0254RB = `require 'runar'

class A < Runar::SmartContract
  prop :sig, Sig, readonly: true
  prop :pk, PubKey, readonly: true

  def initialize(sig, pk)
    super(sig, pk)
    @sig = sig
    @pk = pk
  end

  runar_public a: PubKey
  def unlock(a)
    assert check_sig(FIRST, @pk)
    assert check_sig(SECOND, a)
  end
end
`

const f0254PY = `from runar import SmartContract, Sig, PubKey, public, assert_, check_sig


class A(SmartContract):
    sig: Sig
    pk: PubKey

    def __init__(self, sig: Sig, pk: PubKey):
        super().__init__(sig, pk)
        self.sig = sig
        self.pk = pk

    @public
    def unlock(self, a: PubKey):
        assert_(check_sig(FIRST, self.pk))
        assert_(check_sig(SECOND, a))
`

func f0254TypeErrors(t *testing.T, file, src string) string {
	t.Helper()
	parsed := ParseSource([]byte(src), file)
	if len(parsed.Errors) > 0 || parsed.Contract == nil {
		t.Fatalf("%s: parse: %v", file, parsed.ErrorStrings())
	}
	if v := Validate(parsed.Contract); len(v.Errors) > 0 {
		t.Fatalf("%s: validate: %v", file, v.ErrorStrings())
	}
	return strings.Join(TypeCheck(parsed.Contract).ErrorStrings(), "\n")
}

func TestF0254_SigPropertyConsumedOnceThroughBareThis(t *testing.T) {
	for _, s := range []struct{ file, src, own string }{
		{"A.runar.rb", f0254RB, "@sig"},
		{"A.runar.py", f0254PY, "self.sig"},
	} {
		build := func(first, second string) string {
			return strings.Replace(strings.Replace(s.src, "FIRST", first, 1), "SECOND", second, 1)
		}
		for _, use := range [][2]string{{"this.sig", "this.sig"}, {s.own, "this.sig"}, {"this.sig", s.own}} {
			got := f0254TypeErrors(t, s.file, build(use[0], use[1]))
			if !strings.Contains(got, "affine value 'this.sig' has already been consumed") {
				t.Errorf("%s: %v: got %q", s.file, use, got)
			}
		}
	}
}
