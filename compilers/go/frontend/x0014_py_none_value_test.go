package frontend

// X-0014: `None` used as a VALUE in a .runar.py contract is refused with the
// shared text. This tier (like the other six) mapped the name `None` to the
// bigint literal 0, so `fee = None; assert_(paid >= fee)` compiled as
// `paid >= 0` (hex 00a2, identical to `fee = 0`) and `paid == None` as
// `paid == 0`.
//
// What this proves: the Go Python-format parser refuses each value-position
// shape (assignment, typed local, argument, return, comparison, class-level
// property initializer) with the shared text at the line of the `None`, and
// still parses the `-> None` return annotation (the one exemption), True and
// False, and `None` inside comments, a docstring, a bytes literal and an
// identifier. What it does NOT prove: the other tiers or the emitted bytes
// (conformance/negatives/x0014-py-none-value-parity.test.ts).

import (
	"strings"
	"testing"
)

const x0014Want = "None is not supported: Rúnar has no null value; initialise with an explicit value"

func x0014Py(body, helper, props, annot string) string {
	return "from runar import SmartContract, Bigint, ByteString, public, assert_\n\n" +
		"class U(SmartContract):\n" +
		"    t: Bigint\n" +
		props + "\n" +
		"    def __init__(self, t: Bigint):\n" +
		"        super().__init__(t)\n" +
		"        self.t = t\n" +
		helper + "\n" +
		"    @public\n" +
		"    def verify(self, paid: Bigint, b: ByteString)" + annot + ":\n" +
		body + "\n"
}

func x0014NoneLine(src string) int {
	for i, l := range strings.Split(src, "\n") {
		if strings.Contains(l, "None") {
			return i + 1
		}
	}
	return 0
}

func TestX0014_PyNoneValueRefused(t *testing.T) {
	cases := map[string]string{
		"fee = None":         x0014Py("        fee = None\n        assert_(paid >= fee)", "", "", ""),
		"fee: Bigint = None": x0014Py("        fee: Bigint = None\n        assert_(paid >= fee)", "", "", ""),
		"argument":           x0014Py("        assert_(paid >= self.f(None))", "\n    def f(self, x: Bigint) -> Bigint:\n        return x\n", "", ""),
		"return None":        x0014Py("        assert_(paid >= self.f())", "\n    def f(self) -> Bigint:\n        return None\n", "", ""),
		"paid == None":       x0014Py("        assert_(paid == None)", "", "", ""),
		"class-level":        x0014Py("        assert_(paid >= self.fee)", "", "    fee: Bigint = None\n", ""),
	}
	for label, src := range cases {
		res := ParseSource([]byte(src), "U.runar.py")
		found := false
		var got []string
		for _, e := range res.Errors {
			got = append(got, e.Message)
			if e.Message == x0014Want {
				found = true
				if e.Loc == nil || e.Loc.Line != x0014NoneLine(src) {
					t.Errorf("%s: want line %d, got %+v", label, x0014NoneLine(src), e.Loc)
				}
			}
		}
		if !found {
			t.Errorf("%s: want %q, got [%s]", label, x0014Want, strings.Join(got, "; "))
		}
	}
}

func TestX0014_PyNoneControlsAccepted(t *testing.T) {
	for label, src := range map[string]string{
		"public -> None":  x0014Py("        assert_(paid >= 0)", "", "", " -> None"),
		"private -> None": x0014Py("        self.g(paid)\n        assert_(paid >= 0)", "\n    def g(self, a: Bigint) -> None:\n        assert_(a >= 0)\n", "", ""),
		"True/False":      x0014Py("        assert_(True)\n        assert_(not False)\n        fee = 0\n        assert_(paid >= fee)", "", "", ""),
		"comments etc":    x0014Py("        \"\"\"None again\"\"\"\n        none_fee = 0  # None\n        assert_(b != b\"None\")\n        assert_(paid >= none_fee)", "", "", ""),
	} {
		res := ParseSource([]byte(src), "U.runar.py")
		for _, e := range res.Errors {
			t.Errorf("%s: unexpected error: %s", label, e.Message)
		}
		if res.Contract == nil {
			t.Errorf("%s: no contract", label)
		}
	}
}
