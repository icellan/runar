package frontend

import (
	"strings"
	"testing"
)

// F-0466: on .runar.py `self` is the receiver, never a local or a loop
// variable. This tier took all three forms.
//
// What this proves, for this tier: each binding of `self` is refused by the
// parser or the type checker, and the same method with another name is accepted.
// What it does not prove: the other tiers and the emitted script
// (conformance/negatives/f0466-self-not-receiver-parity.test.ts).

const f0466Py = `from runar import StatefulSmartContract, Bigint, public

class P(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def go(self, x: Bigint):
        BODY
`

func TestF0466_PySelfIsNotALocal(t *testing.T) {
	accepted := func(body string) bool {
		res := ParseSource([]byte(strings.Replace(f0466Py, "BODY", body, 1)), "P.runar.py")
		return len(res.Errors) == 0 && len(TypeCheck(res.Contract).Errors) == 0
	}
	for _, c := range [][2]string{
		{"self = x\n        self.count = self + 1", "q = x\n        self.count = q + 1"},
		{"self: Bigint = x\n        self.count = self", "q: Bigint = x\n        self.count = q"},
		{"for self in range(3):\n            self.count = x", "for q in range(3):\n            self.count = x"},
	} {
		if accepted(c[0]) {
			t.Errorf("accepted: %q", c[0])
		}
		if !accepted(c[1]) {
			t.Errorf("refused: %q", c[1])
		}
	}
}
