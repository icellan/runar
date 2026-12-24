package buildexclusions

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// F-0785: runar.EcPointX / runar.EcPointY return runar.BigintBig (*big.Int).
// In Go, `a == b` on two *big.Int compares POINTERS, so
// `runar.EcPointX(sG) == runar.EcPointX(rhs)` is false for distinct results
// even when the values are equal. The Rúnar frontend lowers `==` to the same
// equality node either way, so the bug is invisible to compile checks and only
// bites if the port is ever built natively (SchnorrZKP.runar.go carries
// `//go:build ignore` for an unrelated reason, so it never ran). The value
// comparison is runar.BigintBigEqual.
//
// This lint walks every *.runar.go under examples/go and refuses an EcPointX /
// EcPointY call (balanced parentheses) that is an operand of == or !=.
//
// Proves: no .runar.go port compares an EcPoint[XY] result with a Go
// (in)equality operator; the scanner catches the left operand, the right
// operand, and nested calls, and ignores comments and BigintBigEqual.
// Does not prove: that other *big.Int-returning builtins are compared
// correctly (only these two are named by the finding), nor that a value stored
// in a variable first and compared later is caught.

var ecPointCall = regexp.MustCompile(`\bEcPoint[XY]\(`)

// ecPointEqualityUses returns the 1-based line numbers where an EcPointX/Y call
// is an operand of == or !=.
func ecPointEqualityUses(src string) []int {
	src = stripLineComments(src)
	var lines []int
	for _, loc := range ecPointCall.FindAllStringIndex(src, -1) {
		// Find the matching close paren of the call.
		depth := 0
		end := -1
		for i := loc[1] - 1; i < len(src); i++ {
			switch src[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = i + 1
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			continue
		}
		after := strings.TrimLeft(src[end:], " \t")
		// Walk back over the qualifier ("runar.") to what precedes the call.
		start := loc[0]
		for start > 0 && (src[start-1] == '.' || isIdentByte(src[start-1])) {
			start--
		}
		before := strings.TrimRight(src[:start], " \t")
		if strings.HasPrefix(after, "==") || strings.HasPrefix(after, "!=") ||
			strings.HasSuffix(before, "==") || strings.HasSuffix(before, "!=") {
			line := 1 + strings.Count(src[:loc[0]], "\n")
			if len(lines) == 0 || lines[len(lines)-1] != line {
				lines = append(lines, line)
			}
		}
	}
	return lines
}

func isIdentByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func TestScanner_EcPointEqualityLint(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want int // number of hit lines
	}{
		{"left operand", "x := 1\nrunar.Assert(runar.EcPointX(a) == runar.EcPointX(b))\n", 1},
		{"right operand only", "runar.Assert(v == runar.EcPointY(b))\n", 1},
		{"not-equal", "if runar.EcPointX(a) != c { }\n", 1},
		{"nested call", "runar.Assert(runar.EcPointX(runar.EcAdd(a, b)) == d)\n", 1},
		{"BigintBigEqual is fine", "runar.Assert(runar.BigintBigEqual(runar.EcPointX(a), runar.EcPointX(b)))\n", 0},
		{"comment mention is fine", "// runar.EcPointX(a) == runar.EcPointX(b) would compare pointers\nx := 1\n", 0},
		{"plain call is fine", "px := runar.EcPointX(a)\n", 0},
	}
	for _, c := range cases {
		got := ecPointEqualityUses(c.src)
		if len(got) != c.want {
			t.Errorf("%s: got %v, want %d hit(s)", c.name, got, c.want)
		}
	}
}

func TestNoPort_ComparesEcPointCoordinatesWithGoEquality(t *testing.T) {
	root := examplesRoot(t)
	scanned := 0
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".runar.go") {
			return nil
		}
		scanned++
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, line := range ecPointEqualityUses(string(b)) {
			t.Errorf("%s:%d compares EcPointX/EcPointY results with ==/!= (pointer identity on *big.Int); use runar.BigintBigEqual / BigintBigNotEqual", rel, line)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("scanned no .runar.go files; the lint is vacuous")
	}
}
