package frontend

import (
	"fmt"
	"strings"
	"testing"
)

// javac decodes a unicode escape before it reads comments; the other lexers do not.
// What this proves, for this tier: an escape is refused at its position in the raw
// text, and an even run of backslashes and a capital U are left alone. The other
// tiers and the emitted script: conformance/negatives/java-unicode-escape-parity.test.ts.
func TestJavaUnicodeEscapeRefused(t *testing.T) {
	for _, c := range []struct {
		src       string
		line, col int
	}{
		{`\u0041`, 1, 1},
		{"a\n" + `// é\u000a`, 2, 6},
		{`// \\\u000a`, 1, 6},
		{`"\uu0022"`, 1, 2},
		{`// c:\users`, 1, 6},
	} {
		want := fmt.Sprintf(`unicode escape (\u) at line %d, column %d is not allowed in a .runar.java source file; write the character itself`, c.line, c.col)
		res := ParseJava([]byte(c.src), "P.runar.java")
		if len(res.Errors) != 1 || res.Errors[0].Message != want || res.Contract != nil {
			t.Errorf("%s: want %q, got %v", c.src, want, res.Errors)
		}
	}
	for _, src := range []string{`// \\u000a`, `// \\\\u000a`, `// \U000a`, `/* \*/`, `\`} {
		for _, e := range ParseJava([]byte(src), "P.runar.java").Errors {
			if strings.Contains(e.Message, "unicode escape") {
				t.Errorf("%s: refused: %s", src, e.Message)
			}
		}
	}
}
