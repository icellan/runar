package frontend

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// X-0007: a lone carriage return (\r not followed by \n) is refused on the
// .runar.ts/.sol/.move/.rs/.zig/.rb/.java/.go surfaces by ParseSource, before any
// tokenizer runs (.runar.go since F-0263), with the diagnostic every tier shares. Line = 1 + the LFs
// before the CR; column = 1 + the UTF-8 bytes since the last LF.
//
// What this proves: the guard fires for each of those eight surfaces (and for
// no file name, which means .runar.ts), reports the first lone CR at the right
// position, and stays silent on CRLF, on .runar.py (X-0006: a line break there)
// and on an unknown extension.
// What it does NOT prove: end-to-end compiles or the other tiers (see
// conformance/negatives/x0007-lone-cr-parity.test.ts), or the per-format Parse*
// functions called directly instead of through ParseSource.

func x0007Msg(line, col int) string {
	return fmt.Sprintf(`lone carriage return (\r not followed by \n) at line %d, column %d is not allowed in a source file; use \n or \r\n line endings`, line, col)
}

var x0007Exts = []string{".runar.ts", ".runar.sol", ".runar.move", ".runar.rs", ".runar.zig", ".runar.rb", ".runar.java", ".runar.go"}

func TestX0007LoneCrRefused(t *testing.T) {
	type tc struct {
		file, src string
		line, col int
	}
	cases := []tc{
		{"X.runar.sol", "a\r\nbb\rc", 2, 3},
		{"X.runar.move", "// é\r", 1, 6},
		{"X.runar.java", "x\r\r\ny\r", 1, 2},
		{"", "// c\rclass X {}", 1, 5},
		// F-0263: inside a backtick string too, where Go discards the CR.
		{"X.runar.go", "package p\nvar x = `a\rb`", 2, 11},
	}
	for _, ext := range x0007Exts {
		cases = append(cases, tc{"X" + ext, "\r", 1, 1}, tc{"X" + ext, "a // c\rb", 1, 7}, tc{"X" + strings.ToUpper(ext), "a\rb", 1, 2})
	}
	for _, c := range cases {
		r := ParseSource([]byte(c.src), c.file)
		got := r.ErrorStrings()
		if len(got) != 1 || got[0] != x0007Msg(c.line, c.col) {
			t.Errorf("%q %q: got %q, want [%q]", c.file, c.src, got, x0007Msg(c.line, c.col))
		}
	}
}

func TestX0007GuardSilent(t *testing.T) {
	type tc struct{ file, src string }
	cases := []tc{
		{"X.runar.py", "a  # c\rb"},
		{"X.txt", "\r"},
	}
	for _, ext := range x0007Exts {
		cases = append(cases, tc{"X" + ext, "a\r\nb\r\n"})
	}
	for _, c := range cases {
		for _, e := range ParseSource([]byte(c.src), c.file).ErrorStrings() {
			if strings.Contains(e, "lone carriage return") {
				t.Errorf("%q %q: guard fired: %q", c.file, c.src, e)
			}
		}
	}
}

// TestX0007DirectEntriesRefuse: the exported per-format parsers (Parse,
// ParseSolidity, ParseMove, ParseRustMacro, ParseRuby, ParseZig, ParseJava,
// ParseGoContract)
// carry the lone-CR guard too, as they carry the size guard (F-177). Called
// directly on each format's P2PKH with `  // c\r` (`  # c\r` for .rb) in place
// of the line break between the hash160 assert and the checkSig assert, each
// refuses with the shared diagnostic and returns no contract, instead of a
// contract with the checkSig statement missing.
func TestX0007DirectEntriesRefuse(t *testing.T) {
	type entry struct {
		rel, cm string
		parse   func([]byte, string) *ParseResult
	}
	entries := []entry{
		{"ts/p2pkh/P2PKH.runar.ts", "//", Parse},
		{"sol/p2pkh/P2PKH.runar.sol", "//", ParseSolidity},
		{"move/p2pkh/P2PKH.runar.move", "//", ParseMove},
		{"rust/p2pkh/P2PKH.runar.rs", "//", ParseRustMacro},
		{"zig/p2pkh/P2PKH.runar.zig", "//", ParseZig},
		{"ruby/p2pkh/P2PKH.runar.rb", "#", ParseRuby},
		{"java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//", ParseJava},
		{"go/p2pkh/P2PKH.runar.go", "//", ParseGoContract},
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", e.rel))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		hi, ci := -1, -1
		for i, l := range lines {
			low := strings.ToLower(l)
			if hi < 0 && strings.Contains(low, "hash160(") && (strings.Contains(low, "assert") || strings.Contains(low, "require")) {
				hi = i
			} else if hi >= 0 && ci < 0 && (strings.Contains(low, "checksig(") || strings.Contains(low, "check_sig(")) {
				ci = i
			}
		}
		if hi < 0 || ci < 0 {
			t.Fatalf("%s: example layout changed", e.rel)
		}
		src := strings.Join(lines[:hi+1], "\n") + "  " + e.cm + " c\r" + strings.Join(lines[ci:], "\n")
		want := x0007Msg(hi+1, len(lines[hi])+len("  "+e.cm+" c")+1)
		file := filepath.Base(e.rel)
		r := e.parse([]byte(src), file)
		if r.Contract != nil || len(r.Errors) != 1 || r.Errors[0].Message != want {
			t.Errorf("%s: contract=%v errors=%q, want no contract and [%q]", file, r.Contract != nil, r.ErrorStrings(), want)
		}
		if ok := e.parse(raw, file); ok.Contract == nil || len(ok.Errors) != 0 {
			t.Errorf("%s: LF copy no longer parses: %q", file, ok.ErrorStrings())
		}
	}
}
