// Package scriptoperators tests runar.TestMain: a contract's native operators
// follow Script (F-0199).
package scriptoperators

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// Proves: every row of the shared table whose operands fit int64 gives the
// script's bytes and the script's numeric reading through native operators in a
// .runar.go file, chained rows and results wider than int64 included, or panics
// where the script fails; the same for literals, assignments, state and outputs.
// Does not prove: rows with an operand wider than int64, which a .runar.go file
// cannot spell. The table is derived on @bsv/sdk Spend, see
// packages/runar-testing/src/__tests__/f0199-native-operators-onchain.test.ts.
func TestMain(m *testing.M) { runar.TestMain(m) }

type row struct {
	RPN   []string `json:"rpn"`
	Bytes string   `json:"bytes"`
	Num   *string  `json:"num"`
}

func abortOr(f func() string) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = "abort"
		}
	}()
	return f()
}

func mustPanic(t *testing.T, want string, f func()) {
	t.Helper()
	defer func() {
		t.Helper()
		if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), want) {
			t.Errorf("want a panic with %q, got %v", want, r)
		}
	}()
	f()
}

func integer(s string) (runar.Bigint, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// builtinRefuses lists the rows where a builtin's result does not fit its int64
// return type. The script succeeds and the native run panics.
var builtinRefuses = map[string]bool{
	"-9223372036854775808 abs":        true,
	"-9223372036854775808 -1 safediv": true,
	"-9223372036854775808 -1 divmod":  true,
}

func TestEveryRowMatchesTheScript(t *testing.T) {
	raw, err := os.ReadFile("../../../runar-zig/src/fixtures/f0199-native-operators-onchain.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Rows []row }
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	checked, wide, refused := 0, 0, 0
rows:
	for _, r := range doc.Rows {
		for _, tok := range r.RPN {
			if n, ok := new(big.Int).SetString(tok, 10); ok && !n.IsInt64() {
				wide++
				continue rows
			}
		}
		name, last := strings.Join(r.RPN, " "), len(r.RPN)-1
		c := &Ops{}
		if op := r.RPN[last]; op == "num2bin" || op == "pack" {
			got := abortOr(func() string {
				s := c.Eval(r.RPN[:last], integer)
				if op == "pack" {
					return hex.EncodeToString([]byte(c.Pack(s[0])))
				}
				return hex.EncodeToString([]byte(c.Num2Bin(s[0], s[1])))
			})
			if got != r.Bytes {
				t.Errorf("%s: native %s, script %s", name, got, r.Bytes)
			}
			checked++
			continue
		}
		eval := func() runar.Bigint { return c.Eval(r.RPN, integer)[0] }
		got := abortOr(func() string { return hex.EncodeToString(runar.ScriptBytes(eval())) })
		num := abortOr(func() string {
			b := runar.ScriptBytes(c.PlusZero(eval))
			return runar.Bin2NumBig(runar.ByteString(b)).String()
		})
		want := "abort"
		if r.Num != nil {
			want = *r.Num
		}
		if builtinRefuses[name] {
			if got != "abort" || r.Bytes == "abort" {
				t.Errorf("%s: want only the native run to refuse, got native %s, script %s", name, got, r.Bytes)
			}
			refused++
			continue
		}
		if got != r.Bytes || num != want {
			t.Errorf("%s: native %s (%s), script %s (%s)", name, got, num, r.Bytes, want)
		}
		checked++
	}
	if checked != 247 || wide != 5 || refused != len(builtinRefuses) || checked+wide+refused != len(doc.Rows) {
		t.Errorf("%d rows checked, %d with an operand wider than int64, %d refused by a builtin, of %d",
			checked, wide, refused, len(doc.Rows))
	}
}

func TestLiteralsAssignmentsAndStrings(t *testing.T) {
	c := &Ops{}
	mustPanic(t, "OP_AND", func() { c.Literals() })
	if got := [...]runar.Bigint{c.NotLiteral(), c.DivLiterals(), c.Precedence()}; got != [...]runar.Bigint{-122, -3, 5} {
		t.Errorf("literals: %v", got)
	}
	// ff00 -> fe00 -> 7f00 -> 3f80; 3f80 | 0001 = 3f81 = -0x13f; + 2 - 1.
	if got := c.Assigned(255, 1); got != -0x13f+1 {
		t.Errorf("Assigned = %#x", got)
	}
	if got := c.Concat("a", "b"); got != "ab\x01" {
		t.Errorf("Concat = %q", got)
	}
	mustPanic(t, "negative shift", func() { c.Num2BinOf(1, -1) })
	if got := c.Num2BinOf(1, 1); got != runar.ByteString(make([]byte, 8)) {
		t.Errorf("Num2BinOf = %x", got)
	}
	c.Count = 256 // 0001 << 8 = 0100, >> 8 = 0001, | 0001
	if got := c.ViaHelper(); got != 256 {
		t.Errorf("ViaHelper = %d", got)
	}
	c.Count = 1
	mustPanic(t, "non-minimally encoded", func() { c.AbsRaw() })
	mustPanic(t, "out of range", func() { c.Index() })
}

// packages/runar-sdk/src/__tests__/f0199-state-boundary-two-spends.test.ts
// proves these verdicts with two chained transactions.
func TestStateIsAMinimalNumberInTheNextSpend(t *testing.T) {
	c := &Ops{Count: 1}
	c.Halve()
	if c.Count != 0 {
		t.Fatalf("Count = %d", c.Count)
	}
	mustPanic(t, "OP_OR", c.Restore)
	c.OrZero()
	if c.Count != 0 {
		t.Fatalf("Count = %d", c.Count)
	}
	for _, f := range []func(*Ops){(*Ops).Both, (*Ops).Outer} {
		c := &Ops{Count: 1}
		f(c)
		if c.Count != 5 {
			t.Errorf("Count = %d, want 5", c.Count)
		}
	}
	c = &Ops{Count: 1, Cells: [2]runar.Bigint{1, 1}}
	c.HalveCell()
	c.EmitCells()
	if got := c.Outputs()[0].Values[0]; got != [2]runar.Bigint{0, 1} {
		t.Errorf("cells output %v", got)
	}
	c.ResetOutputs()
	c.Emit()
	out := c.Outputs()[0]
	if c.Cells != [2]runar.Bigint{0, 1} || out.Satoshis != 0 || out.Values[0] != runar.Bigint(0) {
		t.Errorf("cells %v, output %+v", c.Cells, out)
	}
}

func TestNumbersWiderThanInt64(t *testing.T) {
	c := &Ops{Count: math.MaxInt64}
	c.Average(math.MaxInt64) // the sum does not fit, the result does
	if c.Count != math.MaxInt64 {
		t.Errorf("Average = %d", c.Count)
	}
	mustPanic(t, "does not fit int64", c.Double)
	const reserved = -0x6b3f9d21c4700000 + 7
	c = &Ops{Count: reserved}
	mustPanic(t, "reserve", c.Double)
	c.Count = 0
	mustPanic(t, "reserve", func() { c.Average(reserved) })
}

func TestGoMinAndMaxReadNumbers(t *testing.T) {
	c := &Ops{Count: 1 << 40}
	mustPanic(t, "does not fit int64", func() { c.MinSquare(7) })
	c.Count = 1
	mustPanic(t, "non-minimal", func() { c.MaxRaw(7) })
	c.Count = 4
	if got := [...]runar.Bigint{c.MinPlain(7), c.MinPlain(9)}; got != [...]runar.Bigint{7, 8} {
		t.Errorf("min: %v", got)
	}
}

// Proves: a binary from `go test -c` follows Script in its package directory and
// refuses to run anywhere else, where it cannot find the contracts to rewrite.
func TestAPrebuiltBinaryRunsOnlyInItsPackageDirectory(t *testing.T) {
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "RUNAR_SCRIPT_OPERATORS_BUILT=") {
			env = append(env, e)
		}
	}
	for _, flags := range [][]string{nil, {"-trimpath"}} {
		bin := filepath.Join(t.TempDir(), "x.test")
		build := exec.Command("go", append(append([]string{"test", "-c", "-o", bin}, flags...), ".")...)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		for dir, ok := range map[string]bool{here: true, t.TempDir(): false, filepath.Join(here, "hostoperators"): false} {
			run := exec.Command(bin, "-test.v", "-test.run", "^TestLiteralsAssignmentsAndStrings$")
			run.Dir, run.Env = dir, env
			out, err := run.CombinedOutput()
			if ok != (err == nil) || ok != strings.Contains(string(out), "--- PASS") {
				t.Errorf("%v in %s: %v\n%s", flags, dir, err, out)
			}
			if !ok && !strings.Contains(string(out), "package directory") {
				t.Errorf("%v in %s: %s", flags, dir, out)
			}
		}
	}
}
