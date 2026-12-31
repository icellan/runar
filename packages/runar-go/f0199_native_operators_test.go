package runar

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	gocompiler "github.com/icellan/runar/compilers/go/compiler"
)

// F-0199: the shared table of native integer operators against Script,
// packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json. Every
// row was derived on @bsv/sdk Spend by packages/runar-testing/src/__tests__/
// f0199-native-operators-onchain.test.ts.
//
// Proves:
//   - a second engine agrees: the row's expression, compiled by the GO
//     compiler and run on go-sdk's interpreter, leaves the same bytes and the
//     same numeric reading, or fails on the same rows;
//   - the Go builtins (Safediv, Safemod, Divmod, Abs, Num2Bin, Pack) return the row's
//     value, or panic when the script fails or the value does not fit int64;
//   - the ANF interpreter's byte-op helpers return the row's bytes, and
//     ExecuteStrict, the route the docs give for these operators, gets the
//     row's number or refuses it, chained rows included.
//
// Does not prove: what the operators in a .runar.go method body do. runar.TestMain
// gives them Script's meaning; internal/scriptoperators replays the table through
// them. TestF0199_HostOperatorsThatDiverge pins why Go's own cannot be used.

type f0199Row struct {
	RPN   []string `json:"rpn"`
	Bytes string   `json:"bytes"`
	Num   *string  `json:"num"`
}

func (r f0199Row) name() string { return strings.Join(r.RPN, "_") }

func (r f0199Row) split() (operands []*big.Int, ops []string) {
	for _, t := range r.RPN {
		if n, ok := new(big.Int).SetString(t, 10); ok {
			operands = append(operands, n)
		} else {
			ops = append(ops, t)
		}
	}
	return operands, ops
}

func f0199Rows(t *testing.T) []f0199Row {
	t.Helper()
	_, thisFile, _, _ := runtime.Caller(0)
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "..", "runar-zig", "src", "fixtures",
		"f0199-native-operators-onchain.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rows []f0199Row `json:"rows"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rows) < 200 {
		t.Fatalf("only %d rows", len(doc.Rows))
	}
	return doc.Rows
}

var f0199Source = map[string]string{
	"add": "(%s + %s)", "sub": "(%s - %s)", "mul": "(%s * %s)", "div": "(%s / %s)", "mod": "(%s %% %s)",
	"shl": "(%s << %s)", "shr": "(%s >> %s)", "and": "(%s & %s)", "or": "(%s | %s)", "xor": "(%s ^ %s)",
	"not": "(~%s)", "neg": "(-%s)", "abs": "abs(%s)",
	"eq": "(%s === %s)", "ne": "(%s !== %s)", "lt": "(%s < %s)", "le": "(%s <= %s)", "gt": "(%s > %s)", "ge": "(%s >= %s)",
	"safediv": "safediv(%s, %s)", "safemod": "safemod(%s, %s)", "divmod": "divmod(%s, %s)",
	"num2bin": "num2bin(%s, %s)", "pack": "pack(%s)",
}

// f0199Compile compiles the row's expression with the Go compiler. Operands are
// parameters, so the constant folder sees no literal.
func f0199Compile(t *testing.T, cache map[string][]byte, r f0199Row) []byte {
	t.Helper()
	operands, _ := r.split()
	var stack, params []string
	last := ""
	for _, tok := range r.RPN {
		if _, ok := new(big.Int).SetString(tok, 10); ok {
			p := fmt.Sprintf("p%d", len(params))
			params = append(params, p+": bigint")
			stack = append(stack, p)
			continue
		}
		f := f0199Source[tok]
		n := strings.Count(f, "%s")
		args := make([]interface{}, n)
		for i := range args {
			args[i] = stack[len(stack)-n+i]
		}
		stack = append(stack[:len(stack)-n], fmt.Sprintf(f, args...))
		last = tok
	}
	eType := "bigint"
	switch last {
	case "eq", "ne", "lt", "le", "gt", "ge":
		eType = "boolean"
	case "num2bin", "pack":
		eType = "ByteString"
	}
	src := fmt.Sprintf(`import { SmartContract, assert, abs, safediv, safemod, divmod, num2bin, pack } from 'runar-lang';
class F0199Probe extends SmartContract {
  constructor() { super(); }
  public probe(%s, e: %s) { assert(%s === e); }
}`, strings.Join(params, ", "), eType, stack[0])
	if hit, ok := cache[src]; ok {
		return hit
	}
	res := gocompiler.CompileFromSourceStrWithResult(src, "F0199Probe.runar.ts")
	if res.Artifact == nil || res.Artifact.Script == "" {
		t.Fatalf("%s (%d operands): compile failed: %v", r.name(), len(operands), res.Diagnostics)
	}
	b, err := hex.DecodeString(res.Artifact.Script)
	if err != nil {
		t.Fatal(err)
	}
	cache[src] = b
	return b
}

// f0199Unlock pushes the operands and e, each as a minimal push.
func f0199Unlock(t *testing.T, operands []*big.Int, e []byte) []byte {
	t.Helper()
	items := make([][]byte, 0, len(operands)+1)
	for _, n := range operands {
		items = append(items, anfScriptNumEncode(n))
	}
	s := &script.Script{}
	for _, b := range append(items, e) {
		var err error
		switch {
		case len(b) == 0:
			err = s.AppendOpcodes(script.Op0)
		case len(b) == 1 && b[0] >= 1 && b[0] <= 16:
			err = s.AppendOpcodes(script.Op1 + b[0] - 1)
		case len(b) == 1 && b[0] == 0x81:
			err = s.AppendOpcodes(script.Op1NEGATE)
		default:
			err = s.AppendPushData(b)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return []byte(*s)
}

// f0199Run executes a probe on go-sdk with minimal script-number decoding on.
// ScriptVM leaves that flag off, so it would read a non-minimal shift result a
// node refuses to relay.
func f0199Run(t *testing.T, unlock, lock []byte) (trace []StepResult, ok bool) {
	t.Helper()
	lockScript := script.NewFromBytes(lock)
	tx, prevOut := syntheticSpendTx(lockScript)
	rec := &recordingDebugger{}
	err := interpreter.NewEngine().Execute(
		interpreter.WithTx(tx, 0, prevOut),
		interpreter.WithScripts(lockScript, script.NewFromBytes(unlock)),
		interpreter.WithAfterGenesis(),
		interpreter.WithAfterChronicle(),
		interpreter.WithFlags(scriptflag.VerifyMinimalData),
		interpreter.WithDebugger(rec),
	)
	return rec.trace, err == nil
}

func TestF0199_GoSdkInterpreterAgreesWithTheTable(t *testing.T) {
	cache := map[string][]byte{}
	for _, r := range f0199Rows(t) {
		t.Run(r.name(), func(t *testing.T) {
			lock := f0199Compile(t, cache, r)
			operands, _ := r.split()
			accepts := func(e []byte) bool {
				_, ok := f0199Run(t, f0199Unlock(t, operands, e), lock)
				return ok
			}

			// The trace holds completed opcodes only. When everything before the
			// final comparison completed, the stack in front of it is [result, e].
			trace, ok := f0199Run(t, f0199Unlock(t, operands, nil), lock)
			steps := len(operands) + 1 + len(lock) // one opcode per push, one per lock byte
			raw := "abort"
			if len(trace) >= steps-1 {
				raw = hex.EncodeToString(trace[steps-2].MainStack[0])
			}
			if raw != r.Bytes {
				t.Fatalf("go-sdk leaves %q, the table says %q", raw, r.Bytes)
			}
			if raw == "abort" {
				if ok {
					t.Fatal("a row that aborts must not succeed")
				}
				return
			}
			b, _ := hex.DecodeString(raw)
			if r.Num == nil {
				if !accepts(b) || accepts(append(b, 0)) {
					t.Fatal("go-sdk does not pin the byte string")
				}
				return
			}
			n := anfBin2numBigInt(raw)
			got := "abort"
			if accepts(anfScriptNumEncode(n)) {
				got = n.String()
			}
			if got != *r.Num {
				t.Fatalf("go-sdk reads %q, the table says %q", got, *r.Num)
			}
			if accepts(anfScriptNumEncode(new(big.Int).Add(n, big.NewInt(1)))) {
				t.Fatal("go-sdk accepts a wrong value")
			}
		})
	}
}

// f0199Call runs f and reports a panic as "abort".
func f0199Call(f func() string) (out string) {
	defer func() {
		if recover() != nil {
			out = "abort"
		}
	}()
	return f()
}

func TestF0199_BuiltinsMatchTheScript(t *testing.T) {
	two := map[string]func(a, b int64) string{
		"safediv": func(a, b int64) string { return fmt.Sprint(Safediv(a, b)) },
		"safemod": func(a, b int64) string { return fmt.Sprint(Safemod(a, b)) },
		"divmod":  func(a, b int64) string { return fmt.Sprint(Divmod(a, b)) },
		"num2bin": func(a, b int64) string { return hex.EncodeToString([]byte(Num2Bin(a, b))) },
		"pack":    func(a, _ int64) string { return hex.EncodeToString([]byte(Pack(a))) },
		"abs":     func(a, _ int64) string { return fmt.Sprint(Abs(a)) },
	}
	checked := 0
	for _, r := range f0199Rows(t) {
		operands, ops := r.split()
		f := two[ops[0]]
		if len(ops) != 1 || f == nil {
			continue
		}
		var b int64
		if len(operands) == 2 {
			b = operands[1].Int64()
		}
		want := r.Bytes
		if r.Num != nil {
			want = *r.Num
			if n, ok := new(big.Int).SetString(want, 10); ok && !n.IsInt64() {
				want = "abort" // int64 cannot hold it: refuse, never wrap
			}
		}
		if got := f0199Call(func() string { return f(operands[0].Int64(), b) }); got != want {
			t.Errorf("%s: native %s, script %s", r.name(), got, want)
		}
		checked++
	}
	if checked < 50 {
		t.Fatalf("only %d rows reached a builtin", checked)
	}
}

// f0199ByteOp returns the ANF interpreter's result bytes for a single byte-op
// row, or false when the row is something else.
func f0199ByteOp(r f0199Row) (string, bool) {
	operands, ops := r.split()
	if len(ops) != 1 {
		return "", false
	}
	op, ok := map[string]string{"shl": "<<", "shr": ">>", "and": "&", "or": "|", "xor": "^", "not": "~"}[ops[0]]
	if !ok {
		return "", false
	}
	a := anfScriptNumEncode(operands[0])
	return f0199Call(func() string {
		switch op {
		case "~":
			return hex.EncodeToString(anfScriptNumInvertBytes(a))
		case "<<", ">>":
			return hex.EncodeToString(anfScriptNumShiftBytes(op, a, operands[1]))
		default:
			return hex.EncodeToString(anfScriptNumBitwiseBytes(op, a, anfScriptNumEncode(operands[1])))
		}
	}), true
}

func TestF0199_AnfInterpreterByteOpsMatchTheScript(t *testing.T) {
	checked := 0
	for _, r := range f0199Rows(t) {
		got, ok := f0199ByteOp(r)
		if !ok {
			continue
		}
		if got != r.Bytes {
			t.Errorf("%s: interpreter %s, script %s", r.name(), got, r.Bytes)
		}
		checked++
	}
	if checked < 80 {
		t.Fatalf("only %d byte-op rows", checked)
	}
}

// TestF0199_ExecuteStrictMatchesTheTable runs `v = <row> + 0` through the public
// entry point. The addition reads the row's result as a number, so a row whose
// bytes are not a minimal number must fail.
func TestF0199_ExecuteStrictMatchesTheTable(t *testing.T) {
	binary := map[string]string{
		"add": "+", "sub": "-", "mul": "*", "div": "/", "mod": "%", "shl": "<<", "shr": ">>", "and": "&", "or": "|",
		"xor": "^", "eq": "===", "ne": "!==", "lt": "<", "le": "<=", "gt": ">", "ge": ">=",
	}
	unary := map[string]string{"neg": "-", "not": "~"}
	checked := 0
	for _, r := range f0199Rows(t) {
		if op := r.RPN[len(r.RPN)-1]; op == "num2bin" || op == "pack" {
			continue
		}
		var body []ANFBinding
		var stack []string
		push := func(value map[string]interface{}) {
			name := fmt.Sprintf("t%d", len(body))
			body = append(body, ANFBinding{Name: name, Value: value})
			stack = append(stack, name)
		}
		pop := func() string {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			return top
		}
		isBool := false
		for _, tok := range r.RPN {
			_, isBool = map[string]bool{"eq": true, "ne": true, "lt": true, "le": true, "gt": true, "ge": true}[tok]
			if _, ok := new(big.Int).SetString(tok, 10); ok {
				push(map[string]interface{}{"kind": "load_const", "value": tok + "n"})
			} else if op, ok := binary[tok]; ok {
				right, left := pop(), pop()
				push(map[string]interface{}{"kind": "bin_op", "op": op, "left": left, "right": right})
			} else if op, ok := unary[tok]; ok {
				push(map[string]interface{}{"kind": "unary_op", "op": op, "operand": pop()})
			} else if tok == "abs" {
				push(map[string]interface{}{"kind": "call", "func": tok, "args": []interface{}{pop()}})
			} else {
				right, left := pop(), pop()
				push(map[string]interface{}{"kind": "call", "func": tok, "args": []interface{}{left, right}})
			}
		}
		if !isBool {
			push(map[string]interface{}{"kind": "load_const", "value": "0n"})
			right, left := pop(), pop()
			push(map[string]interface{}{"kind": "bin_op", "op": "+", "left": left, "right": right})
		}
		push(map[string]interface{}{"kind": "update_prop", "name": "v", "value": pop()})
		anf := &ANFProgram{
			ContractName: "Row",
			Properties:   []ANFProperty{{Name: "v", Type: "bigint"}},
			Methods:      []ANFMethod{{Name: "run", IsPublic: true, Body: body}},
		}
		got := "abort"
		if state, _, _, err := ExecuteStrict(anf, "run", map[string]interface{}{"v": big.NewInt(0)}, nil, nil); err == nil {
			got = fmt.Sprint(state["v"])
			if b, ok := state["v"].(bool); ok {
				got = map[bool]string{true: "1", false: "0"}[b]
			}
		}
		want := r.Bytes
		if r.Num != nil {
			want = *r.Num
		}
		if got != want {
			t.Errorf("%s: ExecuteStrict %s, script %s", r.name(), got, want)
		}
		checked++
	}
	if checked < 200 {
		t.Fatalf("only %d rows", checked)
	}
}

// TestF0199_HostOperatorsThatDiverge records what Go's own int64 operators give,
// which is why a contract without runar.TestMain is refused. `/` and `%` follow
// Script except that MinInt64 / -1 wraps; the shifts and bitwise operators do
// not follow it.
func TestF0199_HostOperatorsThatDiverge(t *testing.T) {
	host := map[string]func(a, b int64) int64{
		"add": func(a, b int64) int64 { return a + b },
		"sub": func(a, b int64) int64 { return a - b },
		"mul": func(a, b int64) int64 { return a * b },
		"div": func(a, b int64) int64 { return a / b },
		"mod": func(a, b int64) int64 { return a % b },
		"shl": func(a, b int64) int64 { return a << b },
		"shr": func(a, b int64) int64 { return a >> b },
		"and": func(a, b int64) int64 { return a & b },
		"or":  func(a, b int64) int64 { return a | b },
		"xor": func(a, b int64) int64 { return a ^ b },
		"not": func(a, _ int64) int64 { return ^a },
	}
	diverge := map[string][]string{}
	for _, r := range f0199Rows(t) {
		operands, ops := r.split()
		if len(ops) != 1 || host[ops[0]] == nil || !operands[0].IsInt64() {
			continue
		}
		var b int64
		if len(operands) == 2 {
			b = operands[1].Int64()
		}
		want := "abort"
		if r.Num != nil {
			want = *r.Num
		}
		if got := f0199Call(func() string { return fmt.Sprint(host[ops[0]](operands[0].Int64(), b)) }); got != want {
			diverge[ops[0]] = append(diverge[ops[0]], r.name())
		}
	}
	if got := fmt.Sprint(diverge["div"], diverge["mod"]); got != "[-9223372036854775808_-1_div] []" {
		t.Errorf("host / and %% diverge on %s", got)
	}
	for _, op := range []string{"shl", "shr", "and", "or", "xor", "not"} {
		if len(diverge[op]) == 0 {
			t.Errorf("host %s no longer diverges from Script on any row", op)
		}
	}
}
