package runar

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// Script semantics for the operators in a contract's method bodies (F-0199).
//
// The compiler lowers `<< >> & | ^` to opcodes that work on the operand's
// script-number BYTES, and Script numbers have no width limit. Go's int64
// operators do neither: `5 & 256` is 0 in Go and aborts on chain, and
// math.MaxInt64 + 1 wraps in Go. Go cannot overload operators, so TestMain (see
// script_operators_testmain.go) builds the test again from contract source whose
// operators call the functions below. Contract source and test code do not
// change, and values stay int64.
//
// An operator can leave a stack item that int64 cannot hold: bytes that are not
// a minimal number (`1 >> 1` is the byte 00), or a number wider than 64 bits.
// Such an item is kept in a table, and the int64 is a HANDLE to it, taken from a
// band of numbers no contract uses. The functions below follow handles. A handle does
// not leave a contract method: builtin arguments, state and outputs are checked
// or converted, and a contract is not entered with a number from the band.

const (
	handleBase = -0x6b3f9d21c4700000
	handleBand = 1 << 32
)

type stackItem struct {
	bytes []byte
	n     *big.Int // nil when the bytes are not a minimal number
}

var (
	itemsMu sync.RWMutex
	items   []stackItem
)

func inHandleBand(v int64) bool {
	return v >= handleBase && v < handleBase+handleBand
}

func itemOf(v int64) (stackItem, bool) {
	if !inHandleBand(v) {
		return stackItem{}, false
	}
	itemsMu.RLock()
	defer itemsMu.RUnlock()
	if i := v - handleBase; i < int64(len(items)) {
		return items[i], true
	}
	panic(fmt.Sprintf("runar: %d is in the range the Script operators reserve; use a different number", v))
}

func newHandle(it stackItem) int64 {
	itemsMu.Lock()
	defer itemsMu.Unlock()
	if len(items) >= handleBand {
		panic("runar: too many wide or non-minimal script numbers in one test run")
	}
	items = append(items, it)
	return handleBase + int64(len(items)-1)
}

func fromNumber(n *big.Int) int64 {
	if n.IsInt64() && !inHandleBand(n.Int64()) {
		return n.Int64()
	}
	return newHandle(stackItem{anfScriptNumEncode(n), n})
}

func fromStackBytes(b []byte) int64 {
	n := Bin2NumBig(ByteString(b))
	if string(anfScriptNumEncode(n)) == string(b) {
		return fromNumber(n)
	}
	return newHandle(stackItem{bytes: b})
}

// stackNumber is the value a numeric opcode reads. It panics on bytes that are
// not a minimal number, as those opcodes fail there.
func stackNumber(v int64) *big.Int {
	it, ok := itemOf(v)
	if !ok {
		return big.NewInt(v)
	}
	if it.n == nil {
		panic(fmt.Sprintf("runar: non-minimally encoded script number %s: the script fails when it reads this value as a number",
			hex.EncodeToString(it.bytes)))
	}
	return it.n
}

func stackBytes(v int64) []byte {
	if it, ok := itemOf(v); ok {
		return it.bytes
	}
	return anfScriptNumEncode(big.NewInt(v))
}

// num2BinOperand is the value OP_NUM2BIN and OP_BIN2NUM take, the two numeric
// opcodes that accept a non-minimal number. It is also what the state continuation writes.
func num2BinOperand(v int64) int64 {
	it, ok := itemOf(v)
	if !ok {
		return v
	}
	return mustFit(Bin2NumBig(ByteString(it.bytes)))
}

func mustFit(n *big.Int) int64 {
	if !n.IsInt64() || inHandleBand(n.Int64()) {
		panic(fmt.Sprintf("runar: %s does not fit int64 here — Bitcoin Script supports arbitrary precision but Go uses int64; see compilers/go/README.md", n))
	}
	return n.Int64()
}

// ---------------------------------------------------------------------------
// What the rewritten source calls
// ---------------------------------------------------------------------------

// ScriptOperand is an operand the rewritten operators take: a Rúnar integer, or
// a ByteString for `+`.
type ScriptOperand interface {
	~int | ~int64 | ~string
}

// ScriptInteger is a Rúnar integer operand.
type ScriptInteger interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32
}

func scriptBinary(op string, a, b int64) int64 {
	switch op {
	case "&", "|", "^":
		return fromStackBytes(anfScriptNumBitwiseBytes(op, stackBytes(a), stackBytes(b)))
	case "<<", ">>":
		count, val := stackNumber(b), stackBytes(a)
		// A count past the operand's width clears every bit, however large it is.
		if width := big.NewInt(int64(len(val) * 8)); count.Cmp(width) > 0 {
			count = width
		}
		return fromStackBytes(anfScriptNumShiftBytes(op, val, count))
	}
	x, y := stackNumber(a), stackNumber(b)
	r := new(big.Int)
	switch op {
	case "+":
		r.Add(x, y)
	case "-":
		r.Sub(x, y)
	case "*":
		r.Mul(x, y)
	case "/":
		if y.Sign() == 0 {
			panic("runar: division by zero (OP_DIV fails)")
		}
		r.Quo(x, y)
	case "%":
		if y.Sign() == 0 {
			panic("runar: modulo by zero (OP_MOD fails)")
		}
		r.Rem(x, y)
	default:
		panic("runar: unknown operator " + op)
	}
	return fromNumber(r)
}

// ScriptBinary is a rewritten `a op b` whose result has the operands' type.
func ScriptBinary[T ScriptOperand](op string, a, b T) T {
	x := reflect.ValueOf(a)
	var r T
	if x.Kind() == reflect.String {
		if op != "+" {
			panic("runar: " + op + " on a ByteString")
		}
		return a + b
	}
	reflect.ValueOf(&r).Elem().SetInt(scriptBinary(op, x.Int(), reflect.ValueOf(b).Int()))
	return r
}

// ScriptAssign is a rewritten `*a op= b`, `a++` or `a--`.
func ScriptAssign[T ScriptOperand](op string, a *T, b T) {
	*a = ScriptBinary(op, *a, b)
}

// ScriptShift is a rewritten `a << count` or `a >> count`.
func ScriptShift[T ~int | ~int64, U ScriptInteger](op string, a T, count U) T {
	return T(scriptBinary(op, int64(a), int64(count)))
}

// ScriptShiftAssign is a rewritten `*a <<= count` or `*a >>= count`.
func ScriptShiftAssign[T ~int | ~int64, U ScriptInteger](op string, a *T, count U) {
	*a = ScriptShift(op, *a, count)
}

// ScriptUnary is a rewritten `-a` or `^a`.
func ScriptUnary[T ~int | ~int64](op string, a T) T {
	if op == "^" {
		return T(fromStackBytes(anfScriptNumInvertBytes(stackBytes(int64(a)))))
	}
	return T(fromNumber(new(big.Int).Neg(stackNumber(int64(a)))))
}

// ScriptCompare is a rewritten `a op b` for `<`, `<=`, `>` and `>=`.
func ScriptCompare[T ~int | ~int64](op string, a, b T) bool {
	c := stackNumber(int64(a)).Cmp(stackNumber(int64(b)))
	switch op {
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	case ">=":
		return c >= 0
	}
	panic("runar: unknown operator " + op)
}

// ScriptEqual is a rewritten `a == b`; `a != b` is its negation.
func ScriptEqual[T comparable](a, b T) bool {
	x := reflect.ValueOf(a)
	if k := x.Kind(); k != reflect.Int && k != reflect.Int64 {
		return a == b
	}
	return stackNumber(x.Int()).Cmp(stackNumber(reflect.ValueOf(b).Int())) == 0
}

// ScriptArg passes an argument to a builtin. The builtins take int64, so a
// number that does not fit is refused, and so is a non-minimal one.
func ScriptArg[T any](a T) T {
	if x := reflect.ValueOf(&a).Elem(); x.Kind() == reflect.Int64 || x.Kind() == reflect.Int {
		x.SetInt(mustFit(stackNumber(x.Int())))
	}
	return a
}

// ScriptNum2BinArg passes the number to Num2Bin or Pack: OP_NUM2BIN and
// OP_BIN2NUM accept a non-minimal one.
func ScriptNum2BinArg[T ~int | ~int64](a T) T {
	return T(num2BinOperand(int64(a)))
}

// ---------------------------------------------------------------------------
// Entering and leaving a contract method
// ---------------------------------------------------------------------------

var (
	spendsMu sync.Mutex
	spends   = map[uintptr]int{}
)

// ScriptMethod opens a contract method; the rewritten source defers the function
// it returns. When the outermost method of a contract ends, its state holds
// plain numbers again, as the next spend would read them.
func ScriptMethod(contract any, args ...any) func() {
	c := reflect.ValueOf(contract)
	id := c.Pointer()
	spendsMu.Lock()
	outermost := spends[id] == 0
	spendsMu.Unlock()
	if outermost {
		refuseReserved := func(v reflect.Value) {
			if inHandleBand(v.Int()) {
				panic(fmt.Sprintf("runar: %d is in the range the Script operators reserve; use a different number", v.Int()))
			}
		}
		eachInt64(c.Elem(), refuseReserved)
		for _, a := range args {
			eachInt64(reflect.ValueOf(a), refuseReserved)
		}
	}
	spendsMu.Lock()
	spends[id]++
	spendsMu.Unlock()
	return func() {
		spendsMu.Lock()
		if spends[id]--; spends[id] == 0 {
			delete(spends, id)
		}
		spendsMu.Unlock()
		if outermost {
			eachInt64(c.Elem(), func(v reflect.Value) {
				if v.CanSet() && inHandleBand(v.Int()) {
					v.SetInt(num2BinOperand(v.Int()))
				}
			})
		}
	}
}

func eachInt64(v reflect.Value, f func(reflect.Value)) {
	switch v.Kind() {
	case reflect.Int64:
		f(v)
	case reflect.Array, reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			eachInt64(v.Index(i), f)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if !v.Type().Field(i).Anonymous {
				eachInt64(v.Field(i), f)
			}
		}
	}
}

// outputValues is what an output records: state values are written as plain
// numbers. A FixedArray value is copied, so the contract's own is not changed.
func outputValues(values []any) []any {
	values = slices.Clone(values)
	for i, v := range values {
		if v == nil {
			continue
		}
		c := reflect.New(reflect.TypeOf(v)).Elem()
		c.Set(reflect.ValueOf(v))
		eachInt64(c, func(n reflect.Value) {
			if n.CanSet() {
				n.SetInt(num2BinOperand(n.Int()))
			}
		})
		values[i] = c.Interface()
	}
	return values
}

// ---------------------------------------------------------------------------
// Refusing a contract that runs on Go's operators
// ---------------------------------------------------------------------------

var rewritten sync.Map // contract file path -> struct{}

// ScriptOperators records that a contract file was built with Script's
// operators. The rewritten source calls it.
func ScriptOperators(file string) bool {
	rewritten.Store(file, struct{}{})
	if _, name, _, ok := runtime.Caller(1); ok {
		rewritten.Store(name, struct{}{}) // differs from file under -trimpath
	}
	return true
}

var checked sync.Map // caller pc -> struct{}

// requireScriptOperators panics when the contract method that called a builtin
// runs on Go's own operators.
func requireScriptOperators(skip int) {
	pc, file, _, ok := runtime.Caller(skip + 1)
	if !ok || !strings.HasSuffix(file, ".runar.go") {
		return
	}
	if _, done := checked.Load(pc); done {
		return
	}
	if err := scriptOperatorsError(file); err != nil {
		panic(err.Error())
	}
	checked.Store(pc, struct{}{})
}

func scriptOperatorsError(file string) error {
	if _, ok := rewritten.Load(file); ok {
		return nil
	}
	_, changed, err := rewriteContract(file)
	if err == nil && !changed {
		return nil
	}
	if err != nil {
		return fmt.Errorf("runar: cannot tell whether %s runs with Script's operators: %w", file, err)
	}
	return fmt.Errorf("runar: %s runs with Go's integer operators, which differ from the compiled script. "+
		"Add `func TestMain(m *testing.M) { runar.TestMain(m) }` to a _test.go file of its package", file)
}

// ScriptBytes returns the bytes v occupies on the script stack.
func ScriptBytes(v int64) []byte {
	return append([]byte{}, stackBytes(v)...)
}
