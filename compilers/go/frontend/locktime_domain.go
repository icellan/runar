package frontend

import (
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"strings"

	"github.com/icellan/runar/compilers/go/ir"
)

// D26: a block-height locktime gate must pin the locktime domain. Mirrors
// packages/runar-compiler/src/passes/locktime-domain.ts (same rule and text in
// all seven tiers); see that file for the full rule.
//
// Consensus reads an nLockTime below 500,000,000 as a block height and one at
// or above it as a Unix timestamp, so `assert(extractLocktime(p) >= H)` for a
// height H is passed at once by any timestamp-domain locktime. A GATE is a
// lower-bound compare on a locktime read; a PIN is an asserted domain bound
// on one (the asserted condition itself or a top-level `&&` conjunct of it).
// PER PATH, with D18's path walk and two bits (gate seen / pin seen): every
// path through a public method that carries a gate must also carry a pin.
// A value DERIVED from a read (arithmetic, a ternary arm, a builtin call, or
// a local with a non-direct binding) is a gate under any lower bound and is
// never a pin. The --ir path re-derives the same rule from the ANF.
//
// F-0459: a lower bound also has spellings that are no lower-bound compare
// (`!(lt < H)`, `within`, `max(lt, H) === lt`, `-lt <= -H`, `if (lt < H) {
// assert(false) }`). Each value carries a level (the ltDirect.. bits) saying
// whether a boolean's true / false outcome relies on a large locktime, and a
// second, stricter-only gate (ltGate2) is charged where that outcome is
// consumed.
//
// Not seen here (full list in locktime-domain.ts): a locktime equated with
// `continuationAmount()` and a gate on that amount, which the other six tiers accept
// from source. Go refuses it there too, because its source path also runs the
// --ir rule, which ties the amount as the parameter `_newAmount`. And the plain
// read as a size argument, `num2bin(x, lt)`, in every tier and on --ir.

// LocktimeDomainMessage is the shared D26 error text.
func LocktimeDomainMessage(method string) string {
	return fmt.Sprintf(
		"method '%s' compares extractLocktime against a lower bound without pinning the locktime domain: "+
			"consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime "+
			"passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < "+
			"500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate",
		method)
}

// The first nLockTime value consensus reads as a Unix timestamp.
var locktimeThreshold = big.NewInt(500000000)
var locktimeThresholdMinus1 = big.NewInt(499999999)

// Path-state bits: gate seen / pin seen; F-0459: gate by polarity seen / pin
// in any spelling seen / path cannot complete. ltRet tags a returned state
// while the two arms of an `if` are walked.
const (
	ltGate  = 1
	ltPin   = 2
	ltGate2 = 4
	ltPin2  = 8
	ltDead  = 16
	ltRet   = 32
)

func ltUnpinned(s pathSet) bool {
	for x := range s {
		if (x&ltGate != 0 && x&ltPin == 0) || (x&ltGate2 != 0 && x&(ltPin|ltPin2|ltDead) == 0) {
			return true
		}
	}
	return false
}

// ltCompose: every caller state followed by every callee exit state (plain OR).
func ltCompose(a, b pathSet) pathSet {
	out := pathSet{}
	for x := range a {
		for y := range b {
			out[x|y] = true
		}
	}
	return out
}

const (
	ltGateK = "gate"
	ltPinK  = "pin"
	ltNoneK = "none"
)

func ltIsCmp(op string) bool { return op == "<" || op == "<=" || op == ">" || op == ">=" }

var ltFlip = map[string]string{"<": ">", "<=": ">=", ">": "<", ">=": "<="}

// ltClassify classifies `lt <op> other` (the locktime read on the left);
// other is the literal's value, or nil when it is not a bigint literal.
func ltClassify(op string, other *big.Int) string {
	if op == ">=" || op == ">" {
		// `>= 0` is vacuous (every locktime passes it): no gate. Only literal 0:
		// a negative bound is a negation in source but may be a literal in IR.
		if op == ">=" && other != nil && other.Sign() == 0 {
			return ltNoneK
		}
		ts := other != nil && ((op == ">=" && other.Cmp(locktimeThreshold) >= 0) ||
			(op == ">" && other.Cmp(locktimeThresholdMinus1) >= 0))
		if ts {
			return ltPinK
		}
		return ltGateK
	}
	if other == nil {
		return ltNoneK
	}
	var height bool
	if op == "<" {
		height = other.Sign() > 0 && other.Cmp(locktimeThreshold) <= 0
	} else {
		height = other.Sign() >= 0 && other.Cmp(locktimeThreshold) < 0
	}
	if height {
		return ltPinK
	}
	return ltNoneK
}

// ---------------------------------------------------------------------------
// Levels (F-0459): what a value says about the locktime, as a bit set. Mirrors
// the "Levels" section of locktime-domain.ts.
// ---------------------------------------------------------------------------

const (
	ltNone = 0 // no locktime read
	// The read itself.
	ltDirect = 1
	// Derived from it: can grow / can shrink as the locktime grows.
	ltInc = 2
	ltDec = 4
	// Derived so that even an EQUALITY on it can encode an order test.
	ltOpq = 8
	// A boolean whose TRUE / FALSE outcome relies on a large locktime.
	ltBT = 16
	ltBF = 32
	// A boolean whose TRUE / FALSE outcome pins the locktime domain.
	ltPT   = 64
	ltPF   = 128
	ltAny  = ltInc | ltDec | ltOpq
	ltBool = ltBT | ltBF | ltPT | ltPF
	// A name whose bindings are not solved yet (ltSolveLevels only).
	ltBot = -1
)

// ltLit is a literal operand: a bigint, a boolean, or neither.
type ltLit struct {
	big *big.Int
	b   *bool
}

func (l ltLit) is(v bool) bool { return l.b != nil && *l.b == v }
func (l ltLit) positive() bool { return l.big != nil && l.big.Sign() > 0 }
func ltBits(c bool, bits int) int {
	if c {
		return bits
	}
	return 0
}

// ltNum: the value as a number operand (a direct read grows with itself; a boolean is opaque).
func ltNum(lv int) int {
	if lv&ltBool != 0 {
		return ltAny
	}
	return ltBits(lv&ltDirect != 0, ltInc) | lv&ltAny
}

func ltFlipDir(lv int) int {
	return lv&ltOpq | ltBits(lv&ltInc != 0, ltDec) | ltBits(lv&ltDec != 0, ltInc)
}

// ltAsBool: the value as a boolean (an opaque one may be an order test either way round).
func ltAsBool(lv int) int { return lv&ltBool | ltBits(lv&ltOpq != 0, ltBT|ltBF) }

func ltNotBits(lv int) int {
	b := ltAsBool(lv)
	return ltBits(b&ltBT != 0, ltBF) | ltBits(b&ltBF != 0, ltBT) | ltBits(b&ltPT != 0, ltPF) | ltBits(b&ltPF != 0, ltPT)
}

// ltIsDerived: a derived number (not the read itself), the operand of a failing operation.
func ltIsDerived(lv int) bool { return lv > 0 && lv != ltDirect }

// ltCarries: a number or byte string that carries the locktime (a boolean
// carries only ltBool bits).
func ltCarries(lv int) bool { return lv > 0 && lv&(ltDirect|ltAny) != 0 }

// ltEscapes: a value the analysis may not lose sight of: it carries the
// locktime, or a boolean hazard.
func ltEscapes(levels ...int) bool {
	for _, lv := range levels {
		if lv > 0 && lv&(ltDirect|ltAny|ltBT|ltBF) != 0 {
			return true
		}
	}
	return false
}

// ltJoinLevels: level of a name with several bindings (or a helper with several returns).
func ltJoinLevels(levels []int) int {
	if len(levels) == 1 {
		return levels[0]
	}
	seen, allDirect, out := false, true, 0
	for _, l := range levels {
		if l == ltBot {
			continue
		}
		seen = true
		allDirect = allDirect && l == ltDirect
		// Pins do not survive a join: two bindings may pin different domains.
		out |= ltBits(l&ltDirect != 0, ltInc) | l&(ltAny|ltBT|ltBF)
	}
	switch {
	case !seen && len(levels) > 0:
		return ltBot
	case seen && allDirect:
		return ltDirect
	}
	return out
}

type ltBind[B any] struct {
	name string
	b    B
}

// ltSolveLevels: least solution of the names' levels from their bindings, order-blind.
func ltSolveLevels[B any](binds []ltBind[B], level func(B, map[string]int) int) map[string]int {
	of := map[string][]B{}
	env := map[string]int{}
	var names []string
	for _, bd := range binds {
		if _, ok := of[bd.name]; !ok {
			names = append(names, bd.name)
			env[bd.name] = ltBot
		}
		of[bd.name] = append(of[bd.name], bd.b)
	}
	for changed := true; changed; {
		changed = false
		for _, n := range names {
			levels := make([]int, len(of[n]))
			for i, b := range of[n] {
				levels[i] = level(b, env)
			}
			if lv := ltJoinLevels(levels); lv != env[n] {
				env[n] = lv
				changed = true
			}
		}
	}
	// A name bound only to itself has no value: fail closed.
	for _, n := range names {
		if env[n] == ltBot {
			env[n] = ltAny
		}
	}
	return env
}

var ltNegate = map[string]string{"<": ">=", "<=": ">", ">": "<=", ">=": "<"}

// ltOrderBits: boolean bits of `l <op> r`; lowerIsGate counts what the first
// rule already charges at the compare.
func ltOrderBits(op string, l, r int, ll, rl ltLit, lowerIsGate bool) int {
	side := func(lv int, o string, other ltLit) int {
		lower := o == ">=" || o == ">"
		if lv == ltNone {
			return 0
		}
		if lv == ltDirect {
			t, f := ltClassify(o, other.big), ltClassify(ltNegate[o], other.big)
			return ltBits(t == ltGateK && lowerIsGate, ltBT) | ltBits(t == ltPinK, ltPT) |
				ltBits(f == ltGateK, ltBF) | ltBits(f == ltPinK, ltPF)
		}
		n := ltNum(lv)
		if lower {
			return ltBits(lowerIsGate, ltBT) | ltBits(n&ltDec != 0, ltBF)
		}
		return ltBits(n&ltDec != 0, ltBT) | ltBits(n&ltInc != 0, ltBF)
	}
	return side(l, op, rl) | side(r, ltFlip[op], ll)
}

// ltTernaryLevel: level of `c ? t : e`; a literal arm makes it a boolean value
// of c (`&&` / `||` are two such shapes).
func ltTernaryLevel(c, t, e int, tl, el ltLit) int {
	if c == ltBot || t == ltBot || e == ltBot {
		return ltBot
	}
	out := ltNum(t) | ltNum(e)
	if (t|e)&ltBool != 0 {
		out = (t | e) & ltAny
	}
	out |= (t | e) & (ltBT | ltBF)
	if tl.b == nil && el.b == nil {
		return out
	}
	b := ltAsBool(c)
	on := func(bit int) bool { return b&bit != 0 }
	tF, tT, eF, eT := tl.is(false), tl.is(true), el.is(false), el.is(true)
	out |= ltBits((!tF && !eT && on(ltBT)) || (!eF && !tT && on(ltBF)), ltBT)
	out |= ltBits((!tT && !eF && on(ltBT)) || (!eT && !tF && on(ltBF)), ltBF)
	// A pin needs the outcome to have ONE way: two ways may pin two domains.
	if (eF && !tF && (on(ltPT) || t&ltPT != 0)) || (tF && !eF && (on(ltPF) || e&ltPT != 0)) {
		out = (out | ltPT) &^ ltBT
	}
	if (eT && !tT && (on(ltPT) || t&ltPF != 0)) || (tT && !eT && (on(ltPF) || e&ltPF != 0)) {
		out = (out | ltPF) &^ ltBF
	}
	return out
}

// ltBinaryLevel: level of a binary operation from its operands' levels and literal values.
func ltBinaryLevel(op string, l, r int, ll, rl ltLit) int {
	no, yes := false, true
	switch {
	case l == ltBot || r == ltBot:
		return ltBot
	case op == "&&":
		return ltTernaryLevel(l, r, ltNone, rl, ltLit{b: &no})
	case op == "||":
		return ltTernaryLevel(l, ltNone, r, ltLit{b: &yes}, rl)
	case l == ltNone && r == ltNone:
		return ltNone
	case ltIsCmp(op):
		return ltOrderBits(op, l, r, ll, rl, false)
	case op == "===" || op == "!==":
		lit, other := rl, l
		if lit.b == nil {
			lit, other = ll, r
		}
		if lit.b != nil {
			if *lit.b == (op == "===") {
				return ltAsBool(other)
			}
			return ltNotBits(other)
		}
		return ltBits((l|r)&(ltOpq|ltBT|ltBF) != 0, ltBT|ltBF)
	}
	switch op {
	case "+":
		return ltNum(l) | ltNum(r)
	case "-":
		return ltNum(l) | ltFlipDir(ltNum(r))
	case "*":
		if rl.positive() {
			return ltNum(l)
		}
		if ll.positive() {
			return ltNum(r)
		}
		return ltAny
	case "/":
		if rl.positive() {
			return ltNum(l) | ltOpq
		}
		return ltAny
	}
	return ltBits(ltPropagate[op], ltAny)
}

func ltUnaryLevel(op string, lv int) int {
	if lv == ltBot || lv == ltNone {
		return lv
	}
	switch op {
	case "!":
		return ltNotBits(lv)
	case "-":
		return ltFlipDir(ltNum(lv))
	}
	return ltBits(ltPropagateUnary[op], ltAny)
}

// Binary / unary operators whose result derives from their operands (compares and logic do not).
var ltPropagate = map[string]bool{"+": true, "-": true, "*": true, "/": true, "%": true, "&": true, "|": true, "^": true, "<<": true, ">>": true}
var ltPropagateUnary = map[string]bool{"-": true, "~": true}

// ltHashBuiltins: hashes and signature checks: an equality on the result is an
// equality on the argument, whatever it encodes.
var ltHashBuiltins = map[string]bool{
	"sha256": true, "ripemd160": true, "hash160": true, "hash256": true, "sha256Compress": true,
	"sha256Finalize": true, "blake3Compress": true, "blake3Hash": true, "checkSig": true, "checkMultiSig": true,
}

// ltReturnsBoolean: builtins whose result is a boolean.
func ltReturnsBoolean(name string) bool {
	switch name {
	case "within", "bool", "checkSig", "checkMultiSig", "checkPreimage":
		return true
	}
	return strings.HasPrefix(name, "verify") || strings.HasSuffix(name, "OnCurve")
}

// ltEncodeBuiltins: exact for the read itself. An encoding of a DERIVED number
// is opaque: `bin2num(cat(num2bin(x, 4n), toByteString('00'))) === x` is `x >= 0`.
var ltEncodeBuiltins = map[string]bool{
	"num2bin": true, "bin2num": true, "int2str": true, "pack": true, "unpack": true, "cat": true,
	"reverseBytes": true, "toByteString": true,
}

// ltBuiltinLevel: level of a builtin call.
func ltBuiltinLevel(name string, args []int, lits []ltLit) int {
	tainted, opaque, derived, nums := false, false, false, ltOpq
	for _, a := range args {
		if a == ltBot {
			return ltBot
		}
		tainted = tainted || a != ltNone
		opaque = opaque || a&(ltOpq|ltBool) != 0
		derived = derived || ltIsDerived(a)
		nums |= ltNum(a)
	}
	switch {
	case !tainted:
		return ltNone
	case name == "within" && len(args) == 3:
		// within(x, lo, hi) is x >= lo && x < hi.
		bits := ltOrderBits(">=", args[0], args[1], lits[0], lits[1], true) |
			ltOrderBits("<", args[0], args[2], lits[0], lits[2], true)
		return ltInc | ltDec | bits&(ltBF|ltPT) | ltBits(bits&ltPT == 0, bits&ltBT)
	case name == "bool":
		return ltInc | ltDec | ltBits(opaque, ltBT|ltBF)
	case name == "min" || name == "max":
		return nums
	case ltHashBuiltins[name] || strings.HasPrefix(name, "verify"):
		return ltInc | ltDec | ltBits(opaque, ltOpq)
	case ltEncodeBuiltins[name]:
		return ltInc | ltDec | ltBits(derived, ltOpq)
	}
	return ltAny
}

// ltSafeBuiltins cannot fail the script, whatever their arguments (audited;
// every other one may).
var ltSafeBuiltins = map[string]bool{
	"sha256": true, "ripemd160": true, "hash160": true, "hash256": true, "len": true, "cat": true, "pack": true,
	"unpack": true, "bin2num": true, "toByteString": true, "abs": true, "min": true, "max": true, "within": true,
	"sign": true, "bool": true,
}

func ltNeverFails(name string) bool {
	return ltSafeBuiltins[name]
}

// ltFailsZero: builtins that fail only when this argument is zero.
var ltFailsZero = map[string]int{"safediv": 1, "safemod": 1, "divmod": 1, "mulDiv": 2, "ecModReduce": 1}

// ltCallConsumes: does this builtin call consume a boolean hazard, or may it
// fail for a small locktime?
func ltCallConsumes(name string, args []int) bool {
	derived := false
	for _, a := range args {
		if a&(ltBT|ltBF) != 0 {
			return true
		}
		derived = derived || ltIsDerived(a)
	}
	if i, ok := ltFailsZero[name]; ok {
		return i < len(args) && args[i]&ltOpq != 0
	}
	return derived && !ltNeverFails(name)
}

// ltOpFails: does this operator fail for a small locktime? A zero divisor; or an
// operator on the BYTES of a value: OP_AND / OP_OR / OP_XOR abort when their
// operands differ in length, and the length of a number is its magnitude.
// OP_LSHIFT / OP_RSHIFT / OP_INVERT abort by themselves only on a negative
// count, but all of them can leave a number that is not minimally encoded, which
// aborts the next numeric opcode where minimal encoding is enforced.
//
// One that computes with a boolean hazard (only --ir can: `b & 0`, `1 / !b`) is
// read as one that does.
func ltOpFails(op string, l, r int) bool {
	switch op {
	case "===", "!==", "&&", "||", "!":
		return false
	}
	if (l > 0 && l&(ltBT|ltBF) != 0) || (r > 0 && r&(ltBT|ltBF) != 0) {
		return true
	}
	switch op {
	case "/", "%":
		return r&ltOpq != 0
	case "&", "|", "^", "~":
		return ltCarries(l) || ltCarries(r)
	case "<<", ">>":
		return ltCarries(l) || ltIsDerived(r)
	}
	return false
}

// ltIsByteOp: an operator on the bytes of a value (see ltOpFails).
func ltIsByteOp(op string) bool {
	switch op {
	case "&", "|", "^", "~", "<<", ">>":
		return true
	}
	return false
}

// ltOpMayFail: may this operator fail at all, given its right operand's literal?
// A byte operator anywhere in the contract can leave a number that is not
// minimally encoded, in a local, a property, a helper's parameter or return
// value, and the next numeric opcode aborts on it. Where it flows is not
// followed: in such a contract every operator and builtin counts as able to fail.
func ltOpMayFail(op string, rl ltLit, byteOps bool) bool {
	if byteOps {
		return true
	}
	switch op {
	case "/", "%":
		return !rl.positive()
	}
	return ltIsByteOp(op)
}

// ltOutputs: output intrinsics: what they are given leaves the analysis.
var ltOutputs = map[string]bool{"addOutput": true, "addRawOutput": true, "addDataOutput": true}

// ltAssertStates: states after `assert(v)`.
func ltAssertStates(s pathSet, lv int, lit ltLit) pathSet {
	if lit.is(false) {
		return s.orAll(ltDead)
	}
	b := ltAsBool(lv)
	return s.orAll(ltBits(b&ltBT != 0, ltGate2) | ltBits(b&ltPT != 0, ltPin2))
}

// ltArm is what the walk needs to know about one arm of an `if` / ternary /
// `&&` / `||`: the literal it is, whether it may fail the script or has an
// effect, and whether it has an effect (or calls a private helper, which may).
type ltArm struct {
	lit            ltLit
	active, effect bool
}

// ltBranchStates: states through `if (c) then else alt`. An arm is charged when
// the condition enters it on a large locktime, unless the whole is a boolean
// VALUE of the condition (one arm a literal), which carries the outcome itself.
// Such an arm is charged all the same when it has an effect, or when the OTHER
// arm may fail the script: completing through this one then says something the
// value does not. Not when it is the literal `false` of a value an assert
// requires (must): that path fails too. An arm that cannot complete asserts the
// other outcome. Mirrors branchStates in locktime-domain.ts.
func ltBranchStates(s pathSet, cond int, must bool, a0, a1 ltArm, then, alt func(pathSet) pathSet) pathSet {
	c := ltAsBool(cond)
	value := a0.lit.b != nil || a1.lit.b != nil
	charged := func(arm, other ltArm) bool {
		return !value || arm.effect || (other.active && !(must && arm.lit.is(false)))
	}
	dead := func(x pathSet) bool {
		for y := range x {
			if y&ltDead == 0 {
				return false
			}
		}
		return true
	}
	t := then(s.orAll(ltBits(c&ltBT != 0 && charged(a0, a1), ltGate2)))
	e := alt(s.orAll(ltBits(c&ltBF != 0 && charged(a1, a0), ltGate2)))
	if dead(t) && c&ltPF != 0 {
		e = e.orAll(ltPin2)
	} else if dead(e) && c&ltPT != 0 {
		t = t.orAll(ltPin2)
	}
	return t.union(e)
}

// ltClassifyCompare classifies a compare given its operands' taint levels:
// a direct read classifies against the other side's literal; a derived value
// is a gate under any lower bound and never a pin. A gate on either side wins.
func ltClassifyCompare[T any](op string, left, right T, level func(T) int, literal func(T) *big.Int) string {
	if !ltIsCmp(op) {
		return ltNoneK
	}
	side := func(lv int, o string, other T) string {
		switch lv {
		case ltDirect:
			return ltClassify(o, literal(other))
		case ltNone:
		default:
			if o == ">=" || o == ">" {
				return ltGateK
			}
		}
		return ltNoneK
	}
	a := side(level(left), op, right)
	b := side(level(right), ltFlip[op], left)
	if a == ltGateK || b == ltGateK {
		return ltGateK
	}
	if a == ltPinK || b == ltPinK {
		return ltPinK
	}
	return ltNoneK
}

func ltHelperKey(name string, params []string, levels map[string]int) string {
	parts := make([]string, len(params))
	for i, p := range params {
		parts[i] = strconv.Itoa(levels[p])
	}
	return name + "|" + strings.Join(parts, ",")
}

// ---------------------------------------------------------------------------
// Source path
// ---------------------------------------------------------------------------

func ltIsCallTo(e Expression, name string) bool {
	c, ok := e.(CallExpr)
	if !ok {
		return false
	}
	id, ok := c.Callee.(Identifier)
	return ok && id.Name == name
}

// ltIsRead: a D26 locktime read. currentBlockHeight() is not one: it asserts
// its own value < 500000000 at the call (anf_lower.go), so it is a height by
// construction. Mirrors locktime-domain.ts.
func ltIsRead(e Expression) bool {
	return ltIsCallTo(e, "extractLocktime")
}

// ContractReadsLocktime is the D26 prefilter: some method body calls
// extractLocktime anywhere. Mirrors contractReadsLocktime.
func ContractReadsLocktime(contract *ContractNode) bool {
	var seen func(v reflect.Value) bool
	seen = func(v reflect.Value) bool {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return false
			}
			if e, ok := v.Interface().(Expression); ok && ltIsRead(e) {
				return true
			}
			return seen(v.Elem())
		case reflect.Slice, reflect.Array:
			for i := 0; i < v.Len(); i++ {
				if seen(v.Index(i)) {
					return true
				}
			}
		case reflect.Struct:
			if e, ok := v.Interface().(Expression); ok && ltIsRead(e) {
				return true
			}
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() && seen(v.Field(i)) {
					return true
				}
			}
		}
		return false
	}
	for _, m := range contract.Methods {
		if seen(reflect.ValueOf(m.Body)) {
			return true
		}
	}
	return false
}

// CurrentBlockHeightTimestampMessage is the shared error text for a
// currentBlockHeight() compare against a timestamp-domain bound.
func CurrentBlockHeightTimestampMessage(method string) string {
	return fmt.Sprintf(
		"method '%s' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts "+
			"its value is below 500000000 (a block height), so this compare can never pass and an output gated on it "+
			"could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate",
		method)
}

// ComparesCurrentBlockHeightToTimestamp: true iff method contains, anywhere, a
// lower-bound compare of a direct currentBlockHeight() call (or a local every
// binding of which is one) against a
// timestamp-domain bigint literal (`>= N`, N >= 500000000; `> N`,
// N >= 499999999; or reversed). currentBlockHeight() asserts its value is
// below 500000000, so such a compare can never pass. Mirrors
// comparesCurrentBlockHeightToTimestamp in locktime-domain.ts.
func ComparesCurrentBlockHeightToTimestamp(method MethodNode) bool {
	lit := func(x Expression) *big.Int {
		if l, ok := x.(BigIntLiteral); ok && l.Value != nil {
			return l.Value
		}
		return nil
	}
	// Locals bound only to currentBlockHeight() (every declaration/assignment).
	cbhOnly := map[string]bool{}
	bind := func(name string, v Expression) {
		prev, seen := cbhOnly[name]
		cbhOnly[name] = (!seen || prev) && ltIsCallTo(v, "currentBlockHeight")
	}
	var collect func(stmts []Statement)
	collect = func(stmts []Statement) {
		for _, st := range stmts {
			switch s := st.(type) {
			case VariableDeclStmt:
				bind(s.Name, s.Init)
			case AssignmentStmt:
				if id, ok := s.Target.(Identifier); ok {
					bind(id.Name, s.Value)
				}
			case IfStmt:
				collect(s.Then)
				if s.Else != nil {
					collect(s.Else)
				}
			case ForStmt:
				collect([]Statement{s.Init})
				collect(s.Body)
			}
		}
	}
	collect(method.Body)
	isCbh := func(e Expression) bool {
		if ltIsCallTo(e, "currentBlockHeight") {
			return true
		}
		id, ok := e.(Identifier)
		return ok && cbhOnly[id.Name]
	}
	hit := func(e Expression) bool {
		b, ok := e.(BinaryExpr)
		if !ok || !ltIsCmp(b.Op) {
			return false
		}
		if isCbh(b.Left) && (b.Op == ">=" || b.Op == ">") && ltClassify(b.Op, lit(b.Right)) == ltPinK {
			return true
		}
		f := ltFlip[b.Op]
		return isCbh(b.Right) && (f == ">=" || f == ">") && ltClassify(f, lit(b.Left)) == ltPinK
	}
	var seen func(v reflect.Value) bool
	seen = func(v reflect.Value) bool {
		switch v.Kind() {
		case reflect.Interface, reflect.Pointer:
			if v.IsNil() {
				return false
			}
			if e, ok := v.Interface().(Expression); ok && hit(e) {
				return true
			}
			return seen(v.Elem())
		case reflect.Slice, reflect.Array:
			for i := 0; i < v.Len(); i++ {
				if seen(v.Index(i)) {
					return true
				}
			}
		case reflect.Struct:
			if e, ok := v.Interface().(Expression); ok && hit(e) {
				return true
			}
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() && seen(v.Field(i)) {
					return true
				}
			}
		}
		return false
	}
	return seen(reflect.ValueOf(method.Body))
}

// HasUnpinnedLocktimeGate is the D26 source rule: true iff some path through
// public method carries an unpinned gate.
func HasUnpinnedLocktimeGate(contract *ContractNode, method MethodNode) bool {
	sg := newSourceGates(contract)
	for {
		sg.analyses = map[string]*sourceAnalysis{}
		sg.helperExits = map[string]pathSet{}
		sg.returnsReached = map[string]bool{}
		before := len(sg.tiedProps)
		ex := sg.exits(method, map[string]int{}, "public "+method.Name)
		if len(sg.tiedProps) == before {
			return ltUnpinned(ex)
		}
	}
}

// sourceAnalysis is one method walked with given parameter levels.
type sourceAnalysis struct {
	body []Statement
	// Levels of its locals and parameters.
	locals map[string]int
	// F-0459: parameters (by position) an equality in it ties to a
	// locktime-derived value.
	tied map[int]bool
}

type sourceGates struct {
	privates map[string]MethodNode
	// Helper exits, by helper name and the taint level of each argument.
	helperExits map[string]pathSet
	inProgress  map[string]bool
	// Taint level of the locals and parameters of the method being walked.
	locals map[string]int
	// Analyses, by helper key (name + argument levels); nil while in progress.
	analyses map[string]*sourceAnalysis
	// F-0459: properties an equality ties to a locktime-derived value, in the
	// public method being checked or a helper it calls. Grows while that method
	// is walked; the walk repeats until it does not.
	tiedProps      map[string]bool
	returnsReached map[string]bool
	// F-0178 round 2: the contract's property names (see ltScopedBody).
	props map[string]bool
	// F-0459: does the contract use a byte operator (see ltOpMayFail)?
	byteOps bool
}

func newSourceGates(contract *ContractNode) *sourceGates {
	sg := &sourceGates{
		privates:   map[string]MethodNode{},
		inProgress: map[string]bool{},
		locals:     map[string]int{},
		tiedProps:  map[string]bool{},
	}
	for _, m := range contract.Methods {
		if m.Visibility == "private" {
			sg.privates[m.Name] = m
		}
		walkExpressionsInBody(m.Body, func(e Expression) {
			switch x := e.(type) {
			case BinaryExpr:
				sg.byteOps = sg.byteOps || ltIsByteOp(x.Op)
			case UnaryExpr:
				sg.byteOps = sg.byteOps || ltIsByteOp(x.Op)
			}
		})
	}
	sg.props = map[string]bool{}
	for _, p := range contract.Properties {
		sg.props[p.Name] = true
	}
	return sg
}

func (sg *sourceGates) exits(method MethodNode, params map[string]int, key string) pathSet {
	a := sg.analyse(method, params, key)
	if a == nil {
		return pathSetOf(0)
	}
	saved := sg.locals
	sg.locals = a.locals
	live, returned := sg.stmts(a.body, pathSetOf(0))
	sg.locals = saved
	return live.union(returned)
}

func (sg *sourceGates) level(e Expression) int { return sg.levelIn(e, sg.locals) }

func (sg *sourceGates) levelIn(e Expression, names map[string]int) int {
	return ltExprLevel(e, names, sg.helperReturn, sg.tiedProps)
}

func (sg *sourceGates) levelsIn(es []Expression, names map[string]int) []int {
	out := make([]int, len(es))
	for i, e := range es {
		out[i] = sg.levelIn(e, names)
	}
	return out
}

func ltHelperParams(m MethodNode, argLevels []int) (map[string]int, string) {
	params := map[string]int{}
	names := make([]string, len(m.Params))
	for i, p := range m.Params {
		names[i] = p.Name
		if i < len(argLevels) && argLevels[i] != ltNone {
			params[p.Name] = argLevels[i]
		}
	}
	return params, ltHelperKey(m.Name, names, params)
}

// ltNameBinds: the expressions each parameter (none) and local is bound to.
func ltNameBinds(m MethodNode, binds []ltBind[ltSourceBind]) map[string][]Expression {
	names := map[string][]Expression{}
	for _, p := range m.Params {
		names[p.Name] = []Expression{}
	}
	for _, b := range binds {
		names[b.name] = append(names[b.name], b.b.expr)
	}
	return names
}

// analyse returns the analysis of m; nil inside a call cycle (the validator
// refuses those). Mirrors SourceGates.analyse in locktime-domain.ts.
func (sg *sourceGates) analyse(m MethodNode, params map[string]int, key string) *sourceAnalysis {
	if a, ok := sg.analyses[key]; ok {
		return a
	}
	sg.analyses[key] = nil
	body := ltScopedBody(m, sg.props)
	binds := ltLocalBindings(body)
	names := ltNameBinds(m, binds)
	for n, lv := range ltSeedParams(m, params) {
		binds = append(binds, ltBind[ltSourceBind]{n, ltSourceBind{level: lv}})
	}
	for {
		locals := ltSolveLevels(binds, func(b ltSourceBind, env map[string]int) int {
			if b.expr == nil {
				return b.level
			}
			return sg.levelIn(b.expr, env)
		})
		before, grew := len(sg.tiedProps), false
		reached := sg.reach(names, sg.equated(body, locals))
		for _, p := range m.Params {
			if reached[p.Name] && locals[p.Name] == ltNone {
				binds = append(binds, ltBind[ltSourceBind]{p.Name, ltSourceBind{level: ltInc | ltDec}})
				grew = true
			}
		}
		if grew || len(sg.tiedProps) != before {
			continue
		}
		a := &sourceAnalysis{body: body, locals: locals, tied: map[int]bool{}}
		for i, p := range m.Params {
			if reached[p.Name] {
				a.tied[i] = true
			}
		}
		sg.analyses[key] = a
		return a
	}
}

// equated (F-0459): what the body equates with a locktime-derived value: both
// sides of an `===` / `!==`, the argument of bool() (a compare with zero), what
// it passes to a helper that does so, and what it stores in a property so tied.
func (sg *sourceGates) equated(body []Statement, locals map[string]int) []Expression {
	var out []Expression
	walkExpressionsInBody(body, func(e Expression) {
		switch x := e.(type) {
		case BinaryExpr:
			if (x.Op == "===" || x.Op == "!==") && ltSourceLit(x.Left).b == nil && ltSourceLit(x.Right).b == nil &&
				(ltCarries(sg.levelIn(x.Left, locals)) || ltCarries(sg.levelIn(x.Right, locals))) {
				out = append(out, x.Left, x.Right)
			}
		case CallExpr:
			if helper, ok := sg.privates[ltHelperCallName(x)]; ok {
				params, key := ltHelperParams(helper, sg.levelsIn(x.Args, locals))
				if a := sg.analyse(helper, params, key); a != nil {
					for i, arg := range x.Args {
						if a.tied[i] {
							out = append(out, arg)
						}
					}
				}
			} else if ltIsCallTo(x, "bool") && len(x.Args) > 0 && ltCarries(sg.levelIn(x.Args[0], locals)) {
				out = append(out, x.Args[0])
			}
		}
	})
	var stores func(stmts []Statement)
	stores = func(stmts []Statement) {
		for _, st := range stmts {
			switch s := st.(type) {
			case AssignmentStmt:
				if p, ok := s.Target.(PropertyAccessExpr); ok && sg.tiedProps[p.Property] {
					out = append(out, s.Value)
				}
			case IfStmt:
				stores(s.Then)
				stores(s.Else)
			case ForStmt:
				stores(s.Body)
				if s.Update != nil {
					stores([]Statement{s.Update})
				}
			}
		}
	}
	stores(body)
	return out
}

// reach: every name the expressions are computed from, through locals; adds
// the properties to tiedProps.
func (sg *sourceGates) reach(names map[string][]Expression, roots []Expression) map[string]bool {
	seen := map[string]bool{}
	work := append([]Expression{}, roots...)
	for len(work) > 0 {
		e := work[len(work)-1]
		work = work[:len(work)-1]
		switch x := e.(type) {
		case Identifier:
			if seen[x.Name] {
				continue
			}
			seen[x.Name] = true
			if binds, ok := names[x.Name]; ok {
				work = append(work, binds...)
			} else if sg.props[x.Name] {
				sg.tiedProps[x.Name] = true
			}
		case PropertyAccessExpr:
			sg.tiedProps[x.Property] = true
		case CallExpr:
			// The read itself is no name.
			if ltIsRead(x) {
				continue
			}
			if helper, ok := sg.privates[ltHelperCallName(x)]; ok {
				sg.reachReturn(helper)
			}
			work = append(work, x.Args...)
		case BinaryExpr:
			work = append(work, x.Left, x.Right)
		case UnaryExpr:
			work = append(work, x.Operand)
		case TernaryExpr:
			work = append(work, x.Condition, x.Consequent, x.Alternate)
		case MemberExpr:
			work = append(work, x.Object)
		case IndexAccessExpr:
			work = append(work, x.Object, x.Index)
		case IncrementExpr:
			work = append(work, x.Operand)
		case DecrementExpr:
			work = append(work, x.Operand)
		case ArrayLiteralExpr:
			work = append(work, x.Elements...)
		}
	}
	return seen
}

// reachReturn ties the properties a helper's return value is computed from.
func (sg *sourceGates) reachReturn(m MethodNode) {
	if sg.returnsReached[m.Name] {
		return
	}
	sg.returnsReached[m.Name] = true
	body := ltScopedBody(m, sg.props)
	sg.reach(ltNameBinds(m, ltLocalBindings(body)), ltReturnExpressions(body))
}

// helperReturn: level of a private helper's return value, its `return`
// expressions joined (the rule a local with several bindings follows). A call
// cycle contributes NONE. ok is false when name is no private helper. Mirrors
// SourceGates.helperReturn in locktime-domain.ts.
func (sg *sourceGates) helperReturn(name string, argLevels []int) (int, bool) {
	m, ok := sg.privates[name]
	if !ok {
		return ltNone, false
	}
	params, key := ltHelperParams(m, argLevels)
	a := sg.analyse(m, params, key)
	if a == nil {
		return ltNone, true
	}
	return ltJoinLevels(sg.levelsIn(ltReturnExpressions(a.body), a.locals)), true
}

// ltReturnExpressions: every `return` expression of a method body (if arms and
// loop bodies included).
func ltReturnExpressions(body []Statement) []Expression {
	var out []Expression
	work := [][]Statement{body}
	for len(work) > 0 {
		stmts := work[len(work)-1]
		work = work[:len(work)-1]
		for _, st := range stmts {
			switch s := st.(type) {
			case ReturnStmt:
				if s.Value != nil {
					out = append(out, s.Value)
				}
			case IfStmt:
				work = append(work, s.Then)
				if s.Else != nil {
					work = append(work, s.Else)
				}
			case ForStmt:
				work = append(work, s.Body)
			}
		}
	}
	return out
}

func (sg *sourceGates) compare(e Expression) string {
	b, ok := e.(BinaryExpr)
	if !ok {
		return ltNoneK
	}
	return ltClassifyCompare(b.Op, b.Left, b.Right, sg.level, func(x Expression) *big.Int {
		if l, ok := x.(BigIntLiteral); ok && l.Value != nil {
			return l.Value
		}
		return nil
	})
}

func (sg *sourceGates) assertedPin(e Expression) bool {
	if sg.compare(e) == ltPinK {
		return true
	}
	if b, ok := e.(BinaryExpr); ok && b.Op == "&&" {
		return sg.assertedPin(b.Left) || sg.assertedPin(b.Right)
	}
	return false
}

func (sg *sourceGates) stmts(stmts []Statement, states pathSet) (pathSet, pathSet) {
	live := states
	returned := pathSet{}
	for _, st := range stmts {
		if len(live) == 0 {
			break
		}
		l, r := sg.stmt(st, live)
		returned = returned.union(r)
		live = l
	}
	return live, returned
}

func (sg *sourceGates) stmt(st Statement, states pathSet) (pathSet, pathSet) {
	none := pathSet{}
	switch s := st.(type) {
	case AssignmentStmt:
		out := sg.expr(s.Value, sg.expr(s.Target, states, false), false)
		// F-0459: a value stored in a property leaves the analysis.
		if _, local := s.Target.(Identifier); !local && ltEscapes(sg.level(s.Value)) {
			out = out.orAll(ltGate2)
		}
		return out, none
	case ExpressionStmt:
		return sg.expr(s.Expr, states, false), none
	case VariableDeclStmt:
		return sg.expr(s.Init, states, false), none
	case ReturnStmt:
		if s.Value != nil {
			return none, sg.expr(s.Value, states, false)
		}
		return none, states
	case IfStmt:
		c := sg.expr(s.Condition, states, false)
		branch := ltArm{active: true, effect: true}
		arm := func(body []Statement) func(pathSet) pathSet {
			return func(in pathSet) pathSet {
				l, r := sg.stmts(body, in)
				return l.union(r.orAll(ltRet))
			}
		}
		live, returned := pathSet{}, pathSet{}
		for x := range ltBranchStates(c, sg.level(s.Condition), false, branch, branch, arm(s.Then), arm(s.Else)) {
			if x&ltRet != 0 {
				returned[x&^ltRet] = true
			} else {
				live[x] = true
			}
		}
		return live, returned
	case ForStmt:
		il, ir := sg.stmt(s.Init, states)
		c := sg.expr(s.Condition, il, false)
		if ltAsBool(sg.level(s.Condition))&(ltBT|ltBF) != 0 {
			c = c.orAll(ltGate2)
		}
		bl, br := sg.stmts(s.Body, c)
		ul, ur := bl, pathSet{}
		if s.Update != nil {
			ul, ur = sg.stmt(s.Update, bl)
		}
		return c.union(ul), ir.union(br).union(ur)
	}
	return states, none
}

// expr: must says an assert requires e to be true (F-0459).
func (sg *sourceGates) expr(e Expression, states pathSet, must bool) pathSet {
	switch x := e.(type) {
	case CallExpr:
		s := states
		if _, isID := x.Callee.(Identifier); !isID {
			s = sg.expr(x.Callee, s, false)
		}
		isAssert := ltIsCallTo(x, "assert")
		for _, a := range x.Args {
			s = sg.expr(a, s, isAssert)
		}
		if (isAssert || ltIsCallTo(x, "exit")) && len(x.Args) > 0 {
			s = ltAssertStates(s, sg.level(x.Args[0]), ltSourceLit(x.Args[0]))
			if isAssert && sg.assertedPin(x.Args[0]) {
				return s.orAll(ltPin)
			}
			return s
		}
		// A bare `h(...)` resolves to the private method first, as the ANF
		// lowerer resolves it (F-0175): it is how the Solidity, Move, Java,
		// Go, Rust, Python and Zig surfaces spell a helper call.
		name := ltHelperCallName(x)
		levels := sg.levelsIn(x.Args, sg.locals)
		// F-0459: a value committed in an output leaves the analysis.
		if _, isID := x.Callee.(Identifier); !isID && ltOutputs[name] {
			return s.orAll(ltBits(ltEscapes(levels...), ltGate2))
		}
		if helper, ok := sg.privates[name]; ok && name != "" {
			return ltCompose(s, sg.helper(helper, levels))
		}
		builtin := ""
		if id, ok := x.Callee.(Identifier); ok {
			builtin = id.Name
		}
		if ltCallConsumes(builtin, levels) {
			return s.orAll(ltGate2)
		}
		return s
	case BinaryExpr:
		// The right operand of && / || runs on some paths only: union the
		// paths that skip it with the paths through it, as the ternary case
		// does (F-0175 review B2). Otherwise a pin helper there pinned every path.
		// F-0459: `a && b` is `a ? b : false`, `a || b` is `a ? true : b`.
		if x.Op == "&&" || x.Op == "||" {
			and := x.Op == "&&"
			l := sg.expr(x.Left, states, must && and)
			skipped := !and
			skip, arm := ltArm{lit: ltLit{b: &skipped}}, sg.arm(x.Right)
			right := func(s pathSet) pathSet { return sg.expr(x.Right, s, must) }
			same := func(s pathSet) pathSet { return s }
			if and {
				return ltBranchStates(l, sg.level(x.Left), must, arm, skip, right, same)
			}
			return ltBranchStates(l, sg.level(x.Left), must, skip, arm, same, right)
		}
		s := sg.expr(x.Right, sg.expr(x.Left, states, false), false)
		if ltOpFails(x.Op, sg.level(x.Left), sg.level(x.Right)) {
			return s.orAll(ltGate2)
		}
		if sg.compare(x) == ltGateK {
			return s.orAll(ltGate)
		}
		return s
	case UnaryExpr:
		return sg.expr(x.Operand, states, false).orAll(ltBits(ltOpFails(x.Op, sg.level(x.Operand), ltNone), ltGate2))
	case TernaryExpr:
		c := sg.expr(x.Condition, states, must && ltSourceLit(x.Alternate).is(false))
		return ltBranchStates(c, sg.level(x.Condition), must, sg.arm(x.Consequent), sg.arm(x.Alternate),
			func(s pathSet) pathSet { return sg.expr(x.Consequent, s, must) },
			func(s pathSet) pathSet { return sg.expr(x.Alternate, s, must) })
	case IndexAccessExpr:
		s := sg.expr(x.Index, sg.expr(x.Object, states, false), false)
		if ltIsDerived(sg.level(x.Index)) {
			return s.orAll(ltGate2)
		}
		return s
	case MemberExpr:
		return sg.expr(x.Object, states, false)
	case IncrementExpr:
		return sg.step(x.Operand, states)
	case DecrementExpr:
		return sg.step(x.Operand, states)
	case ArrayLiteralExpr:
		s := states
		for _, el := range x.Elements {
			s = sg.expr(el, s, false)
		}
		return s
	}
	return states
}

// step: states after `operand++` / `--`, a store when operand is a property.
func (sg *sourceGates) step(operand Expression, states pathSet) pathSet {
	s := sg.expr(operand, states, false)
	_, local := operand.(Identifier)
	return s.orAll(ltBits(!local && ltEscapes(sg.level(operand)), ltGate2))
}

// arm (F-0459): what e is as one arm of a boolean value (see ltBranchStates).
func (sg *sourceGates) arm(e Expression) ltArm {
	arm := ltArm{lit: ltSourceLit(e)}
	walkExpressionsInBody([]Statement{ExpressionStmt{Expr: e}}, func(x Expression) {
		switch x := x.(type) {
		case CallExpr:
			if _, ok := sg.privates[ltHelperCallName(x)]; ok {
				arm.active, arm.effect = true, true
			} else if id, ok := x.Callee.(Identifier); !ok || sg.byteOps || !ltNeverFails(id.Name) {
				arm.active = true
			}
		case BinaryExpr:
			arm.active = arm.active || ltOpMayFail(x.Op, ltSourceLit(x.Right), sg.byteOps && x.Op != "&&" && x.Op != "||")
		case UnaryExpr:
			arm.active = arm.active || ltOpMayFail(x.Op, ltLit{}, sg.byteOps)
		case IndexAccessExpr:
			arm.active = arm.active || ltSourceLit(x.Index).big == nil
		case IncrementExpr, DecrementExpr:
			arm.active, arm.effect = true, true
		}
	})
	return arm
}

func (sg *sourceGates) helper(m MethodNode, argLevels []int) pathSet {
	params, key := ltHelperParams(m, argLevels)
	if cached, ok := sg.helperExits[key]; ok {
		return cached
	}
	// Recursion is refused by the validator; a cycle contributes nothing.
	if sg.inProgress[m.Name] {
		return pathSetOf(0)
	}
	sg.inProgress[m.Name] = true
	ex := sg.exits(m, params, key)
	delete(sg.inProgress, m.Name)
	sg.helperExits[key] = ex
	return ex
}

// ltHelperReturnLevel: the taint level of a private helper's return value,
// given its argument levels; ok false when name is no private helper.
type ltHelperReturnLevel func(name string, argLevels []int) (int, bool)

func ltSourceLit(e Expression) ltLit {
	switch x := e.(type) {
	case BigIntLiteral:
		return ltLit{big: x.Value}
	case BoolLiteral:
		return ltLit{b: &x.Value}
	}
	return ltLit{}
}

// ltExprLevel: level of a source expression, given the levels of the names in
// scope. Each operand is read once (#326).
func ltExprLevel(e Expression, names map[string]int, hr ltHelperReturnLevel, tiedProps map[string]bool) int {
	if ltIsRead(e) {
		return ltDirect
	}
	of := func(x Expression) int { return ltExprLevel(x, names, hr, tiedProps) }
	levelsOf := func(xs []Expression) ([]int, []ltLit) {
		levels, lits := make([]int, len(xs)), make([]ltLit, len(xs))
		for i, x := range xs {
			levels[i], lits[i] = of(x), ltSourceLit(x)
		}
		return levels, lits
	}
	switch x := e.(type) {
	case Identifier:
		if lv, ok := names[x.Name]; ok {
			return lv
		}
		return ltBits(tiedProps[x.Name], ltInc|ltDec)
	case PropertyAccessExpr:
		return ltBits(tiedProps[x.Property], ltInc|ltDec)
	case BinaryExpr:
		return ltBinaryLevel(x.Op, of(x.Left), of(x.Right), ltSourceLit(x.Left), ltSourceLit(x.Right))
	case UnaryExpr:
		return ltUnaryLevel(x.Op, of(x.Operand))
	// F-0177: a `++`/`--` value carries its operand's taint, as `t + 1n` does.
	case IncrementExpr:
		return ltBinaryLevel("+", of(x.Operand), ltNone, ltLit{}, ltLit{})
	case DecrementExpr:
		return ltBinaryLevel("+", of(x.Operand), ltNone, ltLit{}, ltLit{})
	case TernaryExpr:
		return ltTernaryLevel(of(x.Condition), of(x.Consequent), of(x.Alternate), ltSourceLit(x.Consequent), ltSourceLit(x.Alternate))
	case IndexAccessExpr:
		return ltBuiltinLevel("", []int{of(x.Object), of(x.Index)}, nil)
	case ArrayLiteralExpr:
		levels, _ := levelsOf(x.Elements)
		return ltBuiltinLevel("", levels, nil)
	case CallExpr:
		// A private helper's return carries the locktime taint into the
		// caller (inlined, `this.height()` IS its returned expression). A
		// bare `h(...)` naming a private method is that helper too (F-0175),
		// as the ANF lowerer resolves it.
		levels, lits := levelsOf(x.Args)
		for _, lv := range levels {
			if lv == ltBot {
				return ltBot
			}
		}
		if name := ltHelperCallName(x); name != "" {
			if lv, ok := hr(name, levels); ok {
				return lv
			}
		}
		// A builtin (identifier callee) derives from its arguments.
		if id, ok := x.Callee.(Identifier); ok {
			return ltBuiltinLevel(id.Name, levels, lits)
		}
	}
	return ltNone
}

// ltLowererFirst: bare callees anf_lower.go's lowerCallExpr takes as an
// intrinsic BEFORE it looks the name up among the private methods: a private
// helper of that name called bare is never emitted, the intrinsic is (F-0175).
// Kept equal to the lowerer by
// conformance/negatives/f0175-bare-helper-locktime-domain-parity.test.ts.
var ltLowererFirst = map[string]bool{
	// F-0175 lowerer-first: begin
	"toByteString":            true, // only with one byte-string literal argument
	"super":                   true,
	"assert":                  true,
	"checkPreimage":           true, // only with at least one argument
	"extractPrevOutputScript": true,
	"requireOutputP2PKH":      true,
	"continuationAmount":      true,
	"currentBlockHeight":      true,
	"asm":                     true,
	// F-0175 lowerer-first: end
}

// ltLowersAsIntrinsic: the lowerer emits the intrinsic for this bare call,
// not a private helper.
func ltLowersAsIntrinsic(name string, args []Expression) bool {
	if !ltLowererFirst[name] {
		return false
	}
	switch name {
	case "toByteString":
		if len(args) != 1 {
			return false
		}
		_, lit := args[0].(ByteStringLiteral)
		return lit
	case "checkPreimage":
		return len(args) >= 1
	}
	return true
}

// ltHelperCallName: the private helper a call names, as the ANF lowerer
// resolves it: `this.h` / member `h`, or a bare `h` (F-0175) unless the
// lowerer takes that bare call as an intrinsic first; "" for any other callee.
func ltHelperCallName(c CallExpr) string {
	switch callee := c.Callee.(type) {
	case PropertyAccessExpr:
		return callee.Property
	case MemberExpr:
		return callee.Property
	case Identifier:
		if !ltLowersAsIntrinsic(callee.Name, c.Args) {
			return callee.Name
		}
	}
	return ""
}

// ltSourceBind is one binding of a local: an expression, or (for a tainted
// parameter) the level its call passes it (expr nil).
type ltSourceBind struct {
	expr  Expression
	level int
}

// ltSeedParams (F-0178): every parameter of m, at the level its call passes
// it (NONE for a public method's, or an untainted argument). Each is one
// binding of its name, so a parameter that is also assigned a locktime read
// is DERIVED (bound to both), never DIRECT. Mirrors seedParams in
// locktime-domain.ts.
func ltSeedParams(m MethodNode, params map[string]int) map[string]int {
	out := make(map[string]int, len(m.Params))
	for _, p := range m.Params {
		out[p.Name] = params[p.Name] // absent: ltNone (0)
	}
	return out
}

// ltScopedBody (F-0178): the method body with every shadowing declaration
// alpha-renamed, as the ANF lowerer's declareLocal renames it (N-046): a
// declaration (a local or a loop variable) whose name is already in scope (a
// parameter, a local of an enclosing block or declared earlier in this one, a
// loop variable) is bound under the fresh `<name>@<n>` for the rest of its
// block, and every use it binds is renamed with it. A declaration that
// collides with nothing keeps its name, as the lowerer keeps it. Without this
// a block-scoped `y := extractLocktime(p)` lent its taint to the parameter `y`
// it shadows, and an assert on the spender's `y` counted as the domain pin. A
// call's identifier callee is a function name, never renamed. Mirrors
// scopedBody in locktime-domain.ts.
//
// Round 2 (N-016 localName): a declaration that collides with nothing in
// scope but shares a contract PROPERTY's name is bound as `<name>@local`, as
// the lowerer binds it, so a bare read of the property outside the
// declaration's block is not mistaken for the local (and its locktime taint).
func ltScopedBody(m MethodNode, props map[string]bool) []Statement {
	seq := 0
	root := map[string]string{}
	for _, p := range m.Params {
		root[p.Name] = p.Name
	}
	scopes := []map[string]string{root}
	lookup := func(name string) string {
		for i := len(scopes) - 1; i >= 0; i-- {
			if b, ok := scopes[i][name]; ok {
				return b
			}
		}
		return name
	}
	declare := func(name string) string {
		binding := name
		if props[name] {
			binding = name + "@local"
		}
		for _, s := range scopes {
			if _, ok := s[name]; ok {
				seq++
				binding = fmt.Sprintf("%s@%d", name, seq)
				break
			}
		}
		scopes[len(scopes)-1][name] = binding
		return binding
	}
	var expr func(e Expression) Expression
	exprs := func(es []Expression) []Expression {
		if es == nil {
			return nil
		}
		out := make([]Expression, len(es))
		for i, x := range es {
			out[i] = expr(x)
		}
		return out
	}
	expr = func(e Expression) Expression {
		switch x := e.(type) {
		case Identifier:
			x.Name = lookup(x.Name)
			return x
		case BinaryExpr:
			x.Left, x.Right = expr(x.Left), expr(x.Right)
			return x
		case UnaryExpr:
			x.Operand = expr(x.Operand)
			return x
		case CallExpr:
			if _, ok := x.Callee.(Identifier); !ok {
				x.Callee = expr(x.Callee)
			}
			x.Args = exprs(x.Args)
			return x
		case MemberExpr:
			x.Object = expr(x.Object)
			return x
		case TernaryExpr:
			x.Condition, x.Consequent, x.Alternate = expr(x.Condition), expr(x.Consequent), expr(x.Alternate)
			return x
		case IndexAccessExpr:
			x.Object, x.Index = expr(x.Object), expr(x.Index)
			return x
		case IncrementExpr:
			x.Operand = expr(x.Operand)
			return x
		case DecrementExpr:
			x.Operand = expr(x.Operand)
			return x
		case ArrayLiteralExpr:
			x.Elements = exprs(x.Elements)
			return x
		}
		return e
	}
	var stmt func(st Statement) Statement
	block := func(stmts []Statement) []Statement {
		if stmts == nil {
			return nil
		}
		scopes = append(scopes, map[string]string{})
		out := make([]Statement, len(stmts))
		for i, st := range stmts {
			out[i] = stmt(st)
		}
		scopes = scopes[:len(scopes)-1]
		return out
	}
	declStmt := func(s VariableDeclStmt) VariableDeclStmt {
		// The initializer is read before the new name is bound.
		if s.Init != nil {
			s.Init = expr(s.Init)
		}
		s.Name = declare(s.Name)
		return s
	}
	stmt = func(st Statement) Statement {
		switch s := st.(type) {
		case VariableDeclStmt:
			return declStmt(s)
		case AssignmentStmt:
			s.Target, s.Value = expr(s.Target), expr(s.Value)
			return s
		case ExpressionStmt:
			s.Expr = expr(s.Expr)
			return s
		case ReturnStmt:
			if s.Value != nil {
				s.Value = expr(s.Value)
			}
			return s
		case IfStmt:
			s.Condition = expr(s.Condition)
			s.Then = block(s.Then)
			s.Else = block(s.Else)
			return s
		case ForStmt:
			// The loop variable is scoped to the loop (header and body).
			scopes = append(scopes, map[string]string{})
			s.Init = declStmt(s.Init)
			if s.Condition != nil {
				s.Condition = expr(s.Condition)
			}
			s.Body = block(s.Body)
			if s.Update != nil {
				s.Update = stmt(s.Update)
			}
			scopes = scopes[:len(scopes)-1]
			return s
		}
		return st
	}
	out := make([]Statement, len(m.Body))
	for i, st := range m.Body {
		out[i] = stmt(st)
	}
	return out
}

// ltLocalBindings: every binding of the method's locals (declaration or
// assignment, anywhere in the body), on the alpha-renamed body (ltScopedBody).
// Order-blind on purpose within a name.
func ltLocalBindings(body []Statement) []ltBind[ltSourceBind] {
	var binds []ltBind[ltSourceBind]
	var visit func(stmts []Statement)
	visit = func(stmts []Statement) {
		for _, st := range stmts {
			switch s := st.(type) {
			case VariableDeclStmt:
				binds = append(binds, ltBind[ltSourceBind]{s.Name, ltSourceBind{expr: s.Init}})
			case AssignmentStmt:
				if id, ok := s.Target.(Identifier); ok {
					binds = append(binds, ltBind[ltSourceBind]{id.Name, ltSourceBind{expr: s.Value}})
				}
			case IfStmt:
				visit(s.Then)
				if s.Else != nil {
					visit(s.Else)
				}
			case ForStmt:
				visit([]Statement{s.Init})
				visit(s.Body)
				if s.Update != nil {
					visit([]Statement{s.Update})
				}
			}
		}
	}
	visit(body)
	// F-0177: `t++` / `--t` (anywhere, at any depth) is one more binding of
	// the local `t`, derived from it, exactly as `t = t + 1n` is.
	walkExpressionsInBody(body, func(e Expression) {
		var operand Expression
		switch x := e.(type) {
		case IncrementExpr:
			operand = x.Operand
		case DecrementExpr:
			operand = x.Operand
		default:
			return
		}
		if id, ok := operand.(Identifier); ok {
			binds = append(binds, ltBind[ltSourceBind]{id.Name, ltSourceBind{expr: e}})
		}
	})
	return binds
}

// ---------------------------------------------------------------------------
// --ir path
// ---------------------------------------------------------------------------

// IsSelfPinnedLocktimeRead: bs[i] is the ANF image of currentBlockHeight()
// (anf_lower.go): `call extractLocktime` followed in the same block by
// `load_const 500000000; bin_op < (bs[i], that const); assert (that compare)`.
// The assert runs on every path through the block before any later use, so
// the read is a height by construction and the --ir path does not count it as
// a locktime read (nothing derived from it is a gate), as the source path does
// not count currentBlockHeight(). Its assert still counts as a pin. Matches
// only that exact four-binding shape. Mirrors isSelfPinnedLocktimeRead.
func IsSelfPinnedLocktimeRead(bs []ir.ANFBinding, i int) bool {
	if i+3 >= len(bs) {
		return false
	}
	r, l, c, a := &bs[i].Value, &bs[i+1].Value, &bs[i+2].Value, &bs[i+3].Value
	return r.Kind == "call" && r.Func == "extractLocktime" &&
		l.Kind == "load_const" && l.ConstBigInt != nil && l.ConstBigInt.Cmp(locktimeThreshold) == 0 &&
		c.Kind == "bin_op" && c.Op == "<" && c.Left == bs[i].Name && c.Right == bs[i+1].Name &&
		a.Kind == "assert" && a.ValueRef == bs[i+2].Name
}

// AssertIRLocktimeDomain is D26 on the --ir path: CompileFromIR* skips
// validate, so the rule is re-derived from the ANF of every public method
// (stateless and stateful). Mirrors assertIrLocktimeDomain.
func AssertIRLocktimeDomain(program *ir.ANFProgram) error {
	// Prefilter (as ContractReadsLocktime): no extractLocktime call that is not
	// currentBlockHeight()'s self-pinned one, no gate.
	var reads func(bs []ir.ANFBinding) bool
	reads = func(bs []ir.ANFBinding) bool {
		for i := range bs {
			v := &bs[i].Value
			switch v.Kind {
			case "call":
				if v.Func == "extractLocktime" && !IsSelfPinnedLocktimeRead(bs, i) {
					return true
				}
			case "if":
				if reads(v.Then) || reads(v.Else) {
					return true
				}
			case "loop":
				if reads(v.Body) {
					return true
				}
			}
		}
		return false
	}
	hit := false
	for i := range program.Methods {
		if reads(program.Methods[i].Body) {
			hit = true
			break
		}
	}
	if !hit {
		return nil
	}
	privates := map[string]*ir.ANFMethod{}
	for i := range program.Methods {
		m := &program.Methods[i]
		if !m.IsPublic && m.Name != "constructor" {
			privates[m.Name] = m
		}
	}
	// F-0459: as sourceGates.tiedProps, for the --ir path.
	h := &irHelpers{privates: privates}
	for i := range program.Methods {
		h.byteOps = h.byteOps || ltIrHasByteOp(program.Methods[i].Body)
	}
	for i := range program.Methods {
		m := &program.Methods[i]
		if !m.IsPublic || m.Name == "constructor" {
			continue
		}
		h.tiedProps = map[string]bool{}
		for {
			h.exitsOf = map[string]pathSet{}
			h.gatesOf = map[string]*irGates{}
			h.returnsReached = map[string]bool{}
			h.numbers = map[string]bool{}
			h.inProgress = map[string]bool{}
			before := len(h.tiedProps)
			ex := h.exits(m, nil)
			if len(h.tiedProps) != before {
				continue
			}
			if ltUnpinned(ex) {
				return errors.New(LocktimeDomainMessage(m.Name))
			}
			break
		}
	}
	return nil
}

// irHelpers answers what an irGates asks about the private helpers its method
// calls (by name and argument levels). Mirrors IrHelpers in locktime-domain.ts.
type irHelpers struct {
	privates       map[string]*ir.ANFMethod
	tiedProps      map[string]bool
	exitsOf        map[string]pathSet
	gatesOf        map[string]*irGates
	returnsReached map[string]bool
	numbers        map[string]bool
	inProgress     map[string]bool
	// F-0459: does the program use a byte operator (see ltOpMayFail)?
	byteOps bool
}

func ltIrHasByteOp(bs []ir.ANFBinding) bool {
	for i := range bs {
		v := &bs[i].Value
		switch v.Kind {
		case "bin_op", "unary_op":
			if ltIsByteOp(v.Op) {
				return true
			}
		case "if":
			if ltIrHasByteOp(v.Then) || ltIrHasByteOp(v.Else) {
				return true
			}
		case "loop":
			if ltIrHasByteOp(v.Body) {
				return true
			}
		}
	}
	return false
}

// gates: the analysis of m for these argument levels; nil inside a call cycle.
func (h *irHelpers) gates(m *ir.ANFMethod, argLevels []int) (*irGates, string) {
	params := map[string]int{}
	names := make([]string, len(m.Params))
	for i, p := range m.Params {
		names[i] = p.Name
		if i < len(argLevels) && argLevels[i] != ltNone {
			params[p.Name] = argLevels[i]
		}
	}
	key := ltHelperKey(m.Name, names, params)
	if _, ok := h.gatesOf[key]; !ok {
		h.gatesOf[key] = nil
		h.gatesOf[key] = newIRGates(m, params, h)
	}
	return h.gatesOf[key], key
}

func (h *irHelpers) exits(m *ir.ANFMethod, argLevels []int) pathSet {
	g, key := h.gates(m, argLevels)
	if cached, ok := h.exitsOf[key]; ok {
		return cached
	}
	if g == nil || h.inProgress[m.Name] {
		return pathSetOf(0)
	}
	h.inProgress[m.Name] = true
	ex := g.run(m.Body, pathSetOf(0))
	delete(h.inProgress, m.Name)
	h.exitsOf[key] = ex
	return ex
}

// returns: a helper's RETURN level: the level of its last binding (the value
// the inlined call yields). A cycle contributes NONE.
func (h *irHelpers) returns(name string, levels []int) int {
	m, ok := h.privates[name]
	if !ok || len(m.Body) == 0 {
		return ltNone
	}
	g, _ := h.gates(m, levels)
	if g == nil {
		return ltNone
	}
	return g.level(m.Body[len(m.Body)-1].Name)
}

// tied (F-0459): as sourceAnalysis.tied.
func (h *irHelpers) tied(name string, levels []int) map[int]bool {
	if m, ok := h.privates[name]; ok {
		if g, _ := h.gates(m, levels); g != nil {
			return g.tied
		}
	}
	return nil
}

// reachReturn (F-0459): as sourceGates.reachReturn.
func (h *irHelpers) reachReturn(name string) {
	m, ok := h.privates[name]
	if !ok || h.returnsReached[name] {
		return
	}
	h.returnsReached[name] = true
	if g, _ := h.gates(m, nil); g != nil && len(m.Body) > 0 {
		g.reach([]string{m.Body[len(m.Body)-1].Name})
	}
}

// returnsNumber (F-0459): irGates.isNumber of the helper's return value.
func (h *irHelpers) returnsNumber(name string) bool {
	m, ok := h.privates[name]
	if !ok || len(m.Body) == 0 {
		return false
	}
	if _, ok := h.numbers[name]; !ok {
		h.numbers[name] = false // a call cycle
		if g, _ := h.gates(m, nil); g != nil {
			h.numbers[name] = g.isNumber(m.Body[len(m.Body)-1].Name, map[string]bool{})
		}
	}
	return h.numbers[name]
}

type irGates struct {
	// Every binding of the method, by name (a name bound more than once keeps all its values).
	defs  map[string][]*ir.ANFValue
	taint map[string]int
	// The `bin_op <` of each currentBlockHeight() image: its read is no
	// locktime read, but its assert still pins the domain on its path (the pin
	// bounds the transaction's nLockTime, whichever read it is spelled on).
	selfPinCompares map[*ir.ANFValue]bool
	helpers         *irHelpers
	paramNames      map[string]bool
	// Parameters not declared boolean.
	numberParams map[string]bool
	// The first binding of the block each name is (last) bound in.
	home map[string]*ir.ANFBinding
	// F-0459: values an assert requires to be true (sourceGates.expr's must).
	must map[*ir.ANFValue]bool
	// F-0459: as sourceAnalysis.tied.
	tied map[int]bool
}

func ltRef(v *ir.ANFValue) (string, bool) {
	if v.Kind == "load_const" && v.ConstString != nil && strings.HasPrefix(*v.ConstString, "@ref:") {
		return strings.TrimPrefix(*v.ConstString, "@ref:"), true
	}
	return "", false
}

func newIRGates(method *ir.ANFMethod, params map[string]int, helpers *irHelpers) *irGates {
	g := &irGates{
		defs: map[string][]*ir.ANFValue{}, selfPinCompares: map[*ir.ANFValue]bool{}, helpers: helpers, paramNames: map[string]bool{}, numberParams: map[string]bool{},
		home: map[string]*ir.ANFBinding{}, must: map[*ir.ANFValue]bool{}, tied: map[int]bool{},
	}
	for _, p := range method.Params {
		g.paramNames[p.Name] = true
		if p.Type != "boolean" {
			g.numberParams[p.Name] = true
		}
	}
	var binds []ltBind[*ir.ANFValue]
	// currentBlockHeight()'s reads: not locktime reads (IsSelfPinnedLocktimeRead).
	selfPinned := map[*ir.ANFValue]bool{}
	var index func(bs []ir.ANFBinding)
	index = func(bs []ir.ANFBinding) {
		for i := range bs {
			v := &bs[i].Value
			if IsSelfPinnedLocktimeRead(bs, i) {
				selfPinned[v] = true
				g.selfPinCompares[&bs[i+2].Value] = true
			}
			// Nested bindings first: an `if` value is read from its arms' last ones.
			if v.Kind == "if" {
				index(v.Then)
				index(v.Else)
			} else if v.Kind == "loop" {
				index(v.Body)
			}
			g.defs[bs[i].Name] = append(g.defs[bs[i].Name], v)
			g.home[bs[i].Name] = &bs[0]
			binds = append(binds, ltBind[*ir.ANFValue]{bs[i].Name, v})
		}
	}
	index(method.Body)
	g.requireAsserted(method.Body)
	ties := map[string]bool{}
	level := func(v *ir.ANFValue, env map[string]int) int {
		lastOf := func(arm []ir.ANFBinding) int {
			if len(arm) == 0 {
				return ltNone
			}
			return env[arm[len(arm)-1].Name]
		}
		levelsOf := func(names []string) ([]int, []ltLit) {
			levels, lits := make([]int, len(names)), make([]ltLit, len(names))
			for i, a := range names {
				levels[i], lits[i] = env[a], g.lit(a)
			}
			return levels, lits
		}
		if r, ok := ltRef(v); ok {
			return env[r]
		}
		switch v.Kind {
		case "call":
			if v.Func == "extractLocktime" {
				return ltBits(!selfPinned[v], ltDirect)
			}
			levels, lits := levelsOf(v.Args)
			return ltBuiltinLevel(v.Func, levels, lits)
		case "load_param":
			// A reassigned parameter is bound under its own name, and read
			// back with load_param all the same (F-0459, X-0024).
			own := params[v.Name]
			if ties[v.Name] {
				own = ltJoinLevels([]int{own, ltInc | ltDec})
			}
			if bound, ok := env[v.Name]; ok {
				return ltJoinLevels([]int{own, bound})
			}
			return own
		case "load_prop":
			return ltBits(helpers.tiedProps[v.Name], ltInc|ltDec)
		case "bin_op":
			return ltBinaryLevel(v.Op, env[v.Left], env[v.Right], g.lit(v.Left), g.lit(v.Right))
		case "unary_op":
			return ltUnaryLevel(v.Op, env[v.Operand])
		case "if":
			tl, el := g.valueArms(v)
			return ltTernaryLevel(env[v.Cond], lastOf(v.Then), lastOf(v.Else), tl, el)
		case "array_literal":
			levels, _ := levelsOf(v.Elements)
			return ltBuiltinLevel("", levels, nil)
		case "method_call":
			// The inlined call yields the helper's return value: it carries
			// the helper's locktime taint into the caller.
			levels, _ := levelsOf(v.Args)
			for _, lv := range levels {
				if lv == ltBot {
					return ltBot
				}
			}
			return helpers.returns(v.Method, levels)
		}
		return ltNone
	}
	for {
		g.taint = ltSolveLevels(binds, level)
		before, grew := len(helpers.tiedProps), false
		reached := g.reach(g.equated())
		for _, p := range method.Params {
			// A parameter's own level, its reassignments aside, as the source path solves it.
			if reached[p.Name] && !ties[p.Name] && ltJoinLevels([]int{params[p.Name], g.level(p.Name)}) == ltNone {
				ties[p.Name] = true
				grew = true
			}
		}
		if grew || len(helpers.tiedProps) != before {
			continue
		}
		for i, p := range method.Params {
			if reached[p.Name] {
				g.tied[i] = true
			}
		}
		return g
	}
}

// requireAsserted (F-0459) marks the `if`s an assert of the same block requires
// to be true: the asserted one, and through it what each arm yields and (when
// the else arm is the literal `false`, the `&&` lowering) the condition.
func (g *irGates) requireAsserted(bs []ir.ANFBinding) {
	var mark func(name string, block []ir.ANFBinding)
	mark = func(name string, block []ir.ANFBinding) {
		vs := g.defs[name]
		if len(vs) != 1 || vs[0].Kind != "if" || g.home[name] != &block[0] {
			return
		}
		v := vs[0]
		g.must[v] = true
		if ltIsConstFalseArm(v.Else) {
			mark(v.Cond, block)
		}
		for _, arm := range [][]ir.ANFBinding{v.Then, v.Else} {
			if len(arm) > 0 {
				mark(arm[len(arm)-1].Name, arm)
			}
		}
	}
	for i := range bs {
		switch v := &bs[i].Value; v.Kind {
		case "assert":
			mark(v.ValueRef, bs)
		case "if":
			g.requireAsserted(v.Then)
			g.requireAsserted(v.Else)
		case "loop":
			g.requireAsserted(v.Body)
		}
	}
}

// equated (F-0459): as sourceGates.equated: the names the method equates with a
// locktime-derived value.
func (g *irGates) equated() []string {
	var out []string
	for _, vs := range g.defs {
		for _, v := range vs {
			var tests []string
			switch v.Kind {
			case "bin_op":
				if v.Op != "===" && v.Op != "!==" {
					continue
				}
				if g.lit(v.Left).b != nil || g.lit(v.Right).b != nil {
					tests = []string{v.Left, v.Right}
				} else if ltCarries(g.level(v.Left)) || ltCarries(g.level(v.Right)) {
					out = append(out, v.Left, v.Right)
				}
			case "method_call":
				tied := g.helpers.tied(v.Method, g.levels(v.Args))
				for i, a := range v.Args {
					if tied[i] {
						out = append(out, a)
					}
				}
			case "call":
				if v.Func == "bool" && len(v.Args) > 0 && ltCarries(g.level(v.Args[0])) {
					out = append(out, v.Args[0])
				}
			case "update_prop":
				if g.helpers.tiedProps[v.Name] {
					out = append(out, v.ValueRef)
				}
			case "if":
				tests = []string{v.Cond}
			case "unary_op":
				if v.Op == "!" {
					tests = []string{v.Operand}
				}
			}
			// A number used as a boolean (hand-written IR only) is a compare with zero.
			for _, n := range tests {
				if g.isNumber(n, map[string]bool{}) && ltCarries(g.level(n)) {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

// isNumber: may this value be a number (or byte string), not a boolean?
func (g *irGates) isNumber(name string, seen map[string]bool) bool {
	if seen[name] {
		return false
	}
	seen[name] = true
	for _, v := range g.defs[name] {
		number := false
		if r, ok := ltRef(v); ok {
			number = g.isNumber(r, seen)
		} else {
			switch v.Kind {
			case "bin_op":
				number = ltPropagate[v.Op]
			case "unary_op":
				number = ltPropagateUnary[v.Op]
			case "call":
				number = !ltReturnsBoolean(v.Func)
			case "method_call":
				number = g.helpers.returnsNumber(v.Method)
			case "if":
				for _, arm := range [][]ir.ANFBinding{v.Then, v.Else} {
					number = number || (len(arm) > 0 && g.isNumber(arm[len(arm)-1].Name, seen))
				}
			case "load_param":
				number = g.numberParams[v.Name]
			}
		}
		if number {
			return true
		}
	}
	return false
}

// reach (F-0459): as sourceGates.reach, over temps; returns the parameters.
func (g *irGates) reach(roots []string) map[string]bool {
	seen, params := map[string]bool{}, map[string]bool{}
	work := append([]string{}, roots...)
	for len(work) > 0 {
		n := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[n] {
			continue
		}
		seen[n] = true
		for _, v := range g.defs[n] {
			if r, ok := ltRef(v); ok {
				work = append(work, r)
				continue
			}
			switch v.Kind {
			case "load_param":
				if g.paramNames[v.Name] {
					params[v.Name] = true
				}
				work = append(work, v.Name)
			case "load_prop":
				g.helpers.tiedProps[v.Name] = true
			case "bin_op":
				work = append(work, v.Left, v.Right)
			case "unary_op":
				work = append(work, v.Operand)
			case "call":
				// The read itself is no name.
				if v.Func != "extractLocktime" {
					work = append(work, v.Args...)
				}
			case "method_call":
				g.helpers.reachReturn(v.Method)
				work = append(work, v.Args...)
			case "array_literal":
				work = append(work, v.Elements...)
			case "if":
				work = append(work, v.Cond)
				for _, arm := range [][]ir.ANFBinding{v.Then, v.Else} {
					if len(arm) > 0 {
						work = append(work, arm[len(arm)-1].Name)
					}
				}
			}
		}
	}
	return params
}

// valueArms: the boolean literal each arm of a VALUE `if` is (`&&`, `||`, a
// ternary with a literal arm). An arm that assigns a name the method binds
// elsewhere (or a parameter) is a statement, not a value.
func (g *irGates) valueArms(v *ir.ANFValue) (ltLit, ltLit) {
	arm := func(bs []ir.ANFBinding) ltLit {
		if len(bs) != 1 || bs[0].Value.Kind != "load_const" || len(g.defs[bs[0].Name]) != 1 || g.paramNames[bs[0].Name] {
			return ltLit{}
		}
		return ltLit{b: bs[0].Value.ConstBool}
	}
	if len(v.Then) == 0 || len(v.Else) == 0 {
		return ltLit{}, ltLit{}
	}
	return arm(v.Then), arm(v.Else)
}

// arm (F-0459): as sourceGates.arm.
func (g *irGates) arm(bs []ir.ANFBinding, lit ltLit) ltArm {
	arm := ltArm{lit: lit}
	var walk func(bs []ir.ANFBinding)
	walk = func(bs []ir.ANFBinding) {
		for i := range bs {
			v := &bs[i].Value
			if len(g.defs[bs[i].Name]) != 1 || g.paramNames[bs[i].Name] {
				arm.active, arm.effect = true, true
			}
			switch v.Kind {
			case "load_param", "load_prop", "load_const", "array_literal":
			case "unary_op":
				arm.active = arm.active || ltOpMayFail(v.Op, ltLit{}, g.helpers.byteOps)
			case "bin_op":
				arm.active = arm.active || ltOpMayFail(v.Op, g.directLit(v.Right), g.helpers.byteOps)
			case "call":
				arm.active = arm.active || g.helpers.byteOps || !ltNeverFails(v.Func)
			case "if":
				walk(v.Then)
				walk(v.Else)
			case "assert", "check_preimage", "get_state_script", "deserialize_state":
				arm.active = true
			default:
				arm.active, arm.effect = true, true
			}
		}
	}
	walk(bs)
	return arm
}

// directLit: the constant a temp is bound to itself (not through a local, as
// the source path reads a literal).
func (g *irGates) directLit(name string) ltLit {
	if vs := g.defs[name]; len(vs) > 0 {
		if _, ref := ltRef(vs[0]); !ref {
			return g.lit(name)
		}
	}
	return ltLit{}
}

// storeEscapes (F-0459): does storing value in property prop lose sight of the
// locktime? An arm that stores the property's own value back stores nothing: a
// store in one arm of a statement `if` is lowered to
// `prop = if c then value else prop`.
func (g *irGates) storeEscapes(prop, value string) bool {
	vs := g.defs[value]
	own := len(vs) > 0
	for _, v := range vs {
		own = own && v.Kind == "load_prop" && v.Name == prop
	}
	if own {
		return false
	}
	if len(vs) == 1 {
		v := vs[0]
		if v.Kind == "if" && len(v.Then) > 0 && len(v.Else) > 0 {
			if tl, el := g.valueArms(v); tl.b == nil && el.b == nil {
				return g.storeEscapes(prop, v.Then[len(v.Then)-1].Name) || g.storeEscapes(prop, v.Else[len(v.Else)-1].Name)
			}
		}
	}
	return ltEscapes(g.level(value))
}

func (g *irGates) levels(names []string) []int {
	out := make([]int, len(names))
	for i, n := range names {
		out[i] = g.level(n)
	}
	return out
}

func (g *irGates) level(name string) int { return g.taint[name] }

func (g *irGates) literal(name string) *big.Int { return g.lit(name).big }

// lit: the bigint or boolean constant a temp is bound to, or neither.
func (g *irGates) lit(name string) ltLit {
	seen := map[string]bool{}
	for !seen[name] {
		seen[name] = true
		vs := g.defs[name]
		if len(vs) != 1 || vs[0].Kind != "load_const" {
			return ltLit{}
		}
		r, ok := ltRef(vs[0])
		if !ok {
			return ltLit{big: vs[0].ConstBigInt, b: vs[0].ConstBool}
		}
		name = r
	}
	return ltLit{}
}

func (g *irGates) compare(v *ir.ANFValue) string {
	if v.Kind != "bin_op" {
		return ltNoneK
	}
	return ltClassifyCompare(v.Op, v.Left, v.Right, g.level, g.literal)
}

// assertedPin: does `assert(name)` imply a pin?
func (g *irGates) assertedPin(name string, seen map[string]bool) bool {
	if seen[name] {
		return false
	}
	seen[name] = true
	vs := g.defs[name]
	if len(vs) != 1 {
		return false
	}
	v := vs[0]
	if g.compare(v) == ltPinK || g.selfPinCompares[v] {
		return true
	}
	if r, ok := ltRef(v); ok {
		return g.assertedPin(r, seen)
	}
	// `a && b` lowers to `if a then [..., b] else [false]`.
	if v.Kind == "if" && ltIsConstFalseArm(v.Else) && len(v.Then) > 0 {
		return g.assertedPin(v.Cond, seen) || g.assertedPin(v.Then[len(v.Then)-1].Name, seen)
	}
	return false
}

func (g *irGates) run(bs []ir.ANFBinding, states pathSet) pathSet {
	s := states
	for i := range bs {
		v := &bs[i].Value
		switch v.Kind {
		case "bin_op":
			if g.compare(v) == ltGateK {
				s = s.orAll(ltGate)
			}
			if ltOpFails(v.Op, g.level(v.Left), g.level(v.Right)) {
				s = s.orAll(ltGate2)
			}
		case "unary_op":
			s = s.orAll(ltBits(ltOpFails(v.Op, g.level(v.Operand), ltNone), ltGate2))
		case "call":
			levels := g.levels(v.Args)
			if v.Func == "exit" && len(v.Args) > 0 {
				s = ltAssertStates(s, levels[0], g.lit(v.Args[0]))
			} else if ltCallConsumes(v.Func, levels) {
				s = s.orAll(ltGate2)
			}
		case "update_prop":
			s = s.orAll(ltBits(g.storeEscapes(v.Name, v.ValueRef), ltGate2))
		case "add_output":
			s = s.orAll(ltBits(ltEscapes(g.level(v.Satoshis)) || ltEscapes(g.levels(v.StateValues)...), ltGate2))
		case "add_raw_output", "add_data_output":
			s = s.orAll(ltBits(ltEscapes(g.level(v.Satoshis), g.level(v.ScriptBytes)), ltGate2))
		case "assert":
			s = ltAssertStates(s, g.level(v.ValueRef), g.lit(v.ValueRef))
			if g.assertedPin(v.ValueRef, map[string]bool{}) {
				s = s.orAll(ltPin)
			}
		case "method_call":
			if m, ok := g.helpers.privates[v.Method]; ok {
				s = ltCompose(s, g.helpers.exits(m, g.levels(v.Args)))
			}
		case "if":
			tl, el := g.valueArms(v)
			s = ltBranchStates(s, g.level(v.Cond), g.must[v], g.arm(v.Then, tl), g.arm(v.Else, el),
				func(x pathSet) pathSet { return g.run(v.Then, x) },
				func(x pathSet) pathSet { return g.run(v.Else, x) })
		case "loop":
			s = s.union(g.run(v.Body, s))
		}
	}
	return s
}

func ltIsConstFalseArm(arm []ir.ANFBinding) bool {
	if len(arm) != 1 {
		return false
	}
	v := &arm[0].Value
	return v.Kind == "load_const" && v.ConstBool != nil && !*v.ConstBool
}
