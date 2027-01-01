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

// ltExactBuiltins carry their argument exactly (an encoding, a hash, a
// signature check): equality stays exact.
var ltExactBuiltins = map[string]bool{
	"num2bin": true, "bin2num": true, "int2str": true, "pack": true, "unpack": true, "cat": true,
	"reverseBytes": true, "toByteString": true, "sha256": true, "ripemd160": true, "hash160": true,
	"hash256": true, "sha256Compress": true, "sha256Finalize": true, "blake3Compress": true,
	"blake3Hash": true, "checkSig": true, "checkMultiSig": true,
}

// ltBuiltinLevel: level of a builtin call.
func ltBuiltinLevel(name string, args []int, lits []ltLit) int {
	tainted, opaque, nums := false, false, ltOpq
	for _, a := range args {
		if a == ltBot {
			return ltBot
		}
		tainted = tainted || a != ltNone
		opaque = opaque || a&(ltOpq|ltBool) != 0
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
	case ltExactBuiltins[name] || strings.HasPrefix(name, "verify"):
		return ltInc | ltDec | ltBits(opaque, ltOpq)
	}
	return ltAny
}

// Argument positions at which a builtin FAILS the script for a negative (or
// too small) value / for zero.
var ltFailsNegative = map[string][]int{
	"sqrt": {0}, "log2": {0}, "pow": {1}, "substr": {1, 2}, "left": {1}, "right": {1}, "split": {1}, "num2bin": {1}, "int2str": {1},
}
var ltFailsZero = map[string]int{"safediv": 1, "safemod": 1, "divmod": 1, "mulDiv": 2, "ecModReduce": 1}

// ltCallConsumes: does this builtin call consume a boolean hazard, or fail for a small locktime?
func ltCallConsumes(name string, args []int) bool {
	for _, a := range args {
		if a&(ltBT|ltBF) != 0 {
			return true
		}
	}
	for _, i := range ltFailsNegative[name] {
		if i < len(args) && ltIsDerived(args[i]) {
			return true
		}
	}
	i, ok := ltFailsZero[name]
	return ok && i < len(args) && args[i]&ltOpq != 0
}

// ltOpFails: does this operator fail for a small locktime (zero divisor, negative shift)?
func ltOpFails(op string, r int) bool {
	switch op {
	case "/", "%":
		return r&ltOpq != 0
	case "<<", ">>":
		return ltIsDerived(r)
	}
	return false
}

// ltAssertStates: states after `assert(v)`.
func ltAssertStates(s pathSet, lv int, lit ltLit) pathSet {
	if lit.is(false) {
		return s.orAll(ltDead)
	}
	b := ltAsBool(lv)
	return s.orAll(ltBits(b&ltBT != 0, ltGate2) | ltBits(b&ltPT != 0, ltPin2))
}

// ltBranchStates: states through `if (c) then else alt`. Each arm is charged
// when the condition enters it on a large locktime (not when valueOnly: the
// result carries it). An arm that cannot complete asserts the other outcome.
func ltBranchStates(s pathSet, cond int, valueOnly bool, then, alt func(pathSet) pathSet) pathSet {
	c := ltAsBool(cond)
	if valueOnly {
		c = 0
	}
	dead := func(x pathSet) bool {
		for y := range x {
			if y&ltDead == 0 {
				return false
			}
		}
		return true
	}
	t := then(s.orAll(ltBits(c&ltBT != 0, ltGate2)))
	e := alt(s.orAll(ltBits(c&ltBF != 0, ltGate2)))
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
	return ltUnpinned(newSourceGates(contract).exits(method, map[string]int{}))
}

type sourceGates struct {
	privates map[string]MethodNode
	// Helper exits, by helper name and the taint level of each argument.
	helperExits map[string]pathSet
	inProgress  map[string]bool
	// Taint level of the locals and parameters of the method being walked.
	locals map[string]int
	// Helper return levels, by helper key (name + argument levels).
	returnLevels     map[string]int
	returnInProgress map[string]bool
	// F-0178 round 2: the contract's property names (see ltScopedBody).
	props map[string]bool
}

func newSourceGates(contract *ContractNode) *sourceGates {
	sg := &sourceGates{
		privates:    map[string]MethodNode{},
		helperExits: map[string]pathSet{},
		inProgress:  map[string]bool{},
		locals:      map[string]int{},

		returnLevels:     map[string]int{},
		returnInProgress: map[string]bool{},
	}
	for _, m := range contract.Methods {
		if m.Visibility == "private" {
			sg.privates[m.Name] = m
		}
	}
	sg.props = map[string]bool{}
	for _, p := range contract.Properties {
		sg.props[p.Name] = true
	}
	return sg
}

func (sg *sourceGates) exits(method MethodNode, params map[string]int) pathSet {
	saved := sg.locals
	body := ltScopedBody(method, sg.props)
	sg.locals = collectLocktimeLocals(body, ltSeedParams(method, params), sg.helperReturn)
	live, returned := sg.stmts(body, pathSetOf(0))
	sg.locals = saved
	return live.union(returned)
}

func (sg *sourceGates) level(e Expression) int { return ltExprLevel(e, sg.locals, sg.helperReturn) }

// helperReturn: level of a private helper's return value, its `return`
// expressions joined (the rule a local with several bindings follows). A call
// cycle contributes NONE. ok is false when name is no private helper. Mirrors
// SourceGates.helperReturn in locktime-domain.ts.
func (sg *sourceGates) helperReturn(name string, argLevels []int) (int, bool) {
	m, ok := sg.privates[name]
	if !ok {
		return ltNone, false
	}
	params := map[string]int{}
	names := make([]string, len(m.Params))
	for i, p := range m.Params {
		names[i] = p.Name
		if i < len(argLevels) && argLevels[i] != ltNone {
			params[p.Name] = argLevels[i]
		}
	}
	key := ltHelperKey(m.Name, names, params)
	if lv, ok := sg.returnLevels[key]; ok {
		return lv, true
	}
	if sg.returnInProgress[key] {
		return ltNone, true
	}
	sg.returnInProgress[key] = true
	body := ltScopedBody(m, sg.props)
	locals := collectLocktimeLocals(body, ltSeedParams(m, params), sg.helperReturn)
	var levels []int
	for _, r := range ltReturnExpressions(body) {
		levels = append(levels, ltExprLevel(r, locals, sg.helperReturn))
	}
	delete(sg.returnInProgress, key)
	lv := ltJoinLevels(levels)
	sg.returnLevels[key] = lv
	return lv, true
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
		out := sg.expr(s.Value, sg.expr(s.Target, states))
		// F-0459: a boolean stored in a property leaves the analysis.
		if _, local := s.Target.(Identifier); !local && sg.level(s.Value)&(ltBT|ltBF) != 0 {
			out = out.orAll(ltGate2)
		}
		return out, none
	case ExpressionStmt:
		return sg.expr(s.Expr, states), none
	case VariableDeclStmt:
		return sg.expr(s.Init, states), none
	case ReturnStmt:
		if s.Value != nil {
			return none, sg.expr(s.Value, states)
		}
		return none, states
	case IfStmt:
		c := sg.expr(s.Condition, states)
		arm := func(body []Statement) func(pathSet) pathSet {
			return func(in pathSet) pathSet {
				l, r := sg.stmts(body, in)
				return l.union(r.orAll(ltRet))
			}
		}
		live, returned := pathSet{}, pathSet{}
		for x := range ltBranchStates(c, sg.level(s.Condition), false, arm(s.Then), arm(s.Else)) {
			if x&ltRet != 0 {
				returned[x&^ltRet] = true
			} else {
				live[x] = true
			}
		}
		return live, returned
	case ForStmt:
		il, ir := sg.stmt(s.Init, states)
		c := sg.expr(s.Condition, il)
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

func (sg *sourceGates) expr(e Expression, states pathSet) pathSet {
	switch x := e.(type) {
	case CallExpr:
		s := states
		if _, isID := x.Callee.(Identifier); !isID {
			s = sg.expr(x.Callee, s)
		}
		for _, a := range x.Args {
			s = sg.expr(a, s)
		}
		if isAssert := ltIsCallTo(x, "assert"); (isAssert || ltIsCallTo(x, "exit")) && len(x.Args) > 0 {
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
		levels := make([]int, len(x.Args))
		for i, a := range x.Args {
			levels[i] = sg.level(a)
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
		if x.Op == "&&" || x.Op == "||" {
			l := sg.expr(x.Left, states)
			entered := l
			// F-0459: the outcome carries the left operand's polarity, but a
			// private helper on the right can have effects: that is a path.
			if sg.callsHelper(x.Right) {
				bit := ltBF
				if x.Op == "&&" {
					bit = ltBT
				}
				entered = l.orAll(ltBits(ltAsBool(sg.level(x.Left))&bit != 0, ltGate2))
			}
			return l.union(sg.expr(x.Right, entered))
		}
		s := sg.expr(x.Right, sg.expr(x.Left, states))
		if ltOpFails(x.Op, sg.level(x.Right)) {
			return s.orAll(ltGate2)
		}
		if sg.compare(x) == ltGateK {
			return s.orAll(ltGate)
		}
		return s
	case UnaryExpr:
		return sg.expr(x.Operand, states)
	case TernaryExpr:
		c := sg.expr(x.Condition, states)
		literalArm := ltSourceLit(x.Consequent).b != nil || ltSourceLit(x.Alternate).b != nil
		valueOnly := literalArm && !sg.callsHelper(x.Consequent) && !sg.callsHelper(x.Alternate)
		return ltBranchStates(c, sg.level(x.Condition), valueOnly,
			func(s pathSet) pathSet { return sg.expr(x.Consequent, s) },
			func(s pathSet) pathSet { return sg.expr(x.Alternate, s) })
	case IndexAccessExpr:
		s := sg.expr(x.Index, sg.expr(x.Object, states))
		if ltIsDerived(sg.level(x.Index)) {
			return s.orAll(ltGate2)
		}
		return s
	case MemberExpr:
		return sg.expr(x.Object, states)
	case IncrementExpr:
		return sg.expr(x.Operand, states)
	case DecrementExpr:
		return sg.expr(x.Operand, states)
	case ArrayLiteralExpr:
		s := states
		for _, el := range x.Elements {
			s = sg.expr(el, s)
		}
		return s
	}
	return states
}

// callsHelper: true iff e calls a private helper anywhere.
func (sg *sourceGates) callsHelper(e Expression) bool {
	found := false
	walkExpressionsInBody([]Statement{ExpressionStmt{Expr: e}}, func(x Expression) {
		if c, ok := x.(CallExpr); ok {
			if _, ok := sg.privates[ltHelperCallName(c)]; ok {
				found = true
			}
		}
	})
	return found
}

func (sg *sourceGates) helper(m MethodNode, argLevels []int) pathSet {
	params := map[string]int{}
	names := make([]string, len(m.Params))
	for i, p := range m.Params {
		names[i] = p.Name
		if i < len(argLevels) && argLevels[i] != ltNone {
			params[p.Name] = argLevels[i]
		}
	}
	key := ltHelperKey(m.Name, names, params)
	if cached, ok := sg.helperExits[key]; ok {
		return cached
	}
	// Recursion is refused by the validator; a cycle contributes nothing.
	if sg.inProgress[m.Name] {
		return pathSetOf(0)
	}
	sg.inProgress[m.Name] = true
	ex := sg.exits(m, params)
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
func ltExprLevel(e Expression, names map[string]int, hr ltHelperReturnLevel) int {
	if ltIsRead(e) {
		return ltDirect
	}
	of := func(x Expression) int { return ltExprLevel(x, names, hr) }
	levelsOf := func(xs []Expression) ([]int, []ltLit) {
		levels, lits := make([]int, len(xs)), make([]ltLit, len(xs))
		for i, x := range xs {
			levels[i], lits[i] = of(x), ltSourceLit(x)
		}
		return levels, lits
	}
	switch x := e.(type) {
	case Identifier:
		return names[x.Name]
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
		if name := ltHelperCallName(x); name != "" && hr != nil {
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

// collectLocktimeLocals: taint of the method's locals and parameters, from
// every binding in the body (declaration or assignment, anywhere) plus one
// binding per parameter (F-0178: every parameter, NONE included), run on the
// alpha-renamed body (ltScopedBody). Order-blind on purpose within a name.
func collectLocktimeLocals(body []Statement, params map[string]int, hr ltHelperReturnLevel) map[string]int {
	var binds []ltBind[ltSourceBind]
	for n, lv := range params {
		binds = append(binds, ltBind[ltSourceBind]{n, ltSourceBind{level: lv}})
	}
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
	return ltSolveLevels(binds, func(b ltSourceBind, env map[string]int) int {
		if b.expr == nil {
			return b.level
		}
		return ltExprLevel(b.expr, env, hr)
	})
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
	exitsOf := map[string]pathSet{}
	inProgress := map[string]bool{}
	paramLevels := func(m *ir.ANFMethod, argLevels []int) (map[string]int, string) {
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
	var exits func(m *ir.ANFMethod, argLevels []int) pathSet
	helperExits := func(name string, levels []int) (pathSet, bool) {
		t, ok := privates[name]
		if !ok {
			return nil, false
		}
		return exits(t, levels), true
	}
	// A helper's RETURN level: the level of its last binding (the value the
	// inlined call yields), given its argument levels. A cycle contributes NONE.
	returnOf := map[string]int{}
	returnInProgress := map[string]bool{}
	var helperReturn ltHelperReturnLevel
	helperReturn = func(name string, argLevels []int) (int, bool) {
		m, ok := privates[name]
		if !ok {
			return ltNone, false
		}
		params, key := paramLevels(m, argLevels)
		if lv, ok := returnOf[key]; ok {
			return lv, true
		}
		if returnInProgress[key] || len(m.Body) == 0 {
			return ltNone, true
		}
		returnInProgress[key] = true
		lv := newIRGates(m, params, helperExits, helperReturn).level(m.Body[len(m.Body)-1].Name)
		delete(returnInProgress, key)
		returnOf[key] = lv
		return lv, true
	}
	exits = func(m *ir.ANFMethod, argLevels []int) pathSet {
		params, key := paramLevels(m, argLevels)
		if cached, ok := exitsOf[key]; ok {
			return cached
		}
		if inProgress[m.Name] {
			return pathSetOf(0)
		}
		inProgress[m.Name] = true
		g := newIRGates(m, params, helperExits, helperReturn)
		ex := g.run(m.Body, pathSetOf(0))
		delete(inProgress, m.Name)
		exitsOf[key] = ex
		return ex
	}
	for i := range program.Methods {
		m := &program.Methods[i]
		if !m.IsPublic || m.Name == "constructor" {
			continue
		}
		if ltUnpinned(exits(m, nil)) {
			return errors.New(LocktimeDomainMessage(m.Name))
		}
	}
	return nil
}

type irGates struct {
	// Every binding of the method, by name (a name bound more than once keeps all its values).
	defs  map[string][]*ir.ANFValue
	taint map[string]int
	// The `bin_op <` of each currentBlockHeight() image: its read is no
	// locktime read, but its assert still pins the domain on its path (the pin
	// bounds the transaction's nLockTime, whichever read it is spelled on).
	selfPinCompares map[*ir.ANFValue]bool
	helperExits     func(name string, argLevels []int) (pathSet, bool)
	paramNames      map[string]bool
}

func ltRef(v *ir.ANFValue) (string, bool) {
	if v.Kind == "load_const" && v.ConstString != nil && strings.HasPrefix(*v.ConstString, "@ref:") {
		return strings.TrimPrefix(*v.ConstString, "@ref:"), true
	}
	return "", false
}

func newIRGates(method *ir.ANFMethod, params map[string]int, helperExits func(string, []int) (pathSet, bool), helperReturn ltHelperReturnLevel) *irGates {
	g := &irGates{defs: map[string][]*ir.ANFValue{}, selfPinCompares: map[*ir.ANFValue]bool{}, helperExits: helperExits, paramNames: map[string]bool{}}
	for _, p := range method.Params {
		g.paramNames[p.Name] = true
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
			binds = append(binds, ltBind[*ir.ANFValue]{bs[i].Name, v})
		}
	}
	index(method.Body)
	g.taint = ltSolveLevels(binds, func(v *ir.ANFValue, env map[string]int) int {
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
			if own, ok := env[v.Name]; ok {
				return ltJoinLevels([]int{params[v.Name], own})
			}
			return params[v.Name]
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
			if helperReturn == nil {
				return ltNone
			}
			levels, _ := levelsOf(v.Args)
			for _, lv := range levels {
				if lv == ltBot {
					return ltBot
				}
			}
			lv, _ := helperReturn(v.Method, levels)
			return lv
		}
		return ltNone
	})
	return g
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

// callsHelper: true iff a method_call sits anywhere in bs.
func (g *irGates) callsHelper(bs []ir.ANFBinding) bool {
	for i := range bs {
		v := &bs[i].Value
		if v.Kind == "method_call" || (v.Kind == "if" && (g.callsHelper(v.Then) || g.callsHelper(v.Else))) ||
			(v.Kind == "loop" && g.callsHelper(v.Body)) {
			return true
		}
	}
	return false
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
			if ltOpFails(v.Op, g.level(v.Right)) {
				s = s.orAll(ltGate2)
			}
		case "call":
			levels := make([]int, len(v.Args))
			for j, a := range v.Args {
				levels[j] = g.level(a)
			}
			if v.Func == "exit" && len(v.Args) > 0 {
				s = ltAssertStates(s, levels[0], g.lit(v.Args[0]))
			} else if ltCallConsumes(v.Func, levels) {
				s = s.orAll(ltGate2)
			}
		case "update_prop":
			s = s.orAll(ltBits(g.level(v.ValueRef)&(ltBT|ltBF) != 0, ltGate2))
		case "add_output":
			for _, a := range v.StateValues {
				s = s.orAll(ltBits(g.level(a)&(ltBT|ltBF) != 0, ltGate2))
			}
		case "assert":
			s = ltAssertStates(s, g.level(v.ValueRef), g.lit(v.ValueRef))
			if g.assertedPin(v.ValueRef, map[string]bool{}) {
				s = s.orAll(ltPin)
			}
		case "method_call":
			levels := make([]int, len(v.Args))
			for j, a := range v.Args {
				levels[j] = g.level(a)
			}
			if ex, ok := g.helperExits(v.Method, levels); ok {
				s = ltCompose(s, ex)
			}
		case "if":
			tl, el := g.valueArms(v)
			valueOnly := (tl.b != nil || el.b != nil) && !g.callsHelper(v.Then) && !g.callsHelper(v.Else)
			s = ltBranchStates(s, g.level(v.Cond), valueOnly,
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
