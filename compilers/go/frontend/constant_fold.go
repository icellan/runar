// Package frontend provides the constant folding pass for ANF IR.
//
// Constant folding evaluates compile-time-known expressions and replaces
// them with load_const bindings. Constants are propagated through the
// binding chain so downstream operations can be folded too.
package frontend

import (
	"math/big"
	"regexp"
	"strings"

	"github.com/icellan/runar/compilers/go/ir"
)

// ---------------------------------------------------------------------------
// Constant value representation
// ---------------------------------------------------------------------------

// powFoldExponentLimit is the upper end of the domain pow is exact on, shared
// with the emitted script (codegen/stack.go#lowerPow unrolls exactly this many
// conditional multiplies and enforces the bound with
// OP_DUP <0> <33> OP_WITHIN OP_VERIFY) and with the reference interpreter.
const powFoldExponentLimit = 32

// gcdFoldIterations is the unroll count of the emitted gcd loop
// (codegen/stack.go lowerGcd). Past it the script aborts (F-0049), so the
// folder declines (N-029). log2 is exact for every n > 0 since N-103.
const gcdFoldIterations = 256

type constKind int

const (
	constBigInt constKind = iota
	constBool
	constString
)

type constValue struct {
	kind   constKind
	bigint *big.Int
	b      bool
	s      string
}

// ---------------------------------------------------------------------------
// Constant environment
// ---------------------------------------------------------------------------

type constEnv struct {
	m map[string]*constValue
}

func newConstEnv() *constEnv {
	return &constEnv{m: make(map[string]*constValue)}
}

func (e *constEnv) set(name string, v *constValue) {
	e.m[name] = v
}

func (e *constEnv) get(name string) *constValue {
	return e.m[name]
}

func (e *constEnv) remove(name string) {
	delete(e.m, name)
}

// boundNames collects every name bound in bindings, including inside nested
// if arms and loop bodies.
func boundNames(bindings []ir.ANFBinding, out map[string]struct{}) map[string]struct{} {
	for i := range bindings {
		out[bindings[i].Name] = struct{}{}
		switch bindings[i].Value.Kind {
		case "if":
			boundNames(bindings[i].Value.Then, out)
			boundNames(bindings[i].Value.Else, out)
		case "loop":
			boundNames(bindings[i].Value.Body, out)
		}
	}
	return out
}

func (e *constEnv) clone() *constEnv {
	c := newConstEnv()
	for k, v := range e.m {
		c.m[k] = v
	}
	return c
}

// ---------------------------------------------------------------------------
// Binary operation evaluation
// ---------------------------------------------------------------------------

var zero = big.NewInt(0)

func evalBinOp(op string, left, right *constValue) *constValue {
	// Arithmetic/bitwise/comparison on bigints
	if left.kind == constBigInt && right.kind == constBigInt {
		a, b := left.bigint, right.bigint
		switch op {
		case "+":
			return &constValue{kind: constBigInt, bigint: new(big.Int).Add(a, b)}
		case "-":
			return &constValue{kind: constBigInt, bigint: new(big.Int).Sub(a, b)}
		case "*":
			return &constValue{kind: constBigInt, bigint: new(big.Int).Mul(a, b)}
		case "/":
			if b.Sign() == 0 {
				return nil
			}
			// Truncated division (toward zero), matching JS BigInt semantics.
			return &constValue{kind: constBigInt, bigint: new(big.Int).Quo(a, b)}
		case "%":
			if b.Sign() == 0 {
				return nil
			}
			// Remainder matching JS BigInt (sign follows dividend).
			return &constValue{kind: constBigInt, bigint: new(big.Int).Rem(a, b)}
		case "===":
			return &constValue{kind: constBool, b: a.Cmp(b) == 0}
		case "!==":
			return &constValue{kind: constBool, b: a.Cmp(b) != 0}
		case "<":
			return &constValue{kind: constBool, b: a.Cmp(b) < 0}
		case ">":
			return &constValue{kind: constBool, b: a.Cmp(b) > 0}
		case "<=":
			return &constValue{kind: constBool, b: a.Cmp(b) <= 0}
		case ">=":
			return &constValue{kind: constBool, b: a.Cmp(b) >= 0}
		// OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT operate on the operands'
		// raw script-number BYTES, not their numeric value — native big.Int
		// folding produces results that differ from the deployed script (e.g.
		// 255 << 1 is 254 on-chain, not 510; 255 & 1 aborts). Never fold them;
		// emit the opcode so runtime byte-array semantics govern. (See
		// packages/runar-go/anf_interpreter.go's anfEvalBinOp, which models the
		// same semantics for the interpreter.)
		case "&", "|", "^", "<<", ">>":
			return nil
		}
		return nil
	}

	// Boolean operations
	if left.kind == constBool && right.kind == constBool {
		switch op {
		case "&&":
			return &constValue{kind: constBool, b: left.b && right.b}
		case "||":
			return &constValue{kind: constBool, b: left.b || right.b}
		case "===":
			return &constValue{kind: constBool, b: left.b == right.b}
		case "!==":
			return &constValue{kind: constBool, b: left.b != right.b}
		}
		return nil
	}

	// String (ByteString) operations
	if left.kind == constString && right.kind == constString {
		switch op {
		case "+":
			if !isValidHex(left.s) || !isValidHex(right.s) {
				return nil
			}
			return &constValue{kind: constString, s: left.s + right.s}
		// F-160: OP_EQUAL compares the DECODED bytes and hex decoding ignores
		// case, so 'aa' === 'AA' is true on-chain.
		case "===":
			return &constValue{kind: constBool, b: hexEqual(left.s, right.s)}
		case "!==":
			return &constValue{kind: constBool, b: !hexEqual(left.s, right.s)}
		}
		return nil
	}

	// Cross-type equality
	if op == "===" {
		return &constValue{kind: constBool, b: false}
	}
	if op == "!==" {
		return &constValue{kind: constBool, b: true}
	}

	return nil
}

var hexRegexp = regexp.MustCompile(`^[0-9a-fA-F]*$`)

func isValidHex(s string) bool {
	return hexRegexp.MatchString(s)
}

// hexEqual compares two ByteString literals as bytes: case-insensitively when
// both are hex, by exact text otherwise.
func hexEqual(a, b string) bool {
	if isValidHex(a) && isValidHex(b) {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// ---------------------------------------------------------------------------
// Unary operation evaluation
// ---------------------------------------------------------------------------

func evalUnaryOp(op string, operand *constValue) *constValue {
	if operand.kind == constBool {
		switch op {
		case "!":
			return &constValue{kind: constBool, b: !operand.b}
		}
		return nil
	}

	if operand.kind == constBigInt {
		switch op {
		case "-":
			return &constValue{kind: constBigInt, bigint: new(big.Int).Neg(operand.bigint)}
		// OP_INVERT flips the operand's script-number bytes, not native
		// big.Int.Not (two's-complement ~n). Never fold; emit the opcode so
		// runtime byte-array semantics govern.
		case "~":
			return nil
		case "!":
			return &constValue{kind: constBool, b: operand.bigint.Sign() == 0}
		}
		return nil
	}

	return nil
}

// ---------------------------------------------------------------------------
// Builtin call evaluation (pure math functions only)
// ---------------------------------------------------------------------------

func evalBuiltinCall(funcName string, args []*constValue) *constValue {
	// Only fold pure math builtins with bigint arguments
	bigArgs := make([]*big.Int, 0, len(args))
	for _, a := range args {
		if a.kind != constBigInt {
			return nil
		}
		bigArgs = append(bigArgs, a.bigint)
	}

	switch funcName {
	case "abs":
		if len(bigArgs) != 1 {
			return nil
		}
		return &constValue{kind: constBigInt, bigint: new(big.Int).Abs(bigArgs[0])}

	case "min":
		if len(bigArgs) != 2 {
			return nil
		}
		if bigArgs[0].Cmp(bigArgs[1]) < 0 {
			return &constValue{kind: constBigInt, bigint: new(big.Int).Set(bigArgs[0])}
		}
		return &constValue{kind: constBigInt, bigint: new(big.Int).Set(bigArgs[1])}

	case "max":
		if len(bigArgs) != 2 {
			return nil
		}
		if bigArgs[0].Cmp(bigArgs[1]) > 0 {
			return &constValue{kind: constBigInt, bigint: new(big.Int).Set(bigArgs[0])}
		}
		return &constValue{kind: constBigInt, bigint: new(big.Int).Set(bigArgs[1])}

	case "safediv":
		if len(bigArgs) != 2 || bigArgs[1].Sign() == 0 {
			return nil
		}
		return &constValue{kind: constBigInt, bigint: new(big.Int).Quo(bigArgs[0], bigArgs[1])}

	case "safemod":
		if len(bigArgs) != 2 || bigArgs[1].Sign() == 0 {
			return nil
		}
		return &constValue{kind: constBigInt, bigint: new(big.Int).Rem(bigArgs[0], bigArgs[1])}

	case "clamp":
		if len(bigArgs) != 3 {
			return nil
		}
		// The script is `<val> <lo> OP_MAX <hi> OP_MIN`: min(max(val, lo), hi).
		// That differs from `val < lo ? lo : ...` once lo > hi (N-029).
		val, lo, hi := bigArgs[0], bigArgs[1], bigArgs[2]
		m := val
		if lo.Cmp(m) > 0 {
			m = lo
		}
		if hi.Cmp(m) < 0 {
			m = hi
		}
		return &constValue{kind: constBigInt, bigint: new(big.Int).Set(m)}

	case "sign":
		if len(bigArgs) != 1 {
			return nil
		}
		switch bigArgs[0].Sign() {
		case 1:
			return &constValue{kind: constBigInt, bigint: big.NewInt(1)}
		case -1:
			return &constValue{kind: constBigInt, bigint: big.NewInt(-1)}
		default:
			return &constValue{kind: constBigInt, bigint: big.NewInt(0)}
		}

	case "pow":
		if len(bigArgs) != 2 {
			return nil
		}
		base, exp := bigArgs[0], bigArgs[1]
		// Decline outside the domain the emitted script GUARANTEES and
		// ENFORCES (codegen/stack.go#lowerPow: 0 <= exp <= 32, the number of
		// unrolled conditional multiplies). The old bound was 256, which
		// folded exponents the script CLAMPED to 32 — so for 33 <= exp <= 256
		// the fold-ON and fold-OFF scripts accepted mutually exclusive inputs
		// (R-169, the pow half).
		if exp.Sign() < 0 || exp.Cmp(big.NewInt(powFoldExponentLimit)) > 0 {
			return nil
		}
		result := big.NewInt(1)
		e := exp.Int64()
		for i := int64(0); i < e; i++ {
			result.Mul(result, base)
		}
		return &constValue{kind: constBigInt, bigint: result}

	case "mulDiv":
		if len(bigArgs) != 3 || bigArgs[2].Sign() == 0 {
			return nil
		}
		tmp := new(big.Int).Mul(bigArgs[0], bigArgs[1])
		return &constValue{kind: constBigInt, bigint: new(big.Int).Quo(tmp, bigArgs[2])}

	case "percentOf":
		if len(bigArgs) != 2 {
			return nil
		}
		tmp := new(big.Int).Mul(bigArgs[0], bigArgs[1])
		return &constValue{kind: constBigInt, bigint: new(big.Int).Quo(tmp, big.NewInt(10000))}

	case "sqrt":
		if len(bigArgs) != 1 {
			return nil
		}
		n := bigArgs[0]
		if n.Sign() < 0 {
			return nil
		}
		// Decline outside the domain the emitted script GUARANTEES and ENFORCES
		// (codegen/stack.go lowerSqrt): n >= 0 and n encodable in <= 62 script
		// bytes, i.e. n < 2^495. Outside it the compiled script aborts, so
		// folding to a value here would make sqrt(k) mean one thing folded and
		// another executed — R-169 at the other end of the domain.
		if n.BitLen() > 495 {
			return nil
		}
		if n.Sign() == 0 {
			return &constValue{kind: constBigInt, bigint: big.NewInt(0)}
		}
		return &constValue{kind: constBigInt, bigint: new(big.Int).Sqrt(n)}

	case "gcd":
		if len(bigArgs) != 2 {
			return nil
		}
		// The script runs at most gcdFoldIterations Euclid steps
		// (codegen/stack.go lowerGcd); if that is not enough it aborts
		// (F-0049). Decline, so the abort survives (N-029).
		a := new(big.Int).Abs(bigArgs[0])
		b := new(big.Int).Abs(bigArgs[1])
		for i := 0; i < gcdFoldIterations && b.Sign() != 0; i++ {
			a, b = b, new(big.Int).Rem(a, b)
		}
		if b.Sign() != 0 {
			return nil
		}
		return &constValue{kind: constBigInt, bigint: a}

	case "divmod":
		if len(bigArgs) != 2 || bigArgs[1].Sign() == 0 {
			return nil
		}
		return &constValue{kind: constBigInt, bigint: new(big.Int).Quo(bigArgs[0], bigArgs[1])}

	case "log2":
		if len(bigArgs) != 1 {
			return nil
		}
		n := bigArgs[0]
		// The script aborts for n <= 0 (N-103): decline, so the abort survives.
		if n.Sign() <= 0 {
			return nil
		}
		return &constValue{kind: constBigInt, bigint: big.NewInt(int64(n.BitLen() - 1))}

	case "bool":
		if len(bigArgs) != 1 {
			return nil
		}
		return &constValue{kind: constBool, b: bigArgs[0].Sign() != 0}
	}

	return nil
}

// ---------------------------------------------------------------------------
// Fold bindings
// ---------------------------------------------------------------------------

func foldBindings(bindings []ir.ANFBinding, env *constEnv) []ir.ANFBinding {
	result := make([]ir.ANFBinding, 0, len(bindings))
	for _, b := range bindings {
		folded := foldBinding(b, env)
		result = append(result, folded)
	}
	return result
}

func foldBinding(binding ir.ANFBinding, env *constEnv) ir.ANFBinding {
	foldedValue := foldValue(&binding.Value, env)

	// If the folded value is a load_const, register in the environment.
	//
	// A name may be bound more than once (reassignment, or a user local that
	// shares a compiler temp's name). The env must track the LATEST binding:
	// a rebinding to a non-constant drops the old constant, or later uses
	// would fold with a value the name no longer holds (N-064).
	//
	// N-397: an `@ref:<t>` alias (what `const x = 7n` lowers to) is not itself a
	// constant, but when its target currently holds one the alias holds the
	// same value, so later uses of the alias fold too. The binding stays an
	// alias; the prune removes it if the fold orphaned it.
	var cv *constValue
	if foldedValue.Kind == "load_const" {
		cv = anfValueToConst(foldedValue)
		if cv == nil && foldedValue.ConstString != nil && strings.HasPrefix(*foldedValue.ConstString, "@ref:") {
			cv = env.get(strings.TrimPrefix(*foldedValue.ConstString, "@ref:"))
		}
	}
	if cv != nil {
		env.set(binding.Name, cv)
	} else {
		env.remove(binding.Name)
	}

	result := ir.ANFBinding{Name: binding.Name, Value: *foldedValue}
	if binding.SourceLoc != nil {
		result.SourceLoc = binding.SourceLoc
	}
	return result
}

func anfValueToConst(v *ir.ANFValue) *constValue {
	if v.ConstBigInt != nil {
		return &constValue{kind: constBigInt, bigint: v.ConstBigInt}
	}
	if v.ConstBool != nil {
		return &constValue{kind: constBool, b: *v.ConstBool}
	}
	if v.ConstString != nil {
		// Skip @ref: aliases — they are binding references, not real constants
		if strings.HasPrefix(*v.ConstString, "@ref:") {
			return nil
		}
		return &constValue{kind: constString, s: *v.ConstString}
	}
	return nil
}

func constToANFValue(cv *constValue) ir.ANFValue {
	switch cv.kind {
	case constBigInt:
		return makeLoadConstInt(cv.bigint)
	case constBool:
		return makeLoadConstBool(cv.b)
	case constString:
		return makeLoadConstString(cv.s)
	}
	panic("unknown constValue kind")
}

// ---------------------------------------------------------------------------
// Fold a single value
// ---------------------------------------------------------------------------

func foldValue(value *ir.ANFValue, env *constEnv) *ir.ANFValue {
	switch value.Kind {
	case "load_const", "load_param", "load_prop":
		return value

	case "bin_op":
		leftConst := env.get(value.Left)
		rightConst := env.get(value.Right)
		if leftConst != nil && rightConst != nil {
			result := evalBinOp(value.Op, leftConst, rightConst)
			if result != nil {
				v := constToANFValue(result)
				return &v
			}
		}
		return value

	case "unary_op":
		operandConst := env.get(value.Operand)
		if operandConst != nil {
			result := evalUnaryOp(value.Op, operandConst)
			if result != nil {
				v := constToANFValue(result)
				return &v
			}
		}
		return value

	case "call":
		allConst := true
		for _, arg := range value.Args {
			if env.get(arg) == nil {
				allConst = false
				break
			}
		}
		if allConst {
			constArgs := make([]*constValue, len(value.Args))
			for i, arg := range value.Args {
				constArgs[i] = env.get(arg)
			}
			folded := evalBuiltinCall(value.Func, constArgs)
			if folded != nil {
				v := constToANFValue(folded)
				return &v
			}
		}
		return value

	case "method_call":
		return value

	case "if":
		// Fold both arms independently, ALWAYS — including when the condition
		// is a compile-time constant.
		//
		// This pass used to "optimise" a statically-known condition by blanking
		// the untaken arm (Else: nil) while LEAVING the `if` node itself in
		// place, and by propagating the taken arm's constants into the
		// enclosing env. Both halves were unsound:
		//
		//   * An arm is not a free-floating binding list — it carries a
		//     STACK-SHAPE CONTRACT that ANF lowering establishes and stack
		//     lowering depends on. For two or more branch-merged locals both
		//     arms end with the identical __merge$<i> result block, which is
		//     how lowerIf learns K and adopts the K results by name. Blanking
		//     one arm makes the merged-result count 0, the N>=2 name-matched
		//     reconcile cannot fire, and ONE stack slot is registered for K
		//     physical results — every post-branch operand then resolves one or
		//     more slots off. At K=2 that miscompiled SILENTLY: the deployed
		//     script accepted spends the source rejects and rejected spends the
		//     source accepts. At K=1 it surfaced as "value not found on stack",
		//     a compile-time rejection of source that compiles with folding
		//     disabled.
		//   * Propagating the taken arm's constants outward is only sound if
		//     the other arm is really gone. The `if` node survives this pass,
		//     so both arms are still emitted and either can run.
		//
		// Correct dead-arm elimination would have to delete the `if` and splice
		// the live arm into the parent, re-establishing the parent's shape.
		// That is a lowering-level rewrite, not a fold, so it does not live
		// here. The bytes given up are the statically-dead arm's ops, which
		// never execute.
		thenEnv := env.clone()
		elseEnv := env.clone()
		foldedThen := foldBindings(value.Then, thenEnv)
		foldedElse := foldBindings(value.Else, elseEnv)
		// N-064: a name either arm rebinds may hold the arm's value after the
		// if (that is how a branch reassigns a local), so the enclosing env's
		// constant for it is stale past this point.
		for n := range boundNames(value.Else, boundNames(value.Then, map[string]struct{}{})) {
			env.remove(n)
		}
		return &ir.ANFValue{
			Kind: "if",
			Cond: value.Cond,
			Then: foldedThen,
			Else: foldedElse,
			// The declared result list survives folding untouched: folding an
			// arm's bindings cannot change WHICH slots the arm leaves, and
			// dropping the list would silently return the `if` to the
			// single-result reconcile it was migrated off.
			Results: value.Results,
		}

	case "loop":
		// N-128: COPY the node, then replace the body. The previous form built a
		// fresh ANFValue from three hand-picked fields and silently dropped
		// StartRaw, Start and Step — so a loop that did not begin at 0, or that
		// counted down, came out of the folder as a zero-start step-1 loop and
		// the unroller computed a different number. Folding is ON by default, so
		// that was the user-facing path; `--disable-constant-folding` agreed with
		// every other tier, which is exactly why the fold-OFF goldens never saw
		// it. The reference tier has always used a spread here
		// (`{ ...value, body: foldedBody }`), which is the same thing this now
		// does: every field survives by construction, including any added later.
		//
		// N-064: the body runs once per iteration, so a name it rebinds holds
		// the entry constant only in iteration 0 — it is not a constant inside
		// the body, nor after the loop.
		rebound := boundNames(value.Body, map[string]struct{}{})
		bodyEnv := env.clone()
		for n := range rebound {
			bodyEnv.remove(n)
		}
		// F-0092: the iteration variable shadows any outer binding of the
		// same name inside the body (stack lowering resolves a body read of
		// it to the per-iteration slot), so an outer constant must not fold it.
		bodyEnv.remove(value.IterVar)
		foldedBody := foldBindings(value.Body, bodyEnv)
		for n := range rebound {
			env.remove(n)
		}
		folded := *value
		folded.Body = foldedBody
		return &folded

	case "assert", "update_prop", "get_state_script",
		"check_preimage", "deserialize_state",
		"add_output", "add_raw_output", "add_data_output":
		return value

	case "array_literal":
		// Not folded — elements are SSA refs, not compile-time constants.
		return value

	case "raw_script":
		// Opaque byte span — never folded. Bytes are byte-canonical and the
		// peephole optimizer treats it as a hard barrier.
		return value

	default:
		// Exhaustiveness guard. A silent fall-through here would return
		// the value unchanged when a new foldable kind is added, silently
		// missing the fold opportunity.
		panic(&ir.UnknownANFKindError{Kind: value.Kind, Location: "constant-fold.foldValue"})
	}
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// FoldConstants applies constant folding to an ANF program.
// It evaluates compile-time-known expressions and replaces them with
// load_const bindings. It does NOT run dead-binding elimination (F-303):
// FoldConstants is just `return foldConstantsOnly(program)` below. Any DCE a
// compiled program receives comes later and conditionally, from OptimizeEC's
// EC-gated cleanup (anf_optimize.go) — never from this pass.
func FoldConstants(program *ir.ANFProgram) *ir.ANFProgram {
	return foldConstantsOnly(program)
}

// FoldConstantsAndPrune is FoldConstants followed by removal of the operand
// bindings the fold orphaned (N-138).
//
// FoldConstants rewrites `t1 = -t0` to the constant `t1 = -1` but leaves
// `t0 = 1` in place, and stack lowering then pushes it and drops it again
// (`51 4f 7b 7c a0 77` for `a > -1n`). Only names that some binding referenced
// BEFORE folding are removal candidates, so a binding that was already dead is
// left exactly as it was. FoldConstants itself stays a pure rewrite.
func FoldConstantsAndPrune(program *ir.ANFProgram) *ir.ANFProgram {
	result := foldConstantsOnly(program)
	positional := positionalMethods(program)
	for i := range result.Methods {
		if positional[result.Methods[i].Name] {
			continue // F-0253
		}
		candidates := make(map[string]bool)
		for j := range program.Methods[i].Body {
			collectValueRefs(&program.Methods[i].Body[j].Value, candidates)
		}
		EliminateDeadBindingsAmong(&result.Methods[i], candidates)
	}
	return result
}

// foldConstantsOnly applies constant folding without dead binding elimination.
// Used by tests that want to inspect folded bindings before DCE.
func foldConstantsOnly(program *ir.ANFProgram) *ir.ANFProgram {
	result := *program
	result.Methods = make([]ir.ANFMethod, len(program.Methods))
	// F-0253: a fold drops reads of its operands, which moves the slots that a
	// positional asm() span pops. Those methods are not folded.
	positional := positionalMethods(program)
	for i, method := range program.Methods {
		if positional[method.Name] {
			result.Methods[i] = method
			continue
		}
		result.Methods[i] = foldMethod(&method)
	}
	return &result
}

// foldMethod folds a method's body. It copies the method wholesale and
// overwrites only Body — never re-enumerating ir.ANFMethod's fields.
//
// Enumerating them is how N-093 shipped: the rebuild listed 4 of 5 fields and
// silently dropped SigHashType, so a `@sighash` directive survived fold-OFF and
// vanished under the shipped fold-ON default. SigHashType was then `json:"-"`,
// so the cross-tier ANF comparison could not catch that class of loss (F-065
// put it on the wire since). Copy-then-overwrite makes a future sixth field unlosable by construction
// (the same shape frontend/expand_fixed_arrays.go already uses).
func foldMethod(method *ir.ANFMethod) ir.ANFMethod {
	env := newConstEnv()
	m := *method
	m.Body = foldBindings(method.Body, env)
	return m
}
