// Package codegen implements the Stack IR lowering and Bitcoin Script emission
// passes of the Rúnar Go compiler. It mirrors the TypeScript compiler's Pass 5
// (stack lowering) and Pass 6 (emit).
package codegen

import (
	"encoding/hex"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/icellan/runar/compilers/go/ir"
)

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const maxStackDepth = 800

// powExponentLimit is the largest exponent pow(base, exp) computes, and
// therefore the largest one the emitted script ACCEPTS — lowerPow unrolls
// exactly this many conditional multiplies and refuses anything outside
// 0 <= exp <= powExponentLimit. The same number lives in
// frontend/constant_fold.go (which must decline to fold outside it); they have
// to move together or pow means different things folded and executed (R-169).
const powExponentLimit = 32

// ---------------------------------------------------------------------------
// Stack IR types
// ---------------------------------------------------------------------------

// StackOp represents a single stack-machine operation.
type StackOp struct {
	Op         string             // "push", "dup", "swap", "roll", "pick", "drop", "opcode", "if", "nip", "over", "rot", "tuck", "placeholder", "raw_bytes"
	Value      PushValue          // for push ops
	Depth      int                // for roll/pick (informational)
	Code       string             // for opcode ops (e.g. "OP_ADD")
	Then       []StackOp          // for if ops
	Else       []StackOp          // for if ops
	ParamIndex int                // for placeholder ops — index into constructor params
	ParamName  string             // for placeholder ops — name of constructor param
	SourceLoc  *ir.SourceLocation // Debug: source location from ANF binding

	// raw_bytes — opaque opcode-byte span emitted verbatim by a raw_script
	// ANF node. Stack effect is declared via InArity / OutArity; the bytes
	// are never inspected and the peephole optimizer treats this op as a
	// hard barrier.
	RawBytes []byte
	InArity  int
	OutArity int

	// verify_code_part_len (R-095) — pin SIZE(_codePart) against the code
	// part's own DEPLOYED byte length. CodePartLenDelta is the deploy-time
	// byte growth of the template's OP_0 placeholders; CodePartLenExact says
	// whether that growth is fully type-determined or only a lower bound. The
	// pin is an equality either way (N-051): a non-exact pin's length field is
	// recorded as a codePartLenSlots entry the SDK fills at deploy time. Both
	// are resolved by pinCodePartLength once every method
	// has been lowered; the emitter back-patches the length itself.
	CodePartLenDelta int
	CodePartLenExact bool
}

// PushValue holds the typed value for a push operation.
type PushValue struct {
	Kind   string // "bigint", "bool", "bytes"
	BigInt *big.Int
	Bool   bool
	Bytes  []byte
}

// StackMethod is the stack-lowered form of a single contract method.
type StackMethod struct {
	Name          string
	Ops           []StackOp
	MaxStackDepth int
	// UsesCodePart is true if the unlocking script is prefixed with the
	// _codePart implicit parameter — needed for continuation builders OR
	// terminal methods that read variable-length (ByteString) state (issue
	// #100). Propagated to ABIMethod.UsesCodePart for the SDK.
	UsesCodePart bool
	// NeedsCodeSeparator is true if this method's lowering needs the
	// script-level OP_CODESEPARATOR the emitter places at offset 1 of the
	// locking script (R-010). Contract-level: true for every method of a
	// contract in which ANY method authenticates a `_codePart` witness.
	NeedsCodeSeparator bool
}

// ---------------------------------------------------------------------------
// State-property type classification
// ---------------------------------------------------------------------------

// numericStateTypeWidth returns the fixed byte width a numeric state-property
// type occupies in the state section, or 0 when the type is not numeric state.
//
// It is the single source of truth for BOTH sides of the state section: the
// READER (isNumericStateType, below) and the two state SERIALIZERS in
// lowerGetStateScript / lowerAddOutput. Those serializers used to carry their
// own literal `prop.Type == "bigint"` test and drifted from this list when
// e06f8c2c widened only the reader for RabinSig / RabinPubKey — a writer that
// emits a value's minimal script-number encoding into a section the reader
// splits at a fixed width builds a continuation its own script cannot re-read.
func numericStateTypeWidth(t string) int {
	switch t {
	// RabinSig and RabinPubKey are bigint aliases and share the 8-byte layout.
	case "bigint", "RabinSig", "RabinPubKey":
		return 8
	case "boolean":
		return 1
	}
	return 0
}

// isNumericStateType reports whether a state-property type is stored on the
// stack as a Script number and therefore requires OP_BIN2NUM after extraction
// from the scriptCode.
func isNumericStateType(t string) bool {
	return numericStateTypeWidth(t) > 0
}

// isVariableLengthStateType reports whether a state-property type is stored
// with a Bitcoin push-data length prefix and therefore requires the
// `emitPushDataDecode` helper instead of a fixed OP_SPLIT. Sig and
// SigHashPreimage are variable-length byte strings in the same shape as
// ByteString.
func isVariableLengthStateType(t string) bool {
	switch t {
	case "ByteString", "Sig", "SigHashPreimage":
		return true
	}
	return false
}

// fixedWidthStateBytes is the declared byte width of a fixed-width byte type
// (N-045), or 0 for every other type. MUST match the reader's size table in
// lowerDeserializeState and the shared STATE_FIELD_WIDTHS table. Also the
// width table of the #180 / #213 parameter entry gate.
// FixedWidthValueBytes exports fixedWidthStateBytes for the constructorArgs
// value check (F-101): the same widths a baked value of these types must have.
func FixedWidthValueBytes(t string) int { return fixedWidthStateBytes(t) }

func fixedWidthStateBytes(t string) int {
	switch t {
	case "PubKey":
		return 33
	case "Addr", "Ripemd160":
		return 20
	case "Sha256":
		return 32
	case "Point", "P256Point":
		return 64
	case "P384Point":
		return 96
	}
	return 0
}

// ---------------------------------------------------------------------------
// #180 / #213 / D13: which public-method parameters get a width gate
// ---------------------------------------------------------------------------

// pubKeyVerifyFuncs are the built-ins that consume a PubKey's bytes without
// copying them anywhere: a signature check, or a fixed-width digest.
var pubKeyVerifyFuncs = map[string]bool{"checkSig": true, "checkMultiSig": true, "hash160": true}

// flattenBindings returns every binding reachable from bs in pre-order,
// nested if arms and loop bodies included.
func flattenBindings(bs []ir.ANFBinding, out []ir.ANFBinding) []ir.ANFBinding {
	for _, b := range bs {
		out = append(out, b)
		switch b.Value.Kind {
		case "if":
			out = flattenBindings(b.Value.Then, out)
			out = flattenBindings(b.Value.Else, out)
		case "loop":
			out = flattenBindings(b.Value.Body, out)
		}
	}
	return out
}

// directRefs returns the temps a value reads DIRECTLY (nested arms are
// visited as their own bindings by flattenBindings). Every kind is listed: a
// new ANF kind must be added here, in all seven tiers and in the Lean model
// (directRefs).
func directRefs(v *ir.ANFValue) []string {
	switch v.Kind {
	case "load_const":
		if v.ConstString != nil && strings.HasPrefix(*v.ConstString, "@ref:") {
			return []string{(*v.ConstString)[5:]}
		}
		return nil
	case "bin_op":
		return []string{v.Left, v.Right}
	case "unary_op":
		return []string{v.Operand}
	case "call":
		return v.Args
	case "method_call":
		return append([]string{v.Object}, v.Args...)
	case "if":
		return []string{v.Cond}
	case "assert", "update_prop":
		return []string{v.ValueRef}
	case "check_preimage", "deserialize_state":
		return []string{v.Preimage}
	case "add_output":
		refs := append([]string{v.Satoshis}, v.StateValues...)
		return append(refs, v.Preimage)
	case "add_raw_output", "add_data_output":
		return []string{v.Satoshis, v.ScriptBytes}
	case "array_literal":
		return v.Elements
	case "load_param", "load_prop", "get_state_script", "loop", "raw_script":
		return nil
	}
	return nil
}

// collectValueTails returns the names of the bindings whose value flows OUT
// of a body without being referenced: the last binding of the method body (a
// private helper's return value) and of every nested if arm and loop body (an
// arm's value, e.g. a ternary). Such a temp has no direct reference to
// inspect, so it counts as an "other use" (fail closed).
func collectValueTails(bs []ir.ANFBinding, out map[string]bool) map[string]bool {
	if out == nil {
		out = map[string]bool{}
	}
	if len(bs) > 0 {
		out[bs[len(bs)-1].Name] = true
	}
	for _, b := range bs {
		switch b.Value.Kind {
		case "if":
			collectValueTails(b.Value.Then, out)
			collectValueTails(b.Value.Else, out)
		case "loop":
			collectValueTails(b.Value.Body, out)
		}
	}
	return out
}

// onlyVerifiedTemp (D13): does the temp name (defined in a method whose
// flattened body is body) only ever reach pubKeyVerifyFuncs — directly,
// through an @ref: alias, an array literal, or a private helper's parameter?
// Any other use (cat, comparison, output, state write, another built-in, ...)
// answers false, and so does a temp in tails (it leaves its body as an arm's
// or a helper's value; see collectValueTails). A name already on onPath
// (branch merges re-bind locals by name) is a cycle and answers false, as
// the Lean model's fuel-bounded walk does.
func onlyVerifiedTemp(name string, body []ir.ANFBinding, tails map[string]bool, privateMethods map[string]*ir.ANFMethod, onPath map[string]bool) bool {
	if tails[name] {
		return false
	}
	if onPath[name] {
		return false
	}
	onPath[name] = true
	defer delete(onPath, name)
	for i := range body {
		b := &body[i]
		v := &b.Value
		uses := false
		for _, r := range directRefs(v) {
			if r == name {
				uses = true
				break
			}
		}
		if !uses {
			continue
		}
		switch {
		case v.Kind == "call":
			if pubKeyVerifyFuncs[v.Func] {
				continue
			}
			return false
		case v.Kind == "load_const" || v.Kind == "array_literal":
			if onlyVerifiedTemp(b.Name, body, tails, privateMethods, onPath) {
				continue
			}
			return false
		case v.Kind == "method_call" && v.Object != name:
			pm, ok := privateMethods[v.Method]
			if !ok {
				return false
			}
			for j, a := range v.Args {
				if a != name {
					continue
				}
				if j >= len(pm.Params) || !onlyVerifiedParam(pm.Params[j].Name, pm, privateMethods) {
					return false
				}
			}
			continue
		}
		return false
	}
	return true
}

// onlyVerifiedParam: every load_param pname in m's body satisfies
// onlyVerifiedTemp.
func onlyVerifiedParam(pname string, m *ir.ANFMethod, privateMethods map[string]*ir.ANFMethod) bool {
	body := flattenBindings(m.Body, nil)
	tails := collectValueTails(m.Body, nil)
	for _, b := range body {
		if b.Value.Kind == "load_param" && b.Value.Name == pname &&
			!onlyVerifiedTemp(b.Name, body, tails, privateMethods, map[string]bool{}) {
			return false
		}
	}
	return true
}

// paramNeedsWidthGate is THE #180 / #213 / D13 rule (spec/type-system.md,
// "Fixed-width parameters"): a public method's parameter is width-gated at
// entry iff its type is fixed-width (fixedWidthStateBytes), except a PubKey
// whose value only ever reaches checkSig / checkMultiSig / hash160. That
// exemption keeps a plain P2PKH on its standard template; OP_CHECKSIG and the
// 20-byte digest consume such a key without copying its bytes anywhere. A
// raw_script (asm) takes its operands by stack position, so one with inputs
// that the method reaches ends the exemption for all its keys (F-0408). Sig
// is never gated (variable-width DER). Mirrored by paramWidthGate? in
// runar-verification/RunarVerification/Pipeline.lean and by the TS reference
// (paramNeedsWidthGate in packages/runar-compiler/src/passes/05-stack-lower.ts).
func paramNeedsWidthGate(name, t string, method *ir.ANFMethod, privateMethods map[string]*ir.ANFMethod) bool {
	if fixedWidthStateBytes(t) == 0 {
		return false
	}
	if t == "PubKey" {
		return !onlyVerifiedParam(name, method, privateMethods) || reachesRawScriptInput(method, privateMethods)
	}
	return true
}

// reachesRawScriptInput reports whether m, or a private method it reaches
// through calls, holds a raw_script that takes a stack operand.
func reachesRawScriptInput(m *ir.ANFMethod, privateMethods map[string]*ir.ANFMethod) bool {
	seen := map[string]bool{}
	for work := []*ir.ANFMethod{m}; len(work) > 0; {
		body := flattenBindings(work[len(work)-1].Body, nil)
		work = work[:len(work)-1]
		for _, b := range body {
			if b.Value.Kind == "raw_script" && b.Value.InArity > 0 {
				return true
			}
			if b.Value.Kind != "method_call" || seen[b.Value.Method] {
				continue
			}
			if callee, ok := privateMethods[b.Value.Method]; ok {
				seen[b.Value.Method] = true
				work = append(work, callee)
			}
		}
	}
	return false
}

// keyHolder is a method a PubKey parameter's value may be live in, with the
// names that may hold it there.
type keyHolder struct {
	m     *ir.ANFMethod
	names map[string]bool
}

// keyWalk is the state of hiddenKeyUse.
type keyWalk struct {
	privateMethods map[string]*ir.ANFMethod
	properties     []ir.ANFProperty
	method         *ir.ANFMethod
	key            string
	reached        []keyHolder
	// anywhere: the holding names over all methods, i.e. what an undeclared
	// read may find.
	anywhere  map[string]bool
	returning map[string]bool
	changed   bool
}

func (w *keyWalk) add(set map[string]bool, name string) {
	if !set[name] {
		set[name] = true
		w.changed = true
	}
}

func (w *keyWalk) reach(m *ir.ANFMethod) map[string]bool {
	for _, r := range w.reached {
		if r.m == m {
			return r.names
		}
	}
	names := map[string]bool{}
	w.reached = append(w.reached, keyHolder{m, names})
	w.changed = true
	return names
}

// readHolds: does a load_param / load_prop in m yield the key?
func (w *keyWalk) readHolds(v *ir.ANFValue, m *ir.ANFMethod, names map[string]bool) bool {
	if v.Kind == "load_prop" {
		for _, p := range w.properties {
			if p.Name == v.Name {
				return !p.Readonly && w.anywhere[v.Name]
			}
		}
	}
	for _, p := range m.Params {
		if p.Name == v.Name {
			return names[v.Name] || (m == w.method && v.Name == w.key)
		}
	}
	if w.outerHolds(v.Name) {
		w.add(names, v.Name)
	}
	return names[v.Name]
}

// outerHolds: may a slot some other method named name, or a hidden one
// (__param_k, k#@1), hold the key?
func (w *keyWalk) outerHolds(name string) bool {
	slot, _, _ := strings.Cut(name, "#")
	slot = strings.TrimPrefix(slot, "__param_")
	return slot == w.key || w.anywhere[slot] || w.anywhere[name]
}

// refHolds: does the operand ref in m yield the key?
func (w *keyWalk) refHolds(ref string, m *ir.ANFMethod, names map[string]bool) bool {
	return names[ref] || (w.outerHolds(ref) &&
		(strings.Contains(ref, "#") || !leavesSlot(ref, m, w.privateMethods, map[[2]string]bool{})))
}

func (w *keyWalk) refsHold(v *ir.ANFValue, m *ir.ANFMethod, names map[string]bool) bool {
	for _, r := range directRefs(v) {
		if w.refHolds(r, m, names) {
			return true
		}
	}
	return false
}

// tailHolds: does the last binding of bs, its value, hold the key?
func (w *keyWalk) tailHolds(bs []ir.ANFBinding, m *ir.ANFMethod, names map[string]bool) bool {
	return len(bs) > 0 && w.refHolds(bs[len(bs)-1].Name, m, names)
}

// leavesSlot: does every binding of name in m leave a stack slot of that name?
// One that leaves none (an assert, an array literal, a call of a helper without
// a result) still satisfies the IR scope rule, and an operand naming it then
// finds an outer slot. A name no binding of m has is a parameter or a loop
// iterator, which has a slot. seen holds the names already being checked.
func leavesSlot(name string, m *ir.ANFMethod, privateMethods map[string]*ir.ANFMethod, seen map[[2]string]bool) bool {
	id := [2]string{m.Name, name}
	if seen[id] {
		return true
	}
	seen[id] = true
	tail := func(bs []ir.ANFBinding, of *ir.ANFMethod) bool {
		return len(bs) > 0 && leavesSlot(bs[len(bs)-1].Name, of, privateMethods, seen)
	}
	for _, b := range flattenBindings(m.Body, nil) {
		if b.Name != name {
			continue
		}
		v := &b.Value
		leaves := true
		switch v.Kind {
		case "load_const":
			for _, r := range directRefs(v) {
				leaves = leaves && leavesSlot(r, m, privateMethods, seen)
			}
		case "call":
			leaves = v.Func != "assert" && v.Func != "exit" && v.Func != "super"
		case "if":
			leaves = len(v.Results) == 0 && tail(v.Then, m) && tail(v.Else, m)
		case "method_call":
			callee, ok := privateMethods[v.Method]
			leaves = ok && tail(callee.Body, callee)
		case "raw_script":
			leaves = v.OutArity == 1
		case "assert", "update_prop", "deserialize_state", "array_literal", "loop":
			leaves = false
		}
		if !leaves {
			return false
		}
	}
	return true
}

// block makes one pass over bs and returns the name of the first binding that
// uses the key.
func (w *keyWalk) block(bs []ir.ANFBinding, m *ir.ANFMethod, names map[string]bool) (string, bool) {
	for i := range bs {
		b := &bs[i]
		v := &b.Value
		holds := false
		callee, isPrivate := w.privateMethods[v.Method]
		switch {
		case v.Kind == "load_param" || v.Kind == "load_prop":
			holds = w.readHolds(v, m, names)
		case v.Kind == "load_const" || v.Kind == "array_literal":
			holds = w.refsHold(v, m, names)
		case v.Kind == "method_call" && !names[v.Object] && isPrivate:
			calleeNames := w.reach(callee)
			for j := 0; j < len(v.Args) && j < len(callee.Params); j++ {
				if w.refHolds(v.Args[j], m, names) {
					w.add(calleeNames, callee.Params[j].Name)
					w.add(w.anywhere, callee.Params[j].Name)
				}
			}
			holds = w.returning[callee.Name]
		case v.Kind == "get_state_script":
			for _, p := range w.properties {
				if !p.Readonly && w.anywhere[p.Name] {
					return b.Name, true
				}
			}
		case v.Kind == "call" && pubKeyVerifyFuncs[v.Func]:
		case w.refsHold(v, m, names):
			return b.Name, true
		}
		switch v.Kind {
		case "if":
			for _, arm := range [][]ir.ANFBinding{v.Then, v.Else} {
				if use, found := w.block(arm, m, names); found {
					return use, true
				}
			}
			holds = w.tailHolds(v.Then, m, names) || w.tailHolds(v.Else, m, names)
		case "loop":
			if use, found := w.block(v.Body, m, names); found {
				return use, true
			}
			holds = w.tailHolds(v.Body, m, names)
		}
		if holds {
			w.add(names, b.Name)
			w.add(w.anywhere, b.Name)
		}
	}
	return "", false
}

// hiddenKeyUse (F-0408) finds the first use of a PubKey parameter that
// paramNeedsWidthGate does not see.
//
// The gate follows load_param bindings, which is how every frontend reads a
// parameter. --ir input can also name the parameter's slot directly, or read
// it through a name some method on the way gave it (an inlined helper's
// undeclared load_param finds whatever slot carries that name). This walk
// follows the key by name through every method it reaches and ignores order and
// rebinding, so it can see too many uses, never too few.
//
// A key named like a mutable property waits under __param_<name> (issue #130),
// so there the name itself means the state slot, not the key.
func hiddenKeyUse(method *ir.ANFMethod, key string, privateMethods map[string]*ir.ANFMethod, properties []ir.ANFProperty) (useMethod, binding string, found bool) {
	names, anywhere := map[string]bool{key: true}, map[string]bool{key: true}
	for _, p := range properties {
		if p.Name == key && !p.Readonly {
			delete(names, key)
			delete(anywhere, key)
		}
	}
	w := &keyWalk{
		privateMethods: privateMethods,
		properties:     properties,
		method:         method,
		key:            key,
		reached:        []keyHolder{{method, names}},
		anywhere:       anywhere,
		returning:      map[string]bool{},
		changed:        true,
	}
	for w.changed {
		w.changed = false
		for i := 0; i < len(w.reached); i++ {
			r := w.reached[i]
			if use, ok := w.block(r.m.Body, r.m, r.names); ok {
				return r.m.Name, use, true
			}
			if w.tailHolds(r.m.Body, r.m, r.names) {
				w.add(w.returning, r.m.Name)
			}
		}
	}
	return "", "", false
}

// CheckIRPubKeyWidthGates (F-0408) refuses an --ir program whose script leaves
// out the width gate of a PubKey parameter and still copies the parameter
// somewhere. Run on the ANF that was lowered, where the gate was decided. The
// source path does not run it: the frontends read a parameter's value through
// load_param. Shared diagnostic, 7 tiers.
func CheckIRPubKeyWidthGates(program *ir.ANFProgram) error {
	privateMethods := map[string]*ir.ANFMethod{}
	for i := range program.Methods {
		m := &program.Methods[i]
		if !m.IsPublic && m.Name != "constructor" {
			privateMethods[m.Name] = m
		}
	}
	for i := range program.Methods {
		m := &program.Methods[i]
		if !m.IsPublic || m.Name == "constructor" {
			continue
		}
		for _, p := range m.Params {
			if p.Type != "PubKey" || paramNeedsWidthGate(p.Name, p.Type, m, privateMethods) {
				continue
			}
			if useMethod, binding, found := hiddenKeyUse(m, p.Name, privateMethods, program.Properties); found {
				return fmt.Errorf("IR validation: method '%s': PubKey parameter '%s' is used by binding '%s' of method '%s' "+
					"outside checkSig / checkMultiSig / hash160, and is reached there by name, not through load_param of the parameter; "+
					"its width gate (#180/#213) would be left out", m.Name, p.Name, binding, useMethod)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Builtin function -> opcode mapping
// ---------------------------------------------------------------------------

var builtinOpcodes = map[string][]string{
	"sha256":        {"OP_SHA256"},
	"ripemd160":     {"OP_RIPEMD160"},
	"hash160":       {"OP_HASH160"},
	"hash256":       {"OP_HASH256"},
	"checkSig":      {"OP_CHECKSIG"},
	"checkMultiSig": {"OP_CHECKMULTISIG"},
	"len":           {"OP_SIZE"},
	"cat":           {"OP_CAT"},
	"num2bin":       {"OP_NUM2BIN"},
	"bin2num":       {"OP_BIN2NUM"},
	"abs":           {"OP_ABS"},
	"min":           {"OP_MIN"},
	"max":           {"OP_MAX"},
	"within":        {"OP_WITHIN"},
	"split":         {"OP_SPLIT"},
	"left":          {"OP_SPLIT", "OP_DROP"},
	"int2str":       {"OP_NUM2BIN"},
	"bool":          {"OP_0NOTEQUAL"},
	"unpack":        {"OP_BIN2NUM"},
}

// ---------------------------------------------------------------------------
// Binary operator -> opcode mapping
// ---------------------------------------------------------------------------

var binopOpcodes = map[string][]string{
	"+":   {"OP_ADD"},
	"-":   {"OP_SUB"},
	"*":   {"OP_MUL"},
	"/":   {"OP_DIV"},
	"%":   {"OP_MOD"},
	"===": {"OP_NUMEQUAL"},
	"!==": {"OP_NUMEQUAL", "OP_NOT"},
	"<":   {"OP_LESSTHAN"},
	">":   {"OP_GREATERTHAN"},
	"<=":  {"OP_LESSTHANOREQUAL"},
	">=":  {"OP_GREATERTHANOREQUAL"},
	"&&":  {"OP_BOOLAND"},
	"||":  {"OP_BOOLOR"},
	"&":   {"OP_AND"},
	"|":   {"OP_OR"},
	"^":   {"OP_XOR"},
	"<<":  {"OP_LSHIFT"},
	">>":  {"OP_RSHIFT"},
}

// ---------------------------------------------------------------------------
// Unary operator -> opcode mapping
// ---------------------------------------------------------------------------

var unaryopOpcodes = map[string][]string{
	"!": {"OP_NOT"},
	"-": {"OP_NEGATE"},
	"~": {"OP_INVERT"},
}

// ---------------------------------------------------------------------------
// Stack map — tracks named values on the stack
// ---------------------------------------------------------------------------

type stackMap struct {
	slots []string // element is variable name or "" for anonymous
}

func newStackMap(initial []string) *stackMap {
	slots := make([]string, len(initial))
	copy(slots, initial)
	return &stackMap{slots: slots}
}

func (s *stackMap) depth() int {
	return len(s.slots)
}

func (s *stackMap) push(name string) {
	s.slots = append(s.slots, name)
}

func (s *stackMap) pop() string {
	if len(s.slots) == 0 {
		panic("stack underflow")
	}
	last := s.slots[len(s.slots)-1]
	s.slots = s.slots[:len(s.slots)-1]
	return last
}

// countNamedSlots counts how many slots carry each name. The stack model
// resolves a name to its SHALLOWEST slot, so a name held more than once has one
// live slot and the rest are dead residue — but they are all still "the name" to
// a set-membership test, which is what NEW-018 turned on. See the call site.
func countNamedSlots(s *stackMap) map[string]int {
	counts := make(map[string]int, s.depth())
	for i := 0; i < s.depth(); i++ {
		if name := s.peekAtDepth(i); name != "" {
			counts[name]++
		}
	}
	return counts
}

// dropDepthsFor resolves the depths to drop for a multiset of names, taking the
// SHALLOWEST occurrences of a name listed more than once — the shallowest slot
// is the live one, and it is the one the sibling arm consumed. Returned
// deepest-first so removing a deeper slot does not shift a shallower one. For a
// name listed once this is exactly findDepth, which also resolves shallowest.
func dropDepthsFor(s *stackMap, names []string) []int {
	need := make(map[string]int, len(names))
	for _, n := range names {
		need[n]++
	}
	depths := make([]int, 0, len(names))
	for d := 0; d < s.depth(); d++ {
		name := s.peekAtDepth(d)
		if name == "" {
			continue
		}
		if need[name] > 0 {
			depths = append(depths, d)
			need[name]--
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(depths)))
	return depths
}

// findDepth returns the distance from the top of the stack to the named value.
// 0 = top of stack. Returns -1 if not found.
func (s *stackMap) findDepth(name string) int {
	for i := len(s.slots) - 1; i >= 0; i-- {
		if s.slots[i] == name {
			return len(s.slots) - 1 - i
		}
	}
	return -1
}

func (s *stackMap) has(name string) bool {
	for _, slot := range s.slots {
		if slot == name {
			return true
		}
	}
	return false
}

// count returns how many slots carry the given name (F-0165).
func (s *stackMap) count(name string) int {
	n := 0
	for _, slot := range s.slots {
		if slot == name {
			n++
		}
	}
	return n
}

func (s *stackMap) removeAtDepth(depthFromTop int) string {
	index := len(s.slots) - 1 - depthFromTop
	if index < 0 || index >= len(s.slots) {
		panic(fmt.Sprintf("invalid stack depth: %d", depthFromTop))
	}
	removed := s.slots[index]
	s.slots = append(s.slots[:index], s.slots[index+1:]...)
	return removed
}

func (s *stackMap) peekAtDepth(depthFromTop int) string {
	index := len(s.slots) - 1 - depthFromTop
	if index < 0 || index >= len(s.slots) {
		panic(fmt.Sprintf("invalid stack depth: %d", depthFromTop))
	}
	return s.slots[index]
}

func (s *stackMap) renameAtDepth(depthFromTop int, newName string) {
	idx := len(s.slots) - 1 - depthFromTop
	if idx < 0 || idx >= len(s.slots) {
		panic(fmt.Sprintf("invalid stack depth for rename: %d", depthFromTop))
	}
	s.slots[idx] = newName
}

func (s *stackMap) clone() *stackMap {
	slots := make([]string, len(s.slots))
	copy(slots, s.slots)
	return &stackMap{slots: slots}
}

func (s *stackMap) swap() {
	n := len(s.slots)
	if n < 2 {
		panic("stack underflow on swap")
	}
	s.slots[n-1], s.slots[n-2] = s.slots[n-2], s.slots[n-1]
}

func (s *stackMap) dup() {
	if len(s.slots) < 1 {
		panic("stack underflow on dup")
	}
	s.slots = append(s.slots, s.slots[len(s.slots)-1])
}

// debugSlots renders the slot names (bottom -> top) for error messages.
func (s *stackMap) debugSlots() string {
	return strings.Join(s.slots, ", ")
}

// namedSlots returns the set of all non-empty slot names.
func (s *stackMap) namedSlots() map[string]bool {
	names := make(map[string]bool)
	for _, slot := range s.slots {
		if slot != "" {
			names[slot] = true
		}
	}
	return names
}

// ---------------------------------------------------------------------------
// Use analysis — determine last-use sites for each variable
// ---------------------------------------------------------------------------

// computeLastUsesWithArrays is computeLastUses seeded with the array_literal
// metadata of an ENCLOSING scope (F-081): an if-arm or loop body can consume
// an array declared before it, and its own bindings do not contain that
// array_literal. Without the seed an element reached only through the outer
// array had no last-use here and was consumed at its first read.
func computeLastUsesWithArrays(bindings []ir.ANFBinding, inheritedArrays map[string][]string) map[string]int {
	lastUse := make(map[string]int)
	// Pre-scan: map each array_literal binding to its element refs. Used to
	// propagate last-use across the array indirection (the array binding is
	// pure metadata in lowerArrayLiteral, so its elements must remain live
	// until the array's consumer, not until the array_literal binding itself).
	arrayElems := make(map[string][]string, len(inheritedArrays))
	for name, elems := range inheritedArrays {
		arrayElems[name] = elems
	}
	// Followed in binding order: a name bound to a second array keeps the first
	// one's elements alive for the reads before that.
	for i, binding := range bindings {
		// array_literal is metadata-only — do NOT advance its elements'
		// last-use to here; defer to the array's consumer.
		if binding.Value.Kind == "array_literal" {
			arrayElems[binding.Name] = append([]string(nil), binding.Value.Elements...)
			continue
		}
		if target, ok := refTarget(&binding.Value); ok {
			// F-081: `const sigs = [a, b]` lowers to `t = array_literal` plus
			// the alias `sigs = @ref:t`, and checkMultiSig reads the ALIAS.
			// Without following it the elements got no last-use at all and
			// were consumed at the first checkMultiSig, so a second read failed.
			if elems, ok := arrayElems[target]; ok {
				arrayElems[binding.Name] = elems
			}
		}
		refs := collectRefs(&binding.Value)
		for _, ref := range refs {
			lastUse[ref] = i
			if elems, ok := arrayElems[ref]; ok {
				for _, e := range elems {
					lastUse[e] = i
				}
			}
		}
	}
	return lastUse
}

// refTarget returns the name an "@ref:<name>" load_const reads.
func refTarget(v *ir.ANFValue) (string, bool) {
	if v.Kind != "load_const" || v.ConstString == nil {
		return "", false
	}
	return strings.CutPrefix(*v.ConstString, "@ref:")
}

// collectDeepBindingNames collects every binding name defined anywhere in a
// binding sequence, recursing into nested if-branches and loop bodies. Used by
// lowerLoop to distinguish loop-internal (re)definitions from true outer-scope
// refs.
func collectDeepBindingNames(bindings []ir.ANFBinding) map[string]bool {
	names := make(map[string]bool)
	var walk func(bs []ir.ANFBinding)
	walk = func(bs []ir.ANFBinding) {
		for i := range bs {
			b := &bs[i]
			names[b.Name] = true
			switch b.Value.Kind {
			case "if":
				walk(b.Value.Then)
				walk(b.Value.Else)
			case "loop":
				walk(b.Value.Body)
			}
		}
	}
	walk(bindings)
	return names
}

// collectLoopCarriedRebinds returns the locals a loop body REBINDS and then
// READS AGAIN in the same iteration.
//
// computeLastUses maps a name to the MAXIMUM index that references it, so for
// a body like
//
//	t3   = acc + step     (index 1 — reads the value carried in)
//	acc  = @ref:t3        (index 2 — rebinds: renames t3's slot to `acc`)
//	t4   = wacc + acc     (index 3 — reads the value just rebound)
//
// `acc` gets last-use 3. Index 1 is therefore NOT a last use and copies (PICK)
// instead of consuming, leaving the incoming slot on the stack under the same
// name as the rebound one; index 3 then IS the last use, and findDepth
// resolves to the topmost match — so it consumes the UPDATED value and leaves
// the dead incoming one. The next iteration reads that dead slot, and every
// iteration recomputes from the pre-loop value:
// `for (let i = 0n; i < N; i++) { acc = acc + step; wacc = wacc + acc; }`
// produced `wacc = step*N` where the source says `step*N*(N+1)/2` — silently
// in a stateless contract, and as a permanently unspendable UTXO in a stateful
// one (the covenant commits to a continuation the SDK never builds). outerRefs
// does not cover it: `acc` is excluded there precisely because the body binds
// it.
//
// The value these names hold at the end of an iteration is live at the start of
// the next one, so lowerLoop protects them from consumption exactly like an
// outer ref. The incoming slot each rebinding shadows is left behind and
// drained with the rest of the frame at method exit — a name always resolves to
// its newest slot, so the reads stay correct.
//
// Both halves of the predicate are load-bearing:
//   - read BEFORE the first rebinding: the name is carried IN from the
//     enclosing scope, rather than being a body-private temp that merely
//     happens to be read after it is bound;
//   - read AFTER the last rebinding: without it the rebound value is dead at
//     the end of the iteration and consuming it is correct. This is what keeps
//     every shipped accumulator (`sum = sum + i`, `off = off + len`)
//     byte-for-byte unchanged.
//
// NESTED loops: the scan runs over flattenNestedLoopBodies(body), not over body
// itself. A name rebound only inside an INNER loop is bound at no top-level
// index of the outer body, so the raw scan classified it as neither an outer
// ref (collectDeepBindingNames excludes it — the body does bind it, deeply) nor
// a carried rebind, and the outer loop never marked it live. The inner loop's
// final iteration then consumed it, because usedAfterLoop asks the enclosing
// scope and the enclosing scope had not been told either, so every outer
// iteration restarted from the slot the previous one left behind:
// `for (i<2) { for (j<2) { acc = acc + step; wacc = wacc + acc; } }` with
// step = 3 produced `wacc = 24` where the source says 30. Splicing the inner
// body in at the loop's position preserves the read/rebind/read ordering the
// inner level already sees, so the outer level draws the same conclusion.
func collectLoopCarriedRebinds(body []ir.ANFBinding) map[string]bool {
	flat := flattenNestedLoopBodies(body)

	firstBind := make(map[string]int, len(flat))
	lastBind := make(map[string]int, len(flat))
	for i := range flat {
		name := flat[i].Name
		if _, ok := firstBind[name]; !ok {
			firstBind[name] = i
		}
		lastBind[name] = i
	}

	readBeforeBind := make(map[string]bool)
	readAfterBind := make(map[string]bool)
	for i := range flat {
		for _, ref := range collectRefs(&flat[i].Value) {
			if first, ok := firstBind[ref]; ok && i < first {
				readBeforeBind[ref] = true
			}
			if last, ok := lastBind[ref]; ok && i > last {
				readAfterBind[ref] = true
			}
		}
	}

	carried := make(map[string]bool)
	for ref := range readBeforeBind {
		if readAfterBind[ref] {
			carried[ref] = true
		}
	}
	return carried
}

// flattenNestedLoopBodies returns the binding sequence with every nested loop
// binding — and every if binding — replaced, in place, by its own (recursively
// flattened) body.
//
// Only collectLoopCarriedRebinds uses this, and only to order reads against
// rebindings. Neither replaced binding contributes a stack slot that predicate
// reasons about, so dropping it loses nothing; splicing the sub-body in at its
// position is what lets an enclosing loop see a rebinding one level down.
//
// if arms ARE spliced, in then ++ else order, even though they are
// alternatives rather than a sequence. The predicate asks only "is this name
// read, then rebound, then read again", and treating the arms as a sequence
// can only ADD names to the carried set, never remove one — conservative in
// the safe direction. Without it a local rebound ONLY inside an if arm was
// bound at no index the predicate could see: neither an outer ref
// (deepBodyBindingNames excludes it, since the body does bind it, deeply) nor
// a carried rebind. The loop consumed it and the next iteration had nothing to
// read, so `for (i<2) { if (i<5) { acc = acc + step; } wacc = wacc + acc; }`
// was REJECTED outright with `Value 'acc' not found on stack` — the loud face
// of the same gap the merged-local protection in lowerIf fixes silently at
// K>=2.
//
// The if binding itself is NOT re-appended after its arms. Appending it would
// count the arms' reads a second time at an index past every arm rebinding,
// making a local that BOTH arms rebind look "read after its last rebinding" —
// which protected a K=1 alias that must stay consumable.
//
// A body with no nested loop and no if is returned entry-for-entry unchanged,
// which is what makes this byte-neutral for every flat loop.
func flattenNestedLoopBodies(body []ir.ANFBinding) []ir.ANFBinding {
	nested := false
	for i := range body {
		if body[i].Value.Kind == "loop" || body[i].Value.Kind == "if" {
			nested = true
			break
		}
	}
	if !nested {
		return body
	}
	flat := make([]ir.ANFBinding, 0, len(body))
	for i := range body {
		switch body[i].Value.Kind {
		case "loop":
			flat = append(flat, flattenNestedLoopBodies(body[i].Value.Body)...)
		case "if":
			flat = append(flat, flattenNestedLoopBodies(body[i].Value.Then)...)
			flat = append(flat, flattenNestedLoopBodies(body[i].Value.Else)...)
		default:
			flat = append(flat, body[i])
		}
	}
	return flat
}

// nameFlow (F-0032) records which names a binding sequence reads and rebinds,
// path by path.
//
// The two arms of an `if` are alternatives: a rebinding in one arm only is not
// on every path, and a read in one arm does not see the other arm's rebinding.
// A loop body counts as run once, which gives the same three sets as running
// it any larger number of times; a loop with a zero count binds nothing (its
// reads are still counted, as collectRefs counts them).
type nameFlow struct {
	// readFirst: read on some path before that path rebinds the name.
	readFirst map[string]bool
	// alwaysBound: rebound on every path.
	alwaysBound map[string]bool
	// readLast: read on some path and not rebound after that read.
	readLast map[string]bool
}

// then appends the flow of the code that runs next.
func (f *nameFlow) then(next nameFlow) {
	for n := range next.readFirst {
		if !f.alwaysBound[n] {
			f.readFirst[n] = true
		}
	}
	for n := range next.alwaysBound {
		f.alwaysBound[n] = true
		delete(f.readLast, n)
	}
	for n := range next.readLast {
		f.readLast[n] = true
	}
}

func nameFlowOf(bindings []ir.ANFBinding) nameFlow {
	flow := nameFlow{map[string]bool{}, map[string]bool{}, map[string]bool{}}
	for i := range bindings {
		v := &bindings[i].Value
		switch v.Kind {
		case "if":
			cond := map[string]bool{v.Cond: true}
			flow.then(nameFlow{readFirst: cond, readLast: cond})
			t, e := nameFlowOf(v.Then), nameFlowOf(v.Else)
			for n := range e.readFirst {
				t.readFirst[n] = true
			}
			for n := range e.readLast {
				t.readLast[n] = true
			}
			for n := range t.alwaysBound {
				if !e.alwaysBound[n] {
					delete(t.alwaysBound, n)
				}
			}
			flow.then(t)
		case "loop":
			f := nameFlowOf(v.Body)
			if v.Count <= 0 {
				f.alwaysBound = nil
			}
			flow.then(f)
		default:
			refs := map[string]bool{}
			for _, ref := range collectRefs(v) {
				refs[ref] = true
			}
			flow.then(nameFlow{readFirst: refs, readLast: refs})
		}
		flow.then(nameFlow{alwaysBound: map[string]bool{bindings[i].Name: true}})
	}
	return flow
}

// lastRebinds gives, for each of names, the index of the last binding of
// bindings that rebinds it on every path, or -1 (F-0032).
func lastRebinds(names map[string]bool, bindings []ir.ANFBinding) map[string]int {
	last := make(map[string]int, len(names))
	if len(names) == 0 {
		return last
	}
	for n := range names {
		last[n] = -1
	}
	for i := range bindings {
		for n := range nameFlowOf(bindings[i : i+1]).alwaysBound {
			if names[n] {
				last[n] = i
			}
		}
	}
	return last
}

// lastReadsReachingEnd (F-0032) returns the names whose LAST read in a loop
// body can consume the value the lap ends with: the read is not followed by a
// rebinding on some path.
//
// The last-use map knows nothing past the end of the body, so that read ROLLs
// the slot away. When the next lap or the code after the loop still reads the
// name, it finds the slot of an EARLIER value under the same name:
// `for (i<2) { acc = step + i; w = w + acc; } assert(acc === e)` checked `e`
// against the value `acc` had before the loop, byte-identically in all seven
// tiers. lowerLoop keeps such a slot when the value is live at the end of the
// lap.
//
// `x + x` is left out: a name read by both operands is copied for each of them
// (operandConsume), so its slot survives anyway.
func lastReadsReachingEnd(body []ir.ANFBinding) map[string]bool {
	reaching := map[string]bool{}
	decided := map[string]bool{}
	for i := len(body) - 1; i >= 0; i-- {
		v := &body[i].Value
		f := nameFlowOf(body[i : i+1])
		for n := range f.readLast {
			if !decided[n] && !(v.Kind == "bin_op" && v.Left == v.Right) {
				reaching[n] = true
			}
		}
		for n := range f.alwaysBound {
			decided[n] = true
		}
		for _, n := range collectRefs(v) {
			decided[n] = true
		}
	}
	return reaching
}

// spanOutputSuffix marks an output of an asm() span that an inlined helper left
// on the stack.
const spanOutputSuffix = "#@asm"

const armOutputMessage = "an asm() span in an arm of an `if` leaves an output below a later value of that arm. " +
	"A conditional leaves at most one value, so the output would be dropped and a later " +
	"asm() span would pop the wrong operands. Let the arm end with the span, and give it one output."

// noteSpanPop: an asm() span popped the slot name.
func (ctx *loweringContext) noteSpanPop(name string) {
	if origin, inlined := ctx.slotOrigins[name]; inlined && name != "" {
		if origin == "" {
			return
		}
		name = origin
	}
	ctx.spanPops = append(ctx.spanPops, name)
}

// armSpanEffect describes an arm of an `if` in a method whose slots are read by
// position: the slots of the enclosing scope (parent) that its asm() spans
// popped, sorted, and how many span outputs it leaves.
func (ctx *loweringContext) armSpanEffect(parent *stackMap) ([]string, int) {
	var pops []string
	for _, n := range ctx.spanPops {
		if parent.count(n) > 0 {
			pops = append(pops, n)
		}
	}
	sort.Strings(pops)
	outputs := 0
	seen := map[string]bool{}
	for _, n := range ctx.slotNames() {
		if !seen[n] && ctx.isSpanOutput(n) {
			outputs += max(0, ctx.sm.count(n)-parent.count(n))
		}
		seen[n] = true
	}
	return pops, outputs
}

// refuseUnequalSpanEffects: OP_ENDIF needs the same slots from both arms. Where
// only one arm has an asm() span that pops a slot of the enclosing scope or
// leaves an output, the other would have to drop that slot or push a made-up
// output, and the next span would pop a value the source never put there. Refuse
// instead.
func (ctx *loweringContext) refuseUnequalSpanEffects(thenCtx, elseCtx *loweringContext) {
	thenPops, thenOutputs := thenCtx.armSpanEffect(ctx.sm)
	elsePops, elseOutputs := elseCtx.armSpanEffect(ctx.sm)
	if thenOutputs > 1 || elseOutputs > 1 {
		panic(armOutputMessage)
	}
	if thenOutputs != elseOutputs || !slices.Equal(thenPops, elsePops) {
		panic("the arms of an `if` have asm() spans with different effects on the stack: only one arm " +
			"leaves an output, or the arms pop different slots of the enclosing scope (a missing `else` " +
			"counts as an arm that does neither). The other path would get an operand the source does " +
			"not have. Give both arms spans with the same effect, or move the span out of the `if`.")
	}
	for _, n := range thenCtx.spanPops {
		ctx.noteSpanPop(n)
	}
	ctx.helperOutputs = max(thenCtx.helperOutputs, elseCtx.helperOutputs)
}

// addSpanOutput records that the slot name holds an output of an asm() span.
func (ctx *loweringContext) addSpanOutput(name string) {
	if ctx.spanOutputs == nil {
		ctx.spanOutputs = map[string]bool{}
	}
	ctx.spanOutputs[name] = true
}

// isSpanOutput reports whether the slot name holds an output of an asm() span.
func (ctx *loweringContext) isSpanOutput(name string) bool {
	return strings.HasSuffix(name, spanOutputSuffix) || ctx.spanOutputs[name]
}

// leavesSpanOutput reports whether the top slot, the result an `if` arm or a
// helper leaves, is a span output.
func (ctx *loweringContext) leavesSpanOutput() bool {
	return ctx.sm.depth() > 0 && ctx.isSpanOutput(ctx.sm.peekAtDepth(0))
}

// slotNames returns the slot names, bottom first.
func (ctx *loweringContext) slotNames() []string {
	names := make([]string, ctx.sm.depth())
	for i := range names {
		names[i] = ctx.sm.peekAtDepth(len(names) - 1 - i)
	}
	return names
}

// dropHelperLeftovers drops what an inlined helper leaves on the stack besides
// its result: an unread parameter or local. Everywhere else the method epilogue
// removes it, but an asm() span in the caller would pop it as if it were a
// value the caller computed. The outputs of a span in the helper stay: leaving
// them there is what the span declares.
//
// callerSlots are the slots below the helper's arguments when its body started.
// The body can consume some of them; what is left of them is still at the
// bottom, in the same order.
func (ctx *loweringContext) dropHelperLeftovers(callerSlots []string, resultOnTop bool) {
	slots := ctx.slotNames()
	own := 0
	for c := 0; own < len(slots); own++ {
		for c < len(callerSlots) && callerSlots[c] != slots[own] {
			c++
		}
		if c >= len(callerSlots) {
			break
		}
		c++
	}
	end := len(slots)
	if resultOnTop {
		end--
	}
	for i := own; i < end; i++ {
		depth, n := len(slots)-1-i, slots[i]
		if strings.HasSuffix(n, spanOutputSuffix) {
			continue
		}
		if ctx.isSpanOutput(n) {
			ctx.helperOutputs++
			ctx.sm.renameAtDepth(depth, fmt.Sprintf("%s#%d%s", n, ctx.helperOutputs, spanOutputSuffix))
		} else {
			ctx.dropSlotAtDepth(depth)
		}
	}
}

// refuseUnreadResult: the call or `if` b has just been lowered as a statement:
// refuse it when it left a value on top that nothing reads (a returned value
// that is not used, or the last local of a helper or an arm; ANF cannot tell the
// two apart). An `asm()` span would pop it as an operand. An output of a span is
// meant to stay.
func (ctx *loweringContext) refuseUnreadResult(b *ir.ANFBinding, lastUses map[string]int) {
	if !ctx.slotsReadByPosition || (b.Value.Kind != "method_call" && b.Value.Kind != "if") {
		return
	}
	if _, read := lastUses[b.Name]; read || ctx.sm.depth() == 0 || ctx.sm.peekAtDepth(0) != b.Name {
		return
	}
	if !ctx.leavesSpanOutput() {
		panic("nothing reads the value that a call or an `if` leaves here, and an asm() span in this method " +
			"pops its operands by position, so it could pop that value. To pass it to the span, assign it: " +
			"`const v = this.f(x);`. If not, remove the local that the called method or the arm ends with.")
	}
}

// dropSlotAtDepth physically removes the stack slot `depth` places below the
// top.
func (ctx *loweringContext) dropSlotAtDepth(depth int) {
	if depth == 0 {
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
		return
	}
	if depth == 1 {
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.removeAtDepth(1)
		return
	}
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(depth))})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "roll", Depth: depth})
	ctx.sm.pop()
	removed := ctx.sm.removeAtDepth(depth)
	ctx.sm.push(removed)
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
}

// containsRef reports whether refs holds want.
func containsRef(refs []string, want string) bool {
	for _, r := range refs {
		if r == want {
			return true
		}
	}
	return false
}

func collectRefs(value *ir.ANFValue) []string {
	var refs []string

	switch value.Kind {
	case "load_param":
		// Track param name so last-use analysis keeps the param on the stack
		// (via PICK) until its final load_param, then consumes it (via ROLL).
		refs = append(refs, value.Name)
	case "load_prop", "get_state_script":
		// no refs
	case "load_const":
		// load_const with @ref: values reference another binding
		if value.ConstString != nil && len(*value.ConstString) > 5 && (*value.ConstString)[:5] == "@ref:" {
			refs = append(refs, (*value.ConstString)[5:])
		}
	case "bin_op":
		refs = append(refs, value.Left, value.Right)
	case "unary_op":
		refs = append(refs, value.Operand)
	case "call":
		refs = append(refs, value.Args...)
	case "method_call":
		refs = append(refs, value.Object)
		refs = append(refs, value.Args...)
	case "if":
		refs = append(refs, value.Cond)
		for _, b := range value.Then {
			refs = append(refs, collectRefs(&b.Value)...)
		}
		for _, b := range value.Else {
			refs = append(refs, collectRefs(&b.Value)...)
		}
	case "loop":
		for _, b := range value.Body {
			refs = append(refs, collectRefs(&b.Value)...)
		}
	case "assert":
		refs = append(refs, value.ValueRef)
	case "update_prop":
		refs = append(refs, value.ValueRef)
	case "check_preimage":
		refs = append(refs, value.Preimage)
	case "deserialize_state":
		refs = append(refs, value.Preimage)
	case "add_output":
		refs = append(refs, value.Satoshis)
		refs = append(refs, value.StateValues...)
		if value.Preimage != "" {
			refs = append(refs, value.Preimage)
		}
	case "add_raw_output":
		refs = append(refs, value.Satoshis)
		refs = append(refs, value.ScriptBytes)
	case "add_data_output":
		refs = append(refs, value.Satoshis)
		refs = append(refs, value.ScriptBytes)
	case "array_literal":
		refs = append(refs, value.Elements...)
	case "raw_script":
		// Opaque byte span — no SSA operand refs. Stack effect is
		// declared via InArity / OutArity.
	default:
		// Exhaustiveness guard. A silent fall-through here would drop
		// the binding's operand refs from last-use analysis, causing
		// stack lowering to consume a still-live value via ROLL instead
		// of preserving it via PICK.
		panic(&ir.UnknownANFKindError{Kind: value.Kind, Location: "stack.collectRefs"})
	}

	return refs
}

// ---------------------------------------------------------------------------
// Lowering context
// ---------------------------------------------------------------------------

type loweringContext struct {
	sm             *stackMap
	ops            []StackOp
	maxDepth       int
	properties     []ir.ANFProperty
	privateMethods map[string]*ir.ANFMethod
	// helperReadsMemo memoizes helperOuterReads per private method name.
	helperReadsMemo map[string]map[string]bool
	// F-0130: also set on the arms of an `if` without results that is nested
	// in such an arm (its own, empty, results apply).
	// F-0130: set on the arm of an `if` that declares results. nil everywhere
	// else, and while an inlined helper's body is lowered. See
	// dropRebindPredecessors.
	declaredArm *declaredArmInfo
	// F-0130: true while an inlined helper's body is lowered, and in every arm
	// context created under it. An `if` there never sets declaredArm: the
	// helper's bindings are numbered from t0 again, so a name its loop body
	// binds can also name a slot of the CALLER that is live across the call.
	inInlinedHelper bool
	// slotsReadByPosition is true when the public method being lowered
	// reaches an asm() span that pops slots (raw_script with in_arity above
	// 0), in every arm context too. Such a span finds its operands by
	// position, so an inlined helper may leave only its result. See
	// dropHelperLeftovers.
	slotsReadByPosition bool
	// spanOutputs names the slots that hold an output of an asm() span, in the
	// method being lowered. A call or an `if` whose result is such a slot adds
	// its own name, so the output is still known after it was renamed.
	spanOutputs map[string]bool
	// spanPops names the slots that asm() spans popped in this context, without
	// the own slots of inlined helpers. lowerIf keeps those the arm inherited.
	spanPops []string
	// slotOrigins, while helpers are inlined in this context: the name a slot
	// had in the body the context lowers, or "" for a slot that one of the
	// helpers owns. A name that is not in the map stands for itself.
	slotOrigins map[string]string
	// helperOutputs counts the outputs of asm() spans that helpers left; it
	// numbers the next one.
	helperOutputs int
	// F-0032: enclosing-loop locals whose value at the end of the sequence
	// being lowered is read again, by the next lap or after the loop. The
	// last-use map does not say so for a name the sequence does not read last,
	// so lowerIf checks this map before it lets a stale copy of such a name
	// win. Emits nothing.
	liveAtEnd map[string]int
	// In an `if` arm: how often the parent held each name when the arm began.
	parentCounts map[string]int
	// R-010: true when Emit supplies the script-level OP_CODESEPARATOR, so
	// lowerCheckPreimage must not emit its own.
	scriptLevelCodeSeparator bool                // private methods available for inlining
	localBindings            map[string]bool     // binding names in current lowerBindings scope; used by @ref: handler
	outerProtectedRefs       map[string]bool     // parent-scope refs that must not be consumed (used after current if-branch)
	insideBranch             bool                // true when executing inside an if-branch; update_prop skips old-value removal
	// F-0048: gssAfter is the set of mutable properties the ENCLOSING scopes
	// read after the binding list now being lowered (gssBindings), or nil when
	// that list is a loop body or an inlined helper body. lowerGetStateScript
	// consumes a property slot only when nothing after it reads the property.
	gssAfter    map[string]bool
	gssBindings []ir.ANFBinding
	currentSourceLoc         *ir.SourceLocation  // Debug: source location to attach to next emitted StackOps
	currentBody              []ir.ANFBinding // the binding list being lowered; lowerBinding's index points into it
	arrayLengths             map[string]int      // element counts for array_literal bindings (used by checkMultiSig)
	arrayElements            map[string][]string // element refs for array_literal bindings (used by checkMultiSig)

	// renamedParams maps a method param name whose name collides with a MUTABLE
	// property to the reserved stack-slot name its witness value lives under
	// (issue #130). deserialize_state pushes each mutable property onto the
	// stack under its own name, so a same-named param slot would otherwise be
	// shadowed and load_param would read the stale deserialized state. Empty for
	// the common no-collision case (byte-identical output).
	renamedParams map[string]string

	// Mode 3: when true, calls to assertGroth16WitnessAssistedWithMSM in
	// the method body are treated as no-ops by lowerCall. The actual
	// verifier ops were already emitted as a method-entry preamble.
	skipGroth16WAMarker bool

	// sp1FriParams is an optional override for the SP1 FRI verifier
	// parameter tuple. nil falls back to DefaultSP1FriParams() (the
	// validated PoC tuple). Set via LowerToStackOptions.SP1FriParams,
	// which the compiler-level CompileOptions.SP1FriParams threads through.
	sp1FriParams *SP1FriVerifierParams
}

// helperOuterReads: the caller-scope stack slots a private method reads --
// every load_param name that is not one of its own parameters and every
// load_prop name that is not a contract property (`this.txPreimage` and
// currentBlockHeight() in a helper lower to `load_prop txPreimage`, the
// CALLER's preimage slot) -- including what the helpers it calls read, minus
// its own parameters (bound by the call). Searched through if arms and loop
// bodies. Private methods are inlined, so these are reads of the caller's
// slots at the call site; collectRefs of a method_call is its arguments only,
// so without extendLastUsesForHelpers the caller consumed its preimage before
// the helper read it. Mirrors helperOuterReads in 05-stack-lower.ts.
func helperOuterReads(method *ir.ANFMethod, privateMethods map[string]*ir.ANFMethod, propertyNames map[string]bool, memo map[string]map[string]bool, visiting map[string]bool) map[string]bool {
	if cached, ok := memo[method.Name]; ok {
		return cached
	}
	if visiting[method.Name] {
		return map[string]bool{}
	}
	visiting[method.Name] = true
	reads := map[string]bool{}
	// F-0165: iters holds the iteration variables of the loops enclosing a
	// block of THIS method. A loop reads its iterator through load_param
	// <iterVar>, and that read resolves to the iterator's own slot, never to a
	// caller slot of the same name; counting it made the caller protect its
	// same-named slot across the call, so a helper local of that name was left
	// above it and answered the caller's later read.
	var walk func(bs []ir.ANFBinding, iters map[string]bool)
	walk = func(bs []ir.ANFBinding, iters map[string]bool) {
		for i := range bs {
			v := &bs[i].Value
			switch v.Kind {
			case "load_param":
				if !iters[v.Name] {
					reads[v.Name] = true
				}
			case "load_prop":
				if !propertyNames[v.Name] {
					reads[v.Name] = true
				}
			case "if":
				walk(v.Then, iters)
				walk(v.Else, iters)
			case "loop":
				inner := make(map[string]bool, len(iters)+1)
				for k := range iters {
					inner[k] = true
				}
				inner[v.IterVar] = true
				walk(v.Body, inner)
			case "method_call":
				if callee, ok := privateMethods[v.Method]; ok {
					for n := range helperOuterReads(callee, privateMethods, propertyNames, memo, visiting) {
						reads[n] = true
					}
				}
			}
		}
	}
	walk(method.Body, map[string]bool{})
	delete(visiting, method.Name)
	for _, p := range method.Params {
		delete(reads, p.Name)
	}
	memo[method.Name] = reads
	return reads
}

// helperReads: the caller-scope slots `method` reads (see helperOuterReads).
func (ctx *loweringContext) helperReads(method *ir.ANFMethod) map[string]bool {
	if ctx.helperReadsMemo == nil {
		ctx.helperReadsMemo = map[string]map[string]bool{}
	}
	props := make(map[string]bool, len(ctx.properties))
	for _, p := range ctx.properties {
		props[p.Name] = true
	}
	return helperOuterReads(method, ctx.privateMethods, props, ctx.helperReadsMemo, map[string]bool{})
}

// extendLastUsesForHelpers: a method_call to a private method at binding i
// (anywhere inside it, if arms and loop bodies included) is a use, at i, of
// every caller-scope slot the helper reads, so the caller keeps that slot on
// the stack through the call. Only ever moves a last use LATER, and only for a
// slot a helper reads. Mirrors extendLastUsesForHelpers in 05-stack-lower.ts.
func (ctx *loweringContext) extendLastUsesForHelpers(bindings []ir.ANFBinding, lastUses map[string]int) {
	var visit func(v *ir.ANFValue, i int)
	visit = func(v *ir.ANFValue, i int) {
		switch v.Kind {
		case "method_call":
			callee, ok := ctx.privateMethods[v.Method]
			if !ok {
				return
			}
			for n := range ctx.helperReads(callee) {
				if last, ok := lastUses[n]; !ok || last < i {
					lastUses[n] = i
				}
			}
		case "if":
			for j := range v.Then {
				visit(&v.Then[j].Value, i)
			}
			for j := range v.Else {
				visit(&v.Else[j].Value, i)
			}
		case "loop":
			for j := range v.Body {
				visit(&v.Body[j].Value, i)
			}
		}
	}
	for i := range bindings {
		visit(&bindings[i].Value, i)
	}
}

func newLoweringContext(params []string, properties []ir.ANFProperty) *loweringContext {
	ctx := &loweringContext{
		sm:             newStackMap(params),
		properties:     properties,
		privateMethods: make(map[string]*ir.ANFMethod),
		localBindings:  make(map[string]bool),
		arrayLengths:   make(map[string]int),
		arrayElements:  make(map[string][]string),
		renamedParams:  make(map[string]string),
	}

	// Issue #130 (stack layer): a method param whose name collides with a
	// MUTABLE property gets a duplicate stackMap slot once deserialize_state
	// pushes that property under the same name. Name lookups resolve to the
	// shallowest match (the deserialized property), so load_param would read the
	// stale on-chain state instead of the witness value. Rename the colliding
	// param's slot to a reserved, collision-proof name up front and remember the
	// mapping so lowerLoadParam targets the real param slot. Only mutable
	// properties are deserialized onto the stack, so readonly shadows (handled
	// purely by ANF resolution) never enter this map, and non-colliding
	// contracts get an empty map — byte-identical output.
	mutablePropNames := make(map[string]bool, len(properties))
	for _, p := range properties {
		if !p.Readonly {
			mutablePropNames[p.Name] = true
		}
	}
	for _, name := range params {
		if mutablePropNames[name] {
			renamed := "__param_" + name
			ctx.sm.renameAtDepth(ctx.sm.findDepth(name), renamed)
			ctx.renamedParams[name] = renamed
		}
	}

	ctx.trackDepth()
	return ctx
}

func (ctx *loweringContext) trackDepth() {
	if ctx.sm.depth() > ctx.maxDepth {
		ctx.maxDepth = ctx.sm.depth()
	}
}

func (ctx *loweringContext) emitOp(op StackOp) {
	if ctx.currentSourceLoc != nil && op.SourceLoc == nil {
		op.SourceLoc = ctx.currentSourceLoc
	}
	ctx.ops = append(ctx.ops, op)
	ctx.trackDepth()
}

// emitVarintEncoding emits opcodes to convert a script number length on
// the stack into a Bitcoin varint byte sequence.
//
// Expects stack: [..., script, len]
// Leaves stack:  [..., script, varint_bytes]
//
// Bitcoin varint format:
//
//	len < 0xfd:        1 byte (len itself)
//	len <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
//	len <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
//	otherwise:         0xff + 8 bytes LE                (9 bytes — never used in
//	                                                     practice for BSV scripts)
//
// We must support all four shapes; emitting a 3-byte varint for a script whose
// length exceeds 0xffff produces a truncated value that no longer matches what
// the BSV node uses for hashOutputs, breaking the state-continuation hash
// equality assertion downstream. (This is the second of the two bugs fixed
// alongside `parseVariableLengthStateFields`'s varint stripping — see
// `integration/go/contracts/RollupBug.runar.go`.)
//
// OP_NUM2BIN uses sign-magnitude encoding where high-bit values need an extra
// sign byte; we generate one extra byte and then SPLIT off the unsigned low
// bytes to get the correct unsigned varint payload.
func (ctx *loweringContext) emitVarintEncoding() {
	// Stack: [..., script, len]

	// emitNumToLowBytes: [..., len] -> [..., low_n_bytes]. Uses NUM2BIN(n+1)
	// then SPLIT(n) DROP to drop the sign byte.
	emitNumToLowBytes := func(nBytes int64) {
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(nBytes + 1)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(nBytes)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
	}

	// emitPrefix: [..., script, low_bytes] -> [..., script, prefix||low_bytes].
	emitPrefix := func(prefixByte byte) {
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{prefixByte}}})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "swap"})
		ctx.sm.swap()
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
		ctx.sm.push("")
	}

	// IF len < 253: 1-byte varint.
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.dup()
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(253)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAt1Byte := ctx.sm.clone()
	emitNumToLowBytes(1)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAt1Byte.clone()

	// ELSE-IF len <= 0xffff: 0xfd + 2-byte LE.
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.dup()
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0x10000)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAt3Byte := ctx.sm.clone()
	emitNumToLowBytes(2)
	emitPrefix(0xfd)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAt3Byte.clone()

	// ELSE-IF len <= 0xffffffff: 0xfe + 4-byte LE.
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.dup()
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0x100000000)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAt5Byte := ctx.sm.clone()
	emitNumToLowBytes(4)
	emitPrefix(0xfe)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAt5Byte.clone()

	// ELSE: 0xff + 8-byte LE. (>= 4 GiB script — physically impossible under
	// BSV block / TX size rules but kept for spec completeness. Removing
	// this branch would either (a) silently truncate the varint if a caller
	// ever passed a len > 4 GiB, or (b) regenerate the 9-byte case as an
	// OP_RETURN abort, which would change the emitted byte sequence of the
	// outer IF/ELSE nest and churn every conformance hex file for a
	// theoretical saving of ~20 bytes per stateful contract. Leave as-is.)
	emitNumToLowBytes(8)
	emitPrefix(0xff)

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	// --- Stack: [..., script, varint] ---
}

// emitPushDataEncode emits opcodes to encode a ByteString value on top of the
// stack with a Bitcoin Script push-data length prefix.
//
// Expects stack: [..., bs_value]
// Leaves stack:  [..., pushdata_encoded_value]
func (ctx *loweringContext) emitPushDataEncode() {
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(76)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAfterOuterIf := ctx.sm.clone()

	// THEN: len <= 75
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(2)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")
	smEndTarget := ctx.sm.clone()

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAfterOuterIf.clone()

	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(256)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAfterInnerIf := ctx.sm.clone()

	// THEN: 76-255 → 0x4c + 1-byte
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(2)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x4c}}})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAfterInnerIf.clone()

	// ELSE: >= 256
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(65536)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAfterPd4If := ctx.sm.clone()

	// THEN: 256-65535 → 0x4d + 2-byte LE
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(2)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x4d}}})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAfterPd4If.clone()

	// ELSE: >= 65536 → 0x4e + 4-byte LE (N-044 / F-361: this arm was missing,
	// so the length was silently truncated mod 65536). NUM2BIN 5 + SPLIT 4
	// gives the unsigned 4-byte LE length.
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(5)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x4e}}})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.sm = smEndTarget
}

// emitPushDataDecode emits opcodes to decode a push-data encoded ByteString
// from the state bytes on top of the stack.
//
// Expects stack: [..., state_bytes]
// Leaves stack:  [..., data, remaining_state]
//
// Accepts exactly the headers emitPushDataEncode writes: < 76 (the header is
// the length), 0x4c (1-byte length), 0x4d (2-byte LE), 0x4e (4-byte LE); any
// other header fails the script. The header and every length are read
// UNSIGNED (emitUnsignedBin2Num) — bare OP_BIN2NUM read 0x80 as 0 and 0x81..
// 0xff as negative (N-044).
func (ctx *loweringContext) emitPushDataDecode() {
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.emitUnsignedBin2Num() // [..., rest, hb]
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(76)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAfterOuterIf := ctx.sm.clone()

	// THEN: hb < 76 → direct length
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	smEndTarget := ctx.sm.clone()

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAfterOuterIf.clone()

	// ELSE: map the header to its length width (1, 2 or 4).
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(76)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAfterPd1If := ctx.sm.clone()
	// 0x4c → width 1
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)})
	ctx.sm.push("")
	smWidth := ctx.sm.clone()

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAfterPd1If.clone()
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(77)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAfterPd2If := ctx.sm.clone()
	// 0x4d → width 2
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(2)})
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAfterPd2If.clone()
	// 0x4e → width 4; any other header fails the script
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(78)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUMEQUALVERIFY"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.sm = smWidth
	// [..., rest, width]
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.emitUnsignedBin2Num() // [..., rest2, len]
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.sm = smEndTarget
}

// emitAssertStateConsumed fails the script unless the value on top (the rest
// of the state section after the last field) is empty, and pops it: the last
// state field must consume the state section exactly (N-044).
func (ctx *loweringContext) emitAssertStateConsumed() {
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_EQUALVERIFY"})
	ctx.sm.pop()
	ctx.sm.pop()
}

// emitFixedWidthCheck asserts that the value on top of the stack has exactly
// the declared width of its fixed-width type (Sha256, PubKey, Addr, Ripemd160,
// Point, P256Point, P384Point):
//
//	[..., value] OP_SIZE <width> OP_NUMEQUALVERIFY -> [..., value]
//
// No-op for every other type. Two callers:
//
//   - N-045, state writes: before a fixed-width state value is committed to a
//     continuation. The writer copies these values as they are and the next
//     spend's reader slices each at its declared width, so a wrong-width value
//     shifts every later field.
//   - #180 / #213, public-method parameters: emitFixedWidthParamGate, at
//     method entry (this includes the compiler-injected _changePKH).
func (ctx *loweringContext) emitFixedWidthCheck(t string) {
	width := fixedWidthStateBytes(t)
	if width == 0 {
		return
	}
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(width))})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUMEQUALVERIFY"})
	ctx.sm.pop()
	ctx.sm.pop()
}

// bringToTop moves the named value to the top of the stack.
// If consume is true, the original position is freed (ROLL semantics).
// If consume is false, a copy is made (PICK semantics).
func (ctx *loweringContext) bringToTop(name string, consume bool) {
	depth := ctx.sm.findDepth(name)
	if depth < 0 {
		panic(fmt.Sprintf("value %q not found on stack", name))
	}

	if depth == 0 {
		if !consume {
			ctx.emitOp(StackOp{Op: "dup"})
			ctx.sm.dup()
		}
		return
	}

	if depth == 1 && consume {
		ctx.emitOp(StackOp{Op: "swap"})
		ctx.sm.swap()
		return
	}

	if consume {
		if depth == 2 {
			// ROT is ROLL 2
			ctx.emitOp(StackOp{Op: "rot"})
			removed := ctx.sm.removeAtDepth(2)
			ctx.sm.push(removed)
		} else {
			ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(depth))})
			ctx.sm.push("") // temporary depth literal on stack map
			ctx.emitOp(StackOp{Op: "roll", Depth: depth})
			ctx.sm.pop() // remove depth literal
			rolled := ctx.sm.removeAtDepth(depth)
			ctx.sm.push(rolled)
		}
	} else {
		if depth == 1 {
			ctx.emitOp(StackOp{Op: "over"})
			picked := ctx.sm.peekAtDepth(1)
			ctx.sm.push(picked)
		} else {
			ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(depth))})
			ctx.sm.push("") // temporary depth literal
			ctx.emitOp(StackOp{Op: "pick", Depth: depth})
			ctx.sm.pop() // remove depth literal
			picked := ctx.sm.peekAtDepth(depth)
			ctx.sm.push(picked)
		}
	}

	ctx.trackDepth()
}

// emitBooleanParamGate enforces the `boolean` ABI domain on-chain (W3 /
// BoolBamboozle).
//
// The source type `boolean` denotes {true, false}, but a witness item is
// arbitrary bytes. Nothing used to check the domain, and comparisons lower to
// OP_NUMEQUAL, so a raw spender pushing OP_2 matched neither `=== true` nor
// `=== false`: an exhaustive-looking two-arm split took NEITHER arm and every
// guard inside both arms was skipped.
//
// Emitted once per `boolean` parameter of a PUBLIC method, at the unlocking
// boundary, before any of the method body runs. Private helpers inherit the
// guarantee because their arguments come from an already-gated caller.
//
//	<copy of param>  OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL
//	                 OP_BOOLOR OP_VERIFY
//
// OP_EQUAL (bytewise), not OP_NUMEQUAL: the ABI encoding is exactly the empty
// item or {0x01}, so non-minimal spellings of 0/1 are rejected too, and an
// over-long witness item fails cleanly instead of overflowing the script-number
// decoder.
//
// Deliberately NOT OP_0NOTEQUAL: canonicalising to truthiness would map 2 onto
// true and silently run an arm the author never authorised for it.
//
// Net stack effect is zero.
func (ctx *loweringContext) emitBooleanParamGate(name string) {
	slot := name
	if renamed, ok := ctx.renamedParams[name]; ok {
		slot = renamed
	}

	// Copy of the witness value on top; the original stays in its slot.
	ctx.bringToTop(slot, false)

	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.dup()

	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_EQUAL"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("") // isFalse

	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()

	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_EQUAL"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("") // isTrue

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BOOLOR"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"})
	ctx.sm.pop()

	ctx.trackDepth()
}

// emitFixedWidthParamGate (#180 / #213) enforces a fixed-width parameter's
// declared width on-chain.
//
// A public method's witness items are arbitrary bytes. A Point / Sha256 /
// Ripemd160 / ... parameter that the body splices into a script (cat into
// addRawOutput, a state write, the change output) could otherwise carry extra
// bytes, opcodes included. The compiler-injected _changePKH (Ripemd160) is
// such a parameter: without the gate a spender extended it so the covenant's
// change output serialised as the change output followed by an extra output
// of the spender's choosing (#213).
//
// Emitted at the unlocking boundary for each parameter paramNeedsWidthGate
// selects, in declaration order together with the boolean gate:
//
//	<copy of param>  OP_SIZE <width> OP_NUMEQUALVERIFY  OP_DROP
//
// Net stack effect is zero.
func (ctx *loweringContext) emitFixedWidthParamGate(name, t string) {
	slot := name
	if renamed, ok := ctx.renamedParams[name]; ok {
		slot = renamed
	}
	ctx.bringToTop(slot, false)
	ctx.emitFixedWidthCheck(t)
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.trackDepth()
}

// drainBranchPrivateResidue removes branch-private residue from below TOS at
// the end of a branch body, so both branches converge to a layout the parent
// stack model can faithfully describe before OP_ENDIF (issue #36).
//
// A slot is residue when its name is NOT in preIfNames (the snapshot of the
// parent's named slots taken before the branch ran). This catches both
// anonymous slots (empty-named, pushed by intrinsics like substr's OP_SPLIT
// residue) and named branch-local bindings that lingered past their last-use
// (e.g. dead-code load_const intermediates the optimizer didn't fold).
//
// Slots whose name was already in preIfNames are kept — including duplicates
// created by reassigning an outer-scope local from inside the branch (those
// stale duplicates are cleaned up by post-ENDIF logic, not here). The TOS
// slot is also kept regardless: it's the branch's result value or latest
// reassignment.
//
// Process deepest-first so removing a deeper slot doesn't shift a shallower
// slot's depth-from-top.
func (ctx *loweringContext) drainBranchPrivateResidue(preIfNames map[string]bool) {
	var drainDepths []int
	for d := 1; d < ctx.sm.depth(); d++ {
		name := ctx.sm.peekAtDepth(d)
		if name == "" {
			drainDepths = append(drainDepths, d)
		} else if !preIfNames[name] {
			drainDepths = append(drainDepths, d)
		}
	}
	if len(drainDepths) == 0 {
		return
	}
	if ctx.slotsReadByPosition {
		for _, d := range drainDepths {
			if ctx.isSpanOutput(ctx.sm.peekAtDepth(d)) {
				panic(armOutputMessage)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(drainDepths)))
	for _, depth := range drainDepths {
		if depth == 1 {
			ctx.emitOp(StackOp{Op: "nip"})
			ctx.sm.removeAtDepth(1)
		} else {
			ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(depth))})
			ctx.sm.push("")
			ctx.emitOp(StackOp{Op: "roll", Depth: depth})
			ctx.sm.pop()
			rolled := ctx.sm.removeAtDepth(depth)
			ctx.sm.push(rolled)
			ctx.emitOp(StackOp{Op: "drop"})
			ctx.sm.pop()
		}
	}
}

// declaredArmInfo (F-0130) is what the arm of an `if` that declares results
// knows about that `if`: how often the parent holds each name, and the
// declared results.
type declaredArmInfo struct {
	parentCounts map[string]int
	results      []string
}

// dropRebindPredecessors (F-0130): a loop body in the arm of an `if` that
// declares results has just bound `name`. When `name` is an enclosing name
// that is not one of those results, drop the slots it supersedes, so the arm
// goes on holding the name exactly as often as the parent does, the new value
// on top.
//
// An arm rebinds such a name in place when the rebinding consumes the old
// slot. A loop body often cannot: a local it rebinds and reads back
// (`acc += 1n; b = acc;`) is loop-carried, so the old slot is COPIED, and a
// plain assignment (`x = i;`) never reads the old slot at all. The arm then
// held the name once more than the parent, the live value on top of the stale
// one. inheritedSlots matches a name's DEEPEST occurrences to the parent, so
// the trim to the declared results kept the stale slot and dropped the live
// one, and everything after the `if` read the pre-`if` value: a script that
// accepts what the source rejects, byte-identical in all seven tiers.
//
// Done here, at the rebinding, because this is the one place the new slot is
// known to BE that name's new value: a block-scoped shadow has its own ANF
// name (`x@1`), and an inlined helper's parameters and locals, which can share
// a caller's name, are lowered with declaredArm cleared (and an `if` inside
// the helper never sets it, see inInlinedHelper). Dropping the extra
// same-named slots at the end of the arm instead cannot tell a rebinding from
// such a helper leftover.
//
// Emits nothing outside such an arm, for a result, or for a name the arm
// still holds no more often than the parent.
func (ctx *loweringContext) dropRebindPredecessors(name string) {
	arm := ctx.declaredArm
	if arm == nil || containsRef(arm.results, name) {
		return
	}
	held := arm.parentCounts[name]
	if held == 0 {
		return
	}
	ctx.dropSupersededSlots(name, held)
}

// dropSupersededSlots: `name` has just been bound, on top of the stack. Drop
// the slots under it that carry the same name, shallowest first, until `held`
// are left. Emits nothing when `held` is 0 or `name` is not on top.
func (ctx *loweringContext) dropSupersededSlots(name string, held int) {
	if held == 0 || ctx.sm.depth() == 0 || ctx.sm.peekAtDepth(0) != name {
		return
	}
	for {
		count := 0
		predecessor := -1
		for d := 0; d < ctx.sm.depth(); d++ {
			if ctx.sm.peekAtDepth(d) != name {
				continue
			}
			count++
			if count == 2 {
				predecessor = d
			}
		}
		if count <= held {
			return
		}
		ctx.dropSlotAtDepth(predecessor)
	}
}

// inheritedSlots returns the slots this arm inherited from the parent, as arm
// stack indices (bottom = 0) in the arm's current order. A slot is matched to
// the parent by name and multiplicity: for each name, the deepest
// min(parent count, arm count) occurrences. Everything else the arm holds (its
// results, a rebound local's new value) is not inherited.
func (ctx *loweringContext) inheritedSlots(parent *stackMap) []int {
	parentCounts := countNamedSlots(parent)
	seen := make(map[string]int)
	var inherited []int
	for i, n := range ctx.sm.slots {
		if n == "" {
			continue
		}
		k := seen[n]
		seen[n] = k + 1
		if k < parentCounts[n] {
			inherited = append(inherited, i)
		}
	}
	return inherited
}

// parentOrder returns the parent's order for the slots this arm inherited: the
// parent's named slots, bottom first, keeping for each name only its deepest
// occurrences, as many as the arm inherited. Phase 2 drops the SHALLOWEST
// occurrence of a name a sibling consumed, and the post-ENDIF reconcile removes
// the parent's shallowest occurrence, so this is exactly the order the parent
// goes on modelling after OP_ENDIF.
func (ctx *loweringContext) parentOrder(parent *stackMap) []string {
	want := make(map[string]int)
	for _, i := range ctx.inheritedSlots(parent) {
		want[ctx.sm.slots[i]]++
	}
	var order []string
	for _, n := range parent.slots {
		if n == "" {
			continue
		}
		if want[n] > 0 {
			order = append(order, n)
			want[n]--
		}
	}
	return order
}

// alignmentRolls returns the arm slots to roll to the top, in turn, so that
// the inherited slots stand in `order` (names, bottom first) with everything
// else above them in its current order. The longest run at the bottom already
// in place stays. Same-named slots keep their relative order, so a name held
// twice keeps its dead-below-live layout.
func (ctx *loweringContext) alignmentRolls(parent *stackMap, order []string) []int {
	inherited := ctx.inheritedSlots(parent)
	byName := make(map[string][]int)
	inSet := make(map[int]bool, len(inherited))
	for _, i := range inherited {
		n := ctx.sm.slots[i]
		byName[n] = append(byName[n], i)
		inSet[i] = true
	}
	target := make([]int, 0, ctx.sm.depth())
	taken := make(map[string]int)
	for _, n := range order {
		k := taken[n]
		taken[n] = k + 1
		target = append(target, byName[n][k])
	}
	for i := 0; i < ctx.sm.depth(); i++ {
		if !inSet[i] {
			target = append(target, i)
		}
	}
	// Slots never rolled keep their relative order and sink to the bottom, so
	// the longest increasing prefix of target stays and the rest is rolled.
	keep := 0
	for keep < len(target) && (keep == 0 || target[keep] > target[keep-1]) {
		keep++
	}
	return target[keep:]
}

// rollSequence replays rolls (arm indices, in turn) and returns the depth each
// one rolls from.
func rollSequence(depth int, rolls []int) []int {
	current := make([]int, depth)
	for i := range current {
		current[i] = i
	}
	depths := make([]int, 0, len(rolls))
	for _, index := range rolls {
		pos := 0
		for current[pos] != index {
			pos++
		}
		depths = append(depths, len(current)-1-pos)
		current = append(current[:pos], current[pos+1:]...)
		current = append(current, index)
	}
	return depths
}

// alignInheritedLayout puts this arm's inherited slots in `order` (issue
// #178): see alignmentRolls. Emits nothing when they already are.
func (ctx *loweringContext) alignInheritedLayout(parent *stackMap, order []string) {
	for _, depth := range rollSequence(ctx.sm.depth(), ctx.alignmentRolls(parent, order)) {
		switch {
		case depth == 0:
		case depth == 1:
			ctx.emitOp(StackOp{Op: "swap"})
			ctx.sm.swap()
		case depth == 2:
			ctx.emitOp(StackOp{Op: "rot"})
			ctx.sm.push(ctx.sm.removeAtDepth(2))
		default:
			ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(depth))})
			ctx.sm.push("")
			ctx.emitOp(StackOp{Op: "roll", Depth: depth})
			ctx.sm.pop()
			ctx.sm.push(ctx.sm.removeAtDepth(depth))
		}
	}
}

func (ctx *loweringContext) isLastUse(ref string, currentIndex int, lastUses map[string]int) bool {
	last, ok := lastUses[ref]
	return !ok || last <= currentIndex
}

// operandConsume is the consume-vs-copy decision for one operand of a
// multi-operand ANF value.
//
// operands is the FULL operand-ref list of the value (including ref itself).
// The load may consume (ROLL / move) the ref only when this binding is the
// ref's last use AND the ref occurs exactly once in the operand list. A ref
// that is read at more than one operand position of the same value must be
// copied (PICK / DUP) at EVERY position: each operand position needs its own
// stack slot, and a consume-mode load of a ref that is already on top of the
// stack is a no-op (see bringToTop), so two consume-mode loads of the same
// ref would leave a single slot for an opcode that pops one item per operand
// (e.g. `t := x + x` underflowing OP_ADD), or — when the ref sits below
// other live slots — silently pair the opcode with the wrong slot. The
// original value then simply stays on the stack, exactly like any ref whose
// last use is a later binding.
//
// Unreachable from the frontend (ANF lowering gives every operand a fresh
// temp); reachable via CompileFromIR / CLI --ir hand-written ANF.
func (ctx *loweringContext) operandConsume(ref string, operands []string, currentIndex int, lastUses map[string]int) bool {
	if !ctx.isLastUse(ref, currentIndex, lastUses) {
		return false
	}
	occurrences := 0
	for _, o := range operands {
		if o == ref {
			occurrences++
		}
	}
	return occurrences <= 1
}

// ---------------------------------------------------------------------------
// Lower bindings
// ---------------------------------------------------------------------------

func (ctx *loweringContext) lowerBindings(bindings []ir.ANFBinding, terminalAssert bool) {
	ctx.lowerBindingsWithArrays(bindings, terminalAssert, nil)
}

// lowerBindingsWithArrays is lowerBindings for a branch arm, whose liveness
// must see the enclosing scope's array_literal metadata (F-081).
func (ctx *loweringContext) lowerBindingsWithArrays(bindings []ir.ANFBinding, terminalAssert bool, inheritedArrays map[string][]string) {
	ctx.localBindings = make(map[string]bool, len(bindings))
	for _, b := range bindings {
		ctx.localBindings[b.Name] = true
	}
	prevGssBindings := ctx.gssBindings
	ctx.gssBindings = bindings
	defer func() { ctx.gssBindings = prevGssBindings }()
	lastUses := computeLastUsesWithArrays(bindings, inheritedArrays)
	ctx.extendLastUsesForHelpers(bindings, lastUses)

	// Protect parent-scope refs that are still needed after this scope
	if ctx.outerProtectedRefs != nil {
		for ref := range ctx.outerProtectedRefs {
			lastUses[ref] = len(bindings)
		}
	}

	// Find the terminal binding index (if terminalAssert is set).
	// If the last binding is an 'if' whose branches end in asserts,
	// that 'if' is the terminal point (not an earlier standalone assert).
	// Only an assert that IS the last binding may leave its value as the
	// result (N-005): any later binding (e.g. a terminal asm() raw_script with
	// out_arity 1) pushes its own result, the cleanup NIPs the assert's value
	// away, and the check is never enforced. Such an assert gets OP_VERIFY.
	lastAssertIdx := -1
	terminalIfIdx := -1
	if terminalAssert {
		lastBinding := bindings[len(bindings)-1]
		if lastBinding.Value.Kind == "if" {
			terminalIfIdx = len(bindings) - 1
		} else if lastBinding.Value.Kind == "assert" {
			lastAssertIdx = len(bindings) - 1
		}
	}

	for i, binding := range bindings {
		// Propagate source location from ANF binding to StackOps
		ctx.currentSourceLoc = binding.SourceLoc
		if binding.Value.Kind == "assert" && i == lastAssertIdx {
			// Terminal assert: leave value on stack instead of OP_VERIFY
			ctx.lowerAssert(binding.Value.ValueRef, i, lastUses, true)
		} else if binding.Value.Kind == "if" && i == terminalIfIdx {
			// Terminal if: propagate terminalAssert into both branches
			ctx.lowerIf(binding.Name, binding.Value.Cond, binding.Value.Then, binding.Value.Else, binding.Value.Results, i, lastUses, true)
		} else {
			ctx.currentBody = bindings
			ctx.lowerBinding(&binding, i, lastUses)
			if i < len(bindings)-1 {
				ctx.refuseUnreadResult(&binding, lastUses)
			}
		}
		ctx.currentSourceLoc = nil
	}
}

func (ctx *loweringContext) lowerBinding(binding *ir.ANFBinding, bindingIndex int, lastUses map[string]int) {
	name := binding.Name
	value := &binding.Value
	bindsArray := value.Kind == "array_literal"
	if target, ok := refTarget(value); ok {
		_, bindsArray = ctx.arrayElements[target]
	}
	ctx.forgetArrays(name, bindsArray)

	switch value.Kind {
	case "load_param":
		ctx.lowerLoadParam(name, value.Name, bindingIndex, lastUses)
	case "load_prop":
		ctx.lowerLoadProp(name, value.Name)
	case "load_const":
		ctx.lowerLoadConst(name, value, bindingIndex, lastUses)
	case "bin_op":
		ctx.lowerBinOp(name, value.Op, value.Left, value.Right, bindingIndex, lastUses, value.ResultType)
	case "unary_op":
		ctx.lowerUnaryOp(name, value.Op, value.Operand, bindingIndex, lastUses)
	case "call":
		ctx.lowerCall(name, value.Func, value.Args, bindingIndex, lastUses)
	case "method_call":
		ctx.lowerMethodCall(name, value.Object, value.Method, value.Args, bindingIndex, lastUses)
	case "if":
		ctx.lowerIf(name, value.Cond, value.Then, value.Else, value.Results, bindingIndex, lastUses)
		for _, arm := range [][]ir.ANFBinding{value.Then, value.Else} {
			for n := range collectDeepBindingNames(arm) {
				ctx.forgetArrays(n, false)
			}
		}
	case "loop":
		ctx.lowerLoop(name, value.Count, value.Body, value.IterVar, value.Start, value.Step, bindingIndex, lastUses)
	case "assert":
		ctx.lowerAssert(value.ValueRef, bindingIndex, lastUses, false)
	case "update_prop":
		ctx.lowerUpdateProp(value.Name, value.ValueRef, bindingIndex, lastUses)
	case "get_state_script":
		ctx.lowerGetStateScript(name, bindingIndex)
	case "check_preimage":
		ctx.lowerCheckPreimage(name, value.Preimage, value.SighashFlag, value.BindingVariant, bindingIndex, lastUses)
	case "deserialize_state":
		ctx.lowerDeserializeState(value.Preimage, bindingIndex, lastUses)
	case "add_output":
		ctx.lowerAddOutput(name, value.Satoshis, value.StateValues, value.Preimage, bindingIndex, lastUses)
	case "add_raw_output":
		ctx.lowerAddRawOutput(name, value.Satoshis, value.ScriptBytes, bindingIndex, lastUses)
	case "add_data_output":
		// Wire shape is identical to add_raw_output; the continuation-hash
		// composition in anf_lower already handled the ordering.
		ctx.lowerAddRawOutput(name, value.Satoshis, value.ScriptBytes, bindingIndex, lastUses)
	case "array_literal":
		ctx.lowerArrayLiteral(name, value.Elements, bindingIndex, lastUses)
	case "raw_script":
		ctx.lowerRawScript(name, value.Bytes, value.InArity, value.OutArity)
	default:
		// Exhaustiveness guard. A silent fall-through here would emit no
		// stack ops for the binding, leaving downstream consumers
		// referencing a value that was never produced.
		panic(&ir.UnknownANFKindError{Kind: value.Kind, Location: "stack.lowerBinding"})
	}
}

// ---------------------------------------------------------------------------
// Individual lowering methods
// ---------------------------------------------------------------------------

func (ctx *loweringContext) lowerLoadParam(bindingName, paramName string, bindingIndex int, lastUses map[string]int) {
	// The parameter is already on the stack under its original name — or, for a
	// param that shadows a mutable property, under a reserved renamed slot
	// (issue #130) so it is not confused with the deserialized property slot.
	slotName := paramName
	if renamed, ok := ctx.renamedParams[paramName]; ok {
		slotName = renamed
	}
	if ctx.sm.has(slotName) {
		isLast := ctx.isLastUse(paramName, bindingIndex, lastUses)
		ctx.bringToTop(slotName, isLast)
		ctx.sm.pop()
		ctx.sm.push(bindingName)
	} else {
		// Parameter no longer on the stack — a compiler invariant violation
		// (historically caused by unrolled loops consuming outer refs; see
		// lowerLoop). Silently emitting OP_0 here produced scripts that
		// compiled, passed the env-based interpreter, and then failed on
		// chain — fail loudly instead.
		panic(fmt.Errorf(
			"stack lowering: method parameter '%s' is not on the stack "+
				"at a post-consumption reference (stack: [%s]). "+
				"Refusing to emit a silent OP_0 placeholder.",
			paramName, ctx.sm.debugSlots()))
	}
}

func (ctx *loweringContext) lowerLoadProp(bindingName, propName string) {
	var prop *ir.ANFProperty
	for i := range ctx.properties {
		if ctx.properties[i].Name == propName {
			prop = &ctx.properties[i]
			break
		}
	}

	// N-016: only a MUTABLE property ever lives on the stack (deserialize_state
	// / update_prop). A readonly property is a deploy-time constant, so a slot
	// that merely shares its name is a param, local or temp — reading it made
	// `this.target` return whatever that slot held.
	if (prop == nil || !prop.Readonly) && ctx.sm.has(propName) {
		// Property has been updated (via update_prop) — use the stack value.
		// Must check this BEFORE InitialValue — after update_prop, we need the
		// updated value, not the original constant.
		ctx.bringToTop(propName, false)
		ctx.sm.pop()
	} else if prop != nil && prop.InitialValue != nil {
		ctx.pushPropertyValue(prop.InitialValue, prop.Name)
	} else {
		// Property value will be provided at deployment time; emit a placeholder.
		// The emitter records byte offsets so the SDK can splice in real values.
		//
		// #119 tail (H1): scan the non-initialized (constructor-param) props for
		// this name. Go signals not-found by never breaking out of the loop —
		// paramIndex then equals the COUNT of constructor-param props, not a real
		// slot. The previous behaviour emitted that out-of-range index as the
		// placeholder, silently splicing an UNRELATED constructor argument's
		// deploy-time bytes into the locking script. Fail loudly instead. (A real
		// constructor-param property — readonly or a mutable state field whose
		// initial value is spliced at deploy — is found and is unaffected.)
		paramIndex := 0
		found := false
		for _, p := range ctx.properties {
			if p.InitialValue != nil {
				continue
			}
			if p.Name == propName {
				found = true
				break
			}
			paramIndex++
		}
		if !found {
			var ctorProps []string
			for _, p := range ctx.properties {
				if p.InitialValue == nil {
					ctorProps = append(ctorProps, p.Name)
				}
			}
			loc := ""
			if ctx.currentSourceLoc != nil {
				loc = fmt.Sprintf(" at %s:%d:%d", ctx.currentSourceLoc.File, ctx.currentSourceLoc.Line, ctx.currentSourceLoc.Column)
			}
			panic(fmt.Errorf(
				"stack lowering: property '%s'%s is neither on the stack, "+
					"initialized, nor a constructor parameter, so it has no "+
					"deploy-time slot. Refusing to emit a placeholder for an "+
					"unrelated constructor argument (slot 0). Known "+
					"constructor-param properties: [%s].",
				propName, loc, strings.Join(ctorProps, ", ")))
		}
		ctx.emitOp(StackOp{Op: "placeholder", ParamIndex: paramIndex, ParamName: propName})
	}
	ctx.sm.push(bindingName)
}

func (ctx *loweringContext) pushPropertyValue(val interface{}, propName string) {
	switch v := val.(type) {
	case bool:
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bool", Bool: v}})
	case float64:
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(v))})
	case *big.Int:
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bigint", BigInt: new(big.Int).Set(v)}})
	case string:
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: hexToBytes(v)}})
	default:
		// F-258 / CL-BUG-151: a property initializer is supposed to be a
		// literal (bool/float64/*big.Int/string) -- the language only allows
		// BigIntLiteral / BoolLiteral / ByteStringLiteral initializers.
		// `--ir` skips the frontend that enforces that, so a hand-written IR
		// file can hand this an array or object. Silently pushing 0 compiled
		// a working-looking script whose property reads whatever the caller
		// named always as 0 -- fail loudly instead.
		panic(fmt.Errorf(
			"stack lowering: property '%s' has a non-literal initializer of "+
				"type %T (%v). Refusing to emit a silent OP_0 placeholder.",
			propName, val, val))
	}
}

func (ctx *loweringContext) lowerLoadConst(bindingName string, value *ir.ANFValue, bindingIndex int, lastUses map[string]int) {
	// Handle @ref: aliases (ANF variable aliasing)
	// When a load_const has a string value starting with "@ref:", it's an alias
	// to another binding. We bring that value to the top via PICK (non-consuming)
	// unless this is the last use, in which case we consume it via ROLL.
	if value.ConstString != nil && len(*value.ConstString) > 5 && (*value.ConstString)[:5] == "@ref:" {
		refName := (*value.ConstString)[5:]
		// Special case: aliasing an array_literal (metadata-only binding,
		// not present in the stack-map). Copy the array metadata under the
		// new binding name and emit no stack moves.
		if refElems, ok := ctx.arrayElements[refName]; ok {
			copy := make([]string, len(refElems))
			for i, e := range refElems {
				copy[i] = e
			}
			ctx.arrayElements[bindingName] = copy
			if refLen, ok2 := ctx.arrayLengths[refName]; ok2 {
				ctx.arrayLengths[bindingName] = refLen
			}
			return
		}
		if ctx.sm.has(refName) {
			// Only consume (ROLL) if the ref target is a local binding in the
			// current scope. Outer-scope refs must be copied (PICK) so that the
			// parent stackMap stays in sync (critical for IfElse branches and
			// BoundedLoop iterations).
			consume := ctx.localBindings[refName] && ctx.isLastUse(refName, bindingIndex, lastUses)
			ctx.bringToTop(refName, consume)
			ctx.sm.pop()
			ctx.sm.push(bindingName)
		} else {
			// Referenced value no longer on the stack — a compiler invariant
			// violation (see lowerLoadParam for the loop-consumption history).
			// Fail loudly instead of silently emitting OP_0.
			panic(fmt.Errorf(
				"stack lowering: value '%s' referenced by '%s' is not "+
					"on the stack (stack: [%s]). "+
					"Refusing to emit a silent OP_0 placeholder.",
				refName, bindingName, ctx.sm.debugSlots()))
		}
		return
	}
	// Handle @this marker -- compile-time concept, not a runtime value
	if value.ConstString != nil && *value.ConstString == "@this" {
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
		ctx.sm.push(bindingName)
		return
	}
	if value.ConstBool != nil {
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bool", Bool: *value.ConstBool}})
	} else if value.ConstBigInt != nil {
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bigint", BigInt: new(big.Int).Set(value.ConstBigInt)}})
	} else if value.ConstString != nil {
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: hexToBytes(*value.ConstString)}})
	} else {
		// Fallback: push 0
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
	}
	ctx.sm.push(bindingName)
}

func (ctx *loweringContext) lowerBinOp(bindingName, op, left, right string, bindingIndex int, lastUses map[string]int, resultType string) {
	leftConsume := ctx.operandConsume(left, []string{left, right}, bindingIndex, lastUses)
	ctx.bringToTop(left, leftConsume)

	rightConsume := ctx.operandConsume(right, []string{left, right}, bindingIndex, lastUses)
	ctx.bringToTop(right, rightConsume)

	ctx.sm.pop()
	ctx.sm.pop()

	// For byte-typed operands, override certain operators.
	if resultType == "bytes" && (op == "===" || op == "!==") {
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_EQUAL"})
		if op == "!==" {
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NOT"})
		}
	} else if resultType == "bytes" && op == "+" {
		// ByteString concatenation: + on byte types emits OP_CAT, not OP_ADD.
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	} else {
		opcodes, ok := binopOpcodes[op]
		if !ok {
			panic(fmt.Sprintf("unknown binary operator: %s", op))
		}
		for _, code := range opcodes {
			ctx.emitOp(StackOp{Op: "opcode", Code: code})
		}
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerUnaryOp(bindingName, op, operand string, bindingIndex int, lastUses map[string]int) {
	isLast := ctx.isLastUse(operand, bindingIndex, lastUses)
	ctx.bringToTop(operand, isLast)

	ctx.sm.pop()

	opcodes, ok := unaryopOpcodes[op]
	if !ok {
		panic(fmt.Sprintf("unknown unary operator: %s", op))
	}
	for _, code := range opcodes {
		ctx.emitOp(StackOp{Op: "opcode", Code: code})
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerCall(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	// Mode 3: assertGroth16WitnessAssisted is a marker that triggered the
	// witness-assisted Groth16 verifier preamble at method entry. When we
	// reach the call site in the body, we emit no opcodes AND we must NOT
	// push a synthetic slot onto the stack model — a phantom slot would
	// cause every subsequent bringToTop to compute depths that are one off
	// (picking items at depth N when the runtime stack has them at depth
	// N-1), producing body code that reads the wrong stack items. The
	// marker is void-returning in the type-checker, so no later binding
	// references its name and the missing slot is invisible to the rest
	// of the lowering.
	if funcName == "assertGroth16WitnessAssistedWithMSM" && ctx.skipGroth16WAMarker {
		return
	}
	// GK-BUG-006: the raw marker is refused wherever it appears, including a
	// private method the preamble scan does not walk.
	if funcName == "assertGroth16WitnessAssisted" {
		panic(groth16WARawMarkerRefusal)
	}

	// groth16PublicInput(i) — DSL intrinsic that copies the i-th SP1
	// public-input scalar from the MSM-binding preamble's reserved slots
	// to the top of the stack, where the method body can use it in
	// assertions like `runar.Assert(runar.Groth16PublicInput(0) == c.Pinned)`.
	//
	// The MSM-binding preamble (see emitGroth16WAPreamble + the verifier's
	// final altstack-shuttle) leaves _pub_0..4 on the main stack just above
	// the original named params. This handler copies the requested slot
	// via PICK (PICK keeps the original live for further reads), and
	// consumes the runtime-materialised index argument so the stack model
	// stays balanced.
	//
	// The index argument MUST be a compile-time constant in [0, 4]; the
	// scalars are baked into fixed stack slots so the compiler needs to
	// resolve i at codegen time.
	if funcName == "groth16PublicInput" {
		if len(args) != 1 {
			panic(fmt.Sprintf("groth16PublicInput requires exactly 1 argument, got %d", len(args)))
		}
		idxArg := args[0]
		idxVal := ctx.literalIntAt(idxArg, bindingIndex)
		if idxVal == nil {
			panic(fmt.Sprintf(
				"groth16PublicInput: index must be a compile-time constant integer literal in [0, 4]. Got a runtime value for '%s'.",
				idxArg,
			))
		}
		// Range-check the *big.Int BEFORE narrowing: idxVal.Int64() truncates
		// modulo 2^64, so an index of 2^64+2 used to sail through the [0, 4]
		// check below as slot 2. CL-BUG-127.
		idx := ir.MustIntValueExact(idxVal, "groth16PublicInput: index")
		if idx < 0 || idx > 4 {
			panic(fmt.Sprintf("groth16PublicInput: index must be in [0, 4], got %d", idx))
		}

		// Consume the compile-time index argument from the stack (the
		// load_const binding put it there; the runtime doesn't need it).
		if ctx.sm.has(idxArg) {
			ctx.bringToTop(idxArg, true)
			ctx.sm.pop()
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DROP"})
		}

		// PICK a copy of _pub_<idx> to the top; rename to the binding.
		pubName := "_pub_" + string(rune('0'+idx))
		if !ctx.sm.has(pubName) {
			panic(fmt.Sprintf(
				"groth16PublicInput: stack slot %q not found. The method must call runar.AssertGroth16WitnessAssistedWithMSM() as its first statement.",
				pubName,
			))
		}
		ctx.bringToTop(pubName, false) // PICK copy (consume=false)
		ctx.sm.pop()                   // replace the placeholder name...
		ctx.sm.push(bindingName)       // ...with the new binding name.
		return
	}

	// Special handling for assert
	if funcName == "assert" {
		if len(args) >= 1 {
			isLast := ctx.isLastUse(args[0], bindingIndex, lastUses)
			ctx.bringToTop(args[0], isLast)
			ctx.sm.pop()
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"})
			// No result slot: OP_VERIFY leaves nothing behind, and a
			// model-only slot puts every later PICK/ROLL one item too
			// deep (F-072). Same model as lowerAssert.
		}
		return
	}

	// exit(condition) => condition OP_VERIFY — same as assert
	if funcName == "exit" {
		if len(args) >= 1 {
			isLast := ctx.isLastUse(args[0], bindingIndex, lastUses)
			ctx.bringToTop(args[0], isLast)
			ctx.sm.pop()
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"})
			// No result slot: OP_VERIFY leaves nothing behind, and a
			// model-only slot puts every later PICK/ROLL one item too
			// deep (F-072). Same model as lowerAssert.
		}
		return
	}

	// super() in constructor — no opcode emission needed.
	// Constructor args are already on the stack.
	if funcName == "super" {
		// No opcode, so no stack slot either (F-072).
		return
	}

	// checkMultiSig(sigs, pks) — special handling for OP_CHECKMULTISIG.
	// The two args are array_literal bindings whose individual elements are already
	// on the stack from lowerArrayLiteral. We emit:
	//   OP_0 <sig1> ... <sigN> <nSigs> <pk1> ... <pkM> <nPKs> OP_CHECKMULTISIG
	if funcName == "checkMultiSig" && len(args) == 2 {
		ctx.lowerCheckMultiSig(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "reverseBytes" {
		ctx.lowerReverseBytes(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "__array_access" {
		ctx.lowerArrayAccess(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "substr" {
		ctx.lowerSubstr(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "verifyRabinSig" {
		ctx.lowerVerifyRabinSig(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "verifyWOTSPlus" {
		ctx.lowerVerifyWOTSPlus(bindingName, args, bindingIndex, lastUses)
		return
	}
	if funcName == "verifyWOTS" {
		ctx.lowerVerifyWOTS(bindingName, args, bindingIndex, lastUses)
		return
	}

	if strings.HasPrefix(funcName, "verifySLHDSA_SHA2_") {
		paramKey := strings.TrimPrefix(funcName, "verifySLHDSA_")
		ctx.lowerVerifySLHDSA(bindingName, paramKey, args, bindingIndex, lastUses)
		return
	}

	if funcName == "verifySP1FRI" {
		ctx.lowerVerifySP1FRI(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "sha256Compress" {
		ctx.lowerSha256Compress(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "sha256Finalize" {
		ctx.lowerSha256Finalize(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "blake3Compress" {
		ctx.lowerBlake3Compress(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "blake3Hash" {
		ctx.lowerBlake3Hash(bindingName, args, bindingIndex, lastUses)
		return
	}

	if isEcBuiltin(funcName) {
		ctx.lowerEcBuiltin(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	if isNistEcBuiltin(funcName) {
		ctx.lowerNistEcBuiltin(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "verifyECDSA_P256" || funcName == "verifyECDSA_P384" {
		ctx.lowerVerifyECDSA(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	if isBBFieldBuiltin(funcName) {
		ctx.lowerBBFieldBuiltin(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	if isKBFieldBuiltin(funcName) {
		ctx.lowerKBFieldBuiltin(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	if isBN254Builtin(funcName) {
		ctx.lowerBN254Builtin(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "merkleRootSha256" || funcName == "merkleRootHash256" {
		ctx.lowerMerkleRoot(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "merkleRootPoseidon2KB" {
		ctx.lowerMerkleRootPoseidon2KB(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "safediv" || funcName == "safemod" {
		ctx.lowerSafeDivMod(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "clamp" {
		ctx.lowerClamp(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "pow" {
		ctx.lowerPow(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "mulDiv" {
		ctx.lowerMulDiv(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "percentOf" {
		ctx.lowerPercentOf(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "sqrt" {
		ctx.lowerSqrt(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "gcd" {
		ctx.lowerGcd(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "divmod" {
		ctx.lowerDivmod(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "log2" {
		ctx.lowerLog2(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "sign" {
		ctx.lowerSign(bindingName, args, bindingIndex, lastUses)
		return
	}

	if funcName == "right" {
		ctx.lowerRight(bindingName, args, bindingIndex, lastUses)
		return
	}

	// pack(n) is the MINIMAL script-number encoding of n (#320). It is not a
	// cast: an unlocking argument is spender-chosen and may be padded, so
	// OP_BIN2NUM normalises it first; OP_SIZE OP_NUM2BIN then yields those bytes.
	if funcName == "pack" {
		if len(args) >= 1 {
			arg := args[0]
			ctx.bringToTop(arg, ctx.isLastUse(arg, bindingIndex, lastUses))
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
			ctx.sm.push("")
			ctx.trackDepth()
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
			ctx.sm.pop()
			ctx.sm.pop()
			ctx.sm.push(bindingName)
		}
		return
	}

	// toByteString() is a type-level cast — a no-op at the script level
	if funcName == "toByteString" {
		if len(args) >= 1 {
			arg := args[0]
			isLast := ctx.isLastUse(arg, bindingIndex, lastUses)
			ctx.bringToTop(arg, isLast)
			// Replace the arg's stack entry with the binding name
			ctx.sm.pop()
			ctx.sm.push(bindingName)
		}
		return
	}

	// computeStateOutputHash(preimage, stateBytes) — builds full BIP-143 output
	// serialization for single-output stateful continuation, then hashes it.
	if funcName == "computeStateOutputHash" {
		ctx.lowerComputeStateOutputHash(bindingName, args, bindingIndex, lastUses)
		return
	}

	// computeStateOutput(preimage, stateBytes) — same as computeStateOutputHash
	// but returns raw output bytes WITHOUT hashing. Used when the output bytes
	// need to be concatenated with a change output before hashing.
	if funcName == "computeStateOutput" {
		ctx.lowerComputeStateOutput(bindingName, args, bindingIndex, lastUses)
		return
	}

	// buildChangeOutput(pkh, amount) — builds a P2PKH output serialization:
	//   amount(8LE) + varint(25) + OP_DUP OP_HASH160 OP_PUSHBYTES_20 <pkh> OP_EQUALVERIFY OP_CHECKSIG
	//   = amount(8LE) + 0x19 + 76a914 <pkh:20> 88ac
	if funcName == "buildChangeOutput" {
		ctx.lowerBuildChangeOutput(bindingName, args, bindingIndex, lastUses)
		return
	}

	// Preimage field extractors — each needs a custom OP_SPLIT sequence
	// because OP_SPLIT produces two stack values and the intermediate stack
	// management cannot be expressed in the simple builtinOpcodes table.
	if len(funcName) > 7 && funcName[:7] == "extract" {
		ctx.lowerExtractor(bindingName, funcName, args, bindingIndex, lastUses)
		return
	}

	// General builtin: push args in order, then emit opcodes
	for _, arg := range args {
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
	}

	// Pop all args
	for range args {
		ctx.sm.pop()
	}

	opcodes, ok := builtinOpcodes[funcName]
	if !ok {
		// R-122 / CL-BUG-130. This used to push OP_0 and carry on, with the
		// comment "this can happen for private method calls in non-public
		// methods that are never emitted" — but the placeholder does not stay
		// unemitted: it becomes the VALUE the contract goes on to assert, so a
		// name this tier does not know compiles into an always-false spend
		// instead of a refusal.
		//
		// Unreachable from source (the typechecker rejects unknown functions
		// first), reachable from `--ir`, which runs no frontend at all — the
		// same hole R-012 closed for the SP1 verifier. Two other sites in this
		// file already refuse exactly this, in the same words.
		panic(fmt.Errorf(
			"stack lowering: call to unknown function %q (binding %q). "+
				"Refusing to emit a silent OP_0 placeholder — the value would "+
				"become the contract's assert operand, making the spend "+
				"unconditionally false rather than rejecting the program.",
			funcName, bindingName))
	}
	for _, code := range opcodes {
		ctx.emitOp(StackOp{Op: "opcode", Code: code})
	}

	// Some builtins leave more on the runtime stack than the binding names.
	if funcName == "split" {
		// OP_SPLIT leaves [left, right]. `split(data, index)` is single-valued -- it
		// binds the RIGHT half (spec/grammar.md, spec/type-system.md, and all seven
		// typecheckers) -- so the left half is dropped here, exactly as `substr`,
		// `right` and `__array_access` already drop the halves they do not bind.
		//
		// It used to be recorded as an anonymous empty-named slot instead. Nothing
		// ever consumed that slot -- it is unnameable, because no surface parser
		// accepts array destructuring -- so every later bringToTop had to step over
		// it and any read after a split resolved to the wrong slot.
		// conformance/split_residue_execution_test.go spends the result.
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NIP"})
		ctx.sm.push(bindingName)
	} else if funcName == "len" {
		// OP_SIZE leaves original on stack and pushes length on top.
		// Emit OP_NIP to remove the original value, keeping only the size.
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NIP"})
		ctx.sm.push(bindingName) // size only
	} else {
		ctx.sm.push(bindingName)
	}

	ctx.trackDepth()
}

func (ctx *loweringContext) lowerMethodCall(bindingName, object string, method string, args []string, bindingIndex int, lastUses map[string]int) {
	// Consume the @this object reference before dispatching — without this,
	// a stale 0n sits on the stack and desyncs subsequent depths.
	if ctx.sm.has(object) {
		ctx.bringToTop(object, true)
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
	}

	// Check if this is a private method call that should be inlined
	if privateMethod, ok := ctx.privateMethods[method]; ok {
		ctx.inlineMethodCall(bindingName, privateMethod, args, bindingIndex, lastUses)
		return
	}

	// F-0173: a method_call that names no private method used to fall through
	// to the builtin of that name, as if it were a call, skipping every IR
	// rule keyed on kind "call". The source path reaches it too
	// (`this.<publicName>(...)`), so it is refused here, not only in the IR
	// gate (ir/method_call_targets.go). getStateScript is not exempt: the
	// frontend lowers `this.getStateScript()` to the get_state_script kind.
	panic(ir.MethodCallTargetMessage(method))
}

// inlineMethodCall inlines a private method by lowering its body in the current context.
// The method's parameters are bound to the call arguments.
func (ctx *loweringContext) inlineMethodCall(bindingName string, method *ir.ANFMethod, args []string, bindingIndex int, lastUses map[string]int) {
	// N-055: see irOutputDelegationError.
	if containsOutputIntrinsic(method.Body) {
		panic(irOutputDelegationError)
	}

	// N-111: arity is checked HERE, for the same reason lowerCheckMultiSig
	// checks its own -- checking in the lowerer rather than the typechecker also
	// covers the `--ir` input path, which never runs a typecheck.
	//
	// The binding loop below skips every argument past the last parameter. Skipped
	// is not the same as ignored: a surplus argument never reaches
	// operandConsume/bringToTop, so a ref that would otherwise have been CONSUMED
	// at this call site stays live on the stack and every later depth shifts under
	// it. The emitted script changes, with no diagnostic.
	//
	// Measured on the checked-in `multi-method` golden, whose `computeThreshold`
	// takes two parameters:
	//
	//   args ["t0","t1"]        76009c637552958b5aa06900ac67519d00ac68
	//   args ["t0","t1","t0"]   76009c637552787c958b5aa0697c00ac7767519d00ac68
	//
	// All seven tiers agreed on BOTH, which is why no parity gate saw it -- the
	// tiers were identical and identically wrong. A surplus ref naming a binding
	// that does not exist at all (`tZZZ`) was likewise accepted silently.
	//
	// Only the surplus side is checked. Too FEW arguments already fails, naming
	// the unbound parameter ("method parameter 'b' is not on the stack at a
	// post-consumption reference"); that path works and is pinned by existing
	// tests.
	if len(args) > len(method.Params) {
		panic(fmt.Sprintf(
			"method_call to '%s' passes %d arguments but '%s' declares %d parameters: "+
				"surplus arguments are not bound to any parameter, and leaving them "+
				"unconsumed on the stack silently changes the emitted script",
			method.Name, len(args), method.Name, len(method.Params)))
	}

	// Bind call arguments to private method params. X-0004: each bound
	// argument waits under a placeholder until every argument is on top, so a
	// later argument that names a caller slot (`h(a, i)` with the caller's `i`)
	// can never resolve to an earlier parameter of the same name.
	for i, arg := range args {
		if i < len(method.Params) {
			consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
			ctx.bringToTop(arg, consume)
			ctx.sm.pop()

			ctx.sm.push(method.Params[i].Name + "#@arg")
		}
	}
	for i := range args {
		ctx.sm.renameAtDepth(len(args)-1-i, method.Params[i].Name)
	}

	// X-0004 / X-0005: the caller's slots that carry one of the helper's own
	// names are out of the helper's sight while its body is lowered.
	hiddenNames, ownNames, hiddenSuffix := ctx.hideCallerSlots(method, len(args))
	var callerSlots []string
	if ctx.slotsReadByPosition {
		callerSlots = ctx.slotNames()
		callerSlots = callerSlots[:len(callerSlots)-len(args)]
	}

	// A caller-scope slot the helper reads and the caller reads again after
	// this call must survive the helper's body: protect it exactly as lowerIf
	// protects a parent-scope ref still needed after the `if`. One whose last
	// caller use IS this call may be consumed by the helper's own last read.
	prevProtected := ctx.outerProtectedRefs
	protectedRefs := make(map[string]bool, len(prevProtected))
	for ref := range prevProtected {
		protectedRefs[ref] = true
	}
	for n := range ctx.helperReads(method) {
		if last, ok := lastUses[n]; ok && last > bindingIndex && ctx.sm.has(n) {
			protectedRefs[n] = true
		}
	}
	// An enclosing `if` protects names of its own scope. A parameter or local of
	// the helper that shares one gives up its slot at its last read as always;
	// kept, it would be an operand of the next asm() span.
	if ctx.slotsReadByPosition {
		for n := range ownNames {
			delete(protectedRefs, n)
		}
	}
	if len(protectedRefs) > 0 || ctx.slotsReadByPosition {
		ctx.outerProtectedRefs = protectedRefs
	}

	// Lower the method body. F-0048: a helper can be inlined at several
	// sites, so a getStateScript() in its body never consumes state slots.
	prevGssAfter := ctx.gssAfter
	ctx.gssAfter = nil
	// F-0130: the helper's own bindings are not rebindings of the caller's
	// names, even where they share one. See dropRebindPredecessors.
	prevDeclaredArm := ctx.declaredArm
	prevInInlinedHelper := ctx.inInlinedHelper
	ctx.declaredArm = nil
	ctx.inInlinedHelper = true
	prevLiveAtEnd := ctx.liveAtEnd
	ctx.liveAtEnd = nil // F-0032: caller names
	// The helper's arrays and the caller's share no names either way.
	callerElements, callerLengths := ctx.arrayElements, ctx.arrayLengths
	ctx.arrayElements, ctx.arrayLengths = make(map[string][]string), make(map[string]int)
	// The caller's own bindings, for its `@ref:` aliases after the call: with
	// the helper's names left here, each of them was copied and the original
	// stayed on the stack.
	prevLocalBindings, prevSpanOutputs := ctx.localBindings, ctx.spanOutputs
	ctx.spanOutputs = nil
	prevOrigins := ctx.slotOrigins
	ctx.slotOrigins = make(map[string]string, len(prevOrigins)+len(ownNames))
	maps.Copy(ctx.slotOrigins, prevOrigins)
	for n := range hiddenNames {
		origin, inlined := prevOrigins[n]
		if !inlined {
			origin = n
		}
		ctx.slotOrigins[n+hiddenSuffix] = origin
	}
	for n := range ownNames {
		ctx.slotOrigins[n] = ""
	}
	ctx.lowerBindings(method.Body, false)
	ctx.localBindings = prevLocalBindings
	topIsSpanOutput := ctx.leavesSpanOutput()
	ctx.arrayElements, ctx.arrayLengths = callerElements, callerLengths
	ctx.liveAtEnd = prevLiveAtEnd
	ctx.inInlinedHelper = prevInInlinedHelper
	ctx.declaredArm = prevDeclaredArm
	ctx.gssAfter = prevGssAfter
	ctx.outerProtectedRefs = prevProtected

	// The last binding's result should be on top of the stack. It is
	// identified here, by position, before any renaming below.
	resultOnTop := len(method.Body) > 0 && ctx.sm.depth() > 0 &&
		ctx.sm.peekAtDepth(0) == method.Body[len(method.Body)-1].Name
	if ctx.slotsReadByPosition {
		ctx.dropHelperLeftovers(callerSlots, resultOnTop)
	}
	ctx.spanOutputs = prevSpanOutputs
	ctx.slotOrigins = prevOrigins
	if resultOnTop && topIsSpanOutput {
		ctx.addSpanOutput(bindingName)
	}

	// X-0004 / X-0005: what the helper left below its result under a name it
	// hid from the caller (an unread parameter, an unread local) must not
	// answer the caller's later read of that name once the caller's slots are
	// back under their names. It is renamed to a name no source identifier
	// can spell; the epilogue still removes it as before.
	start := 0
	if resultOnTop {
		start = 1
	}
	for d := start; d < ctx.sm.depth(); d++ {
		if n := ctx.sm.peekAtDepth(d); hiddenNames[n] {
			ctx.sm.renameAtDepth(d, n+"#"+method.Name)
		}
	}

	// Rename the result to the calling binding name.
	if resultOnTop {
		ctx.sm.pop()
		ctx.sm.push(bindingName)
	}

	// The caller's hidden slots get their names back.
	for d := 0; d < ctx.sm.depth(); d++ {
		if n := ctx.sm.peekAtDepth(d); strings.HasSuffix(n, hiddenSuffix) {
			ctx.sm.renameAtDepth(d, strings.TrimSuffix(n, hiddenSuffix))
		}
	}
}

// hideCallerSlots (X-0004 / X-0005) renames, for the duration of an inlined
// helper's body, every CALLER slot whose name is also one of the helper's own
// names (its parameters, its bindings including temporaries and arm-local
// ones, its loops' iteration variables; see inlinedHelperNames).
//
// Private helpers are inlined into the caller's stack, and slots are found by
// name, shallowest first. While the two methods shared one namespace, a name
// of the helper could resolve to, consume, or "rebind" a caller slot: an
// arm-local `let i` of the helper was merged as a rebind of the caller's `i`
// and consumed it (X-0005), and after the call a helper slot left under its
// name (an unread parameter or local) answered the caller's later read
// (X-0004). Hiding the caller's slot removes the collision before the body is
// lowered instead of repairing it afterwards. This replaces the old
// __shadowed_ renaming, which only covered the topmost caller slot named like
// a parameter.
//
// Exempt (still visible) unless the name is one of the helper's parameters: a
// name the helper reads from its caller's scope (helperReads, e.g.
// txPreimage) and a contract property name, both of which the body has to
// find on the caller's side. The argCount parameter slots on top are the
// helper's own and are never hidden.
//
// The hidden name is the original plus "#@<level>", where level is one more
// than the deepest level already on the stack, so a helper inlined inside
// another helper (or inside one of its arms, whose stack is a copy) can never
// confuse its hidden slots with the outer call's. Only names change: no
// opcode is emitted. With no shared name nothing is renamed.
func (ctx *loweringContext) hideCallerSlots(method *ir.ANFMethod, argCount int) (names, own map[string]bool, suffix string) {
	helperNames := map[string]bool{}
	for _, n := range inlinedHelperNames(method) {
		helperNames[n] = true
	}
	params := map[string]bool{}
	for _, p := range method.Params {
		params[p.Name] = true
	}
	exempt := ctx.helperReads(method)
	isProp := func(n string) bool {
		for _, p := range ctx.properties {
			if p.Name == n {
				return true
			}
		}
		return false
	}
	level := 0
	for d := 0; d < ctx.sm.depth(); d++ {
		n := ctx.sm.peekAtDepth(d)
		if i := strings.LastIndex(n, "#@"); i >= 0 {
			if k, err := strconv.Atoi(n[i+2:]); err == nil && k > level {
				level = k
			}
		}
	}
	suffix = "#@" + strconv.Itoa(level+1)
	names = map[string]bool{}
	for d := argCount; d < ctx.sm.depth(); d++ {
		n := ctx.sm.peekAtDepth(d)
		if n == "" || !helperNames[n] {
			continue
		}
		if !params[n] && (exempt[n] || isProp(n)) {
			continue
		}
		ctx.sm.renameAtDepth(d, n+suffix)
		names[n] = true
	}
	own = map[string]bool{}
	for n := range helperNames {
		if params[n] || (!exempt[n] && !isProp(n)) {
			own[n] = true
		}
	}
	return names, own, suffix
}

// inlinedHelperNames (X-0004 / X-0005) lists every name an inlined private
// method can put a slot under: its parameters, the bindings of its body
// (temporaries included, through if arms and loop bodies) and its loops'
// iteration variables. Names of the methods IT calls are not included: each
// of those calls is inlined, and hidden from, on its own.
func inlinedHelperNames(method *ir.ANFMethod) []string {
	seen := map[string]bool{}
	var names []string
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, p := range method.Params {
		add(p.Name)
	}
	work := [][]ir.ANFBinding{method.Body}
	for len(work) > 0 {
		bs := work[len(work)-1]
		work = work[:len(work)-1]
		for i := range bs {
			add(bs[i].Name)
			v := &bs[i].Value
			switch v.Kind {
			case "if":
				work = append(work, v.Then, v.Else)
			case "loop":
				add(v.IterVar)
				work = append(work, v.Body)
			}
		}
	}
	return names
}

// results is the `if` node's declared result slots, deepest first (see
// ir.ANFValue.Results). Empty for an `if` that carries at most one result,
// and then every path below behaves exactly as it did before the
// multi-result contract existed.
func (ctx *loweringContext) lowerIf(bindingName, cond string, thenBindings, elseBindings []ir.ANFBinding, results []string, bindingIndex int, lastUses map[string]int, terminalAssert ...bool) {
	ta := len(terminalAssert) > 0 && terminalAssert[0]

	// The ANF wire format has no version field, and --ir / --ir-parity are
	// documented surfaces that feed a checked-in ANF JSON straight into this
	// pass. An ANF produced BEFORE the multi-result node carries the trailing
	// `__merge$` block WITHOUT Results — back then the block was a naming
	// CONVENTION this pass recognised, and no tier recognises it any more. It
	// deserialises cleanly, the declared count is 0, and the result count falls
	// back to thenDepth - parentDepth, which counts the arm's untrimmed block
	// residue as results. Refuse it: the block can only be emitted by
	// appendBranchResults, which only runs for an `if` that declares Results,
	// so block-without-results is by construction an ANF no current compiler
	// could have produced. Emits no opcodes.
	if len(results) == 0 {
		for _, b := range append(append([]ir.ANFBinding{}, thenBindings...), elseBindings...) {
			if strings.HasPrefix(b.Name, ir.MergedLocalTempPrefix) {
				panic(fmt.Sprintf(
					"ANF produced by a pre-multi-result compiler: the conditional's arm "+
						"carries a '%s' block but the node declares no results (binding '%s'). "+
						"That block used to be a naming convention this pass inferred results "+
						"from; it is now a declared contract, and no tier reads the convention "+
						"any more. Recompile the source with the current compiler instead of "+
						"reusing the stored ANF. binding='%s'.",
					ir.MergedLocalTempPrefix, b.Name, bindingName))
			}
		}
	}

	// Result slots are identified BY NAME — the layout assertion below compares
	// the arm's top-N slot names against this list, so two identically-named
	// results are indistinguishable and the assertion would be satisfied by
	// coincidence while one value silently replaced the other. ANF lowering
	// refuses the source shape that produces it; this guards the --ir path,
	// where the list arrives as data.
	if len(results) > 1 {
		seen := make(map[string]bool, len(results))
		for _, r := range results {
			if seen[r] {
				panic(fmt.Sprintf(
					"Internal codegen error: the conditional declares duplicate result "+
						"names [%s]. Result slots are matched by name, so duplicates cannot "+
						"be told apart and one value would silently replace the other. "+
						"binding='%s'.", strings.Join(results, ", "), bindingName))
			}
			seen[r] = true
		}
	}

	// NEW-015: does an ARM read the condition again?
	//
	// lastUses is keyed by the index of the ENCLOSING binding, and collectRefs
	// deliberately recurses into Then/Else so an arm-only ref is not dropped
	// early. Both facts together mean an arm's read of the condition lands on
	// THIS binding's index — indistinguishable from a ref used only as the
	// condition. isLastUse then said "yes, consume it", bringToTop ROLLed the
	// slot away, and the arm looked for a value that was no longer there:
	//
	//     let f: boolean = c > 0n;
	//     assert(f ? c > 10n : !f);
	//     //  Value 'f' not found on stack (stack has 1 items: [c])
	//
	// Legal source, accepted by validate and typecheck, rejected here — so
	// there was no diagnostic a developer could act on. It only ever bit when
	// the condition local was DEAD after the if; one that stayed live was
	// already covered by the lastIdx > bindingIndex rule below, which is why
	// the shape looked like it worked. && / || desugar to this node, so
	// `f || !f` routes through the same path.
	condReadInArms := false
	for _, b := range thenBindings {
		if containsRef(collectRefs(&b.Value), cond) {
			condReadInArms = true
			break
		}
	}
	if !condReadInArms {
		for _, b := range elseBindings {
			if containsRef(collectRefs(&b.Value), cond) {
				condReadInArms = true
				break
			}
		}
	}

	isLast := !condReadInArms && ctx.isLastUse(cond, bindingIndex, lastUses)
	ctx.bringToTop(cond, isLast)
	ctx.sm.pop() // OP_IF consumes the condition

	// Identify parent-scope items still needed after this if-expression.
	protectedRefs := make(map[string]bool)
	for ref, lastIdx := range lastUses {
		if lastIdx > bindingIndex && ctx.sm.has(ref) {
			protectedRefs[ref] = true
		}
	}

	// A condition the arms re-read was PICKed just above, so the slot survived
	// OP_IF. Protect it for the same reason the merged-local block below is
	// protected: only ONE arm may hold the read, so letting that arm consume
	// the slot would leave the two arms at different depths over a name the
	// parent still models.
	if condReadInArms && ctx.sm.has(cond) {
		protectedRefs[cond] = true
	}

	// The K>=2 merged-local block reads every merged local in BOTH arms, and
	// that read is RECONCILIATION, not a use: it is what makes each arm leave
	// exactly K equally-named result slots for the N>=2 reconcile below to
	// adopt. So the merged locals must be copied, never consumed — regardless
	// of whether the ENCLOSING scope reads them again.
	//
	// appendMergedLocalResults (ANF lowering) states that as its premise:
	// "pass 1 always COPIES ... because a local live after the if is in
	// outerProtectedRefs". Enclosing-scope liveness is the wrong question, and
	// the premise silently failed for every merged local whose last enclosing
	// use IS this if — which is EVERY merged local of an if in a loop body,
	// since the body's last-use map ends at the if itself.
	//
	// What happened then: pass 1 ROLLED instead of picking, the arm's stack
	// effect stopped being +K, the arms ended at different depths, phase 3
	// padded the shortfall with EMPTY pushes, elseMatchesThenNResultLayout saw
	// an unnamed slot where it needed the merged name, and control fell through
	// to the single-slot fallback push(bindingName) — ONE stackMap name
	// registered for K physical results, with acc/wacc still naming the dead
	// pre-if slots. `for (i<2) { if (i<5) { acc = acc + step;
	// wacc = wacc + acc; } }` with step = 3 produced wacc = 3 where the source
	// says 9: silently in a stateless contract, and as a permanently
	// unspendable UTXO in a stateful one.
	//
	// Byte-neutral for every program whose merged locals were already live
	// after the if: those names are already protected above, which is precisely
	// why those programs compiled correctly.
	//
	// Now driven by the node's DECLARED results instead of by recognising a
	// trailing __merge$ block, so an arm-written property is protected on the
	// same footing as a rebound local.
	for _, name := range results {
		if ctx.sm.has(name) {
			protectedRefs[name] = true
		}
	}

	// F-0032: names an enclosing loop reads again although nothing after this
	// `if` in its body does, unless the rest of the body rebinds them.
	liveAfter := map[string]bool{}
	for n, last := range ctx.liveAtEnd {
		if last <= bindingIndex {
			liveAfter[n] = true
		}
	}
	readLater := func(n string) bool { return protectedRefs[n] || liveAfter[n] }

	// Snapshot parent stackMap names before branches run
	preIfNames := ctx.sm.namedSlots()

	// Lower then-branch
	thenCtx := newLoweringContext(nil, ctx.properties)
	thenCtx.sm = ctx.sm.clone()
	thenCtx.outerProtectedRefs = protectedRefs
	// F-0048: what the enclosing scopes read after this `if`. Only an arm
	// that holds a getStateScript() consults it.
	var armGssAfter map[string]bool
	if holdsGetStateScript(thenBindings) || holdsGetStateScript(elseBindings) {
		armGssAfter = ctx.gssAfterBinding(bindingIndex)
	}
	thenCtx.gssAfter = armGssAfter
	// R-010: branch arms lower in a FRESH context, so the contract-level
	// OP_CODESEPARATOR decision has to be carried in explicitly. Without this a
	// checkPreimage inside an if-branch emits a stray per-method separator,
	// which executes AFTER the script-level one and re-narrows scriptCode.
	thenCtx.scriptLevelCodeSeparator = ctx.scriptLevelCodeSeparator
	// N-051: same reason as R-010 above. newLoweringContext starts with an
	// EMPTY privateMethods map, so a `method_call` inside an arm found no
	// callee, lowerMethodCall fell through to lowerCall, and the helper lowered
	// to a bare push — the arm silently computed a value the source never asked
	// for, and the callee body made no difference to the bytes. Private helpers
	// are source-level substitution (spec/semantics.md §6.3), which stack
	// lowering performs; an arm is not a different scope for that.
	thenCtx.privateMethods = ctx.privateMethods
	thenCtx.helperReadsMemo = ctx.helperReadsMemo // shared: one contract
	// N-007 / issue #130: the arm's cloned stack carries the parent's reserved
	// `__param_<name>` slot for a param that shadows a mutable property, so the
	// arm must resolve load_param through the same map. newLoweringContext
	// starts with it EMPTY, and the arm then read the same-named deserialized
	// PROPERTY slot — the stale on-chain state — in place of the caller's
	// witness argument.
	for param, slot := range ctx.renamedParams {
		thenCtx.renamedParams[param] = slot
	}
	// F-081: the same holds for array_literal metadata. An array declared
	// before the `if` is visible in the arm, and `checkMultiSig(sigs, pks)`
	// there needs its element refs; a fresh context has none and failed with
	// "array_literal metadata missing".
	thenCtx.inheritArrays(ctx)
	thenCtx.insideBranch = true
	// F-0130: see dropRebindPredecessors. An `if` that declares results trims
	// its arms down to them, so its arms get the rule. An `if` WITHOUT results
	// nested in such an arm gets it too, against its own parent's counts:
	// whatever its arms leave behind flows straight into the enclosing arm's
	// trim, results of the enclosing `if` included. So does an `if` with an
	// else-arm (issue #280): its arms must leave the same slots, and only the
	// arm with the loop holds the extra copy. Every other `if` keeps its
	// existing paths.
	var declaredArm *declaredArmInfo
	parentCounts := countNamedSlots(ctx.sm)
	if (len(results) > 0 || len(elseBindings) > 0 || ctx.declaredArm != nil) && !ta && !ctx.inInlinedHelper {
		declaredArm = &declaredArmInfo{parentCounts: parentCounts, results: results}
	}
	thenCtx.declaredArm = declaredArm
	thenCtx.inInlinedHelper = ctx.inInlinedHelper
	thenCtx.slotsReadByPosition = ctx.slotsReadByPosition
	thenCtx.helperOutputs = ctx.helperOutputs
	thenCtx.liveAtEnd = lastRebinds(liveAfter, thenBindings) // F-0032
	thenCtx.parentCounts = parentCounts
	thenCtx.lowerBindingsWithArrays(thenBindings, ta, ctx.arrayElements)

	thenCtx.drainBranchPrivateResidue(preIfNames)

	if ta && thenCtx.sm.depth() > 1 {
		excess := thenCtx.sm.depth() - 1
		for i := 0; i < excess; i++ {
			thenCtx.emitOp(StackOp{Op: "nip"})
			thenCtx.sm.removeAtDepth(1)
		}
	}
	// N-072: under a terminal assert the arm's one remaining slot is its
	// VERDICT, which nothing reads by name. It must not keep the name of the
	// parent local it asserted (`const x = a; if (c) { assert(x); } else
	// { assert(b); }`): phase 1 below would then see "the else-arm consumed
	// `x`, the then-arm did not", DROP the verdict to match, and phase 3 pad
	// the depth back with OP_0 -- an arm that always fails.
	if ta && thenCtx.sm.depth() >= 1 {
		thenCtx.sm.pop()
		thenCtx.sm.push("")
	}

	// Lower else-branch
	elseCtx := newLoweringContext(nil, ctx.properties)
	elseCtx.sm = ctx.sm.clone()
	elseCtx.outerProtectedRefs = protectedRefs
	elseCtx.gssAfter = armGssAfter
	elseCtx.scriptLevelCodeSeparator = ctx.scriptLevelCodeSeparator
	elseCtx.privateMethods = ctx.privateMethods // N-051, see thenCtx above
	elseCtx.helperReadsMemo = ctx.helperReadsMemo
	// N-007, see thenCtx above.
	for param, slot := range ctx.renamedParams {
		elseCtx.renamedParams[param] = slot
	}
	elseCtx.inheritArrays(ctx) // F-081, see thenCtx above
	elseCtx.insideBranch = true
	elseCtx.declaredArm = declaredArm // F-0130, see thenCtx
	elseCtx.inInlinedHelper = ctx.inInlinedHelper
	elseCtx.slotsReadByPosition = ctx.slotsReadByPosition
	elseCtx.helperOutputs = ctx.helperOutputs
	elseCtx.liveAtEnd = lastRebinds(liveAfter, elseBindings) // F-0032
	elseCtx.parentCounts = parentCounts
	elseCtx.lowerBindingsWithArrays(elseBindings, ta, ctx.arrayElements)

	elseCtx.drainBranchPrivateResidue(preIfNames)

	if ta && elseCtx.sm.depth() > 1 {
		excess := elseCtx.sm.depth() - 1
		for i := 0; i < excess; i++ {
			elseCtx.emitOp(StackOp{Op: "nip"})
			elseCtx.sm.removeAtDepth(1)
		}
	}
	// N-072, see thenCtx above
	if ta && elseCtx.sm.depth() >= 1 {
		elseCtx.sm.pop()
		elseCtx.sm.push("")
	}

	if ctx.slotsReadByPosition && !ta {
		ctx.refuseUnequalSpanEffects(thenCtx, elseCtx)
	}

	// Balance stack between branches so both end at the same depth.
	// When addOutput is inside an if-then with no else, the then-branch
	// consumes stack items and pushes a serialized output, while the
	// else-branch leaves the stack unchanged. Both must end at the same
	// depth for correct execution after OP_ENDIF.
	//
	// Fix: identify items consumed by the then-branch (present in parent
	// but gone after then). Emit targeted ROLL+DROP in the else-branch
	// to remove those same items, then push empty bytes as placeholder.
	// OP_CAT with empty bytes is identity (no-op for output hashing).
	// Identify items consumed asymmetrically between branches.
	// Phase 1: collect consumed names from both directions.
	//
	// NEW-018: counted by MULTIPLICITY, not by name-set membership.
	//
	// A parent stack legitimately holds the same name in more than one slot — a
	// loop rebinding a local leaves one slot per unrolled iteration, all named
	// `acc`, of which only the shallowest is ever read (the model resolves a
	// name to its shallowest slot). When an arm ROLLs that live slot away, the
	// name is STILL in the arm's name SET because the dead residue slot beneath
	// it carries the same name — so the set-difference this phase used to
	// compute saw nothing consumed, emitted no matching drop in the sibling, and
	// left the two arms one slot apart.
	//
	// Phase 3 then "fixed" the depth with an anonymous pad. A pad restores the
	// COUNT but not the POSITION: the arm that lost a slot from the middle of
	// the region gets a placeholder next to its result, while the sibling still
	// holds the real value in the original slot. The two arms leave positionally
	// different stacks, the parent adopts one of them, and every slot the other
	// arm holds below the result is off by one:
	//
	//     let acc = p; let wacc = 0n;
	//     for (…) for (…) { acc = acc + p; wacc = wacc + acc; }
	//     let br0 = 0n; const sib0 = p;
	//     if (p === 0n) { br0 = p; }
	//     assert((p >= 0n ? acc >= 0n : false) ? (br0 < sib0) : false);
	//
	// The inner conditional is the CONDITION of the outer one. Its then-arm
	// consumes the live `acc`; the parent holds `acc` twice, so phase 1 missed
	// it and the arms came back as `[t · br0 sib0 …]` against
	// `[t br0 sib0 acc …]`. With p = 1 the source ACCEPTS and the AST
	// interpreter accepts; the script engines reject the spend with "The top
	// stack element must be truthy after script evaluation" — an ordinary
	// contract deployed to a permanently unspendable UTXO. It needs no `&&`: a
	// plain nested ternary reaches it, and `a && b && c` is left-associative, so
	// it is also what blocked the short-circuit desugar.
	//
	// Counting occurrences instead makes the sibling drop its matching slot,
	// both arms end at the same depth with the same layout, and no pad is needed
	// at all. Byte-neutral for every parent stack with no duplicated name: for a
	// name held once, "parent has 1, arm has 0" is exactly the old
	// `!postThenNames[name]`, and the drop depths are the same list.
	preIfCounts := countNamedSlots(ctx.sm)
	thenCounts := countNamedSlots(thenCtx.sm)
	elseCounts := countNamedSlots(elseCtx.sm)
	var consumedNames []string
	var elseConsumedNames []string
	// Iterate the parent's slots, not the count map, so the result order is
	// deterministic — Go randomises map iteration.
	seen := make(map[string]bool, len(preIfCounts))
	for i := 0; i < ctx.sm.depth(); i++ {
		name := ctx.sm.peekAtDepth(i)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		// An arm can also hold MORE copies of a name than the parent: two
		// conditionals in a row that rebind it leave a slot each. The sibling
		// then drops every copy beyond the ones the other arm still has, not one
		// per slot the other arm lost. The same number unless the arm has extras.
		held, inThen, inElse := preIfCounts[name], thenCounts[name], elseCounts[name]
		if inThen < min(held, inElse) {
			for j := inThen; j < inElse; j++ {
				consumedNames = append(consumedNames, name)
			}
		} else if inElse < min(held, inThen) {
			for j := inElse; j < inThen; j++ {
				elseConsumedNames = append(elseConsumedNames, name)
			}
		}
	}

	// F-0032: matching the arms drops the SHALLOWEST slot of the name in the
	// sibling, its live value. That is only right for a name nothing reads
	// again. Checked rather than assumed. Emits no opcodes.
	for _, names := range [][]string{consumedNames, elseConsumedNames} {
		for _, name := range names {
			if readLater(name) {
				panic(fmt.Sprintf("internal codegen error: one arm of the conditional gives up a slot of '%s', which is read after it, so the other arm would lose the live value and keep an earlier copy. binding='%s'.", name, bindingName))
			}
		}
	}

	// Phase 2: perform ALL drops before any placeholder pushes.
	// This prevents double-placeholder when bilateral drops balance each other.
	if len(consumedNames) > 0 {
		depths := dropDepthsFor(elseCtx.sm, consumedNames)
		for _, depth := range depths {
			if depth == 0 {
				elseCtx.emitOp(StackOp{Op: "drop"})
				elseCtx.sm.pop()
			} else if depth == 1 {
				elseCtx.emitOp(StackOp{Op: "nip"})
				elseCtx.sm.removeAtDepth(1)
			} else {
				elseCtx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(depth))})
				elseCtx.sm.push("")
				elseCtx.emitOp(StackOp{Op: "roll", Depth: depth})
				elseCtx.sm.pop()
				removed := elseCtx.sm.removeAtDepth(depth)
				elseCtx.sm.push(removed)
				elseCtx.emitOp(StackOp{Op: "drop"})
				elseCtx.sm.pop()
			}
		}
	}
	if len(elseConsumedNames) > 0 {
		depths := dropDepthsFor(thenCtx.sm, elseConsumedNames)
		for _, depth := range depths {
			if depth == 0 {
				thenCtx.emitOp(StackOp{Op: "drop"})
				thenCtx.sm.pop()
			} else if depth == 1 {
				thenCtx.emitOp(StackOp{Op: "nip"})
				thenCtx.sm.removeAtDepth(1)
			} else {
				thenCtx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(depth))})
				thenCtx.sm.push("")
				thenCtx.emitOp(StackOp{Op: "roll", Depth: depth})
				thenCtx.sm.pop()
				removed := thenCtx.sm.removeAtDepth(depth)
				thenCtx.sm.push(removed)
				thenCtx.emitOp(StackOp{Op: "drop"})
				thenCtx.sm.pop()
			}
		}
	}

	// Issue #178: both arms now hold the same inherited slots, but not
	// necessarily in the parent's ORDER. Rebinding a local that is dead after the
	// `if` consumes its slot and pushes the new value on top (`w = w - 1n` turns
	// [w k] into [k w]); a nested `if` without `else` that rebinds a live local
	// leaves the new value on top of its neighbours. Everything below reads the
	// arms by position and the parent goes on modelling its own order, so a read
	// of a moved slot on that path took its neighbour's value.
	//
	// Roll each arm's inherited slots back into the parent's pre-`if` order: the
	// same contract the #149 sinkBelow repair keeps for declared results, one
	// layer earlier, so the parent's model of every slot it does not adopt stays
	// "the depth it recorded before the branch" on every path. Emits nothing for
	// an arm already in that order. Before the result trim, which removes the
	// slots just beneath the results and so needs every inherited slot below
	// them.
	inheritedOrder := thenCtx.parentOrder(ctx.sm)
	elseInheritedOrder := elseCtx.parentOrder(ctx.sm)
	if strings.Join(inheritedOrder, "\x00") != strings.Join(elseInheritedOrder, "\x00") {
		panic(fmt.Sprintf("internal codegen error: the conditional's arms inherit different parent slots (%v after the then-arm, %v after the else-arm); binding=%q", inheritedOrder, elseInheritedOrder, bindingName))
	}
	thenCtx.alignInheritedLayout(ctx.sm, inheritedOrder)
	elseCtx.alignInheritedLayout(ctx.sm, inheritedOrder)

	// Trim each arm down to exactly its declared result slots.
	//
	// ANF lowering ends both arms with an identical N-binding block that
	// rebinds every declared result from a `__merge$<i>` temp (see
	// appendBranchResults). That block leaves the N live values on top in the
	// same canonical order in both arms — but BENEATH them each arm still
	// holds whatever its own body produced, and those differ per arm.
	// Everything beneath the N results is dead: the block copied each result
	// before rebinding it, and a branch-local binding is not visible after the
	// `if`.
	//
	// Runs AFTER the phase-2 consumption drops, so both arms have given up the
	// same parent slots and share one base depth.
	//
	// NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. Phase 1
	// now makes both arms give up the same slot of a name the parent holds
	// twice, so the base depth has to count that slot as given up too —
	// otherwise targetDepth is one too high, the trim below does nothing, and
	// the layout assertion fires on a program that is actually well-formed.
	nDeclared := len(results)
	if nDeclared >= 1 {
		stillHeldCounts := countNamedSlots(thenCtx.sm)
		consumedFromParent := 0
		for name, held := range preIfCounts {
			if lost := held - stillHeldCounts[name]; lost > 0 {
				consumedFromParent += lost
			}
		}
		targetDepth := ctx.sm.depth() - consumedFromParent + nDeclared
		for _, armCtx := range []*loweringContext{thenCtx, elseCtx} {
			for armCtx.sm.depth() > targetDepth {
				// X-0032: the trim assumes every slot beneath the results is
				// dead. A local the arm reassigns only inside a NESTED
				// conditional is not among `results`, its new value sits here
				// and an earlier copy stays deeper; dropping it leaves every
				// later read on the earlier copy. Refuse (emits no opcodes).
				// Same rule as the TS reference.
				doomed := armCtx.sm.peekAtDepth(nDeclared)
				doomedIsResult := false
				for _, r := range results {
					if r == doomed {
						doomedIsResult = true
					}
				}
				if doomed != "" && readLater(doomed) && !doomedIsResult && armCtx.sm.count(doomed) > 1 {
					panic(fmt.Sprintf("conditional reassigns local '%s' only inside a nested conditional of one arm, so '%s' is not among the values the conditional merges and its new value would be discarded in favour of an earlier copy. Refusing rather than emit a script that checks the wrong value: also assign '%s' directly in that arm, after the nested conditional.", doomed, doomed, doomed))
				}
				armCtx.dropSlotAtDepth(nDeclared)
			}
		}

		// The declared contract, checked rather than assumed: after the trim,
		// each arm's top N slots must BE the declared results, in the declared
		// order (results[0] deepest). appendBranchResults is what makes this
		// true; if it ever stops being true the arms disagree on layout, which
		// is precisely the failure that produced the 2026-08 miscompile family.
		// Emits no opcodes.
		for _, arm := range []struct {
			label string
			c     *loweringContext
		}{{"then", thenCtx}, {"else", elseCtx}} {
			if arm.c.sm.depth() != targetDepth {
				panic(fmt.Sprintf("internal codegen error: branch result layout mismatch — the %s-arm of the conditional ends at depth %d, but its %d declared result(s) require depth %d; binding=%q", arm.label, arm.c.sm.depth(), nDeclared, targetDepth, bindingName))
			}
			for i := 0; i < nDeclared; i++ {
				want := results[nDeclared-1-i]
				got := arm.c.sm.peekAtDepth(i)
				if got != want {
					panic(fmt.Sprintf("internal codegen error: branch result layout mismatch — the %s-arm of the conditional holds %q where the node declares %q (slot %d of [%s]); every later operand would resolve to the wrong slot; binding=%q", arm.label, got, want, nDeclared-1-i, strings.Join(results, ", "), bindingName))
				}
			}
		}
	}

	// Besides its value, an arm can leave unread locals of a private method
	// called there: the last one is on top when the method returns nothing, and
	// one named like a leftover of an earlier call is not drained. When the arms
	// leave different ones, phase 3 or the depth check after OP_ENDIF refuses, so
	// drop them. The value is the slot named like the arm's last binding. When
	// only one arm has one, the conditional has no value: drop that slot too. A
	// slot of a property is state, which no use list names: leave it to the checks.
	if nDeclared == 0 && !ta && !ctx.slotsReadByPosition && len(thenBindings) > 0 && len(elseBindings) > 0 {
		armCounts := countNamedSlots(thenCtx.sm)
		base := ctx.sm.depth()
		for name, held := range preIfCounts {
			base -= max(0, held-armCounts[name])
		}
		extras := func(c *loweringContext) []string {
			var names []string
			for d := 0; d < c.sm.depth()-base; d++ {
				names = append(names, c.sm.peekAtDepth(d))
			}
			return names
		}
		a, b := extras(thenCtx), extras(elseCtx)
		differ := len(a) != len(b) || (len(a) >= 2 && (slices.Contains(a, "") || !slices.Equal(a, b)))
		keep := 0
		if len(a) > 0 && len(b) > 0 && a[0] == thenBindings[len(thenBindings)-1].Name && b[0] == elseBindings[len(elseBindings)-1].Name {
			keep = 1
		}
		_, valueRead := lastUses[bindingName]
		if differ && (keep == 1 || !valueRead) {
			dead := true
			for _, names := range [][]string{a[keep:], b[keep:]} {
				for _, n := range names {
					isProp := slices.ContainsFunc(ctx.properties, func(p ir.ANFProperty) bool { return p.Name == n })
					dead = dead && (n == "" || !readLater(n) && !isProp)
				}
			}
			for _, c := range []*loweringContext{thenCtx, elseCtx} {
				for dead && c.sm.depth() > base+keep {
					c.dropSlotAtDepth(keep)
				}
			}
		}
	}

	// Phase 3: depth-balance reconciliation after ALL drops.
	//
	// Compensate the FULL depth difference between the branches — NOT just a
	// single item. A conditional write of N state fields leaves N result
	// values on the then-branch, so the (empty) else-branch must preserve N
	// old values. Issue #99 Bug 1: the previous single-shot check only balanced
	// a 1-item difference, leaving N>=2 conditional writes imbalanced by (N-1)
	// and the update branch unspendable.
	for thenCtx.sm.depth() > elseCtx.sm.depth() {
		resultDepth := thenCtx.sm.depth() - elseCtx.sm.depth() - 1
		thenName := thenCtx.sm.peekAtDepth(resultDepth)
		if len(elseBindings) == 0 && thenName != "" && elseCtx.sm.has(thenName) {
			varDepth := elseCtx.sm.findDepth(thenName)
			if varDepth == 0 {
				elseCtx.emitOp(StackOp{Op: "dup"})
			} else {
				elseCtx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(varDepth))})
				elseCtx.sm.push("")
				elseCtx.emitOp(StackOp{Op: "pick", Depth: varDepth})
				elseCtx.sm.pop()
			}
			elseCtx.sm.push(thenName)
		} else {
			// R-161: this is the DANGEROUS padding path, and it is the one the
			// #99 guard below was meant to catch — except that guard sits
			// AFTER these loops, which terminate only at equality, so it could
			// never fire. Moved here, where it can.
			//
			// Padding an EMPTY else arm is the legitimate #99 fallback: the arm
			// has no bindings of its own, so an unnamed placeholder is a
			// faithful stand-in for "the then-arm's result the spender did not
			// produce". Padding a NON-EMPTY else arm is not: the arm computed
			// something, the depths disagree anyway, and an empty push writes a
			// slot the post-ENDIF code will read as a value. That is the
			// mechanism behind CL-BUG-125's OP_0 in the taken arm.
			//
			// Measured before this change: across 154 contracts in examples/
			// and conformance/, these padding loops execute ZERO times. Both
			// the padding and the guard it was paired with were dead code that
			// read as protection.
			if len(elseBindings) != 0 {
				panic(fmt.Sprintf("internal codegen error: conditional needs %d placeholder push(es) to balance a NON-EMPTY else arm (then depth %d != else depth %d); an empty push there becomes a value the post-ENDIF code reads (see GitHub issue #99 and the OP_0-in-the-taken-arm shape); binding=%q", thenCtx.sm.depth()-elseCtx.sm.depth(), thenCtx.sm.depth(), elseCtx.sm.depth(), bindingName))
			}
			elseCtx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{}}})
			elseCtx.sm.push("")
		}
	}
	for elseCtx.sm.depth() > thenCtx.sm.depth() {
		// R-161: the mirror case — a then-arm shallower than the else. There is
		// no "empty then arm" exemption to make here: a then arm that left
		// fewer results than the else arm is the same disagreement seen from
		// the other side.
		if len(thenBindings) != 0 {
			panic(fmt.Sprintf("internal codegen error: conditional needs %d placeholder push(es) to balance a NON-EMPTY then arm (else depth %d != then depth %d); binding=%q", elseCtx.sm.depth()-thenCtx.sm.depth(), elseCtx.sm.depth(), thenCtx.sm.depth(), bindingName))
		}
		thenCtx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{}}})
		thenCtx.sm.push("")
	}

	// Layer B — branch-balance invariant (#99 Bug 1).
	//
	// The two arms of an OP_IF/OP_ELSE MUST leave the stack at identical depth;
	// otherwise the post-ENDIF code (generated against a single assumed depth)
	// is only correct for the branch the spender does not take, producing a
	// silently-unspendable script. The VM does not enforce branch balance, so
	// this is the compiler's responsibility.
	//
	// R-161: there used to be a panic HERE, and it could not fire. Phase 3's
	// two loops each add exactly one slot to the shallower arm and terminate
	// only at equality, so by the time control reaches this line the depths are
	// equal by construction — a guard citing GitHub issue #99 that reads as
	// protection and provides none. The real check now lives inside those
	// loops, on the padding itself, where the disagreement is still visible.
	// The equality below is therefore an invariant, not a test, and is left as
	// a comment rather than a panic that can never run.

	// Layer D: equal depth is not enough, the arms must agree slot by slot on
	// every name the parent can read after OP_ENDIF. A slot only one arm names
	// is skipped: a phase-3 placeholder, or the `if`'s own value, which each arm
	// binds under its own temporary. Two different parent names at the same
	// depth mean one path reads its neighbour's value (#178). Emits no opcodes.
	for d := 0; d < thenCtx.sm.depth(); d++ {
		tn := thenCtx.sm.peekAtDepth(d)
		en := elseCtx.sm.peekAtDepth(d)
		if tn != "" && en != "" && tn != en && preIfNames[tn] && preIfNames[en] {
			panic(fmt.Sprintf("internal codegen error: conditional arms leave different stack layouts (depth %d holds %q after the then-arm and %q after the else-arm), so every later read of either slot would take the wrong value on one path (see GitHub issue #178); binding=%q", d, tn, en, bindingName))
		}
	}

	thenOps := thenCtx.ops
	elseOps := elseCtx.ops

	ifOp := StackOp{
		Op:   "if",
		Then: thenOps,
	}
	if len(elseOps) > 0 {
		ifOp.Else = elseOps
	}
	ctx.emitOp(ifOp)

	// Physical slots this function drops AFTER OP_ENDIF, while reconciling the
	// parent stackMap against the arms' results. Counted because the invariant
	// at the end of lowerIf cannot compare the two depths directly: the
	// post-ENDIF reconcile legitimately ROLL/DROPs stale slots out from under
	// the results, so those drops have to be added back before comparing.
	postEndifDrops := 0

	// Reconcile parent stackMap: remove items consumed by the branches.
	//
	// NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. When the
	// arms consume the live slot of a name the parent holds twice, the parent
	// must give up one slot too — the set test kept both, so the parent modelled
	// one more slot than the arms physically left and the adopt below saw
	// armDepth == parentDepth and pushed nothing at all.
	postBranchCounts := countNamedSlots(thenCtx.sm)
	for name, held := range preIfCounts {
		for excess := held - postBranchCounts[name]; excess > 0 && ctx.sm.has(name); excess-- {
			ctx.sm.removeAtDepth(ctx.sm.findDepth(name))
		}
	}

	// #178: what the parent still models is exactly the slots both arms
	// inherited, and the arms were rolled into the parent's order above. Checked
	// rather than assumed. Emits no opcodes.
	{
		var modelled []string
		for _, n := range ctx.sm.slots {
			if n != "" {
				modelled = append(modelled, n)
			}
		}
		if strings.Join(modelled, "\x00") != strings.Join(inheritedOrder, "\x00") {
			panic(fmt.Sprintf("internal codegen error: after OP_ENDIF the parent models %v but both arms leave their inherited slots as %v; binding=%q", modelled, inheritedOrder, bindingName))
		}
	}

	// C27: the N>=2 result reconcile below also applies when the else-branch is
	// PRESENT and BOTH arms wrote the same N mutable fields (e.g. each branch
	// runs `this.a = ...; this.b = ...`). This is the else-present twin of the
	// empty-else fix (#99 Bug 1). Without it, lowerIf falls through to
	// `push(bindingName)` further down — registering ONE stackMap name for N
	// physical results — so the state serialization emits against the wrong
	// slot (OP_NUM2BIN on a byte string) and the continuation is unspendable (a
	// funds-safety bug). Only fire when both arms leave the identical top-N
	// property names in the identical order, so a single post-ENDIF reconcile
	// is valid regardless of which branch the spender takes. The single-field
	// same-property case (N==1, "turn flip") is unaffected — it still takes the
	// dedicated path below.
	nResults := thenCtx.sm.depth() - ctx.sm.depth()
	elseMatchesThenNResultLayout := len(elseBindings) > 0 && nResults >= 2 && elseCtx.sm.depth()-ctx.sm.depth() == nResults
	if elseMatchesThenNResultLayout {
		for i := 0; i < nResults; i++ {
			tn := thenCtx.sm.peekAtDepth(i)
			if tn == "" || tn != elseCtx.sm.peekAtDepth(i) {
				elseMatchesThenNResultLayout = false
				break
			}
		}
	}

	// X-0032, zero-result route: the fallback below registers the arms' top
	// slot under the `if`'s own name. When that slot is a local an arm
	// reassigned only inside a nested conditional, the parent keeps the
	// earlier copy under the local's name and every later read takes it.
	// Refuse (emits no opcodes). Same rule as the TS reference.
	refuseStaleFallbackAdopt := func() {
		for _, armCtx := range []*loweringContext{thenCtx, elseCtx} {
			if armCtx.sm.depth() == 0 {
				continue
			}
			top := armCtx.sm.peekAtDepth(0)
			if top != "" && top != bindingName && readLater(top) && ctx.sm.has(top) {
				panic(fmt.Sprintf("conditional reassigns local '%s' only inside a nested conditional of one arm, so '%s' is not among the values the conditional merges and its new value would be discarded in favour of an earlier copy. Refusing rather than emit a script that checks the wrong value: also assign '%s' directly in that arm, after the nested conditional.", top, top, top))
			}
		}
	}

	// The if expression may produce a result value on top.
	if nDeclared >= 1 {
		// DECLARED RESULTS. Both arms were normalised by appendBranchResults
		// and the layout check above proved they hold exactly `results`, so the
		// parent adopts them BY THE DECLARED ORDER — no counting of trailing
		// __merge$ bindings, no comparison of arm depths, no inference of which
		// names are still live. results[0] is the deepest slot, matching the
		// order pass 2 of the normalisation rebound them in.
		//
		// Then each parent slot the block shadows (the pre-`if` binding of a
		// merged local, the stale value of a written property) is physically
		// rolled out from under the results, exactly as the pre-existing N>=2
		// reconcile did — which is why the four __merge$ goldens keep their
		// bytes.
		for _, name := range results {
			ctx.sm.push(name)
		}
		// How far below the result block the deepest stale slot sat. Adopting a
		// result puts it ON TOP, but its pre-`if` binding lived at depth `d`,
		// i.e. BENEATH the `d - nDeclared` slots in between. Removing the stale
		// copy does not reorder those in-between slots, so after the loop the
		// adopted result has crossed them: the layout is rotated even though the
		// NAME SET and the DEPTH are both unchanged. That is invisible to the
		// reconcile's name-set check and to the depth check below, and it is the
		// whole of issue #149 — see `sinkBelow` below.
		sinkBelow := 0
		for i := nDeclared - 1; i >= 0; i-- {
			name := results[i]
			for d := nDeclared; d < ctx.sm.depth(); d++ {
				if ctx.sm.peekAtDepth(d) == name {
					ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(d))})
					ctx.sm.push("")
					ctx.emitOp(StackOp{Op: "roll", Depth: d})
					ctx.sm.pop()
					rolled := ctx.sm.removeAtDepth(d)
					ctx.sm.push(rolled)
					ctx.emitOp(StackOp{Op: "drop"})
					ctx.sm.pop()
					postEndifDrops++
					crossed := d - nDeclared
					if crossed < sinkBelow {
						sinkBelow--
					} else {
						sinkBelow = crossed
					}
					break
				}
			}
		}

		// Restore the inherited layout: sink the whole result block back under
		// the `sinkBelow` slots it just crossed, so BOTH paths of the enclosing
		// `if` leave the same slot order and every post-OP_ENDIF read resolves
		// against the layout it was generated for. Rolling the deepest item of
		// the (nDeclared + sinkBelow) window to the top, `sinkBelow` times,
		// lifts those slots back above the results while preserving their own
		// relative order.
		// Applied unconditionally, NOT gated on this `if`'s own else. The
		// asymmetry that makes #149 unspendable belongs to the ENCLOSING `if`
		// (whose fall-through path keeps the pre-`if` layout), and `lowerIf` has
		// no view of its parent here. Gating on `len(elseBindings) == 0` was
		// measured and is WRONG: the #149 inner `if` has a real else, so the gate
		// disables the repair exactly where it is needed. Restoring the pre-`if`
		// order unconditionally keeps the parent's own model — names at the
		// depths it recorded before the branch — true on every path.
		if sinkBelow > 0 {
			windowSize := nDeclared + sinkBelow
			// F-0031: the lift is only sound for slots the results do not shadow.
			// `x = x + 1n` copies `x` when the name is read again later, so the
			// previous value stays behind as a dead slot still NAMED `x`. Lifted
			// above the adopted result `x` it would win every later read. Leave the
			// results on top then: the stack map already describes that layout, and
			// an enclosing arm rolls its inherited slots back into its parent's
			// order itself (#178).
			lifts := sinkBelow
			for d := nDeclared; d < windowSize; d++ {
				dead := ctx.sm.peekAtDepth(d)
				for _, r := range results {
					if dead != "" && r == dead {
						lifts = 0
					}
				}
			}
			for j := 0; j < lifts; j++ {
				ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(windowSize - 1))})
				ctx.sm.push("")
				ctx.emitOp(StackOp{Op: "roll", Depth: windowSize - 1})
				ctx.sm.pop()
				lifted := ctx.sm.removeAtDepth(windowSize - 1)
				ctx.sm.push(lifted)
			}
		}
	} else if thenCtx.sm.depth() > ctx.sm.depth() && nResults >= 2 && (len(elseBindings) == 0 || elseMatchesThenNResultLayout) {
		// #99 Bug 1: a conditional write of N>=2 state fields leaves N result
		// values on top (new values if taken, preserved old values if skipped).
		// Record the N results in their on-stack order, then physically remove
		// the N stale old property values that now sit beneath the result block.
		resultCount := thenCtx.sm.depth() - ctx.sm.depth()
		for i := resultCount - 1; i >= 0; i-- {
			name := thenCtx.sm.peekAtDepth(i)
			if name == "" {
				name = bindingName
			}
			ctx.sm.push(name)
		}
		resultNames := make([]string, 0, resultCount)
		for i := 0; i < resultCount; i++ {
			resultNames = append(resultNames, ctx.sm.peekAtDepth(i))
		}
		for _, name := range resultNames {
			if name == "" {
				continue
			}
			for d := resultCount; d < ctx.sm.depth(); d++ {
				if ctx.sm.peekAtDepth(d) == name {
					ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(d))})
					ctx.sm.push("")
					ctx.emitOp(StackOp{Op: "roll", Depth: d})
					ctx.sm.pop()
					rolled := ctx.sm.removeAtDepth(d)
					ctx.sm.push(rolled)
					ctx.emitOp(StackOp{Op: "drop"})
					ctx.sm.pop()
					postEndifDrops++
					break
				}
			}
		}
	} else if thenCtx.sm.depth() > ctx.sm.depth() {
		// Branches increased depth — check if both updated the same property.
		thenTop := thenCtx.sm.peekAtDepth(0)
		elseTop := ""
		if elseCtx.sm.depth() > 0 {
			elseTop = elseCtx.sm.peekAtDepth(0)
		}
		isProperty := false
		for _, p := range ctx.properties {
			if p.Name == thenTop {
				isProperty = true
				break
			}
		}
		if isProperty && thenTop != "" && thenTop == elseTop && thenTop != bindingName && ctx.sm.has(thenTop) {
			// Both branches did update_prop for the same property (e.g., turn flip).
			ctx.sm.push(thenTop)
			for d := 1; d < ctx.sm.depth(); d++ {
				if ctx.sm.peekAtDepth(d) == thenTop {
					if d == 1 {
						ctx.emitOp(StackOp{Op: "nip"})
						ctx.sm.removeAtDepth(1)
					} else {
						ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(d))})
						ctx.sm.push("")
						ctx.emitOp(StackOp{Op: "roll", Depth: d})
						ctx.sm.pop()
						rolled := ctx.sm.removeAtDepth(d)
						ctx.sm.push(rolled)
						ctx.emitOp(StackOp{Op: "drop"})
						ctx.sm.pop()
					}
					postEndifDrops++
					break
				}
			}
		} else if thenTop != "" && !isProperty && len(elseBindings) == 0 && thenTop != bindingName && ctx.sm.has(thenTop) {
			// If-without-else: the then-branch reassigned a local variable that
			// was PICKed (outer-protected), leaving a stale copy on the stack.
			// Push the local name and remove the stale entry.
			ctx.sm.push(thenTop)
			for d := 1; d < ctx.sm.depth(); d++ {
				if ctx.sm.peekAtDepth(d) == thenTop {
					if d == 1 {
						ctx.emitOp(StackOp{Op: "nip"})
						ctx.sm.removeAtDepth(1)
					} else {
						ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(d))})
						ctx.sm.push("")
						ctx.emitOp(StackOp{Op: "roll", Depth: d})
						ctx.sm.pop()
						rolled := ctx.sm.removeAtDepth(d)
						ctx.sm.push(rolled)
						ctx.emitOp(StackOp{Op: "drop"})
						ctx.sm.pop()
					}
					postEndifDrops++
					break
				}
			}
		} else {
			refuseStaleFallbackAdopt()
			ctx.sm.push(bindingName)
		}
	} else if elseCtx.sm.depth() > ctx.sm.depth() {
		refuseStaleFallbackAdopt()
		ctx.sm.push(bindingName)
	} else {
		// Void if — don't push phantom
	}

	// Layer C — branch result-depth invariant.
	//
	// The stackMap is the compiler's ONLY model of the stack, so a stackMap
	// that names FEWER slots than the arms physically left is not detectable
	// anywhere downstream: every later operand silently resolves N slots off.
	// That single failure mode produced the whole 2026-08 branch/loop
	// miscompile family — wrong-but-accepted state continuations at best, and
	// scripts the interpreter rejects outright (locked funds) at worst.
	//
	// What must hold when lowerIf returns: the parent stackMap describes
	// exactly the physical stack. Both arms ended at armDepth (the
	// branch-balance guard above proves they agree), OP_ENDIF changes nothing,
	// and the only physical effect after it is the postEndifDrops stale-slot
	// drops the reconcile emitted. So:
	//
	//	ctx.sm.depth() + postEndifDrops == armDepth
	//
	// The naive ctx.sm.depth() == armDepth is WRONG — the reconcile
	// legitimately ROLL/DROPs stale slots out from under the results, which is
	// exactly what postEndifDrops counts.
	//
	// A failure here is always a codegen bug, never a user error. Emits no
	// opcodes: byte-neutral by construction. Same genre as the branch-balance
	// guard (#99), added for the same reason.
	armDepth := thenCtx.sm.depth()
	if ctx.sm.depth()+postEndifDrops != armDepth {
		panic(fmt.Sprintf("internal codegen error: branch result depth mismatch — the parent stack model does not describe the physical stack after OP_ENDIF (stackMap depth %d + %d post-ENDIF drop(s) != arm depth %d); the arms leave %d more physical slot(s) than the compiler recorded, so every later operand would resolve to the wrong slot and the script would be wrong or unspendable; binding=%q", ctx.sm.depth(), postEndifDrops, armDepth, armDepth-ctx.sm.depth()-postEndifDrops, bindingName))
	}

	if ctx.sm.depth() > 0 && ctx.sm.peekAtDepth(0) == bindingName &&
		(thenCtx.leavesSpanOutput() || elseCtx.leavesSpanOutput()) {
		ctx.addSpanOutput(bindingName)
	}

	ctx.trackDepth()

	if thenCtx.maxDepth > ctx.maxDepth {
		ctx.maxDepth = thenCtx.maxDepth
	}
	if elseCtx.maxDepth > ctx.maxDepth {
		ctx.maxDepth = elseCtx.maxDepth
	}
}

func (ctx *loweringContext) lowerLoop(bindingName string, count int, body []ir.ANFBinding, iterVar string, start *big.Int, step int, loopBindingIndex int, enclosingLastUses map[string]int) {
	// F-0048: the body runs again on the next iteration, so a getStateScript()
	// in it never consumes state slots.
	prevGssAfter := ctx.gssAfter
	ctx.gssAfter = nil
	defer func() { ctx.gssAfter = prevGssAfter }()
	// Iteration i binds `start + i*step` (issue #121). Older ANF payloads
	// without start/step describe zero-start counting-up loops.
	if start == nil {
		start = big.NewInt(0)
	}
	if step == 0 {
		step = 1
	}
	// Collect body binding names (values defined inside the loop body).
	bodyBindingNames := make(map[string]bool, len(body))
	for _, b := range body {
		bodyBindingNames[b.Name] = true
	}

	// Names (re)defined anywhere inside the loop body, nested branches
	// included. A name the body itself binds is NOT an outer ref — reassigned
	// locals (e.g. `off = off + ...` inside an if) flow through lowerIf's
	// branch-reassignment reconciliation, not through protection here.
	deepBodyBindingNames := collectDeepBindingNames(body)

	// Collect ALL outer-scope refs used anywhere in the body — including refs
	// that only occur inside nested if-branches (collectRefs recurses). The
	// previous top-level-only scan missed nested references: a const defined
	// before the loop and referenced only inside an if-branch was consumed by
	// the first iteration, making iteration 2 fail with "Value 'X' not found
	// on stack".
	outerRefs := make(map[string]bool)
	for i := range body {
		for _, ref := range collectRefs(&body[i].Value) {
			if ref != iterVar && !deepBodyBindingNames[ref] {
				outerRefs[ref] = true
			}
		}
	}
	// An inlined helper's caller-scope reads are outer refs of the body too
	// (see extendLastUsesForHelpers): the next iteration reads them again.
	helperUses := map[string]int{}
	ctx.extendLastUsesForHelpers(body, helperUses)
	for ref := range helperUses {
		if ref != iterVar && !deepBodyBindingNames[ref] {
			outerRefs[ref] = true
		}
	}

	// A local the body REBINDS and then READS AGAIN in the same iteration is
	// carried across iterations through the rebound slot, so it must survive
	// the body exactly like an outer ref. deepBodyBindingNames above excludes
	// it precisely because the body binds it — which is what made the updated
	// value consumable. See collectLoopCarriedRebinds.
	for ref := range collectLoopCarriedRebinds(body) {
		if ref != iterVar {
			outerRefs[ref] = true
		}
	}

	// F-0032: the body's rebound locals whose value is still read once a lap
	// ends, by the next lap (liveMid) or after the last one (liveFinal). What
	// the enclosing scope reads is asked precisely: a read that comes after a
	// rebinding there does not see this loop's value.
	flow := nameFlowOf(body)
	enclosing := ctx.currentBody
	after := nameFlowOf(enclosing[loopBindingIndex+1:])
	liveMid := map[string]bool{}
	liveFinal := map[string]bool{}
	for n := range deepBodyBindingNames {
		if n == iterVar {
			continue
		}
		readAfterLoop := after.readFirst[n]
		if !readAfterLoop && !after.alwaysBound[n] {
			last, ok := enclosingLastUses[n]
			_, liveAtEnd := ctx.liveAtEnd[n]
			readAfterLoop = liveAtEnd || (ok && last >= len(enclosing))
		}
		if readAfterLoop {
			liveFinal[n] = true
		}
		if readAfterLoop || flow.readFirst[n] {
			liveMid[n] = true
		}
	}
	endOfMidLap := lastRebinds(liveMid, body)
	endOfFinalLap := lastRebinds(liveFinal, body)
	reaching := lastReadsReachingEnd(body)
	// A name collectLoopCarriedRebinds already protects keeps the slot each
	// rebinding shadows, as it always did. For the others the superseded slot
	// is dropped at the rebinding, so that a later `if` cannot pick a stale
	// copy. An arm goes on holding the name as often as its parent does: the
	// reconcile in lowerIf counts same-named slots.
	dropSuperseded := map[string]int{}
	for n := range reaching {
		if !outerRefs[n] && (liveFinal[n] || (count > 1 && liveMid[n])) {
			dropSuperseded[n] = max(1, ctx.parentCounts[n])
		}
	}

	// F-081: an outer array_literal binding is metadata only — its ELEMENTS
	// are the stack slots. Protecting the array name protects nothing, so the
	// first iteration consumed the elements and the second failed with
	// "value 't0' not found on stack". Protect the elements themselves.
	outerArrays := make(map[string][]string, len(ctx.arrayElements))
	for name, elems := range ctx.arrayElements {
		outerArrays[name] = elems
	}
	for ref := range outerRefs {
		for _, e := range outerArrays[ref] {
			outerRefs[e] = true
		}
	}

	// Temporarily extend localBindings with body binding names so
	// @ref: to body-internal values can consume on last use.
	prevLocalBindings := ctx.localBindings
	newLocalBindings := make(map[string]bool, len(prevLocalBindings)+len(bodyBindingNames))
	for k, v := range prevLocalBindings {
		newLocalBindings[k] = v
	}
	for k, v := range bodyBindingNames {
		newLocalBindings[k] = v
	}
	ctx.localBindings = newLocalBindings

	for i := 0; i < count; i++ {
		// Push the iteration variable value: start + i*step (issue #121).
		// Zero-start counting-up loops (start=0, step=1) reduce to i, preserving
		// the historical byte-for-byte lowering.
		iterVal := new(big.Int).Add(start, new(big.Int).Mul(big.NewInt(int64(i)), big.NewInt(int64(step))))
		// F-0165: slots already carrying the iterator's name belong to an
		// enclosing scope (an inlined helper's loop named like a caller local).
		shadowed := ctx.sm.count(iterVar)
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bigint", BigInt: iterVal}})
		ctx.sm.push(iterVar)

		lastUses := computeLastUsesWithArrays(body, outerArrays)
		ctx.extendLastUsesForHelpers(body, lastUses)

		// Prevent outer-scope refs from being consumed by setting their
		// last-use beyond any body binding index:
		//  - in non-final iterations: always (the next iteration re-reads them);
		//  - in the FINAL iteration: when the enclosing scope still references
		//    them AFTER the loop. Previously the final iteration consumed every
		//    outer ref at its last body use, so a method param (or const)
		//    referenced after the loop was gone from the stack and was silently
		//    lowered to an OP_0/empty push — compilation succeeded, the
		//    env-based interpreter passed, but the emitted Script failed at
		//    runtime (silent interpreter <-> Script divergence).
		isFinalIteration := i == count-1
		for refName := range outerRefs {
			usedAfterLoop := false
			if enclosingLastUses != nil {
				lu, ok := enclosingLastUses[refName]
				if ok && lu > loopBindingIndex {
					usedAfterLoop = true
				}
			}
			if !isFinalIteration || usedAfterLoop {
				lastUses[refName] = len(body)
			}
		}
		live, endOfLap := liveMid, endOfMidLap
		if isFinalIteration {
			live, endOfLap = liveFinal, endOfFinalLap
		}
		for n := range reaching {
			if live[n] {
				lastUses[n] = len(body)
			}
		}
		prevLiveAtEnd := ctx.liveAtEnd
		ctx.liveAtEnd = endOfLap

		// F-259: each body binding's ops carry that binding's own location (a
		// binding without one keeps the loop's). The iteration-variable push
		// above and the cleanup below stay on the loop's location.
		loopLoc := ctx.currentSourceLoc
		for j, binding := range body {
			if binding.SourceLoc != nil {
				ctx.currentSourceLoc = binding.SourceLoc
			}
			ctx.currentBody = body
			ctx.lowerBinding(&binding, j, lastUses)
			ctx.refuseUnreadResult(&binding, lastUses)
			ctx.dropRebindPredecessors(binding.Name) // F-0130
			ctx.dropSupersededSlots(binding.Name, dropSuperseded[binding.Name]) // F-0032
			ctx.currentSourceLoc = loopLoc
		}

		ctx.liveAtEnd = prevLiveAtEnd

		// Clean up the iteration variable if it was not consumed by the body.
		// The body may not reference iterVar at all, leaving it on the stack.
		//
		// R-186 / R-292: it is not always on TOP when that happens. A body whose
		// last binding LEAVES a value — the accumulator `sum = sum + x`, which
		// rebinds `sum` in place and ends holding it — buries the iteration
		// variable one slot down. Dropping only at depth 0 left one slot behind
		// per iteration, until the leak alone crossed maxStackDepth and the
		// compiler refused a contract with a working set of three. Removing it
		// wherever it sits is the same operation drainBranchPrivateResidue
		// performs, spelled the same way.
		//
		// F-0165: inside an inlined helper, only when the body left the
		// iterator's OWN slot. A name lookup alone also finds an enclosing slot
		// of the same name — the caller's local — and dropped it once the body
		// had consumed the iterator. The iterator is pushed above every such
		// slot and every lookup of the name resolves to it while it lives, so
		// when the count exceeds `shadowed` the shallowest match is the
		// iterator. With no collision `shadowed` is 0: the old condition.
		// Outside a helper the name test is kept as it was: the frontend
		// alpha-renames a same-method collision (N-046), so only hand-built
		// --ir reaches one, and its pinned bytes (F-0092) stay put.
		ownSlotLeft := ctx.sm.has(iterVar)
		if ctx.inInlinedHelper {
			ownSlotLeft = ctx.sm.count(iterVar) > shadowed
		}
		if ownSlotLeft {
			depth := ctx.sm.findDepth(iterVar)
			if depth == 0 {
				ctx.emitOp(StackOp{Op: "drop"})
				ctx.sm.pop()
			} else if depth == 1 {
				ctx.emitOp(StackOp{Op: "nip"})
				ctx.sm.removeAtDepth(1)
			} else {
				ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(depth))})
				ctx.sm.push("")
				ctx.emitOp(StackOp{Op: "roll", Depth: depth})
				ctx.sm.pop()
				rolled := ctx.sm.removeAtDepth(depth)
				ctx.sm.push(rolled)
				ctx.emitOp(StackOp{Op: "drop"})
				ctx.sm.pop()
			}
		}
	}
	// Restore localBindings
	ctx.localBindings = prevLocalBindings
	// Note: loops are statements, not expressions — they don't produce a
	// physical stack value. Do NOT push a dummy stackMap entry, as it would
	// desync the stackMap depth from the physical stack.
	_ = bindingName
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerAssert(valueRef string, bindingIndex int, lastUses map[string]int, terminal bool) {
	isLast := ctx.isLastUse(valueRef, bindingIndex, lastUses)
	ctx.bringToTop(valueRef, isLast)
	if terminal {
		// Terminal assert: leave value on stack for Bitcoin Script's
		// final truthiness check (no OP_VERIFY).
	} else {
		ctx.sm.pop()
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"})
	}
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerUpdateProp(propName, valueRef string, bindingIndex int, lastUses map[string]int) {
	isLast := ctx.isLastUse(valueRef, bindingIndex, lastUses)
	ctx.bringToTop(valueRef, isLast)
	ctx.sm.pop()
	ctx.sm.push(propName)

	// When NOT inside an if-branch, remove the old property entry from
	// the stack. After liftBranchUpdateProps transforms conditional
	// property updates into flat if-expressions + top-level update_prop,
	// the old value is dead and must be removed to keep stack depth correct.
	// Inside branches, the old value is kept for lowerIf's same-property
	// detection to handle correctly.
	if !ctx.insideBranch {
		for d := 1; d < ctx.sm.depth(); d++ {
			if ctx.sm.peekAtDepth(d) == propName {
				if d == 1 {
					ctx.emitOp(StackOp{Op: "nip"})
					ctx.sm.removeAtDepth(1)
				} else {
					ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(d))})
					ctx.sm.push("")
					ctx.emitOp(StackOp{Op: "roll", Depth: d})
					ctx.sm.pop()
					rolled := ctx.sm.removeAtDepth(d)
					ctx.sm.push(rolled)
					ctx.emitOp(StackOp{Op: "drop"})
					ctx.sm.pop()
				}
				break
			}
		}
	}

	ctx.trackDepth()
}

// gssAfterBinding (F-0048) is the set of mutable properties read after binding
// `index` of the current list, by that list or an enclosing scope; nil when
// the list is a loop body or an inlined helper body.
func (ctx *loweringContext) gssAfterBinding(index int) map[string]bool {
	if ctx.gssAfter == nil {
		return nil
	}
	after := make(map[string]bool, len(ctx.gssAfter))
	for n := range ctx.gssAfter {
		after[n] = true
	}
	if index+1 < len(ctx.gssBindings) {
		stateReadsIn(ctx.gssBindings[index+1:], ctx.properties, ctx.privateMethods, map[string]bool{}, after)
	}
	return after
}

// holdsGetStateScript reports a getStateScript() at any if / loop depth.
func holdsGetStateScript(bindings []ir.ANFBinding) bool {
	for i := range bindings {
		v := &bindings[i].Value
		if isGetStateScript(v) || (v.Kind == "if" && (holdsGetStateScript(v.Then) || holdsGetStateScript(v.Else))) ||
			(v.Kind == "loop" && holdsGetStateScript(v.Body)) {
			return true
		}
	}
	return false
}

func isGetStateScript(v *ir.ANFValue) bool {
	return v.Kind == "get_state_script" || (v.Kind == "method_call" && v.Method == "getStateScript")
}

// stateReadsIn (F-0048) adds to `reads` every mutable property `bindings`
// read, at any if / loop depth and through private helpers: a load_prop reads
// its property, a getStateScript() reads every mutable property.
func stateReadsIn(bindings []ir.ANFBinding, properties []ir.ANFProperty, privateMethods map[string]*ir.ANFMethod, seen map[string]bool, reads map[string]bool) {
	for i := range bindings {
		v := &bindings[i].Value
		if isGetStateScript(v) {
			for _, p := range properties {
				if !p.Readonly {
					reads[p.Name] = true
				}
			}
		} else if v.Kind == "load_prop" {
			for _, p := range properties {
				if !p.Readonly && p.Name == v.Name {
					reads[p.Name] = true
				}
			}
		}
		switch v.Kind {
		case "if":
			stateReadsIn(v.Then, properties, privateMethods, seen, reads)
			stateReadsIn(v.Else, properties, privateMethods, seen, reads)
		case "loop":
			stateReadsIn(v.Body, properties, privateMethods, seen, reads)
		case "method_call":
			if target, ok := privateMethods[v.Method]; ok && !seen[target.Name] {
				seen[target.Name] = true
				stateReadsIn(target.Body, properties, privateMethods, seen, reads)
			}
		}
	}
}

func (ctx *loweringContext) lowerGetStateScript(bindingName string, bindingIndex int) {
	var stateProps []ir.ANFProperty
	for _, p := range ctx.properties {
		if !p.Readonly {
			stateProps = append(stateProps, p)
		}
	}

	if len(stateProps) == 0 {
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{}}})
		ctx.sm.push(bindingName)
		return
	}

	// F-0048: a slot is consumed only when nothing after this call reads the
	// property. That always holds for the auto-injected continuation (the
	// last reader), so its bytes are unchanged; a user call followed by a read
	// copies, or every later read fell back to the deploy-time placeholder
	// and the continuation to a literal 0.
	after := ctx.gssAfterBinding(bindingIndex)
	first := true
	for _, prop := range stateProps {
		if ctx.sm.has(prop.Name) {
			ctx.bringToTop(prop.Name, after != nil && !after[prop.Name])
		} else if prop.InitialValue != nil {
			ctx.pushPropertyValue(prop.InitialValue, prop.Name)
			ctx.sm.push("")
		} else {
			ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
			ctx.sm.push("")
		}

		// N-045: a fixed-width byte value must have its declared width.
		ctx.emitFixedWidthCheck(prop.Type)

		// Convert numeric/boolean values to fixed-width bytes via OP_NUM2BIN.
		// The width MUST come from numericStateTypeWidth — the same table the
		// reader splits on — or this continuation cannot be re-read.
		if width := numericStateTypeWidth(prop.Type); width > 0 {
			ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(width))})
			ctx.sm.push("")
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
			ctx.sm.pop() // pop the width
		} else if isVariableLengthStateType(prop.Type) {
			// Prepend push-data length prefix (matching SDK format).
			// MUST classify exactly what lowerDeserializeState decodes, or
			// the continuation this method builds cannot be read by the next
			// spend: the reader would take the value's own first byte (a DER
			// 0x30, say) as a push length.
			ctx.emitPushDataEncode()
		}
		// Fixed-width byte-typed properties (PubKey, Sha256, Addr, ...) need
		// no conversion.

		if !first {
			ctx.sm.pop()
			ctx.sm.pop()
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
			ctx.sm.push("")
		}
		first = false
	}

	ctx.sm.pop()
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerComputeStateOutputHash builds the full BIP-143 output serialization for
// a single-output stateful continuation and hashes it with SHA256d.
// Uses _codePart implicit parameter for the code portion and extracts
// the amount from the preimage's scriptCode field.
func (ctx *loweringContext) lowerComputeStateOutputHash(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	preimageRef := args[0]
	stateBytesRef := args[1]

	// Bring stateBytes to stack first.
	stateConsume := ctx.operandConsume(stateBytesRef, []string{preimageRef, stateBytesRef}, bindingIndex, lastUses)
	ctx.bringToTop(stateBytesRef, stateConsume)

	// Extract amount from preimage for the continuation output.
	preConsume := ctx.operandConsume(preimageRef, []string{preimageRef, stateBytesRef}, bindingIndex, lastUses)
	ctx.bringToTop(preimageRef, preConsume)

	// Extract amount: last 52 bytes from end, take 8 bytes at offset 0.
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(52)}) // 8 (amount) + 44 (tail)
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"}) // [prefix, amountAndTail]
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")                // prefix
	ctx.sm.push("")                // amountAndTail
	ctx.emitOp(StackOp{Op: "nip"}) // drop prefix
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"}) // [amount(8), tail(44)]
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")                 // amount
	ctx.sm.push("")                 // tail
	ctx.emitOp(StackOp{Op: "drop"}) // drop tail
	ctx.sm.pop()
	// --- Stack: [..., stateBytes, amount(8LE)] ---

	// Save amount to altstack
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
	ctx.sm.pop()

	// Bring _codePart to top (PICK — never consume, reused across outputs)
	ctx.bringToTop("_codePart", false)
	// --- Stack: [..., stateBytes, codePart] ---

	// Append OP_RETURN + stateBytes. F-0052: the separator only when there
	// is a state section (as lowerAddOutput, R-010).
	if ctx.hasStateSection() {
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x6a}}})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
	}
	// --- Stack: [..., stateBytes, codePart(+OP_RETURN when stateful)] ---

	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	// --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

	// Compute varint prefix for script length
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")
	ctx.emitVarintEncoding()

	// Prepend varint to script
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")
	// --- Stack: [..., varint+script] ---

	// Prepend amount from altstack
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	// --- Stack: [..., amount+varint+script] ---

	// Hash with SHA256d
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_HASH256"})

	ctx.sm.pop()
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerComputeStateOutput builds the full BIP-143 output serialization for
// a single-output stateful continuation WITHOUT the final hash. This allows
// the caller to concatenate additional outputs (e.g., change output) before hashing.
// Uses _codePart implicit parameter instead of extracting from preimage.
func (ctx *loweringContext) lowerComputeStateOutput(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	// computeStateOutput(preimage, stateBytes, newAmount)
	// Builds the continuation output using _newAmount instead of sourceSatoshis.
	// Uses _codePart implicit parameter instead of extracting from preimage.

	preimageRef := args[0]
	stateBytesRef := args[1]
	newAmountRef := args[2]

	csoOperands := []string{preimageRef, stateBytesRef, newAmountRef}

	// Consume preimage ref (no longer needed — we use _codePart and _newAmount).
	preConsume := ctx.operandConsume(preimageRef, csoOperands, bindingIndex, lastUses)
	ctx.bringToTop(preimageRef, preConsume)
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()

	// Step 1: Convert _newAmount to 8-byte LE and save to altstack.
	amountConsume := ctx.operandConsume(newAmountRef, csoOperands, bindingIndex, lastUses)
	ctx.bringToTop(newAmountRef, amountConsume)
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
	ctx.sm.pop()

	// Step 2: Bring stateBytes to stack.
	stateConsume := ctx.operandConsume(stateBytesRef, csoOperands, bindingIndex, lastUses)
	ctx.bringToTop(stateBytesRef, stateConsume)

	// Step 3: Bring _codePart to top (PICK — never consume, reused across outputs)
	ctx.bringToTop("_codePart", false)
	// --- Stack: [..., stateBytes, codePart] ---

	// Step 4: Append OP_RETURN + stateBytes. F-0052: the separator only when there
	// is a state section (as lowerAddOutput, R-010).
	if ctx.hasStateSection() {
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x6a}}})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
	}
	// --- Stack: [..., stateBytes, codePart(+OP_RETURN when stateful)] ---

	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	// --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

	// Step 5: Compute varint prefix for script length
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")
	ctx.emitVarintEncoding()

	// Prepend varint to script
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")
	// --- Stack: [..., varint+script] ---

	// Step 6: Prepend _newAmount (8-byte LE) from altstack.
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	// --- Stack: [..., amount(8LE)+varint+script] --- (NO hash)

	ctx.sm.pop()
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerBuildChangeOutput builds a P2PKH output serialization:
//
//	amount(8LE) + 0x19 + 76a914 <pkh:20bytes> 88ac
//
// Total: 34 bytes (8 + 1 + 25).
func (ctx *loweringContext) lowerBuildChangeOutput(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	pkhRef := args[0]
	amountRef := args[1]

	// Step 1: Build the P2PKH locking script with length prefix.
	// Push prefix: varint(25) + OP_DUP + OP_HASH160 + OP_PUSHBYTES_20 = 0x1976a914
	ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x19, 0x76, 0xa9, 0x14}}})
	ctx.sm.push("")

	// Push the 20-byte PKH
	ctx.bringToTop(pkhRef, ctx.operandConsume(pkhRef, []string{pkhRef, amountRef}, bindingIndex, lastUses))
	// CAT: prefix || pkh
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	// Push suffix: OP_EQUALVERIFY + OP_CHECKSIG = 0x88ac
	ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x88, 0xac}}})
	ctx.sm.push("")
	// CAT: (prefix || pkh) || suffix
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	// --- Stack: [..., 0x1976a914{pkh}88ac] ---

	// Step 2: Prepend amount as 8-byte LE.
	ctx.bringToTop(amountRef, ctx.operandConsume(amountRef, []string{pkhRef, amountRef}, bindingIndex, lastUses))
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
	ctx.sm.pop() // pop width
	// Stack: [..., script, amount(8LE)]
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	// Stack: [..., amount(8LE), script]
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	// --- Stack: [..., amount(8LE)+0x1976a914{pkh}88ac] ---

	ctx.sm.pop()
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerDeserializeState extracts mutable property values from the BIP-143
// preimage's scriptCode field. The state is stored as the last `stateLen`
// bytes of the scriptCode (after OP_RETURN).
//
// For each mutable property, the value is extracted, converted to the
// correct type (BIN2NUM for bigint/boolean), and pushed onto the stack
// with the property name in the stackMap. This allows load_prop to
// find the deserialized values instead of using hardcoded initial values.
func (ctx *loweringContext) lowerDeserializeState(preimageRef string, bindingIndex int, lastUses map[string]int) {
	var stateProps []ir.ANFProperty
	var propSizes []int
	hasVariableLength := false
	for _, p := range ctx.properties {
		if p.Readonly {
			continue
		}
		stateProps = append(stateProps, p)
		var sz int
		switch p.Type {
		case "bigint":
			sz = 8
		// RabinSig / RabinPubKey are bigint aliases — same 8-byte layout.
		case "RabinSig", "RabinPubKey":
			sz = 8
		case "boolean":
			sz = 1
		case "PubKey":
			sz = 33
		case "Addr":
			sz = 20
		// Ripemd160 is 20 bytes (same underlying type as Addr).
		case "Ripemd160":
			sz = 20
		case "Sha256":
			sz = 32
		case "Point":
			sz = 64
		// P-256 point: x[32] || y[32] = 64 bytes (same shape as Point).
		case "P256Point":
			sz = 64
		// P-384 point: x[48] || y[48] = 96 bytes.
		case "P384Point":
			sz = 96
		// ByteString-typed variable-length fields — treated the same as
		// ByteString (push-data-prefixed in state).
		case "ByteString", "Sig", "SigHashPreimage":
			sz = -1
			hasVariableLength = true
		default:
			panic("deserialize_state: unsupported type: " + p.Type)
		}
		propSizes = append(propSizes, sz)
	}
	if len(stateProps) == 0 {
		return
	}

	isLast := ctx.isLastUse(preimageRef, bindingIndex, lastUses)
	ctx.bringToTop(preimageRef, isLast)

	// 1. Skip first 104 bytes (header), drop prefix
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(104)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "nip"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	// 2. Drop tail 44 bytes
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(44)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()

	// 3. Drop amount (last 8 bytes)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()

	if !hasVariableLength {
		// All fields fixed-size — existing code path (backward compatible)
		stateLen := 0
		for _, sz := range propSizes {
			stateLen += sz
		}

		// 4. Extract last stateLen bytes (the state section)
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(stateLen))})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")

		// 5. Split fixed-size state fields
		ctx.splitFixedStateFields(stateProps, propSizes)
	} else if !ctx.sm.has("_codePart") {
		// Variable-length state but _codePart not available (terminal method).
		// Skip deserialization — the method body doesn't use mutable state.
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
	} else {
		// Variable-length path: strip varint, use _codePart to find state
		// Strip varint prefix from varint+scriptCode.
		//
		// BIP-143 scriptCode is prefixed by a Bitcoin varint:
		//   length < 0xfd:        1 byte (length itself)
		//   length <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
		//   length <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
		//   otherwise:            0xff + 8 bytes LE                (9 bytes)
		//
		// We must support all four shapes, otherwise scripts whose scriptCode
		// exceeds 65,535 bytes (e.g. embedded BN254 verifiers) silently
		// strip too few varint bytes and corrupt the subsequent
		// state-extraction OP_SPLITs (this is the bug fixed here — see
		// `integration/go/contracts/RollupBug.runar.go`).
		ctx.emitStripScriptCodeVarint()

		// Compute skip = SIZE(_codePart) - codeSepIdx
		ctx.bringToTop("_codePart", false)
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push_codesep_index"})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")

		// Split scriptCode at skip to get state
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")

		// Parse state fields left-to-right
		ctx.parseVariableLengthStateFields(stateProps, propSizes)
	}
	ctx.trackDepth()
}

// splitFixedStateFields splits fixed-size state bytes into individual properties.
func (ctx *loweringContext) splitFixedStateFields(stateProps []ir.ANFProperty, propSizes []int) {
	if len(stateProps) == 1 {
		prop := stateProps[0]
		if isNumericStateType(prop.Type) {
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
		}
		ctx.sm.pop()
		ctx.sm.push(prop.Name)
	} else {
		for i, prop := range stateProps {
			sz := propSizes[i]
			if i < len(stateProps)-1 {
				ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(sz))})
				ctx.sm.push("")
				ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
				ctx.sm.pop()
				ctx.sm.pop()
				ctx.sm.push("")
				ctx.sm.push("")
				ctx.emitOp(StackOp{Op: "swap"})
				ctx.sm.swap()
				if isNumericStateType(prop.Type) {
					ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
				}
				ctx.emitOp(StackOp{Op: "swap"})
				ctx.sm.swap()
				ctx.sm.pop()
				ctx.sm.pop()
				ctx.sm.push(prop.Name)
				ctx.sm.push("")
			} else {
				if isNumericStateType(prop.Type) {
					ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
				}
				ctx.sm.pop()
				ctx.sm.push(prop.Name)
			}
		}
	}
}

// parseVariableLengthStateFields parses state fields left-to-right, handling
// the full set of variable-length byte types (ByteString, Sig,
// SigHashPreimage).
func (ctx *loweringContext) parseVariableLengthStateFields(stateProps []ir.ANFProperty, propSizes []int) {
	if len(stateProps) == 1 {
		prop := stateProps[0]
		if isVariableLengthStateType(prop.Type) {
			// Single variable-length byte-string: decode push-data
			// prefix; the remainder must be empty (N-044).
			ctx.emitPushDataDecode()      // [..., data, remaining]
			ctx.emitAssertStateConsumed() // [..., data]
		} else if isNumericStateType(prop.Type) {
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
		}
		ctx.sm.pop()
		ctx.sm.push(prop.Name)
	} else {
		for i, prop := range stateProps {
			if i < len(stateProps)-1 {
				if isVariableLengthStateType(prop.Type) {
					// Variable-length byte-string: decode push-data
					// prefix, extract data.
					ctx.emitPushDataDecode() // [..., data, rest]
					ctx.sm.pop()
					ctx.sm.pop()
					ctx.sm.push(prop.Name)
					ctx.sm.push("") // rest on top
				} else {
					ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(propSizes[i]))})
					ctx.sm.push("")
					ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
					ctx.sm.pop()
					ctx.sm.pop()
					ctx.sm.push("")
					ctx.sm.push("")
					ctx.emitOp(StackOp{Op: "swap"})
					ctx.sm.swap()
					if isNumericStateType(prop.Type) {
						ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
					}
					ctx.emitOp(StackOp{Op: "swap"})
					ctx.sm.swap()
					ctx.sm.pop()
					ctx.sm.pop()
					ctx.sm.push(prop.Name)
					ctx.sm.push("")
				}
			} else {
				// Last field: it must consume the state section
				// exactly (N-044).
				if isVariableLengthStateType(prop.Type) {
					ctx.emitPushDataDecode()      // [..., data, remaining]
					ctx.emitAssertStateConsumed() // [..., data]
				} else {
					ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(propSizes[i]))})
					ctx.sm.push("")
					ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
					ctx.sm.pop()
					ctx.sm.pop()
					ctx.sm.push("")
					ctx.sm.push("")
					ctx.emitAssertStateConsumed() // [..., field]
					if isNumericStateType(prop.Type) {
						ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
					}
				}
				ctx.sm.pop()
				ctx.sm.push(prop.Name)
			}
		}
	}
}

func (ctx *loweringContext) lowerAddOutput(bindingName, satoshis string, stateValues []string, _ string, bindingIndex int, lastUses map[string]int) {
	// Build a full BIP-143 output serialization:
	//   amount(8LE) + varint(scriptLen) + codePart + OP_RETURN + stateBytes
	// Uses _codePart implicit parameter (passed by SDK) instead of extracting
	// codePart from the preimage. This is simpler and works with OP_CODESEPARATOR.

	stateProps := make([]ir.ANFProperty, 0)
	for _, p := range ctx.properties {
		if !p.Readonly {
			stateProps = append(stateProps, p)
		}
	}
	outputOperands := append([]string{satoshis}, stateValues...)

	// Step 1: Bring _codePart to top (PICK — never consume, reused across outputs)
	ctx.bringToTop("_codePart", false)
	// --- Stack: [..., codePart] ---

	// Step 2: Append OP_RETURN byte (0x6a) — but ONLY when there is a state
	// section for it to separate. R-010: with zero mutable properties the SDK's
	// getLockingScript emits the bare code and stops, so a separator here would
	// make the continuation output one byte longer than the script the SDK
	// deploys.
	if len(stateProps) > 0 {
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x6a}}})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
	}
	// --- Stack: [..., codePart(+OP_RETURN when stateful)] ---

	// Step 3: Serialize each state value and concatenate.
	for i := 0; i < len(stateValues) && i < len(stateProps); i++ {
		valueRef := stateValues[i]
		prop := stateProps[i]

		consume := ctx.operandConsume(valueRef, outputOperands, bindingIndex, lastUses)
		ctx.bringToTop(valueRef, consume)

		// N-045: a fixed-width byte value must have its declared width.
		ctx.emitFixedWidthCheck(prop.Type)

		// Convert numeric/boolean values to fixed-width bytes. Same table as the
		// reader — see numericStateTypeWidth.
		if width := numericStateTypeWidth(prop.Type); width > 0 {
			ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(width))})
			ctx.sm.push("")
			ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
			ctx.sm.pop()
		} else if isVariableLengthStateType(prop.Type) {
			// Prepend push-data length prefix (matching SDK format).
			// MUST classify exactly what lowerDeserializeState decodes.
			ctx.emitPushDataEncode()
		}
		// Fixed-width byte types are used as-is

		// Concatenate with accumulator
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
		ctx.sm.push("")
	}
	// --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

	// Step 4: Compute varint prefix for the full script length.
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"}) // [script, len]
	ctx.sm.push("")
	ctx.emitVarintEncoding()
	// --- Stack: [..., script, varint] ---

	// Step 5: Prepend varint to script: SWAP CAT
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.push("")
	// --- Stack: [..., varint+script] ---

	// Step 6: Prepend satoshis as 8-byte LE.
	satoshisConsume := ctx.operandConsume(satoshis, outputOperands, bindingIndex, lastUses)
	ctx.bringToTop(satoshis, satoshisConsume)
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
	ctx.sm.pop() // pop the width
	// Stack: [..., varint+script, satoshis(8LE)]
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"}) // satoshis || varint+script
	ctx.sm.push("")
	// --- Stack: [..., amount(8LE)+varint+scriptPubKey] ---

	// Rename top to binding name
	ctx.sm.pop()
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerAddRawOutput builds a raw output serialization:
//
//	amount(8LE) + varint(scriptLen) + scriptBytes
//
// The scriptBytes are used as-is (no codePart/state insertion).
func (ctx *loweringContext) lowerAddRawOutput(bindingName, satoshis, scriptBytes string, bindingIndex int, lastUses map[string]int) {
	// Step 1: Bring scriptBytes to top
	scriptConsume := ctx.operandConsume(scriptBytes, []string{satoshis, scriptBytes}, bindingIndex, lastUses)
	ctx.bringToTop(scriptBytes, scriptConsume)

	// Step 2: Compute varint prefix for script length
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"}) // [script, len]
	ctx.sm.push("")
	ctx.emitVarintEncoding()
	// --- Stack: [..., script, varint] ---

	// Step 3: Prepend varint to script: SWAP CAT
	ctx.emitOp(StackOp{Op: "swap"}) // [varint, script]
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"}) // [varint+script]
	ctx.sm.push("")

	// Step 4: Prepend satoshis as 8-byte LE
	satConsume := ctx.operandConsume(satoshis, []string{satoshis, scriptBytes}, bindingIndex, lastUses)
	ctx.bringToTop(satoshis, satConsume)
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUM2BIN"})
	ctx.sm.pop() // pop width
	// Stack: [..., varint+script, satoshis(8LE)]
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"}) // satoshis || varint+script
	ctx.sm.push("")

	// Rename top to binding name
	ctx.sm.pop()
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// inheritArrays copies the enclosing context's array_literal metadata into
// this (branch) context (F-081). Copies, so an arm-local array does not leak
// out.
func (ctx *loweringContext) inheritArrays(parent *loweringContext) {
	for name, elems := range parent.arrayElements {
		ctx.arrayElements[name] = append([]string(nil), elems...)
	}
	for name, n := range parent.arrayLengths {
		ctx.arrayLengths[name] = n
	}
}

// forgetArrays: name is bound again, here or in an arm of a conditional that
// just ended. An array holding it as an element now names the wrong value, and
// an array called name is gone unless this binding replaces it (bindsArray).
// Pass 4 never leaves such an array to be read; if one is, the read is refused.
func (ctx *loweringContext) forgetArrays(name string, bindsArray bool) {
	for array, elems := range ctx.arrayElements {
		if (array == name && !bindsArray) || slices.Contains(elems, name) {
			delete(ctx.arrayElements, array)
			delete(ctx.arrayLengths, array)
		}
	}
}

func (ctx *loweringContext) lowerArrayLiteral(bindingName string, elements []string, bindingIndex int, lastUses map[string]int) {
	// Metadata-only. Array literals in Rúnar today only feed into
	// checkMultiSig. Pre-laying the elements onto the runtime stack here
	// would desync the stack-map from the runtime stack (the map can only
	// model one slot per binding, but an array binding spans N runtime
	// slots). lowerCheckMultiSig pulls each element to TOS at the use site.
	_ = bindingIndex
	_ = lastUses
	elems := make([]string, len(elements))
	copy(elems, elements)
	ctx.arrayLengths[bindingName] = len(elements)
	ctx.arrayElements[bindingName] = elems
}

// lowerRawScript lowers a raw_script ANF node to a single opaque raw_bytes
// StackOp.
//
// The bytes pass through verbatim — the emit pass writes them as-is, and the
// peephole optimizer must not bridge across them. Stack-tracker bookkeeping
// consumes inArity items and pushes outArity items named after the binding so
// downstream PICK/ROLL/DROP refer to the correct logical slot.
func (ctx *loweringContext) lowerRawScript(bindingName, bytesHex string, inArity, outArity int) {
	if ctx.sm.depth() < inArity {
		panic(fmt.Sprintf(
			"raw_script binding '%s' requires %d stack items but only %d are present",
			bindingName, inArity, ctx.sm.depth(),
		))
	}
	bytes, err := hex.DecodeString(bytesHex)
	if err != nil {
		panic(fmt.Sprintf("raw_script binding '%s' has invalid hex bytes: %v", bindingName, err))
	}
	ctx.emitOp(StackOp{Op: "raw_bytes", RawBytes: bytes, InArity: inArity, OutArity: outArity})
	for i := 0; i < inArity; i++ {
		ctx.noteSpanPop(ctx.sm.pop())
	}
	for i := 0; i < outArity; i++ {
		slotName := bindingName
		if outArity != 1 {
			slotName = fmt.Sprintf("%s#%d", bindingName, i)
		}
		ctx.sm.push(slotName)
		ctx.addSpanOutput(slotName)
	}
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerCheckMultiSig(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	// Lower checkMultiSig([sig1, ..., sigN], [pk1, ..., pkM]) to Bitcoin Script.
	//
	// OP_CHECKMULTISIG expects the stack (bottom -> top):
	//   <dummy=OP_0> <sig1> <sig2> ... <sigN> <N> <pk1> <pk2> ... <pkM> <M>
	//
	// args[0] and args[1] are bindings produced by array_literal. Those
	// bindings are NOT physical stack slots (see lowerArrayLiteral); their
	// element refs live on the stack-map as individual named bindings. We
	// pull each element to TOS via bringToTop in the order required by the
	// layout above. computeLastUses propagates each element's last-use
	// through the array indirection to THIS binding.
	sigsRef := args[0]
	pksRef := args[1]
	sigElems, ok1 := ctx.arrayElements[sigsRef]
	pkElems, ok2 := ctx.arrayElements[pksRef]
	if !ok1 || !ok2 {
		panic(fmt.Sprintf("checkMultiSig: array_literal metadata missing (sigs=%q, pks=%q)", sigsRef, pksRef))
	}

	// Degenerate thresholds are rejected here, not defended against with extra
	// opcodes — emitting a runtime guard would move bytes for every existing
	// valid contract. Checking in the lowerer (rather than the typechecker)
	// also covers the --ir input path, which never runs a typecheck.
	if len(sigElems) == 0 {
		panic("checkMultiSig requires at least one signature: the signature array is " +
			"empty, which lowers to a 0-of-N check that OP_CHECKMULTISIG accepts " +
			"unconditionally (anyone-can-spend)")
	}
	if len(pkElems) == 0 {
		panic("checkMultiSig requires at least one public key: the public key array is empty")
	}
	if len(sigElems) > len(pkElems) {
		panic(fmt.Sprintf("checkMultiSig signature count (%d) cannot exceed public "+
			"key count (%d): the resulting script is unspendable", len(sigElems), len(pkElems)))
	}

	// Dummy OP_0 (historical CHECKMULTISIG off-by-one).
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
	ctx.sm.push("")

	// A ref repeated across the combined element list (e.g. the same pubkey
	// twice) must be copied at every position — see operandConsume.
	msigOperands := make([]string, 0, len(sigElems)+len(pkElems))
	msigOperands = append(msigOperands, sigElems...)
	msigOperands = append(msigOperands, pkElems...)

	// Bring each sig element to TOS in declaration order.
	for _, sig := range sigElems {
		consume := ctx.operandConsume(sig, msigOperands, bindingIndex, lastUses)
		ctx.bringToTop(sig, consume)
	}

	// Push nSigs.
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(len(sigElems)))})
	ctx.sm.push("")

	// Bring each pubkey element to TOS in declaration order.
	for _, pk := range pkElems {
		consume := ctx.operandConsume(pk, msigOperands, bindingIndex, lastUses)
		ctx.bringToTop(pk, consume)
	}

	// Push nPKs.
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(len(pkElems)))})
	ctx.sm.push("")

	// OP_CHECKMULTISIG consumes: dummy + N sigs + nSigs + M pks + nPKs.
	consumed := 1 + len(sigElems) + 1 + len(pkElems) + 1
	for i := 0; i < consumed; i++ {
		ctx.sm.pop()
	}

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CHECKMULTISIG"})
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// emitUnsignedBin2Num converts the 4-byte little-endian field on top of the
// stack to an UNSIGNED script number.
//
// nVersion, nSequence, nLockTime and the trailing sighash type are unsigned
// 32-bit wire fields, but a Bitcoin script number is sign-magnitude: the high
// bit of the LAST byte is the sign. A bare OP_BIN2NUM therefore reads
// `feffffff` (0xfffffffe, the SDK's non-final default) as -2147483646 and
// `ffffffff` (the finality sentinel) as -2147483647, which makes
// `extractSequence(p) < 0xffffffff` true for the exact value it exists to
// exclude (W1 / FinalCountdown). Appending a zero byte first makes the value a
// five-byte non-negative number, so the whole 0..2^32-1 range reads as itself.
// Same trick emitStripScriptCodeVarint already uses for 0xfd/0xfe/0xff.
func (ctx *loweringContext) emitUnsignedBin2Num() {
	ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0}}})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
}

// emitStripScriptCodeVarint strips the BIP-143 scriptCode varint length prefix.
//
//	[..., varint || scriptCode]  ->  [..., scriptCode]
//
// All four varint shapes must be handled; stripping only the 1- and 3-byte
// forms corrupts extraction for scripts whose scriptCode exceeds 65,535 bytes
// (e.g. embedded BN254 verifiers) and surfaces as `Invalid OP_SPLIT range` on
// regtest.
func (ctx *loweringContext) emitStripScriptCodeVarint() {
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("") // firstByte
	ctx.sm.push("") // rest
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	// Zero-pad firstByte before BIN2NUM so 0xfd/0xfe/0xff aren't read
	// as negative script numbers.
	ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0}}})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})
	// Stack: [..., rest, fb_num]

	// emitDropMoreVarintBytes drops `n` additional varint bytes from
	// the top of stack `rest`. Stack in: [..., rest], stack out:
	// [..., rest_minus_n].
	emitDropMoreVarintBytes := func(n int64) {
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(n)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
	}

	// IF fb_num < 253: 1-byte varint, drop fb_num.
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push(ctx.sm.peekAtDepth(0))
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(253)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAt1ByteIf := ctx.sm.clone()
	// THEN: 1-byte varint
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAt1ByteIf.clone()
	// ELSE: fb_num >= 253. Check 0xfe (5-byte varint) next.
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push(ctx.sm.peekAtDepth(0))
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(254)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAtFEIf := ctx.sm.clone()
	// THEN: 5-byte varint (0xfe + 4 bytes LE).
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	emitDropMoreVarintBytes(4)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAtFEIf.clone()
	// ELSE: fb_num != 254. Check 0xff (9-byte varint) next.
	// NOTE: 0xff is physically unreachable on BSV (it signifies a
	// scriptCode > 4 GiB, which no transaction policy permits). We
	// handle it explicitly here anyway so that any future change to
	// max-script-size doesn't turn this code path into silent
	// corruption. See the matching comment on the outgoing varint
	// emission near "0xff + 8-byte LE" for the full rationale.
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.push(ctx.sm.peekAtDepth(0))
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(255)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUMEQUAL"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_IF"})
	ctx.sm.pop()
	smAtFFIf := ctx.sm.clone()
	// THEN: 9-byte varint (0xff + 8 bytes LE).
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	emitDropMoreVarintBytes(8)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ELSE"})
	ctx.sm = smAtFFIf.clone()
	// ELSE: fb_num must be 253 (0xfd) — 3-byte varint.
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	emitDropMoreVarintBytes(2)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ENDIF"})
}

// hasStateSection reports whether the deployed locking script carries a
// trailing `OP_RETURN || state` section at all (R-010).
//
// This is NOT the same question as "is the state section empty". A
// StatefulSmartContract with zero mutable properties compiles to an artifact
// with no stateFields, and the SDK's getLockingScript appends neither the
// separator nor any payload — the deployed script IS the code part.
// fixedStateSectionLength answers 0 for that shape, which reads as "a fixed
// section of length zero" and made clause 8a pin SIZE(rest) == 1 for a
// remainder that is always empty, locking the contract's funds.
func (ctx *loweringContext) hasStateSection() bool {
	for _, prop := range ctx.properties {
		if !prop.Readonly {
			return true
		}
	}
	return false
}

// fixedStateSectionLength returns the byte length of the serialized state
// section (excluding the OP_RETURN separator) when every mutable property is
// fixed-size, and -1 otherwise. Mirrors the size table in
// lowerDeserializeState; a ByteString property makes the section
// variable-length and its exact length un-pinnable at compile time.
//
// Only meaningful when hasStateSection reports true: with no mutable
// properties the sum is vacuously 0, which means "no section", not "an empty
// section".
func (ctx *loweringContext) fixedStateSectionLength() int {
	total := 0
	for _, prop := range ctx.properties {
		if prop.Readonly {
			continue
		}
		switch prop.Type {
		case "bigint", "RabinSig", "RabinPubKey":
			total += 8
		case "boolean":
			total++
		case "PubKey":
			total += 33
		case "Addr", "Ripemd160":
			total += 20
		case "Sha256":
			total += 32
		case "Point", "P256Point":
			total += 64
		case "P384Point":
			total += 96
		default:
			return -1
		}
	}
	return total
}

// emitCodePartAuthentication binds the spender-supplied `_codePart` witness to
// the script that is actually executing (R-010 / CL-BUG-091).
//
// `_codePart` is the locking script minus the trailing `OP_RETURN || state`
// section. It is pushed by the spender and OP_CAT'd verbatim as the script
// prefix of every reconstructed state-continuation output, so an
// unauthenticated `_codePart` is a complete break: the spender picks the
// script the contract's own funds move to.
//
// With the OP_CODESEPARATOR hoisted to offset 1 of the locking script, the
// BIP-143 scriptCode carried in the (already tx-bound) preimage is
//
//	scriptCode = lockingScript[2:] = codePart[2:] || 0x6a || state
//
// so the whole of `_codePart` is recoverable from it:
//
//	codePart == 0x61ab || scriptCode[0 : SIZE(codePart)-2]
//
// plus a pin on the split point, without which a spender could claim a
// SHORTER code part whose bytes are a genuine prefix — in the degenerate case
// just the two prologue bytes, which turns the continuation output into a bare
// OP_RETURN that anyone can spend.
//
// Consumes nothing: [..., preimage] in, [..., preimage] out, aborting the
// script via OP_EQUALVERIFY when the witness does not match.
func (ctx *loweringContext) emitCodePartAuthentication() {
	// 1. Work on a copy — the caller still needs the preimage.
	ctx.emitOp(StackOp{Op: "dup"})
	ctx.sm.dup()

	// 2. Drop the fixed 104-byte BIP-143 header.
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(104)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "nip"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	// 3. Drop the fixed 52-byte tail (amount 8 + nSequence 4 + hashOutputs 32
	//    + nLocktime 4 + sighashType 4).
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(52)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()

	// 4. Strip the length varint. Stack: [..., preimage, scriptCode]
	ctx.emitStripScriptCodeVarint()

	// 5. Copy the witness code part up.
	ctx.bringToTop("_codePart", false)
	ctx.sm.renameAtDepth(0, "")

	// 6. n = SIZE(codePart) - 2 (the two prologue bytes scriptCode excludes).
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
	ctx.sm.push("")

	// 6a. R-095 — pin SIZE(codePart) itself on the VARIABLE-length-state path.
	//
	//     Clause 8a pins the split point through the REMAINDER's length, which
	//     only works while the state section is a compile-time constant. With a
	//     ByteString state field it is not, 8a is skipped, and the only
	//     surviving constraint on where the code part ENDS is 8b's
	//     `rest[0] == 0x6a` — which a genuine PREFIX of the executing script
	//     satisfies at any offset whose byte happens to be 0x6a. The state's
	//     length is unknown at compile time; the CODE's is not, so pin that
	//     instead. See the TypeScript tier for the full argument.
	if ctx.hasStateSection() && ctx.fixedStateSectionLength() < 0 {
		// Delta/Exact are refined by pinCodePartLength once every method has
		// been lowered; the defaults are the sound ones (a lower bound of
		// emittedLength + 0 holds for any deployment).
		ctx.emitOp(StackOp{Op: "verify_code_part_len", CodePartLenDelta: 0, CodePartLenExact: false})
	}

	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(2)})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	// 7. Reorder to [..., codePart, scriptCode, n].
	ctx.emitOp(StackOp{Op: "rot"})
	rotated := ctx.sm.removeAtDepth(2)
	ctx.sm.push(rotated)
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()

	// 8. Split scriptCode at n into the claimed code tail and the remainder.
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")
	ctx.sm.push("")

	// 8a. Pin the split point. R-010: with no mutable properties there is no
	//     state section and no separator — the deployed script is exactly the
	//     code part, so the remainder must be EMPTY.
	hasState := ctx.hasStateSection()
	fixedStateLen := 0
	if hasState {
		fixedStateLen = ctx.fixedStateSectionLength()
	}
	if fixedStateLen >= 0 {
		restLen := 0
		if hasState {
			restLen = 1 + fixedStateLen
		}
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(restLen))})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NUMEQUALVERIFY"})
		ctx.sm.pop()
		ctx.sm.pop()
	}
	// 8b. When a state section exists, the byte immediately after the code
	//     part must be the OP_RETURN separator. With no state section clause
	//     8a has already pinned the remainder to zero bytes, which is strictly
	//     stronger than any byte test.
	if hasState {
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
		ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x6a}}})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_EQUALVERIFY"})
		ctx.sm.pop()
		ctx.sm.pop()
	} else {
		// Clause 8a consumed the remainder's SIZE but not the remainder; with
		// 8b skipped it is dead and must still be dropped so the stack shape
		// matches the state-bearing path.
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
	}

	// 9. Prepend the two prologue bytes (OP_NOP, OP_CODESEPARATOR).
	ctx.emitOp(StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: []byte{0x61, 0xab}}})
	ctx.sm.push("")
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.sm.swap()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CAT"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	// 10. Byte-for-byte or the script dies here.
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_EQUALVERIFY"})
	ctx.sm.pop()
	ctx.sm.pop()
}

func (ctx *loweringContext) lowerCheckPreimage(bindingName, preimage string, sighashFlag int, bindingVariant string, bindingIndex int, lastUses map[string]int) {
	// OP_PUSH_TX: verify the pushed BIP-143 sighash preimage is bound to the
	// current spending transaction. The signature is DERIVED FROM THE PREIMAGE
	// ON CHAIN (Optimal OP_PUSH_TX): s = (hash256(preimage) + r)*k⁻¹ mod n, with
	// fixed nonce k and privkey d=1 (pubkey = G). OP_CHECKSIG(sig, G) then passes
	// iff hash256(preimage) equals the node's real tx sighash — closing BUG-100.
	// The unlocking script pushes ONLY <preimage> (no witness signature).
	// See emitCheckPreimageBinding (oppushtx.go) for the construction.

	// R-010 / CL-BUG-091: OP_CODESEPARATOR placement. The separator used to sit
	// at each method's entry, so the BIP-143 scriptCode covered only the code
	// AFTER it — leaving the dispatch preamble and every preceding method body
	// invisible to the running script, and those are exactly the bytes the
	// spender-supplied `_codePart` claims to reproduce. When any method of this
	// contract carries `_codePart`, the separator is emitted ONCE at offset 1 of
	// the locking script instead (see Emit in emit.go).
	if !ctx.scriptLevelCodeSeparator {
		// No `_codePart` anywhere in this contract, so nothing needs
		// authenticating: keep the pre-R-010 layout — a separator right here, at
		// the method's entry, which keeps scriptCode (and the preimage) small.
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_CODESEPARATOR"})
	}

	// Bring the preimage to the top (kept for field extractors below).
	isLast := ctx.isLastUse(preimage, bindingIndex, lastUses)
	ctx.bringToTop(preimage, isLast)

	// Derive + verify the signature on-chain (single opaque raw_bytes blob).
	// For the default ALL|FORKID (sighashFlag 0/0x41) the blob is byte-identical
	// to the pinned cross-tier constant; issue #123 lets a method declare a
	// different mode, which only changes the appended sighash flag byte. Net
	// stack effect is zero.
	ctx.emitCheckPreimageBinding(sighashFlag, bindingVariant)

	// R-010: the preimage is now proven to be THIS transaction's preimage, so
	// its scriptCode field is authentic. Pin the spender-supplied `_codePart`
	// to it before any continuation output is built from it.
	if ctx.sm.has("_codePart") {
		ctx.emitCodePartAuthentication()
	}

	// Preimage remains on top. Rename for field extractors.
	ctx.sm.pop()
	ctx.sm.push(bindingName)

	ctx.trackDepth()
}

// lowerExtractor handles preimage field extractor calls.
//
// The SigHashPreimage follows BIP-143 format:
//
//	Offset  Bytes  Field
//	0       4      nVersion (LE uint32)
//	4       32     hashPrevouts
//	36      32     hashSequence
//	68      36     outpoint (txid 32 + vout 4)
//	104     var    scriptCode (varint-prefixed)
//	var     8      amount (satoshis, LE int64)
//	var     4      nSequence
//	var     32     hashOutputs
//	var     4      nLocktime
//	var     4      sighashType
//
// Fixed-offset fields use absolute OP_SPLIT positions.
// Variable-offset fields use end-relative positions via OP_SIZE.
func (ctx *loweringContext) lowerExtractor(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 1 {
		panic(fmt.Sprintf("%s requires 1 argument", funcName))
	}
	arg := args[0]
	isLast := ctx.isLastUse(arg, bindingIndex, lastUses)
	ctx.bringToTop(arg, isLast)

	// The preimage is now on top of the stack.
	ctx.sm.pop() // consume the preimage from stack map

	switch funcName {
	case "extractVersion":
		// <preimage> 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
		ctx.emitUnsignedBin2Num() // UNSIGNED 32-bit wire field (W1)

	case "extractHashPrevouts":
		// <preimage> 4 OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(32)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop() // pop position (32)
		ctx.sm.pop() // pop data being split
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()

	case "extractHashSequence":
		// <preimage> 36 OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(36)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(32)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop() // pop position (32)
		ctx.sm.pop() // pop data being split
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()

	case "extractOutpoint":
		// <preimage> 68 OP_SPLIT OP_NIP 36 OP_SPLIT OP_DROP
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(68)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(36)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop() // pop position (36)
		ctx.sm.pop() // pop data being split
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()

	case "extractSigHashType":
		// End-relative: last 4 bytes, converted to number.
		// <preimage> OP_SIZE 4 OP_SUB OP_SPLIT OP_NIP <0x00> OP_CAT OP_BIN2NUM
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitUnsignedBin2Num() // UNSIGNED 32-bit wire field (W1)

	case "extractLocktime":
		// End-relative: 4 bytes before the last 4 (sighashType).
		// <preimage> OP_SIZE 8 OP_SUB OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop() // pop position (4)
		ctx.sm.pop() // pop value being split
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
		ctx.emitUnsignedBin2Num() // UNSIGNED 32-bit wire field (W1)

	case "extractOutputHash", "extractOutputs":
		// End-relative: 32 bytes before the last 8 (nLocktime 4 + sighashType 4).
		// hashOutputs(32) + nLocktime(4) + sighashType(4) = 40 bytes from end.
		// <preimage> OP_SIZE 40 OP_SUB OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(40)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(32)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()

	case "extractAmount":
		// End-relative: 8 bytes (LE int64) at offset -(nSequence(4) + hashOutputs(32) + nLocktime(4) + sighashType(4) + amount(8)) = -52 from end.
		// <preimage> OP_SIZE 52 OP_SUB OP_SPLIT OP_NIP 8 OP_SPLIT OP_DROP OP_BIN2NUM
		// NOT zero-padded, unlike the four 32-bit extractors: satoshis is 8 bytes
		// and a value large enough to set the sign bit would be 2^63 satoshis, far
		// beyond the 21e14 ever minted.
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(52)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop() // pop position (8)
		ctx.sm.pop() // pop value being split
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})

	case "extractSequence":
		// End-relative: 4 bytes (nSequence) before hashOutputs(32) + nLocktime(4) + sighashType(4) = 44 from end.
		// <preimage> OP_SIZE 44 OP_SUB OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(44)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop() // pop position (4)
		ctx.sm.pop() // pop value being split
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
		ctx.emitUnsignedBin2Num() // UNSIGNED 32-bit wire field (W1)

	case "extractScriptCode":
		// Variable-length field at offset 104. End-relative tail = 52 bytes.
		// <preimage> 104 OP_SPLIT OP_NIP OP_SIZE 52 OP_SUB OP_SPLIT OP_DROP
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(104)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(52)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()

	case "extractInputIndex":
		// Input index = vout field of outpoint, at offset 100, 4 bytes.
		// <preimage> 100 OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP OP_BIN2NUM
		// NOT zero-padded: an input index is bounded far below 2^31, so the sign bit
		// is unreachable. See emitUnsignedBin2Num for the four fields that DO need
		// it.
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(100)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.sm.pop()
		ctx.sm.pop()
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(4)})
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
		ctx.sm.pop() // pop position (4)
		ctx.sm.pop() // pop value being split
		ctx.sm.push("")
		ctx.sm.push("")
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_BIN2NUM"})

	default:
		panic(fmt.Sprintf("unknown extractor: %s", funcName))
	}

	// Rename top of stack to the binding name
	ctx.sm.pop()
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerReverseBytes(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 1 {
		panic("reverseBytes requires 1 argument")
	}
	arg := args[0]
	isLast := ctx.isLastUse(arg, bindingIndex, lastUses)
	ctx.bringToTop(arg, isLast)

	// Variable-length byte reversal using bounded unrolled loop.
	// Algorithm: split off first byte repeatedly, prepend each to accumulator.
	ctx.sm.pop()

	// Push empty result (OP_0), swap so data is on top
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
	ctx.emitOp(StackOp{Op: "swap"})

	// 520 iterations (max BSV element size)
	for i := 0; i < 520; i++ {
		// Stack: [result, data]
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DUP"})
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})
		ctx.emitOp(StackOp{Op: "nip"})
		ctx.emitOp(StackOp{
			Op: "if",
			Then: []StackOp{
				{Op: "push", Value: bigIntPush(1)},
				{Op: "opcode", Code: "OP_SPLIT"},
				{Op: "swap"},
				{Op: "rot"},
				{Op: "opcode", Code: "OP_CAT"},
				{Op: "swap"},
			},
		})
	}

	// Stack: [reversed_result, remainder]. D12 BM-F3: the remainder is empty
	// only when the input fit in the 520 unrolled iterations. It used to be
	// dropped unchecked, so a longer input "reversed" to the reverse of its
	// first 520 bytes and the rest was silently discarded (two different
	// inputs could satisfy the same claim). Fail closed instead: the script
	// aborts unless the remainder is empty (OP_0 OP_EQUALVERIFY consumes it).
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_EQUALVERIFY"})

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerArrayAccess handles __array_access(data, index) — ByteString byte-level indexing.
//
// Compiled to:
//
//	<data> <index> OP_SPLIT OP_NIP 1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM
//
// Stack trace:
//
//	[..., data, index]
//	OP_SPLIT  → [..., left, right]       (split at index)
//	OP_NIP    → [..., right]             (discard left)
//	push 1    → [..., right, 1]
//	OP_SPLIT  → [..., firstByte, rest]   (split off first byte)
//	OP_DROP   → [..., firstByte]         (discard rest)
//	<00> OP_CAT OP_BIN2NUM → [..., numericValue]  (byte read UNSIGNED, 0..255)
//
// F-0166: a bare OP_BIN2NUM reads the byte sign-magnitude (0x80 = -0,
// 0x81..0xff = -1..-127) while the interpreter and the source read 0..255,
// so `assert(data[0n] < 100n)` accepted 0xff on chain. Appending a zero byte
// (emitUnsignedBin2Num) makes every byte read as itself.
func (ctx *loweringContext) lowerArrayAccess(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic("__array_access requires 2 arguments (object, index)")
	}

	obj, index := args[0], args[1]

	// Push the data (ByteString) onto the stack
	objConsume := ctx.operandConsume(obj, args, bindingIndex, lastUses)
	ctx.bringToTop(obj, objConsume)

	// Push the index onto the stack
	indexConsume := ctx.operandConsume(index, args, bindingIndex, lastUses)
	ctx.bringToTop(index, indexConsume)

	// OP_SPLIT at index: stack = [..., left, right]
	ctx.sm.pop() // index consumed
	ctx.sm.pop() // data consumed
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.push("") // left part (discard)
	ctx.sm.push("") // right part (keep)

	// OP_NIP: discard left, keep right: stack = [..., right]
	ctx.emitOp(StackOp{Op: "nip"})
	ctx.sm.pop()
	rightPart := ctx.sm.pop()
	ctx.sm.push(rightPart)

	// Push 1 for the next split (extract 1 byte)
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)})
	ctx.sm.push("")

	// OP_SPLIT: split off first byte: stack = [..., firstByte, rest]
	ctx.sm.pop() // 1 consumed
	ctx.sm.pop() // right consumed
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	ctx.sm.push("") // first byte (keep)
	ctx.sm.push("") // rest (discard)

	// OP_DROP: discard rest: stack = [..., firstByte]
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.push("")

	// <00> OP_CAT OP_BIN2NUM: convert the byte to an UNSIGNED number (F-0166)
	ctx.emitUnsignedBin2Num()
	ctx.sm.pop()

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerSubstr(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 3 {
		panic("substr requires 3 arguments")
	}

	data, start, length := args[0], args[1], args[2]

	dataConsume := ctx.operandConsume(data, args, bindingIndex, lastUses)
	ctx.bringToTop(data, dataConsume)

	startConsume := ctx.operandConsume(start, args, bindingIndex, lastUses)
	ctx.bringToTop(start, startConsume)

	// Split at start position.
	// Before: stack map has [..., data, start]. Pop both because OP_SPLIT
	// consumes them and produces two new values.
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	// After OP_SPLIT: Bitcoin stack is [..., left, right].
	// Push two entries onto the stack map to mirror this.
	ctx.sm.push("") // left (discard)
	ctx.sm.push("") // right (keep)

	// NIP removes the second-from-top element (left part) from the Bitcoin
	// stack, leaving [..., right]. The stack map still has two entries from
	// the OP_SPLIT above. We pop both entries (removing the "left" and
	// "right" placeholders) and push one back for the surviving right part.
	// Net effect on stack map: 2 entries become 1, matching the Bitcoin stack.
	ctx.emitOp(StackOp{Op: "nip"})
	ctx.sm.pop()
	rightPart := ctx.sm.pop()
	ctx.sm.push(rightPart)

	// Push length
	lenConsume := ctx.operandConsume(length, args, bindingIndex, lastUses)
	ctx.bringToTop(length, lenConsume)

	// Split at length to extract the substring.
	// Before: stack map has [..., rightPart, length]. Pop both for OP_SPLIT.
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"})
	// After OP_SPLIT: Bitcoin stack is [..., result, remainder].
	ctx.sm.push("") // result (keep)
	ctx.sm.push("") // remainder (discard)

	// DROP removes the top element (remainder) from the Bitcoin stack,
	// leaving [..., result]. Pop both stack map entries (the remainder and
	// the result placeholders) so the caller can push the final binding name.
	ctx.emitOp(StackOp{Op: "drop"})
	ctx.sm.pop()
	ctx.sm.pop()

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerVerifyRabinSig lowers verifyRabinSig(msg, sig, padding, pubKey).
// The 10-opcode emission delegates to rabin.go.
//
// Stack input (bottom→top): msg sig padding pubKey
// Stack output:             bool
func (ctx *loweringContext) lowerVerifyRabinSig(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 4 {
		panic("verifyRabinSig requires 4 arguments")
	}

	// Bring all 4 args to the top in argument order: msg sig padding pubKey
	for _, arg := range args {
		ctx.bringToTop(arg, ctx.operandConsume(arg, args, bindingIndex, lastUses))
	}

	// Pop all 4 args from stack map
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.sm.pop()

	EmitVerifyRabinSig(func(op StackOp) { ctx.emitOp(op) })

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerSign lowers sign(x) to Script that avoids division by zero for x == 0.
// Stack: <x>
// OP_DUP OP_IF OP_DUP OP_ABS OP_SWAP OP_DIV OP_ENDIF
// If x == 0, the duplicated 0 is consumed by OP_IF (falsy) and original 0 stays.
func (ctx *loweringContext) lowerSign(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 1 {
		panic("sign requires 1 argument")
	}
	x := args[0]

	xIsLast := ctx.isLastUse(x, bindingIndex, lastUses)
	ctx.bringToTop(x, xIsLast)
	ctx.sm.pop()

	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DUP"})
	ctx.emitOp(StackOp{
		Op: "if",
		Then: []StackOp{
			{Op: "opcode", Code: "OP_DUP"},
			{Op: "opcode", Code: "OP_ABS"},
			{Op: "swap"},
			{Op: "opcode", Code: "OP_DIV"},
		},
	})

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerRight lowers right(data, len) to Script.
// right() returns the rightmost `len` bytes of `data`.
// Stack: <data> <len>
// OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP
func (ctx *loweringContext) lowerRight(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic("right requires 2 arguments")
	}
	data, length := args[0], args[1]

	dataConsume := ctx.operandConsume(data, args, bindingIndex, lastUses)
	ctx.bringToTop(data, dataConsume)

	lengthConsume := ctx.operandConsume(length, args, bindingIndex, lastUses)
	ctx.bringToTop(length, lengthConsume)

	ctx.sm.pop() // len
	ctx.sm.pop() // data

	ctx.emitOp(StackOp{Op: "swap"})                     // <len> <data>
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})  // <len> <data> <size>
	ctx.emitOp(StackOp{Op: "rot"})                      // <data> <size> <len>
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SUB"})   // <data> <size-len>
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SPLIT"}) // <left> <right>
	ctx.emitOp(StackOp{Op: "nip"})                      // <right>

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// New math/utility builtin lowering
// ---------------------------------------------------------------------------

// lowerSafeDivMod lowers safediv(a, b) or safemod(a, b).
// Asserts b != 0, then performs OP_DIV or OP_MOD.
// Opcodes: <a> <b> OP_DUP OP_0NOTEQUAL OP_VERIFY OP_DIV (or OP_MOD)
func (ctx *loweringContext) lowerSafeDivMod(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic(fmt.Sprintf("%s requires 2 arguments", funcName))
	}
	a, b := args[0], args[1]

	aConsume := ctx.operandConsume(a, args, bindingIndex, lastUses)
	ctx.bringToTop(a, aConsume)

	bConsume := ctx.operandConsume(b, args, bindingIndex, lastUses)
	ctx.bringToTop(b, bConsume)

	// Stack: ... a b
	// DUP b, check non-zero, then divide/mod
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DUP"})       // ... a b b
	ctx.sm.push("")                                         // extra b copy
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_0NOTEQUAL"}) // ... a b (b!=0)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"})    // ... a b (aborts if zero)
	ctx.sm.pop()                                            // remove the check result

	// Pop both operands, emit div or mod
	ctx.sm.pop() // b
	ctx.sm.pop() // a
	opcode := "OP_DIV"
	if funcName == "safemod" {
		opcode = "OP_MOD"
	}
	ctx.emitOp(StackOp{Op: "opcode", Code: opcode})

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerClamp lowers clamp(val, lo, hi) — clamp value to [lo, hi].
// Opcodes: <val> <lo> OP_MAX <hi> OP_MIN
func (ctx *loweringContext) lowerClamp(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 3 {
		panic("clamp requires 3 arguments")
	}
	val, lo, hi := args[0], args[1], args[2]

	valConsume := ctx.operandConsume(val, args, bindingIndex, lastUses)
	ctx.bringToTop(val, valConsume)

	loConsume := ctx.operandConsume(lo, args, bindingIndex, lastUses)
	ctx.bringToTop(lo, loConsume)

	// Stack: ... val lo -> OP_MAX -> max(val, lo)
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_MAX"})
	ctx.sm.push("") // intermediate

	hiConsume := ctx.operandConsume(hi, args, bindingIndex, lastUses)
	ctx.bringToTop(hi, hiConsume)

	// Stack: ... max(val,lo) hi -> OP_MIN -> min(max(val,lo), hi)
	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_MIN"})

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerPow lowers pow(base, exp) — exponentiation with bounded 32-iteration
// conditional multiply loop.
// Strategy: <base> <exp> OP_SWAP push(1), then 32 rounds of:
//
//	2 OP_PICK (get exp), push(i+1), OP_GREATERTHAN, OP_IF, OP_OVER, OP_MUL, OP_ENDIF
//
// After iterations: OP_NIP OP_NIP to get result.
//
// THE DOMAIN IS ENFORCED, NOT DOCUMENTED (R-169, the pow half). 32 rounds
// compute base^min(exp, 32). Before the guard, an exponent outside 0..32
// returned that CLAMPED value with no error, while the constant folder
// computed the true power for exp <= 256 — so for 33 <= exp <= 256 the fold-ON
// and fold-OFF scripts accepted mutually exclusive inputs. A negative exponent
// was a third disagreement: the script returned 1, the interpreter threw, the
// folder declined. Six bytes per callsite now refuse the whole outside:
//
//	OP_DUP <0> <33> OP_WITHIN OP_VERIFY
//
// See packages/runar-compiler/src/passes/05-stack-lower.ts#lowerPow for why the
// bound stays 32 rather than rising to 256. The same number lives in
// frontend/constant_fold.go and must move with it.
func (ctx *loweringContext) lowerPow(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic("pow requires 2 arguments")
	}
	base, exp := args[0], args[1]

	baseConsume := ctx.operandConsume(base, args, bindingIndex, lastUses)
	ctx.bringToTop(base, baseConsume)

	expConsume := ctx.operandConsume(exp, args, bindingIndex, lastUses)
	ctx.bringToTop(exp, expConsume)

	// Pop both args from stack map
	ctx.sm.pop() // exp
	ctx.sm.pop() // base

	// Stack: base exp
	// Guard: refuse any exponent the 32 rounds below cannot compute.
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DUP"})                               // base exp exp
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})                           // base exp exp 0
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(powExponentLimit + 1))}) // ... 33
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_WITHIN"})                            // base exp (0<=exp<33)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"})                            // base exp

	ctx.emitOp(StackOp{Op: "swap"})                       // exp base
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(1)}) // exp base 1(acc)

	for i := 0; i < powExponentLimit; i++ {
		// Stack: exp base acc
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(2)})
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_PICK"}) // exp base acc exp
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(int64(i))})
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_GREATERTHAN"}) // exp base acc (exp > i)
		ctx.emitOp(StackOp{
			Op: "if",
			Then: []StackOp{
				{Op: "over"},                   // exp base acc base
				{Op: "opcode", Code: "OP_MUL"}, // exp base (acc*base)
			},
		})
	}
	// Stack: exp base result
	ctx.emitOp(StackOp{Op: "nip"}) // exp result
	ctx.emitOp(StackOp{Op: "nip"}) // result

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerMulDiv lowers mulDiv(a, b, c) — (a * b) / c.
// Opcodes: <a> <b> OP_MUL <c> OP_DIV
func (ctx *loweringContext) lowerMulDiv(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 3 {
		panic("mulDiv requires 3 arguments")
	}
	a, b, c := args[0], args[1], args[2]

	aConsume := ctx.operandConsume(a, args, bindingIndex, lastUses)
	ctx.bringToTop(a, aConsume)
	bConsume := ctx.operandConsume(b, args, bindingIndex, lastUses)
	ctx.bringToTop(b, bConsume)

	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_MUL"})
	ctx.sm.push("") // intermediate

	cConsume := ctx.operandConsume(c, args, bindingIndex, lastUses)
	ctx.bringToTop(c, cConsume)

	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DIV"})

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerPercentOf lowers percentOf(amount, bps) — (amount * bps) / 10000.
// Opcodes: <amount> <bps> OP_MUL <10000> OP_DIV
func (ctx *loweringContext) lowerPercentOf(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic("percentOf requires 2 arguments")
	}
	amount, bps := args[0], args[1]

	amountConsume := ctx.operandConsume(amount, args, bindingIndex, lastUses)
	ctx.bringToTop(amount, amountConsume)
	bpsConsume := ctx.operandConsume(bps, args, bindingIndex, lastUses)
	ctx.bringToTop(bps, bpsConsume)

	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_MUL"})
	ctx.sm.push("") // intermediate

	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(10000)})
	ctx.sm.push("")

	ctx.sm.pop()
	ctx.sm.pop()
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DIV"})

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerSqrt lowers sqrt(n) — integer square root via Newton's method.
//
// Algorithm, identical to the constant folder and the reference interpreter so
// that all three agree at every input (R-169):
//
//	guess = n
//	repeat sqrtIterations times:
//	  next  = (guess + n / guess) / 2
//	  guess = min(guess, next)        // the convergence break
//
// OP_MIN IS the break. Bitcoin Script has no loops, so the rounds are unrolled
// and unconditional; what stops them changing the answer is that the Newton
// sequence seeded at guess = n is strictly DECREASING while guess > isqrt(n)
// and non-decreasing once guess == isqrt(n). Clamping each round to the running
// minimum makes isqrt(n) a fixed point and every post-convergence round a
// no-op. Without the clamp the iteration reaches isqrt(n) and then OSCILLATES
// between it and isqrt(n)+1, so a fixed round count returns whichever side the
// parity lands on — sqrt(8) = 3, sqrt(63) = 8.
//
// sqrtIterations is 256, matching the folder's bound, because seeded at
// guess = n the iterate only halves per round until it nears sqrt(n): a correct
// answer needs ~log2(n)/2 rounds (20 for 32-bit, 37 for 64-bit, 135 for
// 256-bit). The previous 16 was not short by a tuning margin, it was short by
// an unbounded one — sqrt(10^12) came out as 15280627.
//
// DOMAIN: exact for every 0 <= n < 2^497 (measured against s*s <= n < (s+1)^2,
// not against a peer implementation; the narrowest input the 256 rounds get
// wrong is 498 bits). Both ends are ENFORCED, because outside them the
// iteration returns a wrong number rather than failing, and a silently wrong
// number is the whole defect:
//
//	OP_DUP <0> OP_GREATERTHANOREQUAL OP_VERIFY    ; n >= 0
//	OP_SIZE <63> OP_LESSTHAN OP_VERIFY            ; n encodes in <= 62 bytes
//
// Nine bytes, and the second is a size test rather than a comparison against a
// 63-byte constant so that no tier has to agree on the encoding of a bignum
// push. A minimally-encoded script number of at most 62 bytes is at most
// 2^495 - 1, so the enforced domain is 0 <= n < 2^495, inside the proven-exact
// 2^497. The upper guard is not theoretical: a 500-byte n ran to completion on
// the real ScriptVM and returned a wrong root with no error.
//
// Guarded for n == 0: if n is 0, skip Newton iteration (avoid division by zero).
// A negative n in particular is a fixed point of the min-clamped recurrence, so
// without the first guard the iteration would return n itself. Before this the
// three implementations of one builtin disagreed three ways on a negative
// input: script returned n, interpreter threw, folder declined to fold.
// Refusing is the only one of the three that is not a wrong answer, so all
// three now refuse.
func (ctx *loweringContext) lowerSqrt(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 1 {
		panic("sqrt requires 1 argument")
	}
	n := args[0]

	nIsLast := ctx.isLastUse(n, bindingIndex, lastUses)
	ctx.bringToTop(n, nIsLast)
	ctx.sm.pop()

	// Stack: <n>
	// Guard: refuse anything outside the exact domain (see the header note).
	// Both leave n on the stack.
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DUP"})                // n n
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})            // n n 0
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_GREATERTHANOREQUAL"}) // n (n>=0)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"})             // n
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_SIZE"})               // n size(n)
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(63)})           // n size(n) 63
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_LESSTHAN"})           // n (size<63)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"})             // n

	// Guard: OP_DUP OP_IF <newton> OP_ENDIF
	// If n == 0, the duplicated 0 is consumed by OP_IF (falsy) and original 0 stays.
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DUP"}) // n n

	// Build the Newton iteration ops for the then-branch
	var newtonOps []StackOp
	// Inside the if: stack is <n> (the OP_IF consumed the dup'd copy)
	// DUP to get initial guess = n
	newtonOps = append(newtonOps, StackOp{Op: "opcode", Code: "OP_DUP"}) // n guess(=n)

	// guess = min(guess, (guess + n/guess) / 2), sqrtIterations times.
	const sqrtIterations = 256
	for i := 0; i < sqrtIterations; i++ {
		// Stack: n guess
		newtonOps = append(newtonOps, StackOp{Op: "over"})                       // n guess n
		newtonOps = append(newtonOps, StackOp{Op: "over"})                       // n guess n guess
		newtonOps = append(newtonOps, StackOp{Op: "opcode", Code: "OP_DIV"})     // n guess (n/guess)
		newtonOps = append(newtonOps, StackOp{Op: "over"})                       // n guess (n/guess) guess
		newtonOps = append(newtonOps, StackOp{Op: "opcode", Code: "OP_ADD"})     // n guess (guess + n/guess)
		newtonOps = append(newtonOps, StackOp{Op: "push", Value: bigIntPush(2)}) // n guess (guess + n/guess) 2
		newtonOps = append(newtonOps, StackOp{Op: "opcode", Code: "OP_DIV"})     // n guess next
		newtonOps = append(newtonOps, StackOp{Op: "opcode", Code: "OP_MIN"})     // n min(guess, next)
	}
	// Stack: n result
	newtonOps = append(newtonOps, StackOp{Op: "nip"}) // result (drop n)

	ctx.emitOp(StackOp{
		Op:   "if",
		Then: newtonOps,
		// Else: empty — if n == 0, original 0 stays on stack
	})

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerGcd lowers gcd(a, b) — Euclidean algorithm, bounded to 256 iterations.
// The script aborts when they do not reach b == 0 (F-0049).
// Algorithm: while (b != 0) { temp = b; b = a % b; a = temp; } return a;
func (ctx *loweringContext) lowerGcd(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic("gcd requires 2 arguments")
	}
	a, b := args[0], args[1]

	aConsume := ctx.operandConsume(a, args, bindingIndex, lastUses)
	ctx.bringToTop(a, aConsume)
	bConsume := ctx.operandConsume(b, args, bindingIndex, lastUses)
	ctx.bringToTop(b, bConsume)

	ctx.sm.pop()
	ctx.sm.pop()

	// Stack: a b
	// Both should be absolute values
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ABS"})
	ctx.emitOp(StackOp{Op: "swap"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ABS"})
	ctx.emitOp(StackOp{Op: "swap"})
	// Stack: |a| |b|

	const gcdIterations = 256
	for i := 0; i < gcdIterations; i++ {
		// Stack: a b
		// if b != 0: a b -> b (a%b)
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DUP"})       // a b b
		ctx.emitOp(StackOp{Op: "opcode", Code: "OP_0NOTEQUAL"}) // a b (b!=0)
		ctx.emitOp(StackOp{
			Op: "if",
			Then: []StackOp{
				// a b -> b (a%b)
				{Op: "opcode", Code: "OP_TUCK"}, // b a b
				{Op: "opcode", Code: "OP_MOD"},  // b (a%b)
			},
		})
	}
	// Stack: a b. b != 0 means 256 rounds were not enough, and a is a partial
	// remainder, not the gcd: abort (F-0049).
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_NOT"})    // a (b==0)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_VERIFY"}) // a

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerDivmod lowers divmod(a, b) — returns quotient.
// Opcodes: <a> <b> OP_2DUP OP_DIV OP_ROT OP_ROT OP_MOD OP_DROP
func (ctx *loweringContext) lowerDivmod(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic("divmod requires 2 arguments")
	}
	a, b := args[0], args[1]

	aConsume := ctx.operandConsume(a, args, bindingIndex, lastUses)
	ctx.bringToTop(a, aConsume)
	bConsume := ctx.operandConsume(b, args, bindingIndex, lastUses)
	ctx.bringToTop(b, bConsume)

	ctx.sm.pop()
	ctx.sm.pop()

	// Stack: a b
	// OP_2DUP: a b a b
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_2DUP"})
	// OP_DIV: a b (a/b)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_DIV"})
	// OP_ROT OP_ROT: (a/b) a b
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ROT"})
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_ROT"})
	// OP_MOD: (a/b) (a%b)
	ctx.emitOp(StackOp{Op: "opcode", Code: "OP_MOD"})
	// Drop the remainder, keep quotient
	ctx.emitOp(StackOp{Op: "drop"})

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerLog2 lowers log2(n) — exact floor(log2(n)) for every n > 0; n <= 0
// aborts (N-103, user decision R86). No iteration cap: the bit length is read
// off the minimal Script-number encoding.
//
//	OP_BIN2NUM                              n        (minimal re-encoding)
//	OP_DUP OP_0 OP_GREATERTHAN OP_VERIFY    n        (n <= 0 aborts)
//	OP_SIZE OP_1SUB OP_TUCK                 s-1 n s-1
//	OP_SPLIT OP_NIP OP_BIN2NUM              s-1 t    (t = top byte, 0..127)
//	OP_SWAP OP_8 OP_MUL OP_1SUB             t b      (b = 8(s-1) - 1)
//	7 x [OP_OVER <c> OP_GREATERTHANOREQUAL OP_ADD], c = 1,2,4,..,64
//	OP_NIP                                  b + #{c : t >= c}
//
// t = 0 only as the sign-padding byte, where n's bit length is exactly
// 8(s-1). Mirrors packages/runar-compiler/src/passes/05-stack-lower.ts#lowerLog2.
func (ctx *loweringContext) lowerLog2(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 1 {
		panic("log2 requires 1 argument")
	}
	n := args[0]

	nIsLast := ctx.isLastUse(n, bindingIndex, lastUses)
	ctx.bringToTop(n, nIsLast)
	ctx.sm.pop()

	op := func(code string) { ctx.emitOp(StackOp{Op: "opcode", Code: code}) }
	op("OP_BIN2NUM")
	op("OP_DUP")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(0)})
	op("OP_GREATERTHAN")
	op("OP_VERIFY")
	op("OP_SIZE")
	op("OP_1SUB")
	op("OP_TUCK")
	op("OP_SPLIT")
	op("OP_NIP")
	op("OP_BIN2NUM")
	op("OP_SWAP")
	ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(8)})
	op("OP_MUL")
	op("OP_1SUB")
	for _, c := range []int64{1, 2, 4, 8, 16, 32, 64} {
		op("OP_OVER")
		ctx.emitOp(StackOp{Op: "push", Value: bigIntPush(c)})
		op("OP_GREATERTHANOREQUAL")
		op("OP_ADD")
	}
	op("OP_NIP")

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// LowerToStackOptions threads compiler options into the stack-lowering pass.
// It is a deliberately small struct (rather than reusing the compiler-level
// CompileOptions) so the codegen package stays free of an import cycle with
// the compiler package.
type LowerToStackOptions struct {
	// Groth16WAConfig is a pre-loaded witness-assisted Groth16 verifier
	// configuration (verifying key + threshold). When non-nil, any method
	// containing a call to assertGroth16WitnessAssistedWithMSM is emitted
	// with EmitGroth16VerifierWitnessAssistedWithMSM as a method-entry
	// preamble using this config. (assertGroth16WitnessAssisted is refused
	// whatever this holds — GK-BUG-006.)
	//
	// The compiler-level layer is responsible for loading the SP1 vk.json
	// file and building the Groth16Config (the codegen package cannot
	// depend on bn254witness because of an import cycle: bn254witness
	// already imports codegen for the NAF table).
	Groth16WAConfig *Groth16Config

	// SP1FriParams is an optional override for the SP1 FRI verifier
	// parameter tuple. When nil, `lowerVerifySP1FRI` falls back to
	// `DefaultSP1FriParams()` (the validated PoC tuple). When non-nil,
	// every `runar.VerifySP1FRI(...)` call in the compiled program is
	// emitted at this parameter set, allowing production-scale
	// (num_queries=100, log_blowup=1, log_final_poly_len=0, degreeBits=10,
	// commit/query_pow_bits=16) deployment via the normal
	// compiler.CompileFromSource path.
	//
	// The presets exposed via `compiler.SP1FriPreset(name)` cover the
	// canonical `minimal-guest`, `evm-guest`, and `production-{100,64,16}`
	// tuples; downstream consumers can supply arbitrary tuples directly.
	SP1FriParams *SP1FriVerifierParams
}

// LowerToStack converts an ANF program to a slice of StackMethods.
// Private methods are inlined at call sites rather than compiled separately.
// The constructor is skipped since it's not emitted to Bitcoin Script.
// computeUsesCodePart reports whether a method's unlocking script carries the
// `_codePart` implicit parameter: it verifies a preimage AND either builds a
// continuation output or reads variable-length state (issue #100).
//
// Hoisted out of lowerMethod because R-010 needs the answer for EVERY method
// before lowering ANY of them — OP_CODESEPARATOR placement is a contract-level
// decision (see LowerToStack).
func computeUsesCodePart(method *ir.ANFMethod, properties []ir.ANFProperty, privateMethods map[string]*ir.ANFMethod) bool {
	if !methodUsesCheckPreimageRec(method.Body, privateMethods, map[string]bool{}) {
		return false
	}
	// This predicate MUST agree with the branch lowerDeserializeState actually
	// takes, and that branch keys off a CONTRACT-level fact: hasVariableLength
	// — does ANY mutable property carry a push-data length prefix. When one
	// does, the state section can only be located via the _codePart-relative
	// offset, so the WHOLE deserialization is gated on _codePart; without it
	// the pass hits its "no _codePart" shortcut, pushes NO mutable property,
	// and every load_prop falls through to the DEPLOY-TIME constructor
	// placeholder instead of the live on-chain value.
	//
	// Two narrower versions of this question have already been wrong here:
	//   R-015 (CL-BUG-138) asked the wrong TYPE question — "is it literally
	//   ByteString" rather than what isVariableLengthStateType says.
	//   R-074 asked the wrong SCOPE question — "does this method read a
	//   var-length property", when reading the fixed-size SIBLING of one is
	//   just as gated. A terminal read of a bigint next to a ByteString
	//   authorised against the deploy-time value forever.
	// So ask the deserializer's own question: if the contract has var-length
	// state, EVERY mutable-property read needs _codePart.
	hasVarLen := false
	for _, p := range properties {
		if !p.Readonly && isVariableLengthStateType(p.Type) {
			hasVarLen = true
			break
		}
	}
	readsNeedCodePart := map[string]bool{}
	if hasVarLen {
		for _, p := range properties {
			if !p.Readonly {
				readsNeedCodePart[p.Name] = true
			}
		}
	}
	return methodUsesCodePart(method.Body) ||
		methodReadsVarLenStateRec(method.Body, readsNeedCodePart, privateMethods, map[string]bool{})
}

// refuseReturnedArrays refuses a method that uses the array a private method returned.
//
// An array has no stack slot: only the body that builds it knows the names of its
// elements. Such a call used to reach checkMultiSig when a temporary of the caller
// happened to have the name of an array in the helper, which could be another array
// than the returned one: the wrong keys could sign. A call whose result is ignored
// is legal.
func refuseReturnedArrays(program *ir.ANFProgram, privateMethods map[string]*ir.ANFMethod) {
	// The private methods whose last binding is an array. Repeated until it
	// stops growing, for a method that returns the result of another one.
	returning := map[string]bool{}
	for size := -1; size != len(returning); {
		size = len(returning)
		for name, m := range privateMethods {
			if !returning[name] && endsInArray(m.Body, returning) {
				returning[name] = true
			}
		}
	}
	if len(returning) == 0 {
		return
	}

	// N-264: explicit work lists, here and in endsInArray, not recursion.
	type item struct {
		method string
		body   []ir.ANFBinding
		outer  map[string]string
	}
	var work []item
	for i := len(program.Methods) - 1; i >= 0; i-- {
		if m := &program.Methods[i]; m.IsPublic && m.Name != "constructor" {
			work = append(work, item{m.Name, m.Body, nil})
		}
	}
	seen := map[string]bool{}
	for len(work) > 0 {
		next := work[len(work)-1]
		work = work[:len(work)-1]
		results := maps.Clone(next.outer) // binding -> the private method whose array it is
		if results == nil {
			results = map[string]string{}
		}
		for i := range next.body {
			name, value := next.body[i].Name, &next.body[i].Value
			if len(results) > 0 {
				for _, ref := range collectRefs(value) {
					if helper, ok := results[ref]; ok {
						panic(fmt.Sprintf("method '%s' uses the array that private method '%s' returns, but the elements of a "+
							"returned array are not known at compile time: build the array in the method that uses it", next.method, helper))
					}
				}
			}
			delete(results, name)
			switch value.Kind {
			case "if":
				work = append(work, item{next.method, value.Then, maps.Clone(results)}, item{next.method, value.Else, maps.Clone(results)})
				if helper := helperArrayAtEnd(value, returning); helper != "" {
					results[name] = helper
				}
			case "loop":
				work = append(work, item{next.method, value.Body, maps.Clone(results)})
			case "method_call":
				if returning[value.Method] {
					results[name] = value.Method
				}
				if callee := privateMethods[value.Method]; callee != nil && !seen[value.Method] {
					seen[value.Method] = true
					work = append(work, item{value.Method, callee.Body, nil})
				}
			}
		}
	}
}

// helperArrayAtEnd returns the private method whose array is the value of an arm
// of value, as in `c ? this.mk() : [a, b]`, or "".
func helperArrayAtEnd(value *ir.ANFValue, returning map[string]bool) string {
	work := []*ir.ANFValue{value}
	for len(work) > 0 {
		next := work[len(work)-1]
		work = work[:len(work)-1]
		if next.Kind == "method_call" && returning[next.Method] {
			return next.Method
		}
		if next.Kind != "if" {
			continue
		}
		for _, arm := range [][]ir.ANFBinding{next.Else, next.Then} {
			if len(arm) > 0 {
				work = append(work, &arm[len(arm)-1].Value)
			}
		}
	}
	return ""
}

// endsInArray reports whether the last binding of body can be an array;
// returning are the methods that return one.
func endsInArray(body []ir.ANFBinding, returning map[string]bool) bool {
	// Binding i of body, which is an arm of the binding at up.
	type position struct {
		body []ir.ANFBinding
		i    int
		up   *position
	}
	work := []*position{{body, len(body) - 1, nil}}
	seen := map[*ir.ANFBinding]bool{}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if at.i < 0 || seen[&at.body[at.i]] {
			continue
		}
		seen[&at.body[at.i]] = true
		value := &at.body[at.i].Value
		switch value.Kind {
		case "array_literal":
			return true
		case "method_call":
			if returning[value.Method] {
				return true
			}
		case "if":
			work = append(work, &position{value.Then, len(value.Then) - 1, at}, &position{value.Else, len(value.Else) - 1, at})
		case "load_const":
			target, isRef := refTarget(value)
			for scope := at; isRef && scope != nil; scope = scope.up {
				i := scope.i - 1
				for i >= 0 && scope.body[i].Name != target {
					i--
				}
				if i >= 0 {
					work = append(work, &position{scope.body, i, scope.up})
					break
				}
			}
		}
	}
	return false
}

func LowerToStack(program *ir.ANFProgram, opts ...LowerToStackOptions) (result []StackMethod, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("stack lowering failed: %v", r)
		}
	}()

	var o LowerToStackOptions
	if len(opts) > 0 {
		o = opts[0]
	}

	// Build map of private methods for inlining
	privateMethods := make(map[string]*ir.ANFMethod)
	for i := range program.Methods {
		m := &program.Methods[i]
		if !m.IsPublic && m.Name != "constructor" {
			privateMethods[m.Name] = m
		}
	}
	refuseReturnedArrays(program, privateMethods)

	var methods []StackMethod

	// R-010 / CL-BUG-091: OP_CODESEPARATOR placement is a CONTRACT-level
	// decision, taken before any method is lowered.
	//
	//   * If any method authenticates a `_codePart` witness, the contract gets a
	//     single separator at offset 1 of the locking script (emitted by Emit)
	//     and NO per-method ones, so scriptCode spans the whole script and every
	//     byte of `_codePart` is recoverable from it.
	//   * Otherwise nothing needs authenticating, and each checkPreimage keeps
	//     its own separator at the method's entry — the pre-R-010 layout, which
	//     keeps the preimage small and, for a stateless contract, keeps a user
	//     checkSig on the near side of the separator where the SDK's signing
	//     path expects it.
	//
	// The two schemes are never mixed: a per-method separator emitted after the
	// script-level one would win and re-narrow scriptCode.
	scriptLevelCodeSeparator := false
	for i := range program.Methods {
		m := &program.Methods[i]
		if m.Name != "constructor" && !m.IsPublic {
			continue
		}
		if computeUsesCodePart(m, program.Properties, privateMethods) {
			scriptLevelCodeSeparator = true
			break
		}
	}

	for i := range program.Methods {
		method := &program.Methods[i]
		// Skip constructor and private methods
		if method.Name == "constructor" || (!method.IsPublic && method.Name != "constructor") {
			continue
		}
		sm, err := lowerMethodWithPrivateMethodsAndOptions(method, program.Properties, privateMethods, o, scriptLevelCodeSeparator)
		if err != nil {
			return nil, err
		}
		methods = append(methods, *sm)
	}

	pinCodePartLength(methods, program.Properties)

	return methods, nil
}

// constructorSlotValueBytes is the baked value width, in bytes, of every
// fixed-size constructor-arg type. Mirrors the raw-encoded entries of the
// shared STATE_FIELD_WIDTHS table.
var constructorSlotValueBytes = map[string]int{
	"PubKey":    33,
	"Sha256":    32,
	"Addr":      20,
	"Ripemd160": 20,
	"Point":     64,
	"P256Point": 64,
	"P384Point": 96,
}

// pushHeaderLen is the byte length of the push header encodePushData puts in
// front of an n-byte payload: the length byte itself up to 75, then
// OP_PUSHDATA1 / 2 / 4.
func pushHeaderLen(valueBytes int) int {
	switch {
	case valueBytes <= 75:
		return 1
	case valueBytes <= 0xff:
		return 2
	case valueBytes <= 0xffff:
		return 3
	default:
		return 5
	}
}

// constructorSlotGrowth returns the deploy-time byte GROWTH of the single OP_0
// placeholder a constructor slot of this type occupies in the template, and
// whether that growth is known at compile time at all.
//
// Mirrors the SDK's encodeArg: a fixed-size data type bakes as
// <push header><N value bytes> over a 1-byte placeholder, so it grows the
// script by pushHeaderLen(N) + N - 1.
//
// The header is NOT always one byte, and this function used to assume it was.
// P384Point is 96 bytes -- past the 75-byte direct-push ceiling -- so the SDK
// bakes it through OP_PUSHDATA1 as `4c 60 || <96>` and it grows the script by
// 97, not 96. Under-counting by one emits an `exact` pin one byte short, and
// every honest spend of such a contract fails OP_VERIFY with the funds already
// locked. Deriving the header from the width keeps the next type above 75
// bytes from repeating that silently.
//
// A boolean bakes as one OP_TRUE/OP_0 opcode byte, the same width as the
// placeholder, so it grows the script by nothing. `bigint` (minimally-encoded
// Script number) and `ByteString` (arbitrary-length data push) depend on the
// VALUE, which the compiler never sees.
func constructorSlotGrowth(typ string) (int, bool) {
	if typ == "boolean" {
		return 0, true
	}
	valueBytes, ok := constructorSlotValueBytes[typ]
	if !ok {
		return 0, false
	}
	return pushHeaderLen(valueBytes) + valueBytes - 1, true
}

// pinCodePartLength resolves CodePartLenDelta / CodePartLenExact on every
// verify_code_part_len op (R-095).
//
// A constructor slot exists only where a property is actually LOADED, and a
// method is lowered before the methods after it, so no single method knows the
// contract's full placeholder set. This runs once the whole program is lowered
// and counts the placeholders that were really emitted — over-counting would
// inflate the pin and make every honest spend unspendable. Methods that Emit
// never writes (the constructor) are already absent from `methods`.
func pinCodePartLength(methods []StackMethod, properties []ir.ANFProperty) {
	var pins []*StackOp
	var placeholders []int

	var walk func(ops []StackOp)
	walk = func(ops []StackOp) {
		for i := range ops {
			op := &ops[i]
			switch op.Op {
			case "if":
				walk(op.Then)
				walk(op.Else)
			case "placeholder":
				placeholders = append(placeholders, op.ParamIndex)
			case "verify_code_part_len":
				pins = append(pins, op)
			}
		}
	}
	for i := range methods {
		if methods[i].Name == "constructor" {
			continue
		}
		walk(methods[i].Ops)
	}
	if len(pins) == 0 {
		return
	}

	// Matches the paramIndex space lowerLoadProp assigns.
	var ctorProps []ir.ANFProperty
	for _, p := range properties {
		if p.InitialValue == nil {
			ctorProps = append(ctorProps, p)
		}
	}

	delta := 0
	exact := true
	for _, paramIndex := range placeholders {
		typ := ""
		if paramIndex >= 0 && paramIndex < len(ctorProps) {
			typ = ctorProps[paramIndex].Type
		}
		growth, known := constructorSlotGrowth(typ)
		if !known {
			// No compile-time width. Growth is never negative, so the running
			// sum is only a lower bound; the emitter records the pin's length
			// field as a codePartLenSlots entry and the SDK writes the exact
			// deployed length there (N-051). The pin stays an equality.
			exact = false
		} else {
			delta += growth
		}
	}

	for _, pin := range pins {
		pin.CodePartLenDelta = delta
		pin.CodePartLenExact = exact
	}
}

// methodUsesCheckPreimage scans a method's bindings for check_preimage usage,
// recursing through if/loop branches and into private-method bodies. If found,
// the unlocking script will push an implicit <sig> parameter before all
// declared parameters (OP_PUSH_TX pattern). Recursion is the 2026-04-30 audit
// finding F7 fix — without it, a manual checkPreimage inside an if/for body
// or a private helper failed to register the implicit param and stack lowering
// crashed with `Value '_opPushTxSig' not found on stack`.
//
// NOTE: there is deliberately NO zero-arg `methodUsesCheckPreimage(bindings)`
// convenience wrapper here. One used to exist and hard-coded `nil` for
// privateMethods, which silently disabled the private-helper recursion this
// function's whole docstring is about. It had no callers, but the identical
// shape in the Zig tier WAS live and produced a real cross-tier divergence
// (Zig emitted 786 bytes where the other six emitted 872 for the same ANF
// input — deep-review C18's sibling bug). Call `...Rec` directly with the real
// privateMethods map; do not reintroduce a nil-passing wrapper.
func methodUsesCheckPreimageRec(
	bindings []ir.ANFBinding,
	privateMethods map[string]*ir.ANFMethod,
	seen map[string]bool,
) bool {
	for _, b := range bindings {
		if b.Value.Kind == "check_preimage" {
			return true
		}
		if b.Value.Kind == "if" {
			if methodUsesCheckPreimageRec(b.Value.Then, privateMethods, seen) {
				return true
			}
			if methodUsesCheckPreimageRec(b.Value.Else, privateMethods, seen) {
				return true
			}
		}
		if b.Value.Kind == "loop" {
			if methodUsesCheckPreimageRec(b.Value.Body, privateMethods, seen) {
				return true
			}
		}
		if b.Value.Kind == "method_call" && privateMethods != nil {
			if target, ok := privateMethods[b.Value.Method]; ok {
				if !seen[target.Name] {
					nextSeen := make(map[string]bool, len(seen)+1)
					for k, v := range seen {
						nextSeen[k] = v
					}
					nextSeen[target.Name] = true
					if methodUsesCheckPreimageRec(target.Body, privateMethods, nextSeen) {
						return true
					}
				}
			}
		}
	}
	return false
}

// groth16WARawMarkerRefusal is the GK-BUG-006 diagnostic for the raw marker.
// EmitGroth16VerifierWitnessAssisted never sees the public inputs (its only
// check on prepared_inputs is an on-curve test), so a verifier built from it
// accepts an honest proof of ANY statement the spender picks. The emitter
// stays an internal/test primitive; contracts cannot reach it.
const groth16WARawMarkerRefusal = "assertGroth16WitnessAssisted() is refused: the raw witness-assisted Groth16 " +
	"verifier never sees the public inputs, so it accepts an honest proof of any statement the spender " +
	"chooses (GK-BUG-006). Call assertGroth16WitnessAssistedWithMSM() instead and bind the statement with " +
	"pinnedPublicInputs in the vk.json or groth16PublicInput(i) assertions in the method body, for slots 0, 2 and 3"

// methodUsesGroth16WAPreamble scans a method's bindings for either
// witness-assisted Groth16 marker call. If present, the method is emitted
// with the witness-assisted Groth16 verifier as a method-entry preamble
// (or refused, for the raw marker — see groth16WARawMarkerRefusal). The
// marker may appear anywhere in the body (typically as the first
// statement, but the codegen does not enforce this — the preamble is
// always inserted at the very start of the method, before regular arg
// binding).
func methodUsesGroth16WAPreamble(bindings []ir.ANFBinding) bool {
	raw, msm := groth16WAMarkers(bindings)
	return raw || msm
}

// methodUsesGroth16WAPreambleWithMSM returns true when the method's body
// contains the MSM-binding marker assertGroth16WitnessAssistedWithMSM.
func methodUsesGroth16WAPreambleWithMSM(bindings []ir.ANFBinding) bool {
	_, msm := groth16WAMarkers(bindings)
	return msm
}

// groth16WAUnboundStatementMessage is frontend.Groth16WAUnboundStatementMessage
// (codegen does not import the frontend); the two texts must stay identical.
func groth16WAUnboundStatementMessage(method string) string {
	return fmt.Sprintf("method '%s' calls assertGroth16WitnessAssistedWithMSM() but does not bind the proved statement: "+
		"public inputs 0, 2 and 3 (the SP1 program verifying-key hash, exit code and vk root) must each be fixed, "+
		"or the verifier accepts a proof of another program, a failed run or a proof built with other recursion programs. "+
		"For each of the three, pin the slot with pinnedPublicInputs in the --groth16-wa-vk vk.json, or add a top-level "+
		"assert(groth16PublicInput(i) == <value>) to the method, where <value> is built from literals and readonly "+
		"contract properties only (no method parameter, local, mutable property or other groth16PublicInput)", method)
}

// groth16WAStatementBound is the R2-MSM-UNBOUND rule for --ir input: slots 0,
// 2 and 3 are each pinned in the vk.json or fixed by the body (F-0043; the
// reasons are in frontend/groth16_wa_binding.go).
func groth16WAStatementBound(config *Groth16Config, body []ir.ANFBinding, properties []ir.ANFProperty) bool {
	pinned := config.PinnedSlots()
	fixed := groth16WASlotsBoundInBody(body, properties)
	for _, slot := range []int{0, 2, 3} {
		if !pinned[slot] && !fixed[slot] {
			return false
		}
	}
	return true
}

// groth16WASlotsBoundInBody is the ANF form of the R2-MSM-UNBOUND body rule
// (frontend/groth16_wa_binding.go). Slot K is bound if some TOP-LEVEL binding
// is an assert whose value is a bin_op === / == with one operand a
// groth16PublicInput call on a load_const K and the other fixed. Fixed:
// load_const (an @ref: alias is followed), load_prop of a readonly property,
// unary_op / bin_op over fixed refs, and a call (not groth16PublicInput) with at least
// one argument, all fixed. A ref that is not an earlier top-level binding of
// this method (a parameter named directly, a branch-local) is not fixed, and
// neither is a name the method binds more than once or inside an if / loop
// arm (a reassigned local). Locals are bindings here, so this accepts a superset of the
// frontend rule.
func groth16WASlotsBoundInBody(body []ir.ANFBinding, properties []ir.ANFProperty) (bound [5]bool) {
	props := make(map[string]bool, len(properties))
	for _, p := range properties {
		if p.Readonly { // a mutable property can be assigned from a parameter
			props[p.Name] = true
		}
	}
	// A name bound more than once in the method, or inside an if / loop arm,
	// does not hold one value: `defs` resolves by name at the assert, so a
	// later or nested re-binding (a local reassigned from a parameter) would
	// otherwise pass for the fixed first binding. Such a name is never fixed.
	seen := make(map[string]int)
	var count func(bs []ir.ANFBinding, nested bool)
	count = func(bs []ir.ANFBinding, nested bool) {
		for _, b := range bs {
			seen[b.Name]++
			if nested {
				seen[b.Name]++
			}
			count(b.Value.Then, true)
			count(b.Value.Else, true)
			count(b.Value.Body, true)
		}
	}
	count(body, false)
	defs := make(map[string]ir.ANFValue, len(body))
	var fixed func(ref string, depth int) bool
	fixed = func(ref string, depth int) bool {
		v, ok := defs[ref]
		if !ok || depth > 64 || seen[ref] > 1 {
			return false
		}
		switch v.Kind {
		case "load_const":
			if v.ConstString != nil && strings.HasPrefix(*v.ConstString, "@ref:") {
				return fixed((*v.ConstString)[5:], depth+1)
			}
			return true
		case "load_prop":
			return props[v.Name]
		case "unary_op":
			return fixed(v.Operand, depth+1)
		case "bin_op":
			return fixed(v.Left, depth+1) && fixed(v.Right, depth+1)
		case "call":
			if v.Func == "groth16PublicInput" || len(v.Args) == 0 {
				return false
			}
			for _, a := range v.Args {
				if !fixed(a, depth+1) {
					return false
				}
			}
			return true
		}
		return false
	}
	// slotRead returns K if ref is groth16PublicInput(K), else -1.
	slotRead := func(ref string) int {
		v, ok := defs[ref]
		if !ok || seen[ref] > 1 || v.Kind != "call" || v.Func != "groth16PublicInput" || len(v.Args) != 1 {
			return -1
		}
		idx, ok := defs[v.Args[0]]
		if !ok || seen[v.Args[0]] > 1 || idx.Kind != "load_const" {
			return -1
		}
		var n *big.Int
		switch {
		case idx.ConstBigInt != nil:
			n = idx.ConstBigInt
		case idx.ConstInt != nil:
			n = big.NewInt(*idx.ConstInt)
		default:
			return -1
		}
		if n.Sign() < 0 || n.Cmp(big.NewInt(4)) > 0 {
			return -1
		}
		return int(n.Int64())
	}
	for _, b := range body {
		if b.Value.Kind == "assert" {
			if eq, ok := defs[b.Value.ValueRef]; ok && seen[b.Value.ValueRef] == 1 && eq.Kind == "bin_op" && (eq.Op == "===" || eq.Op == "==") {
				if slot := slotRead(eq.Left); slot >= 0 && fixed(eq.Right, 0) {
					bound[slot] = true
				} else if slot := slotRead(eq.Right); slot >= 0 && fixed(eq.Left, 0) {
					bound[slot] = true
				}
			}
		}
		defs[b.Name] = b.Value
	}
	return bound
}

// groth16WAMarkers reports which witness-assisted Groth16 markers a method
// body calls, walking if/loop arms (R-158: a top-level-only scan silently
// selected the unsound no-preamble variant when the marker sat inside a
// branch — the same class methodUsesCheckPreimageRec closed for
// check_preimage). It collects EVERY marker rather than returning the first
// one met (GK-BUG-006): a method mixing the two used to get whichever came
// first.
func groth16WAMarkers(bindings []ir.ANFBinding) (raw, msm bool) {
	for _, b := range bindings {
		if b.Value.Kind == "call" {
			switch b.Value.Func {
			case "assertGroth16WitnessAssisted":
				raw = true
			case "assertGroth16WitnessAssistedWithMSM":
				msm = true
			}
		}
		var arms [][]ir.ANFBinding
		if b.Value.Kind == "if" {
			arms = append(arms, b.Value.Then, b.Value.Else)
		}
		if b.Value.Kind == "loop" {
			arms = append(arms, b.Value.Body)
		}
		for _, arm := range arms {
			r, m := groth16WAMarkers(arm)
			raw, msm = raw || r, msm || m
		}
	}
	return raw, msm
}

// emitGroth16WAPreamble emits the witness-assisted BN254 Groth16 verifier
// ops as a method-entry preamble.
//
// Layout at preamble entry (bottom → top of main stack):
//
//	[witness_q, gradients, ..., proof_c, named_param_0, ..., named_param_N-1]
//
// where the witness items have been pushed FIRST by the unlocking script
// and the named params (codePart, opPushTxSig, user args, txPreimage)
// have been pushed AFTER. The verifier expects q at the deepest position
// of an OTHERWISE-EMPTY main stack and reads it via OP_DEPTH OP_1SUB
// OP_PICK throughout, so we must temporarily move the named params out of
// the way before running it.
//
// Steps:
//
//  1. OP_TOALTSTACK × N — move N named params from main top to alt top
//     (in reverse declaration order, so the bottommost named param ends
//     up on the alt-stack top).
//  2. EmitGroth16VerifierWitnessAssistedWithMSM — runs the full verifier
//     and leaves _pub_0 .. _pub_4 UNDER the truthy marker (so the method
//     body can reference the SP1 public-input scalars via
//     groth16PublicInput(i)). The raw EmitGroth16VerifierWitnessAssisted
//     is never used here: contracts cannot reach it (GK-BUG-006).
//  3. OP_DROP — discard the truthy marker.
//  4. OP_FROMALTSTACK × N — restore the named params in REVERSE pop
//     order, so the original main-stack layout is reproduced.
//  5. 5 × (push depth, OP_ROLL) — lift _pub_0 .. _pub_4 above the named
//     params (final main stack: [..., named_params..., _pub_0, _pub_1,
//     _pub_2, _pub_3, _pub_4]).
//
// Stack-model invariant: sm.depth() == N before the preamble, and
// sm.depth() == N + 5 after it. During the preamble the model and the
// runtime stack diverge wildly (the verifier internally manipulates
// hundreds of intermediates), but nothing inside the preamble consults sm
// so the divergence is safe. At the end, runtime main depth == sm.depth() —
// agreement is restored before normal lowerBindings runs.
//
// Source: codegen.EmitGroth16VerifierWitnessAssistedWithMSM in
// bn254_groth16.go.
func emitGroth16WAPreamble(ctx *loweringContext, config Groth16Config) {
	namedDepth := ctx.sm.depth()

	for i := 0; i < namedDepth; i++ {
		ctx.ops = append(ctx.ops, StackOp{Op: "opcode", Code: "OP_TOALTSTACK"})
	}

	EmitGroth16VerifierWitnessAssistedWithMSM(func(op StackOp) {
		ctx.ops = append(ctx.ops, op)
	}, config)

	ctx.ops = append(ctx.ops, StackOp{Op: "opcode", Code: "OP_DROP"})

	// Main currently holds [_pub_0, _pub_1, _pub_2, _pub_3,
	// _pub_4] (top = _pub_4) and alt holds the named params [named_shallow
	// (bottom) ... named_deep (top)] from the initial shuttle.
	//
	// We want the final main layout to be
	//   [named_deep ... named_shallow, _pub_0, _pub_1, _pub_2, _pub_3, _pub_4]
	// which matches what the stack model (ctx.sm) expects so the method
	// body's OP_ROLL offsets resolve correctly.
	//
	// Step A: FROMALTSTACK × namedDepth — pops alt top (named_deep) first,
	// then named_deep-1, ..., then named_shallow. Main becomes
	//   [_pub_0, _pub_1, _pub_2, _pub_3, _pub_4, named_deep, ..., named_shallow].
	for i := 0; i < namedDepth; i++ {
		ctx.ops = append(ctx.ops, StackOp{Op: "opcode", Code: "OP_FROMALTSTACK"})
	}

	// Step B: 5 × (push depth, OP_ROLL) — each OP_ROLL rolls the deepest
	// surviving _pub from depth (namedDepth + 4) up to the top. After 5
	// rolls the _pub block sits above the named-param block exactly as
	// the stack model expects.
	rollDepth := int64(namedDepth + 4)
	for i := 0; i < 5; i++ {
		ctx.ops = append(ctx.ops, StackOp{Op: "push", Value: bigIntPush(rollDepth)})
		ctx.ops = append(ctx.ops, StackOp{Op: "roll", Depth: int(rollDepth)})
	}

	for i := 0; i < 5; i++ {
		ctx.sm.push("_pub_" + string(rune('0'+i)))
	}
}

// methodReadsVarLenState reports whether a method READS (via load_prop) any
// property in varLenProps, recursing into branches, loops, and into
// private-method bodies (deep-review finding C18 — private methods are inlined
// into the caller's stack context, so a read hidden inside a private helper
// must still force _codePart for the caller).
// Issue #100: such a terminal method needs _codePart for the preimage-relative
// state offset. The caller decides which properties qualify — see
// computeUsesCodePart, which passes EVERY mutable property once the contract
// carries variable-length state (R-074), and the empty set otherwise so that
// contracts with only fixed-size state, and methods that read only readonly
// fields baked into the locking script, keep their original terminal codegen.
//
// NOTE: no nil-passing convenience wrapper — see the note on
// methodUsesCheckPreimageRec above. Passing nil for privateMethods here
// silently reinstates the exact C18 bug this recursion fixes.

func methodReadsVarLenStateRec(
	bindings []ir.ANFBinding,
	varLenProps map[string]bool,
	privateMethods map[string]*ir.ANFMethod,
	seen map[string]bool,
) bool {
	for _, b := range bindings {
		if b.Value.Kind == "load_prop" && varLenProps[b.Value.Name] {
			return true
		}
		// F-0048: getStateScript() reads every mutable property.
		if len(varLenProps) > 0 && isGetStateScript(&b.Value) {
			return true
		}
		if b.Value.Kind == "if" {
			if methodReadsVarLenStateRec(b.Value.Then, varLenProps, privateMethods, seen) ||
				methodReadsVarLenStateRec(b.Value.Else, varLenProps, privateMethods, seen) {
				return true
			}
		}
		if b.Value.Kind == "loop" && methodReadsVarLenStateRec(b.Value.Body, varLenProps, privateMethods, seen) {
			return true
		}
		if b.Value.Kind == "method_call" && privateMethods != nil {
			if target, ok := privateMethods[b.Value.Method]; ok {
				if !seen[target.Name] {
					nextSeen := make(map[string]bool, len(seen)+1)
					for k, v := range seen {
						nextSeen[k] = v
					}
					nextSeen[target.Name] = true
					if methodReadsVarLenStateRec(target.Body, varLenProps, privateMethods, nextSeen) {
						return true
					}
				}
			}
		}
	}
	return false
}

// irOutputDelegationError (N-055) is the one diagnostic all seven tiers give an
// --ir program whose method_call reaches a private method holding an output
// intrinsic. The source frontend inlines such helpers before ANF, so the
// intrinsic always sits in the public method; --ir has no delegation support.
const irOutputDelegationError = "output intrinsics must be called from the public method or an inlined helper; " +
	"--ir method_call delegation is not supported"

// containsOutputIntrinsic reports whether bindings, at any if / loop depth,
// hold an add_output, add_raw_output or add_data_output.
func containsOutputIntrinsic(bindings []ir.ANFBinding) bool {
	for _, b := range bindings {
		switch b.Value.Kind {
		case "add_output", "add_raw_output", "add_data_output":
			return true
		case "if":
			if containsOutputIntrinsic(b.Value.Then) || containsOutputIntrinsic(b.Value.Else) {
				return true
			}
		case "loop":
			if containsOutputIntrinsic(b.Value.Body) {
				return true
			}
		}
	}
	return false
}

// methodUsesCodePart checks whether a method has add_output, add_raw_output,
// add_data_output, or computeStateOutput/computeStateOutputHash calls
// (recursively).
// Only methods that construct continuation outputs need the _codePart implicit parameter.
func methodUsesCodePart(bindings []ir.ANFBinding) bool {
	for _, b := range bindings {
		if b.Value.Kind == "add_output" || b.Value.Kind == "add_raw_output" || b.Value.Kind == "add_data_output" {
			return true
		}
		// Single-output stateful continuation uses computeStateOutput/computeStateOutputHash
		if b.Value.Kind == "call" && (b.Value.Func == "computeStateOutput" || b.Value.Func == "computeStateOutputHash") {
			return true
		}
		// Recurse into if-else branches and loops
		if b.Value.Kind == "if" {
			if methodUsesCodePart(b.Value.Then) || methodUsesCodePart(b.Value.Else) {
				return true
			}
		}
		if b.Value.Kind == "loop" && methodUsesCodePart(b.Value.Body) {
			return true
		}
	}
	return false
}

func lowerMethodWithPrivateMethodsAndOptions(method *ir.ANFMethod, properties []ir.ANFProperty, privateMethods map[string]*ir.ANFMethod, opts LowerToStackOptions, scriptLevelCodeSeparator bool) (*StackMethod, error) {
	paramNames := make([]string, len(method.Params))
	for i, p := range method.Params {
		paramNames[i] = p.Name
	}

	// If the method uses checkPreimage, the unlocking script pushes implicit
	// params before all declared parameters (OP_PUSH_TX pattern).
	// _codePart: full code script (locking script minus state) as ByteString.
	// (BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
	// preimage — see lowerCheckPreimage — so NO _opPushTxSig witness item is
	// pushed. The unlocking script provides only the preimage.)
	// _codePart is needed for continuation builders (add_output/add_raw_output)
	// OR when the method reads variable-length (ByteString) mutable state — the
	// deserialization needs it for the preimage-relative offset (issue #100).
	usesCodePart := computeUsesCodePart(method, properties, privateMethods)
	if usesCodePart {
		paramNames = append([]string{"_codePart"}, paramNames...)
	}

	ctx := newLoweringContext(paramNames, properties)
	ctx.slotsReadByPosition = reachesRawScriptInput(method, privateMethods)
	ctx.privateMethods = privateMethods
	ctx.helperReadsMemo = map[string]map[string]bool{}
	// R-010: when Emit places the script-level separator, lowerCheckPreimage
	// must NOT emit a per-method one — a later separator would win and
	// re-narrow scriptCode, undoing the `_codePart` authentication.
	ctx.scriptLevelCodeSeparator = scriptLevelCodeSeparator
	ctx.sp1FriParams = opts.SP1FriParams

	// Mode 3: witness-assisted Groth16 verifier preamble. If the method
	// body opens with a call to assertGroth16WitnessAssisted, emit the
	// witness-assisted verifier ops as a preamble that consumes the
	// prover-supplied witness items the SDK helper has pushed onto the
	// top of the stack BEFORE the regular ABI args. After the preamble
	// runs, the witness items are gone and the declared method params
	// are at the top of stack — exactly the layout the rest of the
	// lowering pipeline expects.
	if raw, msm := groth16WAMarkers(method.Body); raw || msm {
		// GK-BUG-006: the raw marker is refused outright (see
		// groth16WARawMarkerRefusal), and so is a method mixing the two,
		// which used to get whichever marker the scan met first.
		if raw && msm {
			return nil, fmt.Errorf(
				"method %q calls both assertGroth16WitnessAssisted() and assertGroth16WitnessAssistedWithMSM(); a method may use one witness-assisted Groth16 verifier, and the raw one is refused: %s",
				method.Name, groth16WARawMarkerRefusal,
			)
		}
		if raw {
			return nil, fmt.Errorf("method %q: %s", method.Name, groth16WARawMarkerRefusal)
		}
		if opts.Groth16WAConfig == nil {
			return nil, fmt.Errorf(
				"method %q calls assertGroth16WitnessAssistedWithMSM but no Groth16WAConfig was supplied to the codegen (set CompileOptions.Groth16WAVKey to a SP1 vk.json path)",
				method.Name,
			)
		}
		// R2-MSM-UNBOUND: the --ir copy of the typecheck rule (see
		// frontend/groth16_wa_binding.go). --ir input never runs the frontend.
		if !groth16WAStatementBound(opts.Groth16WAConfig, method.Body, properties) {
			return nil, fmt.Errorf("%s", groth16WAUnboundStatementMessage(method.Name))
		}
		emitGroth16WAPreamble(ctx, *opts.Groth16WAConfig)
		ctx.skipGroth16WAMarker = true
	}

	// W3 / BoolBamboozle: a public method's `boolean` parameters arrive from the
	// unlocking script as arbitrary bytes. Pin each of them to the ABI domain
	// {empty, 0x01} before a single body opcode runs — see emitBooleanParamGate.
	// Constructor args are baked into the locking script by the assembler, never
	// pushed by a spender, so only public methods need the gate.
	//
	// #180 / #213: likewise pin each fixed-width parameter to its declared
	// width (see emitFixedWidthParamGate / paramNeedsWidthGate). One loop, in
	// declaration order, so every tier and the Lean model agree on the order.
	if method.IsPublic {
		for _, p := range method.Params {
			if p.Type == "boolean" {
				ctx.emitBooleanParamGate(p.Name)
			} else if paramNeedsWidthGate(p.Name, p.Type, method, privateMethods) {
				ctx.emitFixedWidthParamGate(p.Name, p.Type)
			}
		}
	}

	// F-0048: the method body is the outermost scope; nothing reads after it.
	ctx.gssAfter = map[string]bool{}

	// Pass terminalAssert=true for public methods so the last assert leaves
	// its value on the stack (Bitcoin Script requires a truthy top-of-stack).
	ctx.lowerBindings(method.Body, method.IsPublic)

	// Clean up excess stack items below the top-of-stack boolean (CLEANSTACK).
	// Excess items can come from deserialize_state (mutable-field methods) or
	// from readonly-field-binding patterns in all-readonly terminal methods.
	// The depth>1 guard keeps this a no-op for already-clean methods.
	if method.IsPublic && ctx.sm.depth() > 1 {
		excess := ctx.sm.depth() - 1
		for i := 0; i < excess; i++ {
			ctx.emitOp(StackOp{Op: "nip"})
			ctx.sm.removeAtDepth(1)
		}
	}

	if ctx.maxDepth > maxStackDepth {
		return nil, fmt.Errorf(
			"method '%s' exceeds maximum stack depth of %d (actual: %d). Simplify the contract logic",
			method.Name, maxStackDepth, ctx.maxDepth,
		)
	}

	return &StackMethod{
		Name:               method.Name,
		Ops:                ctx.ops,
		MaxStackDepth:      ctx.maxDepth,
		UsesCodePart:       usesCodePart,
		NeedsCodeSeparator: scriptLevelCodeSeparator,
	}, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func bigIntPush(n int64) PushValue {
	return PushValue{Kind: "bigint", BigInt: big.NewInt(n)}
}

func hexToBytes(h string) []byte {
	b, err := hex.DecodeString(h)
	if err != nil {
		panic(fmt.Sprintf("invalid hex string: %s", err))
	}
	return b
}

// lowerVerifyWOTS emits the WOTS+ signature verification script.
// Brings all 3 args to the top, pops them, delegates to EmitVerifyWOTS,
// and pushes the boolean result.
func (ctx *loweringContext) lowerVerifyWOTS(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 3 {
		panic("verifyWOTS requires 3 arguments: msg, sig, pubkey")
	}

	// Bring args to top: msg, sig, pubkey
	for _, arg := range args {
		ctx.bringToTop(arg, ctx.operandConsume(arg, args, bindingIndex, lastUses))
	}
	for i := 0; i < 3; i++ {
		ctx.sm.pop()
	}

	EmitVerifyWOTS(func(op StackOp) { ctx.emitOp(op) })

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerVerifyWOTSPlus emits RFC 8391 WOTS+ verification with the XMSS L-tree
// (wots_plus.go), same operand handling as lowerVerifyWOTS.
func (ctx *loweringContext) lowerVerifyWOTSPlus(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 3 {
		panic("verifyWOTSPlus requires 3 arguments: msg, sig, pubkey")
	}
	for _, arg := range args {
		ctx.bringToTop(arg, ctx.operandConsume(arg, args, bindingIndex, lastUses))
	}
	for i := 0; i < 3; i++ {
		ctx.sm.pop()
	}

	EmitVerifyWOTSPlus(func(op StackOp) { ctx.emitOp(op) })

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// lowerVerifySLHDSA emits the SLH-DSA (FIPS 205) signature verification script.
func (ctx *loweringContext) lowerVerifySLHDSA(bindingName, paramKey string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 3 {
		panic("verifySLHDSA requires 3 arguments: msg, sig, pubkey")
	}

	// Bring args to top: msg, sig, pubkey
	for _, arg := range args {
		ctx.bringToTop(arg, ctx.operandConsume(arg, args, bindingIndex, lastUses))
	}
	for i := 0; i < 3; i++ {
		ctx.sm.pop()
	}

	EmitVerifySLHDSA(func(op StackOp) { ctx.emitOp(op) }, paramKey)

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// SHA-256 compression — delegates to sha256.go
// ---------------------------------------------------------------------------

func (ctx *loweringContext) lowerSha256Compress(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic("sha256Compress requires 2 arguments: state, block")
	}
	for _, arg := range args {
		ctx.bringToTop(arg, ctx.operandConsume(arg, args, bindingIndex, lastUses))
	}
	for i := 0; i < 2; i++ {
		ctx.sm.pop()
	}

	EmitSha256Compress(func(op StackOp) { ctx.emitOp(op) })

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerSha256Finalize(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 3 {
		panic("sha256Finalize requires 3 arguments: state, remaining, msgBitLen")
	}
	for _, arg := range args {
		ctx.bringToTop(arg, ctx.operandConsume(arg, args, bindingIndex, lastUses))
	}
	for i := 0; i < 3; i++ {
		ctx.sm.pop()
	}

	EmitSha256Finalize(func(op StackOp) { ctx.emitOp(op) })

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// BLAKE3 compression — delegates to blake3.go
// ---------------------------------------------------------------------------

func (ctx *loweringContext) lowerBlake3Compress(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 2 {
		panic("blake3Compress requires 2 arguments: chainingValue, block")
	}
	for _, arg := range args {
		ctx.bringToTop(arg, ctx.operandConsume(arg, args, bindingIndex, lastUses))
	}
	for i := 0; i < 2; i++ {
		ctx.sm.pop()
	}

	EmitBlake3Compress(func(op StackOp) { ctx.emitOp(op) })

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerBlake3Hash(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 1 {
		panic("blake3Hash requires 1 argument: message")
	}
	for _, arg := range args {
		ctx.bringToTop(arg, ctx.operandConsume(arg, args, bindingIndex, lastUses))
	}
	ctx.sm.pop()

	EmitBlake3Hash(func(op StackOp) { ctx.emitOp(op) })

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// EC builtin helpers
// ---------------------------------------------------------------------------

var ecBuiltinNames = map[string]bool{
	"ecAdd": true, "ecMul": true, "ecMulGen": true,
	"ecNegate": true, "ecOnCurve": true, "ecModReduce": true,
	"ecEncodeCompressed": true, "ecMakePoint": true,
	"ecPointX": true, "ecPointY": true,
}

func isEcBuiltin(name string) bool {
	return ecBuiltinNames[name]
}

func (ctx *loweringContext) lowerEcBuiltin(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	// Bring args to top in order
	for _, arg := range args {
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
	}
	for range args {
		ctx.sm.pop()
	}

	emitFn := func(op StackOp) { ctx.emitOp(op) }

	switch funcName {
	case "ecAdd":
		EmitEcAdd(emitFn)
	case "ecMul":
		EmitEcMul(emitFn)
	case "ecMulGen":
		EmitEcMulGen(emitFn)
	case "ecNegate":
		EmitEcNegate(emitFn)
	case "ecOnCurve":
		EmitEcOnCurve(emitFn)
	case "ecModReduce":
		EmitEcModReduce(emitFn)
	case "ecEncodeCompressed":
		EmitEcEncodeCompressed(emitFn)
	case "ecMakePoint":
		EmitEcMakePoint(emitFn)
	case "ecPointX":
		EmitEcPointX(emitFn)
	case "ecPointY":
		EmitEcPointY(emitFn)
	default:
		panic(fmt.Sprintf("unknown EC builtin: %s", funcName))
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// P-256 and P-384 EC builtin helpers
// ---------------------------------------------------------------------------

var nistEcBuiltinNames = map[string]bool{
	"p256Add": true, "p256Mul": true, "p256MulGen": true,
	"p256Negate": true, "p256OnCurve": true, "p256EncodeCompressed": true,
	"p384Add": true, "p384Mul": true, "p384MulGen": true,
	"p384Negate": true, "p384OnCurve": true, "p384EncodeCompressed": true,
}

func isNistEcBuiltin(name string) bool {
	return nistEcBuiltinNames[name]
}

func (ctx *loweringContext) lowerNistEcBuiltin(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	// Bring args to top in order
	for _, arg := range args {
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
	}
	for range args {
		ctx.sm.pop()
	}

	emitFn := func(op StackOp) { ctx.emitOp(op) }

	switch funcName {
	case "p256Add":
		EmitP256Add(emitFn)
	case "p256Mul":
		EmitP256Mul(emitFn)
	case "p256MulGen":
		EmitP256MulGen(emitFn)
	case "p256Negate":
		EmitP256Negate(emitFn)
	case "p256OnCurve":
		EmitP256OnCurve(emitFn)
	case "p256EncodeCompressed":
		EmitP256EncodeCompressed(emitFn)
	case "p384Add":
		EmitP384Add(emitFn)
	case "p384Mul":
		EmitP384Mul(emitFn)
	case "p384MulGen":
		EmitP384MulGen(emitFn)
	case "p384Negate":
		EmitP384Negate(emitFn)
	case "p384OnCurve":
		EmitP384OnCurve(emitFn)
	case "p384EncodeCompressed":
		EmitP384EncodeCompressed(emitFn)
	default:
		panic(fmt.Sprintf("unknown NIST EC builtin: %s", funcName))
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerVerifyECDSA(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	if len(args) < 3 {
		panic(fmt.Sprintf("%s requires 3 arguments: msg, sig, pubkey", funcName))
	}
	// Bring all 3 args to top in order: msg, sig, pubkey
	for _, arg := range args {
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
	}
	ctx.sm.pop() // pubkey
	ctx.sm.pop() // sig
	ctx.sm.pop() // msg

	emitFn := func(op StackOp) { ctx.emitOp(op) }

	if funcName == "verifyECDSA_P256" {
		EmitVerifyECDSA_P256(emitFn)
	} else {
		EmitVerifyECDSA_P384(emitFn)
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// Baby Bear field arithmetic builtin helpers
// ---------------------------------------------------------------------------

var bbFieldBuiltinNames = map[string]bool{
	"bbFieldAdd": true, "bbFieldSub": true,
	"bbFieldMul": true, "bbFieldInv": true,
	"bbExt4Mul0": true, "bbExt4Mul1": true,
	"bbExt4Mul2": true, "bbExt4Mul3": true,
	"bbExt4Inv0": true, "bbExt4Inv1": true,
	"bbExt4Inv2": true, "bbExt4Inv3": true,
}

func isBBFieldBuiltin(name string) bool {
	return bbFieldBuiltinNames[name]
}

func (ctx *loweringContext) lowerBBFieldBuiltin(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	// Bring all args to stack top in order
	for _, arg := range args {
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
	}
	for range args {
		ctx.sm.pop()
	}

	emitFn := func(op StackOp) { ctx.emitOp(op) }

	switch funcName {
	case "bbFieldAdd":
		EmitBBFieldAdd(emitFn)
	case "bbFieldSub":
		EmitBBFieldSub(emitFn)
	case "bbFieldMul":
		EmitBBFieldMul(emitFn)
	case "bbFieldInv":
		EmitBBFieldInv(emitFn)
	case "bbExt4Mul0":
		EmitBBExt4Mul0(emitFn)
	case "bbExt4Mul1":
		EmitBBExt4Mul1(emitFn)
	case "bbExt4Mul2":
		EmitBBExt4Mul2(emitFn)
	case "bbExt4Mul3":
		EmitBBExt4Mul3(emitFn)
	case "bbExt4Inv0":
		EmitBBExt4Inv0(emitFn)
	case "bbExt4Inv1":
		EmitBBExt4Inv1(emitFn)
	case "bbExt4Inv2":
		EmitBBExt4Inv2(emitFn)
	case "bbExt4Inv3":
		EmitBBExt4Inv3(emitFn)
	default:
		panic(fmt.Sprintf("unknown Baby Bear builtin: %s", funcName))
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// KoalaBear field arithmetic builtin helpers
// ---------------------------------------------------------------------------

var kbFieldBuiltinNames = map[string]bool{
	"kbFieldAdd": true, "kbFieldSub": true,
	"kbFieldMul": true, "kbFieldInv": true,
	"kbExt4Mul0": true, "kbExt4Mul1": true,
	"kbExt4Mul2": true, "kbExt4Mul3": true,
	"kbExt4Inv0": true, "kbExt4Inv1": true,
	"kbExt4Inv2": true, "kbExt4Inv3": true,
}

func isKBFieldBuiltin(name string) bool {
	return kbFieldBuiltinNames[name]
}

func (ctx *loweringContext) lowerKBFieldBuiltin(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	// Bring all args to stack top in order
	for _, arg := range args {
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
	}
	for range args {
		ctx.sm.pop()
	}

	emitFn := func(op StackOp) { ctx.emitOp(op) }

	switch funcName {
	case "kbFieldAdd":
		EmitKBFieldAdd(emitFn)
	case "kbFieldSub":
		EmitKBFieldSub(emitFn)
	case "kbFieldMul":
		EmitKBFieldMul(emitFn)
	case "kbFieldInv":
		EmitKBFieldInv(emitFn)
	case "kbExt4Mul0":
		EmitKBExt4Mul0(emitFn)
	case "kbExt4Mul1":
		EmitKBExt4Mul1(emitFn)
	case "kbExt4Mul2":
		EmitKBExt4Mul2(emitFn)
	case "kbExt4Mul3":
		EmitKBExt4Mul3(emitFn)
	case "kbExt4Inv0":
		EmitKBExt4Inv0(emitFn)
	case "kbExt4Inv1":
		EmitKBExt4Inv1(emitFn)
	case "kbExt4Inv2":
		EmitKBExt4Inv2(emitFn)
	case "kbExt4Inv3":
		EmitKBExt4Inv3(emitFn)
	default:
		panic(fmt.Sprintf("unknown KoalaBear builtin: %s", funcName))
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// BN254 field arithmetic and G1 curve builtin helpers
// ---------------------------------------------------------------------------

var bn254BuiltinNames = map[string]bool{
	"bn254FieldAdd": true, "bn254FieldSub": true,
	"bn254FieldMul": true, "bn254FieldInv": true,
	"bn254FieldNeg": true,
	"bn254G1Add":    true, "bn254G1ScalarMul": true,
	"bn254G1Negate": true, "bn254G1OnCurve": true,
	"bn254Pairing":       true,
	"bn254MultiPairing4": true,
	"bn254MultiPairing3": true,
}

func isBN254Builtin(name string) bool {
	return bn254BuiltinNames[name]
}

func (ctx *loweringContext) lowerBN254Builtin(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	for _, arg := range args {
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
	}
	for range args {
		ctx.sm.pop()
	}

	emitFn := func(op StackOp) { ctx.emitOp(op) }

	switch funcName {
	case "bn254FieldAdd":
		EmitBN254FieldAdd(emitFn)
	case "bn254FieldSub":
		EmitBN254FieldSub(emitFn)
	case "bn254FieldMul":
		EmitBN254FieldMul(emitFn)
	case "bn254FieldInv":
		EmitBN254FieldInv(emitFn)
	case "bn254FieldNeg":
		EmitBN254FieldNeg(emitFn)
	case "bn254G1Add":
		EmitBN254G1Add(emitFn)
	case "bn254G1ScalarMul":
		EmitBN254G1ScalarMul(emitFn)
	case "bn254G1Negate":
		EmitBN254G1Negate(emitFn)
	case "bn254G1OnCurve":
		EmitBN254G1OnCurve(emitFn)
	case "bn254Pairing":
		EmitBN254Pairing(emitFn)
	case "bn254MultiPairing4":
		EmitBN254MultiPairing4(emitFn)
	case "bn254MultiPairing3":
		EmitBN254MultiPairing3WithPrecomputed(emitFn)
	default:
		panic(fmt.Sprintf("unknown BN254 builtin: %s", funcName))
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

// ---------------------------------------------------------------------------
// Merkle proof verification builtin helpers
// ---------------------------------------------------------------------------

// literalIntAt returns the integer literal ref holds at bindingIndex of the
// body being lowered, or nil (F-0404). The last binding of the name before that
// index must be that literal, and nothing nested in between may bind the name.
// A name bound only outside the body (a parameter, an enclosing scope, the
// caller of an inlined helper) has no literal here.
func (ctx *loweringContext) literalIntAt(ref string, bindingIndex int) *big.Int {
	for i := bindingIndex - 1; i >= 0; i-- {
		b := &ctx.currentBody[i]
		if b.Name == ref {
			if b.Value.Kind == "load_const" {
				return b.Value.ConstBigInt
			}
			return nil
		}
		if bindsNested(&b.Value, ref) {
			return nil
		}
	}
	return nil
}

// bindsNested reports whether an if arm or loop body inside value, at any
// depth, binds name, or a loop iterates it.
func bindsNested(value *ir.ANFValue, name string) bool {
	if value.Kind == "loop" && value.IterVar == name {
		return true
	}
	for _, body := range [][]ir.ANFBinding{value.Then, value.Else, value.Body} {
		for i := range body {
			if body[i].Name == name || bindsNested(&body[i].Value, name) {
				return true
			}
		}
	}
	return false
}

func (ctx *loweringContext) lowerMerkleRoot(bindingName, funcName string, args []string, bindingIndex int, lastUses map[string]int) {
	// args: [leaf, proof, index, depth]
	// depth must be a compile-time constant
	if len(args) != 4 {
		panic(fmt.Sprintf("%s requires exactly 4 arguments (leaf, proof, index, depth)", funcName))
	}

	// Extract depth constant from ANF binding
	depthArg := args[3]
	depthVal := ctx.literalIntAt(depthArg, bindingIndex)
	if depthVal == nil {
		panic(fmt.Sprintf(
			"%s: depth (4th argument) must be a compile-time constant integer literal. Got a runtime value for '%s'.",
			funcName, depthArg,
		))
	}
	// Range-check the *big.Int BEFORE narrowing: depthVal.Int64() truncates
	// modulo 2^64, so a depth of 2^64+8 used to pass the [1, 64] check below
	// as depth 8. CL-BUG-127.
	depth := ir.MustIntValueExact(depthVal, fmt.Sprintf("%s: depth", funcName))
	if depth < 1 || depth > 64 {
		panic(fmt.Sprintf("%s: depth must be between 1 and 64, got %d", funcName, depth))
	}

	// Remove depth from the real stack FIRST (compile-time constant, not runtime).
	// A depth binding that is read again stays.
	if ctx.sm.has(depthArg) && ctx.operandConsume(depthArg, args, bindingIndex, lastUses) {
		ctx.bringToTop(depthArg, true)
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
	}

	// Bring leaf, proof, index to stack top for the codegen
	for i := 0; i < 3; i++ {
		arg := args[i]
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
	}
	// Pop the 3 args — the codegen consumes them and produces 1 result
	for i := 0; i < 3; i++ {
		ctx.sm.pop()
	}

	emitFn := func(op StackOp) { ctx.emitOp(op) }

	if funcName == "merkleRootSha256" {
		EmitMerkleRootSha256(emitFn, depth)
	} else {
		EmitMerkleRootHash256(emitFn, depth)
	}

	ctx.sm.push(bindingName)
	ctx.trackDepth()
}

func (ctx *loweringContext) lowerMerkleRootPoseidon2KB(bindingName string, args []string, bindingIndex int, lastUses map[string]int) {
	// args: [leaf_0..leaf_7, sib0_0..sib0_7, ..., sib(D-1)_0..sib(D-1)_7, index, depth]
	// depth must be a compile-time constant (last argument)
	nArgs := len(args)
	if nArgs < 10 {
		panic(fmt.Sprintf("merkleRootPoseidon2KB requires at least 10 arguments, got %d", nArgs))
	}

	// Extract depth constant from ANF binding (last arg)
	depthArg := args[nArgs-1]
	depthVal := ctx.literalIntAt(depthArg, bindingIndex)
	if depthVal == nil {
		panic(fmt.Sprintf(
			"merkleRootPoseidon2KB: depth (last argument) must be a compile-time constant integer literal. Got a runtime value for '%s'.",
			depthArg,
		))
	}
	// Range-check the *big.Int BEFORE narrowing (CL-BUG-127) — see
	// lowerMerkleRoot for the modular-truncation failure mode.
	depth := ir.MustIntValueExact(depthVal, "merkleRootPoseidon2KB: depth")
	// The bound is 32, not 64 (R-172). EmitPoseidon2MerkleRoot refuses anything
	// above 32 — its roll counts grow quadratically in depth — so a gate at 64
	// left 33..64 passing a check that claimed to bound them and dying in the
	// emitter, under a message naming a function the author never called.
	// merkleRootSha256 keeps 1..64: its emitter carries no bound of its own.
	if depth < 1 || depth > poseidon2MerkleMaxDepth {
		panic(fmt.Sprintf("merkleRootPoseidon2KB: depth must be between 1 and %d, got %d",
			poseidon2MerkleMaxDepth, depth))
	}

	// Validate argument count: 8 leaf + depth*8 proof + 1 index + 1 depth
	expectedArgs := 8 + depth*8 + 1 + 1
	if nArgs != expectedArgs {
		panic(fmt.Sprintf("merkleRootPoseidon2KB: expected %d arguments (8 leaf + %d*8 proof + index + depth), got %d",
			expectedArgs, depth, nArgs))
	}

	// Remove depth from the real stack FIRST (compile-time constant, not runtime).
	// A depth binding that is read again stays.
	if ctx.sm.has(depthArg) && ctx.operandConsume(depthArg, args, bindingIndex, lastUses) {
		ctx.bringToTop(depthArg, true)
		ctx.emitOp(StackOp{Op: "drop"})
		ctx.sm.pop()
	}

	// Bring all runtime args (leaf*8 + proof*depth*8 + index) to stack top in order
	runtimeArgCount := nArgs - 1 // all except depth
	for i := 0; i < runtimeArgCount; i++ {
		arg := args[i]
		consume := ctx.operandConsume(arg, args, bindingIndex, lastUses)
		ctx.bringToTop(arg, consume)
		// F-0046: every leaf/sibling limb must be a canonical KoalaBear element
		// (the index, the last runtime arg, has its own R-120 gate).
		if i < runtimeArgCount-1 {
			EmitPoseidon2KBCanonicalLimbGate(func(op StackOp) { ctx.emitOp(op) })
		}
	}
	// Pop all runtime args — the codegen consumes them and produces 8 results
	for i := 0; i < runtimeArgCount; i++ {
		ctx.sm.pop()
	}

	emitFn := func(op StackOp) { ctx.emitOp(op) }
	EmitPoseidon2MerkleRoot(emitFn, depth)

	// The codegen leaves 8 elements on the stack (root_0..root_7, root_7 on top)
	// but the type system models the result as a single `bigint`. CL-BUG-099:
	// this used to be reconciled with seven OP_NIPs, which kept root_7 and threw
	// away root_0..root_6 — reducing `assert(merkleRootPoseidon2KB(...) === e)`
	// to an authentication against ONE ~31-bit KoalaBear element. Pack the eight
	// limbs into one Script integer instead: base-2^32 packing is injective over
	// the full root (every limb < p < 2^32), so equality on the packed value is
	// equality on all eight limbs.
	EmitPoseidon2RootPack(emitFn)
	ctx.sm.push(bindingName)
	ctx.trackDepth()
}
