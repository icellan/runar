package compiler

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"regexp"
	"strings"

	"github.com/icellan/runar/compilers/go/frontend"
	"github.com/icellan/runar/compilers/go/ir"
)

// N-101: --ir input skips the frontend, so a program labelled (or, per N-087,
// inferred) StatefulSmartContract could omit or fake the scaffolding ANF
// lowering injects into every public method and compile to an anyone-can-spend
// script: F-107's attack body compiled to 76767b8777. For each public method
// this re-derives what the frontend would inject (the TypeScript reference is
// packages/runar-compiler/src/passes/stateful-scaffold.ts):
//
//	prologue      assert(checkPreimage(txPreimage)), the sighash-type assert
//	              and, when the contract has mutable properties,
//	              deserialize_state
//	user code     free
//	continuation  when the method mutates state or declares outputs: the
//	              _newAmount floor (single-output form), the change output and
//	              the hashOutputs comparison over every output in order
//
// and refuses the program, with the diagnostics all seven tiers share
// (conformance/negatives/ir-stateful-scaffold-cases.json), when (1) the
// auto-injected parameters, (2) the prologue or (3) the continuation differ,
// or (4) a scaffolding binding, or an output the continuation commits to, is
// bound more than once or shares a property or parameter name, or (5) a name
// the method or a private method it reaches uses can take or drop one of those
// values.

type scaffoldEmitter struct {
	taken map[string]bool
	next  *int
	out   []ir.ANFBinding
}

func (e *scaffoldEmitter) emit(v ir.ANFValue) string {
	var name string
	for {
		name = fmt.Sprintf("$scaffold%d", *e.next)
		*e.next++
		if !e.taken[name] {
			break
		}
	}
	e.out = append(e.out, ir.ANFBinding{Name: name, Value: v})
	return name
}

func (e *scaffoldEmitter) sub() *scaffoldEmitter {
	return &scaffoldEmitter{taken: e.taken, next: e.next}
}

func scaffoldConstInt(n int64) ir.ANFValue {
	i := n
	return ir.ANFValue{Kind: "load_const", ConstBigInt: big.NewInt(n), ConstInt: &i}
}

func scaffoldConstString(s string) ir.ANFValue {
	str := s
	return ir.ANFValue{Kind: "load_const", ConstString: &str}
}

func scaffoldCall(fn string, args ...string) ir.ANFValue {
	return ir.ANFValue{Kind: "call", Func: fn, Args: args}
}

func scaffoldPrologue(e *scaffoldEmitter, sighashMode int, hasMutableState bool) {
	pre := e.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
	check := ir.ANFValue{Kind: "check_preimage", Preimage: pre}
	if sighashMode != frontend.SighashDefault {
		check.SighashFlag = sighashMode
	}
	e.emit(ir.ANFValue{Kind: "assert", ValueRef: e.emit(check)})
	p2 := e.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
	typ := e.emit(scaffoldCall("extractSigHashType", p2))
	want := e.emit(scaffoldConstInt(int64(sighashMode)))
	e.emit(ir.ANFValue{Kind: "assert", ValueRef: e.emit(ir.ANFValue{Kind: "bin_op", Op: "===", Left: typ, Right: want})})
	if hasMutableState {
		p3 := e.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
		e.emit(ir.ANFValue{Kind: "deserialize_state", Preimage: p3})
	}
}

// scaffoldOutpointBinding (D25): sha256(extractOutpoint(txPreimage)), the
// value a 'bind' contract stores in its hidden last state field.
func scaffoldOutpointBinding(e *scaffoldEmitter) string {
	p := e.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
	op := e.emit(scaffoldCall("extractOutpoint", p))
	return e.emit(scaffoldCall("sha256", op))
}

func scaffoldContinuation(e *scaffoldEmitter, needsChange, includesChange bool, stateRefs, dataRefs []string, bindsOutpoint bool) {
	if !needsChange {
		return
	}
	if len(stateRefs) == 0 {
		p := e.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
		in := e.emit(scaffoldCall("extractAmount", p))
		na := e.emit(ir.ANFValue{Kind: "load_param", Name: "_newAmount"})
		e.emit(ir.ANFValue{Kind: "assert", ValueRef: e.emit(ir.ANFValue{Kind: "bin_op", Op: ">=", Left: na, Right: in})})
	}
	// N-038: no change segment under a SIGHASH_SINGLE base.
	change := ""
	if includesChange {
		pkh := e.emit(ir.ANFValue{Kind: "load_param", Name: "_changePKH"})
		amt := e.emit(ir.ANFValue{Kind: "load_param", Name: "_changeAmount"})
		zero := e.emit(scaffoldConstInt(0))
		nonZero := e.emit(ir.ANFValue{Kind: "bin_op", Op: "!==", Left: amt, Right: zero})
		thenE := e.sub()
		thenE.emit(scaffoldCall("buildChangeOutput", pkh, amt))
		elseE := e.sub()
		elseE.emit(scaffoldConstString(""))
		change = e.emit(ir.ANFValue{Kind: "if", Cond: nonZero, Then: thenE.out, Else: elseE.out})
	}

	var acc string
	if len(stateRefs) > 0 {
		acc = stateRefs[0]
		for _, r := range stateRefs[1:] {
			acc = e.emit(scaffoldCall("cat", acc, r))
		}
	} else {
		// D25: a 'bind' contract records the spent outpoint first.
		if bindsOutpoint {
			b := scaffoldOutpointBinding(e)
			e.emit(ir.ANFValue{Kind: "update_prop", Name: frontend.TwinBindingField, ValueRef: b})
		}
		script := e.emit(ir.ANFValue{Kind: "get_state_script"})
		p := e.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
		na := e.emit(ir.ANFValue{Kind: "load_param", Name: "_newAmount"})
		acc = e.emit(scaffoldCall("computeStateOutput", p, script, na))
	}
	for _, r := range dataRefs {
		acc = e.emit(scaffoldCall("cat", acc, r))
	}
	if change != "" {
		acc = e.emit(scaffoldCall("cat", acc, change))
	}
	hash := e.emit(scaffoldCall("hash256", acc))
	p := e.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
	outHash := e.emit(scaffoldCall("extractOutputHash", p))
	eq := e.emit(ir.ANFValue{Kind: "bin_op", Op: "===", Left: hash, Right: outHash, ResultType: "bytes"})
	e.emit(ir.ANFValue{Kind: "assert", ValueRef: eq, IsAutoInjectedStateCheck: true})
}

func scaffoldNested(v *ir.ANFValue) [][]ir.ANFBinding {
	return [][]ir.ANFBinding{v.Then, v.Else, v.Body}
}

func scaffoldContains(bindings []ir.ANFBinding, kinds map[string]bool) bool {
	for i := range bindings {
		if kinds[bindings[i].Value.Kind] {
			return true
		}
		for _, n := range scaffoldNested(&bindings[i].Value) {
			if scaffoldContains(n, kinds) {
				return true
			}
		}
	}
	return false
}

var scaffoldStateOutputKinds = map[string]bool{"add_output": true, "add_raw_output": true}
var scaffoldDataOutputKinds = map[string]bool{"add_data_output": true}

// scaffoldLoopBodyOutput (F-0987) returns the kind of the first output
// intrinsic inside a loop body, at any depth, or "". The continuation commits
// to top-level and if-arm outputs only, so this is the source validator's R-127
// rule, re-derived for --ir. (An output reached through a method_call is
// refused by stack lowering.)
func scaffoldLoopBodyOutput(bindings []ir.ANFBinding, inLoop bool) string {
	for i := range bindings {
		v := &bindings[i].Value
		if inLoop && (scaffoldStateOutputKinds[v.Kind] || scaffoldDataOutputKinds[v.Kind]) {
			return v.Kind
		}
		for _, n := range scaffoldNested(v) {
			if hit := scaffoldLoopBodyOutput(n, inLoop || v.Kind == "loop"); hit != "" {
				return hit
			}
		}
	}
	return ""
}

// scaffoldUncommittedArm (F-0987 sibling) returns the first `if` arm, at any depth, whose value does not commit to its
// outputs. The continuation commits to an output-carrying `if` through the value
// of the arm that ran, so ANF lowering ends each arm with the left-to-right cat of
// its outputs (state, then data; a nested output-carrying `if` counts once), or
// with empty bytes when it has none. Any other last binding leaves an output
// uncommitted. A name in that chain must be bound once in the arm and must not be
// a property, a parameter or any name made before the arm: a reader of that name
// would otherwise take the output in its place. Names made inside an earlier `if`
// or loop count, because lowering can leave their slots (`results`, loop bodies).
func scaffoldUncommittedArm(bindings []ir.ANFBinding, inScope map[string]bool) (arm, name string) {
	taken := maps.Clone(inScope)
	for i := range bindings {
		v := &bindings[i].Value
		if v.Kind == "if" && (scaffoldContains(bindings[i:i+1], scaffoldStateOutputKinds) || scaffoldContains(bindings[i:i+1], scaffoldDataOutputKinds)) {
			if !scaffoldArmCommitsItsOutputs(v.Then, taken) {
				return "then", bindings[i].Name
			}
			if !scaffoldArmCommitsItsOutputs(v.Else, taken) {
				return "else", bindings[i].Name
			}
		}
		for _, n := range scaffoldNested(v) {
			if a, nm := scaffoldUncommittedArm(n, taken); a != "" {
				return a, nm
			}
		}
		made := map[string]int{}
		scaffoldCollectNames(bindings[i:i+1], made)
		for n := range made {
			taken[n] = true
		}
	}
	return "", ""
}

func scaffoldArmCommitsItsOutputs(arm []ir.ANFBinding, taken map[string]bool) bool {
	var outputs, data []*ir.ANFBinding
	for i := range arm {
		if scaffoldContains(arm[i:i+1], scaffoldStateOutputKinds) {
			outputs = append(outputs, &arm[i])
		} else if scaffoldContains(arm[i:i+1], scaffoldDataOutputKinds) {
			data = append(data, &arm[i])
		}
	}
	outputs = append(outputs, data...)
	if len(outputs) == 0 {
		if len(arm) == 0 {
			return false
		}
		last := &arm[len(arm)-1].Value
		return last.Kind == "load_const" && last.ConstString != nil && *last.ConstString == ""
	}
	checked := outputs
	chain := arm[len(arm)-(len(outputs)-1):]
	acc := outputs[0].Name
	for i := range chain {
		v := &chain[i].Value
		if v.Kind != "call" || v.Func != "cat" || len(v.Args) != 2 || v.Args[0] != acc || v.Args[1] != outputs[i+1].Name {
			return false
		}
		acc = chain[i].Name
		checked = append(checked, &chain[i])
	}
	if arm[len(arm)-1].Name != acc {
		return false
	}
	counts := map[string]int{}
	scaffoldCollectNames(arm, counts)
	for _, b := range checked {
		inner := map[string]int{}
		for _, n := range scaffoldNested(&b.Value) {
			scaffoldCollectNames(n, inner)
		}
		if counts[b.Name]-inner[b.Name] != 1 || taken[b.Name] {
			return false
		}
	}
	return true
}

// The frontend's side-effect summary, read off the IR (update_prop is a state
// mutation, add_output / add_raw_output a state output, add_data_output a data
// output) at any depth and through method_calls to private methods.
func scaffoldShape(program *ir.ANFProgram, m *ir.ANFMethod) (needsChange, includesChange, needsNewAmount bool) {
	privates := map[string]*ir.ANFMethod{}
	for i := range program.Methods {
		if !program.Methods[i].IsPublic && program.Methods[i].Name != "constructor" {
			privates[program.Methods[i].Name] = &program.Methods[i]
		}
	}
	mutates, stateOut, dataOut := false, false, false
	visited := map[string]bool{}
	var walk func([]ir.ANFBinding)
	walk = func(bindings []ir.ANFBinding) {
		for i := range bindings {
			v := &bindings[i].Value
			switch {
			case v.Kind == "update_prop":
				mutates = true
			case scaffoldStateOutputKinds[v.Kind]:
				stateOut = true
			case v.Kind == "add_data_output":
				dataOut = true
			case v.Kind == "method_call":
				if t, ok := privates[v.Method]; ok && !visited[t.Name] {
					visited[t.Name] = true
					walk(t.Body)
				}
			}
			for _, n := range scaffoldNested(v) {
				walk(n)
			}
		}
	}
	walk(m.Body)
	needsChange = mutates || stateOut || dataOut
	sighashMode := frontend.SighashDefault
	if m.SigHashType != nil {
		sighashMode = *m.SigHashType
	}
	return needsChange, frontend.IncludesChangeOutput(needsChange, sighashMode), (mutates || dataOut) && !stateOut
}

func scaffoldDescribe(v *ir.ANFValue) string {
	switch v.Kind {
	case "load_param":
		return "load_param " + v.Name
	case "load_const":
		if v.ConstString != nil {
			b, _ := json.Marshal(*v.ConstString)
			return "load_const " + string(b)
		}
		return "load_const " + v.ConstBigInt.String()
	case "call":
		return "call " + v.Func
	case "bin_op":
		return "bin_op " + v.Op
	}
	return v.Kind
}

func scaffoldAssertRef(v *ir.ANFValue) string {
	if v.ValueRef != "" {
		return v.ValueRef
	}
	var s string
	if len(v.RawValue) > 0 && json.Unmarshal(v.RawValue, &s) == nil {
		return s
	}
	return ""
}

func scaffoldConstBig(v *ir.ANFValue) *big.Int {
	if v.ConstBigInt != nil {
		return v.ConstBigInt
	}
	if v.ConstInt != nil {
		return big.NewInt(*v.ConstInt)
	}
	return nil
}

type scaffoldMatcher struct {
	m      map[string]string
	mapped map[string]bool
}

func (s *scaffoldMatcher) ref(e, a string) bool {
	if want, ok := s.m[e]; ok {
		return want == a
	}
	return e == a
}

func sighashOrDefault(f int) int {
	if f == 0 {
		return frontend.SighashDefault
	}
	return f
}

func (s *scaffoldMatcher) binding(exp, act *ir.ANFBinding) bool {
	e, a := &exp.Value, &act.Value
	if e.Kind != a.Kind {
		return false
	}
	ok := false
	switch e.Kind {
	case "load_param":
		ok = e.Name == a.Name
	case "load_const":
		if e.ConstString != nil {
			ok = a.ConstString != nil && *a.ConstString == *e.ConstString && a.ConstBool == nil
		} else {
			ab := scaffoldConstBig(a)
			ok = a.ConstString == nil && a.ConstBool == nil && ab != nil && ab.Cmp(e.ConstBigInt) == 0
		}
	case "check_preimage":
		ok = s.ref(e.Preimage, a.Preimage) && sighashOrDefault(e.SighashFlag) == sighashOrDefault(a.SighashFlag)
	case "assert":
		ok = s.ref(e.ValueRef, scaffoldAssertRef(a))
	case "call":
		ok = e.Func == a.Func && len(e.Args) == len(a.Args)
		for i := 0; ok && i < len(e.Args); i++ {
			ok = s.ref(e.Args[i], a.Args[i])
		}
	case "bin_op":
		ok = e.Op == a.Op && s.ref(e.Left, a.Left) && s.ref(e.Right, a.Right) && e.ResultType == a.ResultType
	case "deserialize_state":
		ok = s.ref(e.Preimage, a.Preimage)
	case "update_prop":
		ok = e.Name == a.Name && s.ref(e.ValueRef, scaffoldAssertRef(a))
	case "get_state_script":
		ok = true
	case "if":
		ok = s.ref(e.Cond, a.Cond) && len(a.Results) == 0 &&
			s.sequence(e.Then, a.Then) == -1 && s.sequence(e.Else, a.Else) == -1
	}
	if !ok || s.mapped[act.Name] {
		return false
	}
	s.m[exp.Name] = act.Name
	s.mapped[act.Name] = true
	return true
}

// sequence returns the index of the first binding that differs (a missing one
// included), or -1.
func (s *scaffoldMatcher) sequence(exp, act []ir.ANFBinding) int {
	for i := range exp {
		if i >= len(act) || !s.binding(&exp[i], &act[i]) {
			return i
		}
	}
	if len(act) == len(exp) {
		return -1
	}
	return len(exp)
}

func scaffoldCollectNames(bindings []ir.ANFBinding, counts map[string]int) {
	for i := range bindings {
		counts[bindings[i].Name]++
		v := &bindings[i].Value
		for _, r := range v.Results {
			counts[r]++
		}
		if v.IterVar != "" {
			counts[v.IterVar]++
		}
		for _, n := range scaffoldNested(v) {
			scaffoldCollectNames(n, counts)
		}
	}
}

// scaffoldReachedMethods lists the private methods `method` reaches through method_calls, each once, in call order.
func scaffoldReachedMethods(program *ir.ANFProgram, m *ir.ANFMethod) []*ir.ANFMethod {
	privates := map[string]*ir.ANFMethod{}
	for i := range program.Methods {
		if !program.Methods[i].IsPublic && program.Methods[i].Name != "constructor" {
			privates[program.Methods[i].Name] = &program.Methods[i]
		}
	}
	var reached []*ir.ANFMethod
	visited := map[string]bool{}
	var walk func([]ir.ANFBinding)
	walk = func(bindings []ir.ANFBinding) {
		for i := range bindings {
			v := &bindings[i].Value
			if v.Kind == "method_call" {
				if t, ok := privates[v.Method]; ok && !visited[t.Name] {
					visited[t.Name] = true
					reached = append(reached, t)
					walk(t.Body)
				}
			}
			for _, n := range scaffoldNested(v) {
				walk(n)
			}
		}
	}
	walk(m.Body)
	return reached
}

// scaffoldOutputNames appends every output, and every binding that
// concatenates the outputs of an if arm.
func scaffoldOutputNames(bindings []ir.ANFBinding, inArm bool, names []string) []string {
	outputs := 0
	for i := range bindings {
		if scaffoldContains(bindings[i:i+1], scaffoldStateOutputKinds) || scaffoldContains(bindings[i:i+1], scaffoldDataOutputKinds) {
			outputs++
			names = append(names, bindings[i].Name)
		}
	}
	if inArm && outputs > 1 {
		for _, b := range bindings[len(bindings)-(outputs-1):] {
			names = append(names, b.Name)
		}
	}
	for i := range bindings {
		for _, n := range scaffoldNested(&bindings[i].Value) {
			names = scaffoldOutputNames(n, bindings[i].Value.Kind == "if", names)
		}
	}
	return names
}

var scaffoldPlainName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// F-0987: the first place, in the method or a private method it reaches, that
// could make stack lowering take another value for a committed one, or drop it.
// Lowering finds every value by name on one stack, and inlines private methods
// onto it. So a committed name must be plain (a hidden caller slot is called
// `<name>#...`, an implicit one starts with `_`), and no parameter, loop
// variable, `if` result or load_param / load_prop may use it. A method_call
// drops the slot its object names, so that object must be an `@this` binding.
// A private method's own bindings may share a committed name, as the frontends'
// `t<N>` do: lowering hides the caller's slot during the call (X-0004).
func scaffoldSlotCaptureProblem(method *ir.ANFMethod, reached []*ir.ANFMethod, committed []string) string {
	isCommitted := map[string]bool{}
	for _, n := range committed {
		if !scaffoldPlainName.MatchString(n) {
			return fmt.Sprintf("commits to '%s', a name that is not a letter followed by letters, digits or underscores", n)
		}
		isCommitted[n] = true
	}
	for _, m := range append([]*ir.ANFMethod{method}, reached...) {
		uses := func(what, name string) string {
			if base, _, _ := strings.Cut(name, "#"); !isCommitted[base] {
				return ""
			}
			return fmt.Sprintf("uses '%s' as %s in '%s', but an output or an injected binding has that name: values are found by name, so one could stand in for the other", name, what, m.Name)
		}
		values, thisRefs := map[string]bool{}, map[string]bool{}
		for _, p := range m.Params {
			if hit := uses("a parameter", p.Name); hit != "" {
				return hit
			}
			values[p.Name] = true
		}
		var classify func([]ir.ANFBinding)
		classify = func(bindings []ir.ANFBinding) {
			for i := range bindings {
				v := &bindings[i].Value
				if v.Kind == "load_const" && v.ConstString != nil && *v.ConstString == "@this" {
					thisRefs[bindings[i].Name] = true
				} else {
					values[bindings[i].Name] = true
				}
				if v.Kind == "loop" {
					values[v.IterVar] = true
				}
				for _, r := range v.Results {
					values[r] = true
				}
				for _, n := range scaffoldNested(v) {
					classify(n)
				}
			}
		}
		classify(m.Body)
		var walk func([]ir.ANFBinding) string
		walk = func(bindings []ir.ANFBinding) string {
			for i := range bindings {
				v := &bindings[i].Value
				hit := ""
				switch v.Kind {
				case "loop":
					hit = uses("a loop variable", v.IterVar)
				case "if":
					for _, r := range v.Results {
						if hit == "" {
							hit = uses("an if result", r)
						}
					}
				case "load_param", "load_prop":
					hit = uses("a "+v.Kind+" name", v.Name)
				case "method_call":
					if !thisRefs[v.Object] || values[v.Object] {
						hit = fmt.Sprintf("has a method_call in '%s' on object '%s', which is not bound to @this only: the call drops the value of that name", m.Name, v.Object)
					}
				}
				if hit != "" {
					return hit
				}
				for _, n := range scaffoldNested(v) {
					if hit := walk(n); hit != "" {
						return hit
					}
				}
			}
			return ""
		}
		if hit := walk(m.Body); hit != "" {
			return hit
		}
	}
	return ""
}

func scaffoldError(method, detail string) error {
	return fmt.Errorf("IR validation: stateful method '%s' does not carry the scaffolding StatefulSmartContract lowering injects: %s", method, detail)
}

func checkIRStatefulScaffolding(program *ir.ANFProgram) error {
	hasMutable := false
	props := map[string]bool{}
	for _, p := range program.Properties {
		props[p.Name] = true
		if !p.Readonly {
			hasMutable = true
		}
	}
	for mi := range program.Methods {
		m := &program.Methods[mi]
		if !m.IsPublic || m.Name == "constructor" {
			continue
		}
		// (0) F-0987: no output the continuation cannot commit to.
		if kind := scaffoldLoopBodyOutput(m.Body, false); kind != "" {
			return fmt.Errorf("IR validation: stateful method '%s' declares %s inside a loop body: a loop body lowers into its own scope, so the state continuation never commits to that output", m.Name, kind)
		}
		inScope := maps.Clone(props)
		for _, p := range m.Params {
			inScope[p.Name] = true
		}
		if arm, name := scaffoldUncommittedArm(m.Body, inScope); arm != "" {
			return fmt.Errorf("IR validation: stateful method '%s' declares outputs in an if arm whose value does not commit to them: the %s arm of '%s' must end with the concatenation of its outputs (state outputs, then data outputs), or with empty bytes when it declares none; each name in that chain must be bound once, and be used by no property, parameter or earlier binding", m.Name, arm, name)
		}
		needsChange, includesChange, needsNewAmount := scaffoldShape(program, m)

		// (1) the parameters, contiguous and once each.
		var required [][2]string
		if includesChange {
			required = append(required, [2]string{"_changePKH", "Ripemd160"}, [2]string{"_changeAmount", "bigint"})
		}
		if needsNewAmount {
			required = append(required, [2]string{"_newAmount", "bigint"})
		}
		required = append(required, [2]string{"txPreimage", "SigHashPreimage"})
		start := -1
		for i, p := range m.Params {
			if p.Name == required[0][0] {
				start = i
				break
			}
		}
		paramsOK := start >= 0
		for i, r := range required {
			if !paramsOK {
				break
			}
			if start+i >= len(m.Params) || m.Params[start+i].Name != r[0] || m.Params[start+i].Type != r[1] {
				paramsOK = false
			}
			n := 0
			for _, p := range m.Params {
				if p.Name == r[0] {
					n++
				}
			}
			paramsOK = paramsOK && n == 1
		}
		if !paramsOK {
			parts := make([]string, len(required))
			for i, r := range required {
				parts[i] = r[0] + ": " + r[1]
			}
			return fmt.Errorf("IR validation: stateful method '%s' must declare the auto-injected parameters (%s) contiguously and once each, as StatefulSmartContract lowering does", m.Name, strings.Join(parts, ", "))
		}

		counts := map[string]int{}
		scaffoldCollectNames(m.Body, counts)
		taken := map[string]bool{}
		for n := range counts {
			taken[n] = true
		}
		next := 0
		match := &scaffoldMatcher{m: map[string]string{}, mapped: map[string]bool{}}

		// (2) the prologue.
		sighashMode := frontend.SighashDefault
		if m.SigHashType != nil {
			sighashMode = *m.SigHashType
		}
		pro := &scaffoldEmitter{taken: taken, next: &next}
		scaffoldPrologue(pro, sighashMode, hasMutable)
		headLen := len(pro.out)
		if headLen > len(m.Body) {
			headLen = len(m.Body)
		}
		head := m.Body[:headLen]
		if i := match.sequence(pro.out, head); i != -1 {
			return scaffoldError(m.Name, fmt.Sprintf("prologue binding %d must be %s", i, scaffoldDescribe(&pro.out[i].Value)))
		}

		// (3) the continuation, over the outputs the method's own top-level
		// bindings declare (an `if` counts once, as a state output when either
		// arm holds one, else as a data output), in order.
		rest := m.Body[len(pro.out):]
		var stateOut, dataOut []*ir.ANFBinding
		for i := range rest {
			b := &rest[i]
			switch {
			case scaffoldStateOutputKinds[b.Value.Kind]:
				stateOut = append(stateOut, b)
			case b.Value.Kind == "add_data_output":
				dataOut = append(dataOut, b)
			case b.Value.Kind == "if":
				if scaffoldContains(b.Value.Then, scaffoldStateOutputKinds) || scaffoldContains(b.Value.Else, scaffoldStateOutputKinds) || scaffoldContains(b.Value.Body, scaffoldStateOutputKinds) {
					stateOut = append(stateOut, b)
				} else if scaffoldContains(b.Value.Then, scaffoldDataOutputKinds) || scaffoldContains(b.Value.Else, scaffoldDataOutputKinds) || scaffoldContains(b.Value.Body, scaffoldDataOutputKinds) {
					dataOut = append(dataOut, b)
				}
			}
		}
		names := func(bs []*ir.ANFBinding) []string {
			out := make([]string, len(bs))
			for i, b := range bs {
				out[i] = b.Name
			}
			return out
		}
		tail := &scaffoldEmitter{taken: taken, next: &next}
		scaffoldContinuation(tail, needsChange, includesChange, names(stateOut), names(dataOut), props[frontend.TwinBindingField])
		offset := len(rest) - len(tail.out)
		for i := range tail.out {
			if offset+i < 0 || !match.binding(&tail.out[i], &rest[offset+i]) {
				return scaffoldError(m.Name, fmt.Sprintf("continuation binding %d must be %s", i, scaffoldDescribe(&tail.out[i].Value)))
			}
		}

		// (4) unique, unshadowed names for what the scaffolding binds or
		// commits to. A binding's own arms may reuse its name (an
		// output-carrying `if` is named after its arm's last binding).
		params := map[string]bool{}
		for _, p := range m.Params {
			params[p.Name] = true
		}
		var checked []*ir.ANFBinding
		var preorder func([]ir.ANFBinding)
		preorder = func(bs []ir.ANFBinding) {
			for i := range bs {
				checked = append(checked, &bs[i])
				for _, n := range scaffoldNested(&bs[i].Value) {
					preorder(n)
				}
			}
		}
		preorder(head)
		if offset >= 0 {
			preorder(rest[offset:])
		}
		checked = append(checked, stateOut...)
		checked = append(checked, dataOut...)
		for _, b := range checked {
			inner := map[string]int{}
			for _, n := range scaffoldNested(&b.Value) {
				scaffoldCollectNames(n, inner)
			}
			if counts[b.Name]-inner[b.Name] != 1 || props[b.Name] || params[b.Name] {
				return fmt.Errorf("IR validation: stateful method '%s' must bind '%s' exactly once, under a name no property or parameter uses: the injected scaffolding binds it or the continuation commits to it", m.Name, b.Name)
			}
		}

		// (5) nothing else the method lowers can take or drop those values.
		var committed []string
		for _, b := range checked {
			committed = append(committed, b.Name)
		}
		committed = scaffoldOutputNames(m.Body, false, committed)
		if problem := scaffoldSlotCaptureProblem(m, scaffoldReachedMethods(program, m), committed); problem != "" {
			return fmt.Errorf("IR validation: stateful method '%s' %s", m.Name, problem)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// D25: the --ir check of the contract-level continuation binding
// ---------------------------------------------------------------------------

// irUnboundContinuationMessage is the shared --ir diagnostic for a
// continuation that is not bound to its input.
func irUnboundContinuationMessage(detail string) string {
	return "IR validation: StatefulSmartContract continuation is not bound to its input (twin-input theft): " + detail
}

// checkIRContinuationBinding (D25): an --ir program must carry the binding the
// frontend would give it (frontend/continuation_binding.go). Without the
// hidden `_spentOutpointHash` field, a program with an auto-continuation
// method must commit every continuation under a SINGLE base, and that method
// must not sit beside an addOutput one. With the field, it must be the LAST
// property, mutable, Sha256, zero at deploy, and every add_output must carry
// sha256(extractOutpoint(txPreimage)) as its last state value (the
// auto-continuation's write is checked with the rest of the continuation).
// Mirrors assertIrContinuationBinding in stateful-scaffold.ts.
func checkIRContinuationBinding(program *ir.ANFProgram) error {
	binds := false
	for _, p := range program.Properties {
		if p.Name == frontend.TwinBindingField {
			binds = true
			break
		}
	}
	if binds {
		field := program.Properties[len(program.Properties)-1]
		iv, _ := field.InitialValue.(string)
		if field.Name != frontend.TwinBindingField || field.Readonly || field.Type != "Sha256" ||
			iv != strings.Repeat("00", 32) {
			return fmt.Errorf("%s", irUnboundContinuationMessage(fmt.Sprintf(
				"'%s' must be the last property, mutable, of type Sha256, with initial value 32 zero bytes",
				frontend.TwinBindingField)))
		}
		for mi := range program.Methods {
			m := &program.Methods[mi]
			byName := map[string]*ir.ANFValue{}
			var index func(bs []ir.ANFBinding)
			index = func(bs []ir.ANFBinding) {
				for i := range bs {
					byName[bs[i].Name] = &bs[i].Value
					for _, n := range scaffoldNested(&bs[i].Value) {
						index(n)
					}
				}
			}
			index(m.Body)
			call := func(r, fn string) string {
				if r == "" {
					return ""
				}
				v, ok := byName[r]
				if !ok || v.Kind != "call" || v.Func != fn || len(v.Args) != 1 {
					return ""
				}
				return v.Args[0]
			}
			var check func(bs []ir.ANFBinding) error
			check = func(bs []ir.ANFBinding) error {
				for i := range bs {
					v := &bs[i].Value
					if v.Kind == "add_output" {
						last := ""
						if len(v.StateValues) > 0 {
							last = v.StateValues[len(v.StateValues)-1]
						}
						pre := call(call(last, "sha256"), "extractOutpoint")
						pv, ok := byName[pre]
						if pre == "" || !ok || pv.Kind != "load_param" || pv.Name != "txPreimage" {
							return fmt.Errorf("%s", irUnboundContinuationMessage(fmt.Sprintf(
								"method '%s': every add_output must carry sha256(extractOutpoint(txPreimage)) as its last state value",
								m.Name)))
						}
					}
					for _, n := range scaffoldNested(v) {
						if err := check(n); err != nil {
							return err
						}
					}
				}
				return nil
			}
			if err := check(m.Body); err != nil {
				return err
			}
		}
		return nil
	}
	type shaped struct {
		m              *ir.ANFMethod
		needsNewAmount bool
	}
	var shapes []shaped
	anyAuto := false
	for mi := range program.Methods {
		m := &program.Methods[mi]
		if !m.IsPublic || m.Name == "constructor" {
			continue
		}
		needsChange, _, needsNewAmount := scaffoldShape(program, m)
		if !needsChange {
			continue
		}
		shapes = append(shapes, shaped{m, needsNewAmount})
		if needsNewAmount {
			anyAuto = true
		}
	}
	if !anyAuto {
		return nil
	}
	for _, s := range shapes {
		single := sighashOrDefaultPtr(s.m.SigHashType)&0x1f == 0x03
		if !s.needsNewAmount || !single {
			return fmt.Errorf("%s", irUnboundContinuationMessage(fmt.Sprintf(
				"method '%s': a program with an auto-continuation method and no '%s' field must commit every continuation under a SIGHASH_SINGLE base, from auto-continuation methods only",
				s.m.Name, frontend.TwinBindingField)))
		}
	}
	return nil
}

func sighashOrDefaultPtr(p *int) int {
	if p == nil {
		return frontend.SighashDefault
	}
	return *p
}
