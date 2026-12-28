package frontend

import "fmt"

// Two rules about where a StatefulSmartContract's satoshis can go, both read
// off the side-effect summary, so they see exactly the effects the
// continuation is injected from. Mirrors
// packages/runar-compiler/src/passes/continuation-rules.ts (same texts in all
// seven tiers).
//
// #199 (warning, validator): no public method is terminal and none sizes its
// own outputs (addOutput / addRawOutput, directly or via a private helper), so
// every spend takes the default continuation whose F-024 floor never lets the
// value shrink: the satoshis can never leave.
//
// D18 (error, typecheck), PER PATH: any addOutput / addRawOutput anywhere in
// a public method (directly or in a private helper, on any branch) removes the
// auto-injected continuation for the whole method, and only addOutput carries
// state, so a path that writes state and reaches no addOutput drops its write
// and the contract's value leaves with the spend. A path that writes nothing
// is terminal by design and is accepted.
//
// D27 (error, typecheck), PER PATH, same family: in such a method a state
// write after the path's last addOutput is dead on chain (the script commits
// only the values its addOutput calls carry), so an SDK that builds the
// continuation from the final state is refused on every honest call. D18 wins
// when a method has both.

// ReleaseTrapMessage is the shared #199 warning text.
func ReleaseTrapMessage(contract string) string {
	return fmt.Sprintf(
		"contract '%s' has no terminal method and no public method that calls "+
			"addOutput/addRawOutput; its satoshis can never leave instances of '%s'",
		contract, contract)
}

// DroppedContinuationMessage is the shared D18 error text.
func DroppedContinuationMessage(method string) string {
	return fmt.Sprintf(
		"method '%s' writes contract state on a path that reaches no addOutput(): a method "+
			"that declares its own outputs (addOutput/addRawOutput) gets no auto-injected continuation, "+
			"so on that path the state write would be lost and the contract's satoshis would leave with "+
			"the spend. Add this.addOutput(satoshis, ...) on every path that writes state, or stop "+
			"writing state on a path meant to end the contract",
		method)
}

// DeadStateWriteMessage is the shared D27 error text (D18's sibling).
func DeadStateWriteMessage(method string) string {
	return fmt.Sprintf(
		"method '%s' writes contract state after the last addOutput() on a path: a method that declares its own "+
			"outputs (addOutput/addRawOutput) commits only the values passed to its addOutput() calls, so on that path the "+
			"write never reaches the chain and a caller that tracks the final state builds a continuation the script "+
			"refuses. Pass the new value to addOutput(...) instead, or remove the write",
		method)
}

// UnboundOutputMessage is the shared F-0163 error text.
func UnboundOutputMessage(method string) string {
	return fmt.Sprintf(
		"method '%s' declares a raw or data output on a path that reaches no addOutput(): such an output does "+
			"not name the input it pays for, so two UTXOs of the contract spent in one transaction would both be satisfied "+
			"by ONE output and the other input's value would leave as anyone's change (twin-input theft). Pay out in a "+
			"method under @sighash SINGLE|FORKID whose only output carries the full input value, or end the contract in a "+
			"method that declares no outputs and checks a signature. Calling addOutput() on the path fixes it only in a "+
			"contract that also has a method with a compiler-made continuation",
		method)
}

// AliasedOutputMessage is the shared F-0163 error text for a SINGLE method
// whose output another method can also claim.
func AliasedOutputMessage(method, sibling string) string {
	return fmt.Sprintf(
		"method '%s' pays out under SIGHASH_SINGLE, but method '%s' declares a raw or data output under "+
			"another sighash mode: two UTXOs of the contract spent in one transaction, one through each method, would both "+
			"be satisfied by ONE such output and the other input's value would leave as anyone's change (twin-input theft). "+
			"Put every method that declares a raw or data output under @sighash SINGLE|FORKID, or end the contract in a "+
			"method that declares no outputs and checks a signature",
		method, sibling)
}

// Path-state bits: state written / addOutput reached / state written since
// the path's last addOutput (D27; an addOutput clears it). A set of these (at
// most eight) flows through a method body.
const (
	pathW = 1
	pathA = 2
	pathD = 4
)

type pathSet map[int]bool

func pathSetOf(xs ...int) pathSet {
	out := pathSet{}
	for _, x := range xs {
		out[x] = true
	}
	return out
}

func (s pathSet) orAll(bits int) pathSet {
	out := pathSet{}
	for x := range s {
		out[x|bits] = true
	}
	return out
}

func (s pathSet) union(o pathSet) pathSet {
	out := pathSet{}
	for x := range s {
		out[x] = true
	}
	for x := range o {
		out[x] = true
	}
	return out
}

// write: a state write sets W and D.
func (s pathSet) write() pathSet { return s.orAll(pathW | pathD) }

// addOutput: sets A and clears D.
func (s pathSet) addOutput() pathSet {
	out := pathSet{}
	for x := range s {
		out[(x|pathA)&^pathD] = true
	}
	return out
}

// PathThen runs a callee's exit state y after the caller's x: an addOutput in
// the callee clears the caller's pending write.
func PathThen(x, y int) int {
	d := (x | y) & pathD
	if y&pathA != 0 {
		d = y & pathD
	}
	return ((x | y) &^ pathD) | d
}

func (s pathSet) compose(o pathSet) pathSet {
	out := pathSet{}
	for x := range s {
		for y := range o {
			out[PathThen(x, y)] = true
		}
	}
	return out
}

// PathsDeclareUnbound: in an F-0163 walk (unbound), some path declares a raw or
// data output.
func PathsDeclareUnbound(s map[int]bool) bool {
	for x := range s {
		if x&pathW != 0 {
			return true
		}
	}
	return false
}

// IsSingleSighash: the mode (nil = the default) has a SIGHASH_SINGLE base.
func IsSingleSighash(mode *int) bool {
	return mode != nil && *mode&sighashBaseTypeMask == sighashBaseSingle
}

// PathsDropped is pathsDropped for the --ir walk (package compiler).
func PathsDropped(s map[int]bool) bool { return pathsDropped(s) }

// pathsDropped: some path wrote state and reached no addOutput.
func pathsDropped(s pathSet) bool {
	for x := range s {
		if x&pathW != 0 && x&pathA == 0 {
			return true
		}
	}
	return false
}

// pathsDeadWrite: some path reached an addOutput and wrote state after its last one (D27).
func pathsDeadWrite(s pathSet) bool {
	for x := range s {
		if x&pathA != 0 && x&pathD != 0 {
			return true
		}
	}
	return false
}

// D18 / D27 / F-0163 verdicts of a method, in that order of precedence.
const (
	VerdictDropped       = "dropped"
	VerdictDeadWrite     = "dead-write"
	VerdictUnboundOutput = "unbound-output"
	VerdictAliasedOutput = "aliased-output"
)

// PathVerdict is the D18 / D27 verdict of a set of exit states: VerdictDropped,
// VerdictDeadWrite or "".
func PathVerdict(s map[int]bool) string {
	if pathsDropped(s) {
		return VerdictDropped
	}
	if pathsDeadWrite(s) {
		return VerdictDeadWrite
	}
	return ""
}

// ContinuationVerdict is the D18 + D27 predicate, PER PATH, in a method that
// declares a state output somewhere (so it gets no auto-continuation):
// VerdictDropped when some path writes state and reaches no addOutput, else
// VerdictDeadWrite when some path writes state after its last addOutput, else
// (F-0163) VerdictUnboundOutput when some path declares a raw or data output and
// reaches no addOutput, because such an output names no input and two UTXOs could
// share it. A SIGHASH_SINGLE method is exempt (each input commits to its own
// output index) unless AliasingMethod names a method whose input can claim that
// output too: VerdictAliasedOutput. Else "".
// Mirrors continuationVerdict / SourcePaths in continuation-rules.ts.
func ContinuationVerdict(contract *ContractNode, method MethodNode, eff MethodEffects) string {
	if !eff.HasStateOutput {
		return ""
	}
	if v := PathVerdict(newSourcePaths(contract).exits(method.Body)); v != "" {
		return v
	}
	sp := newSourcePaths(contract)
	sp.unbound = true
	if !pathsDropped(sp.exits(method.Body)) {
		return ""
	}
	if !IsSingleSighash(method.SighashType) {
		return VerdictUnboundOutput
	}
	if AliasingMethod(contract) != "" {
		return VerdictAliasedOutput
	}
	return ""
}

// AliasingMethod (F-0163) is the first public method that declares a raw or data
// output without a SIGHASH_SINGLE base, or "". Its input commits to the whole
// output list, which can include a SINGLE method's output.
func AliasingMethod(contract *ContractNode) string {
	sp := newSourcePaths(contract)
	sp.unbound = true
	for _, m := range contract.Methods {
		if m.Visibility == "public" && !IsSingleSighash(m.SighashType) && PathsDeclareUnbound(sp.exits(m.Body)) {
			return m.Name
		}
	}
	return ""
}

type sourcePaths struct {
	// unbound (F-0163): W marks a raw or data output instead of a state write,
	// so pathsDropped reads "such an output, and no addOutput".
	unbound     bool
	mutable     map[string]bool
	privates    map[string]MethodNode
	helperExits map[string]pathSet
	inProgress  map[string]bool
}

func newSourcePaths(contract *ContractNode) *sourcePaths {
	sp := &sourcePaths{
		mutable:     map[string]bool{},
		privates:    map[string]MethodNode{},
		helperExits: map[string]pathSet{},
		inProgress:  map[string]bool{},
	}
	for _, p := range contract.Properties {
		if !p.Readonly {
			sp.mutable[p.Name] = true
		}
	}
	for _, m := range contract.Methods {
		if m.Visibility == "private" {
			sp.privates[m.Name] = m
		}
	}
	return sp
}

// exits: exit states (fallthrough and return) of a body entered with a fresh path.
func (sp *sourcePaths) exits(body []Statement) pathSet {
	live, returned := sp.stmts(body, pathSetOf(0))
	return live.union(returned)
}

func (sp *sourcePaths) stmts(stmts []Statement, states pathSet) (pathSet, pathSet) {
	live := states
	returned := pathSet{}
	for _, st := range stmts {
		if len(live) == 0 {
			break
		}
		l, r := sp.stmt(st, live)
		returned = returned.union(r)
		live = l
	}
	return live, returned
}

func (sp *sourcePaths) stmt(st Statement, states pathSet) (pathSet, pathSet) {
	none := pathSet{}
	switch s := st.(type) {
	case AssignmentStmt:
		out := sp.expr(s.Target, states)
		out = sp.expr(s.Value, out)
		if sp.writesMutable(s.Target) {
			out = out.write()
		}
		return out, none
	case ExpressionStmt:
		return sp.expr(s.Expr, states), none
	case VariableDeclStmt:
		return sp.expr(s.Init, states), none
	case ReturnStmt:
		if s.Value != nil {
			return none, sp.expr(s.Value, states)
		}
		return none, states
	case IfStmt:
		c := sp.expr(s.Condition, states)
		tl, tr := sp.stmts(s.Then, c)
		el, er := c, none
		if s.Else != nil {
			el, er = sp.stmts(s.Else, c)
		}
		return tl.union(el), tr.union(er)
	case ForStmt:
		il, ir := sp.stmt(s.Init, states)
		c := sp.expr(s.Condition, il)
		bl, br := sp.stmts(s.Body, c)
		ul, ur := pathSet{}, pathSet{}
		if s.Update != nil {
			ul, ur = sp.stmt(s.Update, bl)
		} else {
			ul = bl
		}
		return c.union(ul), ir.union(br).union(ur)
	}
	return states, none
}

func (sp *sourcePaths) writesMutable(target Expression) bool {
	if sp.unbound {
		return false
	}
	t := target
	for {
		ia, ok := t.(IndexAccessExpr)
		if !ok {
			break
		}
		t = ia.Object
	}
	pa, ok := t.(PropertyAccessExpr)
	return ok && sp.mutable[pa.Property]
}

// expr: every call in e runs, in evaluation order.
func (sp *sourcePaths) expr(e Expression, states pathSet) pathSet {
	switch x := e.(type) {
	case IncrementExpr:
		s := sp.expr(x.Operand, states)
		if sp.writesMutable(x.Operand) {
			s = s.write()
		}
		return s
	case DecrementExpr:
		s := sp.expr(x.Operand, states)
		if sp.writesMutable(x.Operand) {
			s = s.write()
		}
		return s
	case CallExpr:
		s := states
		if _, isID := x.Callee.(Identifier); !isID {
			s = sp.expr(x.Callee, s)
		}
		for _, a := range x.Args {
			s = sp.expr(a, s)
		}
		name, member := "", false
		switch c := x.Callee.(type) {
		case PropertyAccessExpr:
			name, member = c.Property, true
		case MemberExpr:
			name, member = c.Property, true
		case Identifier:
			name = c.Name
		}
		if member && name == "addOutput" {
			return s.addOutput()
		}
		if sp.unbound && member && (name == "addRawOutput" || name == "addDataOutput") {
			return s.write()
		}
		if helper, ok := sp.privates[name]; ok && name != "" {
			return s.compose(sp.helper(helper))
		}
		return s
	case BinaryExpr:
		return sp.expr(x.Right, sp.expr(x.Left, states))
	case UnaryExpr:
		return sp.expr(x.Operand, states)
	case TernaryExpr:
		c := sp.expr(x.Condition, states)
		return sp.expr(x.Consequent, c).union(sp.expr(x.Alternate, c))
	case IndexAccessExpr:
		return sp.expr(x.Index, sp.expr(x.Object, states))
	case MemberExpr:
		return sp.expr(x.Object, states)
	case ArrayLiteralExpr:
		s := states
		for _, el := range x.Elements {
			s = sp.expr(el, s)
		}
		return s
	}
	return states
}

func (sp *sourcePaths) helper(m MethodNode) pathSet {
	if cached, ok := sp.helperExits[m.Name]; ok {
		return cached
	}
	// Recursion is refused by the validator; a cycle contributes nothing.
	if sp.inProgress[m.Name] {
		return pathSetOf(0)
	}
	sp.inProgress[m.Name] = true
	ex := sp.exits(m.Body)
	delete(sp.inProgress, m.Name)
	sp.helperExits[m.Name] = ex
	return ex
}

// releaseTrapWarning returns the #199 warning text when it applies.
func releaseTrapWarning(contract *ContractNode, summary SideEffectSummary) (string, bool) {
	if contract.ParentClass != "StatefulSmartContract" {
		return "", false
	}
	publics := 0
	for _, m := range contract.Methods {
		if m.Visibility != "public" {
			continue
		}
		publics++
		eff, ok := summary[m.Name]
		if !ok || ContinuationShapeFor(eff).IsTerminal || eff.HasStateOutput {
			return "", false
		}
	}
	if publics == 0 {
		return "", false
	}
	return ReleaseTrapMessage(contract.Name), true
}
