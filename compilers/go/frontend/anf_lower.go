package frontend

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/icellan/runar/compilers/go/ir"
)

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// LowerToANF lowers a type-checked Rúnar AST to the ANF IR.
// This matches the TypeScript reference compiler's 04-anf-lower.ts exactly.
func LowerToANF(contract *ContractNode) *ir.ANFProgram {
	// D12 FE-F1: operator lowering reads the operand family TypeCheck records
	// on the AST. The compiler always type-checks first; a caller handing
	// this public entry point a contract that never went through the type
	// checker gets it run here (its diagnostics are the caller's business),
	// so the types still come from the checker and never from a guess. A
	// node the checker could not type keeps no family and is refused below.
	if hasUntypedOperator(contract) {
		TypeCheck(contract)
	}
	// D25: the same for the twin-input binding. A caller that assembles its
	// own pipeline and skips InjectContinuationBinding would otherwise lower a
	// mixed contract with no _spentOutpointHash, leaving its continuations
	// unbound. Idempotent: a contract that already carries the field is
	// returned unchanged, so the compiler's own path is unaffected.
	contract = InjectContinuationBinding(contract)
	properties := lowerProperties(contract)
	methods := lowerMethods(contract)

	// Post-pass: lift update_prop from if-else branches into flat conditionals.
	// This prevents phantom stack entries in stack lowering for patterns like
	// position dispatch (different properties updated in different branches).
	// Mirrors the TS reference compiler's liftBranchUpdateProps (04-anf-lower.ts line 50).
	for i := range methods {
		methods[i].Body = liftBranchUpdateProps(methods[i].Body, liftMutableProps(contract), !methods[i].IsPublic)
		if methods[i].IsPublic {
			dropTerminalIfResults(methods[i].Body)
		}
	}

	return &ir.ANFProgram{
		ContractName: contract.Name,
		Properties:   properties,
		Methods:      methods,
		ParentClass:  contract.ParentClass,
	}
}

// requireOperandType is the operand family TypeCheck recorded on an operator
// node (D12 FE-F1). There is deliberately no fallback. The previous heuristic
// (isByteTypedExpr) defaulted to numeric whenever it could not see a byte
// type — a ternary, a helper result, `this.arr[i]`, a bitwise result, or a
// local built from one — and compiled byte-string `+` to OP_ADD and `===` to
// OP_NUMEQUAL. A node without the family was never type-checked, so it is
// refused.
func requireOperandType(op string, slot *string) string {
	t := operandTypeOf(slot)
	if t == "" {
		panic(fmt.Sprintf("ANF lowering: operator '%s' carries no operand type from the type checker; "+
			"run TypeCheck() on the contract before LowerToANF() (refusing to guess byte string vs number)", op))
	}
	return t
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

// constructorAssignedProperties returns the properties the constructor assigns
// a constructor PARAMETER to.
//
// These get their value from the deploy-time argument, so any initializer on
// them is a default the argument overrides — carrying it into InitialValue
// would bake the default into the artifact and silently discard the argument
// (NEW-001). The property must instead stay in the constructor slot list
// (InitialValue == nil) so the SDK writes the argument.
//
// Deliberately narrow in three ways.
//
//  1. Only a BARE parameter reference counts. `this.a = 5n` assigns a literal,
//     not an argument, and keeps its initializer.
//  2. The property<->parameter mapping must be ONE-TO-ONE. The artifact model
//     is positional, so a parameter feeding two properties has no
//     representation — that shape is already undeployable today when written
//     without initializers, and belongs to NEW-002.
//  3. A property assigned more than once in the constructor is skipped, for
//     the same reason.
func constructorAssignedProperties(contract *ContractNode) map[string]bool {
	params := map[string]bool{}
	for _, p := range contract.Constructor.Params {
		params[p.Name] = true
	}
	propToParams := map[string]map[string]bool{}
	paramToProps := map[string]map[string]bool{}

	for _, stmt := range contract.Constructor.Body {
		assign, ok := stmt.(AssignmentStmt)
		if !ok {
			continue
		}
		target, ok := assign.Target.(PropertyAccessExpr)
		if !ok {
			continue
		}
		ident, identOK := assign.Value.(Identifier)
		if !identOK || !params[ident.Name] {
			propToParams[target.Property] = map[string]bool{}
			continue
		}
		if propToParams[target.Property] == nil {
			propToParams[target.Property] = map[string]bool{}
		}
		propToParams[target.Property][ident.Name] = true
		if paramToProps[ident.Name] == nil {
			paramToProps[ident.Name] = map[string]bool{}
		}
		paramToProps[ident.Name][target.Property] = true
	}

	out := map[string]bool{}
	for prop, ps := range propToParams {
		if len(ps) != 1 {
			continue
		}
		for param := range ps {
			if len(paramToProps[param]) == 1 {
				out[prop] = true
			}
		}
	}
	return out
}

func lowerProperties(contract *ContractNode) []ir.ANFProperty {
	ctorAssigned := constructorAssignedProperties(contract)
	props := make([]ir.ANFProperty, len(contract.Properties))
	for i, prop := range contract.Properties {
		props[i] = ir.ANFProperty{
			Name:     prop.Name,
			Type:     typeNodeToString(prop.Type),
			Readonly: prop.Readonly,
		}
		if prop.Initializer != nil && !ctorAssigned[prop.Name] {
			props[i].InitialValue = extractLiteralValue(prop.Initializer)
			checkStateBigintMagnitude(&props[i])
		}
		if len(prop.SyntheticArrayChain) > 0 {
			chain := make([]ir.ANFSyntheticArrayLevel, len(prop.SyntheticArrayChain))
			for k, lvl := range prop.SyntheticArrayChain {
				chain[k] = ir.ANFSyntheticArrayLevel{
					Base:   lvl.Base,
					Index:  lvl.Index,
					Length: lvl.Length,
				}
			}
			props[i].SyntheticArrayChain = chain
		}
	}
	return props
}

// stateBigintMagnitudeLimit is the magnitude a bigint state field gets:
// num2bin-le8 is a fixed 8-byte little-endian SIGN-MAGNITUDE word, so bytes
// 0..6 plus the low 7 bits of byte 7 carry the magnitude and 0x80 of byte 7
// carries the sign.
var stateBigintMagnitudeLimit = new(big.Int).Lsh(big.NewInt(1), 63)

// checkStateBigintMagnitude rejects a MUTABLE bigint property initialised
// beyond the 8-byte state word.
//
// The state section writes every bigint field with OP_NUM2BIN 8, which cannot
// represent a magnitude of 2^63 or more. Nothing used to check: the compiler
// stamped `encoding: "num2bin-le8"` on the field and carried the initializer
// verbatim, the SDK wrote the low 8 bytes of it into the deployed state
// section, and the covenant then rebuilt the continuation with its own
// OP_NUM2BIN 8 — which produces different bytes — so hash256(outputs) never
// matched and the UTXO was permanently unspendable. It deployed cleanly, with
// no diagnostic at compile time or deploy time.
//
// This catches the statically-known half. Values that only exist at call time
// are stopped by the SDK serializer (packages/runar-go/sdk_state.go).
//
// READONLY properties are deliberately exempt: they are baked into the locking
// script as script-number pushes, never into the state section, and BSV script
// numbers are arbitrary-precision after Genesis.
func checkStateBigintMagnitude(prop *ir.ANFProperty) {
	if prop.Readonly {
		return
	}
	if prop.Type != "bigint" && prop.Type != "int" {
		return
	}
	v, ok := prop.InitialValue.(*big.Int)
	if !ok {
		return
	}
	if v.CmpAbs(stateBigintMagnitudeLimit) < 0 {
		return
	}
	panic(fmt.Sprintf(
		"Cannot compile state property '%s' initialised to %s: it does not fit "+
			"the fixed 8-byte sign-magnitude state word (magnitude must be < 2^63). "+
			"Reduce the value, or make the property readonly if it is a constant "+
			"rather than state.",
		prop.Name, v.String(),
	))
}

func extractLiteralValue(expr Expression) interface{} {
	switch e := expr.(type) {
	case BigIntLiteral:
		return e.Value
	case BoolLiteral:
		return e.Value
	case ByteStringLiteral:
		return e.Value
	case UnaryExpr:
		if e.Op == "-" {
			if lit, ok := e.Operand.(BigIntLiteral); ok {
				return new(big.Int).Neg(lit.Value)
			}
		}
	case CallExpr:
		// `toByteString('<hex>')` IS the ByteStringLiteral production (see
		// spec/grammar.md section 11 and the peer check in validator.go).
		// UNWRAP it so InitialValue holds the bare value, byte-identical to
		// what the bare `'<hex>'` spelling produces. Without this the
		// validator would accept the property and this function would return
		// nil for it -- silently DROPPING the default rather than storing a
		// call node. Literal argument only.
		if isToByteStringLiteral(e) {
			return e.Args[0].(ByteStringLiteral).Value
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

func lowerMethods(contract *ContractNode) []ir.ANFMethod {
	var result []ir.ANFMethod

	// Single source of truth for "does this method (transitively) mutate
	// state, emit outputs, or use the preimage?" Shared across the lowering
	// pass so every public method's auto-injection sees private-helper
	// effects, not just direct ones.
	sideEffects := ComputeSideEffectSummary(contract)

	// Lower constructor (the TS reference includes the constructor in output)
	ctorCtx := newLowerCtxWithEffects(contract, sideEffects)
	ctorCtx.liftUntrustedInputs = true
	ctorCtx.setMethodParamTypes(contract.Constructor.Params)
	ctorCtx.arrayPlan = planArrayLocals(contract.Constructor.Body, nil)
	ctorCtx.lowerStatements(contract.Constructor.Body)
	result = append(result, ir.ANFMethod{
		Name:     "constructor",
		Params:   lowerParams(contract.Constructor.Params),
		Body:     ctorCtx.bindings,
		IsPublic: false,
	})

	// Issue #109: readonly fields carrying a `/** @embedAlways */` directive
	// must survive DCE into the locking script. A readonly field no method
	// references lowers to no load_prop, so no constructor slot is emitted and
	// the field's deploy-time bytes vanish. We inject a load_prop + a `@ref:`
	// alias (the exact shape the `const _bind = this.field;` idiom produces)
	// into the FIRST public method's body — the alias keeps the load_prop alive
	// through dead-binding DCE, and stack lowering threads the pushed value
	// through and cleans it up at method end. One slot in the deployed script
	// suffices; every spending branch shares it.
	var embedFields []PropertyNode
	for _, p := range contract.Properties {
		if p.Readonly && p.EmbedAlways {
			embedFields = append(embedFields, p)
		}
	}
	embedInjected := false

	// Lower each method (including private methods as separate entries)
	for _, method := range contract.Methods {
		methodCtx := newLowerCtxWithEffects(contract, sideEffects)
		methodCtx.liftUntrustedInputs = method.Visibility != "public"
		methodCtx.setMethodParamTypes(method.Params)

		// Issue #123: a non-default @sighash mode drives the OP_PUSH_TX binding
		// flag for any checkPreimage (auto-injected below, or a manual call) in
		// this method, and rides on the ANF method as a carrier the artifact
		// assembler copies to ABIMethod.SigHashType (omitted for the default).
		var methodSigHash *int
		if method.SighashType != nil && *method.SighashType != SighashDefault {
			methodCtx.sighashFlag = method.SighashType
			methodSigHash = method.SighashType
		}
		// Ports #170: `@bindingVariant all` selects the compact binding for
		// every checkPreimage in this method (auto-injected or manual).
		if method.BindingVariant == "all" {
			methodCtx.bindingVariant = "all"
		}

		// Register the declared param NAMES so a bare identifier resolves to
		// load_param before falling through to load_prop (issue #130). Without
		// this, a param whose name collides with a mutable state property
		// lowered to the stale deserialized property value instead of the
		// witness param. Explicit `this.x` is unaffected: it lowers via
		// lowerMemberExpr / the property_access isProperty branch, which always
		// emit load_prop regardless of param registration.
		for _, p := range method.Params {
			methodCtx.addParam(p.Name)
			// N-016: a private helper's parameter is not part of any ABI, so one
			// that shadows a property is bound under the collision-proof local
			// name. (A PUBLIC parameter keeps its ABI name.) N-360: a public one
			// the body REASSIGNS is renamed too — its rebinding is merged out of
			// an if by name, where a property result of the same name would
			// capture it. The ABI keeps the source name either way.
			if methodCtx.isProperty(p.Name) &&
				(method.Visibility == "private" || statementsReassign(method.Body, p.Name)) {
				methodCtx.renamePrivateParamTo(p.Name, methodCtx.localName(p.Name))
			}
		}

		if contract.ParentClass == "StatefulSmartContract" && method.Visibility == "public" {
			// Continuation requirements come from the side-effect summary,
			// which walks the private-method call graph. A public method
			// that calls a private helper which mutates state or emits an
			// output must therefore inject the same continuation params
			// as if the public body did so directly.
			eff := sideEffects[method.Name]
			// N-038: under a SINGLE base the change output is not committed,
			// so the method takes no _changePKH / _changeAmount and the
			// continuation hash carries no change segment.
			sighashMode := SighashDefault
			if method.SighashType != nil {
				sighashMode = *method.SighashType
			}
			shape := ContinuationShapeForSighash(eff, sighashMode)
			needsChangeOutput := shape.NeedsChange
			includesChange := shape.IncludesChange
			needsNewAmount := shape.NeedsNewAmount

			// Register implicit parameters
			if includesChange {
				methodCtx.addParam("_changePKH", "Ripemd160")
				methodCtx.addParam("_changeAmount", "bigint")
			}
			if needsNewAmount {
				methodCtx.addParam("_newAmount", "bigint")
			}
			methodCtx.addParam("txPreimage", "SigHashPreimage")

			// Issue #123: the declared per-method sighash mode (default
			// ALL|FORKID). Drives BOTH the OP_PUSH_TX binding flag (so the
			// derived sig re-computes the tx sighash under this mode) AND the
			// runtime preimage-type assert. (sighashMode resolved above.)
			isDefaultSighash := sighashMode == SighashDefault

			// Inject checkPreimage(txPreimage) at the start.
			preimageRef := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
			checkPre := ir.ANFValue{Kind: "check_preimage", Preimage: preimageRef}
			// Omit for the default so the ANF (and pinned binding blob) is unchanged.
			if !isDefaultSighash {
				checkPre.SighashFlag = sighashMode
			}
			checkPre.BindingVariant = methodCtx.bindingVariant
			checkResult := methodCtx.emit(checkPre)
			methodCtx.emit(makeAssert(checkResult))

			// GAP-302 / #123: pin the sighash type to the declared mode. Without
			// this check the spend could use a DIFFERENT sighash flag than
			// declared that zeroes out preimage fields the contract (or its
			// continuation) relies on (hashOutputs / hashPrevouts / hashSequence).
			// The value defaults to 0x41 (SIGHASH_ALL|FORKID) so existing
			// contracts emit byte-identical ANF.
			sigHashPreimageRef := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
			sigHashTypeRef := methodCtx.emit(makeCall("extractSigHashType", []string{sigHashPreimageRef}))
			expectedSigHashRef := methodCtx.emit(makeLoadConstInt(big.NewInt(int64(sighashMode))))
			sigHashOkRef := methodCtx.emit(ir.ANFValue{Kind: "bin_op", Op: "===", Left: sigHashTypeRef, Right: expectedSigHashRef})
			methodCtx.emit(makeAssert(sigHashOkRef))

			// Deserialize mutable state from the preimage's scriptCode.
			// On subsequent spends, the state is embedded in the script (after OP_RETURN),
			// so we extract it from the scriptCode field rather than using hardcoded initial values.
			hasStateProp := false
			for _, p := range contract.Properties {
				if !p.Readonly {
					hasStateProp = true
					break
				}
			}
			if hasStateProp {
				preimageRef3 := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
				methodCtx.emit(ir.ANFValue{Kind: "deserialize_state", Preimage: preimageRef3})
			}

			// Issue #109: preserve @embedAlways fields at the first user-statement
			// position (after the checkPreimage/deserialize preamble), mirroring
			// where a `const _bind = this.field;` idiom would sit.
			if !embedInjected && len(embedFields) > 0 {
				emitEmbedAlwaysPreservation(methodCtx, embedFields)
				embedInjected = true
			}

			// Lower the developer's method body
			methodCtx.arrayPlan = planArrayLocals(method.Body, nil)
			methodCtx.lowerStatements(method.Body)

			// Determine state continuation type.
			//
			// === Continuation-hash construction ===
			//
			// The auto-injected continuation assertion verifies that the spending
			// transaction's hashOutputs field matches a compiler-constructed hash
			// over the outputs this method declares. Outputs are concatenated in
			// the following order before hashing with hash256:
			//
			//   1. state outputs   (from this.addOutput / this.addRawOutput)
			//   2. data outputs    (from this.addDataOutput)
			//   3. change output   (P2PKH to _changePKH, value = _changeAmount)
			//
			// For the "single-output" fast path (no addOutput used, but state is
			// mutated OR data outputs were declared), the state output is
			// computed on the fly from (preimage, stateScript, _newAmount)
			// instead of coming from addOutputRefs. Data outputs may still be
			// declared in this mode and are inserted BETWEEN the single state
			// output and the change output.
			addOutputRefs := methodCtx.getAddOutputRefs()
			addDataOutputRefs := methodCtx.getAddDataOutputRefs()
			// Gate the continuation assertion on the same shape used for
			// param injection. Both must agree or the deployed locking
			// script will not match the auto-injected parameter list.
			if needsChangeOutput {
				// F-024 (R14): the default single-output continuation carries
				// the spender-chosen `_newAmount` into the new state UTXO.
				// Without this check a spender sets `_newAmount = 1` and pays
				// the rest of the input value to their own change output — the
				// committed outputs then match the covenant's hash exactly.
				// Value may grow (a deposit) but never shrink below the input
				// amount. addOutput/addRawOutput methods size their outputs
				// explicitly and terminal methods have no continuation.
				// Mirrors 04-anf-lower.ts binding for binding.
				if len(addOutputRefs) == 0 {
					amountPreimageRef := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
					inputAmountRef := methodCtx.emit(makeCall("extractAmount", []string{amountPreimageRef}))
					newAmountCheckRef := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "_newAmount"})
					amountOkRef := methodCtx.emit(ir.ANFValue{Kind: "bin_op", Op: ">=", Left: newAmountCheckRef, Right: inputAmountRef})
					methodCtx.emit(makeAssert(amountOkRef))
				}

				// Build the P2PKH change output for hashOutputs verification.
				//
				// Issue #116: the SDK's BuildCallTransaction OMITS the change
				// output when `change <= 0` (an exact-cover call) and passes
				// `_changeAmount = 0`. Gate the change segment on `_changeAmount
				// != 0` at runtime so the hashed output set matches the SDK at
				// the exact-zero boundary — the segment is the P2PKH change
				// output when non-zero, and empty bytes (cat with empty is a
				// no-op) when zero, reproducing the omission. For any change > 0
				// the hashed bytes are unchanged; only the emitted script gains
				// the guard.
				//
				// N-038: under a SIGHASH_SINGLE base (includesChange false) the
				// change output is not committed — hashOutputs =
				// hash256(output[inputIndex]) — so no change segment is built and
				// the hash covers the method's own output(s) only.
				changeOutputRef := ""
				if includesChange {
					changePKHRef := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "_changePKH"})
					changeAmountRef := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "_changeAmount"})
					zeroRef := methodCtx.emit(makeLoadConstInt(big.NewInt(0)))
					changeNonZeroRef := methodCtx.emit(ir.ANFValue{Kind: "bin_op", Op: "!==", Left: changeAmountRef, Right: zeroRef})
					changeThenCtx := methodCtx.subContext()
					changeThenCtx.emit(makeCall("buildChangeOutput", []string{changePKHRef, changeAmountRef}))
					methodCtx.syncCounter(changeThenCtx)
					changeElseCtx := methodCtx.subContext()
					changeElseCtx.emit(makeLoadConstString(""))
					methodCtx.syncCounter(changeElseCtx)
					changeOutputRef = methodCtx.emit(ir.ANFValue{
						Kind: "if",
						Cond: changeNonZeroRef,
						Then: changeThenCtx.bindings,
						Else: changeElseCtx.bindings,
					})
				}
				catChange := func(acc string) string {
					if changeOutputRef == "" {
						return acc
					}
					return methodCtx.emit(makeCall("cat", []string{acc, changeOutputRef}))
				}

				if len(addOutputRefs) > 0 {
					// Multi-output continuation: concat all state outputs, then
					// all data outputs, then change output, then hash.
					accumulated := addOutputRefs[0]
					for i := 1; i < len(addOutputRefs); i++ {
						accumulated = methodCtx.emit(makeCall("cat", []string{accumulated, addOutputRefs[i]}))
					}
					for _, dataRef := range addDataOutputRefs {
						accumulated = methodCtx.emit(makeCall("cat", []string{accumulated, dataRef}))
					}
					accumulated = catChange(accumulated)
					hashRef := methodCtx.emit(makeCall("hash256", []string{accumulated}))
					preimageRef2 := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
					outputHashRef := methodCtx.emit(makeCall("extractOutputHash", []string{preimageRef2}))
					eqRef := methodCtx.emit(ir.ANFValue{Kind: "bin_op", Op: "===", Left: hashRef, Right: outputHashRef, ResultType: "bytes"})
					methodCtx.emit(makeAutoInjectedStateCheckAssert(eqRef))
				} else {
					// Single-output continuation: build raw output bytes, then
					// splice in any declared data outputs, then concat with
					// change, then hash.
					// D25: a bound contract first records the spent outpoint
					// in its hidden last state field, so this continuation
					// differs from every other input's and no two inputs can
					// share one output list.
					if methodCtx.bindsOutpoint() {
						bindingRef := emitOutpointBinding(methodCtx)
						methodCtx.emit(makeUpdateProp(TwinBindingField, bindingRef))
					}
					stateScriptRef := methodCtx.emit(ir.ANFValue{Kind: "get_state_script"})
					preimageRef2 := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
					newAmountRef := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "_newAmount"})
					contractOutputRef := methodCtx.emit(makeCall("computeStateOutput", []string{preimageRef2, stateScriptRef, newAmountRef}))
					accumulated := contractOutputRef
					for _, dataRef := range addDataOutputRefs {
						accumulated = methodCtx.emit(makeCall("cat", []string{accumulated, dataRef}))
					}
					allOutputs := catChange(accumulated)
					hashRef := methodCtx.emit(makeCall("hash256", []string{allOutputs}))
					preimageRef4 := methodCtx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
					outputHashRef := methodCtx.emit(makeCall("extractOutputHash", []string{preimageRef4}))
					eqRef := methodCtx.emit(ir.ANFValue{Kind: "bin_op", Op: "===", Left: hashRef, Right: outputHashRef, ResultType: "bytes"})
					methodCtx.emit(makeAutoInjectedStateCheckAssert(eqRef))
				}
			}

			// Build augmented params list for ABI
			augmentedParams := lowerParams(method.Params)
			for i := range augmentedParams {
				augmentedParams[i].Name = methodCtx.paramSlot(augmentedParams[i].Name)
			}
			if includesChange {
				augmentedParams = append(augmentedParams,
					ir.ANFParam{Name: "_changePKH", Type: "Ripemd160"},
					ir.ANFParam{Name: "_changeAmount", Type: "bigint"},
				)
			}
			if needsNewAmount {
				augmentedParams = append(augmentedParams, ir.ANFParam{Name: "_newAmount", Type: "bigint"})
			}
			augmentedParams = append(augmentedParams, ir.ANFParam{
				Name: "txPreimage",
				Type: "SigHashPreimage",
			})

			// Intent-covenant intrinsic auto-injected witness params:
			// extractPrevOutputScript adds `_prevOutScript_<inputIndex>`
			// (one per distinct literal index referenced in the method);
			// requireOutputP2PKH adds a single `_serialisedOutputs`. Order
			// follows insertion order via methodScope.autoInjectedParams.
			// Appended AFTER txPreimage so unlocking scripts push them
			// adjacent to the preimage (matches existing _changePKH /
			// _changeAmount / _newAmount convention of trailing the user
			// args before the preimage anchor).
			augmentedParams = append(augmentedParams, methodCtx.methodScope.autoInjectedParams...)

			result = append(result, ir.ANFMethod{
				Name:        method.Name,
				Params:      augmentedParams,
				Body:        methodCtx.bindings,
				IsPublic:    true,
				SigHashType: methodSigHash,
			})
		} else {
			// Issue #109: stateless public methods (and stateless contracts'
			// spending entry points) are lowered here — inject @embedAlways
			// preservation into the first PUBLIC one before its body.
			if !embedInjected && len(embedFields) > 0 && method.Visibility == "public" {
				emitEmbedAlwaysPreservation(methodCtx, embedFields)
				embedInjected = true
			}
			methodCtx.arrayPlan = planArrayLocals(method.Body, nil)
			methodCtx.lowerStatements(method.Body)
			augmented := lowerParams(method.Params)
			for i := range augmented {
				augmented[i].Name = methodCtx.paramSlot(augmented[i].Name)
			}
			// Private methods can also call the intent intrinsics; capture
			// their auto-injected witness params so a public method that
			// inlines this private picks them up via the shared methodScope.
			// (Private methods are inlined into public bodies via
			// inlinePrivateMethodCall — that path reuses the public's
			// methodScope, so the auto-injection registers at the public
			// method's ABI augmentation step above. The private's own ABI
			// is still informative for non-inlined callees.)
			augmented = append(augmented, methodCtx.methodScope.autoInjectedParams...)
			result = append(result, ir.ANFMethod{
				Name:        method.Name,
				Params:      augmented,
				Body:        methodCtx.bindings,
				IsPublic:    method.Visibility == "public",
				SigHashType: methodSigHash,
			})
		}
	}

	return result
}

// emitEmbedAlwaysPreservation emits the DCE-surviving preservation load_prop
// for each `@embedAlways` readonly field into the given (public) method
// context (issue #109). The injected load_prop carries Preserve = true, so
// HasSideEffect (dce.go) keeps it even though nothing references it; stack
// lowering then emits the field's constructor-slot placeholder and NIPs the
// unused value off the stack at method end. The field's bytes therefore remain
// in the deployed locking script for downstream recovery.
//
// This used to emit an alias pair instead — the load_prop plus a
// load_const("@ref:<t>") whose only job was to make the load_prop look
// referenced. That survives ONE DCE sweep but not the fixed-point loop in
// EliminateDeadBindings: sweep 1 drops the now-unreferenced alias, sweep 2 then
// drops the load_prop it was protecting, and both halves vanish. Marking the
// node itself does not depend on a referencing binding surviving. Mirrors the
// Zig reference (compilers/zig/src/passes/anf_lower.zig).
func emitEmbedAlwaysPreservation(ctx *lowerCtx, fields []PropertyNode) {
	for _, field := range fields {
		ctx.emit(ir.ANFValue{Kind: "load_prop", Name: field.Name, Preserve: true})
	}
}

func lowerParams(params []ParamNode) []ir.ANFParam {
	result := make([]ir.ANFParam, len(params))
	for i, p := range params {
		result[i] = ir.ANFParam{
			Name: p.Name,
			Type: typeNodeToString(p.Type),
		}
	}
	return result
}

// ---------------------------------------------------------------------------
// Lowering context: manages temp variable generation
//
// Mirrors the TypeScript LoweringContext class exactly:
// - No parameter pre-loading (params are loaded lazily on first reference)
// - addParam is never called (matching TS where addParam exists but is unused)
// - Local variables are tracked via localNames set
// - Properties are checked against the contract
// ---------------------------------------------------------------------------

type lowerCtx struct {
	// F-0169: this context lowers a method that is not public (a private
	// helper that stays a method_call, or the constructor). Its parameters and
	// the properties it reads hold whatever its caller passed or stored, so
	// the lift trusts none of them (see liftSeedWritten).
	liftUntrustedInputs bool
	bindings          []ir.ANFBinding
	counter           int
	contract          *ContractNode
	localNames        map[string]bool    // tracks variable names registered via addLocal
	paramNames        map[string]bool    // tracks parameter names registered via addParam
	methodParamTypes  map[string]string  // tracks the CURRENT method's parameter types (issue #34); copied into sub-contexts
	addOutputRefs     []string           // tracks addOutput / addRawOutput binding refs (state outputs)
	addDataOutputRefs []string           // tracks addDataOutput binding refs — data outputs are included in the continuation hash AFTER state outputs and BEFORE the change output
	localAliases      map[string]string  // maps local variable names to their current ANF binding name (updated after if-statements that reassign locals in both branches)
	// N-016: private-helper params renamed because they shadow a property,
	// and loop variables in scope whose name is a property's. Nil until used.
	renamedPrivateParams map[string]string
	shadowingLoopVars    map[string]bool
	// N-046 / N-047: source name -> binding name of a declaration that reused
	// a name already bound in an enclosing scope (an outer local, a parameter,
	// a loop variable, or, inside an inlined helper, a caller local). Copied by
	// value into sub-contexts, so the rename ends with the declaring block.
	scopeRenames map[string]string
	// N-046: source names of the loop variables in scope.
	loopVars map[string]bool
	// How the array locals of the body being lowered are bound, the array
	// locals bound element by element (binding name -> element count), and the
	// other array locals in scope, which have no stack slot. See
	// array_locals.go.
	arrayPlan      arrayLocalPlan
	scalarArrays   map[string]int
	slotlessArrays map[string]bool
	currentSourceLoc  *ir.SourceLocation // Debug: source location to attach to emitted ANF bindings
	// Param substitution stack used when inlining a private method's body
	// directly into this context. Each entry on top is the active alias
	// for that param. When the inlined body references that param, the
	// lowered identifier resolves to the aliased ref instead of emitting
	// load_param. Stacked so nested inlines compose correctly.
	paramAliasStack map[string][]string
	// Side-effect summary shared with auto-injection decisions. Used at
	// lowering time to decide whether a private call should be inlined
	// (so that helper's add_output / add_data_output ANF nodes register
	// on the caller's continuation hash) or remain a method_call for
	// stack lowering to inline later.
	sideEffects SideEffectSummary
	// methodScope is per-method state shared with all sub-contexts. Tracks
	// auto-injected witness parameters needed by intent-covenant intrinsics
	// (extractPrevOutputScript, requireOutputP2PKH) regardless of whether
	// the intrinsic is called from the method's top-level body or from
	// inside a nested block (if/else, ternary). See methodScopeT.
	methodScope *methodScopeT
	// sighashFlag is the declared non-default `@sighash` flag for the method
	// being lowered (issue #123), so a MANUAL checkPreimage(pre) call binds
	// under the same mode as the method's declared sighash. nil = default
	// ALL|FORKID, keeping the pinned binding blob unchanged. Propagated into
	// sub-contexts so a manual call inside an if/for body picks it up.
	sighashFlag *int
	// bindingVariant is the method's non-default `@bindingVariant` ("all"),
	// or "" for the default lowS (ports #170). Propagated into sub-contexts
	// like sighashFlag.
	bindingVariant string
	// nested is true in every context produced by subContext() — inside an if
	// arm, a loop body, or an inlined helper's block — and false only in the
	// context a method's own body is lowered into. liftBranchUpdateProps walks
	// method.Body and does NOT recurse, so an `if` its recogniser accepts is
	// only actually REWRITTEN at method top level; lowerIfStatement needs the
	// same distinction before it defers to that pass.
	nested bool

	// didEmitHashOutputsCheck — R-072. requireOutputP2PKH emits its
	// hash256(_serialisedOutputs) === extractOutputHash(txPreimage) commitment
	// at most once per CONTROL-FLOW PATH, so this lives on the context and
	// deliberately NOT on methodScope (which is shared by pointer).
	//
	// subContext copies the parent's value in, because a commitment on a
	// dominating path really has been established by the time the nested block
	// runs; the copy means writes inside the block stay there, so an `if`'s two
	// arms cannot latch the flag for each other. Exactly one arm executes on
	// chain, and the arm-local per-output assertion only compares a substring of
	// the spender-supplied _serialisedOutputs witness: an arm without its own
	// commitment constrains nothing about the transaction's real outputs, and
	// the bond it claims to enforce can be satisfied with invented bytes.
	didEmitHashOutputsCheck bool

	// enclosingLoopCount — N-202. The product of the counts of every for-loop
	// enclosing the block this context lowers (1 at method top level). Copied
	// unchanged into if / ternary arms; a loop body gets enclosing * count.
	// The per-loop ir.MaxLoopCount check bounds one loop; this bounds the
	// unrolled work along a nesting path, the rule the --ir loader applies
	// (F-283).
	enclosingLoopCount int
}

// methodScopeT holds per-method bookkeeping shared by parent and
// sub-contexts. The ABI augmentation pass (after method body lowering)
// reads autoInjectedParams to append witness params to the final method
// param list.
type methodScopeT struct {
	autoInjectedParams []ir.ANFParam   // append-only, insertion order
	autoInjectedSet    map[string]bool // dedup
	// N-046 / N-047: the last `<name>@<n>` suffix handed out in this method,
	// shared by every sub-context and inlined helper body.
	shadowSeq int
	// F-0167: the binding names declared by each inlined helper body being
	// lowered (innermost last), and every binding name an inlined body that
	// has already been left declared in this method. A helper that ends on a
	// named local hands the caller that local's NAME as the call's value, and
	// the helper's scope is gone by the time a second inline in the same
	// expression declares the same name, so `this.h(a) + this.h(b)` read the
	// second binding twice. A declaration in an inlined body is therefore
	// renamed when a FINISHED inlined body already bound its name. A body's
	// names join the set only when the body is left, so sibling scopes inside
	// one body keep their names, and a helper inlined once keeps its IR.
	inlinedBodies       []map[string]bool
	inlinedBindingNames map[string]bool
}

// nextShadowName (N-046) returns a method-unique `<name>@<n>` binding name.
func (ms *methodScopeT) nextShadowName(name string) string {
	ms.shadowSeq++
	return name + "@" + strconv.Itoa(ms.shadowSeq)
}

func newMethodScope() *methodScopeT {
	return &methodScopeT{autoInjectedSet: make(map[string]bool)}
}

// recordAutoInjectedParam adds a witness param to the method's ABI
// augmentation list (idempotent — second call with same name is a no-op).
func (ms *methodScopeT) recordAutoInjectedParam(name, typ string) {
	if ms.autoInjectedSet[name] {
		return
	}
	ms.autoInjectedSet[name] = true
	ms.autoInjectedParams = append(ms.autoInjectedParams, ir.ANFParam{Name: name, Type: typ})
}

// bindsOutpoint (D25): the contract carries the hidden spent-outpoint
// field.
func (ctx *lowerCtx) bindsOutpoint() bool {
	if ctx.contract == nil {
		return false
	}
	for _, p := range ctx.contract.Properties {
		if p.Name == TwinBindingField {
			return true
		}
	}
	return false
}

// emitOutpointBinding (D25): `sha256(extractOutpoint(txPreimage))`, the value a
// bound contract stores in its hidden last state field in every continuation
// it makes. Mirrors emitOutpointBinding in stateful-scaffold.ts.
func emitOutpointBinding(ctx *lowerCtx) string {
	preimageRef := ctx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
	outpointRef := ctx.emit(makeCall("extractOutpoint", []string{preimageRef}))
	return ctx.emit(makeCall("sha256", []string{outpointRef}))
}

func newLowerCtxWithEffects(contract *ContractNode, summary SideEffectSummary) *lowerCtx {
	return &lowerCtx{
		contract:         contract,
		localNames:       make(map[string]bool),
		paramNames:       make(map[string]bool),
		methodParamTypes: make(map[string]string),
		localAliases:     make(map[string]string),
		paramAliasStack:  make(map[string][]string),
		sideEffects:      summary,
		methodScope:      newMethodScope(),
		// N-202: no loop encloses a method's top level.
		enclosingLoopCount: 1,
	}
}

// pushParamAlias records that subsequent identifier lookups for `name`
// should resolve to `aliasRef` until the matching pop. Stacked so
// nested inlines compose: pop returns the previous frame.
func (ctx *lowerCtx) pushParamAlias(name, aliasRef string) {
	ctx.paramAliasStack[name] = append(ctx.paramAliasStack[name], aliasRef)
}

func (ctx *lowerCtx) popParamAlias(name string) {
	stack := ctx.paramAliasStack[name]
	if len(stack) == 0 {
		return
	}
	stack = stack[:len(stack)-1]
	if len(stack) == 0 {
		delete(ctx.paramAliasStack, name)
	} else {
		ctx.paramAliasStack[name] = stack
	}
}

func (ctx *lowerCtx) getParamAlias(name string) (string, bool) {
	stack := ctx.paramAliasStack[name]
	if len(stack) == 0 {
		return "", false
	}
	return stack[len(stack)-1], true
}

// shouldInlinePrivate reports whether a call to `name` should be ANF-inlined
// rather than emitted as a method_call. True iff `name` is a private method
// that (transitively) emits state outputs (addOutput / addRawOutput) or data
// outputs (addDataOutput). Those refs MUST appear in the caller's binding
// stream so they participate in the continuation hash; without ANF-level
// inlining they would live in a sibling ANF method and the public method's
// continuation hash would miss them.
//
// Mutation-only private helpers (no output intrinsics) are intentionally
// NOT inlined — state mutation flows through state continuity (the
// continuation hash reads state via get_state_script after all mutations
// apply), not through output refs. Keeping the existing method_call +
// stack-lowering inlining path for those preserves byte-equality with the
// pre-fix corpus.
func (ctx *lowerCtx) shouldInlinePrivate(name string) bool {
	if ctx.sideEffects == nil {
		return false
	}
	if !ctx.isPrivateMethod(name) {
		return false
	}
	eff, ok := ctx.sideEffects[name]
	if !ok {
		return false
	}
	// N-070: a helper that calls requireOutputP2PKH is inlined too, so the
	// _serialisedOutputs witness it auto-injects lands on the public method.
	// N-315: the same for extractPrevOutputScript and _prevOutScript_<i>.
	return eff.HasStateOutput || eff.HasDataOutput || eff.CallsRequireOutputP2PKH ||
		eff.CallsExtractPrevOutputScript
}

// checkPrivateCallArity refuses a call to a private method whose argument
// count does not match that method's parameter count.
//
// R-189: typecheck resolves a BARE-IDENTIFIER call against the builtin table
// first (typecheck.go: `if sig, ok := builtinFunctions[id.Name]`), while ANF
// lowering resolves it against the contract's private methods first. A private
// method that shadows a builtin name with a different arity — `private min(a,
// b, c)` called as `min(x, y)` — therefore passes the arity check for `min` the
// BUILTIN and then lowers as `min` the METHOD. Nothing forbids the shadowing.
//
// Downstream, params and args were zipped with `i < len(params) && i <
// len(args)`, so the surplus was dropped on the floor: the extra argument was
// evaluated and discarded, or the unbound parameter compiled to a dangling
// reference. When the unbound parameter happened to be UNUSED the contract
// compiled clean — an arity mismatch silently accepted. When it was used, it
// surfaced two passes later as "method parameter 'c' is not on the stack",
// naming a pass the author never wrote in.
//
// The mismatch is refused here, where both counts are known, on every call
// form (`m(x)`, `this.m(x)`, member `this.m(x)`) and for both the inlined and
// the method_call lowering path.
func (ctx *lowerCtx) checkPrivateCallArity(name string, argRefs []string) {
	method, ok := ctx.getPrivateMethod(name)
	if !ok {
		return
	}
	if len(argRefs) == len(method.Params) {
		return
	}
	panic(fmt.Sprintf(
		"private method '%s' expects %d argument(s), got %d.",
		name, len(method.Params), len(argRefs)))
}

// getPrivateMethod looks up a private method by name. Returns the method
// and true if found, zero value and false otherwise.
func (ctx *lowerCtx) getPrivateMethod(name string) (MethodNode, bool) {
	for _, m := range ctx.contract.Methods {
		if m.Name == name && m.Visibility == "private" {
			return m, true
		}
	}
	return MethodNode{}, false
}

// freshTemp generates a fresh temporary variable name.
func (ctx *lowerCtx) freshTemp() string {
	name := fmt.Sprintf("t%d", ctx.counter)
	ctx.counter++
	return name
}

// emit appends a binding and returns the name of the temp variable.
func (ctx *lowerCtx) emit(value ir.ANFValue) string {
	name := ctx.freshTemp()
	binding := ir.ANFBinding{Name: name, Value: value}
	if ctx.currentSourceLoc != nil {
		binding.SourceLoc = ctx.currentSourceLoc
	}
	ctx.bindings = append(ctx.bindings, binding)
	return name
}

// emitNamed appends a binding with a specific name (for named variables).
func (ctx *lowerCtx) emitNamed(name string, value ir.ANFValue) {
	binding := ir.ANFBinding{Name: name, Value: value}
	if ctx.currentSourceLoc != nil {
		binding.SourceLoc = ctx.currentSourceLoc
	}
	ctx.bindings = append(ctx.bindings, binding)
}

// addLocal records a local variable name.
func (ctx *lowerCtx) addLocal(name string) {
	ctx.localNames[name] = true
}

// isLocal checks if a name is a registered local variable.
func (ctx *lowerCtx) isLocal(name string) bool {
	return ctx.localNames[name]
}

// addParam records a parameter name so we know to use load_param for it.
// An optional type (variadic, at most one element) records the param's
// type in the method-scoped type table — used for auto-injected
// continuation params so getParamType still finds them (issue #34).
func (ctx *lowerCtx) addParam(name string, typ ...string) {
	ctx.paramNames[name] = true
	if len(typ) > 0 {
		ctx.methodParamTypes[name] = typ[0]
	}
}

// setMethodParamTypes records the current method's parameter types in the
// method-scoped table. Must be called once per method/constructor before
// lowering its body so getParamType only sees THIS method's params (issue #34).
func (ctx *lowerCtx) setMethodParamTypes(params []ParamNode) {
	ctx.methodParamTypes = make(map[string]string, len(params))
	for _, p := range params {
		ctx.methodParamTypes[p.Name] = typeNodeToString(p.Type)
	}
}

// isParam checks if a name is a registered parameter.
func (ctx *lowerCtx) isParam(name string) bool {
	return ctx.paramNames[name]
}

// setLocalAlias sets the current ANF binding for a local variable (after if-statement reassignment).
func (ctx *lowerCtx) setLocalAlias(localName, bindingName string) {
	ctx.localAliases[localName] = bindingName
}

// getLocalAlias returns the current ANF binding for a local variable, or "" if not aliased.
func (ctx *lowerCtx) getLocalAlias(localName string) string {
	return ctx.localAliases[localName]
}

// addOutputRef tracks an addOutput binding ref for multi-output continuation.
func (ctx *lowerCtx) addOutputRef(ref string) {
	ctx.addOutputRefs = append(ctx.addOutputRefs, ref)
}

// getAddOutputRefs returns all addOutput refs collected during lowering.
func (ctx *lowerCtx) getAddOutputRefs() []string {
	return ctx.addOutputRefs
}

// addDataOutputRef tracks an addDataOutput binding ref — distinct from
// state outputs. Data outputs are concatenated into the continuation hash
// after all state outputs and before the change output.
func (ctx *lowerCtx) addDataOutputRef(ref string) {
	ctx.addDataOutputRefs = append(ctx.addDataOutputRefs, ref)
}

// getAddDataOutputRefs returns all addDataOutput refs collected during lowering.
func (ctx *lowerCtx) getAddDataOutputRefs() []string {
	return ctx.addDataOutputRefs
}

// isProperty checks if a name is a contract property.
// isPrivateMethod reports whether `name` is a private (non-public) method
// on the contract — matching the TypeScript compiler's check used for
// routing bare-identifier calls through the method_call inlining path.
func (ctx *lowerCtx) isPrivateMethod(name string) bool {
	for _, m := range ctx.contract.Methods {
		if m.Name == name && m.Visibility != "public" && m.Name != "constructor" {
			return true
		}
	}
	return false
}

func (ctx *lowerCtx) isProperty(name string) bool {
	for _, p := range ctx.contract.Properties {
		if p.Name == name {
			return true
		}
	}
	return false
}

// shadowLocalSuffix (N-016) is appended to the binding name of a local that
// shares a contract property's name. `@` appears in no surface's identifiers,
// so the result cannot collide with a property, another local or a temp.
const shadowLocalSuffix = "@local"

// localName (N-016) returns the ANF binding name for a source-level local (or
// loop variable, or private-helper parameter) called name. Binding names and
// property names share one namespace downstream — stack lowering resolves
// load_prop / update_prop / the state continuation / an if's results by name
// — so a local bound as `x` next to a property `x` made `this.x` read the
// local. Non-shadowing names are returned unchanged (byte-identical ANF).
func (ctx *lowerCtx) localName(name string) string {
	if renamed, ok := ctx.scopeRenames[name]; ok {
		return renamed
	}
	if ctx.isProperty(name) {
		return name + shadowLocalSuffix
	}
	return name
}

// localTarget (N-016) is the binding a write to the bare identifier name
// rebinds: the local's (possibly renamed) binding when a local of that name is
// in scope, otherwise the name itself, exactly as before.
func (ctx *lowerCtx) localTarget(name string) string {
	if local := ctx.localName(name); ctx.isLocal(local) {
		return local
	}
	// N-360: a renamed parameter is read from its slot, so it is rebound there.
	if ctx.isParam(name) {
		return ctx.paramSlot(name)
	}
	return name
}

// F-0170: a bare read of a local is the local's own binding NAME, and it is
// consumed only when its parent operation is emitted, after every later
// sibling has been lowered. A later sibling that ++/--es the same local
// rebinds that name first, so the earlier read would see the new value
// (`x + x++`, `x += x++`, `x === x++`, `max(x, x++)`, `x + ++x`). Such an
// expression is refused, the same in every tier. A read AFTER the update in
// evaluation order (`x++ + x`) is correct and is not affected; neither is a
// read through a fresh temp (a parameter, a property, an if-merged alias).
func readBeforeIncrementDiagnostic(name string) string {
	return "Local variable '" + name + "' is read and then changed by ++/-- later in the same expression; " +
		"the read would see the changed value, which is not source order. " +
		"Copy it into a separate local in an earlier statement first"
}

// isBareLocalRead reports whether reading name lowers to the bare binding
// name a ++/-- of it rebinds.
func (ctx *lowerCtx) isBareLocalRead(name string) bool {
	var local string
	if renamed, ok := ctx.scopeRenames[name]; ok {
		local = renamed
	} else if _, aliased := ctx.getParamAlias(name); aliased || ctx.isParam(name) {
		return false
	} else {
		local = ctx.localName(name)
	}
	return ctx.isLocal(local) && ctx.getLocalAlias(local) == "" && local == ctx.localTarget(name)
}

// refuseReadBeforeIncrement (F-0170) refuses a bare local operand that a later
// sibling operand ++/--es.
func (ctx *lowerCtx) refuseReadBeforeIncrement(operands []Expression) {
	for i := 0; i+1 < len(operands); i++ {
		id, ok := operands[i].(Identifier)
		if !ok || !ctx.isBareLocalRead(id.Name) {
			continue
		}
		for j := i + 1; j < len(operands); j++ {
			if expressionReassigns(operands[j], id.Name) {
				panic(readBeforeIncrementDiagnostic(id.Name))
			}
		}
	}
}

// isParamSlot (N-360) reports whether name is the load_param slot of one of
// this method's parameters.
func (ctx *lowerCtx) isParamSlot(name string) bool {
	for p, registered := range ctx.paramNames {
		if registered && ctx.paramSlot(p) == name {
			return true
		}
	}
	return false
}

// statementsReassign (N-360) reports whether any statement writes the bare
// identifier name — an assignment to it, or a ++ / -- of it — anywhere,
// nested blocks included.
func statementsReassign(stmts []Statement, name string) bool {
	for _, s := range stmts {
		if statementReassigns(s, name) {
			return true
		}
	}
	return false
}

func statementReassigns(stmt Statement, name string) bool {
	switch s := stmt.(type) {
	case VariableDeclStmt:
		return expressionReassigns(s.Init, name)
	case AssignmentStmt:
		if id, ok := s.Target.(Identifier); ok && id.Name == name {
			return true
		}
		return expressionReassigns(s.Target, name) || expressionReassigns(s.Value, name)
	case IfStmt:
		return expressionReassigns(s.Condition, name) ||
			statementsReassign(s.Then, name) || statementsReassign(s.Else, name)
	case ForStmt:
		if expressionReassigns(s.Init.Init, name) || expressionReassigns(s.Condition, name) {
			return true
		}
		if s.Update != nil && statementReassigns(s.Update, name) {
			return true
		}
		return statementsReassign(s.Body, name)
	case ReturnStmt:
		return s.Value != nil && expressionReassigns(s.Value, name)
	case ExpressionStmt:
		return expressionReassigns(s.Expr, name)
	}
	return false
}

func expressionReassigns(expr Expression, name string) bool {
	switch e := expr.(type) {
	case BinaryExpr:
		return expressionReassigns(e.Left, name) || expressionReassigns(e.Right, name)
	case UnaryExpr:
		return expressionReassigns(e.Operand, name)
	case CallExpr:
		if expressionReassigns(e.Callee, name) {
			return true
		}
		for _, a := range e.Args {
			if expressionReassigns(a, name) {
				return true
			}
		}
	case MemberExpr:
		return expressionReassigns(e.Object, name)
	case TernaryExpr:
		return expressionReassigns(e.Condition, name) ||
			expressionReassigns(e.Consequent, name) || expressionReassigns(e.Alternate, name)
	case IndexAccessExpr:
		return expressionReassigns(e.Object, name) || expressionReassigns(e.Index, name)
	case IncrementExpr:
		if id, ok := e.Operand.(Identifier); ok && id.Name == name {
			return true
		}
		return expressionReassigns(e.Operand, name)
	case DecrementExpr:
		if id, ok := e.Operand.(Identifier); ok && id.Name == name {
			return true
		}
		return expressionReassigns(e.Operand, name)
	case ArrayLiteralExpr:
		for _, el := range e.Elements {
			if expressionReassigns(el, name) {
				return true
			}
		}
	}
	return false
}

func (ctx *lowerCtx) renamePrivateParamTo(name, slot string) {
	if ctx.renamedPrivateParams == nil {
		ctx.renamedPrivateParams = make(map[string]string)
	}
	ctx.renamedPrivateParams[name] = slot
}

// paramSlot (N-016) is the load_param name a source parameter resolves to.
func (ctx *lowerCtx) paramSlot(name string) string {
	if slot, ok := ctx.renamedPrivateParams[name]; ok {
		return slot
	}
	return name
}

func (ctx *lowerCtx) addShadowingLoopVar(name string) {
	if ctx.shadowingLoopVars == nil {
		ctx.shadowingLoopVars = make(map[string]bool)
	}
	ctx.shadowingLoopVars[name] = true
}

// sourceLocalName (N-016 / N-046) undoes localName and declareLocal: the
// source spelling is everything before the first `@`.
func sourceLocalName(bindingName string) string {
	if at := strings.IndexByte(bindingName, '@'); at >= 0 {
		return bindingName[:at]
	}
	return bindingName
}

// declareLocal (N-046 / N-047) returns the binding name of a block-scoped
// declaration of name. A declaration that reuses a name already bound in an
// enclosing scope (an outer local, a parameter, a loop variable, an inlined
// helper's parameter) is bound under the fresh `<name>@<n>` and recorded in
// this scope, so it can never be mistaken for a reassignment of the outer
// binding (if-arm reconciliation matches arm bindings to outer locals BY
// NAME). A declaration that collides with nothing keeps localName(name), which
// keeps non-shadowing ANF byte-identical.
func (ctx *lowerCtx) declareLocal(name string) string {
	_, renamed := ctx.scopeRenames[name]
	_, aliased := ctx.getParamAlias(name)
	inScope := renamed || ctx.isLocal(ctx.localName(name)) || ctx.isParam(name) || aliased || ctx.loopVars[name] ||
		// F-0167: taken by an earlier inlined helper body in this method.
		(len(ctx.methodScope.inlinedBodies) > 0 && ctx.methodScope.inlinedBindingNames[ctx.localName(name)])
	var binding string
	if !inScope {
		binding = ctx.localName(name)
	} else {
		binding = ctx.methodScope.nextShadowName(name)
		if ctx.scopeRenames == nil {
			ctx.scopeRenames = make(map[string]string)
		}
		ctx.scopeRenames[name] = binding
	}
	if n := len(ctx.methodScope.inlinedBodies); n > 0 {
		ctx.methodScope.inlinedBodies[n-1][binding] = true
	}
	return binding
}

// addLoopVar (N-046) registers a loop variable (source name) as in scope.
func (ctx *lowerCtx) addLoopVar(name string) {
	if ctx.loopVars == nil {
		ctx.loopVars = make(map[string]bool)
	}
	ctx.loopVars[name] = true
}

// inlinedScopeState (N-047) is the caller scope saved around an inlined
// helper body.
type inlinedScopeState struct {
	scopeRenames  map[string]string
	localNames    map[string]bool
	localAliases  map[string]string
	loopVars      map[string]bool

	arrayPlan      arrayLocalPlan
	scalarArrays   map[string]int
	slotlessArrays map[string]bool

	// F-0622: the caller's statement goes on after the helper returns.
	currentSourceLoc *ir.SourceLocation
}

func copyBoolMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// enterInlinedScope (N-047): an inlined private helper's body is its own
// lexical scope. None of the caller's renames apply inside it, and none of its
// locals outlive it.
func (ctx *lowerCtx) enterInlinedScope() inlinedScopeState {
	aliases := make(map[string]string, len(ctx.localAliases))
	for k, v := range ctx.localAliases {
		aliases[k] = v
	}
	saved := inlinedScopeState{
		scopeRenames:  ctx.scopeRenames,
		localNames:    copyBoolMap(ctx.localNames),
		localAliases:  aliases,
		loopVars:      copyBoolMap(ctx.loopVars),

		arrayPlan:      ctx.arrayPlan,
		scalarArrays:   ctx.scalarArrays,
		slotlessArrays: ctx.slotlessArrays,

		currentSourceLoc: ctx.currentSourceLoc,
	}
	ctx.scopeRenames = nil
	ctx.scalarArrays = nil
	ctx.slotlessArrays = nil
	ctx.methodScope.inlinedBodies = append(ctx.methodScope.inlinedBodies, make(map[string]bool))
	return saved
}

func (ctx *lowerCtx) leaveInlinedScope(saved inlinedScopeState) {
	ms := ctx.methodScope
	body := ms.inlinedBodies[len(ms.inlinedBodies)-1]
	ms.inlinedBodies = ms.inlinedBodies[:len(ms.inlinedBodies)-1]
	if ms.inlinedBindingNames == nil {
		ms.inlinedBindingNames = make(map[string]bool)
	}
	for n := range body {
		ms.inlinedBindingNames[n] = true
	}
	ctx.scopeRenames = saved.scopeRenames
	ctx.localNames = saved.localNames
	ctx.localAliases = saved.localAliases
	ctx.loopVars = saved.loopVars
	ctx.arrayPlan = saved.arrayPlan
	ctx.scalarArrays = saved.scalarArrays
	ctx.slotlessArrays = saved.slotlessArrays
	ctx.currentSourceLoc = saved.currentSourceLoc
}

// subContext creates a sub-context for nested blocks (if/else, loops).
// The counter continues from the parent. Local names and param names are shared.
func (ctx *lowerCtx) subContext() *lowerCtx {
	sub := &lowerCtx{
		contract:         ctx.contract,
		counter:          ctx.counter,
		localNames:       make(map[string]bool),
		paramNames:       make(map[string]bool),
		methodParamTypes: make(map[string]string),
		localAliases:     make(map[string]string),
		paramAliasStack:  make(map[string][]string),
		sideEffects:      ctx.sideEffects, // read-only summary — a nested call site must make the same inlining decision as a top-level one
		methodScope:      ctx.methodScope, // shared pointer — auto-injection registers propagate up
		sighashFlag:      ctx.sighashFlag, // #123: nested manual checkPreimage inherits the method's mode
		bindingVariant:   ctx.bindingVariant, // ports #170: same inheritance for @bindingVariant
		// R-072: inherited by VALUE — a parent commitment dominates this block,
		// but one emitted inside it must not flow back out to a sibling arm.
		didEmitHashOutputsCheck: ctx.didEmitHashOutputsCheck,
		nested:                  true,
		enclosingLoopCount:      ctx.enclosingLoopCount, // N-202
	}
	// Share local name set
	for k := range ctx.localNames {
		sub.localNames[k] = true
	}
	// Share param name set
	for k := range ctx.paramNames {
		sub.paramNames[k] = true
	}
	// Share method-scoped param types (issue #34) so nested blocks see the
	// same current-method param types and not other methods' params.
	for k, v := range ctx.methodParamTypes {
		sub.methodParamTypes[k] = v
	}
	// Share local aliases
	for k, v := range ctx.localAliases {
		sub.localAliases[k] = v
	}
	// N-016: share the shadowing renames.
	for k, v := range ctx.renamedPrivateParams {
		sub.renamePrivateParamTo(k, v)
	}
	for k := range ctx.shadowingLoopVars {
		sub.addShadowingLoopVar(k)
	}
	// N-046: the block inherits the enclosing renames and loop variables by
	// value, so a rename made inside it ends with it.
	if len(ctx.scopeRenames) > 0 {
		sub.scopeRenames = make(map[string]string, len(ctx.scopeRenames))
		for k, v := range ctx.scopeRenames {
			sub.scopeRenames[k] = v
		}
	}
	for k := range ctx.loopVars {
		sub.addLoopVar(k)
	}
	sub.arrayPlan = ctx.arrayPlan
	sub.scalarArrays = make(map[string]int, len(ctx.scalarArrays))
	for k, v := range ctx.scalarArrays {
		sub.scalarArrays[k] = v
	}
	sub.slotlessArrays = copyBoolMap(ctx.slotlessArrays)
	// Deep-copy the inlined-param alias stack. inlinePrivateMethodCall pushes
	// the caller's arg refs on the CURRENT context before lowering the private
	// body; without this, an if/for/ternary inside that body would lower with
	// no aliases and fall through to load_param naming the private's own
	// parameter — a name the caller's ABI does not declare. Copied (not
	// shared) because push/pop inside the nested block are balanced there and
	// must not disturb the parent's frames.
	for k, v := range ctx.paramAliasStack {
		sub.paramAliasStack[k] = append([]string(nil), v...)
	}
	return sub
}

// syncCounter brings the parent's counter up to the sub's counter value.
func (ctx *lowerCtx) syncCounter(sub *lowerCtx) {
	if sub.counter > ctx.counter {
		ctx.counter = sub.counter
	}
}

// ---------------------------------------------------------------------------
// Statement lowering
// ---------------------------------------------------------------------------

func (ctx *lowerCtx) lowerStatements(stmts []Statement) {
	ctx.lowerStatementsWithReads(stmts, nil)
}

// lowerStatementsWithReads lowers a statement block, threading down the set of
// identifiers the enclosing blocks still read after this block ends. Only the
// block-forming statements (if / for) consume it; see readsAfterStatement.
func (ctx *lowerCtx) lowerStatementsWithReads(stmts []Statement, readsAfterBlock map[string]bool) {
	for i, stmt := range stmts {
		// Early-return nesting: when an if-statement's then-block ends with a
		// return and there is no else-branch, the remaining statements after the
		// if are unreachable from the then-branch. Nest them into the else-branch
		// so that only one value ends up on the stack (the return value from
		// whichever branch executes). Without this, both branches produce values
		// and the stack becomes misaligned.
		if ifStmt, ok := stmt.(IfStmt); ok &&
			len(ifStmt.Else) == 0 &&
			i+1 < len(stmts) &&
			branchEndsWithReturn(ifStmt.Then) {
			remaining := stmts[i+1:]
			modifiedIf := IfStmt{
				Condition:      ifStmt.Condition,
				Then:           ifStmt.Then,
				Else:           remaining,
				SourceLocation: ifStmt.SourceLocation,
			}
			ctx.lowerStatementWithReads(modifiedIf, readsAfterBlock)
			return // remaining stmts are now inside the else branch
		}

		// Only the block-forming statements need to know what the code after
		// them still reads; computing it for every statement would be
		// quadratic for no benefit.
		var readsAfter map[string]bool
		switch stmt.(type) {
		case IfStmt, ForStmt:
			readsAfter = readsAfterStatement(stmts, i, readsAfterBlock)
		}
		ctx.lowerStatementWithReads(stmt, readsAfter)
	}
}

// readsAfterStatement returns the identifiers still readable once statement
// `index` of this block has run: everything the following statements in this
// block read, plus whatever the enclosing blocks read after this block.
//
// Used by lowerIfStatement to tell a branch-merged local that is dead after the
// `if` (safe) from one that is still live (not representable alongside a branch
// output — see branchOutputRejectionReason).
func readsAfterStatement(stmts []Statement, index int, readsAfterBlock map[string]bool) map[string]bool {
	reads := make(map[string]bool, len(readsAfterBlock))
	for name := range readsAfterBlock {
		reads[name] = true
	}
	for j := index + 1; j < len(stmts); j++ {
		collectStatementReads(stmts[j], reads)
	}
	return reads
}

// collectStatementReads collects every identifier a statement READS. The `x` in
// `x = expr` is a write, not a read, so a plain identifier assignment target is
// skipped; every other target form can still read locals.
func collectStatementReads(stmt Statement, out map[string]bool) {
	switch s := stmt.(type) {
	case VariableDeclStmt:
		collectExpressionReads(s.Init, out)
	case AssignmentStmt:
		if _, isIdent := s.Target.(Identifier); !isIdent {
			collectExpressionReads(s.Target, out)
		}
		collectExpressionReads(s.Value, out)
	case IfStmt:
		collectExpressionReads(s.Condition, out)
		for _, inner := range s.Then {
			collectStatementReads(inner, out)
		}
		for _, inner := range s.Else {
			collectStatementReads(inner, out)
		}
	case ForStmt:
		collectExpressionReads(s.Init.Init, out)
		collectExpressionReads(s.Condition, out)
		if s.Update != nil {
			collectStatementReads(s.Update, out)
		}
		for _, inner := range s.Body {
			collectStatementReads(inner, out)
		}
	case ReturnStmt:
		if s.Value != nil {
			collectExpressionReads(s.Value, out)
		}
	case ExpressionStmt:
		collectExpressionReads(s.Expr, out)
	}
}

// collectExpressionReads collects every identifier an expression reads.
func collectExpressionReads(expr Expression, out map[string]bool) {
	switch e := expr.(type) {
	case Identifier:
		out[e.Name] = true
	case BinaryExpr:
		collectExpressionReads(e.Left, out)
		collectExpressionReads(e.Right, out)
	case UnaryExpr:
		collectExpressionReads(e.Operand, out)
	case CallExpr:
		collectExpressionReads(e.Callee, out)
		for _, a := range e.Args {
			collectExpressionReads(a, out)
		}
	case MemberExpr:
		collectExpressionReads(e.Object, out)
	case TernaryExpr:
		collectExpressionReads(e.Condition, out)
		collectExpressionReads(e.Consequent, out)
		collectExpressionReads(e.Alternate, out)
	case IndexAccessExpr:
		collectExpressionReads(e.Object, out)
		collectExpressionReads(e.Index, out)
	case IncrementExpr:
		collectExpressionReads(e.Operand, out)
	case DecrementExpr:
		collectExpressionReads(e.Operand, out)
	case ArrayLiteralExpr:
		for _, el := range e.Elements {
			collectExpressionReads(el, out)
		}
	}
	// Literals and `this.x` property access read no locals.
}

// branchEndsWithReturn checks whether a statement list always terminates with a return.
func branchEndsWithReturn(stmts []Statement) bool {
	if len(stmts) == 0 {
		return false
	}
	last := stmts[len(stmts)-1]
	if _, ok := last.(ReturnStmt); ok {
		return true
	}
	// Also handle if-else where both branches return
	if ifStmt, ok := last.(IfStmt); ok && len(ifStmt.Else) > 0 {
		return branchEndsWithReturn(ifStmt.Then) && branchEndsWithReturn(ifStmt.Else)
	}
	return false
}

func (ctx *lowerCtx) lowerStatementWithReads(stmt Statement, readsAfter map[string]bool) {
	// Propagate source location to emitted ANF bindings
	ctx.currentSourceLoc = stmtSourceLoc(stmt)
	defer func() { ctx.currentSourceLoc = nil }()

	switch s := stmt.(type) {
	case VariableDeclStmt:
		ctx.lowerVariableDecl(s)
	case AssignmentStmt:
		ctx.lowerAssignment(s)
	case IfStmt:
		ctx.lowerIfStatement(s, readsAfter)
	case ForStmt:
		ctx.lowerForStatement(s, readsAfter)
	case ExpressionStmt:
		// F-0170: a statement `x++;` has no value, so it never needs the
		// old-value copy a postfix expression makes.
		switch e := s.Expr.(type) {
		case IncrementExpr:
			ctx.lowerIncrementExpr(e, true)
		case DecrementExpr:
			ctx.lowerDecrementExpr(e, true)
		default:
			ctx.lowerExprToRef(s.Expr)
		}
	case ReturnStmt:
		if s.Value != nil {
			ref := ctx.lowerExprToRef(s.Value)
			// If the returned ref is not the name of the last emitted binding, emit
			// an explicit load so the return value is the last (top-of-stack) binding.
			// This matters when a local variable is returned after control flow (e.g.,
			// `let count = 0n; if (...) { count += 1n; } return count;`). Without
			// this, the last binding is the if, not `count`, so inlineMethodCall in
			// stack lowering can't find the return value.
			// F-0131: an empty context (an arm whose only statement is `return r`, r an outer local) needs the load too, or the arm carries no value.
			if len(ctx.bindings) == 0 || ctx.bindings[len(ctx.bindings)-1].Name != ref {
				ctx.emit(makeLoadConstString("@ref:" + ref))
			}
		}
	default:
		// F-0529: a statement kind this pass does not know used to vanish.
		panic(fmt.Sprintf("ANF lowering: cannot lower a statement of type %T", stmt))
	}
}

// stmtSourceLoc extracts the SourceLocation from a concrete statement type
// and converts it to an ir.SourceLocation pointer (nil if the location is empty).
func stmtSourceLoc(stmt Statement) *ir.SourceLocation {
	var loc SourceLocation
	switch s := stmt.(type) {
	case VariableDeclStmt:
		loc = s.SourceLocation
	case AssignmentStmt:
		loc = s.SourceLocation
	case IfStmt:
		loc = s.SourceLocation
	case ForStmt:
		loc = s.SourceLocation
	case ReturnStmt:
		loc = s.SourceLocation
	case ExpressionStmt:
		loc = s.SourceLocation
	default:
		return nil
	}
	if loc.File == "" && loc.Line == 0 && loc.Column == 0 {
		return nil
	}
	return &ir.SourceLocation{File: loc.File, Line: loc.Line, Column: loc.Column}
}

// lowerVariableDecl matches the TS reference:
// Lower the init expression, register the variable as local, then emit
// a named binding that aliases the variable to the computed value via @ref.
func (ctx *lowerCtx) lowerVariableDecl(stmt VariableDeclStmt) {
	if ctx.arrayPlan.scalar[stmt.Name] {
		if refs, ok := ctx.lowerArrayElements(stmt.Init); ok {
			array := ctx.declareLocal(stmt.Name)
			ctx.addLocal(array)
			ctx.bindArrayElements(array, refs)
			return
		}
	}
	valueRef := ctx.lowerArrayValue(stmt.Name, stmt.Init)
	slotless := ctx.isSlotlessArray(stmt.Init)
	// N-046 / N-047: a declaration reusing an enclosing binding's name is
	// alpha-renamed (see declareLocal).
	bindingName := ctx.declareLocal(stmt.Name)
	ctx.addLocal(bindingName)
	if slotless {
		if ctx.slotlessArrays == nil {
			ctx.slotlessArrays = make(map[string]bool)
		}
		ctx.slotlessArrays[bindingName] = true
	}
	ctx.emitNamed(bindingName, makeLoadConstString("@ref:"+valueRef))
}

// lowerAssignment matches the TS reference:
// For this.x = expr -> emit update_prop
// For local = expr -> emit named binding with @ref alias
func (ctx *lowerCtx) lowerAssignment(stmt AssignmentStmt) {
	valueRef := ""
	if id, ok := stmt.Target.(Identifier); ok {
		target := ctx.localTarget(id.Name)
		if _, scalar := ctx.scalarArrays[target]; scalar {
			ctx.assignScalarArray(target, stmt)
			return
		}
		valueRef = ctx.lowerArrayValue(id.Name, stmt.Value)
	} else {
		valueRef = ctx.lowerExprToRef(stmt.Value)
	}

	// this.x = expr -> update_prop
	if pa, ok := stmt.Target.(PropertyAccessExpr); ok {
		ctx.emit(makeUpdateProp(pa.Property, valueRef))
		return
	}

	// local = expr -> re-bind (emit a new named binding with @ref)
	if id, ok := stmt.Target.(Identifier); ok {
		ctx.emitNamed(ctx.localTarget(id.Name), makeLoadConstString("@ref:"+valueRef))
		return
	}

	// F-0529: any other target used to be lowered as a read, dropping the
	// write. The type checker refuses one from source (F-0034).
	panic(fmt.Sprintf("ANF lowering: cannot assign to a target of type %T", stmt.Target))
}

func (ctx *lowerCtx) lowerIfStatement(stmt IfStmt, readsAfter map[string]bool) {
	condRef := ctx.lowerExprToRef(stmt.Condition)

	// Lower then-block into sub-context
	thenCtx := ctx.subContext()
	thenCtx.lowerStatementsWithReads(stmt.Then, readsAfter)
	ctx.syncCounter(thenCtx)

	// Lower else-block into sub-context
	elseCtx := ctx.subContext()
	if len(stmt.Else) > 0 {
		elseCtx.lowerStatementsWithReads(stmt.Else, readsAfter)
	}
	ctx.syncCounter(elseCtx)
	ctx.requireSameArrayLengths(thenCtx)
	ctx.requireSameArrayLengths(elseCtx)

	// 2026-04-30 audit finding F2: when a branch contains output
	// intrinsics, append a cat-chain inside each branch so the
	// branch's terminal value is the concat of its output bytes
	// (state then data, in declaration order). This balances
	// runtime stack effects across branches and lets the parent's
	// continuation hash see a single ref representing the chosen
	// branch's full output set.
	thenOutputRefs := thenCtx.getAddOutputRefs()
	elseOutputRefs := elseCtx.getAddOutputRefs()
	thenDataRefs := thenCtx.getAddDataOutputRefs()
	elseDataRefs := elseCtx.getAddDataOutputRefs()
	branchHasOutputs := len(thenOutputRefs) > 0 || len(elseOutputRefs) > 0 ||
		len(thenDataRefs) > 0 || len(elseDataRefs) > 0

	thenOutputBytes := ""
	elseOutputBytes := ""
	if branchHasOutputs {
		thenOutputBytes = appendBranchOutputConcat(thenCtx)
		elseOutputBytes = appendBranchOutputConcat(elseCtx)
	}

	// Branch-merged locals (2 or more). An `if` expression carries exactly ONE
	// value, so the alias trick further down can only rewire post-branch
	// references for a SINGLE merged local. With two or more — or with the
	// arms reassigning DIFFERENT locals — every later reference kept naming
	// the pre-branch binding, i.e. the dead initial value, and stack lowering
	// then registered one stackMap slot for N physical results and resolved
	// every later operand one slot off. Reported privately 2026-08-03; see
	// packages/runar-testing/src/__tests__/branch-merged-locals-vm.test.ts.
	//
	// Fix: give both arms the SAME result set in the SAME order by appending
	// an explicit rebind of every merged local to each arm.
	//
	// A local an arm reassigns only inside a NESTED `if` changes on that arm
	// just the same (X-0032), so it is appended when something reads it after this
	// `if`. An arm that emits outputs has no second result to give, so there the
	// nested names stay out and stack lowering refuses what it cannot represent.
	mergedLocals := ctx.collectBranchMergedLocals(thenCtx, elseCtx)
	if !branchHasOutputs {
		mergedLocals = append(mergedLocals, ctx.collectNestedMergedLocals(thenCtx, elseCtx, readsAfter, mergedLocals)...)
	}

	if branchHasOutputs {
		if reason := branchOutputRejectionReason(
			thenCtx, elseCtx, thenOutputBytes, elseOutputBytes, mergedLocals, readsAfter,
		); reason != "" {
			panic(fmt.Sprintf(
				"Cannot compile conditional that both declares outputs and %s. "+
					"Move the addOutput/addRawOutput/addDataOutput call after the "+
					"if-statement.",
				reason))
		}
	}

	// The `if`'s multi-result contract. Locals first, in the canonical merge
	// order both arms agree on, then the properties either arm writes, in
	// contract declaration order — so all seven tiers derive the same list from
	// the same source. Results[0] is the deepest slot of the block.
	armPropSeen := map[string]bool{}
	armProps := []string{}
	ctx.collectUpdatedProps(thenCtx.bindings, armPropSeen, &armProps)
	ctx.collectUpdatedProps(elseCtx.bindings, armPropSeen, &armProps)
	resultNames := append([]string{}, mergedLocals...)
	for _, p := range ctx.contract.Properties {
		if armPropSeen[p.Name] {
			resultNames = append(resultNames, p.Name)
		}
	}

	// The result list is keyed by NAME everywhere downstream: appendBranchResults
	// picks the local path or the property path per entry with armPropSeen[name],
	// and stack lowering's layout assertion compares the arm's top-N slot names
	// against this list. A local sharing a contract property's name therefore
	// appears TWICE — once as a merged local, once as an arm-written property —
	// and both entries take the PROPERTY path, so the local's value is silently
	// replaced by the property's. The layout assertion cannot see it: both slots
	// are legitimately named `count`. Refuse the exact collision only; shadowing
	// a property is otherwise fine.
	for _, name := range mergedLocals {
		if armPropSeen[name] {
			panic(fmt.Sprintf(
				"Local variable '%s' shadows contract property 'this.%s', and the "+
					"conditional assigns both. The branch's result slots are identified by "+
					"name, so the two cannot be told apart and the local's value would be "+
					"silently replaced by the property's. Rename the local.", name, name))
		}
	}

	// When to materialise the contract instead of leaving the arms to the
	// stack-lowerer's inference:
	//
	//   - two or more merged locals — the pre-existing normalisation. Kept on
	//     exactly its old trigger so the four `__merge$` goldens do not move.
	//   - any result at all when the ELSE arm carries code. This is the new
	//     case, and it is where every measured miscompile lives: one arm
	//     rebinds its local IN PLACE (net depth 0) while the other pushes a
	//     fresh slot (net +1), or an arm writes a property beside a rebound
	//     local, or the two arms write the same properties in a different
	//     order. The arms then leave different LAYOUTS, which no depth or
	//     liveness predicate can see.
	//
	// An `if` WITHOUT an else keeps the preserve-the-old-value path in lowerIf
	// (phase 3 copies each missing slot's same-named parent value), which
	// already produces exactly these results by construction — deliberately
	// left intact. An arm that emits outputs is excluded: its single value is
	// the serialised output bytes, and branchOutputRejectionReason above
	// already refuses every combination that would need a second result.
	//
	// EXCLUDED: an `if` that liftBranchUpdateProps will rewrite. That pass
	// (deep-review finding C20) turns a conditional-property-assignment chain
	// into one flat single-valued `if` per property plus a top-level
	// update_prop, so the surviving `if`s carry no property result and need no
	// declaration. Appending the normalisation block first would ALSO silently
	// disable that pass: its recogniser requires the arm's last binding to be
	// the update_prop with everything before it side-effect free, and the block
	// adds a second update_prop behind it. TicTacToe's position dispatch is
	// exactly that shape, and losing the lift there produced an unspendable
	// `move` script.
	//
	// The exclusion must be exactly "the lift WILL rewrite this `if`", which is
	// narrower than "the lift's recogniser accepts it" in TWO ways — both were
	// live defects that produced an unspendable UTXO:
	//
	//   1. liftBranchUpdateProps only rewrites chains of TWO OR MORE branches,
	//      but collectUpdateBranches returns a ONE-element list for the
	//      isAssertFalseElse path. `if (n > 0n) { this.count = ... } else
	//      { assert(false) }` — the idiomatic guard — was recognised, excluded,
	//      and then never rewritten.
	//   2. liftBranchUpdateProps only walks method.Body, passing loop bodies
	//      and surviving if arms through untouched, while declaresResults is
	//      evaluated at EVERY nesting depth.
	//
	// A chain's DEEPEST `if` is never at top level, so it now declares results
	// and carries a normalisation block — which is why collectUpdateBranches
	// strips a declared block before matching (stripDeclaredResults). The
	// enclosing chain is still recognised, still lifted, and the lift discards
	// the inner node, so the chain's bytes do not move.
	lifted := collectUpdateBranches(condRef, thenCtx.bindings, elseCtx.bindings, liftWrittenNames(ctx.bindings, liftMutableProps(ctx.contract),
		liftSeedWritten(ctx.liftUntrustedInputs, liftMutableProps(ctx.contract))))
	willBeLifted := !ctx.nested && lifted != nil && len(lifted) >= 2
	declaresResults := !branchHasOutputs &&
		!willBeLifted &&
		(len(mergedLocals) >= 2 || (len(resultNames) >= 1 && len(elseCtx.bindings) > 0))

	if declaresResults {
		appendBranchResults(thenCtx, resultNames, armPropSeen)
		ctx.syncCounter(thenCtx)
		appendBranchResults(elseCtx, resultNames, armPropSeen)
		ctx.syncCounter(elseCtx)
	}

	elseBindings := elseCtx.bindings
	if elseBindings == nil {
		elseBindings = []ir.ANFBinding{}
	}
	ifValue := ir.ANFValue{
		Kind: "if",
		Cond: condRef,
		Then: thenCtx.bindings,
		Else: elseBindings,
	}
	if declaresResults {
		ifValue.Results = resultNames
	}
	ifName := ctx.emit(ifValue)

	if branchHasOutputs {
		// F-0251: the concats above were minted after the arms' counters were
		// synced. Sync again so no later temporary reuses one of their names.
		ctx.syncCounter(thenCtx)
		ctx.syncCounter(elseCtx)
		// Register the if's value once with the parent's continuation
		// tracker. CRITICAL: pick the right tracker. If either branch
		// produces a STATE output (addOutput / addRawOutput), the
		// parent must take the multi-output continuation path, so we
		// register as a state output ref. If neither branch produces a
		// state output and at least one branch produces a data output,
		// we register as a DATA output ref so the parent keeps its
		// single-output `computeStateOutput` continuation and the
		// data-output bytes splice in BETWEEN the state output and
		// the change output. Without this, a branch with only
		// `addDataOutput` was incorrectly forced onto the multi-output
		// path, dropping the canonical state continuation.
		branchHasStateOutput := len(thenOutputRefs) > 0 || len(elseOutputRefs) > 0
		if branchHasStateOutput {
			ctx.addOutputRef(ifName)
		} else {
			ctx.addDataOutputRef(ifName)
		}
	}

	// If both branches end by reassigning the same single local variable,
	// alias that variable to the if-expression result so that subsequent
	// references resolve to the branch output, not the dead initial value.
	//
	// Skipped when the arms were normalised above: there the `if` DECLARES its
	// results, and each one keeps its OWN name through the reconcile in the
	// stack lowerer.
	if !declaresResults && len(thenCtx.bindings) > 0 && len(elseCtx.bindings) > 0 {
		thenLast := thenCtx.bindings[len(thenCtx.bindings)-1]
		elseLast := elseCtx.bindings[len(elseCtx.bindings)-1]
		if thenLast.Name == elseLast.Name && ctx.isLocal(thenLast.Name) && !ctx.slotlessArrays[thenLast.Name] {
			ctx.setLocalAlias(thenLast.Name, ifName)
		}
	}
}

// collectNestedMergedLocals (X-0032) returns the locals an arm reassigns only
// inside an `if` nested in it, at any depth, and that are read after
// this `if`. In the order their first nested reassignment appears, then-arm
// first.
//
// Left out of the results, such a local's new value was one of the slots the
// stack lowerer trims as dead, and later reads took an earlier copy.
//
// Only live names are listed: one nothing reads again needs no result, and
// listing it would grow the script for nothing.
//
// What a loop body assigns directly is not listed, also in a nested arm: stack
// lowering updates that slot in place (F-0130).
func (ctx *lowerCtx) collectNestedMergedLocals(
	thenCtx, elseCtx *lowerCtx, readsAfter map[string]bool, directLocals []string,
) []string {
	var nested []string
	listed := map[string]bool{}
	for _, name := range directLocals {
		listed[name] = true
	}
	var visit func(bindings []ir.ANFBinding, inNestedArm bool)
	visit = func(bindings []ir.ANFBinding, inNestedArm bool) {
		for i := range bindings {
			b := &bindings[i]
			if b.Value.Kind == "if" {
				visit(b.Value.Then, true)
				visit(b.Value.Else, true)
				continue
			}
			if b.Value.Kind == "loop" {
				visit(b.Value.Body, false)
				continue
			}
			if !inNestedArm || listed[b.Name] || ctx.slotlessArrays[b.Name] ||
				(!ctx.isLocal(b.Name) && !ctx.isParamSlot(b.Name)) ||
				!readsAfter[sourceLocalName(b.Name)] {
				continue
			}
			listed[b.Name] = true
			nested = append(nested, b.Name)
		}
	}
	visit(thenCtx.bindings, false)
	visit(elseCtx.bindings, false)
	return nested
}

// collectBranchMergedLocals returns the locals from the enclosing scope that
// either arm of an if-statement reassigns, in a canonical order both arms can
// agree on: the then-arm's reassignments in order of last rebind, then the
// else-only ones in the same order.
//
// Only names the PARENT already knows as locals count — subContext copies the
// local-name set by value, so a local declared inside a branch never reaches
// the parent's set and is correctly excluded (it is not live after the if).
func (ctx *lowerCtx) collectBranchMergedLocals(thenCtx, elseCtx *lowerCtx) []string {
	lastRebindOrder := func(branch *lowerCtx) []string {
		lastIndex := make(map[string]int)
		var order []string
		for i, b := range branch.bindings {
			// An array without a slot has nothing to merge, and nothing reads it
			// after the if (array_locals.go would have made it scalar).
			if ctx.slotlessArrays[b.Name] {
				continue
			}
			// N-360: a reassigned parameter merges like a local (by its slot name).
			if !ctx.isLocal(b.Name) && !ctx.isParamSlot(b.Name) {
				continue
			}
			if _, seen := lastIndex[b.Name]; !seen {
				order = append(order, b.Name)
			}
			lastIndex[b.Name] = i
		}
		sort.SliceStable(order, func(a, b int) bool {
			return lastIndex[order[a]] < lastIndex[order[b]]
		})
		return order
	}
	merged := lastRebindOrder(thenCtx)
	for _, name := range lastRebindOrder(elseCtx) {
		found := false
		for _, existing := range merged {
			if existing == name {
				found = true
				break
			}
		}
		if !found {
			merged = append(merged, name)
		}
	}
	return merged
}

// appendBranchResults appends the canonical result block to one arm of an
// if-statement: a copy of every declared result, in the declared order,
// rebound under its own name. This is what makes the `if` node's Results
// contract true rather than hoped-for.
//
// Two passes on purpose. Pass 1 always COPIES: for a LOCAL, `@ref:<local>`
// resolves to the arm's own new value if it rebound one, else to the enclosing
// scope's value; for a PROPERTY, load_prop picks the arm's updated slot when
// the arm wrote it and otherwise the enclosing value. Either way stack
// lowering picks (never rolls) it, because a declared result is
// outer-protected. Pass 2 always CONSUMES, because the temps are bound in this
// arm and this is their last use. The arm's stack effect is therefore exactly
// +N regardless of which of the N results it assigned.
//
// Semantically a no-op for the off-chain ANF interpreters: every binding is an
// ordinary read-then-write of a value the arm already holds.
func appendBranchResults(branchCtx *lowerCtx, resultNames []string, props map[string]bool) {
	for i, name := range resultNames {
		temp := fmt.Sprintf("%s%d", ir.MergedLocalTempPrefix, i)
		if props[name] {
			branchCtx.emitNamed(temp, ir.ANFValue{Kind: "load_prop", Name: name})
		} else {
			branchCtx.emitNamed(temp, makeLoadConstString("@ref:"+name))
		}
	}
	for i, name := range resultNames {
		temp := fmt.Sprintf("%s%d", ir.MergedLocalTempPrefix, i)
		if props[name] {
			branchCtx.emit(makeUpdateProp(name, temp))
		} else {
			branchCtx.emitNamed(name, makeLoadConstString("@ref:"+temp))
		}
	}
}

// appendBranchOutputConcat concatenates a branch's output refs (state
// then data, in declaration order) into a single bytes-ref appended to
// the branch's bindings. If the branch has no outputs, emits an empty
// `load_const` so the branch still leaves one item on the stack —
// required to balance the if's branch shapes when the OTHER branch
// has outputs. 2026-04-30 audit finding F2 fix.
func appendBranchOutputConcat(branchCtx *lowerCtx) string {
	allRefs := append([]string{}, branchCtx.getAddOutputRefs()...)
	allRefs = append(allRefs, branchCtx.getAddDataOutputRefs()...)
	if len(allRefs) == 0 {
		return branchCtx.emit(makeLoadConstString(""))
	}
	if len(allRefs) == 1 {
		return allRefs[0]
	}
	accumulated := allRefs[0]
	for i := 1; i < len(allRefs); i++ {
		accumulated = branchCtx.emit(makeCall("cat", []string{accumulated, allRefs[i]}))
	}
	return accumulated
}

// branchOutputRejectionReason returns why an `if` whose arms declare outputs
// cannot be represented — or "" when it can. The result is the reason clause
// the diagnostic embeds.
//
// An `if` expression carries exactly ONE value, and when an arm emits an output
// that value is already spoken for: it is the output bytes the continuation
// hash consumes (appendBranchOutputConcat). Anything ELSE the arm leaves behind
// breaks one of two invariants that nothing downstream enforces:
//
//	INV-A  the parent registers the if-expression's value as the branch's
//	       contribution to the continuation hash, so "the branch's output
//	       bytes" really means "whatever the arm's LAST binding is". A binding
//	       that lands after the output — a rebound local, a property write —
//	       silently replaces the serialized output with an unrelated value,
//	       and the residue drain then physically drops the real output because
//	       it is no longer on top.
//	INV-B  an arm that emits an output AND leaves any other slot the parent
//	       can still name — a property write anywhere in the arm, or a rebound
//	       local that is still read after the `if` — leaves 2+ results against
//	       the ONE stackMap name the stack lowerer registers, desyncing the
//	       parent stack by a slot from there on. The residue drain cannot save
//	       it: it filters BY NAME and those names are all pre-`if` names.
//
// Neither is visible off-chain, so both shipped as permanently unspendable
// locking scripts. Refuse at compile time rather than emit one. See
// packages/runar-testing/src/__tests__/branch-output-terminal-value-vm.test.ts
// for the real-Script-VM proof of each shape.
//
// The clauses are checked in a fixed order so all seven tiers report the same
// reason for a source that trips more than one.
func branchOutputRejectionReason(
	thenCtx, elseCtx *lowerCtx,
	thenOutputBytes, elseOutputBytes string,
	mergedLocals []string,
	readsAfter map[string]bool,
) string {
	// 1. Two or more merged locals: normalising them would need a multi-result
	//    `if` node, and the arms' single value is already the output concat.
	if len(mergedLocals) >= 2 {
		return fmt.Sprintf("merges %d local variables (%s)",
			len(mergedLocals), strings.Join(mergedLocals, ", "))
	}

	// 2. INV-A: the arm's terminal binding must BE its output bytes.
	labels := []string{"then", "else"}
	branches := []*lowerCtx{thenCtx, elseCtx}
	outputBytes := []string{thenOutputBytes, elseOutputBytes}
	for i, branchCtx := range branches {
		if len(branchCtx.bindings) == 0 ||
			branchCtx.bindings[len(branchCtx.bindings)-1].Name != outputBytes[i] {
			return fmt.Sprintf("continues past its output in the %s-branch", labels[i])
		}
	}

	// 3. INV-B: a property write leaves a slot the parent can still name,
	//    wherever in the arm it sits.
	var writtenProps []string
	seenProps := map[string]bool{}
	for _, branchCtx := range branches {
		branchCtx.collectUpdatedProps(branchCtx.bindings, seenProps, &writtenProps)
	}
	if len(writtenProps) > 0 {
		return fmt.Sprintf("assigns contract properties (%s) inside the branch",
			strings.Join(writtenProps, ", "))
	}

	// 4. INV-B: a rebound local that survives the `if` is protected from being
	//    rolled away, so the arm ends one slot deeper than lowerIf accounts for.
	var liveMerged []string
	for _, name := range mergedLocals {
		if readsAfter[sourceLocalName(name)] {
			liveMerged = append(liveMerged, name)
		}
	}
	if len(liveMerged) > 0 {
		return fmt.Sprintf("reassigns local variables read after it (%s)",
			strings.Join(liveMerged, ", "))
	}

	return ""
}

// collectUpdatedProps appends every property name an ANF binding list assigns,
// including the ones nested inside an `if` arm or a `loop` body — a nested
// write is just as much a named slot the enclosing arm leaves behind — and the
// ones a private method called from it makes, itself or through the methods it
// calls. Stack lowering inlines that method into the arm, so its writes are
// slots of the arm too: left out of the declared results, the trim to them
// dropped the new value and the continuation committed to the old one.
func (ctx *lowerCtx) collectUpdatedProps(bindings []ir.ANFBinding, seen map[string]bool, out *[]string) {
	for _, binding := range bindings {
		switch binding.Value.Kind {
		case "update_prop":
			if !seen[binding.Value.Name] {
				seen[binding.Value.Name] = true
				*out = append(*out, binding.Value.Name)
			}
		case "if":
			ctx.collectUpdatedProps(binding.Value.Then, seen, out)
			ctx.collectUpdatedProps(binding.Value.Else, seen, out)
		case "loop":
			ctx.collectUpdatedProps(binding.Value.Body, seen, out)
		case "method_call":
			written := ctx.sideEffects[binding.Value.Method].WrittenProps
			for _, p := range ctx.contract.Properties {
				if written[p.Name] && !seen[p.Name] {
					seen[p.Name] = true
					*out = append(*out, p.Name)
				}
			}
		}
	}
}

func (ctx *lowerCtx) lowerForStatement(stmt ForStmt, readsAfter map[string]bool) {
	// Resolve the loop's compile-time shape: start value, step direction, and
	// iteration count. Rúnar requires bounded loops, so all three must be
	// statically determinable (issue #121).
	start, step, count := extractLoopShape(stmt)

	// N-202: bound the PRODUCT along the nesting path, not just this loop.
	// extractLoopShape already capped count at ir.MaxLoopCount, and the
	// enclosing product was capped the same way one level up, so this cannot
	// overflow.
	totalLoopCount := ctx.enclosingLoopCount * count
	if totalLoopCount > ir.MaxLoopCount {
		panic(fmt.Sprintf(
			"For loop unrolls to %d iterations nested inside an enclosing loop of total count %d, "+
				"producing %d total iterations, exceeding the maximum loop count of %d.",
			count, ctx.enclosingLoopCount, totalLoopCount, ir.MaxLoopCount,
		))
	}

	// F-0028 backstop. The trip count above comes from the header alone and the
	// iterator is rebound on every lap, so a body write to it would be ignored
	// and the source's skipped lap would still run. The validator refuses this
	// with a location; LowerToANF is exported, so refuse here too.
	if len(findLoopVariableWrites(stmt.Body, stmt.Init.Name)) > 0 {
		panic(LoopVariableReadOnlyMessage(stmt.Init.Name))
	}

	// Lower body into sub-context. The body repeats, so every read anywhere in
	// it is a read that happens after any given statement inside it.
	bodyReads := make(map[string]bool, len(readsAfter))
	for name := range readsAfter {
		bodyReads[name] = true
	}
	for _, s := range stmt.Body {
		collectStatementReads(s, bodyReads)
	}

	bodyCtx := ctx.subContext()
	bodyCtx.enclosingLoopCount = totalLoopCount
	if ctx.isProperty(stmt.Init.Name) {
		bodyCtx.addShadowingLoopVar(stmt.Init.Name)
	}
	// N-046: a loop variable reusing an enclosing binding's name is
	// alpha-renamed in the body's scope (see declareLocal).
	iterVar := bodyCtx.declareLocal(stmt.Init.Name)
	bodyCtx.addLoopVar(stmt.Init.Name)
	bodyCtx.lowerStatementsWithReads(stmt.Body, bodyReads)
	ctx.syncCounter(bodyCtx)
	ctx.requireSameArrayLengths(bodyCtx)

	// F-005 backstop for R-127. An output intrinsic in the body registered its
	// ref on bodyCtx, which is dropped here, so the continuation hash would not
	// commit to that output. Merging the refs cannot work (one body name denotes
	// N unrolled slots), so refuse. The validator's syntactic search misses
	// shapes such as `const xs = [this.addRawOutput(...)]`, and LowerToANF is
	// exported, so this cannot rely on validation having run.
	if len(bodyCtx.getAddOutputRefs()) > 0 || len(bodyCtx.getAddDataOutputRefs()) > 0 {
		panic(loopOutputIntrinsicMsg(firstOutputIntrinsic(bodyCtx.bindings), ""))
	}

	ctx.emit(ir.ANFValue{
		Kind:     "loop",
		Count:    count,
		Body:     bodyCtx.bindings,
		IterVar:  iterVar,
		Start:    start,
		StartRaw: bigIntStartRaw(start),
		Step:     step,
	})
}

// firstOutputIntrinsic names the source intrinsic of the first output node in
// bindings (searching nested if/loop bodies), for the F-005 refusal.
func firstOutputIntrinsic(bindings []ir.ANFBinding) string {
	for _, b := range bindings {
		switch b.Value.Kind {
		case "add_output":
			return "addOutput"
		case "add_raw_output":
			return "addRawOutput"
		case "add_data_output":
			return "addDataOutput"
		case "if":
			if name := firstOutputIntrinsic(b.Value.Then); name != "" {
				return name
			}
			if name := firstOutputIntrinsic(b.Value.Else); name != "" {
				return name
			}
		case "loop":
			if name := firstOutputIntrinsic(b.Value.Body); name != "" {
				return name
			}
		}
	}
	return "addOutput"
}

// extractLoopShape resolves a for-statement's compile-time loop shape (issue
// #121): the iterator start value, step direction (+1/-1), and iteration count.
//
// Supports counting-up and counting-down loops:
//
//	for (let i = 0n; i < 10n; i++)  -> start 0, step +1, count 10
//	for (let i = 1n; i <= 3n; i++)  -> start 1, step +1, count 3
//	for (let i = 3n; i > 0n; i--)   -> start 3, step -1, count 3
//	for (let i = 3n; i >= 1n; i--)  -> start 3, step -1, count 3
//
// The loop is unrolled `count` times; on iteration i the iterator holds
// `start + i*step`. Start and bound must be compile-time integer literals; in
// the normal pipeline the validate pass rejects non-literal bounds first, so
// these panics guard callers that lower without validating.
func extractLoopShape(stmt ForStmt) (*big.Int, int, int) {
	start := extractBigIntValue(stmt.Init.Init)
	if start == nil {
		panic("Cannot determine loop start at compile time. For-loop iterators must start at an integer literal.")
	}

	bin, ok := stmt.Condition.(BinaryExpr)
	if !ok {
		panic("Cannot determine loop bound at compile time. For-loop bounds must be integer literals.")
	}
	// W4 backstop. The user-facing refusal lives in the validator, which is
	// where a located diagnostic belongs -- but ANF lowering is reachable
	// without it, and then the count would come from `bound - start` while the
	// condition tested something else entirely: `i + 1n < 2n` runs once in the
	// source language and twice here.
	if id, isIdent := bin.Left.(Identifier); !isIdent || id.Name != stmt.Init.Name {
		panic("For loop condition must compare the loop variable '" + stmt.Init.Name +
			"' to a compile-time constant; the left-hand side is not the iterator, so the " +
			"unrolled trip count would not be the one the source asks for.")
	}
	bound := extractBigIntValue(bin.Right)
	if bound == nil {
		panic("Cannot determine loop bound at compile time. For-loop bounds must be integer literals.")
	}

	step := extractLoopStep(stmt)

	// Count = number of iterations before the condition first turns false.
	var count *big.Int
	if step == 1 {
		switch bin.Op {
		case "<":
			count = new(big.Int).Sub(bound, start)
		case "<=":
			count = new(big.Int).Add(new(big.Int).Sub(bound, start), big.NewInt(1))
		default:
			panic(fmt.Sprintf("For loop counting up (i++) must use '<' or '<=' (got '%s').", bin.Op))
		}
	} else {
		switch bin.Op {
		case ">":
			count = new(big.Int).Sub(start, bound)
		case ">=":
			count = new(big.Int).Add(new(big.Int).Sub(start, bound), big.NewInt(1))
		default:
			panic(fmt.Sprintf("For loop counting down (i--) must use '>' or '>=' (got '%s').", bin.Op))
		}
	}

	// Narrow the iteration count only AFTER range-checking the *big.Int.
	// `int(count.Int64())` truncates modulo 2^64, so a bound of 2^63 used to
	// yield a negative count (loop body silently dropped), 2^64+10 used to
	// yield 10 (a script of the wrong length, no diagnostic), and 10^20 used
	// to yield ~7.77e18 (unbounded-memory unrolling). CL-BUG-127.
	n := 0
	if count.Sign() > 0 {
		n = ir.MustIntValueExact(count, "for loop iteration count")
		// ir.MaxLoopCount already bounds loop counts arriving on the `--ir`
		// input path; a loop written in source deserves the same ceiling.
		// Without it an in-int64 bound like 10^18 still wedges the unroller.
		if n > ir.MaxLoopCount {
			panic(fmt.Sprintf(
				"For loop unrolls to %d iterations, exceeding the maximum loop count of %d.",
				n, ir.MaxLoopCount,
			))
		}
	}
	return start, step, n
}

// extractLoopStep determines the iterator step direction (+1/-1) from the
// for-statement's update clause, falling back to the condition direction. Only
// unit steps are supported (issue #121).
func extractLoopStep(stmt ForStmt) int {
	if u, ok := stmt.Update.(ExpressionStmt); ok {
		switch u.Expr.(type) {
		case IncrementExpr:
			return 1
		case DecrementExpr:
			return -1
		}
	}
	// `i += 1` / `i -= 1` reach the AST as `i = i + 1` / `i = i - 1` (zig,
	// java and go surfaces). Read the direction off the operator rather than
	// guessing it from the comparison: `while (i < 3) : (i -= 1)` never
	// terminates in the source, and taking the sign from `<` compiled it as an
	// upward three-lap loop. With the operator's sign the count computation
	// refuses the mismatch ("counting down (i--) must use '>' or '>='"), as
	// it does for `i--` under `<` and as the Rust (R-029) and Zig tiers
	// already did (F-0053).
	if a, ok := stmt.Update.(AssignmentStmt); ok {
		if bin, ok := a.Value.(BinaryExpr); ok {
			switch bin.Op {
			case "+":
				return 1
			case "-":
				return -1
			}
		}
	}
	// Fall back to the comparison direction for the effect-free no-op sentinel
	// a while-shaped frontend synthesizes when the source carries no continue
	// expression: `<`/`<=` counts up, `>`/`>=` counts down.
	if bin, ok := stmt.Condition.(BinaryExpr); ok {
		if bin.Op == ">" || bin.Op == ">=" {
			return -1
		}
	}
	return 1
}

// bigIntStartRaw encodes a loop iterator start value into the raw JSON form the
// loop ANF node emits (issue #121), mirroring the load_const bigint encoding.
func bigIntStartRaw(val *big.Int) json.RawMessage {
	return ir.BigIntToRawJSON(val)
}

func extractBigIntValue(expr Expression) *big.Int {
	switch e := expr.(type) {
	case BigIntLiteral:
		return new(big.Int).Set(e.Value)
	case UnaryExpr:
		if e.Op == "-" {
			inner := extractBigIntValue(e.Operand)
			if inner != nil {
				return new(big.Int).Neg(inner)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Expression lowering (the core ANF conversion)
//
// Matches the TypeScript lowerExprToRef exactly.
// ---------------------------------------------------------------------------

func (ctx *lowerCtx) lowerExprToRef(expr Expression) string {
	switch e := expr.(type) {
	case BigIntLiteral:
		return ctx.emit(makeLoadConstInt(e.Value))

	case BoolLiteral:
		return ctx.emit(makeLoadConstBool(e.Value))

	case ByteStringLiteral:
		return ctx.emit(makeLoadConstString(e.Value))

	case Identifier:
		return ctx.lowerIdentifier(e)

	case PropertyAccessExpr:
		// Explicit `this.x`: a real contract property always wins, even when a
		// method param shares the name (issue #130). Now that declared params
		// are registered, the isParam branch below must not shadow a stored
		// property.
		if ctx.isProperty(e.Property) {
			return ctx.emit(ir.ANFValue{Kind: "load_prop", Name: e.Property})
		}
		// this.txPreimage in StatefulSmartContract -> load_param (it's an
		// implicit injected param, not a stored property).
		if ctx.isParam(e.Property) {
			return ctx.emit(ir.ANFValue{Kind: "load_param", Name: e.Property})
		}
		// this.x -> load_prop
		return ctx.emit(ir.ANFValue{Kind: "load_prop", Name: e.Property})

	case MemberExpr:
		return ctx.lowerMemberExpr(e)

	case BinaryExpr:
		// NEW-014: && and || SHORT-CIRCUIT. They desugar to the ternary, which
		// stack lowering already emits as real OP_IF / OP_ELSE control flow:
		//
		//     a && b   ==>   a ? b : false
		//     a || b   ==>   a ? true : b
		//
		// They used to lower to bin_op, i.e. OP_BOOLAND / OP_BOOLOR — binary
		// stack ops, so BOTH operands were pushed and therefore both
		// evaluated. spec/semantics.md §3.7 licensed that with "This is safe
		// in Rúnar because all expressions are pure (no side effects beyond
		// assert)". Purity is not TOTALITY: the same document's §10 and §11.3
		// list division by zero as a runtime failure, and OP_SPLIT /
		// OP_NUM2BIN abort out of range. Evaluating the operand the source
		// skipped therefore aborted the script, and the ordinary defensive
		// guard —
		//
		//     assert(d === 0n || (100n / d) > 1n);
		//
		// — compiled to a locking script the chain rejects for exactly the
		// input the guard exists to protect, while the AST interpreter (which
		// short-circuits, like every surface syntax the frontends accept)
		// reported success. §3.9 already specifies the ternary's untaken arm
		// as unevaluated, so laziness was already in the language; && / ||
		// were the sole eager outlier.
		//
		// Only SOURCE-level && / || desugar here. The compiler still
		// synthesises bin_op && / || internally to fold if/else-chain guard
		// conditions; those operands are already-bound refs to plain
		// comparison results, so they cannot abort and stay on the cheap
		// opcodes.
		if e.Op == "&&" || e.Op == "||" {
			constant := BoolLiteral{Value: e.Op == "||"}
			t := TernaryExpr{Condition: e.Left}
			if e.Op == "||" {
				t.Consequent = constant
				t.Alternate = e.Right
			} else {
				t.Consequent = e.Right
				t.Alternate = constant
			}
			return ctx.lowerTernaryExpr(t)
		}

		ctx.refuseReadBeforeIncrement([]Expression{e.Left, e.Right})
		leftRef := ctx.lowerExprToRef(e.Left)
		rightRef := ctx.lowerExprToRef(e.Right)

		// D12 FE-F1: `+` (OP_CAT / OP_ADD), `===` / `!==` (OP_EQUAL /
		// OP_NUMEQUAL) and `& | ^` (byte string vs number) are lowered from
		// the operand family the TYPE CHECKER resolved and recorded on the
		// node — never from a guess.
		resultType := ""
		if isTypedBinaryOp(e.Op) && requireOperandType(e.Op, e.OperandType) == OperandBytes {
			resultType = "bytes"
		}

		return ctx.emit(ir.ANFValue{Kind: "bin_op", Op: e.Op, Left: leftRef, Right: rightRef, ResultType: resultType})

	case UnaryExpr:
		operandRef := ctx.lowerExprToRef(e.Operand)
		unaryValue := ir.ANFValue{Kind: "unary_op", Op: e.Op, Operand: operandRef}
		// D12 FE-F1: see BinaryExpr above.
		if e.Op == "~" && requireOperandType("~", e.OperandType) == OperandBytes {
			unaryValue.ResultType = "bytes"
		}
		return ctx.emit(unaryValue)

	case CallExpr:
		return ctx.lowerCallExpr(e)

	case TernaryExpr:
		return ctx.lowerTernaryExpr(e)

	case IndexAccessExpr:
		ctx.refuseReadBeforeIncrement([]Expression{e.Object, e.Index})
		objRef := ctx.lowerExprToRef(e.Object)
		indexRef := ctx.lowerExprToRef(e.Index)
		return ctx.emit(makeCall("__array_access", []string{objRef, indexRef}))

	case IncrementExpr:
		return ctx.lowerIncrementExpr(e, false)

	case DecrementExpr:
		return ctx.lowerDecrementExpr(e, false)

	case ArrayLiteralExpr:
		ctx.refuseReadBeforeIncrement(e.Elements)
		elementRefs := make([]string, len(e.Elements))
		for i, elem := range e.Elements {
			elementRefs[i] = ctx.lowerExprToRef(elem)
		}
		return ctx.emit(ir.ANFValue{Kind: "array_literal", Elements: elementRefs})
	}

	// F-0529: a missing expression, or a kind this pass does not know, used to
	// become the number 0.
	panic(fmt.Sprintf("ANF lowering: cannot lower an expression of type %T", expr))
}

// lowerIdentifier matches the TS reference's lowerIdentifier exactly:
// 1. 'this' -> load_const "@this"
// 2. isParam(name) -> load_param (but isParam always false since addParam never called)
// 3. isLocal(name) -> return name directly (reference the local variable)
// 4. isProperty(name) -> load_prop
// 5. default -> load_param
func (ctx *lowerCtx) lowerIdentifier(id Identifier) string {
	name := id.Name

	// 'this' is not a value in ANF
	if name == "this" {
		return ctx.emit(makeLoadConstString("@this"))
	}

	// An array local bound element by element is rebuilt where it is read.
	if array, ok := ctx.scalarArrayOf(id); ok {
		return ctx.emit(ir.ANFValue{Kind: "array_literal", Elements: ctx.arrayElementRefs(array)})
	}

	// N-046 / N-047: a declaration that shadowed an enclosing binding is the
	// innermost binding of its name, ahead of params and param aliases. A
	// renamed loop variable is not a local; it is read with load_param like
	// every loop variable.
	if renamed, ok := ctx.scopeRenames[name]; ok {
		if ctx.isLocal(renamed) {
			if alias := ctx.getLocalAlias(renamed); alias != "" {
				return alias
			}
			return renamed
		}
		return ctx.emit(ir.ANFValue{Kind: "load_param", Name: renamed})
	}

	// Param alias takes precedence over normal param lookup. Set when a
	// private method's body is being inlined into this context — the
	// private's param names map to the caller's arg refs.
	if alias, ok := ctx.getParamAlias(name); ok {
		return alias
	}

	// Check if it's a registered parameter (e.g. txPreimage in StatefulSmartContract)
	if ctx.isParam(name) {
		return ctx.emit(ir.ANFValue{Kind: "load_param", Name: ctx.paramSlot(name)})
	}

	// Check if it's a local variable -- reference it directly
	// (or use its alias if reassigned by an if-statement)
	local := ctx.localName(name)
	if ctx.isLocal(local) {
		if alias := ctx.getLocalAlias(local); alias != "" {
			return alias
		}
		return local
	}

	// N-016: a loop variable named like a property is the loop variable, not
	// the property (it used to fall through to load_prop below).
	if ctx.shadowingLoopVars[name] {
		return ctx.emit(ir.ANFValue{Kind: "load_param", Name: local})
	}

	// Check if it's a contract property
	if ctx.isProperty(name) {
		return ctx.emit(ir.ANFValue{Kind: "load_prop", Name: name})
	}

	// Default: treat as parameter (this is how params get loaded lazily)
	return ctx.emit(ir.ANFValue{Kind: "load_param", Name: name})
}

func (ctx *lowerCtx) lowerMemberExpr(e MemberExpr) string {
	// this.x -> load_prop
	if id, ok := e.Object.(Identifier); ok && id.Name == "this" {
		return ctx.emit(ir.ANFValue{Kind: "load_prop", Name: e.Property})
	}

	// SigHash.ALL etc. -> load constant
	if id, ok := e.Object.(Identifier); ok && id.Name == "SigHash" {
		sigHashValues := map[string]int64{
			"ALL":          0x01,
			"NONE":         0x02,
			"SINGLE":       0x03,
			"FORKID":       0x40,
			"ANYONECANPAY": 0x80,
		}
		if val, ok := sigHashValues[e.Property]; ok {
			return ctx.emit(makeLoadConstInt(big.NewInt(val)))
		}
	}

	// General member access
	objRef := ctx.lowerExprToRef(e.Object)
	return ctx.emit(ir.ANFValue{Kind: "method_call", Object: objRef, Method: e.Property})
}

func (ctx *lowerCtx) lowerCallExpr(e CallExpr) string {
	callee := e.Callee
	ctx.refuseReadBeforeIncrement(e.Args)
	ctx.refuseReadBeforeIncrement(flattenAddOutputArgs(e.Args))

	// `toByteString('<hex>')` IS the ByteStringLiteral production -- see
	// spec/grammar.md section 11:
	//
	//     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
	//
	// so it must reach the IR as a literal, indistinguishable from the bare
	// `'<hex>'` spelling the other surfaces use. Lowering it to a `toByteString`
	// call node instead made the `.runar.rs` surface -- where a bare literal is
	// not valid Rust and this wrapper is the ONLY spelling that is both valid
	// Rust and valid Rúnar -- unable to match the one `expected-ir.json` every
	// format is compared against.
	//
	// Literal argument only. `toByteString(x)` for a non-literal `x` is not this
	// production; it stays an identity-cast call node (the typechecker types it
	// ByteString -> ByteString and stack lowering already treats it as a no-op),
	// so its behaviour is unchanged.
	if id, ok := callee.(Identifier); ok && id.Name == "toByteString" && len(e.Args) == 1 {
		if lit, isLit := e.Args[0].(ByteStringLiteral); isLit {
			return ctx.lowerExprToRef(lit)
		}
	}

	// super(...) call
	if id, ok := callee.(Identifier); ok && id.Name == "super" {
		argRefs := ctx.lowerArgs(e.Args)
		return ctx.emit(makeCall("super", argRefs))
	}

	// assert(expr)
	if id, ok := callee.(Identifier); ok && id.Name == "assert" {
		if len(e.Args) >= 1 {
			valueRef := ctx.lowerExprToRef(e.Args[0])
			return ctx.emit(makeAssert(valueRef))
		}
		falseRef := ctx.emit(makeLoadConstBool(false))
		return ctx.emit(makeAssert(falseRef))
	}

	// checkPreimage(preimage)
	if id, ok := callee.(Identifier); ok && id.Name == "checkPreimage" {
		if len(e.Args) >= 1 {
			preimageRef := ctx.lowerExprToRef(e.Args[0])
			cp := ir.ANFValue{Kind: "check_preimage", Preimage: preimageRef}
			// Issue #123: honour the method's declared @sighash on manual calls.
			if ctx.sighashFlag != nil {
				cp.SighashFlag = *ctx.sighashFlag
			}
			cp.BindingVariant = ctx.bindingVariant
			return ctx.emit(cp)
		}
	}

	// extractPrevOutputScript(inputIndex_literal, expectedScriptHash) -> ByteString
	// extractPrevOutputScript(inputIndex_literal, expectedScriptPrefixHash, prefixLen_literal) -> ByteString
	//
	// Witness-bridge sugar (BSVM Phase 13). Auto-injects a hidden method
	// parameter named `_prevOutScript_<inputIndex>` (one per distinct index
	// in the method body), emits a hash assertion, and returns the witness
	// ref for caller substring extraction.
	//
	// 2-arg form: hash256(witness) === expectedScriptHash. Pins the full
	//   prev-output script byte-for-byte. Use when the prev-output is a
	//   single fixed-shape contract (e.g. bridge.runar.go pattern).
	// 3-arg form: hash256(substr(witness, 0, prefixLen)) ===
	//   expectedScriptPrefixHash. Pins the policy prefix only, leaving the
	//   pushdata tail free to vary. Required for the intent-template
	//   matching use case where each successor intent UTXO has a unique
	//   tail (BSVM Mode 3 permissionless step-in).
	if id, ok := callee.(Identifier); ok && id.Name == "extractPrevOutputScript" {
		// GK-GAP-013: typecheck refuses these shapes first; LowerToANF is a
		// public entry point, so refuse here too rather than emit an empty
		// constant in place of the hash assertion.
		if len(e.Args) != 2 && len(e.Args) != 3 {
			panic(fmt.Sprintf("extractPrevOutputScript: expected 2 or 3 arguments, got %d", len(e.Args)))
		}
		idxLit, ok := e.Args[0].(BigIntLiteral)
		if !ok || idxLit.Value == nil {
			panic("extractPrevOutputScript: inputIndex must be a bigint literal")
		}
		idx := ir.MustIntValueExact(idxLit.Value, "extractPrevOutputScript: input index")
		paramName := fmt.Sprintf("_prevOutScript_%d", idx)
		ctx.methodScope.recordAutoInjectedParam(paramName, "ByteString")
		ctx.addParam(paramName)
		witnessRef := ctx.emit(ir.ANFValue{Kind: "load_param", Name: paramName})
		expectedHashRef := ctx.lowerExprToRef(e.Args[1])

		// Determine which bytes to hash: full witness (2-arg) or
		// prefix (3-arg). The substr happens at script-execution time;
		// the literal prefixLen is baked into the emitted Stack-IR.
		var bytesToHashRef string
		if len(e.Args) == 3 {
			prefixLenLit, ok := e.Args[2].(BigIntLiteral)
			if !ok || prefixLenLit.Value == nil {
				panic("extractPrevOutputScript: prefixLen must be a bigint literal")
			}
			zeroRef := ctx.emit(makeLoadConstInt(big.NewInt(0)))
			prefixLenRef := ctx.emit(makeLoadConstInt(new(big.Int).Set(prefixLenLit.Value)))
			bytesToHashRef = ctx.emit(makeCall("substr", []string{witnessRef, zeroRef, prefixLenRef}))
		} else {
			bytesToHashRef = witnessRef
		}

		actualHashRef := ctx.emit(makeCall("hash256", []string{bytesToHashRef}))
		eqRef := ctx.emit(ir.ANFValue{
			Kind: "bin_op", Op: "===",
			Left: actualHashRef, Right: expectedHashRef,
			ResultType: "bytes",
		})
		ctx.emit(makeAssert(eqRef))
		return witnessRef
	}

	// requireOutputP2PKH(outputIndex_literal, pubkeyHash, amount) -> void.
	// Asserts that the tx's output at outputIndex is a standard P2PKH paying
	// `amount` satoshis to `pubkeyHash`. Auto-injects `_serialisedOutputs`
	// (once per method) and emits hash256(serialisedOutputs) ==
	// extractOutputHash(txPreimage) the first time the intrinsic is called
	// on a given CONTROL-FLOW PATH. A later call on the same path skips the
	// commitment (already established there) and emits only the per-output
	// substring assertion; a call on a path the commitment does not dominate
	// emits its own (R-072 — the substring assertion alone only constrains the
	// spender-supplied witness, not the transaction).
	//
	// v1 assumes all outputs in the serialised set are exactly 34 bytes
	// (8-byte LE amount ‖ 0x19 length ‖ 25-byte P2PKH script). Byte offset
	// of output i is i*34. If the method also calls c.AddDataOutput(...)
	// the assumption breaks (variable-length OP_RETURN) — typecheck
	// rejects that mix; see checkMethod in typecheck.go (Crit-3).
	if id, ok := callee.(Identifier); ok && id.Name == "requireOutputP2PKH" {
		// GK-GAP-013: refuse, never emit an empty constant in place of the pin.
		if len(e.Args) != 3 {
			panic(fmt.Sprintf("requireOutputP2PKH: expected 3 arguments, got %d", len(e.Args)))
		}
		idxLit, ok := e.Args[0].(BigIntLiteral)
		if !ok || idxLit.Value == nil {
			panic("requireOutputP2PKH: outputIndex must be a bigint literal")
		}
		idx := ir.MustIntValueExact(idxLit.Value, "requireOutputP2PKH: output index")
		// W2 backstop. The user-facing refusal lives in the typechecker, where a
		// diagnostic carries a source location -- but ANF lowering is reachable from
		// callers that run no typechecker, and R-012 is this repo's standing lesson about
		// a security check that lives in exactly one pass. Unreachable in the normal
		// pipeline: typecheck answers first.
		if idx != 0 {
			panic(fmt.Sprintf("requireOutputP2PKH: outputIndex must be 0; got %d. The emitted assertion reads output i at byte offset i*34, which is an output boundary only if every earlier output is exactly 34 bytes -- an attacker sizes output 0 freely and can put the expected P2PKH bytes inside its OP_RETURN payload at that offset.", idx))
		}

		ctx.methodScope.recordAutoInjectedParam("_serialisedOutputs", "ByteString")
		ctx.addParam("_serialisedOutputs")

		// Emit the hashOutputs(preimage) commitment once per control-flow path
		// (R-072 — see lowerCtx.didEmitHashOutputsCheck).
		if !ctx.didEmitHashOutputsCheck {
			ctx.didEmitHashOutputsCheck = true
			serialisedRef := ctx.emit(ir.ANFValue{Kind: "load_param", Name: "_serialisedOutputs"})
			actualOutHashRef := ctx.emit(makeCall("hash256", []string{serialisedRef}))
			preimageRef := ctx.emit(ir.ANFValue{Kind: "load_param", Name: "txPreimage"})
			expectedOutHashRef := ctx.emit(makeCall("extractOutputHash", []string{preimageRef}))
			hashEqRef := ctx.emit(ir.ANFValue{
				Kind: "bin_op", Op: "===",
				Left: actualOutHashRef, Right: expectedOutHashRef,
				ResultType: "bytes",
			})
			ctx.emit(makeAssert(hashEqRef))
		}

		// Lower the user-supplied args (pubkeyHash, amount).
		pubkeyHashRef := ctx.lowerExprToRef(e.Args[1])
		amountRef := ctx.lowerExprToRef(e.Args[2])

		// Construct expected P2PKH output bytes:
		//   <amount: 8-byte LE> ‖ 0x19 0x76 0xa9 0x14 ‖ <pubkeyHash: 20 bytes> ‖ 0x88 0xac
		eightRef := ctx.emit(makeLoadConstInt(big.NewInt(8)))
		amountBytesRef := ctx.emit(makeCall("num2bin", []string{amountRef, eightRef}))
		// 0x19 0x76 0xa9 0x14 — script length byte + OP_DUP OP_HASH160 OP_PUSH20
		prefixRef := ctx.emit(makeLoadConstString("1976a914"))
		// 0x88 0xac — OP_EQUALVERIFY OP_CHECKSIG
		suffixRef := ctx.emit(makeLoadConstString("88ac"))
		cat1Ref := ctx.emit(makeCall("cat", []string{amountBytesRef, prefixRef}))
		cat2Ref := ctx.emit(makeCall("cat", []string{cat1Ref, pubkeyHashRef}))
		expectedOutputRef := ctx.emit(makeCall("cat", []string{cat2Ref, suffixRef}))

		// Substring extract at idx*34 length 34, assert equal.
		serialisedRef := ctx.emit(ir.ANFValue{Kind: "load_param", Name: "_serialisedOutputs"})
		offsetRef := ctx.emit(makeLoadConstInt(big.NewInt(int64(idx) * 34)))
		lengthRef := ctx.emit(makeLoadConstInt(big.NewInt(34)))
		extractedRef := ctx.emit(makeCall("substr", []string{serialisedRef, offsetRef, lengthRef}))
		outEqRef := ctx.emit(ir.ANFValue{
			Kind: "bin_op", Op: "===",
			Left: extractedRef, Right: expectedOutputRef,
			ResultType: "bytes",
		})
		return ctx.emit(makeAssert(outEqRef))
	}

	// continuationAmount() -> bigint. F-024 (R14): a read-only view of the
	// auto-injected `_newAmount` witness. It exists only in a public
	// StatefulSmartContract method that continues through the default
	// single-output continuation; anywhere else (private helpers, terminal
	// methods, addOutput methods) it is refused. Mirrors 04-anf-lower.ts.
	if id, ok := callee.(Identifier); ok && id.Name == "continuationAmount" {
		if !ctx.isParam("_newAmount") {
			panic(ContinuationAmountUnavailable)
		}
		return ctx.emit(ir.ANFValue{Kind: "load_param", Name: "_newAmount"})
	}

	// currentBlockHeight() -> bigint. Desugars to extractLocktime(this.txPreimage)
	// AND pins the locktime domain at the use site (an nLockTime >= 500000000
	// is a Unix timestamp). One pin per call; emission order matches
	// 04-anf-lower.ts byte for byte. The value is the extractLocktime binding.
	// Only valid in StatefulSmartContract methods (typecheck enforces).
	// The preimage resolves as `this.txPreimage` does here: load_param in a
	// public method, load_prop in a private helper (an inlined helper's
	// load_param is its own last use of the caller's preimage and consumed it).
	if id, ok := callee.(Identifier); ok && id.Name == "currentBlockHeight" {
		preimageKind := "load_prop"
		if ctx.isParam("txPreimage") {
			preimageKind = "load_param"
		}
		preimageRef := ctx.emit(ir.ANFValue{Kind: preimageKind, Name: "txPreimage"})
		heightRef := ctx.emit(makeCall("extractLocktime", []string{preimageRef}))
		thresholdRef := ctx.emit(makeLoadConstInt(big.NewInt(500000000)))
		inDomainRef := ctx.emit(ir.ANFValue{Kind: "bin_op", Op: "<", Left: heightRef, Right: thresholdRef})
		ctx.emit(makeAssert(inDomainRef))
		return heightRef
	}

	// this.addOutput(satoshis, val1, val2, ...) -> special node.
	// Mirrors flattenAddOutputArgs in 04-anf-lower.ts: when addOutput is
	// called as `this.addOutput(satoshis, .{ v1, v2, ... })` (the surface
	// form Zig / Move tuple syntax produce), unwrap the trailing array
	// literal so each element becomes an individual state value.
	if pa, ok := callee.(PropertyAccessExpr); ok && pa.Property == "addOutput" {
		flatArgs := flattenAddOutputArgs(e.Args)
		argRefs := ctx.lowerArgs(flatArgs)
		satoshis := argRefs[0]
		stateValues := argRefs[1:]
		// D25: a bound contract's hidden last state field is the spent outpoint.
		if ctx.bindsOutpoint() {
			stateValues = append(append([]string{}, stateValues...), emitOutpointBinding(ctx))
		}
		ref := ctx.emit(ir.ANFValue{Kind: "add_output", Satoshis: satoshis, StateValues: stateValues, Preimage: ""})
		ctx.addOutputRef(ref)
		return ref
	}
	if me, ok := callee.(MemberExpr); ok {
		if id, ok := me.Object.(Identifier); ok && id.Name == "this" && me.Property == "addOutput" {
			flatArgs := flattenAddOutputArgs(e.Args)
			argRefs := ctx.lowerArgs(flatArgs)
			satoshis := argRefs[0]
			stateValues := argRefs[1:]
			// D25: a bound contract's hidden last state field is the spent outpoint.
			if ctx.bindsOutpoint() {
				stateValues = append(append([]string{}, stateValues...), emitOutpointBinding(ctx))
			}
			ref := ctx.emit(ir.ANFValue{Kind: "add_output", Satoshis: satoshis, StateValues: stateValues, Preimage: ""})
			ctx.addOutputRef(ref)
			return ref
		}
	}

	// this.addRawOutput(satoshis, scriptBytes) -> special node
	if pa, ok := callee.(PropertyAccessExpr); ok && pa.Property == "addRawOutput" {
		argRefs := ctx.lowerArgs(e.Args)
		satoshis := argRefs[0]
		scriptBytes := argRefs[1]
		ref := ctx.emit(ir.ANFValue{Kind: "add_raw_output", Satoshis: satoshis, ScriptBytes: scriptBytes})
		ctx.addOutputRef(ref)
		return ref
	}
	if me, ok := callee.(MemberExpr); ok {
		if id, ok := me.Object.(Identifier); ok && id.Name == "this" && me.Property == "addRawOutput" {
			argRefs := ctx.lowerArgs(e.Args)
			satoshis := argRefs[0]
			scriptBytes := argRefs[1]
			ref := ctx.emit(ir.ANFValue{Kind: "add_raw_output", Satoshis: satoshis, ScriptBytes: scriptBytes})
			ctx.addOutputRef(ref)
			return ref
		}
	}

	// this.addDataOutput(satoshis, scriptBytes) -> special node. Wire shape
	// is identical to addRawOutput, but the continuation hash includes these
	// AFTER state outputs and BEFORE the change output.
	if pa, ok := callee.(PropertyAccessExpr); ok && pa.Property == "addDataOutput" {
		argRefs := ctx.lowerArgs(e.Args)
		satoshis := argRefs[0]
		scriptBytes := argRefs[1]
		ref := ctx.emit(ir.ANFValue{Kind: "add_data_output", Satoshis: satoshis, ScriptBytes: scriptBytes})
		ctx.addDataOutputRef(ref)
		return ref
	}
	if me, ok := callee.(MemberExpr); ok {
		if id, ok := me.Object.(Identifier); ok && id.Name == "this" && me.Property == "addDataOutput" {
			argRefs := ctx.lowerArgs(e.Args)
			satoshis := argRefs[0]
			scriptBytes := argRefs[1]
			ref := ctx.emit(ir.ANFValue{Kind: "add_data_output", Satoshis: satoshis, ScriptBytes: scriptBytes})
			ctx.addDataOutputRef(ref)
			return ref
		}
	}

	// this.getStateScript()
	if pa, ok := callee.(PropertyAccessExpr); ok && pa.Property == "getStateScript" {
		return ctx.emit(ir.ANFValue{Kind: "get_state_script"})
	}
	if me, ok := callee.(MemberExpr); ok {
		if id, ok := me.Object.(Identifier); ok && id.Name == "this" && me.Property == "getStateScript" {
			return ctx.emit(ir.ANFValue{Kind: "get_state_script"})
		}
	}

	// this.method(...) via PropertyAccessExpr (or inlined if the target
	// is a private method with continuation-relevant side effects).
	if pa, ok := callee.(PropertyAccessExpr); ok {
		argRefs := ctx.lowerArgs(e.Args)
		ctx.checkPrivateCallArity(pa.Property, argRefs)
		if ctx.shouldInlinePrivate(pa.Property) {
			return ctx.inlinePrivateMethodCall(pa.Property, argRefs)
		}
		thisRef := ctx.emit(makeLoadConstString("@this"))
		return ctx.emit(ir.ANFValue{Kind: "method_call", Object: thisRef, Method: pa.Property, Args: argRefs})
	}

	// this.method(...) via MemberExpr
	if me, ok := callee.(MemberExpr); ok {
		if id, ok := me.Object.(Identifier); ok && id.Name == "this" {
			argRefs := ctx.lowerArgs(e.Args)
			ctx.checkPrivateCallArity(me.Property, argRefs)
			if ctx.shouldInlinePrivate(me.Property) {
				return ctx.inlinePrivateMethodCall(me.Property, argRefs)
			}
			thisRef := ctx.emit(makeLoadConstString("@this"))
			return ctx.emit(ir.ANFValue{Kind: "method_call", Object: thisRef, Method: me.Property, Args: argRefs})
		}
	}

	// asm({...}) compiler intrinsic — the parser has already normalised the
	// object-literal argument into three positional args
	// (body, in_arity, out_arity). Lower it to a single opaque raw_script
	// ANF binding; the hex body passes through unchanged. Diagnostics for
	// malformed args were already pushed by the validator — here we
	// defensively coerce missing values to safe defaults.
	if id, ok := callee.(Identifier); ok && id.Name == "asm" {
		bytes := ""
		inArity := 0
		outArity := 1
		if len(e.Args) >= 1 {
			if bs, ok := e.Args[0].(ByteStringLiteral); ok {
				bytes = bs.Value
			}
		}
		if len(e.Args) >= 2 {
			if bi, ok := e.Args[1].(BigIntLiteral); ok && bi.Value != nil {
				inArity = ir.MustIntValueExact(bi.Value, "asm() in_arity")
			}
		}
		if len(e.Args) >= 3 {
			if bi, ok := e.Args[2].(BigIntLiteral); ok && bi.Value != nil {
				outArity = ir.MustIntValueExact(bi.Value, "asm() out_arity")
			}
		}
		return ctx.emit(ir.ANFValue{
			Kind:     "raw_script",
			Bytes:    bytes,
			InArity:  inArity,
			OutArity: outArity,
		})
	}

	// Direct function call: sha256(x), checkSig(sig, pk), etc.
	if id, ok := callee.(Identifier); ok {
		argRefs := ctx.lowerArgs(e.Args)
		// Bare identifier calls that match a private method on the contract
		// (e.g. Move's `require_owner(contract, sig)` which the parser strips
		// to `requireOwner(sig)`) must be routed through the same inlining
		// path as `this.requireOwner(sig)` so downstream stack lowering can
		// inline the body. This keeps .runar.move, .runar.go, and .runar.ts
		// lowering in sync.
		if ctx.isPrivateMethod(id.Name) {
			ctx.checkPrivateCallArity(id.Name, argRefs)
			if ctx.shouldInlinePrivate(id.Name) {
				return ctx.inlinePrivateMethodCall(id.Name, argRefs)
			}
			thisRef := ctx.emit(makeLoadConstString("@this"))
			return ctx.emit(ir.ANFValue{Kind: "method_call", Object: thisRef, Method: id.Name, Args: argRefs})
		}
		return ctx.emit(makeCall(id.Name, argRefs))
	}

	// General call
	calleeRef := ctx.lowerExprToRef(callee)
	argRefs := ctx.lowerArgs(e.Args)
	return ctx.emit(ir.ANFValue{Kind: "method_call", Object: calleeRef, Method: "call", Args: argRefs})
}

func (ctx *lowerCtx) lowerArgs(args []Expression) []string {
	refs := make([]string, len(args))
	for i, arg := range args {
		refs[i] = ctx.lowerExprToRef(arg)
	}
	return refs
}

// lowerTernaryArm lowers one arm of a ternary, guaranteeing the arm ENDS with
// the binding that holds its result.
//
// NEW-016: lowerExprToRef returns an existing ref without emitting anything
// when the arm is a bare identifier — `g ? f : c === 0n` produced `then: []`,
// an if arm with no bindings at all. Stack lowering reads an arm's result off
// its stack effect, so a +0 arm has no result to adopt and the depth reconcile
// padded the shortfall with an EMPTY push. The contract compiled clean, the
// AST interpreter accepted it, and the real engine rejected the spend with
// "OP_VERIFY requires the top stack value to be truthy" over a stack of
// [01, ] — the arm's true replaced by an empty (false) value. An ordinary
// contract deployed to a permanently unspendable UTXO.
//
// Aliasing through load_const "@ref:" — the same idiom `let x = y` and the
// increment/decrement lowerings already use — makes the arm's stack effect +1
// and copies the parent slot instead of trying to move it. The alias is only
// emitted when the result was NOT produced inside the arm, so every arm that
// already ended on its own result keeps its exact bytes.
func (ctx *lowerCtx) lowerTernaryArm(e Expression) {
	ref := ctx.lowerExprToRef(e)
	if len(ctx.bindings) == 0 || ctx.bindings[len(ctx.bindings)-1].Name != ref {
		ctx.emit(makeLoadConstString("@ref:" + ref))
	}
}

func (ctx *lowerCtx) lowerTernaryExpr(e TernaryExpr) string {
	condRef := ctx.lowerExprToRef(e.Condition)

	thenCtx := ctx.subContext()
	thenCtx.lowerTernaryArm(e.Consequent)
	ctx.syncCounter(thenCtx)

	elseCtx := ctx.subContext()
	elseCtx.lowerTernaryArm(e.Alternate)
	ctx.syncCounter(elseCtx)

	// N-049 backstop: an output intrinsic in an arm registered its ref on the
	// arm's sub-context, which is dropped here, so the continuation hash would
	// not commit to that output. LowerToANF is exported, so this cannot rely
	// on validation having run.
	for _, armCtx := range []*lowerCtx{thenCtx, elseCtx} {
		if len(armCtx.getAddOutputRefs()) > 0 || len(armCtx.getAddDataOutputRefs()) > 0 {
			panic(ternaryOutputIntrinsicMsg(firstOutputIntrinsic(armCtx.bindings), ""))
		}
	}

	elseBindings2 := elseCtx.bindings
	if elseBindings2 == nil {
		elseBindings2 = []ir.ANFBinding{}
	}
	return ctx.emit(ir.ANFValue{
		Kind: "if",
		Cond: condRef,
		Then: thenCtx.bindings,
		Else: elseBindings2,
	})
}

func (ctx *lowerCtx) lowerIncrementExpr(e IncrementExpr, valueDiscarded bool) string {
	operandRef := ctx.lowerExprToRef(e.Operand)
	// F-0170: for a local, the operand's ref is the local's own name, which the
	// rebind below makes mean the NEW value. A postfix whose value is used
	// copies the old value to a fresh temp first and yields that temp.
	oldRef := operandRef
	if id, ok := e.Operand.(Identifier); ok && !e.Prefix && !valueDiscarded && operandRef == ctx.localTarget(id.Name) {
		oldRef = ctx.emit(makeLoadConstString("@ref:" + operandRef))
	}
	oneRef := ctx.emit(makeLoadConstInt(big.NewInt(1)))
	result := ctx.emit(ir.ANFValue{Kind: "bin_op", Op: "+", Left: operandRef, Right: oneRef})

	// If the operand is a named variable, update it
	if id, ok := e.Operand.(Identifier); ok {
		ctx.emitNamed(ctx.localTarget(id.Name), makeLoadConstString("@ref:"+result))
	}
	if pa, ok := e.Operand.(PropertyAccessExpr); ok {
		ctx.emit(makeUpdateProp(pa.Property, result))
	}

	if e.Prefix {
		return result
	}
	return oldRef
}

func (ctx *lowerCtx) lowerDecrementExpr(e DecrementExpr, valueDiscarded bool) string {
	operandRef := ctx.lowerExprToRef(e.Operand)
	// F-0170: for a local, the operand's ref is the local's own name, which the
	// rebind below makes mean the NEW value. A postfix whose value is used
	// copies the old value to a fresh temp first and yields that temp.
	oldRef := operandRef
	if id, ok := e.Operand.(Identifier); ok && !e.Prefix && !valueDiscarded && operandRef == ctx.localTarget(id.Name) {
		oldRef = ctx.emit(makeLoadConstString("@ref:" + operandRef))
	}
	oneRef := ctx.emit(makeLoadConstInt(big.NewInt(1)))
	result := ctx.emit(ir.ANFValue{Kind: "bin_op", Op: "-", Left: operandRef, Right: oneRef})

	// If the operand is a named variable, update it
	if id, ok := e.Operand.(Identifier); ok {
		ctx.emitNamed(ctx.localTarget(id.Name), makeLoadConstString("@ref:"+result))
	}
	if pa, ok := e.Operand.(PropertyAccessExpr); ok {
		ctx.emit(makeUpdateProp(pa.Property, result))
	}

	if e.Prefix {
		return result
	}
	return oldRef
}

// ---------------------------------------------------------------------------
// ANFValue constructors — build properly serializable values
// ---------------------------------------------------------------------------

func makeLoadConstInt(val *big.Int) ir.ANFValue {
	// big.Int's default JSON marshaler emits the value as a JSON number,
	// which Go's encoding/json prints in scientific notation for magnitudes
	// > ~1e15 — silently losing precision for 256-bit constants like the
	// secp256k1 group order used in schnorr-zkp's s-bound assert. Emit
	// oversize bigints as a quoted decimal string with the canonical JS
	// BigInt `n` suffix so the IR round-trips losslessly across tiers AND
	// so the consuming IR decoder can distinguish a decimal-encoded big
	// integer from a hex-encoded ByteString literal. The boundary is
	// Number.MAX_SAFE_INTEGER, not int64: a bare JSON number is read as an
	// IEEE-754 double by every JS consumer (and by Go itself when decoding
	// into interface{}), so `9007199254740993` — comfortably inside int64 —
	// still round-trips as `9007199254740992`.
	raw := ir.BigIntToRawJSON(val)
	v := ir.ANFValue{
		Kind:        "load_const",
		RawValue:    raw,
		ConstBigInt: new(big.Int).Set(val),
	}
	if val.IsInt64() {
		i := val.Int64()
		v.ConstInt = &i
	}
	return v
}

func makeLoadConstBool(val bool) ir.ANFValue {
	raw, _ := json.Marshal(val)
	b := val
	return ir.ANFValue{
		Kind:      "load_const",
		RawValue:  raw,
		ConstBool: &b,
	}
}

func makeLoadConstString(val string) ir.ANFValue {
	raw, _ := json.Marshal(val)
	s := val
	return ir.ANFValue{
		Kind:        "load_const",
		RawValue:    raw,
		ConstString: &s,
	}
}

func makeCall(funcName string, args []string) ir.ANFValue {
	return ir.ANFValue{
		Kind: "call",
		Func: funcName,
		Args: args,
	}
}

// ContinuationAmountUnavailable is the one diagnostic every tier emits for a
// misplaced continuationAmount() (F-024 / R14).
const ContinuationAmountUnavailable = "continuationAmount() is only available in a public StatefulSmartContract method whose state " +
	"continues through the default single-output continuation (it mutates state or emits a data " +
	"output, and does not call addOutput/addRawOutput)"

func makeAssert(valueRef string) ir.ANFValue {
	raw, _ := json.Marshal(valueRef)
	return ir.ANFValue{
		Kind:     "assert",
		RawValue: raw,
		ValueRef: valueRef,
	}
}

// makeAutoInjectedStateCheckAssert builds the auto-injected
// stateful-continuation hash-equality assert with the
// IsAutoInjectedStateCheck marker set. Off-chain SDK interpreters use
// this marker to skip the equality check via a direct lookup instead of
// structural / taint heuristics that misfire on developer covenant
// asserts whose IR shape is identical.
func makeAutoInjectedStateCheckAssert(valueRef string) ir.ANFValue {
	raw, _ := json.Marshal(valueRef)
	return ir.ANFValue{
		Kind:                     "assert",
		RawValue:                 raw,
		ValueRef:                 valueRef,
		IsAutoInjectedStateCheck: true,
	}
}

func makeUpdateProp(name, valueRef string) ir.ANFValue {
	raw, _ := json.Marshal(valueRef)
	return ir.ANFValue{
		Kind:     "update_prop",
		Name:     name,
		RawValue: raw,
		ValueRef: valueRef,
	}
}

// inlinePrivateMethodCall lowers a private method's body directly into
// the caller's context. Used when the private has continuation-relevant
// side effects (state mutation, addOutput, addRawOutput, addDataOutput)
// so the helper's emitted ANF nodes register output refs on the caller.
//
// Caller's arg refs are mapped onto the private's parameter names via
// pushParamAlias. While the private's body lowers, any identifier
// expression matching one of those param names resolves to the caller's
// ref (see lowerIdentifier). The aliases are popped afterwards so
// subsequent lowering in the caller's body sees its own scope.
//
// Recursion across private helpers is forbidden by validation, so this
// always terminates. Nested inlining (private A calls private B) works
// naturally: when we lower A's body and hit the call to B, the same
// dispatch path runs and inlines B too.
func (ctx *lowerCtx) inlinePrivateMethodCall(methodName string, argRefs []string) string {
	method, ok := ctx.getPrivateMethod(methodName)
	if !ok {
		// Should not happen — caller checked shouldInlinePrivate which
		// requires the method to exist. Fall back to a method_call so
		// the stack lowering pass surfaces a clear error.
		thisRef := ctx.emit(makeLoadConstString("@this"))
		return ctx.emit(ir.ANFValue{Kind: "method_call", Object: thisRef, Method: methodName, Args: argRefs})
	}

	// Bind caller arg refs to the private's parameter names. N-362: a parameter
	// the body reassigns is not aliased — a write cannot rebind an alias, so the
	// helper read the caller's argument after it and the write landed on the
	// caller's same-named variable. It is bound as a local of the helper below.
	var aliasedParams []string
	var reassignedParams []int
	for i := 0; i < len(method.Params) && i < len(argRefs); i++ {
		paramName := method.Params[i].Name
		if statementsReassign(method.Body, paramName) {
			reassignedParams = append(reassignedParams, i)
			continue
		}
		ctx.pushParamAlias(paramName, argRefs[i])
		aliasedParams = append(aliasedParams, paramName)
	}

	// N-047: the helper body is its own lexical scope. Its locals are declared
	// against the caller's (a collision is alpha-renamed by declareLocal) and
	// go out of scope when it returns.
	callerScope := ctx.enterInlinedScope()
	// N-362: `let <param> = <arg>` for each reassigned parameter (spec §6.3).
	for _, i := range reassignedParams {
		param := method.Params[i]
		bindingName := ctx.declareLocal(param.Name)
		ctx.addLocal(bindingName)
		ctx.emitNamed(bindingName, makeLoadConstString("@ref:"+argRefs[i]))
	}
	startIndex := len(ctx.bindings)
	var boundParams []string
	for _, i := range reassignedParams {
		boundParams = append(boundParams, method.Params[i].Name)
	}
	ctx.arrayPlan = planArrayLocals(method.Body, boundParams)
	ctx.lowerStatements(method.Body)
	ctx.leaveInlinedScope(callerScope)
	endIndex := len(ctx.bindings)

	// Pop aliases in reverse order so nested inlines compose correctly.
	for i := len(aliasedParams) - 1; i >= 0; i-- {
		ctx.popParamAlias(aliasedParams[i])
	}

	// Method's "return value" is the last binding emitted by the body.
	// Void methods (e.g., a private helper that just calls addOutput)
	// still produce a binding which the caller expression-statement
	// path will discard.
	if endIndex > startIndex {
		return ctx.bindings[endIndex-1].Name
	}
	// R-290: the body emitted nothing, so there is no value for the caller
	// to reference.
	//
	// Refuse it. The alternative is what was here before: a `load_const "@void"`
	// sentinel that no tier's stack lowering recognises (unlike `@this`, which IS
	// special-cased). It survived pass 4 and died in pass 6's hex decoder —
	// "invalid byte: U+0040 '@'" in Go, "invalid hex string length: 5" in Rust —
	// messages that name neither the method nor the problem, and that only fire
	// because the string happens to be odd-length and non-hex. An even-length
	// sentinel would decode to zeros in the Rust decoder's
	// `from_str_radix(..).unwrap_or(0)` and reach the script.
	//
	// Reachable from source that parses, validates and type-checks: declare a public
	// method BEFORE two same-named privates. The side-effect summary resolves the
	// name through a last-wins map and caches the OUTPUT-EMITTING one, so
	// `shouldInlinePrivate` says yes; `getPrivateMethod` returns the FIRST match,
	// whose body is empty. Measured pre-fix: `--emit-ir` exit 0 with `@void` in the
	// IR, `--hex` exit 1 with the hex-decoder message.
	panic(fmt.Sprintf(
		"private method '%s' was inlined but produced no bindings, so the call "+
			"site has no value to reference.", methodName))
}

// flattenAddOutputArgs mirrors flattenAddOutputArgs in 04-anf-lower.ts:
// when this.addOutput is called as `this.addOutput(satoshis, .{ v1, v2, ... })`
// (the surface form Zig / Move tuple syntax produce), unwrap the trailing
// array literal so each element becomes an individual state value.
func flattenAddOutputArgs(args []Expression) []Expression {
	if len(args) == 2 {
		if al, ok := args[1].(ArrayLiteralExpr); ok {
			out := make([]Expression, 0, 1+len(al.Elements))
			out = append(out, args[0])
			out = append(out, al.Elements...)
			return out
		}
	}
	return args
}

// ---------------------------------------------------------------------------
// Post-ANF pass: lift update_prop from if-else branches
// ---------------------------------------------------------------------------
//
// Mirrors the TypeScript reference compiler's liftBranchUpdateProps function.
// Transforms if-else chains where each branch ends with update_prop into
// flat conditional assignments. This prevents phantom stack entries in
// stack lowering.
//
// Before:
//   if (pos === 0) { this.c0 = turn; }
//   else if (pos === 1) { this.c1 = turn; }
//   else { this.c4 = turn; }
//
// After:
//   this.c0 = (pos === 0) ? turn : this.c0;
//   this.c1 = (!cond0 && pos === 1) ? turn : this.c1;
//   this.c4 = (!cond0 && !cond1) ? turn : this.c4;

type updateBranch struct {
	condSetupBindings []ir.ANFBinding
	condRef           *string // nil for final else
	propName          string
	valueBindings     []ir.ANFBinding
	valueRef          string
	// updateLoc is the location of the branch's original update_prop
	// statement (N-350); nil when the source carried none.
	updateLoc *ir.SourceLocation
}

// maxTempIndex finds the max temp index (e.g. t47 → 47) in a binding tree.
func maxTempIndex(bindings []ir.ANFBinding) int {
	max := -1
	for _, b := range bindings {
		if len(b.Name) > 1 && b.Name[0] == 't' {
			n := 0
			valid := true
			for _, ch := range b.Name[1:] {
				if ch >= '0' && ch <= '9' {
					n = n*10 + int(ch-'0')
				} else {
					valid = false
					break
				}
			}
			if valid && n > max {
				max = n
			}
		}
		if b.Value.Kind == "if" {
			if t := maxTempIndex(b.Value.Then); t > max {
				max = t
			}
			if e := maxTempIndex(b.Value.Else); e > max {
				max = e
			}
		}
		if b.Value.Kind == "loop" {
			if l := maxTempIndex(b.Value.Body); l > max {
				max = l
			}
		}
	}
	return max
}

// isSideEffectFree reports whether a binding may sit in the value-prefix of an
// arm that `liftBranchUpdateProps` hoists. Its only caller is
// `allBindingsSideEffectFree`, and that is called only at the two lift gates
// (`extractBranchUpdate`, `collectUpdateBranches`) — dead-code elimination
// asks `HasSideEffect` in dce.go instead, which is recursive over `if` / `loop`
// and is not affected by this list.
//
// R-293: the list used to ALSO return true for "if", "loop",
// "get_state_script" and "array_literal". The lift hoists an admitted prefix
// under FRESH names and rewrites its refs with `remapValueRefs`, which
// rewrites an `if`'s `cond` and nothing else — it never descends into `Then` /
// `Else`, rewrites nothing at all for a `loop`, and has no case for
// "array_literal" at all, so that kind reaches its exhaustiveness panic. The
// four extra kinds were therefore exactly the ones the remapper cannot handle.
//
// The six peer tiers gate on the five pure kinds below, so an arm carrying
// nested control flow is simply not lifted there. Before this narrowing, a
// contract with a nested `if` in an arm's value prefix compiled in every peer
// tier and died HERE, in pass 5, with `value "t" not found on stack` — the
// hoisted body still naming a temp the hoist had renamed. Matching the peers
// closes a seven-tier parity break; it cannot move a golden, because any
// fixture reaching the wider list would already have diverged from them.
//
// Both sides of the discriminant stay enumerated explicitly so an unknown kind
// cannot silently default to "pure".
func isSideEffectFree(v *ir.ANFValue) bool {
	switch v.Kind {
	case "load_prop", "load_param", "load_const", "bin_op", "unary_op":
		return true
	case "assert", "update_prop", "check_preimage", "deserialize_state",
		"add_output", "add_raw_output", "add_data_output",
		"call", "method_call", "raw_script",
		"get_state_script", "if", "loop", "array_literal":
		return false
	default:
		// Exhaustiveness guard. A silent default here would either
		// preserve every unknown binding (masking a missing dispatch)
		// or — depending on caller polarity — strand a side-effecting
		// new kind in dead-code-elimination's path.
		panic(&ir.UnknownANFKindError{Kind: v.Kind, Location: "anf-lower.isSideEffectFree"})
	}
}

// isTempName reports whether name is a compiler temp, `t<digits>` — the family
// reserved-names refuses as a source identifier.
func isTempName(name string) bool {
	if len(name) < 2 || name[0] != 't' {
		return false
	}
	for i := 1; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

// allBindingsSideEffectFree reports whether an arm prefix (or an else-if's
// condition setup) can be hoisted out of its arm by `liftBranchUpdateProps`:
// every binding is a pure computation AND is bound to a compiler temp.
//
// The temp-name half is F-0027. The lift copies these bindings under FRESH
// temp names, so a binding named after a local or a parameter slot — a
// reassignment such as `k = p + 5n` inside the arm — stopped rebinding that
// name, and the excluded `if` declared no results either: code after the chain
// read the pre-branch value on every path (a guard bypass, or an unspendable
// method). Such a chain is not lifted; its `if` declares results like any
// other.
func allBindingsSideEffectFree(bindings []ir.ANFBinding) bool {
	for i := range bindings {
		if !isSideEffectFree(&bindings[i].Value) {
			return false
		}
		if !isTempName(bindings[i].Name) {
			return false
		}
	}
	return true
}

// liftSafeBinOps are the binary operators that cannot fail when both operands
// are minimally encoded numbers (or, for `===` / `!==` with result_type
// "bytes", any byte strings: OP_EQUAL never fails), and whose result is again
// minimal: OP_ADD / OP_SUB / OP_MUL (the number size limit is out of reach of
// any practical spend), the comparisons, OP_BOOLAND / OP_BOOLOR. `+` on bytes
// is OP_CAT and is not admitted.
var liftSafeBinOps = map[string]bool{"+": true, "-": true, "*": true, "===": true, "!==": true, "<": true, ">": true, "<=": true, ">=": true, "&&": true, "||": true}

// liftSafeUnaryOps: OP_NOT and OP_NEGATE cannot fail on a minimal number, and
// return one.
var liftSafeUnaryOps = map[string]bool{"!": true, "-": true}

// liftAllParams is a name no identifier can take: in `written`, it marks
// EVERY parameter as rebound, so condSetupCannotAbort trusts no load_param.
const liftAllParams = "*params"

// liftSeedWritten returns the `written` set a method's prefix starts from. A
// public method's parameters are the spender's own pushes and its properties
// come from the deserialized state, so nothing is seeded. A method that is not
// public (a private helper that stays a method_call, or the constructor)
// receives its parameters and the mutable property values from its caller,
// which may pass a non-minimal number (`this.pick(sel, ~d)`, or `this.b = ~d`
// before the call): every parameter and every mutable property counts as
// rebound. Readonly properties and literals stay trusted.
func liftSeedWritten(untrusted bool, mutable []string) map[string]bool {
	out := map[string]bool{}
	if untrusted {
		out[liftAllParams] = true
		for _, m := range mutable {
			out[m] = true
		}
	}
	return out
}

// liftMutableProps returns the contract's mutable (non-readonly) property
// names, for liftWrittenNames.
func liftMutableProps(contract *ContractNode) []string {
	var out []string
	for _, p := range contract.Properties {
		if !p.Readonly {
			out = append(out, p.Name)
		}
	}
	return out
}

// liftWrittenNames adds to `into` the names a method prefix may have rebound:
// every binding that is not a compiler temp (locals, reassigned parameters,
// merge temps) and every property an update_prop writes, at any depth. A
// load_param or load_prop of such a name reads whatever was stored there,
// which need not be a minimal number (`d = ~d`, `this.b = ~d`). A method_call
// (a private helper that stays a call) can write any mutable property, so it
// counts as writing all of `mutable`.
func liftWrittenNames(bindings []ir.ANFBinding, mutable []string, into map[string]bool) map[string]bool {
	for i := range bindings {
		b := &bindings[i]
		if !isTempName(b.Name) {
			into[b.Name] = true
		}
		switch b.Value.Kind {
		case "update_prop":
			into[b.Value.Name] = true
		case "method_call":
			for _, m := range mutable {
				into[m] = true
			}
		case "if":
			liftWrittenNames(b.Value.Then, mutable, into)
			liftWrittenNames(b.Value.Else, mutable, into)
		case "loop":
			liftWrittenNames(b.Value.Body, mutable, into)
		}
	}
	return into
}

// condSetupCannotAbort reports whether an else-if's condition setup provably
// cannot abort the script (F-0169). The lift hoists that setup in front of the
// whole chain, so it runs on paths where an earlier condition held and the
// source never evaluates it: `if (d == 0) {...} else if (100 / d > 5) {...}`
// divided by zero for d = 0, and `const x = ~d; ... else if (x > 5)` fed a
// non-minimal number to OP_GREATERTHAN. Fail-closed: every binding must be a
// literal, a read of a parameter or property that `written` shows was not
// rebound before the chain, or a liftSafe operator over operands bound earlier
// in this same setup. Anything else (`/`, `%`, shifts, bitwise ops, `~`, a
// `@ref` alias, a local, an outer temp, a call) keeps the chain un-lifted: it
// lowers as a nested `if` with declared results, which keeps the condition
// inside its arm.
func condSetupCannotAbort(bindings []ir.ANFBinding, written map[string]bool) bool {
	own := map[string]bool{}
	for i := range bindings {
		v := &bindings[i].Value
		ok := false
		switch v.Kind {
		case "load_const":
			ok = !(v.ConstString != nil && strings.HasPrefix(*v.ConstString, "@ref:"))
		case "load_param":
			ok = !written[v.Name] && !written[liftAllParams]
		case "load_prop":
			ok = !written[v.Name]
		case "bin_op":
			ok = liftSafeBinOps[v.Op] && !(v.Op == "+" && v.ResultType == "bytes") && own[v.Left] && own[v.Right]
		case "unary_op":
			ok = liftSafeUnaryOps[v.Op] && own[v.Operand]
		}
		if !ok {
			return false
		}
		own[bindings[i].Name] = true
	}
	return true
}

// extractBranchUpdate checks if a branch's bindings end with update_prop.
// Returns (propName, valueBindings, valueRef, updateLoc, ok).
func extractBranchUpdate(bindings []ir.ANFBinding) (string, []ir.ANFBinding, string, *ir.SourceLocation, bool) {
	if len(bindings) == 0 {
		return "", nil, "", nil, false
	}
	last := &bindings[len(bindings)-1]
	if last.Value.Kind != "update_prop" {
		return "", nil, "", nil, false
	}
	valueBindings := make([]ir.ANFBinding, len(bindings)-1)
	copy(valueBindings, bindings[:len(bindings)-1])
	if !allBindingsSideEffectFree(valueBindings) {
		return "", nil, "", nil, false
	}
	return last.Value.Name, valueBindings, last.Value.ValueRef, last.SourceLoc, true
}

// isAssertFalseElse checks if an else branch is just assert(false).
func isAssertFalseElse(bindings []ir.ANFBinding) bool {
	if len(bindings) == 0 {
		return false
	}
	last := &bindings[len(bindings)-1]
	if last.Value.Kind != "assert" {
		return false
	}
	assertRef := last.Value.ValueRef
	for _, b := range bindings {
		if b.Name == assertRef && b.Value.Kind == "load_const" && b.Value.ConstBool != nil && !*b.Value.ConstBool {
			return true
		}
	}
	return false
}

// stripDeclaredResults returns an arm with its declared-results block removed.
//
// appendBranchResults adds exactly 2*len(results) trailing bindings to each arm
// of an `if` that declares results: K copies to `__merge$i` temps, then K
// rebinds off those temps. They are a materialisation mechanism, not program
// logic, and they hide the arm's real shape from this pass — the second
// update_prop becomes the arm's last binding and the original lands in the
// "everything before must be side-effect free" prefix. A dispatch chain's
// deepest `if` is nested by definition, so it declares results; without this,
// the enclosing chain stops being recognised and TicTacToe's position dispatch
// loses the C20 lift (an unspendable `move` script).
func stripDeclaredResults(bindings []ir.ANFBinding, results []string) []ir.ANFBinding {
	n := len(results)
	if n == 0 {
		return bindings
	}
	cut := len(bindings) - 2*n
	if cut < 0 {
		cut = 0
	}
	return bindings[:cut]
}

// collectUpdateBranches recursively collects update branches from a nested if-else chain.
func collectUpdateBranches(ifCond string, thenBindings, elseBindings []ir.ANFBinding, written map[string]bool) []updateBranch {
	propName, valBindings, valRef, updateLoc, ok := extractBranchUpdate(thenBindings)
	if !ok {
		return nil
	}

	branches := []updateBranch{{
		condRef:       &ifCond,
		propName:      propName,
		valueBindings: valBindings,
		valueRef:      valRef,
		updateLoc:     updateLoc,
	}}

	if len(elseBindings) == 0 {
		return nil
	}

	// Check if else is another if (else-if chain)
	lastElse := &elseBindings[len(elseBindings)-1]
	if lastElse.Value.Kind == "if" {
		condSetup := make([]ir.ANFBinding, len(elseBindings)-1)
		copy(condSetup, elseBindings[:len(elseBindings)-1])
		if !allBindingsSideEffectFree(condSetup) || !condSetupCannotAbort(condSetup, written) {
			return nil
		}

		innerBranches := collectUpdateBranches(
			lastElse.Value.Cond,
			stripDeclaredResults(lastElse.Value.Then, lastElse.Value.Results),
			stripDeclaredResults(lastElse.Value.Else, lastElse.Value.Results),
			written,
		)
		if innerBranches == nil {
			return nil
		}

		// Prepend condition setup to first inner branch
		newSetup := make([]ir.ANFBinding, 0, len(condSetup)+len(innerBranches[0].condSetupBindings))
		newSetup = append(newSetup, condSetup...)
		newSetup = append(newSetup, innerBranches[0].condSetupBindings...)
		innerBranches[0].condSetupBindings = newSetup

		branches = append(branches, innerBranches...)
		return branches
	}

	// Otherwise, else branch should end with update_prop (final else)
	if ePropName, eValBindings, eValRef, eLoc, eOk := extractBranchUpdate(elseBindings); eOk {
		branches = append(branches, updateBranch{
			condRef:       nil,
			propName:      ePropName,
			valueBindings: eValBindings,
			valueRef:      eValRef,
			updateLoc:     eLoc,
		})
		return branches
	}

	// Handle unreachable else: assert(false)
	if isAssertFalseElse(elseBindings) {
		return branches
	}

	return nil
}

// remapValueRefs remaps temp references in an ANF value according to a name mapping.
func remapValueRefs(v ir.ANFValue, nameMap map[string]string) ir.ANFValue {
	r := func(s string) string {
		if mapped, ok := nameMap[s]; ok {
			return mapped
		}
		return s
	}

	switch v.Kind {
	case "load_param", "load_prop", "get_state_script":
		return v
	case "load_const":
		if v.ConstString != nil {
			s := *v.ConstString
			if len(s) > 5 && s[:5] == "@ref:" {
				target := s[5:]
				if mapped, ok := nameMap[target]; ok {
					newRef := "@ref:" + mapped
					raw, _ := json.Marshal(newRef)
					return ir.ANFValue{
						Kind:        "load_const",
						RawValue:    raw,
						ConstString: &newRef,
					}
				}
			}
		}
		return v
	case "bin_op":
		v.Left = r(v.Left)
		v.Right = r(v.Right)
		return v
	case "unary_op":
		v.Operand = r(v.Operand)
		return v
	case "call":
		args := make([]string, len(v.Args))
		for i, a := range v.Args {
			args[i] = r(a)
		}
		v.Args = args
		return v
	case "method_call":
		v.Object = r(v.Object)
		args := make([]string, len(v.Args))
		for i, a := range v.Args {
			args[i] = r(a)
		}
		v.Args = args
		return v
	case "assert":
		v.ValueRef = r(v.ValueRef)
		return v
	case "update_prop":
		v.ValueRef = r(v.ValueRef)
		return v
	case "check_preimage":
		v.Preimage = r(v.Preimage)
		return v
	case "deserialize_state":
		v.Preimage = r(v.Preimage)
		return v
	case "add_output":
		v.Satoshis = r(v.Satoshis)
		sv := make([]string, len(v.StateValues))
		for i, s := range v.StateValues {
			sv[i] = r(s)
		}
		v.StateValues = sv
		return v
	case "add_raw_output":
		v.Satoshis = r(v.Satoshis)
		v.ScriptBytes = r(v.ScriptBytes)
		return v
	case "add_data_output":
		v.Satoshis = r(v.Satoshis)
		v.ScriptBytes = r(v.ScriptBytes)
		return v
	case "if":
		v.Cond = r(v.Cond)
		return v
	case "loop":
		return v
	default:
		// Exhaustiveness guard. A silent fall-through here would return
		// the value unchanged when a remap was actually required —
		// resulting in a binding that references a hoisted/renamed
		// temp by its pre-remap name, producing dangling SSA refs.
		panic(&ir.UnknownANFKindError{Kind: v.Kind, Location: "anf-lower.remapValueRefs"})
	}
}

// dropTerminalIfResults (N-261) mirrors the TS reference's
// dropTerminalIfResults: a TERMINAL `if` (the last binding of a public method
// body, or recursively of an arm of a terminal `if` -- the rule stack lowering
// uses for terminalAssert) carries no results. Its arms' final asserts are the
// script's verdict, so nothing reads a merged local afterwards, but the
// appendBranchResults block sat AFTER the assert and every tier refused the
// legal `let k = 0n; if (c) { k = 1n; assert(a); } else { k = 2n; assert(b); }`.
// Strips exactly that block (N `__merge$i` copies then N rebinds of LOCAL
// results) and the Results list; any other shape is left alone. In place.
func dropTerminalIfResults(bindings []ir.ANFBinding) {
	if len(bindings) == 0 {
		return
	}
	node := &bindings[len(bindings)-1].Value
	if node.Kind != "if" {
		return
	}
	n := len(node.Results)
	if n > 0 {
		constRef := func(v ir.ANFValue, want string) bool {
			if v.Kind != "load_const" {
				return false
			}
			var s string
			if json.Unmarshal(v.RawValue, &s) != nil {
				return false
			}
			return s == want
		}
		isBlock := func(arm []ir.ANFBinding) bool {
			if len(arm) < 2*n {
				return false
			}
			block := arm[len(arm)-2*n:]
			for i, name := range node.Results {
				temp := fmt.Sprintf("%s%d", ir.MergedLocalTempPrefix, i)
				if block[i].Name != temp || !constRef(block[i].Value, "@ref:"+name) ||
					block[n+i].Name != name || !constRef(block[n+i].Value, "@ref:"+temp) {
					return false
				}
			}
			return true
		}
		if isBlock(node.Then) && isBlock(node.Else) {
			node.Then = node.Then[:len(node.Then)-2*n]
			node.Else = node.Else[:len(node.Else)-2*n]
			node.Results = nil
		}
	}
	dropTerminalIfResults(node.Then)
	dropTerminalIfResults(node.Else)
}

// liftBranchUpdateProps transforms if-bindings whose branches all end
// with update_prop into flat conditional assignments.
func liftBranchUpdateProps(bindings []ir.ANFBinding, mutable []string, untrusted bool) []ir.ANFBinding {
	nextIdx := maxTempIndex(bindings) + 1
	fresh := func() string {
		name := fmt.Sprintf("t%d", nextIdx)
		nextIdx++
		return name
	}

	result := make([]ir.ANFBinding, 0, len(bindings))
	// F-0169: names rebound by the bindings before the current one.
	written := liftSeedWritten(untrusted, mutable)

	for bi, binding := range bindings {
		if binding.Value.Kind != "if" {
			liftWrittenNames(bindings[bi:bi+1], mutable, written)
			result = append(result, binding)
			continue
		}

		// N-350: the rewrite replaces this located `if`; keep its location on
		// the shared condition temporaries, and each branch's own update
		// statement location on that branch's synthesized bindings (Java F-188).
		ifLoc := binding.SourceLoc
		branches := collectUpdateBranches(
			binding.Value.Cond,
			stripDeclaredResults(binding.Value.Then, binding.Value.Results),
			stripDeclaredResults(binding.Value.Else, binding.Value.Results),
			written,
		)
		// Only now: the chain's own names are not part of its prefix.
		liftWrittenNames(bindings[bi:bi+1], mutable, written)

		if branches == nil || len(branches) < 2 {
			result = append(result, binding)
			continue
		}

		// --- Transform: flatten into conditional assignments ---

		// 1. Hoist condition setup bindings with fresh names
		nameMap := map[string]string{}
		condRefs := make([]*string, len(branches))

		for bi, branch := range branches {
			for _, csb := range branch.condSetupBindings {
				newName := fresh()
				nameMap[csb.Name] = newName
				csbLoc := csb.SourceLoc
				if csbLoc == nil {
					csbLoc = ifLoc
				}
				result = append(result, ir.ANFBinding{
					Name:      newName,
					Value:     remapValueRefs(csb.Value, nameMap),
					SourceLoc: csbLoc,
				})
			}
			if branch.condRef != nil {
				cr := *branch.condRef
				if mapped, ok := nameMap[cr]; ok {
					cr = mapped
				}
				condRefs[bi] = &cr
			}
		}

		// 2. Compute effective condition for each branch
		effectiveConds := make([]string, 0, len(branches))
		negatedConds := make([]string, 0)

		for i := range branches {
			if i == 0 {
				effectiveConds = append(effectiveConds, *condRefs[0])
				continue
			}

			// Negate any prior conditions not yet negated
			for j := len(negatedConds); j < i; j++ {
				if condRefs[j] == nil {
					continue
				}
				negName := fresh()
				result = append(result, ir.ANFBinding{
					Name: negName,
					Value: ir.ANFValue{
						Kind:    "unary_op",
						Op:      "!",
						Operand: *condRefs[j],
					},
					SourceLoc: ifLoc,
				})
				negatedConds = append(negatedConds, negName)
			}

			// AND all negated conditions together
			andRef := negatedConds[0]
			limit := i
			if len(negatedConds) < limit {
				limit = len(negatedConds)
			}
			for j := 1; j < limit; j++ {
				andName := fresh()
				result = append(result, ir.ANFBinding{
					Name: andName,
					Value: ir.ANFValue{
						Kind:  "bin_op",
						Op:    "&&",
						Left:  andRef,
						Right: negatedConds[j],
					},
					SourceLoc: ifLoc,
				})
				andRef = andName
			}

			if condRefs[i] != nil {
				// Middle branch: AND with own condition
				finalName := fresh()
				result = append(result, ir.ANFBinding{
					Name: finalName,
					Value: ir.ANFValue{
						Kind:  "bin_op",
						Op:    "&&",
						Left:  andRef,
						Right: *condRefs[i],
					},
					SourceLoc: ifLoc,
				})
				effectiveConds = append(effectiveConds, finalName)
			} else {
				// Final else: just the AND of negations
				effectiveConds = append(effectiveConds, andRef)
			}
		}

		// 2b. C20 — preserve a dropped terminal `assert(false)` else.
		//
		// `collectUpdateBranches` transforms a dispatch chain whose branches each
		// end in a single `update_prop` into this flat conditional-assignment form.
		// When the chain's terminal else is `assert(false)` it returns the branches
		// WITHOUT a catch-all final branch (every branch keeps a non-null condRef),
		// dropping the abort. But that assert(false) is the ONLY thing rejecting a
		// selector value that matches no branch: without it, an unmatched selector
		// leaves every property at its old value — a spendable NO-OP state
		// continuation instead of a failed script (a funds-safety bug).
		//
		// A real final else (`else { prop = ... }`) instead yields a catch-all
		// branch with condRef === null, and needs no guard because every selector
		// value maps to some branch. So the presence of a null-condRef terminal
		// branch exactly distinguishes the two cases.
		//
		// Re-introduce the abort as `assert(cond0 || cond1 || ... || cond_{N-1})`:
		// if no branch condition held, the OR is false and the script aborts —
		// byte-identical to the original `assert(false)` semantics for the
		// unmatched position, and a no-op (`assert(true)`) whenever a branch runs.
		hasCatchAllElse := condRefs[len(condRefs)-1] == nil
		if !hasCatchAllElse {
			// Every branch here has a non-null condRef (only a catch-all final
			// else is null, and there is none), so the OR fully covers the
			// selector space.
			orRef := *condRefs[0]
			for i := 1; i < len(condRefs); i++ {
				orName := fresh()
				result = append(result, ir.ANFBinding{
					Name: orName,
					Value: ir.ANFValue{
						Kind:  "bin_op",
						Op:    "||",
						Left:  orRef,
						Right: *condRefs[i],
					},
					SourceLoc: ifLoc,
				})
				orRef = orName
			}
			result = append(result, ir.ANFBinding{
				Name: fresh(),
				Value: ir.ANFValue{
					Kind:     "assert",
					ValueRef: orRef,
				},
				SourceLoc: ifLoc,
			})
		}

		// 3. For each branch, emit: load_old, conditional if-expression, update_prop
		for i, branch := range branches {
			branchLoc := branch.updateLoc
			if branchLoc == nil {
				branchLoc = ifLoc
			}

			// Load old property value
			oldPropRef := fresh()
			result = append(result, ir.ANFBinding{
				Name: oldPropRef,
				Value: ir.ANFValue{
					Kind: "load_prop",
					Name: branch.propName,
				},
				SourceLoc: branchLoc,
			})

			// Remap value bindings for the then-branch
			branchMap := make(map[string]string)
			for k, v := range nameMap {
				branchMap[k] = v
			}
			thenBindings := make([]ir.ANFBinding, 0, len(branch.valueBindings))
			for _, vb := range branch.valueBindings {
				newName := fresh()
				branchMap[vb.Name] = newName
				vbLoc := vb.SourceLoc
				if vbLoc == nil {
					vbLoc = branchLoc
				}
				thenBindings = append(thenBindings, ir.ANFBinding{
					Name:      newName,
					Value:     remapValueRefs(vb.Value, branchMap),
					SourceLoc: vbLoc,
				})
			}

			// An arm's VALUE is its LAST binding. valueBindings is everything
			// before the original update_prop, which ends on the assigned value
			// only when that value was computed INSIDE the arm. When the arm
			// assigns something bound outside it — a local, or anything hoisted
			// before the chain — valueBindings does not contain it and is
			// usually empty, so the arm was emitted EMPTY and stack lowering
			// padded it with a zero push: `if (p == 0n) { this.c0 = someLocal }`
			// compiled to `this.c0 = 0`, silently corrupting state on the
			// MATCHED branch. (TicTacToe's `this.cN = this.turn` escapes only
			// because its load_prop lands inside the arm.)
			//
			// Materialise the value explicitly whenever the arm does not
			// already end on it. When it does — every shape that compiled
			// correctly before — this is a no-op and no bytes move.
			mappedValueRef := branch.valueRef
			if mapped, ok := branchMap[mappedValueRef]; ok {
				mappedValueRef = mapped
			}
			if len(thenBindings) == 0 || thenBindings[len(thenBindings)-1].Name != mappedValueRef {
				valueName := fresh()
				valueRefStr := "@ref:" + mappedValueRef
				valueRaw, _ := json.Marshal(valueRefStr)
				thenBindings = append(thenBindings, ir.ANFBinding{
					Name: valueName,
					Value: ir.ANFValue{
						Kind:        "load_const",
						RawValue:    valueRaw,
						ConstString: &valueRefStr,
					},
					SourceLoc: branchLoc,
				})
			}

			// Else branch: keep old property value
			keepName := fresh()
			refStr := "@ref:" + oldPropRef
			raw, _ := json.Marshal(refStr)
			elseBindings := []ir.ANFBinding{
				{
					Name: keepName,
					Value: ir.ANFValue{
						Kind:        "load_const",
						RawValue:    raw,
						ConstString: &refStr,
					},
					SourceLoc: branchLoc,
				},
			}

			// Emit conditional if-expression
			condIfRef := fresh()
			result = append(result, ir.ANFBinding{
				Name: condIfRef,
				Value: ir.ANFValue{
					Kind: "if",
					Cond: effectiveConds[i],
					Then: thenBindings,
					Else: elseBindings,
				},
				SourceLoc: branchLoc,
			})

			// Emit update_prop
			updateName := fresh()
			valRefJSON, _ := json.Marshal(condIfRef)
			result = append(result, ir.ANFBinding{
				Name: updateName,
				Value: ir.ANFValue{
					Kind:     "update_prop",
					Name:     branch.propName,
					RawValue: valRefJSON,
					ValueRef: condIfRef,
				},
				SourceLoc: branchLoc,
			})
		}
	}

	return result
}
