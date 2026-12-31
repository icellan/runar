package runar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	sdkscript "github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"golang.org/x/crypto/ripemd160"
)

// emptySigMarker is the type of the EmptySig sentinel (issue #106).
type emptySigMarker struct{}

// EmptySig is the producer-side marker (issue #106) for the deliberately-empty
// branch of an OR-CHECKSIG method — checkSig(sigA, pkA) || checkSig(sigB, pkB),
// where || short-circuits (NEW-014): the second OP_CHECKSIG runs only when the
// first branch FAILS, and the first then ran with a non-empty signature. Only the
// matching branch supplies a real signature; the failing branch MUST push an
// empty signature (OP_0) or BIP146 NULLFAIL rejects the whole spend.
//
// Pass EmptySig as the call arg for the non-matching Sig slot: the SDK pushes
// OP_0 for it and never signs it, distinct from nil (auto-sign) and an explicit
// hex-bytes value. Coexists with nil at the same call — Call("execute", []any{
// nil, EmptySig}) signs only slot 0.
var EmptySig interface{} = emptySigMarker{}

// isLikelyOrChecksig reports whether the locking script looks like OR-CHECKSIG
// rather than genuine multi-sig, scoping the issue #106 soft warning so
// checkMultiSig unlocks are not spammed.
//
// ASM, not a hex substring test: `strings.Contains(script, "9b")` matches any
// byte pair anywhere, push data included, and even straddles two adjacent
// opcodes' nibbles.
//
// NEW-014: `||` no longer lowers to OP_BOOLOR — it lowers to real
// OP_IF / OP_ELSE / OP_ENDIF control flow. The NULLFAIL hazard SURVIVES that
// change: when the FIRST branch fails, its OP_CHECKSIG has already run with a
// non-empty signature, which is exactly what BIP146 rejects. Short-circuiting
// removes the hazard only when the first branch succeeds, so both the legacy
// and the branch-shaped forms must warn.
func isLikelyOrChecksig(artifact *RunarArtifact) bool {
	asm := strings.ToUpper(artifact.ASM)
	if asm == "" {
		return false
	}
	if strings.Contains(asm, "OP_CHECKMULTISIG") {
		return false
	}
	if !strings.Contains(asm, "OP_CHECKSIG") {
		return false
	}
	return strings.Contains(asm, "OP_BOOLOR") || strings.Contains(asm, "OP_IF")
}

// IsEmptySig reports whether a call arg is the EmptySig marker (issue #106).
func IsEmptySig(value interface{}) bool {
	_, ok := value.(emptySigMarker)
	return ok
}

// AutoPrevoutsParamName is the well-known ByteString parameter the SDK fills in
// with the transaction's concatenated outpoints (36 bytes per input) once the
// input list has converged. It is the ONLY ByteString slot for which a nil call
// arg is a request rather than a mistake.
const AutoPrevoutsParamName = "allPrevouts"

// isAutoPrevoutsParam reports whether a nil arg for param is the SDK's
// auto-compute sentinel. Mirrors the Zig SDK's name gate (sdk_contract.zig):
// nil for any other ByteString param is a caller error, not a stub request.
func isAutoPrevoutsParam(param ABIParam) bool {
	return param.Name == AutoPrevoutsParamName
}

// errNilNonSigArg reports a nil call arg supplied for a parameter that has no
// auto-resolution rule. Silently substituting the allPrevouts stub here builds
// a transaction that broadcasts and then fails at script execution with an
// opaque error; failing at build time names the offending parameter instead.
func errNilNonSigArg(where string, param ABIParam, index int) error {
	return fmt.Errorf(
		"%s: nil arg for %s param %q (index %d): nil is only auto-resolved for "+
			"Sig (auto-signed), PubKey (taken from the signer), SigHashPreimage, "+
			"and the %q outpoint slot. Pass an explicit value (hex string, or \"\" "+
			"for an empty ByteString)",
		where, param.Type, param.Name, index, AutoPrevoutsParamName,
	)
}

// ---------------------------------------------------------------------------
// RunarContract — main contract runtime wrapper
// ---------------------------------------------------------------------------

// RunarContract is a runtime wrapper for a compiled Runar contract. It handles
// deployment, method invocation, state tracking, and script construction.
type RunarContract struct {
	Artifact        *RunarArtifact
	constructorArgs []interface{}
	state           map[string]interface{}
	codeScript      string // stored code portion from on-chain script (for reconnected contracts)
	inscription     *Inscription
	currentUtxo     *UTXO
	provider        Provider
	signer          Signer
	// Witness values for intent-covenant intrinsic auto-injected params.
	// `_prevOutScript_<i>` values are stored per-input-index in prevOutScripts;
	// `_serialisedOutputs` is stored in serialisedOutputs. Both are lowercase
	// hex strings (normalized in the setters). Read by the call-builder when
	// assembling the unlocking script for methods that use extractPrevOutputScript
	// / requireOutputP2PKH.
	prevOutScripts       map[int]string
	serialisedOutputs    string
	serialisedOutputsSet bool
}

// InvalidConstructorArgError (N-329) is what NewRunarContract panics with when a
// ByteString-family constructor arg is not an even-length hex string. Such an
// arg used to be spliced into the locking script as raw text.
type InvalidConstructorArgError struct {
	Message string
}

func (e *InvalidConstructorArgError) Error() string { return e.Message }

// NewRunarContract creates a new contract instance from a compiled artifact
// and constructor arguments.
//
// If the constructor ABI contains any grouped `FixedArray` parameters, the
// caller may pass a nested Go slice on the corresponding position
// (matching the user-facing ABI); the slice is flattened into its
// underlying synthetic scalar slots so the rest of the SDK only ever
// sees a flat positional list matching the compiler's expanded
// property order.
func NewRunarContract(artifact *RunarArtifact, constructorArgs []interface{}) *RunarContract {
	return newRunarContract(artifact, constructorArgs, true)
}

// newRunarContract is NewRunarContract with the ByteString-family arg check
// switchable. FromUtxo / FromTxId pass false: restoreConstructorArgs fills
// params that have no constructor slot with an int64(0) placeholder, which is
// an internal value, not user input (N-330).
func newRunarContract(artifact *RunarArtifact, constructorArgs []interface{}, checkByteStringArgs bool) *RunarContract {
	// The user passes one arg per grouped ABI parameter; for FixedArray
	// params the arg is a (possibly nested) Go slice. Validate the
	// grouped count first so errors are reported in user-facing terms.
	expected := len(artifact.ABI.Constructor.Params)
	if len(constructorArgs) != expected {
		panic(fmt.Sprintf(
			"RunarContract: expected %d constructor args for %s, got %d",
			expected, artifact.ContractName, len(constructorArgs),
		))
	}

	if checkByteStringArgs {
		checkByteStringCtorArgs(artifact, constructorArgs)
		// F-0162: numeric / boolean params take native values; nil is refused for every type.
		for i, param := range artifact.ABI.Constructor.Params {
			if p := typedArgProblem(param, constructorArgs[i], true); p != "" {
				panic(&InvalidConstructorArgError{Message: fmt.Sprintf(
					"RunarContract: constructor arg '%s' (%s) of %s %s",
					param.Name, param.Type, artifact.ContractName, p)})
			}
		}
		checkPQPubKeyCtorArgs(artifact, constructorArgs)
	}

	// Flatten any FixedArray constructor args into their underlying
	// synthetic scalar slots so downstream encoding (which uses the
	// expanded property positions in `ConstructorSlots`) sees a flat
	// list matching the compiler's view of the contract.
	flatArgs := flattenFixedArrayCtorArgs(constructorArgs, artifact.ABI.Constructor.Params)

	c := &RunarContract{
		Artifact:        artifact,
		constructorArgs: flatArgs,
		state:           make(map[string]interface{}),
		prevOutScripts:  make(map[int]string),
	}

	// Initialize state from constructor args for stateful contracts.
	// F-0182: a field with InitialValue takes its compile-time default; any
	// other field is seeded from constructorArgs[CtorParamIndex], the
	// compiler-declared argument position. Neither Index (a declaration
	// position that counts initialized properties) nor a name match (the
	// constructor parameter may be named differently, or cross another
	// property) identifies the argument, so a field carrying neither is
	// refused rather than guessed. A restore (checkByteStringArgs == false:
	// FromUtxo / FromTxId) replaces the whole state with what it decodes from
	// the chain, so it seeds what it can and refuses nothing.
	restoring := !checkByteStringArgs
	if len(artifact.StateFields) > 0 {
		for _, field := range artifact.StateFields {
			// "Both" is checked before the FixedArray branch so the rule is the
			// same for every field shape (and in every tier).
			if field.InitialValue != nil && field.CtorParamIndex != nil {
				if !restoring {
					panic(fmt.Sprintf("RunarContract: state field '%s' of %s carries both initialValue and "+
						"ctorParamIndex; the artifact is malformed", field.Name, artifact.ContractName))
				}
				continue
			}
			if field.FixedArray != nil {
				if field.InitialValue != nil {
					c.seedInitialValue(field, restoring)
				} else if !restoring {
					// A constructor parameter can never be a FixedArray, so no
					// constructor argument can seed one.
					panic(fmt.Sprintf(
						"RunarContract: FixedArray state field '%s' of %s has no array initialValue; "+
							"a constructor parameter cannot be a FixedArray, so no constructor argument can seed it",
						field.Name, artifact.ContractName))
				}
				continue
			}
			argIdx, problem := stateFieldSeedIndex(field, len(constructorArgs))
			switch {
			case problem != "":
				if !restoring {
					panic(fmt.Sprintf("RunarContract: state field '%s' of %s %s",
						field.Name, artifact.ContractName, problem))
				}
			case argIdx < 0:
				c.seedInitialValue(field, restoring)
			default:
				c.state[field.Name] = constructorArgs[argIdx]
			}
		}
	}

	return c
}

// stateFieldSeedIndex (F-0182) says where a scalar state field's deploy-time
// value comes from: -1 for its InitialValue, otherwise the CtorParamIndex
// constructor argument. A field carrying both, neither, or an index that is
// not an argument position is malformed, and problem says why.
func stateFieldSeedIndex(field StateField, argCount int) (int, string) {
	hasInit := field.InitialValue != nil
	if hasInit && field.CtorParamIndex != nil {
		return 0, "carries both initialValue and ctorParamIndex; the artifact is malformed"
	}
	if hasInit {
		return -1, ""
	}
	if field.CtorParamIndex == nil {
		return 0, "has neither initialValue nor ctorParamIndex, so the constructor argument that seeds it " +
			"is unknown (artifact predates ctorParamIndex: recompile the contract)"
	}
	cpi := *field.CtorParamIndex
	if cpi < 0 || cpi >= argCount {
		return 0, fmt.Sprintf("has ctorParamIndex %d, which is not a constructor argument position (0..%d)",
			cpi, argCount-1)
	}
	return cpi, ""
}

// byteStringCtorTypes are the constructor param types whose arg is spliced
// into the locking script as a push of hex-decoded bytes.
var byteStringCtorTypes = map[string]bool{
	"ByteString": true, "PubKey": true, "Sig": true, "Addr": true,
	"Ripemd160": true, "Sha256": true, "Point": true, "P256Point": true,
	"P384Point": true, "SigHashPreimage": true,
}

// pqPubKeyLen is the public-key length each post-quantum verifier's compiled
// script splits its pk operand into: WOTS+ pubSeed(32)||pkRoot(32), SLH-DSA
// PK.seed(n)||PK.root(n) (FIPS 205; n = 16 / 24 / 32).
var pqPubKeyLen = map[string]int{
	"verifyWOTS":             64,
	"verifyWOTSPlus":         104,
	"verifySLHDSA_SHA2_128s": 32,
	"verifySLHDSA_SHA2_128f": 32,
	"verifySLHDSA_SHA2_192s": 48,
	"verifySLHDSA_SHA2_192f": 48,
	"verifySLHDSA_SHA2_256s": 64,
	"verifySLHDSA_SHA2_256f": 64,
}

// checkPQPubKeyCtorArgs (PQ-F1) refuses a constructor arg that flows straight
// (as a property load) into a post-quantum verifier's public-key operand with
// the wrong length for the parameter set. Such a key deploys fine, and then
// the owner's valid signature is refused forever. The params come from the
// artifact's PqPubKeyParams (stateless artifacts included); an artifact that
// predates the field falls back to the same walk over its ANF (stateful
// artifacts only). Keys supplied at spend time (e.g. hash-committed) cannot be
// checked here. Same message in all seven SDKs.
func checkPQPubKeyCtorArgs(artifact *RunarArtifact, args []interface{}) {
	params := artifact.PqPubKeyParams
	if params == nil {
		if artifact.ANF == nil {
			return
		}
		names := make([]string, len(artifact.ABI.Constructor.Params))
		for i, p := range artifact.ABI.Constructor.Params {
			names[i] = p.Name
		}
		params = pqPubKeyParamsFromANF(artifact.ANF, names)
	}
	for _, p := range params {
		if p.Index < 0 || p.Index >= len(args) {
			continue
		}
		// F-0446: normalise exactly as checkByteStringCtorArgs does (string and
		// ByteString are hex text, []byte is raw), or those forms skip the guard.
		var h string
		switch t := args[p.Index].(type) {
		case string:
			h = t
		case ByteString:
			h = string(t)
		case []byte:
			h = hex.EncodeToString(t)
		default:
			continue // refused by checkByteStringCtorArgs
		}
		if len(h)%2 != 0 || len(h)/2 == p.Length {
			continue
		}
		panic(fmt.Sprintf(
			"RunarContract: constructor arg '%s' is the %s public key and must be exactly %d bytes, got %d. "+
				"A locking script built from it would refuse every valid signature, so the output could never be spent (PQ-F1)",
			p.Name, p.Scheme, p.Length, len(h)/2))
	}
}

// pqPubKeyParamsFromANF derives PqPubKeyParams from an artifact's ANF exactly
// as the compilers do (packages/runar-ir-schema/src/pq-pubkey.ts): every
// method, nested if / loop bodies, `@ref:` aliases, pk = the verifier call's
// third arg, kept to constructor params, deduplicated, sorted by (index, scheme).
func pqPubKeyParamsFromANF(anf *ANFProgram, ctorNames []string) []PqPubKeyParam {
	ctorIdx := map[string]int{}
	for i, n := range ctorNames {
		if _, dup := ctorIdx[n]; !dup {
			ctorIdx[n] = i
		}
	}
	var out []PqPubKeyParam
	seen := map[string]bool{}
	for _, m := range anf.Methods {
		props := map[string]string{} // binding name -> loaded property
		var visit func(name string, v map[string]interface{})
		walk := func(arr []interface{}) {
			for _, b := range arr {
				bm, _ := b.(map[string]interface{})
				name, _ := bm["name"].(string)
				if v, ok := bm["value"].(map[string]interface{}); ok {
					visit(name, v)
				}
			}
		}
		visit = func(name string, v map[string]interface{}) {
			switch kind, _ := v["kind"].(string); kind {
			case "load_prop":
				if pn, ok := v["name"].(string); ok {
					props[name] = pn
				}
			case "load_const":
				if s, ok := v["value"].(string); ok && strings.HasPrefix(s, "@ref:") {
					if target, ok := props[strings.TrimPrefix(s, "@ref:")]; ok {
						props[name] = target
					}
				}
			case "call":
				fn, _ := v["func"].(string)
				callArgs, _ := v["args"].([]interface{})
				if want, isPQ := pqPubKeyLen[fn]; isPQ && len(callArgs) > 2 {
					ref, _ := callArgs[2].(string)
					if prop, ok := props[ref]; ok {
						if idx, isCtor := ctorIdx[prop]; isCtor && !seen[prop+"\x00"+fn] {
							seen[prop+"\x00"+fn] = true
							out = append(out, PqPubKeyParam{Index: idx, Name: prop, Scheme: fn, Length: want})
						}
					}
				}
			}
			for _, nested := range []string{"then", "else", "body"} {
				if arr, ok := v[nested].([]interface{}); ok {
					walk(arr)
				}
			}
		}
		for _, b := range m.Body {
			visit(b.Name, b.Value)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Index != out[j].Index {
			return out[i].Index < out[j].Index
		}
		return out[i].Scheme < out[j].Scheme
	})
	return out
}

// checkByteStringCtorArgs (N-329) panics with *InvalidConstructorArgError when
// a ByteString-family constructor arg is a string that is not an even-length
// hex string. encodeArg treats a string as hex, so raw bytes (e.g. the 20 raw
// bytes of runar.Alice.PubKeyHash) were emitted as a push header followed by
// non-hex text: a corrupt locking script with no error. []byte args are always
// encodable and pass. Any other Go type (nil, numbers, bools, structs) is
// refused too (N-330): encodeArg would stringify it with %v.
func checkByteStringCtorArgs(artifact *RunarArtifact, args []interface{}) {
	for i, param := range artifact.ABI.Constructor.Params {
		if i >= len(args) {
			return
		}
		typ := param.Type
		values := []interface{}{args[i]}
		if param.FixedArray != nil {
			for strings.HasPrefix(typ, "FixedArray<") && strings.HasSuffix(typ, ">") {
				inner := typ[len("FixedArray<") : len(typ)-1]
				comma := strings.LastIndex(inner, ",")
				if comma < 0 {
					break
				}
				typ = strings.TrimSpace(inner[:comma])
			}
			values = flattenNestedValue(args[i], parseFixedArrayDims(param.Type))
		}
		if !byteStringCtorTypes[typ] {
			continue
		}
		for _, v := range values {
			var s string
			switch t := v.(type) {
			case string:
				s = t
			case ByteString:
				s = string(t)
			case []byte:
				s = hex.EncodeToString(t)
			default:
				// N-330: nil, numbers, bools, structs ... would reach
				// encodeArg's fmt.Sprintf("%v") arm and be spliced in as text.
				panic(&InvalidConstructorArgError{Message: fmt.Sprintf(
					"RunarContract: constructor arg '%s' (%s) of %s must be an even-length hex string",
					param.Name, param.Type, artifact.ContractName)})
			}
			if !isHexBytes(s) {
				panic(&InvalidConstructorArgError{Message: fmt.Sprintf(
					"RunarContract: constructor arg '%s' (%s) of %s must be an even-length hex string",
					param.Name, param.Type, artifact.ContractName)})
			}
			// N-073: a fixed-width type must have its declared width (N-045).
			if err := checkFixedWidthValue(s, typ, fmt.Sprintf("RunarContract: constructor arg '%s'", param.Name)); err != nil {
				panic(&InvalidConstructorArgError{Message: err.Error()})
			}
		}
	}
}

// flattenFixedArrayCtorArgs walks the user-facing (grouped) constructor
// argument list and expands any grouped FixedArray arg (a nested Go
// slice) into its underlying flat scalar slots. Scalar args pass
// through unchanged. Mirrors the TS SDK `flattenFixedArrayArgs` helper.
func flattenFixedArrayCtorArgs(args []interface{}, abiParams []ABIParam) []interface{} {
	if len(abiParams) == 0 {
		return args
	}
	var out []interface{}
	for i, param := range abiParams {
		if i >= len(args) {
			out = append(out, nil)
			continue
		}
		if param.FixedArray != nil {
			dims := parseFixedArrayDims(param.Type)
			flat := flattenNestedValue(args[i], dims)
			out = append(out, flat...)
		} else {
			out = append(out, args[i])
		}
	}
	return out
}

// flattenFixedArrayState spreads every grouped FixedArray entry of a state
// record (`table` holding a possibly-nested slice of length N) over the
// SYNTHETIC scalar names the leaves are really called (`table__0`..`table__3`,
// `grid__0__0`..`grid__1__1`, ...). The grouped entries are kept as well, for
// callers that read them afterwards.
//
// This is the ANF-interpreter boundary. Pass `03b-expand-fixed-arrays` runs
// BEFORE ANF lowering, so the ANF program has no property called `table` at
// all -- every `load_prop` / `update_prop` in the method body names one of the
// synthetic leaves. Handing the interpreter the grouped map left it evaluating
// `this.table[i]++` against an ABSENT property, falling back to the property's
// initialValue (or its constructor arg), and a runtime-index write rewrites
// every leaf -- so a call on a contract restored from chain silently rewound
// the whole array to its deploy-time contents and committed that to the
// continuation output.
//
// Mirrors `flattenFixedArrayState` in packages/runar-sdk/src/contract.ts and
// `_flatten_fixed_array_state` in packages/runar-py/runar/sdk/contract.py,
// including their two rules: a non-slice value is NOT spread over N leaves
// (nothing sensible to spread), and an explicitly-supplied scalar wins over the
// grouped slice it is also spelled inside.
func flattenFixedArrayState(state map[string]interface{}, fields []StateField) map[string]interface{} {
	out := make(map[string]interface{}, len(state))
	for k, v := range state {
		out[k] = v
	}
	for _, field := range fields {
		if field.FixedArray == nil {
			continue
		}
		value, ok := state[field.Name]
		if !ok || asInterfaceSlice(value) == nil {
			continue
		}
		flat := flattenNestedValue(value, parseFixedArrayDims(field.Type))
		for i, name := range field.FixedArray.SyntheticNames {
			if _, exists := out[name]; exists {
				continue
			}
			if i < len(flat) {
				out[name] = flat[i]
			}
		}
	}
	return out
}

// regroupFixedArrayState rebuilds each grouped FixedArray entry of a state
// record from the synthetic scalar leaves the ANF interpreter writes, so the
// user-facing `GetState()["table"]` and the serializer's grouped fallback both
// see the post-call value rather than the pre-call one. Synthetic entries are
// left in place; non-FixedArray fields pass through untouched.
//
// A field whose leaves are entirely absent from the map is left alone: the
// method did not touch that array, so there is nothing to reconstruct. A leaf
// the method did not write falls back to its pre-call value from `state`'s
// grouped entry, so a partial write keeps the untouched slots instead of
// zeroing them.
//
// Mirrors `regroupFixedArrayState` in packages/runar-sdk/src/contract.ts and
// `_regroup_fixed_array_state` in packages/runar-py/runar/sdk/contract.py.
func regroupFixedArrayState(state map[string]interface{}, fields []StateField) map[string]interface{} {
	out := make(map[string]interface{}, len(state))
	for k, v := range state {
		out[k] = v
	}
	for _, field := range fields {
		if field.FixedArray == nil {
			continue
		}
		names := field.FixedArray.SyntheticNames
		flat := make([]interface{}, len(names))
		written := make([]bool, len(names))
		sawAny := false
		for i, name := range names {
			if v, ok := out[name]; ok {
				flat[i] = v
				written[i] = true
				sawAny = true
			}
		}
		if !sawAny {
			continue
		}
		dims := parseFixedArrayDims(field.Type)
		if prior, ok := state[field.Name]; ok && asInterfaceSlice(prior) != nil {
			priorFlat := flattenNestedValue(prior, dims)
			for i := range flat {
				if !written[i] && i < len(priorFlat) {
					flat[i] = priorFlat[i]
				}
			}
		}
		out[field.Name] = regroupNestedValue(flat, dims)
	}
	return out
}

// Connect stores a provider and signer on this contract so they don't need
// to be passed to every Deploy() and Call() invocation.
func (c *RunarContract) Connect(provider Provider, signer Signer) {
	c.provider = provider
	c.signer = signer
}

// isAutoInjectedWitnessParam reports whether a param is an intent-intrinsic
// witness the compiler auto-injects (`_prevOutScript_<i>` from
// extractPrevOutputScript, `_serialisedOutputs` from requireOutputP2PKH).
// Its value comes from SetPrevOutScript / SetSerialisedOutputs.
func isAutoInjectedWitnessParam(name string) bool {
	return strings.HasPrefix(name, "_prevOutScript_") || name == "_serialisedOutputs"
}

// isSdkSuppliedParam reports whether the SDK supplies a param itself, so it is
// never part of the caller's args slice: the intent witnesses always, plus the
// stateful continuation params (SigHashPreimage, _changePKH, _changeAmount,
// _newAmount) on stateful contracts. Single source of truth for PrepareCall's
// arity check and the typed-wrapper codegen.
func isSdkSuppliedParam(name, typ string, isStateful bool) bool {
	if isAutoInjectedWitnessParam(name) {
		return true
	}
	return isStateful && (typ == "SigHashPreimage" ||
		name == "_changePKH" ||
		name == "_changeAmount" ||
		name == "_newAmount")
}

// SetPrevOutScript supplies the prev-output locking-script witness for input
// `inputIndex`. Required for methods that call `extractPrevOutputScript(inputIndex)`,
// which the compiler lowers into an auto-injected `_prevOutScript_<inputIndex>`
// ABI param. The bytes are passed as a hex string (with or without 0x prefix).
func (c *RunarContract) SetPrevOutScript(inputIndex int, bytesHex string) error {
	norm, err := normalizeWitnessBytes(bytesHex)
	if err != nil {
		return err
	}
	if c.prevOutScripts == nil {
		c.prevOutScripts = make(map[int]string)
	}
	c.prevOutScripts[inputIndex] = norm
	return nil
}

// SetPrevOutScriptBytes is the []byte-input convenience overload of
// SetPrevOutScript.
func (c *RunarContract) SetPrevOutScriptBytes(inputIndex int, b []byte) {
	if c.prevOutScripts == nil {
		c.prevOutScripts = make(map[int]string)
	}
	c.prevOutScripts[inputIndex] = hex.EncodeToString(b)
}

// SetSerialisedOutputs supplies the serialised-outputs witness for the current
// call. Required for methods that call `requireOutputP2PKH(...)`, which the
// compiler lowers into an auto-injected `_serialisedOutputs` ABI param.
func (c *RunarContract) SetSerialisedOutputs(bytesHex string) error {
	norm, err := normalizeWitnessBytes(bytesHex)
	if err != nil {
		return err
	}
	c.serialisedOutputs = norm
	c.serialisedOutputsSet = true
	return nil
}

// SetSerialisedOutputsBytes is the []byte-input convenience overload of
// SetSerialisedOutputs.
func (c *RunarContract) SetSerialisedOutputsBytes(b []byte) {
	c.serialisedOutputs = hex.EncodeToString(b)
	c.serialisedOutputsSet = true
}

// buildIntentWitnessHex builds the trailing witness-hex for the auto-injected
// intent-intrinsic params of a method, in ABI order (`_prevOutScript_*` first,
// then `_serialisedOutputs`). Each value is pushed via PUSHDATA so that the
// on-chain method body's `load_param` lifts the exact bytes the caller set.
//
// Returns WitnessValueMissingError for any auto-injected param the caller
// hasn't supplied via SetPrevOutScript / SetSerialisedOutputs.
func (c *RunarContract) buildIntentWitnessHex(method *ABIMethod) (string, error) {
	hexOut := ""
	for _, p := range method.Params {
		if strings.HasPrefix(p.Name, "_prevOutScript_") {
			idxStr := strings.TrimPrefix(p.Name, "_prevOutScript_")
			idx, convErr := strconv.Atoi(idxStr)
			if convErr != nil {
				return "", fmt.Errorf("malformed auto-injected param name '%s'", p.Name)
			}
			val, ok := c.prevOutScripts[idx]
			if !ok {
				return "", &WitnessValueMissingError{
					ParamName:    p.Name,
					MethodName:   method.Name,
					ContractName: c.Artifact.ContractName,
				}
			}
			hexOut += EncodePushData(val)
		} else if p.Name == "_serialisedOutputs" {
			if !c.serialisedOutputsSet {
				return "", &WitnessValueMissingError{
					ParamName:    p.Name,
					MethodName:   method.Name,
					ContractName: c.Artifact.ContractName,
				}
			}
			hexOut += EncodePushData(c.serialisedOutputs)
		}
	}
	return hexOut, nil
}

// normalizeWitnessBytes normalizes a hex string (with or without 0x prefix,
// any casing) into a lowercase hex string suitable for EncodePushData.
func normalizeWitnessBytes(s string) (string, error) {
	h := s
	if len(h) >= 2 && (h[:2] == "0x" || h[:2] == "0X") {
		h = h[2:]
	}
	if len(h)%2 != 0 {
		return "", fmt.Errorf("witness value: hex string must have even length (got %d)", len(h))
	}
	for _, c := range h {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", fmt.Errorf("witness value: invalid hex characters")
		}
	}
	return strings.ToLower(h), nil
}

// decodeExactCodePartLenPins decodes the value of every EQUALITY
// `verify_code_part_len` pin in a compiled script.
//
// The compiler emits the pin as a fixed-width, unambiguous nine-byte run:
//
//	76 | 04 LL LL LL LL | 81 | (9c | a2) | 69
//	OP_DUP  <len LE32>    OP_BIN2NUM  cmp  OP_VERIFY
//
// `9c` is OP_NUMEQUAL -- an exact pin, the only variant a longer code part can
// violate. `a2` is OP_GREATERTHANOREQUAL, a lower bound that extra bytes
// satisfy, so it is deliberately not returned here.
//
// Since N-051 every pin is an equality (9c); `a2` only appears in artifacts
// from older compilers.
//
// The caller decodes from the BUILT code script (assertCodePartLengthPinHonoured)
// so a deploy-time pin (an N-051 `codePartLenSlots` field, patched to the
// inscribed length) is read at its real value. A caller-supplied byte string
// that happens to contain the nine-byte run can only add a spurious pin and
// make the guard refuse more, never less.
func decodeExactCodePartLenPins(scriptHex string) []int {
	var values []int
	for i := 0; i+18 <= len(scriptHex); i += 2 {
		seq := scriptHex[i : i+18]
		if seq[0:4] != "7604" {
			continue
		}
		if seq[12:14] != "81" {
			continue
		}
		if seq[14:16] != "9c" {
			continue
		}
		if seq[16:18] != "69" {
			continue
		}
		raw, err := hex.DecodeString(seq[4:12])
		if err != nil {
			continue
		}
		value := 0
		for b := 3; b >= 0; b-- { // little-endian
			value = value<<8 | int(raw[b])
		}
		values = append(values, value)
	}
	return values
}

// assertCodePartLengthPinHonoured verifies that every equality
// `verify_code_part_len` pin the compiler baked into this artifact still
// describes the code part this contract produces.
//
// The check is the invariant itself, not a restatement of the compiler's
// derivation: it decodes the pinned number straight out of the built code
// script (deploy-time N-051 slots already patched) and compares it to
// getCodePartHex(). So it permits every combination that
// actually works -- a stateless contract or a fixed-size state layout carries
// no pin at all, and a lower-bound pin is satisfied by a longer code part --
// and rejects only the shape that would lock funds.
func (c *RunarContract) assertCodePartLengthPinHonoured() error {
	// Decode from the code this contract really deploys: a deploy-time pin
	// (N-051 `codePartLenSlots`) is patched to the inscribed length there.
	pinned := decodeExactCodePartLenPins(c.buildCodeScript())
	if len(pinned) == 0 {
		return nil
	}
	actual := len(c.getCodePartHex()) / 2
	for _, value := range pinned {
		if value == actual {
			continue
		}
		return fmt.Errorf(
			"RunarContract.WithInscription: %s pins SIZE(_codePart) == %d, but with "+
				"this inscription attached the code part is %d bytes. Deploying it would "+
				"make every spend fail OP_VERIFY and lock the contract's funds permanently. "+
				"An inscription cannot be attached to a stateful contract with a "+
				"variable-length state section: the envelope is part of the code part, and "+
				"its length is not known when the pin is compiled",
			c.Artifact.ContractName, value, actual,
		)
	}
	return nil
}

// WithInscription attaches a 1sat ordinals inscription to this contract. The
// inscription envelope is injected into the locking script between the compiled
// code and the state section (if any). Once deployed, the inscription is
// immutable -- it persists identically across all state transitions.
//
// N-043 -- returns an error when the envelope would break the contract's own
// `SIZE(_codePart)` pin. A stateful contract with a variable-length state
// section carries an equality pin on the deployed code-part length, and the
// envelope lands INSIDE the code part (see getCodePartHex). The compiler bakes
// that number before any inscription exists, so the pinned length and the real
// one differ by the envelope's size and every honest spend aborts at OP_VERIFY
// -- with the funds already committed. Refusing here turns a permanent, silent
// lock into a loud error before a single satoshi moves.
func (c *RunarContract) WithInscription(inscription *Inscription) (*RunarContract, error) {
	previous := c.inscription
	c.inscription = inscription
	if err := c.assertCodePartLengthPinHonoured(); err != nil {
		c.inscription = previous
		return nil, err
	}
	return c, nil
}

// GetInscription returns the current inscription, if any.
func (c *RunarContract) GetInscription() *Inscription {
	return c.inscription
}

// Deploy deploys the contract by creating a UTXO with the locking script.
// If provider or signer is nil, falls back to the ones stored via Connect().
func (c *RunarContract) Deploy(
	provider Provider,
	signer Signer,
	options DeployOptions,
) (string, *TransactionData, error) {
	if provider == nil {
		provider = c.provider
	}
	if signer == nil {
		signer = c.signer
	}
	if provider == nil || signer == nil {
		return "", nil, fmt.Errorf("RunarContract.Deploy: no provider/signer available. Call Connect() or pass them explicitly")
	}
	// F-0072: the coins that pay are the funding signer's, so look them up at its
	// address and never guess who gets the change.
	fundingSigner := options.FundingSigner
	if fundingSigner == nil {
		fundingSigner = signer
	} else if options.ChangeAddress == "" {
		return "", nil, fmt.Errorf("RunarContract.Deploy: %s", fundingSignerNeedsChangeAddress)
	}
	address, err := fundingSigner.GetAddress()
	if err != nil {
		return "", nil, fmt.Errorf("RunarContract.Deploy: getting address: %w", err)
	}
	changeAddress := options.ChangeAddress
	if changeAddress == "" {
		changeAddress = address
	}
	if err := assertNoPublishedTestKey(provider.GetNetwork(), address, changeAddress, c.Artifact.ContractName+".Deploy"); err != nil {
		return "", nil, err
	}
	if err := checkFixedArrayShapes(c.Artifact.StateFields, c.state); err != nil {
		return "", nil, fmt.Errorf("RunarContract.Deploy: %w", err)
	}
	lockingScript := c.GetLockingScript()

	// DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
	if guardErr := assertScriptHexUnderLimit(
		lockingScript, MaxScriptBytes,
		fmt.Sprintf("%s.Deploy", c.Artifact.ContractName),
	); guardErr != nil {
		return "", nil, guardErr
	}

	// R-062: and refuse to fund a script reaching a builtin the compiler does
	// not claim is sound unless the caller says so here, in the same breath as
	// the money.
	if guardErr := assertUnsoundPrimitivesAcknowledged(
		c.Artifact, options.AcknowledgeUnsound,
		fmt.Sprintf("%s.Deploy", c.Artifact.ContractName),
	); guardErr != nil {
		return "", nil, guardErr
	}

	// Fetch fee rate and funding UTXOs
	feeRate, err := provider.GetFeeRate()
	if err != nil {
		return "", nil, fmt.Errorf("RunarContract.Deploy: getting fee rate: %w", err)
	}
	allUtxos, err := provider.GetUtxos(address)
	if err != nil {
		return "", nil, fmt.Errorf("RunarContract.Deploy: getting UTXOs: %w", err)
	}
	if len(allUtxos) == 0 {
		return "", nil, fmt.Errorf("RunarContract.Deploy: no UTXOs found for address %s", address)
	}
	utxos := SelectUtxos(allUtxos, options.Satoshis, len(lockingScript)/2, feeRate)

	// Build the deploy transaction
	changeScript := BuildP2PKHScript(changeAddress)
	deployTx, inputCount, err := BuildDeployTransaction(
		lockingScript,
		utxos,
		options.Satoshis,
		changeAddress,
		changeScript,
		feeRate,
	)
	if err != nil {
		return "", nil, fmt.Errorf("RunarContract.Deploy: %w", err)
	}

	// Sign all inputs. Deploy inputs are all P2PKH funding, signed by
	// fundingSigner when set (issue #134): the deploy signer may not own the
	// funding coins. Defaults to the connected signer.
	for i := 0; i < inputCount; i++ {
		utxo := utxos[i]
		sig, err := fundingSigner.Sign(deployTx.Hex(), i, utxo.Script, utxo.Satoshis, nil)
		if err != nil {
			return "", nil, fmt.Errorf("RunarContract.Deploy: signing input %d: %w", i, err)
		}
		pubKey, err := fundingSigner.GetPublicKey()
		if err != nil {
			return "", nil, fmt.Errorf("RunarContract.Deploy: getting public key: %w", err)
		}
		// Build P2PKH unlocking script: <sig> <pubkey>
		unlockScriptHex := EncodePushData(sig) + EncodePushData(pubKey)
		unlockLS, _ := sdkscript.NewFromHex(unlockScriptHex)
		deployTx.Inputs[i].UnlockingScript = unlockLS
	}

	// Broadcast
	txid, err := provider.Broadcast(deployTx)
	if err != nil {
		return "", nil, fmt.Errorf("RunarContract.Deploy: broadcasting: %w", err)
	}

	// Track the deployed UTXO
	c.currentUtxo = &UTXO{
		Txid:        txid,
		OutputIndex: 0,
		Satoshis:    options.Satoshis,
		Script:      lockingScript,
	}

	tx, err := provider.GetTransaction(txid)
	if err != nil {
		// Fallback: construct a minimal transaction from what we know
		tx = &TransactionData{
			Txid:    txid,
			Version: 1,
			Outputs: []TxOutput{{Satoshis: options.Satoshis, Script: lockingScript}},
			Raw:     deployTx.Hex(),
		}
	}

	return txid, tx, nil
}

// Call invokes a public method on the contract (spends the UTXO).
// For stateful contracts, a new UTXO is created with the updated state.
// Delegates to PrepareCall() + sign + FinalizeCall().
func (c *RunarContract) Call(
	methodName string,
	args []interface{},
	provider Provider,
	signer Signer,
	options *CallOptions,
) (string, *TransactionData, error) {
	if provider == nil {
		provider = c.provider
	}
	if signer == nil {
		signer = c.signer
	}
	if provider == nil || signer == nil {
		return "", nil, fmt.Errorf("RunarContract.Call: no provider/signer available. Call Connect() or pass them explicitly")
	}

	prepared, err := c.PrepareCall(methodName, args, provider, signer, options)
	if err != nil {
		return "", nil, err
	}

	signatures := make(map[int]string)
	for _, idx := range prepared.SigIndices {
		// Stateful contracts: checkPreimage is auto-injected at method entry, so
		// the user checkSig executes AFTER the OP_CODESEPARATOR — the sighash
		// must be computed over the subscript trimmed at that separator. Issue
		// #42: the trim must land at the *real* on-chain codesep byte position,
		// which getCodeSepIndex now recovers via findCodesepOffsets.
		// Stateless contracts: the user controls statement order and may place
		// checkSig BEFORE the codesep (e.g. CovenantVault) — those must use the
		// FULL script, so the trim stays gated on the parent class. A stateful
		// contract with ZERO mutable fields (empty StateFields) still injects
		// checkPreimage at entry, so the trim is gated on parentStateful
		// (artifact ParentClass), NOT isStateful (issue #44).
		// F-0204: that is the rule for an artifact without ScriptCodeParams;
		// with the field, each Sig gets the part the compiler recorded for it.
		subscript, partErr := c.sigSubscript(prepared.contractUtxo.Script, c.findMethodIndex(methodName), idx, prepared.sigSepIdx)
		if partErr != nil {
			return "", nil, partErr
		}
		sig, sigErr := signer.Sign(prepared.TxHex, 0, subscript, prepared.contractUtxo.Satoshis, nil)
		if sigErr != nil {
			return "", nil, fmt.Errorf("RunarContract.Call: signing Sig param %d: %w", idx, sigErr)
		}
		signatures[idx] = sig
	}

	// Not FinalizeCall: that one checks signatures made outside the SDK, and
	// MockSignerImpl returns a placeholder.
	return c.finalizeCallAndCommit(prepared, signatures, nil, provider)
}

// PrepareCall builds the transaction for a method call without signing the
// primary contract input's Sig params. Returns a PreparedCall containing the
// BIP-143 sighash that external signers need, plus opaque internals for
// FinalizeCall().
//
// P2PKH funding inputs and additional contract inputs ARE signed with the
// provided signer. Only the primary contract input's Sig params are left
// as 72-byte placeholders.
func (c *RunarContract) PrepareCall(
	methodName string,
	args []interface{},
	provider Provider,
	signer Signer,
	options *CallOptions,
) (*PreparedCall, error) {
	if provider == nil {
		provider = c.provider
	}
	if signer == nil {
		signer = c.signer
	}
	if provider == nil || signer == nil {
		return nil, fmt.Errorf("RunarContract.PrepareCall: no provider/signer available. Call Connect() or pass them explicitly")
	}

	// D12 SDK-F1/F2: PrepareCall never leaves the tracked state changed. The
	// body below derives the post-call state into c.state (every builder reads
	// it there) and records it in PreparedCall.stateAfter; this snapshot is put
	// back before returning, on success AND on error. FinalizeCall commits
	// stateAfter only after a successful broadcast, so a failed or abandoned
	// PreparedCall needs no cleanup and cannot strand the contract on a state
	// the chain never reached.
	stateBefore := copyStateMap(c.state)
	defer func() { c.state = stateBefore }()
	return c.prepareCallInner(methodName, args, provider, signer, options)
}

func (c *RunarContract) prepareCallInner(
	methodName string,
	args []interface{},
	provider Provider,
	signer Signer,
	options *CallOptions,
) (*PreparedCall, error) {

	// Funding (and terminal fee) inputs are signed by fundingSigner when set
	// (issue #134). The method's own Sig args stay with the connected signer.
	fundingSigner := signer
	if options != nil && options.FundingSigner != nil {
		fundingSigner = options.FundingSigner
	}

	// Validate method exists
	method := c.findMethod(methodName)
	if method == nil {
		return nil, fmt.Errorf(
			"RunarContract.PrepareCall: method '%s' not found in %s",
			methodName, c.Artifact.ContractName,
		)
	}

	// F-0450: every state this call can serialize or hand to the interpreter.
	states := []map[string]interface{}{c.state}
	if options != nil {
		states = append(states, options.NewState)
		for _, out := range options.Outputs {
			states = append(states, out.State)
		}
	}
	for _, state := range states {
		if err := checkFixedArrayShapes(c.Artifact.StateFields, state); err != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall(%s): %w", methodName, err)
		}
	}

	isStateful := len(c.Artifact.StateFields) > 0
	// parentStateful gates ONLY the issue-#42/#44 terminal sighash subscript
	// trim. A StatefulSmartContract with zero mutable fields has empty
	// StateFields yet still auto-injects checkPreimage at method entry, so its
	// user checkSig runs after the OP_CODESEPARATOR. ParentClass is the
	// authoritative signal; fall back to isStateful for older artifacts.
	parentStateful := isStateful
	if c.Artifact.ParentClass != "" {
		parentStateful = c.Artifact.ParentClass == "StatefulSmartContract"
	}
	methodNeedsChange := false
	methodNeedsNewAmount := false
	for _, p := range method.Params {
		if p.Name == "_changePKH" {
			methodNeedsChange = true
		}
		if p.Name == "_newAmount" {
			methodNeedsNewAmount = true
		}
	}
	// N-038: a SIGHASH_SINGLE stateful method continues the contract but takes
	// no _changePKH (BIP-143 SINGLE does not commit the change output), so
	// "has a continuation" is read from the ABI's sighash base + isTerminal,
	// not from the change param alone.
	methodHasContinuation := methodNeedsChange ||
		(method.SigHashType != nil && (*method.SigHashType&0x1f) == 0x03 &&
			(method.IsTerminal == nil || !*method.IsTerminal))
	// Whether the unlocking script is prefixed with _codePart. New artifacts
	// carry the authoritative UsesCodePart flag (true for continuation builders
	// AND terminal var-length-state readers — issue #100). Older artifacts lack
	// it; fall back to the legacy rule (codePart iff continuation).
	methodUsesCodePart := methodNeedsChange
	if method.UsesCodePart != nil {
		methodUsesCodePart = *method.UsesCodePart
	}
	// F-1345: a terminal stateful method has no continuation output. Without
	// TerminalOutputs the contract value goes back to the caller as change;
	// re-creating the contract here would report e.g. a burn that never
	// happened. Options that describe a continuation are refused. An artifact
	// without the flag keeps the continuation: absent also means "not terminal".
	isTerminalMethod := isStateful && method.IsTerminal != nil && *method.IsTerminal
	if isTerminalMethod && options != nil {
		var unusable []string
		if len(options.Outputs) > 0 {
			unusable = append(unusable, "CallOptions.Outputs")
		}
		if len(options.NewState) > 0 {
			unusable = append(unusable, "CallOptions.NewState")
		}
		if options.Satoshis != 0 {
			unusable = append(unusable, "CallOptions.Satoshis")
		}
		if len(unusable) > 0 {
			return nil, fmt.Errorf(
				"RunarContract.PrepareCall: method '%s' is terminal and has no continuation output, so %s cannot be used. "+
					"Pass TerminalOutputs to choose the outputs, or omit it to return the contract value as change",
				methodName, strings.Join(unusable, ", "),
			)
		}
	}
	// Drop auto-injected continuation params AND intent-intrinsic witness
	// params (`_prevOutScript_<i>`, `_serialisedOutputs`) from the
	// user-facing arg count check. Witness values come from
	// SetPrevOutScript / SetSerialisedOutputs, not from the args slice.
	// Shared with the typed-wrapper codegen (F-245).
	var userParams []ABIParam
	for _, p := range method.Params {
		if !isSdkSuppliedParam(p.Name, p.Type, isStateful) {
			userParams = append(userParams, p)
		}
	}
	if len(userParams) != len(args) {
		return nil, fmt.Errorf(
			"RunarContract.PrepareCall: method '%s' expects %d args, got %d",
			methodName, len(userParams), len(args),
		)
	}

	if c.currentUtxo == nil {
		return nil, fmt.Errorf(
			"RunarContract.PrepareCall: contract is not deployed. Call Deploy() or FromTxId() first.",
		)
	}

	// DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
	if guardErr := assertScriptHexUnderLimit(
		c.currentUtxo.Script, MaxScriptBytes,
		fmt.Sprintf("%s.Call(%s)", c.Artifact.ContractName, methodName),
	); guardErr != nil {
		return nil, guardErr
	}

	contractUtxo := *c.currentUtxo

	// F-0072: the coins that pay are the funding signer's, so look them up at its
	// address and never guess who gets the change. A call with TerminalOutputs
	// looks up no coins and has no change output.
	if options != nil && options.FundingSigner != nil && options.ChangeAddress == "" && len(options.TerminalOutputs) == 0 {
		return nil, fmt.Errorf("RunarContract.PrepareCall: %s", fundingSignerNeedsChangeAddress)
	}
	address, err := fundingSigner.GetAddress()
	if err != nil {
		return nil, fmt.Errorf("RunarContract.PrepareCall: getting address: %w", err)
	}

	changeAddress := ""
	if options != nil && options.ChangeAddress != "" {
		changeAddress = options.ChangeAddress
	}
	if changeAddress == "" {
		changeAddress = address
	}

	// Detect auto-compute params (user passed nil)
	resolvedArgs := make([]interface{}, len(args))
	copy(resolvedArgs, args)
	var sigIndices []int
	var prevoutsIndices []int
	preimageIndex := -1
	for i, param := range userParams {
		if param.Type == "Sig" && args[i] == nil {
			sigIndices = append(sigIndices, i)
			resolvedArgs[i] = strings.Repeat("00", 72)
		}
		// Issue #106: EmptySig is intentionally NOT collected here — it is not
		// nil, so it is never added to sigIndices and never signed. It stays in
		// resolvedArgs and encodeArg emits OP_0 (empty sig) for it, satisfying
		// BIP146 NULLFAIL on the failing branch of an OR-CHECKSIG method.
		if param.Type == "PubKey" && args[i] == nil {
			pubKey, pkErr := signer.GetPublicKey()
			if pkErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: getting public key for PubKey param: %w", pkErr)
			}
			resolvedArgs[i] = pubKey
		}
		if param.Type == "SigHashPreimage" && args[i] == nil {
			preimageIndex = i
			resolvedArgs[i] = strings.Repeat("00", 181)
		}
		if param.Type == "ByteString" && args[i] == nil {
			if !isAutoPrevoutsParam(param) {
				return nil, errNilNonSigArg("RunarContract.PrepareCall", param, i)
			}
			prevoutsIndices = append(prevoutsIndices, i)
			nExtra := 0
			if options != nil {
				nExtra = len(options.AdditionalContractInputs)
			}
			estimatedInputs := 1 + nExtra + 1
			resolvedArgs[i] = strings.Repeat("00", 36*estimatedInputs)
		}
	}

	// F-0162: numeric / boolean args take native values, and no nil survives
	// auto-resolution (it would be encoded as the text "<nil>").
	for i, param := range userParams {
		if p := typedArgProblem(param, resolvedArgs[i], true); p != "" {
			return nil, fmt.Errorf("RunarContract.PrepareCall: method '%s' arg '%s' (%s) %s", methodName, param.Name, param.Type, p)
		}
	}

	// N-045 (defence in depth): a fixed-width method arg must have its
	// declared width — a covenant may copy it straight into its state.
	for i, param := range userParams {
		if err := checkFixedWidthValue(resolvedArgs[i], param.Type,
			fmt.Sprintf("RunarContract.PrepareCall: method '%s' arg '%s' (index %d)", methodName, param.Name, i)); err != nil {
			return nil, err
		}
	}

	// Soft heuristic (issue #106): warn only for likely OR-CHECKSIG, not genuine
	// multi-sig. Two or more AUTO-signed Sig slots on an OR-CHECKSIG method means
	// every branch gets a real signature, and the branch that fails then carries a
	// non-empty invalid one — which BIP146 NULLFAIL rejects, taking the whole
	// spend with it. Pass EmptySig for the non-matching branch instead.
	//
	// The other six SDKs have carried this warning since issue #106; Go, Ruby,
	// Java and Zig documented the hazard in a comment but never emitted it.
	if len(sigIndices) >= 2 && isLikelyOrChecksig(c.Artifact) {
		fmt.Fprintf(os.Stderr,
			"runar-sdk: warning: %s.Call(%q) has %d auto-signed Sig slots. "+
				"If this is an OR-CHECKSIG method, pass EmptySig for the "+
				"non-matching branch(es) to satisfy BIP146 NULLFAIL (issue #106).\n",
			c.Artifact.ContractName, methodName, len(sigIndices))
	}

	needsOpPushTx := preimageIndex >= 0 || isStateful

	// Compute method selector (needed for both terminal and non-terminal)
	//
	// N-270: methodIndex must be the REAL index among public methods
	// whenever getCodeSepIndex(methodIndex) is going to use it — not just
	// when isStateful (len(StateFields) > 0). A zero-mutable-field
	// StatefulSmartContract has empty StateFields (isStateful false) but
	// still auto-injects checkPreimage per method, each with its OWN
	// OP_CODESEPARATOR offset, so a call to any method but the first used
	// to sign against method 0's offset. methodSelectorHex stays gated on
	// isStateful: it is appended only by the isStateful unlock-building
	// branch below — the stateless branch pushes its own selector via
	// BuildUnlockingScript(), independent of this variable.
	methodSelectorHex := ""
	methodIndex := 0
	publicMethodsForIndex := c.getPublicMethods()
	if len(publicMethodsForIndex) > 1 {
		for i, m := range publicMethodsForIndex {
			if m.Name == methodName {
				methodIndex = i
				if isStateful {
					methodSelectorHex = encodeScriptNumber(int64(i))
				}
				break
			}
		}
	}

	// F-0204: refuse a method no single digest covers before building anything.
	// A preimage the caller supplied needs no lookup. A contract with state fields
	// takes none from the caller: the SDK supplies them all.
	var preimageSlots []int
	if !isStateful {
		preimageSlots = []int{}
		for i, param := range userParams {
			if param.Type == "SigHashPreimage" && args[i] == nil {
				preimageSlots = append(preimageSlots, i)
			}
		}
	}
	if len(sigIndices) > 0 {
		if _, _, sepErr := c.recordedSeparator(methodIndex, "Sig", sigIndices); sepErr != nil {
			return nil, sepErr
		}
	}
	{
		position, recorded, sepErr := c.recordedSeparator(methodIndex, "SigHashPreimage", preimageSlots)
		if recorded {
			_, sepErr = c.separatorOffset(position)
		}
		if sepErr != nil {
			return nil, sepErr
		}
	}

	// Compute change PKH for stateful methods that need it
	changePKHHex := ""
	if isStateful && methodNeedsChange && options != nil && options.FundingSigner != nil &&
		options.ChangeAddress != "" && options.ChangePubKey == "" {
		// F-0072: the covenant pays the change to a pubkey hash, and the caller
		// named it: 76a914<pkh>88ac.
		changePKHHex = BuildP2PKHScript(options.ChangeAddress)[6:46]
	} else if isStateful && methodNeedsChange {
		changePubKeyHex := ""
		if options != nil && options.ChangePubKey != "" {
			changePubKeyHex = options.ChangePubKey
		} else {
			pk, pkErr := signer.GetPublicKey()
			if pkErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: getting public key for change PKH: %w", pkErr)
			}
			changePubKeyHex = pk
		}
		pubKeyBytes, decErr := hex.DecodeString(changePubKeyHex)
		if decErr != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall: decoding change pubkey hex: %w", decErr)
		}
		h := sha256.Sum256(pubKeyBytes)
		r := ripemd160.New()
		r.Write(h[:])
		changePKHHex = hex.EncodeToString(r.Sum(nil))
		// N-426: refuse before any signing/broadcast when the explicit change
		// address is not the key the covenant's _changePKH enforces.
		if options != nil && options.ChangeAddress != "" {
			if BuildP2PKHScript(options.ChangeAddress) != BuildP2PKHScript(changePKHHex) {
				return nil, fmt.Errorf("RunarContract.PrepareCall: %s", ChangeAddressMismatchMessage(options.ChangeAddress))
			}
		}
	}

	// Pre-resolve intent-intrinsic witness hex (returns WitnessValueMissingError
	// if a `_prevOutScript_<i>` or `_serialisedOutputs` param wasn't set on the
	// contract). Resolving up-front means the error is raised BEFORE any
	// signing / broadcast work, mirroring the script-size guard above.
	witnessHex, witErr := c.buildIntentWitnessHex(method)
	if witErr != nil {
		return nil, witErr
	}

	// -------------------------------------------------------------------
	// Terminal method path
	// -------------------------------------------------------------------
	if options != nil && len(options.TerminalOutputs) > 0 {
		// prepareCallTerminal never splices a Groth16 witness. Dropping it
		// silently would build a Mode-3 terminal spend that fails on chain
		// with no SDK error, so refuse the combination (F-0578).
		if options.Groth16WAWitness != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall: CallOptions.Groth16WAWitness is not supported together with TerminalOutputs (the terminal path would drop the witness)")
		}
		return c.prepareCallTerminal(
			methodName, resolvedArgs, provider, signer, options,
			isStateful, parentStateful, needsOpPushTx, methodNeedsChange, methodUsesCodePart,
			sigIndices, prevoutsIndices, preimageIndex, preimageSlots,
			methodSelectorHex, changePKHHex, contractUtxo, witnessHex,
		)
	}

	// -------------------------------------------------------------------
	// Non-terminal path
	// -------------------------------------------------------------------

	// Collect additional contract inputs (e.g., for merge)
	var extraContractUtxos []*UTXO
	if options != nil {
		extraContractUtxos = options.AdditionalContractInputs
	}

	// N-227 Part 2 / N-258: the isStateful branch below builds a REAL
	// per-input unlock (its own OP_PUSH_TX preimage + signed Sig args) for
	// every extra contract input via buildStatefulUnlock. The non-stateful
	// branch does the same (N-258) only for a zero-mutable-field
	// StatefulSmartContract whose preimage the SDK derives (parentStateful
	// and needsOpPushTx); there each extra input gets its own preimage and
	// Sig. Any other non-stateful call (a plain SmartContract, or a
	// caller-supplied preimage) has no per-input unlock builder, and shipping
	// the SIZING placeholder as the FINAL unlocking script would broadcast an
	// invalid spend for every input after the primary. Fail closed there.
	if len(extraContractUtxos) > 0 && !isStateful && !(parentStateful && needsOpPushTx) {
		return nil, fmt.Errorf(
			"RunarContract.PrepareCall(%s): additionalContractInputs is not supported for this "+
				"call — only a StatefulSmartContract (with an SDK-derived preimage) builds a real "+
				"unlock for each extra contract input; any other path would ship a placeholder "+
				"unlock and the resulting tx would be invalid",
			methodName,
		)
	}

	// D25: a SIGHASH_SINGLE continuation (the default for a contract whose
	// continuation methods are all mutate-only) commits ONE output per input,
	// at that input's index. A call that spends extra contract inputs into the
	// one continuation (a many-to-one merge) is exactly the twin-input shape
	// SINGLE refuses: every extra input would need its own continuation at its
	// own index, so the tx cannot verify. Fail closed before building it.
	if len(extraContractUtxos) > 0 && c.methodSigHashType(methodName)&0x1f == 0x03 {
		return nil, fmt.Errorf(
			"RunarContract.call(%s): additionalContractInputs cannot be spent into one "+
				"continuation by a SIGHASH_SINGLE method (the default for a contract whose continuation "+
				"methods are all mutate-only, D25): SINGLE commits each input to its own output at its own "+
				"index. Merge with an addOutput method instead (see FungibleToken.merge), or build each "+
				"input's continuation with assembleMultiContractCall",
			methodName,
		)
	}

	// Build contract outputs
	var contractOutputs []ContractOutput
	hasMultiOutput := options != nil && len(options.Outputs) > 0

	// Resolve data outputs declared via this.addDataOutput(...). Explicit
	// options.DataOutputs wins; otherwise run the ANF interpreter to
	// resolve the method body. This also gives us the new state without
	// a second interpreter pass, so reuse it below.
	var resolvedDataOutputs []ContractOutput
	var autoComputedState map[string]interface{}
	// State-class outputs (state continuation + raw) in source order, from the
	// ANF interpreter. Empty for methods that emit no this.addRawOutput(...)
	// (finding G1) — the raw-output branch below is a no-op in that case.
	var anfOrderedOutputs []OrderedOutput
	if isStateful && c.Artifact.ANF != nil {
		namedArgs := buildNamedArgs(userParams, resolvedArgs)
		// The interpreter knows only the EXPANDED scalar property names, so a
		// grouped FixedArray entry has to be spread over its synthetic leaves
		// first -- see flattenFixedArrayState. c.constructorArgs is already
		// flat (NewRunarContract runs flattenFixedArrayCtorArgs).
		flatState := flattenFixedArrayState(c.state, c.Artifact.StateFields)
		// F-024 (R14): a default single-output continuation reads its own
		// satoshis (`continuationAmount()` = `_newAmount`) and the spent
		// UTXO's (`extractAmount(txPreimage)`); both are known before the tx
		// is built, and the state the script re-derives must match.
		//
		// R67: extractScriptCode(txPreimage) gets the contract's OWN real
		// codePart (post-OP_CODESEPARATOR, CompactSize-prefixed exactly as
		// the BIP-143 preimage carries it) instead of the historical empty
		// dummy, so a method like FungibleToken.Merge that inspects its own
		// scriptCode during off-chain state derivation sees realistic bytes
		// rather than aborting substr on an empty value. getCodeSepIndex is
		// the SAME call every other signing path uses to trim the codePart
		// to the post-separator subscript.
		//
		// N-189: trim the SPENT UTXO's locking script (the subscript the
		// primary input's preimage signs), not the bare codePart — BIP-143's
		// scriptCode carries the `OP_RETURN <state>` tail too.
		scriptCodeBody := contractUtxo.Script
		if codeSepIdx := c.codeSepIndexFor(methodIndex, preimageSlots); codeSepIdx >= 0 {
			scriptCodeBody = contractUtxo.Script[(codeSepIdx+1)*2:]
		}
		mockPreimage := MockPreimageAmount{
			ScriptCode: writeVarIntHex(len(scriptCodeBody)/2) + scriptCodeBody,
			Version:    big.NewInt(int64(callTxVersion(c.Artifact, methodName))),
		}
		// D2: extractLocktime / extractSequence / extractOutpoint read the
		// fields of the transaction this call builds: the same locktime and
		// input sequence BuildCallTransaction puts on it, and input 0's
		// outpoint (the spent contract UTXO).
		{
			var lt uint32
			var seq *uint32
			if options != nil {
				if options.Locktime != nil {
					lt = *options.Locktime
				}
				seq = options.Sequence
			}
			mockPreimage.Locktime = new(big.Int).SetUint64(uint64(lt))
			mockPreimage.Sequence = new(big.Int).SetUint64(uint64(resolveInputSequence(lt, seq)))
			if txidBytes, err := hex.DecodeString(contractUtxo.Txid); err == nil && len(txidBytes) == 32 {
				for i, j := 0, len(txidBytes)-1; i < j; i, j = i+1, j-1 {
					txidBytes[i], txidBytes[j] = txidBytes[j], txidBytes[i]
				}
				vout := uint32(contractUtxo.OutputIndex)
				mockPreimage.Outpoint = hex.EncodeToString(txidBytes) +
					hex.EncodeToString([]byte{byte(vout), byte(vout >> 8), byte(vout >> 16), byte(vout >> 24)})
			}
		}
		if c.currentUtxo != nil {
			mockPreimage.Amount = big.NewInt(c.currentUtxo.Satoshis)
			if methodNeedsNewAmount {
				newSats := c.currentUtxo.Satoshis
				if options != nil && options.Satoshis > 0 {
					newSats = options.Satoshis
				}
				namedArgs["_newAmount"] = big.NewInt(newSats)
			}
		}
		namedArgs["txPreimage"] = mockPreimage
		state, dataOuts, _, ordered, err := ComputeNewStateAndDataOutputs(
			c.Artifact.ANF, methodName, flatState, namedArgs, c.constructorArgs,
		)
		if err != nil {
			// FAIL CLOSED (NEW-006). Swallowing this built the stateful
			// continuation from the CURRENT state, which the covenant's
			// hashOutputs binding then rejects -- a silent "your call cannot be
			// broadcast", plus silent loss of the method's data / raw outputs.
			// The interpreter is the only thing that knows the post-state and
			// those payloads, so there is nothing to fall back to.
			return nil, fmt.Errorf(
				"RunarContract.PrepareCall(%q): the ANF interpreter could not evaluate the "+
					"method body, so the state continuation and data outputs this call would "+
					"commit cannot be derived. Refusing to build a transaction from the "+
					"pre-call state: %w", methodName, err)
		}
		// ...and the post-state comes back under those same synthetic names, so
		// regroup before it reaches c.state. Without this the grouped entry
		// keeps its pre-call value and only SerializeState's synthetic-key
		// preference kept the continuation bytes honest.
		merged := make(map[string]interface{}, len(flatState)+len(state))
		for k, v := range flatState {
			merged[k] = v
		}
		for k, v := range state {
			merged[k] = v
		}
		autoComputedState = regroupFixedArrayState(merged, c.Artifact.StateFields)
		resolvedDataOutputs = dataOuts
		anfOrderedOutputs = ordered
	}
	if options != nil && options.DataOutputs != nil {
		resolvedDataOutputs = options.DataOutputs
	}

	newLockingScript := ""
	newSatoshis := int64(0)

	// D25: a bind-class contract's every continuation carries the hidden
	// _spentOutpointHash = sha256(outpoint this input spends), written by the
	// covenant itself. A caller-supplied state (Outputs / NewState) cannot be
	// expected to know it — left out, SerializeState has no value; copied from
	// GetState(), it is the PREVIOUS outpoint's hash and the covenant rejects
	// the spend. No other value can ever validate, so it is always overwritten.
	withOutpointBinding := func(st map[string]interface{}) map[string]interface{} { return st }
	if n := len(c.Artifact.StateFields); isStateful && n > 0 && c.Artifact.StateFields[n-1].Name == "_spentOutpointHash" {
		if txidBytes, err := hex.DecodeString(contractUtxo.Txid); err == nil && len(txidBytes) == 32 {
			wire := make([]byte, 0, 36)
			for i := 31; i >= 0; i-- {
				wire = append(wire, txidBytes[i])
			}
			vout := uint32(contractUtxo.OutputIndex)
			wire = append(wire, byte(vout), byte(vout>>8), byte(vout>>16), byte(vout>>24))
			sum := sha256.Sum256(wire)
			binding := hex.EncodeToString(sum[:])
			withOutpointBinding = func(st map[string]interface{}) map[string]interface{} {
				out := make(map[string]interface{}, len(st)+1)
				for k, v := range st {
					out[k] = v
				}
				out["_spentOutpointHash"] = binding
				return out
			}
		}
	}

	if isStateful && hasMultiOutput {
		codePartHex := c.getCodePartHex()
		for _, out := range options.Outputs {
			stateHex := SerializeState(c.Artifact.StateFields, withOutpointBinding(out.State))
			contractOutputs = append(contractOutputs, ContractOutput{
				Script:   codePartHex + "6a" + stateHex,
				Satoshis: out.Satoshis,
			})
		}
		// F-0448: Outputs[0] is the tracked continuation, so its state is the
		// next state.
		c.mergeState(withOutpointBinding(options.Outputs[0].State))
		// The _newAmount argument, as in TS; it was pushed as 0 on this path.
		newSatoshis = c.currentUtxo.Satoshis
	} else if isStateful && !isTerminalMethod {
		newSatoshis = c.currentUtxo.Satoshis
		// A method whose body is a single this.addOutput(...) (no raw outputs,
		// no auto-injected continuation) records its satoshis in the ANF
		// interpreter's ordered-outputs list. Honor that explicit amount for the
		// continuation instead of defaulting to the spent input's value; an
		// explicit options.Satoshis override still wins below.
		if len(anfOrderedOutputs) == 1 && anfOrderedOutputs[0].Kind == "state" {
			newSatoshis = anfOrderedOutputs[0].Satoshis
		}
		if options != nil && options.Satoshis > 0 {
			newSatoshis = options.Satoshis
		}
		if options != nil && options.NewState != nil {
			// Explicit newState takes priority (backward compat)
			c.mergeState(withOutpointBinding(options.NewState))
		} else if methodHasContinuation && autoComputedState != nil {
			c.mergeState(autoComputedState)
		}
		newLockingScript = c.GetLockingScript()
		// DoS-bound: also reject pathological continuation scripts BEFORE broadcast.
		if guardErr := assertScriptHexUnderLimit(
			newLockingScript, MaxScriptBytes,
			fmt.Sprintf("%s.Call(%s).continuation", c.Artifact.ContractName, methodName),
		); guardErr != nil {
			return nil, guardErr
		}
	}

	// Finding G1: a method that calls this.addRawOutput(...) folds the raw
	// output(s) into the covenant continuation hashOutputs IN SOURCE ORDER,
	// interleaved with the state continuation this.addOutput(...). The single-
	// stateful branch above only builds the state continuation, so the built
	// tx's outputs would mismatch hashOutputs and input 0's OP_VERIFY would
	// reject. Rebuild an ORDERED contractOutputs from the interpreter's source-
	// ordered list. Purely additive: with no raw outputs this is a no-op and
	// existing behaviour is untouched (BuildCallTransaction already emits
	// contractOutputs -> dataOutputs -> change in order and fee-sizes them).
	hasRawOutput := false
	for _, o := range anfOrderedOutputs {
		if o.Kind == "raw" {
			hasRawOutput = true
			break
		}
	}
	if n := len(anfOrderedOutputs); isStateful && !hasRawOutput && !hasMultiOutput && n >= 2 {
		// F-0448: the single-continuation branch above can only build one of
		// two or more addOutput continuations, and the covenant commits to all
		// of them.
		return nil, fmt.Errorf(
			"RunarContract.Call(%s): the method emits %d state continuations, but without "+
				"CallOptions.Outputs the SDK builds only one and the covenant would reject the "+
				"spend. Pass CallOptions.Outputs with one entry per addOutput, in source order",
			methodName, n)
	}
	if isStateful && hasRawOutput {
		stateCount := 0
		for _, o := range anfOrderedOutputs {
			if o.Kind == "state" {
				stateCount++
			}
		}
		// Fail closed. The covenant machinery below threads exactly one
		// continuation (newLockingScript/newSatoshis). Multi-output mode,
		// multiple continuations, or a missing continuation script are not
		// representable — error rather than silently drop outputs and strand
		// the funds.
		if hasMultiOutput || stateCount >= 2 || (stateCount == 1 && newLockingScript == "") {
			return nil, fmt.Errorf(
				"RunarContract.Call(%s): cannot build a transaction that interleaves raw "+
					"outputs with %d state continuations; the SDK currently supports raw outputs "+
					"alongside a single state continuation only (finding G1)",
				methodName, stateCount)
		}
		contractOutputs = make([]ContractOutput, 0, len(anfOrderedOutputs))
		for _, o := range anfOrderedOutputs {
			if o.Kind == "raw" {
				contractOutputs = append(contractOutputs, ContractOutput{Script: o.Script, Satoshis: o.Satoshis})
			} else {
				contractOutputs = append(contractOutputs, ContractOutput{Script: newLockingScript, Satoshis: o.Satoshis})
			}
		}
		// Keep the OP_PUSH_TX preimage's new-amount in step with the
		// continuation output's sats — this.addOutput(0, ...) makes it 0, not
		// the input value the single-stateful branch defaulted newSatoshis to.
		if stateCount == 1 {
			for _, o := range anfOrderedOutputs {
				if o.Kind == "state" {
					newSatoshis = o.Satoshis
					break
				}
			}
		}
	}

	// Fetch fee rate and funding UTXOs
	feeRate, feeErr := provider.GetFeeRate()
	if feeErr != nil {
		return nil, fmt.Errorf("RunarContract.PrepareCall: getting fee rate: %w", feeErr)
	}
	changeScript := BuildP2PKHScript(changeAddress)
	allFundingUtxos, err := provider.GetUtxos(address)
	if err != nil {
		return nil, fmt.Errorf("RunarContract.PrepareCall: getting UTXOs: %w", err)
	}
	// Never fund with an outpoint this tx already spends as a contract input
	// (the primary, or any AdditionalContractInputs — F-045: a merge's second
	// token UTXO listed at the same address was picked as a P2PKH funding
	// input too, spending one outpoint twice).
	var candidateFundingUtxos []UTXO
	for _, u := range allFundingUtxos {
		if u.Txid == c.currentUtxo.Txid && u.OutputIndex == c.currentUtxo.OutputIndex {
			continue
		}
		isExtra := false
		for _, x := range extraContractUtxos {
			if x != nil && x.Txid == u.Txid && x.OutputIndex == u.OutputIndex {
				isExtra = true
				break
			}
		}
		if !isExtra {
			candidateFundingUtxos = append(candidateFundingUtxos, u)
		}
	}

	// Initial unlocking script (with placeholders). Intent-witness hex is
	// included (before the selector, N-412) so size estimation accounts for
	// the witness pushes; the real unlock is rebuilt by buildStatefulUnlock below for stateful
	// methods. Built BEFORE funding coin-selection (below) so its byte size — and
	// the extra contract inputs' — can feed the funding fee estimate (finding C2:
	// the deploy estimator is otherwise blind to the contract input being spent).
	var unlockingScript string
	if needsOpPushTx || isStateful {
		unlockingScript = c.buildStatefulPrefix(strings.Repeat("00", 72), methodUsesCodePart) +
			c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
	} else {
		unlockingScript = c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
	}

	// Resolve per-input args for additional contract inputs
	extraResolvedArgs := make([][]interface{}, len(extraContractUtxos))
	for i := range extraContractUtxos {
		if options != nil && i < len(options.AdditionalContractInputArgs) && options.AdditionalContractInputArgs[i] != nil {
			perInputArgs := options.AdditionalContractInputArgs[i]
			resolved := make([]interface{}, len(perInputArgs))
			copy(resolved, perInputArgs)
			for j, param := range userParams {
				if j >= len(resolved) {
					break
				}
				if param.Type == "Sig" && resolved[j] == nil {
					resolved[j] = strings.Repeat("00", 72)
				}
				if param.Type == "PubKey" && resolved[j] == nil {
					pubKey, pkErr := signer.GetPublicKey()
					if pkErr != nil {
						return nil, fmt.Errorf("RunarContract.PrepareCall: getting public key for PubKey param (extra input %d): %w", i, pkErr)
					}
					resolved[j] = pubKey
				}
				if param.Type == "SigHashPreimage" && resolved[j] == nil {
					resolved[j] = strings.Repeat("00", 181)
				}
				if param.Type == "ByteString" && resolved[j] == nil {
					if !isAutoPrevoutsParam(param) {
						return nil, errNilNonSigArg("RunarContract.PrepareCall (extra input "+strconv.Itoa(i)+")", param, j)
					}
					nExtra := len(options.AdditionalContractInputs)
					estimatedInputs := 1 + nExtra + 1
					resolved[j] = strings.Repeat("00", 36*estimatedInputs)
				}
				// F-0162: numeric / boolean args take native values, no nil left.
				if p := typedArgProblem(param, resolved[j], true); p != "" {
					return nil, fmt.Errorf("RunarContract.PrepareCall (extra input %d): method '%s' arg '%s' (%s) %s", i, methodName, param.Name, param.Type, p)
				}
			}
			extraResolvedArgs[i] = resolved
		} else {
			extraResolvedArgs[i] = resolvedArgs
		}
	}

	// Build placeholder unlocking scripts for additional contract inputs
	// (witnessHex suffixed for sizing — buildStatefulUnlock builds the real scripts).
	extraUnlockPlaceholders := make([]string, len(extraContractUtxos))
	for i := range extraContractUtxos {
		extraUnlockPlaceholders[i] = c.buildStatefulPrefix(strings.Repeat("00", 72), methodUsesCodePart) +
			c.BuildUnlockingScript(methodName, extraResolvedArgs[i]) + witnessHex
	}

	// Coin selection for funding inputs (issue #133): don't sweep the whole
	// wallet. Compute how much the funding must cover — the contract's own input
	// value already offsets the contract/data outputs — and pick the smallest
	// largest-first set via SelectUtxos (the strategy deploy uses).
	var contractOutputSats int64
	if len(contractOutputs) > 0 {
		for _, co := range contractOutputs {
			contractOutputSats += co.Satoshis
		}
	} else {
		contractOutputSats = newSatoshis
	}
	for _, do := range resolvedDataOutputs {
		contractOutputSats += do.Satoshis
	}
	contractInputSats := c.currentUtxo.Satoshis
	for _, u := range extraContractUtxos {
		contractInputSats += u.Satoshis
	}
	fundingTarget := contractOutputSats - contractInputSats
	if fundingTarget < 0 {
		fundingTarget = 0
	}
	// Fee sizing hint for SelectUtxos: the continuation script length (falls
	// back to the first multi-output script, else 0 for stateless calls).
	fundingLockLen := 0
	if newLockingScript != "" {
		fundingLockLen = len(newLockingScript) / 2
	} else if len(contractOutputs) > 0 {
		fundingLockLen = len(contractOutputs[0].Script) / 2
	} else if isTerminalMethod {
		// No continuation, but the unlock still carries a preimage (and maybe
		// codePart) as long as the spent script (F-1345).
		fundingLockLen = len(contractUtxo.Script) / 2
	}
	// C2 — contract-input unlock bytes. SelectUtxos/EstimateDeployFee otherwise
	// model ONLY the funding inputs (148-byte P2PKH each) + continuation + change;
	// they are blind to the contract input(s) being spent. For a MERGE each
	// covenant input embeds both parent txs as method args (tens of KB), so
	// ignoring them under-provisions the funding; BuildCallTransaction then sees
	// change <= 0, DROPS the change output, and the covenant — which reconstructs
	// [continuation][P2PKH change] UNCONDITIONALLY — fails its hashOutputs
	// OP_VERIFY. Size the funding fee against the SAME serialized per-input bytes
	// BuildCallTransaction uses (32 outpoint + 4 index + varint + script + 4
	// sequence) for the primary contract input plus every extra one. The
	// unlockingScript / extraUnlockPlaceholders above are SIZING placeholders; the
	// REAL stateful unlock buildStatefulUnlock emits is larger (opSig codePart
	// prefix + BIP-143 preimage scriptCode ~= locking script, change + new-amount
	// pushes, method selector), so add a per-contract-input overestimate covering
	// those omitted components: 2*fundingLockLen (codePart + preimage scriptCode)
	// + 512 fixed framing. Over-estimating only pulls slightly more funding
	// (bigger change) — always safe; under-estimating is the bug. Mirrors the TS
	// perInputBytes / contractInputBytes in packages/runar-sdk/src/contract.ts.
	perInputBytes := func(unlockHex string) int64 {
		l := len(unlockHex) / 2
		return int64(32 + 4 + varIntByteSize(l) + l + 4)
	}
	numContractInputs := 1 + len(extraContractUtxos)
	perContractInputOverhead := int64(2*fundingLockLen + 512)
	contractInputBytes := perInputBytes(unlockingScript) +
		int64(numContractInputs)*perContractInputOverhead
	for _, u := range extraUnlockPlaceholders {
		contractInputBytes += perInputBytes(u)
	}
	// C15 — size the funding fee against ALL outputs, not just the single
	// continuation that fundingLockLen already covers. EstimateDeployFee counts
	// one output of fundingLockLen bytes; add the framing (8 + varint + scriptLen)
	// of every OTHER contract output (extra multi-outputs + raw outputs, finding
	// G1) and every data output so selection does not stop one UTXO short on
	// multi-output / large-dataOutput calls. Single-output calls net 0 (estimate
	// unchanged). Clamp >= 0. Over-estimating only pulls slightly more funding.
	outputFraming := func(byteLen int) int64 {
		return int64(8 + varIntByteSize(byteLen) + byteLen)
	}
	var totalOutputFraming int64
	if len(contractOutputs) > 0 {
		for _, co := range contractOutputs {
			totalOutputFraming += outputFraming(len(co.Script) / 2)
		}
	} else if newLockingScript != "" {
		totalOutputFraming += outputFraming(len(newLockingScript) / 2)
	}
	for _, do := range resolvedDataOutputs {
		totalOutputFraming += outputFraming(len(do.Script) / 2)
	}
	extraOutputBytes := totalOutputFraming - outputFraming(fundingLockLen)
	if extraOutputBytes < 0 {
		extraOutputBytes = 0
	}
	var additionalUtxos []UTXO
	if len(candidateFundingUtxos) > 0 {
		additionalUtxos = SelectUtxos(
			candidateFundingUtxos, fundingTarget, fundingLockLen,
			feeRate, contractInputBytes, extraOutputBytes,
		)
	}

	// Cap funding inputs when the caller sets MaxFundingInputs. SelectUtxos
	// returns the minimal largest-first set; if that still exceeds the cap the
	// funding can't cover outputs + fee within the budget, so fail loudly
	// instead of broadcasting an underfunded tx.
	if options != nil && options.MaxFundingInputs != nil && len(additionalUtxos) > *options.MaxFundingInputs {
		return nil, fmt.Errorf(
			"RunarContract.Call(%s): funding requires %d input(s) but maxFundingInputs=%d. "+
				"Increase maxFundingInputs, use larger UTXOs, or consolidate.",
			methodName, len(additionalUtxos), *options.MaxFundingInputs)
	}

	// Build the BuildCallOptions
	buildOpts := &BuildCallOptions{Version: callTxVersion(c.Artifact, methodName)}
	if len(contractOutputs) > 0 {
		buildOpts.ContractOutputs = contractOutputs
	}
	if len(resolvedDataOutputs) > 0 {
		buildOpts.DataOutputs = resolvedDataOutputs
	}
	// Thread CallOptions.Locktime through so contracts asserting
	// extractLocktime(preimage) can succeed. nil → 0 (legacy behavior).
	// Thread CallOptions.Sequence (issue #131): a non-zero locktime needs
	// non-final input sequences or consensus ignores nLockTime.
	if options != nil {
		buildOpts.Locktime = options.Locktime
		buildOpts.Sequence = options.Sequence
	}
	if len(extraContractUtxos) > 0 {
		buildOpts.AdditionalContractInputs = make([]AdditionalContractInput, len(extraContractUtxos))
		for i, utxo := range extraContractUtxos {
			buildOpts.AdditionalContractInputs[i] = AdditionalContractInput{
				Utxo:            *utxo,
				UnlockingScript: extraUnlockPlaceholders[i],
			}
		}
	}

	callTx, inputCount, changeAmount, buildErr := BuildCallTransaction(
		contractUtxo,
		unlockingScript,
		newLockingScript,
		newSatoshis,
		changeAddress,
		changeScript,
		additionalUtxos,
		feeRate,
		buildOpts,
	)
	if buildErr != nil {
		return nil, fmt.Errorf("RunarContract.PrepareCall: %w", buildErr)
	}

	// Sign P2PKH funding inputs (after contract inputs) with fundingSigner (issue #134)
	signedTx := callTx.Hex()
	p2pkhStartIdx := 1 + len(extraContractUtxos)
	for i := p2pkhStartIdx; i < inputCount; i++ {
		utxoIdx := i - p2pkhStartIdx
		if utxoIdx < len(additionalUtxos) {
			utxo := additionalUtxos[utxoIdx]
			sig, signErr := fundingSigner.Sign(signedTx, i, utxo.Script, utxo.Satoshis, nil)
			if signErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: signing input %d: %w", i, signErr)
			}
			pubKey, pkErr := fundingSigner.GetPublicKey()
			if pkErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: getting public key: %w", pkErr)
			}
			unlockScript := EncodePushData(sig) + EncodePushData(pubKey)
			signedTx = InsertUnlockingScript(signedTx, i, unlockScript)
		}
	}

	finalPreimage := ""
	codeSepIdx := c.codeSepIndexFor(methodIndex, preimageSlots)
	sigSepIdx, sigRecorded, sepErr := c.userSigSeparator(methodIndex, codeSepIdx, parentStateful, sigIndices)
	if sepErr != nil {
		return nil, sepErr
	}
	// The part an extra contract input's Sigs cover.
	extraSigSepIdx := codeSepIdx
	if sigRecorded {
		extraSigSepIdx = sigSepIdx
	}
	// Issue #123: build every preimage on this path under the method's declared
	// @sighash mode (default 0x41 for methods with no directive).
	sigHashType := c.methodSigHashType(methodName)

	// Mode 3: pre-encode the witness-assisted Groth16 prover bundle into a
	// flat hex push sequence so each pass of buildStatefulUnlock can splice
	// it in at a fixed position (immediately before the method selector).
	groth16WAWitnessHex := ""
	if options != nil && options.Groth16WAWitness != nil {
		var encErr error
		groth16WAWitnessHex, encErr = serializeWitnessToUnlock(options.Groth16WAWitness)
		if encErr != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall: serialize Groth16 WA witness: %w", encErr)
		}
	}

	if isStateful {
		// Helper: build a stateful unlock. For inputIdx==0 (primary), keeps
		// placeholder Sig params. For inputIdx>0 (extra), signs with signer.
		buildStatefulUnlock := func(tx string, inputIdx int, subscript string, sats int64, baseArgs []interface{}, txChangeAmount int64) (unlock string, preimageHex string, retErr error) {
			// N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
			preimage, ptxErr := ComputeOpPushTxPreimageWithSigHash(tx, inputIdx, subscript, sats, codeSepIdx, sigHashType)
			if ptxErr != nil {
				return "", "", fmt.Errorf("OP_PUSH_TX for input %d: %w", inputIdx, ptxErr)
			}
			inputArgs := make([]interface{}, len(baseArgs))
			copy(inputArgs, baseArgs)
			// Only sign Sig params for extra inputs, not the primary
			if inputIdx > 0 {
				// In stateful contracts, user checkSig is AFTER OP_CODESEPARATOR — trim.
				for _, idx := range sigIndices {
					sigSubscript, partErr := c.sigSubscript(subscript, methodIndex, idx, extraSigSepIdx)
					if partErr != nil {
						return "", "", partErr
					}
					realSig, sigErr := signer.Sign(tx, inputIdx, sigSubscript, sats, nil)
					if sigErr != nil {
						return "", "", fmt.Errorf("auto-signing Sig param %d for input %d: %w", idx, inputIdx, sigErr)
					}
					inputArgs[idx] = realSig
				}
			}
			if len(prevoutsIndices) > 0 {
				allPrevoutsHex, prevErr := extractAllPrevouts(tx)
				if prevErr != nil {
					return "", "", fmt.Errorf("allPrevouts for input %d: %w", inputIdx, prevErr)
				}
				for _, idx := range prevoutsIndices {
					inputArgs[idx] = allPrevoutsHex
				}
			}
			argsHex := ""
			for _, arg := range inputArgs {
				argsHex += encodeArg(arg)
			}
			changeHex := ""
			if methodNeedsChange && changePKHHex != "" {
				changePushHex, chgErr := encodeChangePKH(changePKHHex)
				if chgErr != nil {
					return "", "", chgErr
				}
				changeHex = changePushHex + encodeArg(txChangeAmount)
			}
			newAmountHex := ""
			if methodNeedsNewAmount {
				newAmountHex = encodeArg(newSatoshis)
			}
			preimageHexStr := hex.EncodeToString(preimage)
			// Mode 3: the witness pushes go BEFORE the stateful prefix
			// so the witness items end up at the deepest stack positions
			// (with q at the bottom). The named params (_codePart,
			// _opPushTxSig, user args, preimage) sit on top and are
			// moved to the alt stack by the verifier preamble before
			// the verifier consumes its witness inputs. See
			// emitGroth16WAPreamble in compilers/go/codegen/stack.go.
			unlockStr := groth16WAWitnessHex +
				c.buildStatefulPrefix("", methodUsesCodePart) +
				argsHex +
				changeHex +
				newAmountHex +
				EncodePushData(preimageHexStr) +
				witnessHex +
				methodSelectorHex
			return unlockStr, preimageHexStr, nil
		}

		// First pass: build unlocking scripts with current tx layout
		input0Unlock, _, err := buildStatefulUnlock(signedTx, 0, contractUtxo.Script, contractUtxo.Satoshis, resolvedArgs, changeAmount)
		if err != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall: %w", err)
		}
		extraUnlocks := make([]string, len(extraContractUtxos))
		for i, mu := range extraContractUtxos {
			extraUnlocks[i], _, err = buildStatefulUnlock(signedTx, i+1, mu.Script, mu.Satoshis, extraResolvedArgs[i], changeAmount)
			if err != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: %w", err)
			}
		}

		// Rebuild TX with real unlocking scripts (sizes may differ from placeholders)
		rebuildOpts := &BuildCallOptions{Version: callTxVersion(c.Artifact, methodName)}
		if len(contractOutputs) > 0 {
			rebuildOpts.ContractOutputs = contractOutputs
		}
		if len(resolvedDataOutputs) > 0 {
			rebuildOpts.DataOutputs = resolvedDataOutputs
		}
		// Rebuild path must honor the override too: a preimage computed on a
		// rebuilt tx with locktime 0 would mismatch the final on-chain tx.
		// Same for sequence — the second-pass preimage must see the final input
		// sequences (issue #131).
		if options != nil {
			rebuildOpts.Locktime = options.Locktime
			rebuildOpts.Sequence = options.Sequence
		}
		if len(extraContractUtxos) > 0 {
			rebuildOpts.AdditionalContractInputs = make([]AdditionalContractInput, len(extraContractUtxos))
			for i, utxo := range extraContractUtxos {
				rebuildOpts.AdditionalContractInputs[i] = AdditionalContractInput{
					Utxo:            *utxo,
					UnlockingScript: extraUnlocks[i],
				}
			}
		}
		rebuildTx, rebuildCount, rebuildChange, rebuildErr := BuildCallTransaction(
			contractUtxo,
			input0Unlock,
			newLockingScript,
			newSatoshis,
			changeAddress,
			changeScript,
			additionalUtxos,
			feeRate,
			rebuildOpts,
		)
		if rebuildErr != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall: %w", rebuildErr)
		}
		if isTerminalMethod && rebuildChange <= 0 && len(resolvedDataOutputs) == 0 {
			// F-1345: with no change the tx would have no output at all.
			return nil, fmt.Errorf(
				"RunarContract.PrepareCall: insufficient funds: the inputs of terminal method '%s' do not cover the fee, "+
					"so nothing would be returned. Fund the signer address (or pass FundingSigner) and call again", methodName)
		}
		inputCount = rebuildCount
		changeAmount = rebuildChange
		signedTx = rebuildTx.Hex()

		// Second pass: recompute with final tx (preimage changes with unlock size)
		// N-213/N-253: buildStatefulUnlock computes no OP_PUSH_TX signature --
		// there is no consumer post-BUG-100 (PreparedCall has no OpPushTxSig
		// field to carry it to).
		finalInput0Unlock, preim, err := buildStatefulUnlock(signedTx, 0, contractUtxo.Script, contractUtxo.Satoshis, resolvedArgs, changeAmount)
		if err != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall: %w", err)
		}
		finalPreimage = preim
		signedTx = InsertUnlockingScript(signedTx, 0, finalInput0Unlock)

		for i, mu := range extraContractUtxos {
			finalMergeUnlock, _, mergeErr := buildStatefulUnlock(signedTx, i+1, mu.Script, mu.Satoshis, extraResolvedArgs[i], changeAmount)
			if mergeErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: %w", mergeErr)
			}
			signedTx = InsertUnlockingScript(signedTx, i+1, finalMergeUnlock)
		}

		// Re-sign P2PKH funding inputs (outputs changed after rebuild) with fundingSigner (issue #134)
		for i := p2pkhStartIdx; i < inputCount; i++ {
			utxoIdx := i - p2pkhStartIdx
			if utxoIdx < len(additionalUtxos) {
				utxo := additionalUtxos[utxoIdx]
				sig, signErr := fundingSigner.Sign(signedTx, i, utxo.Script, utxo.Satoshis, nil)
				if signErr != nil {
					return nil, fmt.Errorf("RunarContract.PrepareCall: re-signing input %d: %w", i, signErr)
				}
				pubKey, pkErr := fundingSigner.GetPublicKey()
				if pkErr != nil {
					return nil, fmt.Errorf("RunarContract.PrepareCall: getting public key: %w", pkErr)
				}
				unlockScript := EncodePushData(sig) + EncodePushData(pubKey)
				signedTx = InsertUnlockingScript(signedTx, i, unlockScript)
			}
		}

		// Update resolvedArgs with real prevouts so FinalizeCall can
		// rebuild the primary unlock with correct allPrevouts values.
		if len(prevoutsIndices) > 0 {
			allPrevoutsHex, prevErr := extractAllPrevouts(signedTx)
			if prevErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: allPrevouts: %w", prevErr)
			}
			for _, idx := range prevoutsIndices {
				resolvedArgs[idx] = allPrevoutsHex
			}
		}
	} else if needsOpPushTx || len(sigIndices) > 0 {
		// Stateless: keep placeholder sigs, compute OP_PUSH_TX
		if needsOpPushTx {
			// N-433: preimage only -- buildStatefulPrefix ignores the signature.
			preimage, ptxErr := ComputeOpPushTxPreimageWithSigHash(signedTx, 0,
				contractUtxo.Script, contractUtxo.Satoshis, codeSepIdx, sigHashType)
			if ptxErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: OP_PUSH_TX: %w", ptxErr)
			}
			resolvedArgs[preimageIndex] = hex.EncodeToString(preimage)
		}
		// Don't sign Sig params — keep placeholders
		realUnlockingScript := groth16WAWitnessHex + c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
		if needsOpPushTx {
			realUnlockingScript = groth16WAWitnessHex + c.buildStatefulPrefix("", false) + c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
			tmpTx := InsertUnlockingScript(signedTx, 0, realUnlockingScript)
			finalPre, ptxErr := ComputeOpPushTxPreimageWithSigHash(tmpTx, 0,
				contractUtxo.Script, contractUtxo.Satoshis, codeSepIdx, sigHashType)
			if ptxErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: OP_PUSH_TX for rebuild: %w", ptxErr)
			}
			resolvedArgs[preimageIndex] = hex.EncodeToString(finalPre)
			finalPreimage = hex.EncodeToString(finalPre)
			realUnlockingScript = groth16WAWitnessHex + c.buildStatefulPrefix("", false) +
				c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)

			// N-258: a zero-mutable-field StatefulSmartContract merge. Each
			// extra contract input gets a REAL unlock of the same layout as
			// the primary's: its own OP_PUSH_TX preimage (its own outpoint,
			// scriptCode and amount) and its Sig params signed at its own
			// input index over the post-OP_CODESEPARATOR subscript (the
			// contract is parentStateful, issue #44). Built here once so the
			// rebuild below sizes fee/change against real bytes, and again
			// after it because the rebuild can move the change output that
			// the sighash commits.
			buildExtraUnlock := func(txHex string, i int) (string, error) {
				mu := extraContractUtxos[i]
				inputArgs := make([]interface{}, len(extraResolvedArgs[i]))
				copy(inputArgs, extraResolvedArgs[i])
				extraPre, ptxErr := ComputeOpPushTxPreimageWithSigHash(txHex, i+1,
					mu.Script, mu.Satoshis, codeSepIdx, sigHashType)
				if ptxErr != nil {
					return "", fmt.Errorf("OP_PUSH_TX for input %d: %w", i+1, ptxErr)
				}
				for _, idx := range sigIndices {
					sigSubscript, partErr := c.sigSubscript(mu.Script, methodIndex, idx, extraSigSepIdx)
					if partErr != nil {
						return "", partErr
					}
					realSig, sigErr := signer.Sign(txHex, i+1, sigSubscript, mu.Satoshis, nil)
					if sigErr != nil {
						return "", fmt.Errorf("auto-signing Sig param %d for input %d: %w", idx, i+1, sigErr)
					}
					inputArgs[idx] = realSig
				}
				inputArgs[preimageIndex] = hex.EncodeToString(extraPre)
				return groth16WAWitnessHex + c.buildStatefulPrefix("", false) +
					c.buildUnlockingScriptWithWitness(methodName, inputArgs, witnessHex), nil
			}
			extraRealUnlocks := make([]string, len(extraContractUtxos))
			for i := range extraContractUtxos {
				u, uErr := buildExtraUnlock(tmpTx, i)
				if uErr != nil {
					return nil, fmt.Errorf("RunarContract.PrepareCall: %w", uErr)
				}
				extraRealUnlocks[i] = u
			}

			// N-227 (port of N-085): the BIP-143 scriptCode is everything
			// AFTER the checkPreimage-injected OP_CODESEPARATOR, which can sit
			// right at method entry — for a zero-mutable-field
			// StatefulSmartContract (empty StateFields makes isStateful false
			// here even though it IS parentStateful) that leaves almost the
			// ENTIRE locking script as scriptCode. The real preimage — and
			// therefore realUnlockingScript — can end up far bigger than the
			// sizing pass above assumed (which stubbed a 181-byte placeholder
			// preimage). The isStateful branch above already re-derives
			// fee/change from the REAL unlock via a second BuildCallTransaction
			// call; do the same here so changeAmount isn't pinned to the
			// undersized estimate — otherwise the broadcast tx pays less than
			// the fee floor even though its real byte size is larger than what
			// fee/change were computed for.
			rebuildOpts := &BuildCallOptions{Version: callTxVersion(c.Artifact, methodName)}
			if len(contractOutputs) > 0 {
				rebuildOpts.ContractOutputs = contractOutputs
			}
			if len(resolvedDataOutputs) > 0 {
				rebuildOpts.DataOutputs = resolvedDataOutputs
			}
			if options != nil {
				rebuildOpts.Locktime = options.Locktime
				rebuildOpts.Sequence = options.Sequence
			}
			if len(extraContractUtxos) > 0 {
				rebuildOpts.AdditionalContractInputs = make([]AdditionalContractInput, len(extraContractUtxos))
				for i, utxo := range extraContractUtxos {
					rebuildOpts.AdditionalContractInputs[i] = AdditionalContractInput{
						Utxo:            *utxo,
						UnlockingScript: extraRealUnlocks[i],
					}
				}
			}
			rebuildTx, rebuildCount, rebuildChange, rebuildErr := BuildCallTransaction(
				contractUtxo,
				realUnlockingScript,
				newLockingScript,
				newSatoshis,
				changeAddress,
				changeScript,
				additionalUtxos,
				feeRate,
				rebuildOpts,
			)
			if rebuildErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: %w", rebuildErr)
			}
			inputCount = rebuildCount
			changeAmount = rebuildChange
			signedTx = rebuildTx.Hex()

			// buildCallTransaction above returned a FRESH Transaction whose
			// P2PKH funding inputs (already signed once, before this stateless
			// branch ran) are blank again — re-sign them against the rebuilt
			// tx (issue #134's fundingSigner), mirroring the isStateful
			// branch's re-sign step.
			for i := p2pkhStartIdx; i < inputCount; i++ {
				utxoIdx := i - p2pkhStartIdx
				if utxoIdx < len(additionalUtxos) {
					utxo := additionalUtxos[utxoIdx]
					sig, signErr := fundingSigner.Sign(signedTx, i, utxo.Script, utxo.Satoshis, nil)
					if signErr != nil {
						return nil, fmt.Errorf("RunarContract.PrepareCall: re-signing input %d: %w", i, signErr)
					}
					pubKey, pkErr := fundingSigner.GetPublicKey()
					if pkErr != nil {
						return nil, fmt.Errorf("RunarContract.PrepareCall: getting public key: %w", pkErr)
					}
					unlockScript := EncodePushData(sig) + EncodePushData(pubKey)
					signedTx = InsertUnlockingScript(signedTx, i, unlockScript)
				}
			}

			// The rebuild may have changed the change output's satoshis, which
			// hashOutputs (and therefore the preimage above) commits to — the
			// preimage is now stale. Recompute it against the REBUILT tx
			// before embedding it in the final unlock (same scriptCode => same
			// preimage byte length, so this does not reopen the sizing
			// question above).
			signedTx = InsertUnlockingScript(signedTx, 0, realUnlockingScript)
			rebuiltPre, ptxErr2 := ComputeOpPushTxPreimageWithSigHash(signedTx, 0,
				contractUtxo.Script, contractUtxo.Satoshis, codeSepIdx, sigHashType)
			if ptxErr2 != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall: OP_PUSH_TX for N-227 rebuild: %w", ptxErr2)
			}
			resolvedArgs[preimageIndex] = hex.EncodeToString(rebuiltPre)
			finalPreimage = hex.EncodeToString(rebuiltPre)
			realUnlockingScript = groth16WAWitnessHex + c.buildStatefulPrefix("", false) +
				c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)

			// N-258: re-derive every extra input's preimage and Sig against
			// the rebuilt tx (its change output is final now).
			for i := range extraContractUtxos {
				u, uErr := buildExtraUnlock(signedTx, i)
				if uErr != nil {
					return nil, fmt.Errorf("RunarContract.PrepareCall: %w", uErr)
				}
				signedTx = InsertUnlockingScript(signedTx, i+1, u)
			}
		}
		signedTx = InsertUnlockingScript(signedTx, 0, realUnlockingScript)
		if finalPreimage == "" && needsOpPushTx {
			if s, ok := resolvedArgs[preimageIndex].(string); ok {
				finalPreimage = s
			}
		}
	} else if groth16WAWitnessHex != "" {
		// Pure stateless contract with witness preamble: no OP_PUSH_TX, no
		// Sig params, no special handling — just splice the witness pushes
		// in front of the standard unlock script and reinsert.
		realUnlockingScript := groth16WAWitnessHex + c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
		signedTx = InsertUnlockingScript(signedTx, 0, realUnlockingScript)
	}

	// Compute sighash from preimage (C19: the true BIP-143 digest external
	// signers must sign — hash256(preimage), NOT sha256(preimage)). D25: the
	// digest of a user Sig (always ALL|FORKID), which differs from the
	// covenant preimage's when the method commits under another mode.
	sighash, sighashErr := c.userSigDigest(finalPreimage, signedTx, contractUtxo, codeSepIdx, sigHashType)
	if sighashErr != nil {
		return nil, fmt.Errorf("RunarContract.PrepareCall: %w", sighashErr)
	}
	if sigRecorded || (finalPreimage == "" && len(sigIndices) > 0) {
		if sigRecorded {
			sighash, sighashErr = userSigDigestAt(signedTx, contractUtxo, sigSepIdx)
		} else {
			sighash, sighashErr = c.noCovenantUserSigDigest(methodName, signedTx, contractUtxo, codeSepIdx, parentStateful)
		}
		if sighashErr != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall: %w", sighashErr)
		}
	}

	return &PreparedCall{
		Sighash:              sighash,
		Preimage:             finalPreimage,
		TxHex:                signedTx,
		SigIndices:           sigIndices,
		methodName:           methodName,
		resolvedArgs:         resolvedArgs,
		methodSelectorHex:    methodSelectorHex,
		isStateful:           isStateful,
		parentStateful:       parentStateful,
		isTerminal:           false,
		needsOpPushTx:        needsOpPushTx,
		methodNeedsChange:    methodNeedsChange,
		methodUsesCodePart:   methodUsesCodePart,
		changePKHHex:         changePKHHex,
		changeAmount:         changeAmount,
		methodNeedsNewAmount: methodNeedsNewAmount,
		newAmount:            newSatoshis,
		preimageIndex:        preimageIndex,
		contractUtxo:         contractUtxo,
		newLockingScript:     newLockingScript,
		newSatoshis:          newSatoshis,
		hasMultiOutput:       hasMultiOutput,
		contractOutputs:      contractOutputs,
		groth16WAWitnessHex:  groth16WAWitnessHex,
		intentWitnessHex:     witnessHex,
		codeSepIdx:           codeSepIdx,
		sigSepIdx:            sigSepIdx,
		stateAfter:           copyStateMap(c.state),
	}, nil
}

// FinalizeCall completes a prepared call by injecting external signatures and
// broadcasting. The signatures map keys must be from prepared.SigIndices.
// Each signature is hex: strict DER plus one sighash-type byte, or empty.
// Anything else is refused before anything is consumed or broadcast.
func (c *RunarContract) FinalizeCall(
	prepared *PreparedCall,
	signatures map[int]string,
	provider Provider,
) (string, *TransactionData, error) {
	return c.FinalizeCallWithLateArgs(prepared, signatures, nil, provider)
}

// FinalizeCallWithLateArgs is FinalizeCall plus late arguments: a map from
// user-arg index to hex, for byte-string arguments whose value is only known
// after signing (for example a WOTS+ signature over sha256 of the ECDSA
// signature). Each was passed to PrepareCall as a hex placeholder of the SAME
// byte length, so the transaction size, and so the fee, is unchanged; the
// unlocking script is not covered by the sighash, so the signatures still
// hold. Sig and SigHashPreimage slots, non-byte-string params, non-hex values
// and a length change are refused before anything is broadcast, so the
// caller can fix the map and finalize the same PreparedCall again.
func (c *RunarContract) FinalizeCallWithLateArgs(
	prepared *PreparedCall,
	signatures map[int]string,
	lateArgs map[int]string,
	provider Provider,
) (string, *TransactionData, error) {
	if len(lateArgs) > 0 {
		if err := c.checkLateArgs(prepared, lateArgs); err != nil {
			return "", nil, err
		}
	}
	if prepared != nil {
		for _, idx := range prepared.SigIndices {
			sig, given := signatures[idx]
			if !given || isChecksigFormatOrEmpty(sig) {
				continue // F-247 reports a missing one
			}
			return "", nil, fmt.Errorf(
				"RunarContract.FinalizeCall: signature for argument %d of method '%s' is not strict DER followed by "+
					"one sighash-type byte (an empty signature is allowed). OP_CHECKSIG aborts on it; nothing was broadcast",
				idx, prepared.methodName)
		}
	}
	return c.finalizeCallAndCommit(prepared, signatures, lateArgs, provider)
}

// finalizeCallAndCommit is FinalizeCallWithLateArgs without its input checks.
func (c *RunarContract) finalizeCallAndCommit(
	prepared *PreparedCall,
	signatures map[int]string,
	lateArgs map[int]string,
	provider Provider,
) (string, *TransactionData, error) {
	// Only a PreparedCall that still spends the tracked UTXO owns the state: a
	// repeat of one that was already committed must not touch it.
	ownsState := prepared != nil && prepared.stateAfter != nil && c.currentUtxo != nil &&
		c.currentUtxo.Txid == prepared.contractUtxo.Txid &&
		c.currentUtxo.OutputIndex == prepared.contractUtxo.OutputIndex
	txid, tx, err := c.finalizeCallOnce(prepared, signatures, lateArgs, provider)
	// D12 SDK-F1/F2: PrepareCall left the tracked state untouched, so a failed
	// finalize has nothing to undo (restoring stateBefore here would clobber a
	// different PreparedCall's commit). Only a successful broadcast commits the
	// post-call state the transaction carries.
	if ownsState && err == nil {
		c.state = copyStateMap(prepared.stateAfter)
	}
	return txid, tx, err
}

func copyStateMap(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// checkLateArgs validates FinalizeCallWithLateArgs' late arguments against the
// prepared call: each index names a user-visible byte-string param (not Sig /
// SigHashPreimage) whose prepare-time value was a hex placeholder of the same
// byte length.
func (c *RunarContract) checkLateArgs(prepared *PreparedCall, lateArgs map[int]string) error {
	where := "RunarContract.FinalizeCall: late argument"
	method := c.findMethod(prepared.methodName)
	if method == nil {
		return fmt.Errorf("%s: method '%s' not found in the ABI", where, prepared.methodName)
	}
	var userParams []ABIParam
	for _, p := range method.Params {
		if !isSdkSuppliedParam(p.Name, p.Type, prepared.isStateful) {
			userParams = append(userParams, p)
		}
	}
	for idx, value := range lateArgs {
		if idx < 0 || idx >= len(userParams) || idx >= len(prepared.resolvedArgs) {
			return fmt.Errorf("%s %d: method '%s' has no argument at that index", where, idx, prepared.methodName)
		}
		param := userParams[idx]
		isSigSlot := false
		for _, s := range prepared.SigIndices {
			if s == idx {
				isSigSlot = true
			}
		}
		if param.Type == "Sig" || param.Type == "SigHashPreimage" || isSigSlot {
			return fmt.Errorf("%s %d ('%s'): %s slots are filled by the signatures map or the SDK, not by late arguments",
				where, idx, param.Name, param.Type)
		}
		if !byteStringCtorTypes[param.Type] {
			return fmt.Errorf("%s %d ('%s'): only byte-string params can be supplied late, this one is %s",
				where, idx, param.Name, param.Type)
		}
		if _, err := hex.DecodeString(value); err != nil {
			return fmt.Errorf("%s %d ('%s'): value must be an even-length hex string", where, idx, param.Name)
		}
		var placeholderLen int
		switch ph := prepared.resolvedArgs[idx].(type) {
		case string:
			if _, err := hex.DecodeString(ph); err != nil {
				return fmt.Errorf("%s %d ('%s'): PrepareCall must have been given a hex placeholder for it",
					where, idx, param.Name)
			}
			placeholderLen = len(ph) / 2
		case []byte:
			placeholderLen = len(ph)
		default:
			return fmt.Errorf("%s %d ('%s'): PrepareCall must have been given a hex placeholder for it",
				where, idx, param.Name)
		}
		if placeholderLen != len(value)/2 {
			return fmt.Errorf("%s %d ('%s'): must have the same byte length as its PrepareCall placeholder "+
				"(%d bytes), got %d. A different length changes the transaction size the fee was computed for",
				where, idx, param.Name, placeholderLen, len(value)/2)
		}
	}
	return nil
}

func (c *RunarContract) finalizeCallOnce(
	prepared *PreparedCall,
	signatures map[int]string,
	lateArgs map[int]string,
	provider Provider,
) (string, *TransactionData, error) {
	if provider == nil {
		provider = c.provider
	}
	if provider == nil {
		return "", nil, fmt.Errorf("RunarContract.FinalizeCall: no provider available")
	}

	// F-247: every declared SigIndices slot MUST be covered by `signatures`.
	// A missing entry would otherwise leave resolvedArgs[idx] at the
	// 72-zero-byte placeholder stubbed in by PrepareCall — a well-formed but
	// all-zero signature push that would silently reach provider.Broadcast
	// below instead of being refused up front.
	var missingSigIndices []int
	for _, idx := range prepared.SigIndices {
		if _, ok := signatures[idx]; !ok {
			missingSigIndices = append(missingSigIndices, idx)
		}
	}
	if len(missingSigIndices) > 0 {
		return "", nil, fmt.Errorf(
			"RunarContract.FinalizeCall: missing signature(s) for method '%s' at SigIndices %v (F-247). "+
				"Every index in prepared.SigIndices must have a corresponding entry in the signatures map, "+
				"or FinalizeCall would broadcast a 72-byte all-zero placeholder signature in its place",
			prepared.methodName, missingSigIndices,
		)
	}

	// Replace placeholder sigs with real signatures
	resolvedArgs := make([]interface{}, len(prepared.resolvedArgs))
	copy(resolvedArgs, prepared.resolvedArgs)
	for _, idx := range prepared.SigIndices {
		if sig, ok := signatures[idx]; ok {
			resolvedArgs[idx] = sig
		}
	}
	// Then the late arguments, validated by FinalizeCallWithLateArgs.
	for idx, value := range lateArgs {
		resolvedArgs[idx] = value
	}

	// Assemble the primary unlocking script
	var primaryUnlock string
	if prepared.isStateful {
		argsHex := ""
		for _, arg := range resolvedArgs {
			argsHex += encodeArg(arg)
		}
		changeHex := ""
		if prepared.methodNeedsChange && prepared.changePKHHex != "" {
			changePushHex, chgErr := encodeChangePKH(prepared.changePKHHex)
			if chgErr != nil {
				return "", nil, fmt.Errorf("RunarContract.FinalizeCall: %w", chgErr)
			}
			changeHex = changePushHex + encodeArg(prepared.changeAmount)
		}
		newAmountHex := ""
		if prepared.methodNeedsNewAmount {
			newAmountHex = encodeArg(prepared.newAmount)
		}
		// Mode 3: witness pushes go BEFORE the stateful prefix so the
		// witness items end up at the deepest stack positions (q at the
		// bottom). The verifier preamble in the locking script moves the
		// named params to the alt stack, runs the verifier, drops the
		// success marker, then restores the named params before the
		// regular method body executes. See emitGroth16WAPreamble in
		// compilers/go/codegen/stack.go.
		primaryUnlock = prepared.groth16WAWitnessHex +
			// N-213: buildStatefulPrefix's first param is accepted for call-site
			// compatibility but ignored (post-BUG-100 no signature is pushed) —
			// pass "" rather than a now-nonexistent prepared.OpPushTxSig.
			c.buildStatefulPrefix("", prepared.methodUsesCodePart) +
			argsHex +
			changeHex +
			newAmountHex +
			EncodePushData(prepared.Preimage) +
			prepared.intentWitnessHex +
			prepared.methodSelectorHex
	} else if prepared.needsOpPushTx {
		if prepared.preimageIndex >= 0 {
			resolvedArgs[prepared.preimageIndex] = prepared.Preimage
		}
		primaryUnlock = prepared.groth16WAWitnessHex +
			c.buildStatefulPrefix("", false) +
			c.buildUnlockingScriptWithWitness(prepared.methodName, resolvedArgs, prepared.intentWitnessHex)
	} else {
		primaryUnlock = prepared.groth16WAWitnessHex +
			c.buildUnlockingScriptWithWitness(prepared.methodName, resolvedArgs, prepared.intentWitnessHex)
	}

	finalTxHex := InsertUnlockingScript(prepared.TxHex, 0, primaryUnlock)

	// Parse final hex to Transaction for broadcast
	finalTx, parseErr := parseRawTxBounded(finalTxHex)
	if parseErr != nil {
		return "", nil, fmt.Errorf("RunarContract.FinalizeCall: parsing tx: %w", parseErr)
	}

	// Broadcast
	txid, err := provider.Broadcast(finalTx)
	if err != nil {
		return "", nil, fmt.Errorf("RunarContract.FinalizeCall: broadcasting: %w", err)
	}

	// Update tracked UTXO
	if prepared.isStateful && prepared.hasMultiOutput && len(prepared.contractOutputs) > 0 {
		c.currentUtxo = &UTXO{
			Txid:        txid,
			OutputIndex: 0,
			Satoshis:    prepared.contractOutputs[0].Satoshis,
			Script:      prepared.contractOutputs[0].Script,
		}
	} else if prepared.isStateful && prepared.newLockingScript != "" {
		// The state continuation is normally output 0, but a method that also
		// calls this.addRawOutput(...) (finding G1) can push raw outputs ahead
		// of it. When contractOutputs is populated (the raw-output path), it
		// records the real source order and each output's sats — so track the
		// continuation at its actual index and value (which may legitimately be
		// 0). Empty contractOutputs (the common case) keeps the legacy index-0 /
		// newSatoshis-fallback behaviour byte-for-byte unchanged.
		contIdx := -1
		for i, o := range prepared.contractOutputs {
			if o.Script == prepared.newLockingScript {
				contIdx = i
				break
			}
		}
		if contIdx >= 0 {
			c.currentUtxo = &UTXO{
				Txid:        txid,
				OutputIndex: contIdx,
				Satoshis:    prepared.contractOutputs[contIdx].Satoshis,
				Script:      prepared.newLockingScript,
			}
		} else {
			c.currentUtxo = &UTXO{
				Txid:        txid,
				OutputIndex: 0,
				Satoshis:    prepared.newSatoshis,
				Script:      prepared.newLockingScript,
			}
		}
	} else if prepared.isTerminal {
		c.currentUtxo = nil
	} else {
		c.currentUtxo = nil
	}

	tx, err := provider.GetTransaction(txid)
	if err != nil {
		tx = &TransactionData{
			Txid:    txid,
			Version: int(callTxVersion(c.Artifact, prepared.methodName)),
			Raw:     finalTxHex,
		}
	}

	return txid, tx, nil
}

// FromUtxo reconnects to an existing deployed contract from a known UTXO
// without needing a Provider to fetch the transaction. This is the synchronous
// equivalent of FromTxId() — use it when the UTXO data is already available
// (e.g. from an overlay service or cache).
// restoreConstructorArgs recovers the positional constructor argument list from
// a deployed locking script, so a restored contract (FromUtxo / FromTxId)
// operates on the real baked-in values rather than 0 placeholders (issue #119).
//
// ExtractConstructorArgs returns a name→value map keyed by ABI param name;
// artifact.ABI.Constructor.Params is already ordered by paramIndex, so mapping
// over it yields the positional []interface{} the RunarContract expects. Params
// that carry no constructor slot (mutable state fields — their value lives in
// the OP_RETURN state section, restored separately by ExtractStateFromScript)
// are absent from the extracted map; they fall back to int64(0), matching the
// prior placeholder behaviour.
func restoreConstructorArgs(artifact *RunarArtifact, scriptHex string) ([]interface{}, error) {
	params := artifact.ABI.Constructor.Params
	if len(params) == 0 {
		return []interface{}{}, nil
	}
	extracted, err := ExtractConstructorArgs(artifact, scriptHex)
	if err != nil {
		return nil, err
	}
	out := make([]interface{}, len(params))
	for i, p := range params {
		if v, ok := extracted[p.Name]; ok {
			out[i] = v
		} else {
			out[i] = int64(0)
		}
	}
	return out, nil
}

// FromUtxo reconnects to a deployed contract from a known UTXO.
//
// Returns an error when the artifact declares state fields and utxo.Script's
// state section does not decode exactly as those fields describe (C2). The
// alternative is a contract that silently presents constructor-initial values
// as live on-chain state and then signs a continuation output committing to
// them. FromTxId already returned that decode error; this entry point now
// uses the same channel instead of a nil contract with no reason.
func FromUtxo(artifact *RunarArtifact, utxo UTXO) (*RunarContract, error) {
	// Recover the real baked-in constructor args from the deployed script so a
	// restored contract operates on the true values rather than 0 placeholders
	// (issue #119). readonly ctor params feed the state-continuation formula and
	// adjustCodeSepOffset; zeros there yield the wrong continuation and the
	// wrong OP_CODESEPARATOR offset, making restored stateful spends unspendable.
	// N-320: the script is untrusted. Refuse anything that is not whole bytes
	// of hex before any reader sees it — the N-317 rule.
	if !isHexBytes(utxo.Script) {
		return nil, &MalformedScriptError{Message: "RunarContract.FromUtxo: script is not an even-length hex string"}
	}
	restoredArgs, err := restoreConstructorArgs(artifact, utxo.Script)
	if err != nil {
		return nil, fmt.Errorf("RunarContract.FromUtxo: %w", err)
	}
	contract := newRunarContract(artifact, restoredArgs, false)

	// Store the code portion of the on-chain script
	if len(artifact.StateFields) > 0 {
		lastOpReturn := FindLastOpReturn(utxo.Script)
		if lastOpReturn != -1 {
			contract.codeScript = utxo.Script[:lastOpReturn]
		} else {
			contract.codeScript = utxo.Script
		}
	} else {
		contract.codeScript = utxo.Script
	}

	// Detect inscription envelope in the code portion. Keep it in codeScript
	// (do NOT strip) so that stateful continuation outputs preserve it.
	if contract.codeScript != "" {
		insc := ParseInscriptionEnvelope(contract.codeScript)
		if insc != nil {
			contract.inscription = insc
		}
	}

	// Set the current UTXO
	contract.currentUtxo = &UTXO{
		Txid:        utxo.Txid,
		OutputIndex: utxo.OutputIndex,
		Satoshis:    utxo.Satoshis,
		Script:      utxo.Script,
	}

	// Extract state if this is a stateful contract.
	//
	// FAILS CLOSED (C2). utxo.Script is a locking script any third party can
	// construct, and the state decoded from it is what the next Call commits
	// to in the continuation output. If it does not decode EXACTLY as the
	// artifact's StateFields describe, return the decode error rather than a
	// contract carrying constructor-initial values dressed up as live
	// on-chain state.
	if len(artifact.StateFields) > 0 {
		state, err := ExtractStateFromScript(artifact, utxo.Script)
		if err != nil {
			return nil, fmt.Errorf("RunarContract.FromUtxo: %w", err)
		}
		// N-320 (C10, as in TS): no state section at all is a refusal, not
		// constructor-initial values presented as live on-chain state.
		if state == nil {
			return nil, &MalformedScriptError{Message: fmt.Sprintf(
				"RunarContract.FromUtxo: no state section (OP_RETURN) in the script, but %s declares %d state field(s)",
				artifact.ContractName, len(artifact.StateFields))}
		}
		contract.state = state
	}

	// F-0308: a script of another contract would put foreign code into the
	// next continuation.
	if err := requireDeployedFrom(artifact, utxo.Script, "RunarContract.FromUtxo"); err != nil {
		return nil, err
	}

	return contract, nil
}

// FromTxId reconnects to an existing deployed contract from its deployment
// transaction.
func FromTxId(
	artifact *RunarArtifact,
	txid string,
	outputIndex int,
	provider Provider,
) (*RunarContract, error) {
	tx, err := provider.GetTransaction(txid)
	if err != nil {
		return nil, fmt.Errorf("RunarContract.FromTxId: %w", err)
	}

	if outputIndex < 0 || outputIndex >= len(tx.Outputs) {
		return nil, fmt.Errorf(
			"RunarContract.FromTxId: output index %d out of range (tx has %d outputs)",
			outputIndex, len(tx.Outputs),
		)
	}

	output := tx.Outputs[outputIndex]

	// Recover the real baked-in constructor args from the deployed script (issue
	// #119) — see FromUtxo. Params without a constructor slot (mutable state
	// fields) fall back to 0 and are overwritten by ExtractStateFromScript.
	// N-320: the script is untrusted. Refuse anything that is not whole bytes
	// of hex before any reader sees it — the N-317 rule.
	if !isHexBytes(output.Script) {
		return nil, &MalformedScriptError{Message: "RunarContract.FromTxId: script is not an even-length hex string"}
	}
	restoredArgs, err := restoreConstructorArgs(artifact, output.Script)
	if err != nil {
		return nil, fmt.Errorf("RunarContract.FromTxId: %w", err)
	}
	contract := newRunarContract(artifact, restoredArgs, false)

	// Store the code portion of the on-chain script.
	// Use opcode-aware walking to find the real OP_RETURN (not a 0x6a
	// byte inside push data).
	if len(artifact.StateFields) > 0 {
		// Stateful: code is everything before the last OP_RETURN
		lastOpReturn := FindLastOpReturn(output.Script)
		if lastOpReturn != -1 {
			contract.codeScript = output.Script[:lastOpReturn]
		} else {
			contract.codeScript = output.Script
		}
	} else {
		// Stateless: the full on-chain script IS the code
		contract.codeScript = output.Script
	}

	// Detect inscription envelope in the code portion. Keep it in codeScript
	// (do NOT strip) so that stateful continuation outputs preserve it.
	if contract.codeScript != "" {
		insc := ParseInscriptionEnvelope(contract.codeScript)
		if insc != nil {
			contract.inscription = insc
		}
	}

	// Set the current UTXO
	contract.currentUtxo = &UTXO{
		Txid:        txid,
		OutputIndex: outputIndex,
		Satoshis:    output.Satoshis,
		Script:      output.Script,
	}

	// Extract state if this is a stateful contract. FAILS CLOSED (C2) — see
	// FromUtxo. This entry point has an error channel, so the refusal carries
	// its reason.
	if len(artifact.StateFields) > 0 {
		state, err := ExtractStateFromScript(artifact, output.Script)
		if err != nil {
			return nil, fmt.Errorf("RunarContract.FromTxId: %w", err)
		}
		// N-320 (C10, as in TS): no state section at all is a refusal, not
		// constructor-initial values presented as live on-chain state.
		if state == nil {
			return nil, &MalformedScriptError{Message: fmt.Sprintf(
				"RunarContract.FromTxId: no state section (OP_RETURN) in the script, but %s declares %d state field(s)",
				artifact.ContractName, len(artifact.StateFields))}
		}
		contract.state = state
	}

	// F-0308: a script of another contract would put foreign code into the
	// next continuation.
	if err := requireDeployedFrom(artifact, output.Script, "RunarContract.FromTxId"); err != nil {
		return nil, err
	}

	return contract, nil
}

// GetLockingScript returns the full locking script hex for the contract.
// For stateful contracts this includes the code followed by OP_RETURN and
// the serialized state fields.
func (c *RunarContract) GetLockingScript() string {
	// Use stored code script from chain if available (reconnected contract).
	// When loaded from chain, codeScript already contains the inscription
	// envelope (if any). When built from the template, we splice it in.
	builtFromTemplate := c.codeScript == ""
	script := c.codeScript
	if script == "" {
		script = c.buildCodeScript()
	}

	// Inject inscription envelope between code and state (template-built only;
	// chain-loaded codeScript already includes it).
	if builtFromTemplate && c.inscription != nil {
		script += BuildInscriptionEnvelope(c.inscription.ContentType, c.inscription.Data)
	}

	// Append state section for stateful contracts
	if len(c.Artifact.StateFields) > 0 {
		stateHex := SerializeState(c.Artifact.StateFields, c.state)
		if len(stateHex) > 0 {
			script += "6a" // OP_RETURN
			script += stateHex
		}
	}

	return script
}

// methodSigHashType resolves the BIP-143 sighash type a method's OP_PUSH_TX
// preimage must be built under (issue #123). Returns the ABI-declared
// @sighash mode for the named public method, or the default ALL|FORKID (0x41)
// when the method carries no directive. Keeps every call/finalize path
// mode-aware with no call-site churn.
func (c *RunarContract) methodSigHashType(methodName string) int {
	if c.Artifact != nil {
		for _, m := range c.Artifact.ABI.Methods {
			if m.Name == methodName && m.IsPublic && m.SigHashType != nil {
				return *m.SigHashType
			}
		}
	}
	return 0x41
}

// BuildUnlockingScript builds the unlocking script for a method call.
// The unlocking script pushes the method arguments onto the stack in order,
// followed by a method selector (the method index as a Script number) if
// the contract has multiple public methods.
func (c *RunarContract) BuildUnlockingScript(methodName string, args []interface{}) string {
	return c.buildUnlockingScriptWithWitness(methodName, args, "")
}

// buildUnlockingScriptWithWitness is BuildUnlockingScript with the method's
// pre-encoded intent-witness pushes (buildIntentWitnessHex) placed after the
// args and before the selector. N-412: the auto-injected `_prevOutScript_<i>`
// / `_serialisedOutputs` params are the LAST ABI params, so the script reads
// them directly beneath the selector — the slot the stateful unlock gives
// them too (after the preimage, before the selector).
func (c *RunarContract) buildUnlockingScriptWithWitness(methodName string, args []interface{}, witnessHex string) string {
	script := ""

	// Push each argument
	for _, arg := range args {
		script += encodeArg(arg)
	}
	script += witnessHex

	// If there are multiple public methods, push the method selector
	publicMethods := c.getPublicMethods()
	if len(publicMethods) > 1 {
		methodIndex := -1
		for i, m := range publicMethods {
			if m.Name == methodName {
				methodIndex = i
				break
			}
		}
		if methodIndex < 0 {
			panic(fmt.Sprintf(
				"buildUnlockingScript: public method '%s' not found", methodName,
			))
		}
		script += encodeScriptNumber(int64(methodIndex))
	}

	return script
}

// GetState returns a copy of the current contract state.
func (c *RunarContract) GetState() map[string]interface{} {
	result := make(map[string]interface{})
	for k, v := range c.state {
		result[k] = v
	}
	return result
}

// GetCurrentUtxo returns the current tracked UTXO, or nil if the contract
// has not been deployed or has been spent (stateless).
func (c *RunarContract) GetCurrentUtxo() *UTXO {
	if c.currentUtxo == nil {
		return nil
	}
	copy := *c.currentUtxo
	return &copy
}

// SetState updates state values directly (for stateful contracts).
func (c *RunarContract) SetState(newState map[string]interface{}) {
	c.mergeState(newState)
}

// mergeState applies update to the tracked state and keeps FixedArray fields in
// grouped form only (F-0448). The scalar names of a field (`grid__0`) win over
// its grouped value in SerializeState and at the interpreter boundary, so a
// scalar kept from an earlier call would hide a grouped value written later.
// Scalars in update still win: they are folded into the grouped value. A grouped
// value of the wrong shape is left as it is, for the serializer to refuse.
func (c *RunarContract) mergeState(update map[string]interface{}) {
	for k, v := range update {
		c.state[k] = v
	}
	for _, field := range c.Artifact.StateFields {
		one := []StateField{field}
		if field.FixedArray == nil || checkFixedArrayShapes(one, c.state) != nil {
			continue
		}
		if grouped, ok := regroupFixedArrayState(c.state, one)[field.Name]; ok {
			c.state[field.Name] = grouped
		}
		for _, name := range field.FixedArray.SyntheticNames {
			delete(c.state, name)
		}
	}
}

// SetCurrentUtxo updates the contract's tracked UTXO (e.g., after a raw spend).
func (c *RunarContract) SetCurrentUtxo(utxo *UTXO) {
	c.currentUtxo = utxo
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

// codeScriptSubstitution is one template OP_0 placeholder (at TEMPLATE byte
// offset byteOffset) replaced with the encoded hex `encoded`.
type codeScriptSubstitution struct {
	byteOffset int
	encoded    string
}

// resolveConstructorArg (N-223) is the shared out-of-range guard for every
// `constructorArgs[paramIndex]` read in this file. The constructor only
// checks `len(constructorArgs) == len(abi.constructor.params)` — it never
// cross-checks that every ConstructorSlot's ParamIndex actually falls within
// that range. Before this fix, buildCodeScript, adjustCodeSepOffset, and
// resolvedCodeSepSlotValues each indexed c.constructorArgs directly: a
// malformed or hostile artifact's out-of-range ParamIndex crashed with a raw
// Go "index out of range" panic instead of a named error (this item's brief:
// "Go ... crash[es] with a raw index error").
func (c *RunarContract) resolveConstructorArg(paramIndex int) interface{} {
	if paramIndex < 0 || paramIndex >= len(c.constructorArgs) {
		panic(fmt.Errorf(
			"RunarContract: constructorSlots entry for %s has out-of-range paramIndex %d (constructorArgs has %d entries)",
			c.Artifact.ContractName, paramIndex, len(c.constructorArgs)))
	}
	return c.constructorArgs[paramIndex]
}

// patchCodePartLenSlots (N-051) writes the deployed code-part length into
// every `codePartLenSlots` field of a spliced code script.
//
// The compiler cannot know the deployed length of a code part that bakes a
// variable-width readonly constructor arg (a ByteString, a bigint), so the
// `SIZE(_codePart)` equality pin carries a 4-byte little-endian field the SDK
// fills in. The field is fixed-width, so writing it changes no length and no
// offset. A wrong or missing value is fail-safe on chain (honest spends fail
// OP_NUMEQUAL); it is never a lower bound.
//
// spliced is the template with every OP_0 placeholder substituted; subs are
// those substitutions by TEMPLATE byte offset; codePartLen is the deployed
// code-part length in bytes, including any inscription envelope.
func patchCodePartLenSlots(artifact *RunarArtifact, spliced string, subs []codeScriptSubstitution, codePartLen int) (string, error) {
	slots := artifact.CodePartLenSlots
	if len(slots) == 0 {
		return spliced, nil
	}
	if codePartLen < 0 || codePartLen > 0x7fffffff {
		return "", fmt.Errorf("patchCodePartLenSlots: code part length %d does not fit the 4-byte pin field", codePartLen)
	}
	le := fmt.Sprintf("%02x%02x%02x%02x",
		codePartLen&0xff, (codePartLen>>8)&0xff, (codePartLen>>16)&0xff, (codePartLen>>24)&0xff)
	template := artifact.Script
	out := spliced
	for _, slot := range slots {
		off := slot.ByteOffset
		// The template must carry `04 <4 bytes> OP_BIN2NUM OP_NUMEQUAL
		// OP_VERIFY` here; anything else means the descriptor does not
		// describe this script.
		if off < 1 || (off+7)*2 > len(template) ||
			template[(off-1)*2:off*2] != "04" || template[(off+4)*2:(off+7)*2] != "819c69" {
			return "", fmt.Errorf(
				"patchCodePartLenSlots: %s codePartLenSlots entry at byteOffset %d does not point at a "+
					"verify_code_part_len length field (corrupted or mismatched artifact)",
				artifact.ContractName, off)
		}
		shift := 0
		for _, sub := range subs {
			if sub.byteOffset < off {
				shift += len(sub.encoded)/2 - 1
			}
		}
		at := (off + shift) * 2
		if at < 0 || at+8 > len(out) {
			return "", fmt.Errorf("patchCodePartLenSlots: %s codePartLenSlots entry at byteOffset %d falls outside the built code script",
				artifact.ContractName, off)
		}
		out = out[:at] + le + out[at+8:]
	}
	return out, nil
}

func (c *RunarContract) buildCodeScript() string {
	script := c.Artifact.Script

	hasConstructorSlots := len(c.Artifact.ConstructorSlots) > 0
	hasCodeSepSlots := len(c.Artifact.CodeSepIndexSlots) > 0
	// F-0141: a codePartLenSlots-only artifact still needs its length pins
	// patched; skipping this block deployed the template placeholder and made
	// every spend fail (matches Java ContractScript.buildCodeScript).
	hasCodePartLenSlots := len(c.Artifact.CodePartLenSlots) > 0

	if hasConstructorSlots || hasCodeSepSlots || hasCodePartLenSlots {
		// Build a unified list of all template slot substitutions, then process
		// them in descending byte-offset order so each splice doesn't invalidate
		// the positions of earlier (higher-offset) entries.
		var subs []codeScriptSubstitution

		// Constructor arg slots: replace OP_0 placeholder with encoded arg
		if hasConstructorSlots {
			for _, slot := range c.Artifact.ConstructorSlots {
				subs = append(subs, codeScriptSubstitution{
					byteOffset: slot.ByteOffset,
					encoded:    encodeArg(c.resolveConstructorArg(slot.ParamIndex)),
				})
			}
		}

		// CodeSepIndex slots: replace OP_0 placeholder with encoded adjusted
		// codeSeparatorIndex. The adjusted value accounts for constructor arg
		// expansion AND earlier codeSepIndex slot expansions that shift
		// OP_CODESEPARATOR positions in the substituted script.
		if hasCodeSepSlots {
			resolved := c.resolvedCodeSepSlotValues()
			for _, rs := range resolved {
				subs = append(subs, codeScriptSubstitution{
					byteOffset: rs.templateByteOffset,
					encoded:    encodeScriptNumber(int64(rs.adjustedValue)),
				})
			}
		}

		// Sort descending by byte offset and apply
		sort.Slice(subs, func(i, j int) bool {
			return subs[i].byteOffset > subs[j].byteOffset
		})
		for _, sub := range subs {
			hexOffset := sub.byteOffset * 2
			// Replace the 1-byte OP_0 placeholder (2 hex chars) with the encoded value
			script = script[:hexOffset] + sub.encoded + script[hexOffset+2:]
		}

		// N-051: the deploy-time code-part length pins. The inscription
		// envelope, when present, is part of `_codePart` (see getCodePartHex).
		envelopeLen := 0
		if c.inscription != nil {
			envelopeLen = len(BuildInscriptionEnvelope(c.inscription.ContentType, c.inscription.Data)) / 2
		}
		patched, err := patchCodePartLenSlots(c.Artifact, script, subs, len(script)/2+envelopeLen)
		if err != nil {
			panic(err)
		}
		script = patched
	}
	// R84: no fallback append for args without a constructor slot. A ctor arg
	// with no corresponding ConstructorSlots entry means the property it
	// initializes was eliminated by DCE (never read by any surviving
	// method), so there is no placeholder in the compiled template for it to
	// fill — appending it would deploy a script that is not the one the
	// compiler produced (and fails the consensus clean-stack rule on spend;
	// see packages/runar-sdk's n013-dce-eliminated-ctor-args.test.ts).
	// Matches the Java SDK, which never had this fallback.

	return script
}

// getCodePartHex returns the code portion of the locking script (without state).
// Includes the inscription envelope if one is attached -- this is required for
// stateful contracts where the on-chain hashOutputs verification includes
// the envelope as part of the codePart.
func (c *RunarContract) getCodePartHex() string {
	if c.codeScript != "" {
		return c.codeScript
	}
	code := c.buildCodeScript()
	if c.inscription != nil {
		code += BuildInscriptionEnvelope(c.inscription.ContentType, c.inscription.Data)
	}
	return code
}

// adjustCodeSepOffset adjusts a code separator byte offset from the base
// (template) script to the fully-substituted script. Both constructor arg
// slots and codeSepIndex slots replace OP_0 (1 byte) with encoded push
// data, shifting subsequent byte offsets.
func (c *RunarContract) adjustCodeSepOffset(baseOffset int) int {
	shift := 0
	for _, slot := range c.Artifact.ConstructorSlots {
		if slot.ByteOffset < baseOffset {
			encoded := encodeArg(c.resolveConstructorArg(slot.ParamIndex))
			shift += len(encoded)/2 - 1 // encoded bytes minus the 1-byte OP_0 placeholder
		}
	}
	// Account for codeSepIndex slot expansions
	for _, rs := range c.resolvedCodeSepSlotValues() {
		if rs.templateByteOffset < baseOffset {
			encoded := encodeScriptNumber(int64(rs.adjustedValue))
			shift += len(encoded)/2 - 1
		}
	}
	return baseOffset + shift
}

// resolvedCodeSepSlotValues resolves the adjusted codeSep index values for
// all codeSepIndex slots, processing them in ascending template byte-offset
// order so that each slot's value correctly accounts for earlier slots'
// expansions.
func (c *RunarContract) resolvedCodeSepSlotValues() []struct {
	templateByteOffset int
	adjustedValue      int
} {
	if len(c.Artifact.CodeSepIndexSlots) == 0 {
		return nil
	}
	// Sort by template byte offset ascending (left-to-right in the script)
	sorted := make([]CodeSepIndexSlot, len(c.Artifact.CodeSepIndexSlots))
	copy(sorted, c.Artifact.CodeSepIndexSlots)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ByteOffset < sorted[j].ByteOffset
	})

	type resolved struct {
		templateByteOffset int
		adjustedValue      int
	}
	var result []resolved

	for _, slot := range sorted {
		// Compute the fully-adjusted codeSep index: constructor expansion +
		// expansion from earlier codeSepIndex slots that precede this slot's codeSepIndex.
		shift := 0
		for _, cs := range c.Artifact.ConstructorSlots {
			if cs.ByteOffset < slot.CodeSepIndex {
				encoded := encodeArg(c.resolveConstructorArg(cs.ParamIndex))
				shift += len(encoded)/2 - 1
			}
		}
		for _, prev := range result {
			if prev.templateByteOffset < slot.CodeSepIndex {
				prevEncoded := encodeScriptNumber(int64(prev.adjustedValue))
				shift += len(prevEncoded)/2 - 1
			}
		}
		result = append(result, resolved{
			templateByteOffset: slot.ByteOffset,
			adjustedValue:      slot.CodeSepIndex + shift,
		})
	}

	// Convert to the return type
	out := make([]struct {
		templateByteOffset int
		adjustedValue      int
	}, len(result))
	for i, r := range result {
		out[i].templateByteOffset = r.templateByteOffset
		out[i].adjustedValue = r.adjustedValue
	}
	return out
}

// recordedSeparator (F-0204 / F-0250) returns the ScriptCodeParams separator
// that all of the method's params of paramType share; ok is false when the
// artifact records none. When they do not share one: an error if a single digest
// cannot cover them, which for Sigs means that every path in ScriptCodePaths
// checks two parts. Otherwise a spend takes one of the other paths: separator is
// the part they share, or ok is false when it depends on the branch, which the
// SDK cannot see. slots, when not nil, limits this to the params at these arg
// indices (the params the SDK supplies itself come after the user's, so an arg
// index is a param index).
func (c *RunarContract) recordedSeparator(methodIndex int, paramType string, slots []int) (separator int, ok bool, err error) {
	public := c.getPublicMethods()
	if methodIndex < 0 || methodIndex >= len(public) {
		return 0, false, nil
	}
	method := public[methodIndex]
	parts := map[string]int{}
	differ, undecided := false, false
	for i, p := range method.Params {
		if p.Type != paramType || (slots != nil && !slices.Contains(slots, i)) {
			continue
		}
		for _, e := range c.Artifact.ScriptCodeParams {
			if e.Method != method.Name || e.Param != p.Name {
				continue
			}
			undecided = undecided || e.Separator == -2
			differ = differ || (ok && e.Separator != separator)
			parts[p.Name] = e.Separator
			separator, ok = e.Separator, true
		}
	}
	if !differ && !undecided {
		return separator, ok, nil
	}
	if paramType == "Sig" && !undecided {
		spendable, same := false, true
		for _, path := range c.Artifact.ScriptCodePaths {
			if path.Method != method.Name {
				continue
			}
			part, found, one := oneScriptPart(path.Params, parts)
			if !one {
				continue
			}
			same = same && (!spendable || (found == ok && part == separator))
			separator, ok, spendable = part, found, true
		}
		if spendable && !same {
			return 0, false, nil
		}
		if spendable {
			return separator, ok, nil
		}
	}
	return 0, false, fmt.Errorf(
		"RunarContract: method '%s' checks its %s params against more than one part of the "+
			"locking script (before and after an OP_CODESEPARATOR), so no single digest covers them; "+
			"refusing to build the call (F-0204)", method.Name, paramType)
}

// oneScriptPart returns the part that the params found in parts cover. found is
// false when none is in parts, one is false when they cover different parts.
func oneScriptPart(params []string, parts map[string]int) (part int, found, one bool) {
	for _, p := range params {
		if at, ok := parts[p]; ok {
			if found && at != part {
				return 0, false, false
			}
			part, found = at, true
		}
	}
	return part, found, true
}

// separatorOffset returns the byte offset, in the deployed script, of the
// separator at this position in CodeSeparatorIndices.
func (c *RunarContract) separatorOffset(position int) (int, error) {
	if c.codeScript != "" {
		if real := findCodesepOffsets(c.codeScript); position >= 0 && position < len(real) {
			return real[position], nil
		}
	} else if position >= 0 && position < len(c.Artifact.CodeSeparatorIndices) {
		return c.adjustCodeSepOffset(c.Artifact.CodeSeparatorIndices[position]), nil
	}
	return -1, fmt.Errorf("RunarContract: scriptCodeParams names OP_CODESEPARATOR %d, which the script does not have (F-0204)", position)
}

// userSigSeparator returns the separator offset whose following script part the
// method's user Sigs cover (-1 = the whole script), for Call and PrepareCall
// alike. When the artifact does not record it, Call's rule from before
// ScriptCodeParams applies and recorded is false. Without a Sig to sign
// (no sigIndices: the caller passed every signature) the record is not consulted.
func (c *RunarContract) userSigSeparator(methodIndex, codeSepIdx int, parentStateful bool, sigIndices []int) (sepIdx int, recorded bool, err error) {
	position := -1
	if len(sigIndices) > 0 {
		if position, recorded, err = c.recordedSeparator(methodIndex, "Sig", sigIndices); err != nil {
			return -1, false, err
		}
	}
	if recorded && position == -1 {
		return -1, true, nil
	}
	if recorded {
		sepIdx, err = c.separatorOffset(position)
		return sepIdx, true, err
	}
	if parentStateful {
		return codeSepIdx, false, nil
	}
	return -1, false, nil
}

// sigSubscript returns the part of script that the Sig at arg index sigIndex
// covers: the one recorded for it, else what follows the separator at fallback
// (-1 = the whole script).
func (c *RunarContract) sigSubscript(script string, methodIndex, sigIndex, fallback int) (string, error) {
	sepIdx, recorded, err := c.userSigSeparator(methodIndex, fallback, true, []int{sigIndex})
	if err != nil {
		return "", err
	}
	if !recorded {
		sepIdx = fallback
	}
	if sepIdx < 0 {
		return script, nil
	}
	return script[(sepIdx+1)*2:], nil
}

// getCodeSepIndex returns the byte offset of the OP_CODESEPARATOR the method's
// covenant preimage starts after, or -1 if no OP_CODESEPARATOR is present.
//
// F-0250: the artifact's ScriptCodeParams names it. The lookup by method index
// below is for artifacts without that field: CodeSeparatorIndices has one entry
// per emitted separator, not one per method.
//
// When codeScript is set (i.e. the contract is loaded from chain, or the deploy
// script has already been built from real constructor args), we walk the actual
// script and return the true on-chain byte position. This is required because
// FromTxid populates constructor args with dummy placeholders — the real arg
// bytes are already baked into the on-chain locking script — so
// adjustCodeSepOffset computes a shift of zero and returns the wrong offset
// whenever the OP_CODESEPARATOR sits after constructor slots that expand at
// deploy time (e.g. PubKey args = 1 → 34 bytes). The symptom of using the wrong
// offset is NULLFAIL at OP_CHECKSIG for terminal methods.
//
// Falls back to the legacy template-adjusted offset for synthetic / unit-test
// paths that have no codeScript available.
func (c *RunarContract) getCodeSepIndex(methodIndex int) int {
	return c.codeSepIndexFor(methodIndex, nil)
}

// codeSepIndexFor is getCodeSepIndex for the preimage params at preimageSlots
// (see recordedSeparator).
func (c *RunarContract) codeSepIndexFor(methodIndex int, preimageSlots []int) int {
	// Call and PrepareCall have already refused a method with no single part, and
	// a separator the script does not have.
	if position, ok, err := c.recordedSeparator(methodIndex, "SigHashPreimage", preimageSlots); err == nil && ok {
		if offset, offErr := c.separatorOffset(position); offErr == nil {
			return offset
		}
	}
	if c.codeScript != "" {
		if c.Artifact.CodeSeparatorIndices != nil {
			realOffsets := findCodesepOffsets(c.codeScript)
			if methodIndex >= 0 && methodIndex < len(c.Artifact.CodeSeparatorIndices) && methodIndex < len(realOffsets) {
				return realOffsets[methodIndex]
			}
		}
		if c.Artifact.CodeSeparatorIndex != nil {
			realOffsets := findCodesepOffsets(c.codeScript)
			if len(realOffsets) > 0 {
				return realOffsets[0]
			}
		}
	}

	if c.Artifact.CodeSeparatorIndices != nil && methodIndex >= 0 && methodIndex < len(c.Artifact.CodeSeparatorIndices) {
		return c.adjustCodeSepOffset(c.Artifact.CodeSeparatorIndices[methodIndex])
	}
	if c.Artifact.CodeSeparatorIndex != nil {
		return c.adjustCodeSepOffset(*c.Artifact.CodeSeparatorIndex)
	}
	return -1
}

// findCodesepOffsets walks a hex-encoded script and returns the byte offsets of
// every OP_CODESEPARATOR (0xab) that sits at a real opcode boundary (i.e. not
// inside push-data). Correctly skips all BSV push opcodes (0x01..0x4b,
// OP_PUSHDATA1/2/4).
//
// Used by getCodeSepIndex to recover the true on-chain byte offsets when the
// in-memory constructor args don't reflect what was actually baked into the
// locking script (e.g. after FromTxid populates dummy placeholders).
func findCodesepOffsets(scriptHex string) []int {
	out := []int{}
	off := 0
	n := len(scriptHex)
	parseByte := func(i int) int {
		v, err := strconv.ParseUint(scriptHex[i:i+2], 16, 16)
		if err != nil {
			return 0
		}
		return int(v)
	}
	for off+2 <= n {
		op := parseByte(off)
		bytePos := off / 2
		switch {
		case op == 0xab:
			out = append(out, bytePos)
			off += 2
		case op >= 0x01 && op <= 0x4b:
			off += 2 + op*2
		case op == 0x4c:
			if off+4 > n {
				return out
			}
			pushLen := parseByte(off + 2)
			off += 4 + pushLen*2
		case op == 0x4d:
			if off+6 > n {
				return out
			}
			lo := parseByte(off + 2)
			hi := parseByte(off + 4)
			pushLen := lo | (hi << 8)
			off += 6 + pushLen*2
		case op == 0x4e:
			if off+10 > n {
				return out
			}
			b0 := parseByte(off + 2)
			b1 := parseByte(off + 4)
			b2 := parseByte(off + 6)
			b3 := parseByte(off + 8)
			pushLen := b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
			off += 10 + pushLen*2
		default:
			off += 2
		}
	}
	return out
}

// preimageScript returns the script the preimage param of methodName carries: the
// code part and tail, from after the OP_CODESEPARATOR the method checks it at. It
// fails when the artifact does not say which one that is. The lookup by method
// index is for artifacts without ScriptCodeParams. It can name the wrong separator
// when there are more than one per method (stateful) or one in all (stateless).
func (c *RunarContract) preimageScript(methodName, param, tail string) (string, error) {
	methods := c.getPublicMethods()
	index := c.findMethodIndex(methodName)
	if index >= len(methods) || methods[index].Name != methodName {
		return "", fmt.Errorf("the artifact has no public method '%s'", methodName)
	}
	slots := []int{}
	for i, p := range methods[index].Params {
		if p.Name == param {
			slots = append(slots, i)
		}
	}
	position, recorded, err := c.recordedSeparator(index, "SigHashPreimage", slots)
	if err != nil {
		return "", err
	}
	var separator int
	if recorded {
		if separator, err = c.separatorOffset(position); err != nil {
			return "", err
		}
	} else {
		stateful := len(c.Artifact.StateFields) > 0
		if c.Artifact.ParentClass != "" {
			stateful = c.Artifact.ParentClass == "StatefulSmartContract"
		}
		limit := 1
		if stateful {
			limit = len(methods)
		}
		if len(c.Artifact.ScriptCodeParams) > 0 || len(c.Artifact.CodeSeparatorIndices) > limit {
			return "", fmt.Errorf("the artifact does not record which part of the script '%s' checks '%s' against; compile the contract again with a current compiler", methodName, param)
		}
		separator = c.codeSepIndexFor(index, slots)
	}
	return (c.getCodePartHex() + tail)[(separator+1)*2:], nil
}

// hasCodeSeparator returns true if the artifact has OP_CODESEPARATOR support.
func (c *RunarContract) hasCodeSeparator() bool {
	return c.Artifact.CodeSeparatorIndex != nil || len(c.Artifact.CodeSeparatorIndices) > 0
}

// buildStatefulPrefix builds the prefix for an unlocking script:
// optionally _codePart. This implicit param is pushed before all method args.
// needsCodePart should be true only when the method constructs continuation outputs
// (non-terminal stateful calls). Terminal and stateless methods don't use _codePart.
//
// BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the preimage
// (see codegen emitCheckPreimageBinding), so NO signature is pushed here — the
// unlocking script carries only _codePart (if needed) and the preimage. The
// opSigHex parameter is retained for call-site compatibility but ignored.
func (c *RunarContract) buildStatefulPrefix(opSigHex string, needsCodePart bool) string {
	_ = opSigHex
	prefix := ""
	if needsCodePart && c.hasCodeSeparator() {
		prefix += EncodePushData(c.getCodePartHex())
	}
	return prefix
}

func (c *RunarContract) findMethod(name string) *ABIMethod {
	for i := range c.Artifact.ABI.Methods {
		m := &c.Artifact.ABI.Methods[i]
		if m.Name == name && m.IsPublic {
			return m
		}
	}
	return nil
}

// findMethodIndex returns the public method index for a method name, or 0 if not found.
func (c *RunarContract) findMethodIndex(name string) int {
	for i, m := range c.getPublicMethods() {
		if m.Name == name {
			return i
		}
	}
	return 0
}

func (c *RunarContract) getPublicMethods() []ABIMethod {
	var result []ABIMethod
	for _, m := range c.Artifact.ABI.Methods {
		if m.IsPublic {
			result = append(result, m)
		}
	}
	return result
}

// reviveJSONValue converts a value that may have been serialized as a BigInt
// string with "n" suffix (e.g. "0n", "1000n", "-42n") when the field type is
// numeric (numericArgTypes). This handles the case where artifacts are loaded via
// standard JSON parsing without a custom reviver. The result is an int64 when
// the number fits and a *big.Int otherwise (F-0447: never truncated). A value
// that is not an integer is returned unchanged; seedInitialValue refuses it.
func reviveJSONValue(value interface{}, fieldType string) interface{} {
	if !numericArgTypes[fieldType] {
		return value
	}
	var n *big.Int
	var ok bool
	switch v := value.(type) {
	case string:
		s := strings.TrimSuffix(v, "n")
		if !strings.HasPrefix(s, "+") {
			n, ok = new(big.Int).SetString(s, 10)
		}
	case json.Number:
		// A JSON number literal, kept exact by StateField.UnmarshalJSON. One
		// written with a fraction or exponent goes through the float rule.
		if n, ok = new(big.Int).SetString(v.String(), 10); !ok {
			if f, err := v.Float64(); err == nil {
				n, ok = nativeInteger(f)
			}
		}
	default:
		n, ok = nativeInteger(value)
	}
	switch {
	case !ok:
		return value
	case n.IsInt64():
		return n.Int64()
	default:
		return n
	}
}

// seedInitialValue (F-0447) stores a state field's compile-time initialValue.
// A numeric field (scalar or FixedArray leaf) whose initialValue is not an
// integer, or whose arrays do not match the declared dimensions, is a malformed
// artifact: refused on a fresh contract, left unseeded on a restore (which
// replaces the state from the chain).
func (c *RunarContract) seedInitialValue(field StateField, restoring bool) {
	v := field.InitialValue
	if leaf := unwrapFixedArrayLeaf(field.Type); numericArgTypes[leaf] {
		revived, ok := reviveIntegerTree(v, parseFixedArrayDims(field.Type), leaf)
		if !ok {
			if !restoring {
				panic(fmt.Sprintf("RunarContract: state field '%s' of %s has an initialValue that is not an integer: %v",
					field.Name, c.Artifact.ContractName, field.InitialValue))
			}
			return
		}
		v = revived
	}
	c.state[field.Name] = v
}

// reviveIntegerTree applies reviveJSONValue to every leaf of an initialValue
// with the given FixedArray dimensions (none for a scalar). It reports false
// for a non-integer leaf or an array of the wrong shape.
func reviveIntegerTree(value interface{}, dims []int, leafType string) (interface{}, bool) {
	if len(dims) == 0 {
		switch v := reviveJSONValue(value, leafType).(type) {
		case int64, *big.Int:
			return v, true
		}
		return nil, false
	}
	items := reflect.ValueOf(value)
	if (items.Kind() != reflect.Slice && items.Kind() != reflect.Array) || items.Len() != dims[0] {
		return nil, false
	}
	out := make([]interface{}, dims[0])
	for i := range out {
		v, ok := reviveIntegerTree(items.Index(i).Interface(), dims[1:], leafType)
		if !ok {
			return nil, false
		}
		out[i] = v
	}
	return out, true
}

// ---------------------------------------------------------------------------
// prepareCallTerminal handles the terminal method code path for PrepareCall.
// Terminal methods build a transaction with only the contract UTXO as input
// and the exact terminal outputs specified. No funding inputs, no change output.
func (c *RunarContract) prepareCallTerminal(
	methodName string,
	resolvedArgs []interface{},
	provider Provider,
	signer Signer,
	options *CallOptions,
	isStateful bool,
	parentStateful bool,
	needsOpPushTx bool,
	methodNeedsChange bool,
	methodUsesCodePart bool,
	sigIndices []int,
	prevoutsIndices []int,
	preimageIndex int,
	preimageSlots []int,
	methodSelectorHex string,
	changePKHHex string,
	contractUtxo UTXO,
	witnessHex string,
) (*PreparedCall, error) {
	termOutputs := options.TerminalOutputs

	// N-271: this builder lays out exactly one contract input (plus an
	// optional fee/funding input below) and never reads
	// options.AdditionalContractInputs -- accepting it here would silently
	// spend less than the caller asked for while reporting success. Fail
	// closed instead of dropping the extra UTXOs.
	if len(options.AdditionalContractInputs) > 0 {
		return nil, fmt.Errorf(
			"RunarContract.PrepareCall(%s): AdditionalContractInputs is only supported "+
				"on the OP_PUSH_TX call path. Terminal calls spend the contract into a "+
				"caller-supplied output set and take a single contract input.",
			methodName,
		)
	}

	// Terminal P2PKH funding inputs. Two callers feed this single mechanism —
	// both are added to the terminal tx BEFORE the OP_PUSH_TX preimage is
	// computed (so hashPrevouts covers them) and consumed entirely as fee with
	// no change output:
	//   - FeeUtxo (issue #118): a single input added purely to pay the miner
	//     fee. A true terminal method pays out the full contract balance, so fee
	//     would be 0 and ARC rejects; the covenant asserts its exact output set,
	//     so no change output can absorb a fee. Placed FIRST (input index 1) to
	//     match the cross-tier convention.
	//   - FundingUtxos: the pre-existing multi-input funding role (contract
	//     balance insufficient for outputs + fees).
	// Both are signed by fundingSigner (issue #134) below.
	fundingUtxos := options.FundingUtxos
	if options.FeeUtxo != nil {
		fundingUtxos = append([]UTXO{*options.FeeUtxo}, fundingUtxos...)
	}

	// Funding/fee inputs are signed by fundingSigner when set (issue #134); the
	// method's own Sig args stay with the connected signer.
	fundingSigner := signer
	if options.FundingSigner != nil {
		fundingSigner = options.FundingSigner
	}

	// Build placeholder unlocking script (witnessHex in its ABI slot, before
	// the selector — N-412; the real unlock is built by buildUnlock below for
	// stateful).
	var termUnlockScript string
	if needsOpPushTx {
		termUnlockScript = c.buildStatefulPrefix(strings.Repeat("00", 72), false) +
			c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
	} else {
		termUnlockScript = c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
	}

	// Terminal calls (auction close/claim/withdraw) typically assert
	// extractLocktime(preimage) >= deadline. Default 0 preserves legacy
	// behavior for contracts that don't check locktime.
	var terminalLocktime uint32
	if options.Locktime != nil {
		terminalLocktime = *options.Locktime
	}

	// Sequence (issue #131): all-final inputs make nLockTime a consensus no-op —
	// when a non-zero locktime is set, default to 0xfffffffe so the terminal
	// method's extractLocktime assertion is actually enforced. Explicit
	// options.Sequence wins.
	terminalSequence := resolveInputSequence(terminalLocktime, options.Sequence)

	// Build terminal transaction using go-sdk Transaction
	buildTerminalTx := func(unlock string) *transaction.Transaction {
		ttx := transaction.NewTransaction()
		ttx.Version = callTxVersion(c.Artifact, methodName)
		ttx.LockTime = terminalLocktime
		unlockLS, _ := sdkscript.NewFromHex(unlock)
		ttx.AddInput(&transaction.TransactionInput{
			SourceTXID:       txidToChainHash(contractUtxo.Txid),
			SourceTxOutIndex: uint32(contractUtxo.OutputIndex),
			UnlockingScript:  unlockLS,
			SequenceNumber:   terminalSequence,
		})
		// Add funding UTXOs as additional P2PKH inputs (unsigned)
		for _, fu := range fundingUtxos {
			fuHash := txidToChainHash(fu.Txid)
			ttx.AddInput(&transaction.TransactionInput{
				SourceTXID:       fuHash,
				SourceTxOutIndex: uint32(fu.OutputIndex),
				UnlockingScript:  &sdkscript.Script{},
				SequenceNumber:   terminalSequence,
			})
		}
		for _, out := range termOutputs {
			outLS, _ := sdkscript.NewFromHex(out.ScriptHex)
			ttx.AddOutput(&transaction.TransactionOutput{
				Satoshis:      uint64(out.Satoshis),
				LockingScript: outLS,
			})
		}
		return ttx
	}

	termTxObj := buildTerminalTx(termUnlockScript)
	termTx := termTxObj.Hex()
	finalPreimage := ""

	termMethodIndex := c.findMethodIndex(methodName)
	termCodeSepIdx := c.codeSepIndexFor(termMethodIndex, preimageSlots)
	sigSepIdx, sigRecorded, sepErr := c.userSigSeparator(termMethodIndex, termCodeSepIdx, parentStateful, sigIndices)
	if sepErr != nil {
		return nil, sepErr
	}
	// Issue #123: terminal preimages are also built under the method's declared
	// @sighash mode (default 0x41).
	termSigHashType := c.methodSigHashType(methodName)
	if isStateful {
		// Build stateful terminal unlock with PLACEHOLDER user sigs
		buildUnlock := func(tx string) (unlock string, preimageHex string, retErr error) {
			// N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
			preimage, ptxErr := ComputeOpPushTxPreimageWithSigHash(tx, 0, contractUtxo.Script, contractUtxo.Satoshis, termCodeSepIdx, termSigHashType)
			if ptxErr != nil {
				return "", "", fmt.Errorf("OP_PUSH_TX for terminal: %w", ptxErr)
			}
			argsHex := ""
			for _, arg := range resolvedArgs {
				argsHex += encodeArg(arg)
			}
			changeHex := ""
			if methodNeedsChange && changePKHHex != "" {
				changePushHex, chgErr := encodeChangePKH(changePKHHex)
				if chgErr != nil {
					return "", "", chgErr
				}
				changeHex = changePushHex + encodeArg(int64(0))
			}
			preimageHexStr := hex.EncodeToString(preimage)
			// F-0069: carry _codePart when the method uses it (issue #100 terminal
			// var-length-state readers), as FinalizeCall and the TS reference do.
			unlockStr := c.buildStatefulPrefix("", methodUsesCodePart) +
				argsHex +
				changeHex +
				EncodePushData(preimageHexStr) +
				witnessHex +
				methodSelectorHex
			return unlockStr, preimageHexStr, nil
		}

		// First pass
		firstUnlock, _, err := buildUnlock(termTx)
		if err != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall terminal: %w", err)
		}
		termTx = buildTerminalTx(firstUnlock).Hex()

		// Second pass
		// N-213/N-253: no OP_PUSH_TX signature is computed — no consumer post-BUG-100.
		secondUnlock, preim, err := buildUnlock(termTx)
		if err != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall terminal: %w", err)
		}
		termTx = InsertUnlockingScript(termTx, 0, secondUnlock)
		finalPreimage = preim
	} else if needsOpPushTx || len(sigIndices) > 0 {
		// Stateless terminal — keep placeholder sigs
		if needsOpPushTx {
			// N-433: preimage only -- buildStatefulPrefix ignores the signature.
			preimage, ptxErr := ComputeOpPushTxPreimageWithSigHash(termTx, 0,
				contractUtxo.Script, contractUtxo.Satoshis, termCodeSepIdx, termSigHashType)
			if ptxErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall terminal: OP_PUSH_TX: %w", ptxErr)
			}
			resolvedArgs[preimageIndex] = hex.EncodeToString(preimage)
		}
		// Don't sign Sig params — keep 72-byte placeholders
		realUnlock := c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
		if needsOpPushTx {
			realUnlock = c.buildStatefulPrefix("", false) + realUnlock
			tmpTx := InsertUnlockingScript(termTx, 0, realUnlock)
			finalPre, ptxErr := ComputeOpPushTxPreimageWithSigHash(tmpTx, 0,
				contractUtxo.Script, contractUtxo.Satoshis, termCodeSepIdx, termSigHashType)
			if ptxErr != nil {
				return nil, fmt.Errorf("RunarContract.PrepareCall terminal: OP_PUSH_TX rebuild: %w", ptxErr)
			}
			resolvedArgs[preimageIndex] = hex.EncodeToString(finalPre)
			finalPreimage = hex.EncodeToString(finalPre)
			realUnlock = c.buildStatefulPrefix("", false) +
				c.buildUnlockingScriptWithWitness(methodName, resolvedArgs, witnessHex)
		}
		termTx = InsertUnlockingScript(termTx, 0, realUnlock)
		if finalPreimage == "" && needsOpPushTx {
			if s, ok := resolvedArgs[preimageIndex].(string); ok {
				finalPreimage = s
			}
		}
	}

	// F-0071: these outputs leave no change, so the rest of the inputs is miner
	// fee. Refuse a fee far above the estimate before anything is signed.
	fee := contractUtxo.Satoshis
	for _, fu := range fundingUtxos {
		fee += fu.Satoshis
	}
	for _, out := range termOutputs {
		fee -= out.Satoshis
	}
	if !options.AllowHighFee && fee > TerminalFeeFloorSats {
		feeRate, feeErr := provider.GetFeeRate()
		if feeErr != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall terminal: getting fee rate: %w", feeErr)
		}
		if err := checkFeeRate("RunarContract.PrepareCall terminal", feeRate); err != nil {
			return nil, err
		}
		// The funding inputs are still unsigned: 41 of their 148 bytes are in the tx.
		sizeBytes := len(termTx)/2 + 107*len(fundingUtxos)
		if bound := TerminalFeeBound(sizeBytes, feeRate); fee > bound {
			return nil, fmt.Errorf("RunarContract.PrepareCall(%s): refusing to pay %d sats as miner fee; the limit for "+
				"this %d-byte transaction is %d sats. A call with TerminalOutputs has no change output, so all input "+
				"value above the outputs is fee. Add an output for the surplus, use smaller fee or funding coins, or "+
				"set AllowHighFee to pay it", methodName, fee, sizeBytes, bound)
		}
	}

	// Sign funding / fee UTXOs (P2PKH inputs added after the contract input)
	// with fundingSigner (issue #134 / #118). Their BIP-143 P2PKH sighash covers
	// only hashPrevouts / hashOutputs / their own outpoint — NOT input 0's
	// scriptSig — so they stay valid even after input 0 is rewritten above.
	for i, fu := range fundingUtxos {
		inputIdx := 1 + i // contract input is at index 0
		sig, signErr := fundingSigner.Sign(termTx, inputIdx, fu.Script, fu.Satoshis, nil)
		if signErr != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall terminal: signing funding input %d: %w", inputIdx, signErr)
		}
		pubKey, pkErr := fundingSigner.GetPublicKey()
		if pkErr != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall terminal: getting public key: %w", pkErr)
		}
		unlockScript := EncodePushData(sig) + EncodePushData(pubKey)
		termTx = InsertUnlockingScript(termTx, inputIdx, unlockScript)
	}

	// Compute sighash from preimage (C19: the true BIP-143 digest external
	// signers must sign — hash256(preimage), NOT sha256(preimage)). D25: the
	// user-Sig (ALL|FORKID) digest when the method's mode differs.
	sighash, sighashErr := c.userSigDigest(finalPreimage, termTx, contractUtxo, termCodeSepIdx, termSigHashType)
	if sighashErr != nil {
		return nil, fmt.Errorf("RunarContract.PrepareCall terminal: %w", sighashErr)
	}
	if sigRecorded || (finalPreimage == "" && len(sigIndices) > 0) {
		if sigRecorded {
			sighash, sighashErr = userSigDigestAt(termTx, contractUtxo, sigSepIdx)
		} else {
			sighash, sighashErr = c.noCovenantUserSigDigest(methodName, termTx, contractUtxo, termCodeSepIdx, parentStateful)
		}
		if sighashErr != nil {
			return nil, fmt.Errorf("RunarContract.PrepareCall terminal: %w", sighashErr)
		}
	}

	return &PreparedCall{
		Sighash:              sighash,
		Preimage:             finalPreimage,
		TxHex:                termTx,
		SigIndices:           sigIndices,
		methodName:           methodName,
		resolvedArgs:         resolvedArgs,
		methodSelectorHex:    methodSelectorHex,
		isStateful:           isStateful,
		parentStateful:       parentStateful,
		isTerminal:           true,
		needsOpPushTx:        needsOpPushTx,
		methodNeedsChange:    methodNeedsChange,
		methodUsesCodePart:   methodUsesCodePart,
		changePKHHex:         changePKHHex,
		changeAmount:         0,
		methodNeedsNewAmount: false,
		newAmount:            0,
		preimageIndex:        preimageIndex,
		contractUtxo:         contractUtxo,
		newLockingScript:     "",
		newSatoshis:          0,
		hasMultiOutput:       false,
		contractOutputs:      nil,
		intentWitnessHex:     witnessHex,
		codeSepIdx:           termCodeSepIdx,
		sigSepIdx:            sigSepIdx,
	}, nil
}

// ---------------------------------------------------------------------------
// extractAllPrevouts extracts all input outpoints from a raw tx hex as a
// concatenated hex string. Each outpoint is txid (32 bytes LE) + vout (4 bytes LE).
// It returns an error for non-hex or truncated transactions instead of
// returning a short blob: the result feeds hashPrevouts, and a silently
// truncated value only surfaces later as a rejected spend (F-0540).
func extractAllPrevouts(txHex string) (string, error) {
	bytes, err := hex.DecodeString(txHex)
	if err != nil {
		return "", fmt.Errorf("extractAllPrevouts: invalid transaction hex: %w", err)
	}
	if len(bytes) < 5 {
		return "", fmt.Errorf("extractAllPrevouts: transaction too short (%d bytes)", len(bytes))
	}
	offset := 4 // skip version
	inputCount, viLen, err := readVarintBytes(bytes, offset)
	if err != nil {
		return "", fmt.Errorf("extractAllPrevouts: input count: %w", err)
	}
	offset += viLen

	var prevouts strings.Builder
	for i := uint64(0); i < inputCount; i++ {
		// outpoint = 32 bytes txid + 4 bytes vout = 36 bytes
		if offset+36 > len(bytes) {
			return "", fmt.Errorf("extractAllPrevouts: input %d outpoint truncated", i)
		}
		prevouts.WriteString(hex.EncodeToString(bytes[offset : offset+36]))
		offset += 36
		// skip script
		scriptLen, svLen, err := readVarintBytes(bytes, offset)
		if err != nil {
			return "", fmt.Errorf("extractAllPrevouts: input %d scriptSig length: %w", i, err)
		}
		offset += svLen
		if scriptLen > uint64(len(bytes)-offset) {
			return "", fmt.Errorf("extractAllPrevouts: input %d scriptSig truncated", i)
		}
		offset += int(scriptLen)
		// skip sequence
		if offset+4 > len(bytes) {
			return "", fmt.Errorf("extractAllPrevouts: input %d sequence truncated", i)
		}
		offset += 4
	}
	return prevouts.String(), nil
}

// readVarintBytes reads a Bitcoin varint from data at offset and returns the
// value and the number of bytes consumed. It is the byte-slice twin of
// readVarIntHex and decodes every width (0xff reads all 8 bytes); a varint
// that does not fit in the buffer is an error, never a silent (0, 9).
func readVarintBytes(data []byte, offset int) (uint64, int, error) {
	if offset < 0 || offset >= len(data) {
		return 0, 0, fmt.Errorf("varint offset %d out of range (len %d)", offset, len(data))
	}
	first := data[offset]
	width := 0
	switch {
	case first < 0xfd:
		return uint64(first), 1, nil
	case first == 0xfd:
		width = 2
	case first == 0xfe:
		width = 4
	default:
		width = 8
	}
	if offset+1+width > len(data) {
		return 0, 0, fmt.Errorf("varint 0x%02x at offset %d truncated (len %d)", first, offset, len(data))
	}
	var v uint64
	for i := width - 1; i >= 0; i-- {
		v = v<<8 | uint64(data[offset+1+i])
	}
	return v, 1 + width, nil
}

// Argument encoding
// ---------------------------------------------------------------------------

// computeBip143Sighash returns the BIP-143 sighash digest — hash256(preimage),
// i.e. sha256(sha256(preimage)) — that is ACTUALLY ECDSA-signed by OP_CHECKSIG
// on-chain. Returns "" for an empty or non-hex preimage.
//
// Deep-review finding C19: PreparedCall.Sighash previously stored only
// sha256(preimage) (a SINGLE hash). The default Call() path never reads that
// field — it re-derives the digest through LocalSigner.Sign, which calls
// go-sdk's CalcInputSignatureHash (Sha256d) — so the bug stayed invisible
// there. But the documented multi-signer path hands PreparedCall.Sighash to an
// EXTERNAL signer (a BRC-100-style `signHash(digest)` wallet) that ECDSA-signs
// those 32 bytes DIRECTLY with no further hashing. Handed the single-hashed
// value, such a signer signs the wrong message and the node's real OP_CHECKSIG
// rejects the spend. Mirrors computeBip143Sighash in
// packages/runar-sdk/src/contract.ts.
// userSigDigest (D25, TS RunarContract.userSigDigest): the digest an external
// signer signs for a user Sig argument. User signatures are ALL|FORKID (the
// byte every signer appends), so when the method's covenant preimage is built
// under another mode (SIGHASH_SINGLE is the default for a mutate-only
// contract) the digest is recomputed over the same tx, subscript and code
// separator under ALL|FORKID. The covenant's own preimage
// (PreparedCall.Preimage) is unchanged.
func (c *RunarContract) userSigDigest(covenantPreimage, txHex string, utxo UTXO, codeSepIdx, sigHashType int) (string, error) {
	if covenantPreimage == "" {
		return computeBip143Sighash(covenantPreimage), nil
	}
	if sigHashType == 0x41 {
		return computeBip143Sighash(covenantPreimage), nil
	}
	pre, err := ComputeOpPushTxPreimageWithSigHash(txHex, 0, utxo.Script, utxo.Satoshis, codeSepIdx, 0x41)
	if err != nil {
		return "", fmt.Errorf("user-signature (ALL|FORKID) digest: %w", err)
	}
	return computeBip143Sighash(hex.EncodeToString(pre)), nil
}

// userSigDigestAt is the ALL|FORKID digest of input 0 over the script part
// after the separator at sepIdx (-1 = the whole script).
func userSigDigestAt(txHex string, utxo UTXO, sepIdx int) (string, error) {
	pre, err := ComputeOpPushTxPreimageWithSigHash(txHex, 0, utxo.Script, utxo.Satoshis, sepIdx, 0x41)
	if err != nil {
		return "", fmt.Errorf("user-signature digest: %w", err)
	}
	return computeBip143Sighash(hex.EncodeToString(pre)), nil
}

// noCovenantUserSigDigest (F-0083): a stateless Sig method with no
// checkPreimage has no covenant preimage, but its user Sigs still need a
// digest to sign: BIP-143 ALL|FORKID of input 0 over the subscript Call()
// signs with (full locking script unless the contract is parentStateful).
// The parentStateful arm is not reached by any test: a stateful method always
// carries a covenant preimage, so it never gets here.
// F-0083/F1: if THIS method may execute an OP_CODESEPARATOR, its Sig needs a
// post-separator subscript the SDK cannot determine without a covenant
// preimage — fail closed with no digest.
func (c *RunarContract) noCovenantUserSigDigest(methodName, txHex string, utxo UTXO, codeSepIdx int, parentStateful bool) (string, error) {
	sepIdx := -1
	if parentStateful {
		sepIdx = codeSepIdx
	} else {
		public := c.getPublicMethods()
		methodIndex := -1
		for i, m := range public {
			if m.Name == methodName {
				methodIndex = i
			}
		}
		if methodIndex < 0 || methodMayExecuteCodeSeparator(utxo.Script, len(public), methodIndex) {
			return "", nil
		}
	}
	return userSigDigestAt(txHex, utxo, sepIdx)
}

// methodMayExecuteCodeSeparator (F-0083/F1): may public method methodIndex
// execute an OP_CODESEPARATOR of scriptHex? False only when every separator
// provably sits inside ANOTHER public method's dispatch branch
// (`OP_DUP <k> OP_NUMEQUAL OP_IF OP_DROP .. OP_ELSE` for k < n-1,
// `<n-1> OP_NUMEQUALVERIFY .. OP_ENDIF` for the last). Separators outside every
// branch (e.g. a prologue), a single-method script, a malformed push or an
// unrecognised dispatch shape all answer true, so the caller fails closed.
func methodMayExecuteCodeSeparator(scriptHex string, numPublic, methodIndex int) bool {
	b, err := hex.DecodeString(scriptHex)
	if err != nil {
		return true
	}
	type op struct {
		op   byte
		s, e int
	}
	var ops []op
	for i := 0; i < len(b); {
		o, hdr, n := b[i], 1, 0
		switch {
		case o >= 0x01 && o <= 0x4b:
			n = int(o)
		case o == 0x4c && i+1 < len(b):
			hdr, n = 2, int(b[i+1])
		case o == 0x4d && i+2 < len(b):
			hdr, n = 3, int(b[i+1])|int(b[i+2])<<8
		case o == 0x4e && i+4 < len(b):
			hdr, n = 5, int(b[i+1])|int(b[i+2])<<8|int(b[i+3])<<16|int(b[i+4])<<24
		case o >= 0x4c && o <= 0x4e, o == 0x65, o == 0x66: // truncated push / OP_VERIF / OP_VERNOTIF
			return true
		}
		e := i + hdr + n
		if n < 0 || e > len(b) {
			return true
		}
		ops = append(ops, op{o, i, e})
		i = e
	}
	var seps []int
	for j, o := range ops {
		if o.op == 0xab {
			seps = append(seps, j)
		}
	}
	if len(seps) == 0 {
		return false
	}
	if numPublic <= 1 {
		return true
	}
	eq := func(j int, h string) bool {
		return j < len(ops) && hex.EncodeToString(b[ops[j].s:ops[j].e]) == h
	}
	bodyEnd := func(from int) int {
		depth := 0
		for j := from; j < len(ops); j++ {
			switch ops[j].op {
			case 0x63, 0x64:
				depth++
			case 0x68:
				if depth == 0 {
					return j
				}
				depth--
			case 0x67:
				if depth == 0 {
					return j
				}
			}
		}
		return -1
	}
	var others [][2]int
	p := 0
	for p < len(ops) && (ops[p].op == 0x61 || ops[p].op == 0xab) { // OP_NOP / OP_CODESEPARATOR prologue
		p++
	}
	for k := 0; k < numPublic-1; k++ {
		if !(eq(p, "76") && eq(p+1, encodeScriptNumber(int64(k))) && eq(p+2, "9c") && eq(p+3, "63") && eq(p+4, "75")) {
			return true
		}
		end := bodyEnd(p + 5)
		if end < 0 || ops[end].op != 0x67 {
			return true
		}
		if k != methodIndex {
			others = append(others, [2]int{p + 5, end})
		}
		p = end + 1
	}
	if !(eq(p, encodeScriptNumber(int64(numPublic-1))) && eq(p+1, "9d")) {
		return true
	}
	end := bodyEnd(p + 2)
	if end < 0 || ops[end].op != 0x68 {
		return true
	}
	if numPublic-1 != methodIndex {
		others = append(others, [2]int{p + 2, end})
	}
	for _, j := range seps {
		inOther := false
		for _, r := range others {
			if j >= r[0] && j < r[1] {
				inOther = true
			}
		}
		if !inOther {
			return true
		}
	}
	return false
}

func computeBip143Sighash(preimageHex string) string {
	if preimageHex == "" {
		return ""
	}
	preimageBytes, err := hex.DecodeString(preimageHex)
	if err != nil {
		return ""
	}
	first := sha256.Sum256(preimageBytes)
	second := sha256.Sum256(first[:])
	return hex.EncodeToString(second[:])
}

// encodeArg encodes an argument value as a Bitcoin Script push data element.
func encodeArg(value interface{}) string {
	switch v := value.(type) {
	case emptySigMarker:
		// Issue #106: OP_0 — empty signature push for the deliberately-failing
		// branch of an OR-CHECKSIG method. See EmptySig.
		return "00"
	case int64:
		return encodeScriptNumber(v)
	case int:
		return encodeScriptNumber(int64(v))
	case int32:
		return encodeScriptNumber(int64(v))
	case *big.Int:
		return encodeBigIntScriptNumber(v)
	case bool:
		if v {
			return "51" // OP_TRUE
		}
		return "00" // OP_FALSE
	case string:
		// Assume hex-encoded data
		return EncodePushData(v)
	case []byte:
		// Raw bytes — encode as a push of those bytes (hex-encoded for
		// EncodePushData which takes a hex string). The empty slice
		// (`[]byte{}` / `nil`) encodes to OP_0, matching the OP_0
		// placeholder reserved by the codegen for ByteString
		// constructor slots.
		return EncodePushData(hex.EncodeToString(v))
	default:
		// F-0162: every other Go integer kind (uint32, uint64, int8, a named
		// int type, ...) and an integral float is a script number. They used
		// to be formatted with %v and pushed as hex: uint32(800001) became
		// 03 80 00 01 and uint64(12345) an odd-length push.
		if n, ok := nativeInteger(v); ok {
			return encodeBigIntScriptNumber(n)
		}
		if v == nil {
			// F-0451: %v would push the text "<nil>" as if it were hex.
			panic("encodeArg: nil has no script encoding; pass an explicit value")
		}
		return EncodePushData(fmt.Sprintf("%v", v))
	}
}

// nativeInteger (F-0162) returns v as a *big.Int when it is a Go integer of
// any kind (named types included), a non-nil *big.Int, or an integral float
// within the safe-integer range |f| <= 2^53 - 1. Strings, bools and
// everything else report false.
func nativeInteger(v interface{}) (*big.Int, bool) {
	if b, ok := v.(*big.Int); ok {
		return b, b != nil
	}
	if v == nil {
		return nil, false
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return big.NewInt(rv.Int()), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return new(big.Int).SetUint64(rv.Uint()), true
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		// F-0162 R1: only a SAFE integer (|f| <= 2^53 - 1, the TS tier's
		// bound) is accepted as a float. Above 2^53 the float is no longer the
		// integer the caller meant (json.Unmarshal of a Rabin modulus into
		// interface{} is the vector); pass an integer kind or *big.Int.
		if math.IsInf(f, 0) || math.IsNaN(f) || f != math.Trunc(f) || math.Abs(f) > 1<<53-1 {
			return nil, false
		}
		n, _ := big.NewFloat(f).Int(nil)
		return n, true
	}
	return nil, false
}

// numericArgTypes / booleanArgTypes (F-0162): param types whose arg is
// encoded as a Script number / as OP_0 or OP_1.
var numericArgTypes = map[string]bool{"bigint": true, "int": true, "RabinSig": true, "RabinPubKey": true}
var booleanArgTypes = map[string]bool{"boolean": true, "bool": true}

// typedArgProblem (F-0162) checks a constructor / method arg against its
// numeric or boolean ABI type. encodeArg dispatches on the value, not the
// type, and treats every string as hex: the decimal string "800001" for a
// bigint deadline was baked as 03 80 00 01 (65664), a Rabin modulus given as
// a ByteString became raw bytes, and nil became the text "<nil>". A numeric
// param takes a Go integer, *big.Int or integral float; a boolean param a
// bool (bool/int cross-typing is byte-identical and left alone). Strings,
// ByteString, []byte, nil and structs are refused, never parsed. With
// refuseNilAll, nil is refused for every type (callers that auto-resolve nil
// slots run this after resolving them). FixedArray leaves are checked one by
// one. Returns the problem, or "". Same rule in all seven SDKs.
func typedArgProblem(param ABIParam, v interface{}, refuseNilAll bool) string {
	typ := strings.TrimSpace(param.Type)
	values := []interface{}{v}
	if strings.HasPrefix(typ, "FixedArray<") {
		for strings.HasPrefix(typ, "FixedArray<") && strings.HasSuffix(typ, ">") {
			inner := typ[len("FixedArray<") : len(typ)-1]
			comma := strings.LastIndex(inner, ",")
			if comma < 0 {
				break
			}
			typ = strings.TrimSpace(inner[:comma])
		}
		// flattenNestedValue normalises []interface{}, []int64, []*big.Int, ...
		values = flattenNestedValue(v, parseFixedArrayDims(param.Type))
	}
	for _, x := range values {
		_, isInt := nativeInteger(x)
		_, isBool := x.(bool)
		switch {
		case numericArgTypes[typ]:
			if !isInt && !isBool {
				return "must be an integer (Go integer, *big.Int, or a float within 2^53), not a string or other value"
			}
		case booleanArgTypes[typ]:
			if !isInt && !isBool {
				return "must be a boolean, not a string or other value"
			}
		case refuseNilAll && x == nil:
			return "must not be nil"
		}
	}
	return ""
}

// encodeScriptNumber encodes an integer as a Bitcoin Script opcode or push data.
// This is the contract encoding (uses OP_0, OP_1..16, OP_1NEGATE for small values),
// different from the state encoding which always uses push-data.
func encodeScriptNumber(n int64) string {
	if n == 0 {
		return "00" // OP_0
	}
	if n >= 1 && n <= 16 {
		// OP_1 through OP_16
		return fmt.Sprintf("%02x", 0x50+n)
	}
	if n == -1 {
		return "4f" // OP_1NEGATE
	}

	negative := n < 0
	absVal := n
	if negative {
		absVal = -absVal
	}

	var bytes []byte
	uval := uint64(absVal)
	for uval > 0 {
		bytes = append(bytes, byte(uval&0xff))
		uval >>= 8
	}

	if bytes[len(bytes)-1]&0x80 != 0 {
		if negative {
			bytes = append(bytes, 0x80)
		} else {
			bytes = append(bytes, 0x00)
		}
	} else if negative {
		bytes[len(bytes)-1] |= 0x80
	}

	hex := bytesToHex(bytes)
	return EncodePushData(hex)
}

// encodeBigIntScriptNumber encodes a *big.Int as a Bitcoin Script number push.
// Uses LE sign-magnitude encoding, same as encodeScriptNumber but for arbitrary precision.
func encodeBigIntScriptNumber(n *big.Int) string {
	if n.Sign() == 0 {
		return "00" // OP_0
	}
	if n.IsInt64() {
		return encodeScriptNumber(n.Int64())
	}

	// Big value: convert to LE sign-magnitude
	abs := new(big.Int).Abs(n)
	absBytes := abs.Bytes() // big-endian

	// Reverse to little-endian
	le := make([]byte, len(absBytes))
	for i, b := range absBytes {
		le[len(absBytes)-1-i] = b
	}

	// Add sign byte if needed
	if le[len(le)-1]&0x80 != 0 {
		if n.Sign() < 0 {
			le = append(le, 0x80)
		} else {
			le = append(le, 0x00)
		}
	} else if n.Sign() < 0 {
		le[len(le)-1] |= 0x80
	}

	return EncodePushData(bytesToHex(le))
}

// txidToChainHash converts a 64-char hex txid to a *chainhash.Hash for go-sdk.
func txidToChainHash(txid string) *chainhash.Hash {
	h, _ := chainhash.NewHashFromHex(txid)
	return h
}
