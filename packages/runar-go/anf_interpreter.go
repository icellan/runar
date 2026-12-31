package runar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/ripemd160"
)

// ---------------------------------------------------------------------------
// ANF IR types (mirrors runar-ir-schema for Go)
// ---------------------------------------------------------------------------

// ANFProgram is the top-level ANF IR for a compiled contract.
type ANFProgram struct {
	ContractName string        `json:"contractName"`
	Properties   []ANFProperty `json:"properties"`
	Methods      []ANFMethod   `json:"methods"`
}

// ANFProperty describes a contract property in ANF IR.
type ANFProperty struct {
	Name         string      `json:"name"`
	Type         string      `json:"type"`
	Readonly     bool        `json:"readonly"`
	InitialValue interface{} `json:"initialValue,omitempty"`
}

// UnmarshalJSON keeps a numeric property's initialValue exact, as
// StateField.UnmarshalJSON does: the Go compiler wrote a bare JSON number before F-0290 and
// float64 rounds anything above 2^53 (F-0447).
func (p *ANFProperty) UnmarshalJSON(data []byte) error {
	type plain ANFProperty
	var d plain
	if err := json.Unmarshal(data, &d); err != nil {
		return err
	}
	if _, isNumber := d.InitialValue.(float64); isNumber && numericArgTypes[d.Type] {
		var raw struct {
			InitialValue json.Number `json:"initialValue"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		d.InitialValue = raw.InitialValue
	}
	*p = ANFProperty(d)
	return nil
}

// ANFMethod describes a contract method in ANF IR.
type ANFMethod struct {
	Name     string       `json:"name"`
	Params   []ANFParam   `json:"params"`
	Body     []ANFBinding `json:"body"`
	IsPublic bool         `json:"isPublic"`
}

// ANFParam describes a method parameter in ANF IR.
type ANFParam struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// ANFBinding represents a single let-binding in the ANF IR.
// The Value field is a raw JSON object whose "kind" field discriminates
// the variant (load_param, load_const, bin_op, call, update_prop, etc.).
type ANFBinding struct {
	Name  string                 `json:"name"`
	Value map[string]interface{} `json:"value"`
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// AssertionFailureError is returned by ExecuteStrict when an `assert(...)`
// predicate evaluates to a falsy value during strict-mode interpretation.
// It carries the contract method name plus the ANF binding name (e.g.
// `t17`, `t8`) so a developer can pinpoint the exact failing guard.
type AssertionFailureError struct {
	MethodName  string
	BindingName string
	// Reason is set when ExecuteOnChainAuthoritative refuses because a check of
	// the compiled script cannot be reproduced off chain, or the reproduction
	// disagrees with the preimage (F-0227).
	Reason string
}

// Error renders the failure with the same shape the TS / Java / Zig SDKs
// produce so cross-tier diffing on the wire is byte-stable.
func (e *AssertionFailureError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("on-chain check refused in %s at binding '%s': %s", e.MethodName, e.BindingName, e.Reason)
	}
	return fmt.Sprintf(
		"assert failed in %s: binding '%s' evaluated to false",
		e.MethodName, e.BindingName,
	)
}

// strictCtx is the per-evaluation strict-mode handle. nil = lenient mode.
//
// When realCrypto != nil, crypto built-ins (`checkSig`, `checkMultiSig`,
// `checkPreimage`) verify against `realCrypto.Sighash` instead of mock-returning
// `true`. realCrypto != nil implies strict assert enforcement (the on-chain
// authoritative mode used by ExecuteOnChainAuthoritative).
type strictCtx struct {
	methodName string
	realCrypto *RealCryptoCtx
	// F-164 (round 2): identity set (via reflect.Value.Pointer() of the
	// binding's Value map — Go maps aren't comparable, so this is the
	// identity-equivalent of TS's `Set<ANFValue>` object-reference check)
	// of the auto-injected prologue's two asserts (checkPreimage + sighash-
	// type). See anfDetectAutoInjectedPrologueAsserts. Populated by
	// runMethod only in plain strict mode (realCrypto == nil); left nil for
	// ExecuteOnChainAuthoritative, which keeps enforcing both for real.
	mockedPrologueAsserts map[uintptr]bool
	// preimage is the argument whose hash256 is the sighash, once
	// anfBindPreimage has checked its scriptCode. nil until then.
	preimage []byte
	// preimageChecked: a checkPreimage of that argument has passed in this run.
	preimageChecked bool
	// signed: a non-empty signature has been checked in this run.
	signed bool
}

// anfDetectAutoInjectedPrologueAsserts is the Go port of the TS reference's
// detectAutoInjectedPrologueAsserts (packages/runar-sdk/src/anf-interpreter.ts) —
// see that function's doc comment for the full rationale. Structural
// (shape/position-based, NOT binding-name-based) detection of the fixed
// 8-binding sequence `compilers/go/frontend/anf_lower.go`'s stateful-prologue
// emitter injects at the START of every public StatefulSmartContract method:
//
//	[0] load_param txPreimage
//	[1] check_preimage(preimage: [0])
//	[2] assert([1])                              <- mocked in strict mode
//	[3] load_param txPreimage
//	[4] call extractSigHashType([3])
//	[5] load_const <declared sighash mode>
//	[6] bin_op === ([4], [5])
//	[7] assert([6])                              <- mocked in strict mode
//
// This sequence can only appear at index 0 of a method body — the compiler
// emits it before a single line of developer code, so a user-written assert
// (even one that also calls extractSigHashType) is lowered AFTER it, at a
// later index, and is never matched here.
//
// We don't mark these two ANF nodes with the existing isAutoInjectedStateCheck
// field the way the exit-time continuation-hash assert is marked
// (compilers/go/frontend/anf_lower.go): that field is part of the serialized
// ANF IR, and setting it on the prologue asserts would add a key to
// conformance/tests/*/expected-ir.json for every stateful fixture — a
// compiler-golden move this item must not cause.
func anfDetectAutoInjectedPrologueAsserts(body []ANFBinding) map[uintptr]bool {
	result := make(map[uintptr]bool)
	if len(body) < 8 {
		return result
	}
	b0, b1, b2, b3, b4, b5, b6, b7 := body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7]
	isLoadTxPreimage := func(b ANFBinding) bool {
		k, _ := b.Value["kind"].(string)
		n, _ := b.Value["name"].(string)
		return k == "load_param" && n == "txPreimage"
	}
	kindOf := func(b ANFBinding) string {
		k, _ := b.Value["kind"].(string)
		return k
	}
	strField := func(b ANFBinding, field string) string {
		v, _ := b.Value[field].(string)
		return v
	}
	if !isLoadTxPreimage(b0) {
		return result
	}
	if kindOf(b1) != "check_preimage" || strField(b1, "preimage") != b0.Name {
		return result
	}
	if kindOf(b2) != "assert" || strField(b2, "value") != b1.Name {
		return result
	}
	if !isLoadTxPreimage(b3) {
		return result
	}
	if kindOf(b4) != "call" {
		return result
	}
	funcName, _ := b4.Value["func"].(string)
	args4 := anfGetStringSlice(b4.Value["args"])
	if funcName != "extractSigHashType" || len(args4) == 0 || args4[0] != b3.Name {
		return result
	}
	if kindOf(b5) != "load_const" {
		return result
	}
	if kindOf(b6) != "bin_op" {
		return result
	}
	op, _ := b6.Value["op"].(string)
	if op != "===" || strField(b6, "left") != b4.Name || strField(b6, "right") != b5.Name {
		return result
	}
	if kindOf(b7) != "assert" || strField(b7, "value") != b6.Name {
		return result
	}
	result[reflect.ValueOf(b2.Value).Pointer()] = true
	result[reflect.ValueOf(b7.Value).Pointer()] = true
	return result
}

// IntentIntrinsicError signals a runtime failure inside one of the three
// intent-covenant intrinsic handlers (`extractPrevOutputScript`,
// `requireOutputP2PKH`, `currentBlockHeight`). The error covers two distinct
// failure shapes used by the TS reference:
//
//   - MissingWitness == true → the test caller forgot to supply the
//     witness bytes via SetPrevOutScript / SetSerialisedOutputs. The TS
//     reference throws a plain Error in that case.
//   - MissingWitness == false → the supplied witness bytes did not match
//     the expected hash / per-output bytes. The TS reference throws an
//     AssertionError; we surface the same shape.
//
// Both shapes propagate via panic+recover (mirroring AssertionFailureError)
// so they unwind out of nested if/loop/method-call evaluation in a single
// hop. runMethod recovers and returns the value as a typed Go error.
type IntentIntrinsicError struct {
	Intrinsic      string
	MethodName     string
	MissingWitness bool
	Message        string
}

func (e *IntentIntrinsicError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("%s: intrinsic failure in %s", e.Intrinsic, e.MethodName)
}

// ScriptOpcodeError signals a Bitcoin Script opcode-level abort raised by the
// bitwise/shift operators (`& | ^ << >>`). OP_AND/OP_OR/OP_XOR operate on the
// operands' minimal script-number BYTES and require equal-length operands;
// OP_LSHIFT/OP_RSHIFT reject negative shift counts. Both failures abort
// script execution on-chain (see vm/utils.ts scriptNumberBitwise /
// scriptNumberShift in the TS reference), so the interpreter must abort too
// rather than silently computing a native-bigint result. Propagates via
// panic+recover like AssertionFailureError / IntentIntrinsicError.
type ScriptOpcodeError struct {
	Opcode  string
	Message string
}

func (e *ScriptOpcodeError) Error() string {
	return fmt.Sprintf("%s: %s", e.Opcode, e.Message)
}

// InterpreterFixture carries the witness bytes and mock-preimage values that
// the AST interpreter consumes when evaluating the three intent-covenant
// intrinsics (`extractPrevOutputScript`, `requireOutputP2PKH`,
// `currentBlockHeight`). It mirrors the per-test handle the TS reference
// holds on the TestContract:
//
//   - witnessBytes      → `_prevOutScript_<i>` ‖ `_serialisedOutputs`
//   - mockPreimage      → numeric SIGHASH preimage fields (locktime, amount,
//     version, sequence). Only `locktime` is consumed by
//     the three Go-tier handlers, but we mirror the TS
//     shape so the wider preimage builtins can read it
//     consistently in future ports.
//   - mockPreimageBytes → byte-valued SIGHASH preimage fields (`outputHash`,
//     `hashPrevouts`, `hashSequence`, `outpoint`).
//
// The fixture is supplied to ExecuteWithFixture / ExecuteStrictWithFixture;
// the legacy ExecuteStrict / ComputeNewState entry points pass nil so
// existing callers see no behavioural change.
type InterpreterFixture struct {
	witnessBytes      map[string][]byte
	mockPreimage      map[string]*big.Int
	mockPreimageBytes map[string][]byte
}

// NewInterpreterFixture returns an empty fixture with default mock-preimage
// values matching the TS reference (locktime=0).
func NewInterpreterFixture() *InterpreterFixture {
	return &InterpreterFixture{
		witnessBytes: make(map[string][]byte),
		mockPreimage: map[string]*big.Int{
			"locktime": big.NewInt(0),
		},
		mockPreimageBytes: make(map[string][]byte),
	}
}

// SetPrevOutScript records the previous-output locking-script bytes for the
// witness param `_prevOutScript_<inputIndex>`. Equivalent to the TS
// `TestContract.setPrevOutScript(idx, bytes)` channel.
func (f *InterpreterFixture) SetPrevOutScript(inputIndex int64, bytes []byte) {
	if f.witnessBytes == nil {
		f.witnessBytes = make(map[string][]byte)
	}
	key := fmt.Sprintf("_prevOutScript_%d", inputIndex)
	cp := make([]byte, len(bytes))
	copy(cp, bytes)
	f.witnessBytes[key] = cp
}

// SetSerialisedOutputs records the concatenated serialised outputs bytes for
// the witness param `_serialisedOutputs`. Equivalent to the TS
// `TestContract.setSerialisedOutputs(bytes)` channel.
func (f *InterpreterFixture) SetSerialisedOutputs(bytes []byte) {
	if f.witnessBytes == nil {
		f.witnessBytes = make(map[string][]byte)
	}
	cp := make([]byte, len(bytes))
	copy(cp, bytes)
	f.witnessBytes["_serialisedOutputs"] = cp
}

// SetMockPreimageLocktime sets the locktime field of the mock SIGHASH preimage,
// which is what `currentBlockHeight` (sugar for `extractLocktime(this.txPreimage)`)
// returns.
func (f *InterpreterFixture) SetMockPreimageLocktime(locktime *big.Int) {
	if f.mockPreimage == nil {
		f.mockPreimage = make(map[string]*big.Int)
	}
	if locktime == nil {
		f.mockPreimage["locktime"] = big.NewInt(0)
	} else {
		f.mockPreimage["locktime"] = new(big.Int).Set(locktime)
	}
}

// SetMockPreimageOutputHash sets the `outputHash` field of the mock SIGHASH
// preimage, which `requireOutputP2PKH` compares hash256(serialisedOutputs)
// against (the outer-hash assertion).
func (f *InterpreterFixture) SetMockPreimageOutputHash(bytes []byte) {
	if f.mockPreimageBytes == nil {
		f.mockPreimageBytes = make(map[string][]byte)
	}
	cp := make([]byte, len(bytes))
	copy(cp, bytes)
	f.mockPreimageBytes["outputHash"] = cp
}

// RealCryptoCtx carries the cryptographic context required by
// ExecuteOnChainAuthoritative. Sighash is the 32-byte BIP-143 sighash digest
// the on-chain VM would verify signatures against (and that the caller would
// have signed with LocalSigner.Sign before broadcasting).
//
//   - checkSig(sig, pk) parses pk as SEC1 secp256k1 (compressed/uncompressed),
//     parses sig as DER (with optional trailing sighash byte stripped — Bitcoin
//     convention), and ECDSA-verifies against Sighash. On mismatch, returns
//     false; the enclosing assert(...) trips and yields *AssertionFailureError.
//   - checkMultiSig(sigs, pks) runs OP_CHECKMULTISIG as Spend does: last
//     signature against last key first, the same encoding gates on every
//     examined pair, NULLFAIL on a failing check with a non-empty signature
//     (N-259, see anfVerifyMultiSig).
//   - checkPreimage(preimage) computes hash256(preimage) (SHA-256 of SHA-256)
//     and byte-compares to Sighash. Returns true on match. Mirrors the on-chain
//     OP_PUSH_TX semantic.
//
// Artifact is the artifact the ANF belongs to. It is needed when the method
// calls checkPreimage, as every stateful method does: with the constructor args
// it gives the script the preimage must carry. A nil Artifact refuses such a
// call.
type RealCryptoCtx struct {
	Sighash  [32]byte
	Artifact *RunarArtifact
}

// NewRealCryptoCtxFromHex builds a RealCryptoCtx from a hex-encoded sighash
// string (with or without 0x prefix). Returns an error if the hex is malformed
// or does not decode to exactly 32 bytes.
func NewRealCryptoCtxFromHex(sighashHex string) (*RealCryptoCtx, error) {
	s := strings.TrimPrefix(sighashHex, "0x")
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("RealCryptoCtx: invalid sighash hex: %w", err)
	}
	return NewRealCryptoCtxFromBytes(b)
}

// NewRealCryptoCtxFromBytes builds a RealCryptoCtx from a 32-byte slice.
// Returns an error if the slice is not exactly 32 bytes.
func NewRealCryptoCtxFromBytes(sighash []byte) (*RealCryptoCtx, error) {
	if len(sighash) != 32 {
		return nil, fmt.Errorf("RealCryptoCtx: sighash must be exactly 32 bytes, got %d", len(sighash))
	}
	ctx := &RealCryptoCtx{}
	copy(ctx.Sighash[:], sighash)
	return ctx, nil
}

// ComputeNewState interprets the ANF IR to compute the state transition for
// a contract method call. It returns the updated state (merged with current).
// constructorArgs provides deploy-time values for readonly properties that are
// not in currentState (which only contains mutable fields).
func ComputeNewState(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
) (map[string]interface{}, error) {
	state, _, _, _, err := ComputeNewStateAndDataOutputs(anf, methodName, currentState, args, constructorArgs)
	return state, err
}

// ExecuteStrict is the strict-mode counterpart of
// ComputeNewStateAndDataOutputs: it walks the same ANF body but returns
// (nil, nil, nil, *AssertionFailureError) on the first `assert(predicate)`
// whose predicate is falsy. Crypto built-ins (`checkSig`, `checkMultiSig`,
// `checkPreimage`) still mock-return `true`; only explicit `assert(...)`
// predicates are enforced.
//
// The third return value is the slice of raw outputs resolved from
// `this.addRawOutput(satoshis, scriptBytes)` calls in declaration order.
// The simulator does not introspect the script bytes; it surfaces them so
// the caller can splice them into the broadcast transaction.
func ExecuteStrict(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
) (map[string]interface{}, []ContractOutput, []ContractOutput, error) {
	return runMethod(anf, methodName, currentState, args, constructorArgs, &strictCtx{methodName: methodName}, nil, nil)
}

// ExecuteWithFixture is the lenient-mode (asserts skipped) counterpart of
// ExecuteStrict that also threads an InterpreterFixture through to the three
// intent-covenant intrinsics (`extractPrevOutputScript`, `requireOutputP2PKH`,
// `currentBlockHeight`). The fixture is consulted only by those handlers; all
// other call kinds are unaffected.
//
// Intent-intrinsic failures (hash mismatch, missing witness) panic with
// *IntentIntrinsicError and are surfaced as the returned error — even in
// lenient mode, mirroring the TS AST interpreter which throws regardless of
// whether asserts elsewhere are enforced.
func ExecuteWithFixture(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
	fixture *InterpreterFixture,
) (map[string]interface{}, []ContractOutput, []ContractOutput, error) {
	return runMethod(anf, methodName, currentState, args, constructorArgs, nil, fixture, nil)
}

// ExecuteStrictWithFixture is ExecuteStrict with an additional
// InterpreterFixture: asserts are enforced (returning *AssertionFailureError
// on the first falsy predicate) AND the three intent-covenant intrinsics
// consult the fixture for witness bytes and mock-preimage values.
func ExecuteStrictWithFixture(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
	fixture *InterpreterFixture,
) (map[string]interface{}, []ContractOutput, []ContractOutput, error) {
	return runMethod(anf, methodName, currentState, args, constructorArgs, &strictCtx{methodName: methodName}, fixture, nil)
}

// ExecuteOnChainAuthoritative is like ExecuteStrict but also performs real
// cryptographic verification of `checkSig`, `checkMultiSig`, and `checkPreimage`
// against the supplied sighash carried in ctx. Returns
// (nil, nil, nil, *AssertionFailureError) when any assert(...) — including the
// implicit one wrapping a failed crypto built-in — fires.
//
// F-0227: pass the BIP-143 preimage as args["txPreimage"], as hex or []byte.
// Every extract* builtin reads it. The state in its scriptCode must be
// currentState, and the code in it must be that of ctx.Artifact with
// constructorArgs, from after the OP_CODESEPARATOR the method checks the
// preimage at; anything else is refused with a Reason. So is a method that
// creates a continuation: its output scripts cannot be rebuilt here, so the
// preimage's hashOutputs cannot be checked.
//
// The ctx parameter is mandatory: the signature shape requires the caller to
// provide the sighash up front, so it is impossible to invoke this mode
// accidentally without the cryptographic inputs.
//
// See RealCryptoCtx for the verification semantics. The returned envelope shape
// matches ExecuteStrict (state + dataOutputs + rawOutputs).
func ExecuteOnChainAuthoritative(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
	ctx *RealCryptoCtx,
) (map[string]interface{}, []ContractOutput, []ContractOutput, error) {
	if ctx == nil {
		return nil, nil, nil, fmt.Errorf("ExecuteOnChainAuthoritative: ctx must not be nil")
	}
	return runMethod(anf, methodName, currentState, args, constructorArgs, &strictCtx{
		methodName: methodName,
		realCrypto: ctx,
	}, nil, nil)
}

// OrderedOutput is a single state-class output in the exact SOURCE order the
// method body emits it (finding G1). A method may interleave
// `this.addOutput(...)` state continuations with `this.addRawOutput(...)`
// caller-supplied outputs on one list, and the compiler folds them into the
// covenant continuation hashOutputs in this same order (see
// `compilers/go/frontend/anf_lower.go` — `add_output` and `add_raw_output`
// share one addOutputRefs list). A transaction builder MUST emit them in this
// order or the on-chain state-check OP_VERIFY rejects.
//
//   - Kind is "state" for a state continuation or "raw" for a caller-supplied
//     script output.
//   - Script is populated for "raw" entries only; "state" entries take the
//     freshly computed continuation locking script from the caller.
//
// Data outputs (`add_data_output`) are NOT included here — they always follow
// every state-class output in their own dataOutputs list.
type OrderedOutput struct {
	Kind     string
	Satoshis int64
	Script   string
}

// ComputeNewStateAndDataOutputs is like ComputeNewState but also returns
// data outputs resolved from this.addDataOutput(...) calls and raw outputs
// resolved from this.addRawOutput(...) calls in the method body, in
// declaration order. The returned ContractOutput entries have Script as the
// hex-encoded ByteString and Satoshis as declared.
//
// Data outputs are what the compiler's auto-injected continuation-hash
// check expects to see in the spending tx between the state outputs and
// the change output. The SDK uses the returned slice to populate
// BuildCallOptions.DataOutputs so BuildCallTransaction emits them at the
// correct position.
//
// Raw outputs are caller-supplied locking-script outputs declared via
// `this.addRawOutput(satoshis, scriptBytes)`. The simulator forwards the
// script bytes (hex-encoded) without introspecting them so an off-chain
// transaction builder can splice them in at the correct index.
//
// The fourth return value is the ORDERED state-class output list (state
// continuation + raw markers) in source order (finding G1). It captures how the
// two output kinds interleave so the SDK call path can emit them at the correct
// index; the flat rawOutputs slice above loses that interleaving.
func ComputeNewStateAndDataOutputs(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
) (map[string]interface{}, []ContractOutput, []ContractOutput, []OrderedOutput, error) {
	var ordered []OrderedOutput
	state, dataOutputs, rawOutputs, err := runMethod(anf, methodName, currentState, args, constructorArgs, nil, nil, &ordered)
	return state, dataOutputs, rawOutputs, ordered, err
}

// MockPreimageAmount stands in for the `txPreimage` arg when the caller knows
// the satoshis of the UTXO being spent (F-024 / R14): `extractAmount` then
// returns Amount. Pass it as args["txPreimage"], together with
// args["_newAmount"] (the continuation's satoshis, which `continuationAmount()`
// reads), so a default single-output continuation's post-state is derived with
// the same values the script uses.
//
// R67: ScriptCode is the contract's own REAL codePart, CompactSize-prefixed
// exactly as the BIP-143 preimage carries it (see sdk_contract.go's
// PrepareCall, which builds it from getCodePartHex() trimmed at the
// OP_CODESEPARATOR offset). When set, extractAmount/extractScriptCode return
// the real value instead of the historical dummy.
type MockPreimageAmount struct {
	Amount     *big.Int
	ScriptCode string
	// D2: nLockTime, input 0's nSequence and outpoint (txid LE || vout LE) of
	// the call transaction, for extractLocktime / extractSequence /
	// extractOutpoint.
	Locktime *big.Int
	Sequence *big.Int
	Outpoint string
	// Version is the call transaction's nVersion, for extractVersion (F-0901).
	Version *big.Int
}

// renamedParamSource (N-360) returns the source name of a param bound under
// its `<name>@local` slot.
func renamedParamSource(name string) (string, bool) {
	if strings.HasSuffix(name, "@local") {
		return strings.TrimSuffix(name, "@local"), true
	}
	return "", false
}

// continuationArg reports whether an implicit param is one the caller may bind
// (F-024 / R14): `_newAmount` when supplied, and `txPreimage` when supplied as
// a MockPreimageAmount, or in on-chain mode as the real preimage (F-0227). The
// others stay skipped.
func continuationArg(name string, args map[string]interface{}, onChain bool) bool {
	v, ok := args[name]
	if !ok {
		return false
	}
	switch name {
	case "_newAmount":
		return true
	case "txPreimage":
		switch v.(type) {
		case MockPreimageAmount:
			return true
		case string, []byte:
			return onChain
		}
	}
	return false
}

// runMethod is the shared entry-point for both lenient and strict modes.
// strict == nil -> lenient (asserts skipped).
// strict != nil -> strict (asserts enforced; first falsy predicate returns
// *AssertionFailureError).
// fixture may be nil; when set, the three intent-covenant intrinsics
// (`extractPrevOutputScript`, `requireOutputP2PKH`, `currentBlockHeight`)
// read witness bytes / mock-preimage values from it.
// orderedOutputs, when non-nil, is populated with the state-class outputs
// (state continuation + raw) in source order (finding G1). Callers that don't
// need the interleaving pass nil.
func runMethod(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
	strict *strictCtx,
	fixture *InterpreterFixture,
	orderedOutputs *[]OrderedOutput,
) (resultState map[string]interface{}, resultDataOutputs []ContractOutput, resultRawOutputs []ContractOutput, retErr error) {
	// Find the method
	var method *ANFMethod
	for i := range anf.Methods {
		if anf.Methods[i].Name == methodName && anf.Methods[i].IsPublic {
			method = &anf.Methods[i]
			break
		}
	}
	if method == nil {
		return nil, nil, nil, fmt.Errorf("computeNewState: method '%s' not found in ANF IR", methodName)
	}

	// Initialize environment with property values: mutable fields from
	// currentState, non-initialized fields from constructorArgs (by constructor
	// param index, which excludes initialized properties).
	env := make(map[string]interface{})
	// Build constructor param name→index map (non-initialized properties only)
	ctorIdx := make(map[string]int)
	ci := 0
	for _, p := range anf.Properties {
		if p.InitialValue == nil {
			ctorIdx[p.Name] = ci
			ci++
		}
	}
	for _, prop := range anf.Properties {
		// A readonly property is part of the script, so on chain the state cannot
		// set it: its initial value or constructor arg wins.
		fixed := strict != nil && strict.realCrypto != nil && prop.Readonly &&
			(prop.InitialValue != nil || ctorIdx[prop.Name] < len(constructorArgs))
		if v, ok := currentState[prop.Name]; ok && !fixed {
			env[prop.Name] = v
		} else if prop.InitialValue != nil {
			env[prop.Name] = reviveJSONValue(prop.InitialValue, prop.Type)
		} else if idx, ok := ctorIdx[prop.Name]; ok && idx < len(constructorArgs) {
			env[prop.Name] = constructorArgs[idx]
		}
	}

	// Load method params, skip implicit ones
	implicit := map[string]bool{
		"_changePKH":    true,
		"_changeAmount": true,
		"_newAmount":    true,
		"txPreimage":    true,
	}
	for _, param := range method.Params {
		if implicit[param.Name] && !continuationArg(param.Name, args, strict != nil && strict.realCrypto != nil) {
			continue
		}
		if v, ok := args[param.Name]; ok {
			env[anfParamSlot(anf, param.Name)] = v
		} else if source, renamed := renamedParamSource(param.Name); renamed {
			// N-360: a property-named public param the method reassigns is
			// bound in the ANF under its `<name>@local` slot; the caller's args
			// (and the ABI) use the source name.
			if v, ok := args[source]; ok {
				env[param.Name] = v
			}
		}
	}

	// Track state mutations, data outputs, and raw outputs.
	// rawOutputs holds entries from `add_raw_output` ANF kinds; the simulator
	// does not introspect the script bytes (caller-supplied locking script).
	stateDelta := make(map[string]interface{})
	var dataOutputs []ContractOutput
	var rawOutputs []ContractOutput

	// Strict mode signals an assert failure by panicking with a sentinel
	// so the panic unwinds out of nested if / loop / private-method calls
	// without threading an error return through every recursion. Recover
	// here and surface as a typed *AssertionFailureError.
	//
	// Intent-intrinsic failures (hash mismatch, missing witness) panic with
	// *IntentIntrinsicError. They unwind the same way and are surfaced even
	// in lenient mode — the TS reference also throws AssertionError /
	// missing-witness Error regardless of strict/lenient.
	//
	// Bitwise/shift opcode aborts (length-mismatched OP_AND/OP_OR/OP_XOR,
	// negative OP_LSHIFT/OP_RSHIFT counts) panic with *ScriptOpcodeError and
	// unwind the same way, unconditionally — the TS reference's
	// scriptNumberBitwise/scriptNumberShift throw regardless of strict/lenient.
	defer func() {
		if r := recover(); r != nil {
			if af, ok := r.(*AssertionFailureError); ok {
				resultState = nil
				resultDataOutputs = nil
				resultRawOutputs = nil
				if orderedOutputs != nil {
					*orderedOutputs = nil
				}
				retErr = af
				return
			}
			if ie, ok := r.(*IntentIntrinsicError); ok {
				resultState = nil
				resultDataOutputs = nil
				resultRawOutputs = nil
				if orderedOutputs != nil {
					*orderedOutputs = nil
				}
				retErr = ie
				return
			}
			if se, ok := r.(*ScriptOpcodeError); ok {
				resultState = nil
				resultDataOutputs = nil
				resultRawOutputs = nil
				if orderedOutputs != nil {
					*orderedOutputs = nil
				}
				retErr = se
				return
			}
			// Re-panic on anything that isn't a known interpreter sentinel —
			// those are real bugs and should not be silently coerced.
			panic(r)
		}
	}()

	// Walk bindings. `scriptBytes` is the per-binding side map of raw stack
	// bytes for byte-array-op results (& | ^ << >> ~), keyed by binding name;
	// it lets a chained op read the real (possibly non-minimal) length of a
	// prior op's result instead of re-minimizing its numeric value. `env`
	// stays pure (decoded *big.Int values) so state serialization is
	// unaffected. See anfEvalValue's bin_op/unary_op cases.
	scriptBytes := make(map[string][]byte)
	// F-164 (round 2): compute the mocked-prologue-assert identity set once
	// per method, for plain strict mode only (on-chain mode keeps enforcing
	// both prologue asserts for real, unchanged). Each strictCtx passed in
	// is freshly constructed per call site (ExecuteStrict et al.) so
	// mutating it here is safe — it's never shared across calls.
	if strict != nil && strict.realCrypto == nil {
		strict.mockedPrologueAsserts = anfDetectAutoInjectedPrologueAsserts(method.Body)
	} else if strict != nil {
		anfBindPreimage(strict, method, anf, env, constructorArgs, scriptBytes)
	}
	anfEvalBindings(anf, method.Body, env, stateDelta, &dataOutputs, &rawOutputs, orderedOutputs, strict, fixture, scriptBytes)

	// Merge delta into current state
	result := make(map[string]interface{})
	for k, v := range currentState {
		result[k] = v
	}
	for k, v := range stateDelta {
		result[k] = v
	}
	return result, dataOutputs, rawOutputs, nil
}

// ---------------------------------------------------------------------------
// Binding evaluation
// ---------------------------------------------------------------------------

func anfEvalBindings(
	anf *ANFProgram,
	bindings []ANFBinding,
	env map[string]interface{},
	stateDelta map[string]interface{},
	dataOutputs *[]ContractOutput,
	rawOutputs *[]ContractOutput,
	// orderedOutputs, when non-nil, accumulates state-class outputs (state
	// continuation + raw) in source order (finding G1).
	orderedOutputs *[]OrderedOutput,
	strict *strictCtx,
	fixture *InterpreterFixture,
	// scriptBytes carries raw stack bytes for byte-array-op results (& | ^
	// << >> ~) keyed by binding name, so a chained op reads a prior op's real
	// (possibly non-minimal) length instead of re-minimizing its value.
	scriptBytes map[string][]byte,
) {
	for _, binding := range bindings {
		val := anfEvalValue(anf, binding.Value, env, stateDelta, dataOutputs, rawOutputs, orderedOutputs, strict, fixture, binding.Name, scriptBytes)
		env[binding.Name] = val
		// A ByteString that an operation makes is not the argument whose name it takes.
		if _, ok := val.(string); ok {
			switch binding.Value["kind"] {
			case "call", "bin_op", "unary_op":
				delete(scriptBytes, binding.Name)
			}
		}
	}
}

// anfParamSlot is the env / scriptBytes key of parameter name. A property and a
// parameter of one name are two values on chain, so the parameter gets a key of
// its own: load_param and load_prop must not read each other's value.
func anfParamSlot(anf *ANFProgram, name string) string {
	if anf != nil {
		for i := range anf.Properties {
			if anf.Properties[i].Name == name {
				return name + "@param"
			}
		}
	}
	return name
}

func anfEvalValue(
	anf *ANFProgram,
	value map[string]interface{},
	env map[string]interface{},
	stateDelta map[string]interface{},
	dataOutputs *[]ContractOutput,
	rawOutputs *[]ContractOutput,
	// orderedOutputs, when non-nil, accumulates state-class outputs (state
	// continuation + raw) in source order (finding G1).
	orderedOutputs *[]OrderedOutput,
	strict *strictCtx,
	fixture *InterpreterFixture,
	bindingName string,
	scriptBytes map[string][]byte,
) interface{} {
	kind, _ := value["kind"].(string)

	switch kind {
	case "load_param":
		name, _ := value["name"].(string)
		// F-0202: a private helper's parameter slot holds the caller's stack
		// item, so its raw bytes (seeded under the param name by the
		// "method_call" arm) follow the load. A public method's params have no
		// entry: this clears.
		slot := anfParamSlot(anf, name)
		anfAliasScriptBytes(scriptBytes, slot, bindingName)
		return env[slot]

	case "load_prop":
		name, _ := value["name"].(string)
		// F-0488: the property slot keeps the exact bytes update_prop left there.
		anfAliasScriptBytes(scriptBytes, name, bindingName)
		return env[name]

	case "load_const":
		v := value["value"]
		// Handle @ref: aliases
		if s, ok := v.(string); ok && strings.HasPrefix(s, "@ref:") {
			anfAliasScriptBytes(scriptBytes, s[5:], bindingName)
			return env[s[5:]]
		}
		return v

	case "bin_op":
		op, _ := value["op"].(string)
		leftName, _ := value["left"].(string)
		rightName, _ := value["right"].(string)
		resultType, _ := value["result_type"].(string)
		// Numeric byte-array ops (& | ^ << >>) thread the operands' real stack
		// bytes so chained expressions match the deployed script: a shift/
		// bitwise result can be non-minimal (e.g. `2 << 8` leaves a 1-byte
		// 0x00), and the next length-sensitive op must see that. An operand's
		// bytes are the side-map entry if present, else the minimal encoding
		// of its numeric value. ByteString ops (result_type 'bytes' / hex
		// operands) fall through to anfEvalBinOp's minimal-operand path.
		if anfIsNumericByteOp(op, resultType, env[leftName], env[rightName]) {
			ab, ok := scriptBytes[leftName]
			if !ok {
				ab = anfScriptNumEncode(anfToBigInt(env[leftName]))
			}
			var rb []byte
			if op == "<<" || op == ">>" {
				// Shift count is read as a NUMBER on-chain — it therefore
				// decodes with fRequireMinimal and aborts on a non-minimal
				// operand. Only `ab`'s length is significant otherwise, so
				// the count operand's bytes are never consulted for width.
				anfAssertMinimalNumericOperand(scriptOpcodeName(op), rightName, env, scriptBytes)
				rb = anfScriptNumShiftBytes(op, ab, anfToBigInt(env[rightName]))
			} else {
				bb, okr := scriptBytes[rightName]
				if !okr {
					bb = anfScriptNumEncode(anfToBigInt(env[rightName]))
				}
				rb = anfScriptNumBitwiseBytes(op, ab, bb)
			}
			scriptBytes[bindingName] = rb
			return anfBin2numBigInt(hex.EncodeToString(rb))
		}
		// Every NUMERIC consumer decodes its operands with fRequireMinimal on
		// chain and aborts on a non-minimal encoding. A shift result is
		// length-preserving and can be non-minimal (`1 >> 1` leaves [0x00]),
		// so the threaded bytes — not the re-minimised value — decide whether
		// the deployed script spends here.
		if opcode := anfNumericConsumerOpcode(op); opcode != "" {
			anfAssertMinimalNumericOperand(opcode, leftName, env, scriptBytes)
			anfAssertMinimalNumericOperand(opcode, rightName, env, scriptBytes)
		}
		return anfEvalBinOp(op, env[leftName], env[rightName], resultType)

	case "unary_op":
		op, _ := value["op"].(string)
		operandName, _ := value["operand"].(string)
		resultType, _ := value["result_type"].(string)
		// OP_INVERT threads the operand's real stack bytes too (length-
		// preserving), so `~(2 << 8)` inverts the 1-byte 0x00 to 0xff (=-127
		// decoded), not the minimal encoding of 0.
		if op == "~" && resultType != "bytes" && !isHexString(env[operandName]) {
			ab, ok := scriptBytes[operandName]
			if !ok {
				ab = anfScriptNumEncode(anfToBigInt(env[operandName]))
			}
			rb := anfScriptNumInvertBytes(ab)
			scriptBytes[bindingName] = rb
			return anfBin2numBigInt(hex.EncodeToString(rb))
		}
		// Every other unary op reads its operand as a script NUMBER
		// (`-` -> OP_NEGATE) or coerces it to a boolean (`!` -> OP_NOT), both
		// fRequireMinimal decodes. `~` never reaches here on the numeric path
		// — it is a byte op and must keep accepting non-minimal bytes.
		anfAssertMinimalNumericOperand(anfUnaryOperandContext(op), operandName, env, scriptBytes)
		return anfEvalUnaryOp(op, env[operandName], resultType)

	case "call":
		funcName, _ := value["func"].(string)
		argNames := anfGetStringSlice(value["args"])
		argVals := make([]interface{}, len(argNames))
		for i, name := range argNames {
			argVals[i] = env[name]
		}
		// X-0044: verifyRabinSig reads each operand's STACK BYTES (the script
		// appends 0x00 and applies OP_BIN2NUM, F-144), so it takes the
		// threaded bytes and skips the minimal-operand gate below: OP_CAT
		// does not require a minimal encoding.
		if funcName == "verifyRabinSig" {
			return anfVerifyRabinSig(argNames, env, scriptBytes)
		}
		// F-0712: verifyWOTS as the compiled script computes it. Its operands
		// are ByteStrings, so the minimal-operand gate below does not apply.
		if funcName == "verifyWOTS" {
			return anfVerifyWOTS(argVals)
		}
		// The single funnel every numeric builtin (`abs`, `min`, `max`,
		// `within`, `safediv`, `clamp`, `sign`, `bool`, ...) reads its
		// operands through. A bigint argument is exactly what those builtins
		// decode with fRequireMinimal on chain. The only ByteString with an
		// entry here is the bound preimage, which the gate skips, so gating
		// every argument costs nothing and cannot miss a builtin.
		// `pack` is exempt (#320): it opens with OP_BIN2NUM, which normalises.
		if funcName != "pack" {
			for _, name := range argNames {
				anfAssertMinimalNumericOperand("numeric operand", name, env, scriptBytes)
			}
		}
		// Strict mode: a `call(assert, x)` lowering path enforces the
		// predicate the same way the dedicated `assert` ANF node does.
		if strict != nil && funcName == "assert" {
			var pred interface{}
			if len(argVals) > 0 {
				pred = argVals[0]
			}
			if !anfIsTruthy(pred) {
				panic(&AssertionFailureError{MethodName: strict.methodName, BindingName: bindingName})
			}
			return nil
		}
		var rc *RealCryptoCtx
		if strict != nil {
			rc = strict.realCrypto
		}
		if rc != nil && funcName == "checkPreimage" {
			var pre interface{}
			bound := false
			if len(argVals) > 0 {
				pre = argVals[0]
				_, bound = scriptBytes[argNames[0]]
			}
			return anfCheckBoundPreimage(pre, bound, strict, bindingName, nil)
		}
		if rc != nil && len(argVals) > 0 && (funcName == "checkSig" || funcName == "checkMultiSig") {
			anfCheckSignatureDigest(argVals[0], strict, bindingName)
		}
		methodNameForErr := ""
		if strict != nil {
			methodNameForErr = strict.methodName
		}
		return anfEvalCall(funcName, argVals, rc, fixture, methodNameForErr)

	case "method_call":
		methodName, _ := value["method"].(string)
		argNames := anfGetStringSlice(value["args"])
		argVals := make([]interface{}, len(argNames))
		for i, name := range argNames {
			argVals[i] = env[name]
		}
		// Look up private method in ANF program
		if anf != nil {
			for i := range anf.Methods {
				if anf.Methods[i].Name == methodName && !anf.Methods[i].IsPublic {
					m := &anf.Methods[i]
					// Create new env with params mapped to args
					callEnv := make(map[string]interface{})
					// Copy property values from caller env
					for _, prop := range anf.Properties {
						if v, ok := env[prop.Name]; ok {
							callEnv[prop.Name] = v
						}
					}
					// A helper reads `this.txPreimage` as `load_prop txPreimage`,
					// but it is not a property, so carry the caller's binding (the
					// F-024 MockPreimageAmount) or extractAmount / extractScriptCode
					// in the helper answer the placeholder (ports #172).
					if v, ok := env["txPreimage"]; ok {
						callEnv["txPreimage"] = v
					}
					// Map params to arg values. F-0202: the helper has its own
					// binding-name scope, so it gets its own side map, never the
					// caller's; the raw stack bytes of each argument cross the
					// boundary under the parameter's name.
					// F-0488: so do the bytes of each property, in both directions.
					callScriptBytes := make(map[string][]byte)
					anfCopyPropertyScriptBytes(anf, scriptBytes, callScriptBytes)
					for j, param := range m.Params {
						if j < len(argVals) {
							slot := anfParamSlot(anf, param.Name)
							callEnv[slot] = argVals[j]
							if b, ok := scriptBytes[argNames[j]]; ok {
								callScriptBytes[slot] = b
							} else {
								delete(callScriptBytes, slot)
							}
						}
					}
					// Evaluate method body.
					anfEvalBindings(anf, m.Body, callEnv, stateDelta, dataOutputs, rawOutputs, orderedOutputs, strict, fixture, callScriptBytes)
					// The call's value IS the helper's last binding: carry its raw
					// bytes out, or clear a stale entry under this binding's name.
					delete(scriptBytes, bindingName)
					if len(m.Body) > 0 {
						if b, ok := callScriptBytes[m.Body[len(m.Body)-1].Name]; ok {
							scriptBytes[bindingName] = b
						}
					}
					// Copy updated property values back to caller env
					anfCopyPropertyScriptBytes(anf, callScriptBytes, scriptBytes)
					for _, prop := range anf.Properties {
						if v, ok := callEnv[prop.Name]; ok {
							env[prop.Name] = v
						}
					}
					// Return last binding's value
					if len(m.Body) > 0 {
						return callEnv[m.Body[len(m.Body)-1].Name]
					}
					return nil
				}
			}
		}
		return nil

	case "if":
		condName, _ := value["cond"].(string)
		cond := env[condName]
		var branch []ANFBinding
		if anfIsTruthy(cond) {
			branch = anfGetBindings(value["then"])
		} else {
			branch = anfGetBindings(value["else"])
		}
		// Create a child env for the branch
		childEnv := make(map[string]interface{})
		for k, v := range env {
			childEnv[k] = v
		}
		anfEvalBindings(anf, branch, childEnv, stateDelta, dataOutputs, rawOutputs, orderedOutputs, strict, fixture, scriptBytes)
		// Copy new bindings back
		for k, v := range childEnv {
			env[k] = v
		}
		// Return last binding's value
		if len(branch) > 0 {
			lastName := branch[len(branch)-1].Name
			anfAliasScriptBytes(scriptBytes, lastName, bindingName)
			return childEnv[lastName]
		}
		return nil

	case "loop":
		count := anfToInt(value["count"])
		iterVar, _ := value["iterVar"].(string)
		body := anfGetBindings(value["body"])
		// Iteration i binds `iterVar = start + i*step` (issue #121). Older ANF
		// payloads without start/step describe zero-start counting-up loops.
		start := big.NewInt(0)
		if s, ok := value["start"]; ok {
			start = anfToBigInt(s)
		}
		step := int64(1)
		if s, ok := value["step"]; ok {
			step = anfToInt(s)
		}
		var lastVal interface{}
		for i := int64(0); i < count; i++ {
			env[iterVar] = new(big.Int).Add(start, new(big.Int).Mul(big.NewInt(i), big.NewInt(step)))
			loopEnv := make(map[string]interface{})
			for k, v := range env {
				loopEnv[k] = v
			}
			anfEvalBindings(anf, body, loopEnv, stateDelta, dataOutputs, rawOutputs, orderedOutputs, strict, fixture, scriptBytes)
			for k, v := range loopEnv {
				env[k] = v
			}
			if len(body) > 0 {
				lastName := body[len(body)-1].Name
				anfAliasScriptBytes(scriptBytes, lastName, bindingName)
				lastVal = loopEnv[lastName]
			}
		}
		return lastVal

	case "assert":
		// Lenient mode: skip; the on-chain script enforces.
		// Strict mode: enforce — falsy predicate panics with
		// *AssertionFailureError, recovered in runMethod.
		//
		// Marker-based skip: the auto-injected stateful-continuation
		// assert (`hash256(continuationOutputs) === extractOutputHash(
		// preimage)`) carries `isAutoInjectedStateCheck: true` (set in
		// `compilers/go/frontend/anf_lower.go`). The on-chain VM is
		// authoritative for that check; off-chain we have no realistic
		// continuation hash. Developer-written covenant asserts with
		// the identical IR shape carry no marker and ARE enforced
		// (see BUG-002).
		if strict != nil {
			if marker, ok := value["isAutoInjectedStateCheck"].(bool); ok && marker {
				// F-0227: on-chain mode must not skip a check it cannot make.
				if strict.realCrypto != nil {
					panic(&AssertionFailureError{MethodName: strict.methodName, BindingName: bindingName,
						Reason: "the continuation outputs cannot be rebuilt off-chain, so their hash cannot be " +
							"checked against the preimage hashOutputs"})
				}
				return nil
			}
			// F-164 (round 2): the auto-injected prologue's checkPreimage
			// assert and sighash-type assert (detected structurally — see
			// anfDetectAutoInjectedPrologueAsserts) are mocked in plain
			// strict mode, matching PROTOCOL.md's documented "crypto
			// built-ins still mock-return true" contract. Never populated
			// for ExecuteOnChainAuthoritative (runMethod only sets it when
			// realCrypto is nil), so on-chain mode keeps enforcing both for
			// real.
			if strict.mockedPrologueAsserts != nil && strict.mockedPrologueAsserts[reflect.ValueOf(value).Pointer()] {
				return nil
			}
			predRef, _ := value["value"].(string)
			pred := env[predRef]
			if !anfIsTruthy(pred) {
				panic(&AssertionFailureError{MethodName: strict.methodName, BindingName: bindingName})
			}
		}
		return nil

	case "update_prop":
		propName, _ := value["name"].(string)
		valName, _ := value["value"].(string)
		newVal := env[valName]
		env[propName] = newVal
		stateDelta[propName] = newVal
		// F-0488: the script renames the value's slot to the property; no
		// re-encoding happens until the state is serialized at the end.
		anfAliasScriptBytes(scriptBytes, valName, propName)
		return nil

	case "add_output":
		// If stateValues are present, map them to mutable properties in declaration order
		if stateVals, ok := value["stateValues"]; ok {
			stateNames := anfGetStringSlice(stateVals)
			if anf != nil && len(stateNames) > 0 {
				// Collect mutable properties in declaration order
				var mutableProps []ANFProperty
				for _, prop := range anf.Properties {
					if !prop.Readonly {
						mutableProps = append(mutableProps, prop)
					}
				}
				// Map each state value to the corresponding mutable property
				for j, name := range stateNames {
					if j < len(mutableProps) {
						newVal := env[name]
						// env is NOT written: only update_prop changes a property
						// (#197); a later load_prop must not see this output's value.
						stateDelta[mutableProps[j].Name] = newVal
					}
				}
			}
		}
		// Record the state continuation output in source order (finding G1): a
		// method may interleave raw outputs around it, and the on-chain covenant
		// folds them into hashOutputs in exactly this order. Satoshis is the
		// add_output node's satoshis operand (e.g. 0 for this.addOutput(0, ...)).
		if orderedOutputs != nil {
			satRef, _ := value["satoshis"].(string)
			*orderedOutputs = append(*orderedOutputs, OrderedOutput{
				Kind:     "state",
				Satoshis: anfToBigInt(env[satRef]).Int64(),
			})
		}
		return nil

	case "add_data_output":
		// Resolve the two arg refs from env and record the data output.
		// satoshis operand: bigint/int/float — coerce via *big.Int.Int64().
		// scriptBytes operand: ByteString stored as a hex string.
		satRef, _ := value["satoshis"].(string)
		scriptRef, _ := value["scriptBytes"].(string)
		sats := anfToBigInt(env[satRef]).Int64()
		scriptHex := anfToString(env[scriptRef])
		if dataOutputs != nil {
			*dataOutputs = append(*dataOutputs, ContractOutput{
				Script:   scriptHex,
				Satoshis: sats,
			})
		}
		return nil

	case "add_raw_output":
		// `addRawOutput(satoshis, scriptBytes)`. The simulator does not
		// introspect the script bytes (they're caller-supplied raw locking
		// script); it simply forwards them in the result envelope so an
		// off-chain transaction builder can emit the output at the correct
		// index. Crypto built-ins remain mocked even in strict mode.
		satRef, _ := value["satoshis"].(string)
		scriptRef, _ := value["scriptBytes"].(string)
		sats := anfToBigInt(env[satRef]).Int64()
		scriptHex := anfToString(env[scriptRef])
		if rawOutputs != nil {
			*rawOutputs = append(*rawOutputs, ContractOutput{
				Script:   scriptHex,
				Satoshis: sats,
			})
		}
		// Also record in the ordered state-class output list so a transaction
		// builder can emit it at the correct source-order index (finding G1).
		if orderedOutputs != nil {
			*orderedOutputs = append(*orderedOutputs, OrderedOutput{
				Kind:     "raw",
				Satoshis: sats,
				Script:   scriptHex,
			})
		}
		return nil

	// F-164: mirrors evalCall's "checkPreimage" case (mock true unless a
	// real-crypto context is active).
	case "check_preimage":
		if strict == nil || strict.realCrypto == nil {
			return true
		}
		preRef, _ := value["preimage"].(string)
		_, bound := scriptBytes[preRef]
		return anfCheckBoundPreimage(env[preRef], bound, strict, bindingName, value)

	// On-chain-only operations — skip. anfBindPreimage has compared the state in
	// the preimage with currentState.
	case "deserialize_state", "get_state_script":
		return nil

	case "raw_script":
		if strict != nil && strict.realCrypto != nil {
			panic(&AssertionFailureError{MethodName: strict.methodName, BindingName: bindingName, Reason: "an asm() span of the method cannot be checked off-chain"})
		}
		return nil

	// N-259: the element values, in order. Its only consumer is
	// checkMultiSig, which lenient mode mocks to true and on-chain mode
	// verifies over these lists; returning nil made on-chain checkMultiSig
	// answer false for every input, a valid multisig included.
	case "array_literal":
		elems, _ := value["elements"].([]interface{})
		out := make([]interface{}, len(elems))
		for i, e := range elems {
			ref, _ := e.(string)
			out[i] = env[ref]
		}
		return out
	}

	return nil
}

// ---------------------------------------------------------------------------
// Binary operations
// ---------------------------------------------------------------------------

func anfEvalBinOp(op string, left, right interface{}, resultType string) interface{} {
	if resultType == "bytes" || (isHexString(left) && isHexString(right)) {
		return anfEvalBytesBinOp(op, anfToString(left), anfToString(right))
	}

	l := anfToBigInt(left)
	r := anfToBigInt(right)

	switch op {
	case "+":
		return new(big.Int).Add(l, r)
	case "-":
		return new(big.Int).Sub(l, r)
	case "*":
		return new(big.Int).Mul(l, r)
	// N-102: OP_DIV / OP_MOD abort the script on a zero divisor, so there is
	// no post-state to compute (same refusal as safediv / safemod).
	case "/":
		if r.Sign() == 0 {
			panic(&ScriptOpcodeError{Opcode: "OP_DIV", Message: "division by zero"})
		}
		return new(big.Int).Quo(l, r)
	case "%":
		if r.Sign() == 0 {
			panic(&ScriptOpcodeError{Opcode: "OP_MOD", Message: "modulo by zero"})
		}
		return new(big.Int).Rem(l, r)
	case "==", "===":
		return l.Cmp(r) == 0
	case "!=", "!==":
		return l.Cmp(r) != 0
	case "<":
		return l.Cmp(r) < 0
	case "<=":
		return l.Cmp(r) <= 0
	case ">":
		return l.Cmp(r) > 0
	case ">=":
		return l.Cmp(r) >= 0
	case "&&":
		return anfIsTruthy(left) && anfIsTruthy(right)
	case "||":
		return anfIsTruthy(left) || anfIsTruthy(right)
	// OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT operate on the operands' raw
	// script-number BYTES, not their bigint value — native big.Int ops
	// disagree with the deployed script for most inputs (e.g. 255 << 1 is
	// 254 on-chain, not 510; 255 & 1 aborts). Reproduce the opcode
	// semantics exactly: encode -> byte op -> decode, aborting on
	// length mismatch / negative shift just like OP_AND/OP_LSHIFT do.
	case "&", "|", "^":
		return anfScriptNumBitwise(op, l, r)
	case "<<", ">>":
		return anfScriptNumShift(op, l, r)
	}
	return big.NewInt(0)
}

func anfEvalBytesBinOp(op, left, right string) interface{} {
	switch op {
	case "+": // cat
		return left + right
	// F-0626: OP_EQUAL compares bytes, so hex case must not matter.
	case "==", "===":
		return strings.EqualFold(left, right)
	case "!=", "!==":
		return !strings.EqualFold(left, right)
	// D12 BM-F4: OP_AND / OP_OR / OP_XOR on ByteStrings are byte-wise over
	// equal-length operands and abort on a length mismatch. This used to
	// return "", a value the script never produces.
	case "&", "|", "^":
		lb, errL := hex.DecodeString(left)
		rb, errR := hex.DecodeString(right)
		if errL != nil || errR != nil || len(lb) != len(rb) {
			panic(&ScriptOpcodeError{Opcode: "bytes " + op, Message: fmt.Sprintf(
				"operands of %d and %d bytes: OP_AND/OP_OR/OP_XOR abort unless both are the same length",
				len(left)/2, len(right)/2)})
		}
		out := make([]byte, len(lb))
		for i := range lb {
			switch op {
			case "&":
				out[i] = lb[i] & rb[i]
			case "|":
				out[i] = lb[i] | rb[i]
			default:
				out[i] = lb[i] ^ rb[i]
			}
		}
		return hex.EncodeToString(out)
	}
	panic(&ScriptOpcodeError{Opcode: "bytes " + op, Message: "the ANF interpreter does not model this operator on ByteString operands"})
}

// ---------------------------------------------------------------------------
// Unary operations
// ---------------------------------------------------------------------------

func anfEvalUnaryOp(op string, operand interface{}, resultType string) interface{} {
	if resultType == "bytes" {
		if op == "~" {
			h := anfToString(operand)
			b, _ := hex.DecodeString(h)
			for i := range b {
				b[i] = ^b[i]
			}
			return hex.EncodeToString(b)
		}
		return operand
	}

	val := anfToBigInt(operand)
	switch op {
	case "-":
		return new(big.Int).Neg(val)
	case "!":
		return !anfIsTruthy(operand)
	case "~":
		// OP_INVERT flips the bits of the operand's minimal script-number
		// bytes, not the two's-complement ~n. Match the deployed script.
		return anfScriptNumInvert(val)
	}
	return val
}

// ---------------------------------------------------------------------------
// Built-in function calls
// ---------------------------------------------------------------------------

// anfRequireArity aborts with *ScriptOpcodeError when a builtin is called with
// fewer arguments than it reads, instead of letting an index-out-of-range
// runtime panic escape the interpreter's sentinel recovery (F-0577).
func anfRequireArity(funcName string, args []interface{}, min int) {
	if len(args) < min {
		panic(&ScriptOpcodeError{Opcode: funcName, Message: fmt.Sprintf(
			"%s needs at least %d argument(s), got %d", funcName, min, len(args))})
	}
}

func anfEvalCall(funcName string, args []interface{}, realCrypto *RealCryptoCtx, fixture *InterpreterFixture, methodName string) interface{} {
	// F-0227: on-chain mode reads every field from the preimage, never a mock.
	if realCrypto != nil {
		if field, ok := anfPreimageFields[funcName]; ok {
			var preimage interface{}
			if len(args) > 0 {
				preimage = args[0]
			}
			b := anfPreimageField(funcName, preimage)
			switch field.kind {
			case 'u':
				return anfBin2numBigInt(hex.EncodeToString(b) + "00")
			case 's':
				return anfBin2numBigInt(hex.EncodeToString(b))
			}
			return hex.EncodeToString(b)
		}
	}
	switch funcName {
	// Crypto — mocked unless real-crypto context is present.
	case "checkSig":
		if realCrypto == nil {
			return true
		}
		var sig, pk interface{}
		if len(args) > 0 {
			sig = args[0]
		}
		if len(args) > 1 {
			pk = args[1]
		}
		// N-197: OP_CHECKSIG ABORTS on a malformed signature or public-key
		// encoding; it does not push false. Answering false let
		// `checkSig(a, A) || checkSig(b, B)` take the other arm and accept a
		// spend the chain aborts on.
		if sigBytes, pkBytes := anfToHexBytes(sig), anfToHexBytes(pk); sigBytes != nil && pkBytes != nil {
			if reason := checkSigEncodingError(sigBytes, pkBytes); reason != "" {
				panic(&ScriptOpcodeError{Opcode: "checkSig", Message: reason +
					" — OP_CHECKSIG aborts the script on a malformed signature or public key encoding, it does not push false"})
			}
		}
		ok := anfVerifyEcdsa(sig, pk, realCrypto.Sighash[:])
		// N-198: NULLFAIL (BIP146). On a node, a NON-EMPTY signature that does
		// not verify aborts the script; only an empty one pushes false. So the
		// arm of `checkSig(a, A) || checkSig(b, B)` that must fail takes an
		// empty signature (EMPTY_SIG, issue #106). Spend has no NULLFAIL.
		if !ok && len(anfToHexBytes(sig)) > 0 {
			panic(&ScriptOpcodeError{Opcode: "checkSig", Message: "the signature is non-empty and does not verify (NULLFAIL)" +
				" — OP_CHECKSIG aborts the script under NULLFAIL (BIP146) rather than push false; the arm that must fail takes an empty signature (EMPTY_SIG)"})
		}
		return ok
	case "checkMultiSig":
		if realCrypto == nil {
			return true
		}
		var sigs, pks interface{}
		if len(args) > 0 {
			sigs = args[0]
		}
		if len(args) > 1 {
			pks = args[1]
		}
		return anfVerifyMultiSig(sigs, pks, realCrypto.Sighash[:])
	case "checkPreimage":
		return true // on-chain mode answers it in anfEvalValue

	// Crypto — real hashes
	case "sha256":
		anfRequireArity("sha256", args, 1)
		return anfHashFn("sha256", args[0])
	case "hash256":
		anfRequireArity("hash256", args, 1)
		return anfHashFn("hash256", args[0])
	case "hash160":
		anfRequireArity("hash160", args, 1)
		return anfHashFn("hash160", args[0])
	case "ripemd160":
		anfRequireArity("ripemd160", args, 1)
		return anfHashFn("ripemd160", args[0])
	// D11: the compiled script's partial-SHA-256 finalize. It used to fall
	// through to the nil default, so a state field derived from it was
	// silently wrong off-chain.
	case "sha256Finalize":
		return anfSha256Finalize(args)
	// D16: one SHA-256 block compression. It used to fall through to the nil
	// default, so a state field derived from it was silently wrong off-chain.
	case "sha256Compress":
		return anfSha256Compress(args)

	// Assert — skip
	case "assert":
		return nil

	// Byte operations
	// D12 BM-F4: int2str compiles to OP_NUM2BIN, exactly like num2bin. It
	// used to fall through to the nil default.
	// D12 BM-F5: OP_NUM2BIN aborts when the width is negative or narrower than
	// the value's minimal encoding; refuse instead of truncating.
	case "num2bin", "int2str":
		n := anfToBigInt(args[0])
		w := anfToBigInt(args[1])
		minimal := anfMinimalNumLen(n)
		if w.Sign() < 0 || w.Cmp(big.NewInt(int64(minimal))) < 0 {
			panic(&ScriptOpcodeError{Opcode: "OP_NUM2BIN", Message: fmt.Sprintf(
				"%s(%s, %s): the value needs %d bytes; OP_NUM2BIN aborts on a negative or too-narrow size",
				funcName, n.String(), w.String(), minimal)})
		}
		return anfNum2binHex(n, int(w.Int64()))

	// #320: OP_BIN2NUM OP_SIZE OP_NUM2BIN, the minimal encoding of the value.
	case "pack":
		n := anfToBigInt(args[0])
		return anfNum2binHex(n, anfMinimalNumLen(n))

	case "bin2num", "unpack":
		return anfBin2numBigInt(anfToString(args[0]))

	case "cat":
		return anfToString(args[0]) + anfToString(args[1])

	// R67: `substr` compiles to `<data> <start> OP_SPLIT OP_NIP <length>
	// OP_SPLIT OP_DROP` -- TWO chained OP_SPLITs, the second against the
	// REMAINDER `size(data) - start`. It ABORTS whenever `start` is outside
	// [0, size(data)] or `length` is outside [0, size(data) - start], which
	// collapses to: start<0, length<0, or start+length>size(data). This
	// used to clamp; `extractScriptCode` now supplies a realistic scriptCode
	// (R67) so the one caller that fed this an empty placeholder
	// (FungibleToken.Merge) no longer hits the abort path either.
	case "substr":
		h := anfToString(args[0])
		start := int(anfToBigInt(args[1]).Int64())
		length := int(anfToBigInt(args[2]).Int64())
		if start < 0 || length < 0 || start*2+length*2 > len(h) {
			panic(&ScriptOpcodeError{Opcode: "substr", Message: fmt.Sprintf(
				"start %d, length %d is outside a %d-byte value", start, length, len(h)/2)})
		}
		return h[start*2 : start*2+length*2]

	// F-1420: `data[i]` on a ByteString, the unsigned value of one byte. The
	// script fails when there is no byte at `i`; it does not wrap or clamp.
	case "__array_access":
		h := anfToString(args[0])
		index, size := anfToBigInt(args[1]), int64(len(h)/2)
		if index.Sign() < 0 || index.Cmp(big.NewInt(size)) >= 0 {
			panic(&ScriptOpcodeError{Opcode: "OP_SPLIT", Message: fmt.Sprintf(
				"index %s is outside a ByteString of %d bytes", index, size)})
		}
		at := index.Int64() * 2
		b, err := strconv.ParseUint(h[at:at+2], 16, 8)
		if err != nil {
			panic(&ScriptOpcodeError{Opcode: "OP_SPLIT", Message: "a ByteString must be hex"})
		}
		return big.NewInt(int64(b))

	case "reverseBytes":
		h := anfToString(args[0])
		// D12: the compiled script reverses only the first 520 bytes and drops
		// the rest, so a longer input has no faithful off-chain result.
		if len(h)/2 > 520 {
			panic(&ScriptOpcodeError{Opcode: "reverseBytes", Message: fmt.Sprintf(
				"reverseBytes: input of %d bytes exceeds the 520-byte limit the compiled script reverses", len(h)/2)})
		}
		pairs := make([]string, 0, len(h)/2)
		for i := 0; i+1 < len(h); i += 2 {
			pairs = append(pairs, h[i:i+2])
		}
		for i, j := 0, len(pairs)-1; i < j; i, j = i+1, j-1 {
			pairs[i], pairs[j] = pairs[j], pairs[i]
		}
		return strings.Join(pairs, "")

	case "len":
		h := anfToString(args[0])
		return big.NewInt(int64(len(h) / 2))

	// F-274: `left`/`right` compile to an OP_SPLIT-based script that ABORTS
	// whenever the computed split position is outside [0, size(data)] --
	// `left` splits at `length` directly, `right` splits at
	// `size(data) - length` (05-stack-lower.ts: BUILTIN_OPCODES.left,
	// lowerRight). A negative or past-the-end `length` must panic, never
	// return a clamped value.
	case "left":
		h := anfToString(args[0])
		length := anfToBigInt(args[1]).Int64()
		if length < 0 || length*2 > int64(len(h)) {
			panic(&ScriptOpcodeError{Opcode: "left", Message: fmt.Sprintf(
				"length %d is outside a %d-byte value", length, len(h)/2)})
		}
		return h[:length*2]

	case "right":
		h := anfToString(args[0])
		length := anfToBigInt(args[1]).Int64()
		if length < 0 || length*2 > int64(len(h)) {
			panic(&ScriptOpcodeError{Opcode: "right", Message: fmt.Sprintf(
				"length %d is outside a %d-byte value", length, len(h)/2)})
		}
		return h[int64(len(h))-length*2:]

	// N-171 (sibling of F-274): `split` is a bare OP_SPLIT and binds the
	// RIGHT half. It ABORTS whenever `index` is outside [0, size(data)].
	// Unmodelled before this (fell through to `return nil`), the same bug
	// shape F-274 fixed for `left`/`right`.
	//
	// `substr` is deliberately NOT fixed here: its default
	// `extractScriptCode` mock is empty, and FungibleToken's `merge` method
	// computes `substr(sc, 0, 1)` on that placeholder during off-chain
	// state derivation -- a POSITIVE overflow this check would have to
	// reject, breaking `prepareCall` for every token-ft-shaped contract
	// (escalated, not fixed here; see anf_interpreter_substr_test.go).
	case "split":
		h := anfToString(args[0])
		index := anfToBigInt(args[1]).Int64()
		if index < 0 || index*2 > int64(len(h)) {
			panic(&ScriptOpcodeError{Opcode: "split", Message: fmt.Sprintf(
				"index %d is outside a %d-byte value", index, len(h)/2)})
		}
		return h[index*2:]

	// Math builtins
	case "abs":
		v := anfToBigInt(args[0])
		return new(big.Int).Abs(v)

	case "min":
		a := anfToBigInt(args[0])
		b := anfToBigInt(args[1])
		if a.Cmp(b) < 0 {
			return new(big.Int).Set(a)
		}
		return new(big.Int).Set(b)

	case "max":
		a := anfToBigInt(args[0])
		b := anfToBigInt(args[1])
		if a.Cmp(b) > 0 {
			return new(big.Int).Set(a)
		}
		return new(big.Int).Set(b)

	case "within":
		x := anfToBigInt(args[0])
		lo := anfToBigInt(args[1])
		hi := anfToBigInt(args[2])
		return x.Cmp(lo) >= 0 && x.Cmp(hi) < 0

	// The division-shaped builtins and pow/sqrt ABORT where the compiled
	// script aborts (zero divisor in OP_DIV/OP_MOD, the pow exponent guard,
	// the sqrt domain guards) instead of inventing a value (F-134).
	case "safediv":
		a := anfToBigInt(args[0])
		d := anfToBigInt(args[1])
		if d.Sign() == 0 {
			panic(&ScriptOpcodeError{Opcode: "safediv", Message: "division by zero"})
		}
		return new(big.Int).Quo(a, d)

	case "safemod":
		a := anfToBigInt(args[0])
		d := anfToBigInt(args[1])
		if d.Sign() == 0 {
			panic(&ScriptOpcodeError{Opcode: "safemod", Message: "modulo by zero"})
		}
		return new(big.Int).Rem(a, d)

	case "clamp":
		v := anfToBigInt(args[0])
		lo := anfToBigInt(args[1])
		hi := anfToBigInt(args[2])
		// The script is OP_MAX then OP_MIN: min(max(v, lo), hi) (N-030).
		m := v
		if lo.Cmp(m) > 0 {
			m = lo
		}
		if hi.Cmp(m) < 0 {
			m = hi
		}
		return new(big.Int).Set(m)

	case "sign":
		v := anfToBigInt(args[0])
		return big.NewInt(int64(v.Sign()))

	case "pow":
		base := anfToBigInt(args[0])
		exp := anfToBigInt(args[1])
		if exp.Sign() < 0 {
			panic(&ScriptOpcodeError{Opcode: "pow", Message: "negative exponent"})
		}
		if exp.Cmp(big.NewInt(32)) > 0 {
			panic(&ScriptOpcodeError{Opcode: "pow", Message: "exponent outside the supported domain (exp > 32)"})
		}
		result := big.NewInt(1)
		for i := big.NewInt(0); i.Cmp(exp) < 0; i.Add(i, big.NewInt(1)) {
			result.Mul(result, base)
		}
		return result

	case "sqrt":
		v := anfToBigInt(args[0])
		if v.Sign() < 0 {
			panic(&ScriptOpcodeError{Opcode: "sqrt", Message: "negative input"})
		}
		if v.BitLen() > 495 {
			panic(&ScriptOpcodeError{Opcode: "sqrt", Message: "input outside the supported domain (n >= 2^495)"})
		}
		return new(big.Int).Sqrt(v)

	case "gcd":
		// The script unrolls exactly 256 Euclid steps and aborts when they do
		// not reach a zero remainder (N-030, F-0049).
		a := new(big.Int).Abs(anfToBigInt(args[0]))
		b := new(big.Int).Abs(anfToBigInt(args[1]))
		for i := 0; i < 256 && b.Sign() != 0; i++ {
			a, b = b, new(big.Int).Rem(a, b)
		}
		if b.Sign() != 0 {
			panic(&ScriptOpcodeError{Opcode: "gcd", Message: "operands need more than 256 Euclid rounds"})
		}
		return a

	case "divmod":
		a := anfToBigInt(args[0])
		b := anfToBigInt(args[1])
		if b.Sign() == 0 {
			panic(&ScriptOpcodeError{Opcode: "divmod", Message: "division by zero"})
		}
		return new(big.Int).Quo(a, b)

	case "log2":
		v := anfToBigInt(args[0])
		// The script is exact for every n > 0 and aborts for n <= 0 (N-103).
		if v.Sign() <= 0 {
			panic(&ScriptOpcodeError{Opcode: "log2", Message: "non-positive input"})
		}
		return big.NewInt(int64(v.BitLen() - 1))

	case "bool":
		// GK-BUG-010: `bool(x): boolean` in runar-lang, so a native bool --
		// a boolean state field assigned from it must serialize as one.
		return anfIsTruthy(args[0])

	case "mulDiv":
		a := anfToBigInt(args[0])
		b := anfToBigInt(args[1])
		c := anfToBigInt(args[2])
		if c.Sign() == 0 {
			panic(&ScriptOpcodeError{Opcode: "mulDiv", Message: "division by zero"})
		}
		prod := new(big.Int).Mul(a, b)
		return new(big.Int).Quo(prod, c)

	case "percentOf":
		a := anfToBigInt(args[0])
		b := anfToBigInt(args[1])
		prod := new(big.Int).Mul(a, b)
		return new(big.Int).Quo(prod, big.NewInt(10000))

	// Preimage intrinsics — return dummy values
	case "extractAmount":
		// F-024 (R14): the spent UTXO's satoshis when the caller supplied them.
		if len(args) > 0 {
			if mp, ok := args[0].(MockPreimageAmount); ok && mp.Amount != nil {
				return new(big.Int).Set(mp.Amount)
			}
		}
		return strings.Repeat("00", 32)
	case "extractOutputHash":
		return strings.Repeat("00", 32)
	case "extractVersion":
		if len(args) > 0 {
			if mp, ok := args[0].(MockPreimageAmount); ok && mp.Version != nil {
				return new(big.Int).Set(mp.Version)
			}
		}
		return big.NewInt(1)
	// D2: the real fields of the transaction PrepareCall builds (its nLockTime,
	// input 0's nSequence and outpoint), supplied through MockPreimageAmount.
	// A bare ComputeNewState with no such fields keeps the historical nil for
	// extractLocktime / extractSequence; extractOutpoint falls back to the
	// 36-byte zero dummy (D25, see below).
	case "extractLocktime", "extractSequence", "extractOutpoint":
		if len(args) > 0 {
			if mp, ok := args[0].(MockPreimageAmount); ok {
				switch {
				case funcName == "extractLocktime" && mp.Locktime != nil:
					return new(big.Int).Set(mp.Locktime)
				case funcName == "extractSequence" && mp.Sequence != nil:
					return new(big.Int).Set(mp.Sequence)
				case funcName == "extractOutpoint" && mp.Outpoint != "":
					return mp.Outpoint
				}
			}
		}
		// D25: an unknown outpoint is the 36-byte zero dummy (TS reference),
		// not nil — sha256(extractOutpoint) feeds the hidden
		// _spentOutpointHash, and sha256(nil) = sha256("") would diverge.
		if funcName == "extractOutpoint" {
			return strings.Repeat("00", 36)
		}
		return nil
	// R67: the contract's own real codePart when the caller supplied it
	// (see MockPreimageAmount.ScriptCode's doc comment) — sdk_contract.go's
	// PrepareCall always supplies it now. Falls back to the historical
	// empty dummy for a bare ComputeNewState call with no txPreimage arg
	// (e.g. a hand-built ANF probe in a test).
	case "extractScriptCode":
		if len(args) > 0 {
			if mp, ok := args[0].(MockPreimageAmount); ok && mp.ScriptCode != "" {
				return mp.ScriptCode
			}
		}
		return ""

	// -------------------------------------------------------------------
	// Intent-covenant intrinsics (BSVM Phase 13).
	//
	// These three handlers mirror the TS reference AST interpreter in
	// `packages/runar-testing/src/interpreter/interpreter.ts`. They
	// replay the desugared ANF semantics (hash256+equals; hashOutputs+
	// substr+equals; locktime read) directly so contracts that use
	// `extractPrevOutputScript`, `requireOutputP2PKH`, or
	// `currentBlockHeight` can be exercised end-to-end via the Go ANF
	// interpreter without going through the on-chain Script VM.
	//
	// Witness bytes are sourced from the InterpreterFixture supplied to
	// ExecuteWithFixture / ExecuteStrictWithFixture. Failures (hash
	// mismatch, missing witness) panic with *IntentIntrinsicError which
	// runMethod recovers and returns as a typed Go error.
	// -------------------------------------------------------------------
	case "extractPrevOutputScript":
		// 2-arg form: extractPrevOutputScript(inputIndex_lit, expectedScriptHash)
		// 3-arg form: extractPrevOutputScript(inputIndex_lit, expectedPrefixHash, prefixLen_lit)
		anfRequireArity("extractPrevOutputScript", args, 2)
		idx := anfToBigInt(args[0])
		witnessName := fmt.Sprintf("_prevOutScript_%s", idx.String())
		if fixture == nil || fixture.witnessBytes == nil {
			panic(&IntentIntrinsicError{
				Intrinsic:      "extractPrevOutputScript",
				MethodName:     methodName,
				MissingWitness: true,
				Message: fmt.Sprintf(
					"extractPrevOutputScript(%s) requires witness bytes. Call InterpreterFixture.SetPrevOutScript(%s, bytes) before invoking the method.",
					idx.String(), idx.String(),
				),
			})
		}
		witness, ok := fixture.witnessBytes[witnessName]
		if !ok {
			panic(&IntentIntrinsicError{
				Intrinsic:      "extractPrevOutputScript",
				MethodName:     methodName,
				MissingWitness: true,
				Message: fmt.Sprintf(
					"extractPrevOutputScript(%s) requires witness bytes. Call InterpreterFixture.SetPrevOutScript(%s, bytes) before invoking the method.",
					idx.String(), idx.String(),
				),
			})
		}
		expectedHashHex := anfToString(args[1])
		expectedHash, _ := hex.DecodeString(expectedHashHex)
		var bytesToHash []byte
		if len(args) == 3 {
			// The prefix is an OP_SPLIT position on chain: out of [0, len]
			// aborts the script, it is not clamped (F-0577).
			pl := anfToBigInt(args[2])
			if pl.Sign() < 0 || pl.Cmp(big.NewInt(int64(len(witness)))) > 0 {
				panic(&ScriptOpcodeError{Opcode: "extractPrevOutputScript", Message: fmt.Sprintf(
					"extractPrevOutputScript(%s): prefixLen %s is outside [0, %d] (the witness length)",
					idx.String(), pl.String(), len(witness))})
			}
			bytesToHash = witness[:int(pl.Int64())]
		} else {
			bytesToHash = witness
		}
		s1 := sha256.Sum256(bytesToHash)
		s2 := sha256.Sum256(s1[:])
		if !bytesEqualSlice(s2[:], expectedHash) {
			panic(&IntentIntrinsicError{
				Intrinsic:  "extractPrevOutputScript",
				MethodName: methodName,
				Message: fmt.Sprintf(
					"extractPrevOutputScript(%s): hash256(witness) !== expectedHash",
					idx.String(),
				),
			})
		}
		return hex.EncodeToString(witness)

	case "requireOutputP2PKH":
		// requireOutputP2PKH(outputIndex_lit, pubkeyHash, amount): asserts
		// serialised-outputs witness hashes to extractOutputHash(preimage),
		// and that the 34-byte slice at idx*34 equals the canonical P2PKH
		// output bytes (LE-8 amount ‖ 1976a914 ‖ pkh ‖ 88ac).
		if len(args) < 3 {
			return nil
		}
		idx := anfToBigInt(args[0])
		pubkeyHashHex := anfToString(args[1])
		pubkeyHash, _ := hex.DecodeString(pubkeyHashHex)
		amount := anfToBigInt(args[2])
		if fixture == nil || fixture.witnessBytes == nil {
			panic(&IntentIntrinsicError{
				Intrinsic:      "requireOutputP2PKH",
				MethodName:     methodName,
				MissingWitness: true,
				Message: "requireOutputP2PKH requires serialised-outputs witness bytes. " +
					"Call InterpreterFixture.SetSerialisedOutputs(bytes) before invoking the method.",
			})
		}
		serialised, ok := fixture.witnessBytes["_serialisedOutputs"]
		if !ok {
			panic(&IntentIntrinsicError{
				Intrinsic:      "requireOutputP2PKH",
				MethodName:     methodName,
				MissingWitness: true,
				Message: "requireOutputP2PKH requires serialised-outputs witness bytes. " +
					"Call InterpreterFixture.SetSerialisedOutputs(bytes) before invoking the method.",
			})
		}
		// hash256(serialised) === extractOutputHash(preimage)
		s1 := sha256.Sum256(serialised)
		s2 := sha256.Sum256(s1[:])
		var expectedOutHash []byte
		if fixture.mockPreimageBytes != nil {
			expectedOutHash = fixture.mockPreimageBytes["outputHash"]
		}
		if expectedOutHash == nil {
			expectedOutHash = make([]byte, 32)
		}
		if !bytesEqualSlice(s2[:], expectedOutHash) {
			panic(&IntentIntrinsicError{
				Intrinsic:  "requireOutputP2PKH",
				MethodName: methodName,
				Message:    "requireOutputP2PKH: hash256(serialisedOutputs) !== preimage.hashOutputs",
			})
		}
		// Build expected P2PKH output: 8-byte LE amount ‖ 1976a914 ‖ pkh ‖ 88ac
		expected := make([]byte, 8+4+20+2)
		a := new(big.Int).Set(amount)
		mask := big.NewInt(0xff)
		for i := 0; i < 8; i++ {
			expected[i] = byte(new(big.Int).And(a, mask).Int64())
			a.Rsh(a, 8)
		}
		expected[8], expected[9], expected[10], expected[11] = 0x19, 0x76, 0xa9, 0x14
		if len(pubkeyHash) != 20 {
			panic(&IntentIntrinsicError{
				Intrinsic:  "requireOutputP2PKH",
				MethodName: methodName,
				Message:    fmt.Sprintf("requireOutputP2PKH(%s): pubkeyHash must be 20 bytes, got %d", idx.String(), len(pubkeyHash)),
			})
		}
		copy(expected[12:32], pubkeyHash)
		expected[32], expected[33] = 0x88, 0xac
		offset := int(new(big.Int).Mul(idx, big.NewInt(34)).Int64())
		hi := offset + 34
		if offset < 0 || offset > len(serialised) {
			offset = len(serialised)
		}
		if hi > len(serialised) {
			hi = len(serialised)
		}
		slice := serialised[offset:hi]
		if !bytesEqualSlice(slice, expected) {
			panic(&IntentIntrinsicError{
				Intrinsic:  "requireOutputP2PKH",
				MethodName: methodName,
				Message:    fmt.Sprintf("requireOutputP2PKH(%s): output bytes mismatch", idx.String()),
			})
		}
		return nil

	case "currentBlockHeight":
		// extractLocktime(this.txPreimage), pinned to the block-height domain
		// as the compiled script asserts (an nLockTime >= 500000000 is a Unix
		// timestamp). The TS reference reads _mockPreimage.locktime (default 0n).
		lt := big.NewInt(0)
		if fixture != nil && fixture.mockPreimage != nil {
			if v, ok := fixture.mockPreimage["locktime"]; ok && v != nil {
				lt = new(big.Int).Set(v)
			}
		}
		if lt.Cmp(big.NewInt(500000000)) >= 0 {
			panic(&IntentIntrinsicError{
				Intrinsic:  "currentBlockHeight",
				MethodName: methodName,
				Message:    fmt.Sprintf("currentBlockHeight(): nLockTime %s is a Unix timestamp (>= 500000000), not a block height", lt.String()),
			})
		}
		return lt
	}

	return nil
}

// bytesEqualSlice is a small helper that mirrors bytes.Equal without
// pulling the `bytes` import just for this use site.
func bytesEqualSlice(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Real ECDSA / preimage verification (used by ExecuteOnChainAuthoritative)
// ---------------------------------------------------------------------------

// anfToHexBytes converts an interface{} value to a raw byte slice. Accepts
// hex strings (even-length, lowercase or uppercase), []byte, and []interface{}
// of byte-sized integers. Returns nil on any malformed input — the caller
// treats nil as a verification failure rather than a Go-level error.
func anfToHexBytes(v interface{}) []byte {
	switch val := v.(type) {
	case string:
		if len(val)%2 != 0 {
			return nil
		}
		b, err := hex.DecodeString(val)
		if err != nil {
			return nil
		}
		return b
	case []byte:
		out := make([]byte, len(val))
		copy(out, val)
		return out
	case []interface{}:
		out := make([]byte, len(val))
		for i, item := range val {
			switch x := item.(type) {
			case float64:
				if x < 0 || x > 255 {
					return nil
				}
				out[i] = byte(x)
			case int:
				if x < 0 || x > 255 {
					return nil
				}
				out[i] = byte(x)
			case int64:
				if x < 0 || x > 255 {
					return nil
				}
				out[i] = byte(x)
			default:
				return nil
			}
		}
		return out
	}
	return nil
}

// anfVerifyEcdsa parses sigVal as DER (with optional trailing sighash byte
// stripped — Bitcoin convention) and pkVal as a SEC1 secp256k1 public key
// (compressed or uncompressed), then ECDSA-verifies against the supplied
// 32-byte sighash. Returns false on any parse error or signature mismatch.
// The checkSig call site first applies checkSigEncodingError and aborts on a
// malformed encoding, as OP_CHECKSIG does (N-197); so does checkMultiSig, per
// examined pair (N-259).
//
// The digest passed to the ECDSA verify is the raw 32-byte sighash — this
// matches the on-chain OP_CHECKSIG semantic (no extra hashing) and the TS
// reference's behaviour, where signatures are produced by RFC 6979
// ECDSA-sign(sighash, priv) directly and the verify path lands on the same
// 32-byte scalar.
func anfVerifyEcdsa(sigVal, pkVal interface{}, sighash []byte) bool {
	sigBytes := anfToHexBytes(sigVal)
	pkBytes := anfToHexBytes(pkVal)
	if sigBytes == nil || pkBytes == nil {
		return false
	}
	// Bitcoin DER signatures may carry a trailing 1-byte sighash type
	// (e.g. 0x41 SIGHASH_ALL|FORKID). Strip it before parsing the DER body.
	if len(sigBytes) >= 2 && sigBytes[0] == 0x30 {
		declared := int(sigBytes[1]) + 2
		if len(sigBytes) == declared+1 {
			sigBytes = sigBytes[:declared]
		}
	}
	return ecdsaVerify(sigBytes, pkBytes, sighash)
}

// anfVerifyMultiSig runs OP_CHECKMULTISIG as @bsv/sdk Spend does over the
// compiled layout `0 <sig1..sigN> N <pk1..pkM> M` (N-259): the LAST signature
// is examined against the LAST key first and both lists are walked toward the
// first. Each examined pair passes the N-197 encoding gates first and a
// malformed one aborts (a pair never reached is never checked); a signature
// that verifies consumes its key, a key is consumed either way, and the check
// fails once fewer keys remain than signatures. N > M aborts, as in Spend.
// NULLFAIL (BIP146, N-198): a failing check with ANY non-empty signature
// aborts on a node (Spend has no NULLFAIL); only an all-empty one pushes false.
func anfVerifyMultiSig(sigsVal, pksVal interface{}, sighash []byte) bool {
	sigs, sigsOk := sigsVal.([]interface{})
	pks, pksOk := pksVal.([]interface{})
	if !sigsOk || !pksOk {
		return false
	}
	if len(sigs) > len(pks) {
		panic(&ScriptOpcodeError{Opcode: "checkMultiSig", Message: fmt.Sprintf("%d signatures for %d public keys", len(sigs), len(pks)) +
			" — OP_CHECKMULTISIG aborts the script when there are more signatures than keys"})
	}
	isig, ikey := len(sigs)-1, len(pks)-1
	success := true
	for success && isig >= 0 {
		sigBytes, pkBytes := anfToHexBytes(sigs[isig]), anfToHexBytes(pks[ikey])
		if sigBytes != nil && pkBytes != nil {
			if reason := checkSigEncodingError(sigBytes, pkBytes); reason != "" {
				panic(&ScriptOpcodeError{Opcode: "checkMultiSig", Message: reason +
					" — OP_CHECKMULTISIG aborts the script on a malformed signature or public key encoding, it does not push false"})
			}
		}
		if len(sigBytes) > 0 && anfVerifyEcdsa(sigs[isig], pks[ikey], sighash) {
			isig--
		}
		ikey--
		if isig > ikey { // fewer keys left than signatures
			success = false
		}
	}
	if !success {
		for _, s := range sigs {
			if len(anfToHexBytes(s)) > 0 {
				panic(&ScriptOpcodeError{Opcode: "checkMultiSig", Message: "a signature is non-empty and the check fails (NULLFAIL)" +
					" — OP_CHECKMULTISIG aborts the script under NULLFAIL (BIP146) rather than push false; a multisig that must fail takes empty signatures (EMPTY_SIG)"})
			}
		}
	}
	return success
}

// anfVerifyPreimage replicates the on-chain BIP-143 / OP_PUSH_TX semantic:
// the supplied preimage's double-SHA-256 must equal the sighash the caller
// provided to ExecuteOnChainAuthoritative.
func anfVerifyPreimage(preimageVal interface{}, sighash []byte) bool {
	preBytes := anfToHexBytes(preimageVal)
	if preBytes == nil {
		return false
	}
	digest := Hash256(ByteString(preBytes))
	if len(digest) != len(sighash) {
		return false
	}
	for i := range sighash {
		if digest[i] != sighash[i] {
			return false
		}
	}
	return true
}

// anfPreimageFields (F-0227) is where the compiled extractors split each field
// out of the BIP-143 preimage. A negative offset counts from the end; length 0
// is scriptCode, which runs from byte 104 to 52 bytes before the end. Kind 'u'
// is a zero-padded OP_BIN2NUM, 's' a plain one, 'b' bytes.
var anfPreimageFields = map[string]struct {
	offset, length int
	kind           byte
}{
	"extractVersion":      {0, 4, 'u'},
	"extractHashPrevouts": {4, 32, 'b'},
	"extractHashSequence": {36, 32, 'b'},
	"extractOutpoint":     {68, 36, 'b'},
	"extractInputIndex":   {100, 4, 's'},
	"extractScriptCode":   {104, 0, 'b'},
	"extractAmount":       {-52, 8, 's'},
	"extractSequence":     {-44, 4, 'u'},
	"extractOutputHash":   {-40, 32, 'b'},
	"extractOutputs":      {-40, 32, 'b'},
	"extractLocktime":     {-8, 4, 'u'},
	"extractSigHashType":  {-4, 4, 'u'},
}

// anfPreimageField returns the bytes funcName splits out of the preimage, and
// aborts where the script's OP_SPLIT does.
func anfPreimageField(funcName string, preimage interface{}) []byte {
	b := anfToHexBytes(preimage)
	if b == nil {
		panic(&ScriptOpcodeError{Opcode: funcName, Message: "on-chain mode aborts: the preimage must be hex or bytes"})
	}
	field := anfPreimageFields[funcName]
	start := field.offset
	if start < 0 {
		start += len(b)
	}
	end := start + field.length
	if field.length == 0 {
		end = len(b) - 52
	}
	if start < 0 || end < start || end > len(b) {
		panic(&ScriptOpcodeError{Opcode: funcName, Message: fmt.Sprintf(
			"preimage of %d bytes is too short; OP_SPLIT aborts", len(b))})
	}
	return b[start:end]
}

// anfScriptCodeScript returns the script in a scriptCode, as hex. false: its
// CompactSize length is wrong.
func anfScriptCodeScript(scriptCode []byte) (string, bool) {
	if len(scriptCode) == 0 {
		return "", false
	}
	size := map[byte]int{0xfd: 2, 0xfe: 4, 0xff: 8}[scriptCode[0]]
	if len(scriptCode) < 1+size {
		return "", false
	}
	length := uint64(scriptCode[0])
	if size > 0 {
		length = 0
		for i := size; i > 0; i-- {
			length = length<<8 | uint64(scriptCode[i])
		}
	}
	code := scriptCode[1+size:]
	if length != uint64(len(code)) {
		return "", false
	}
	return hex.EncodeToString(code), true
}

// anfBindPreimage refuses unless the scriptCode of every SigHashPreimage argument
// whose hash256 is the sighash is this contract's: the state of the call, and
// the code that the artifact and constructorArgs give, from where the method
// checks that argument. Each one gets an entry in scriptBytes, which follows the
// value through aliases, branches and helpers; no other ByteString has one.
func anfBindPreimage(strict *strictCtx, method *ANFMethod, anf *ANFProgram, env map[string]interface{}, constructorArgs []interface{}, scriptBytes map[string][]byte) {
	for _, param := range method.Params {
		slot := anfParamSlot(anf, param.Name)
		preimage := env[slot]
		if param.Type != "SigHashPreimage" || !anfVerifyPreimage(preimage, strict.realCrypto.Sighash[:]) {
			continue
		}
		script, ok := anfScriptCodeScript(anfPreimageField("extractScriptCode", preimage))
		tail := ""
		for _, p := range anf.Properties {
			if !p.Readonly {
				tail = "6a" + anfCheckPreimageState(script, ok, anf, env, strict.methodName, param.Name)
				break
			}
		}
		anfCheckPreimageScript(script, tail, constructorArgs, strict, param.Name)
		strict.preimage = anfToHexBytes(preimage)
		scriptBytes[slot] = strict.preimage
	}
}

// anfCheckPreimageScript refuses unless script is the script of the artifact
// with constructorArgs and the state in tail, from after the OP_CODESEPARATOR
// the method checks its preimage at. An inscription in it is data, not code: it
// is taken over.
func anfCheckPreimageScript(script, tail string, constructorArgs []interface{}, strict *strictCtx, bindingName string) {
	refuse := func(reason string) {
		panic(&AssertionFailureError{MethodName: strict.methodName, BindingName: bindingName, Reason: reason})
	}
	artifact := strict.realCrypto.Artifact
	if artifact == nil {
		refuse("the artifact is needed to compare the preimage's scriptCode with the contract's script")
	}
	expected, err := func() (expected string, err error) {
		// NewRunarContract panics on constructor args the artifact cannot take.
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
		}()
		contract := NewRunarContract(artifact, constructorArgs)
		if inscription := ParseInscriptionEnvelope(script); inscription != nil {
			if _, err := contract.WithInscription(inscription); err != nil {
				return "", err
			}
		}
		return contract.preimageScript(strict.methodName, bindingName, tail)
	}()
	if err != nil {
		refuse(fmt.Sprintf("the contract's script cannot be built: %v", err))
	}
	if !strings.EqualFold(script, expected) {
		refuse("the preimage's scriptCode is not the script of this contract")
	}
}

// anfOtherDigest is why anfCheckSignatureDigest and anfCheckBoundPreimage refuse.
const anfOtherDigest = "a signature covers another digest than the supplied sighash: " +
	"it is checked at another point of the script than the preimage, or has another sighash type"

// anfCheckSignatureDigest: on chain each check hashes the transaction with the
// script from the last OP_CODESEPARATOR on, and a signature brings its own sighash
// type. This mode has one digest: that of the preimage, where the method checks
// it. Refuse a non-empty signature that has another one, before that check or of
// another type. Without a preimage the type is unknown and is not checked.
func anfCheckSignatureDigest(sigs interface{}, strict *strictCtx, bindingName string) {
	list, ok := sigs.([]interface{})
	if !ok {
		list = []interface{}{sigs}
	}
	for _, v := range list {
		sig := anfToHexBytes(v)
		if len(sig) == 0 {
			continue
		}
		strict.signed = true
		if strict.preimage != nil && !(strict.preimageChecked && anfHasSighashType(strict.preimage, sig[len(sig)-1])) {
			panic(&AssertionFailureError{MethodName: strict.methodName, BindingName: bindingName, Reason: anfOtherDigest})
		}
	}
}

// anfHasSighashType: the last four bytes of a BIP-143 preimage are its sighash
// type, little-endian.
func anfHasSighashType(preimage []byte, sighashType byte) bool {
	return bytes.HasSuffix(preimage, []byte{sighashType, 0, 0, 0})
}

// anfCheckBoundPreimage is checkPreimage on chain: false when the hash differs, or
// the sighash type is not the one the script appends to its signature (node, the
// check_preimage value: sighashFlag, default 0x41). bound: the operand is an
// argument that anfBindPreimage compared with the contract's script. Equal bytes
// from elsewhere are not enough: this check may cover another part of it.
func anfCheckBoundPreimage(preimage interface{}, bound bool, strict *strictCtx, bindingName string, node map[string]interface{}) bool {
	refuse := func(reason string) {
		panic(&AssertionFailureError{MethodName: strict.methodName, BindingName: bindingName, Reason: reason})
	}
	if strict.signed {
		refuse(anfOtherDigest)
	}
	if !anfVerifyPreimage(preimage, strict.realCrypto.Sighash[:]) {
		return false
	}
	if !bound {
		refuse("the preimage is not a SigHashPreimage argument of the method, so its scriptCode was not checked")
	}
	sighashType := byte(0x41)
	if flag, ok := node["sighashFlag"]; ok {
		sighashType = byte(anfToBigInt(flag).Int64())
	}
	pre := anfToHexBytes(preimage)
	if !anfHasSighashType(pre, sighashType) {
		return false
	}
	if node["bindingVariant"] == "all" && int32(binary.LittleEndian.Uint32(pre)) <= 1 {
		refuse("the method has @bindingVariant all, so it needs a transaction with nVersion greater than 1")
	}
	strict.preimageChecked = true
	return true
}

// anfCheckPreimageState refuses unless the state section of the script (ok:
// the preimage's scriptCode is well formed), after its last OP_RETURN, is the serialization of the mutable properties the interpreter
// runs with. The whole section is compared: with a variable-length field,
// another state's bytes can end with the caller's. Returns the section.
func anfCheckPreimageState(script string, ok bool, anf *ANFProgram, env map[string]interface{}, methodName, bindingName string) string {
	var fields []StateField
	for _, p := range anf.Properties {
		if !p.Readonly {
			fields = append(fields, StateField{Name: p.Name, Type: p.Type, Index: len(fields)})
		}
	}
	state := func() string {
		// SerializeState panics on a value it cannot encode.
		defer func() {
			if r := recover(); r != nil {
				panic(&AssertionFailureError{MethodName: methodName, BindingName: bindingName,
					Reason: fmt.Sprintf("the current state cannot be serialized: %v", r)})
			}
		}()
		return SerializeState(fields, env)
	}()
	at := FindLastOpReturn(script)
	if !ok || at < 0 || !strings.EqualFold(script[at+2:], state) {
		panic(&AssertionFailureError{MethodName: methodName, BindingName: bindingName,
			Reason: "the preimage's scriptCode does not carry the state the call runs with"})
	}
	return state
}

// ---------------------------------------------------------------------------
// Hash helpers
// ---------------------------------------------------------------------------

func anfHashFn(name string, input interface{}) string {
	h := anfToString(input)
	data, _ := hex.DecodeString(h)

	switch name {
	case "sha256":
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	case "hash256":
		first := sha256.Sum256(data)
		second := sha256.Sum256(first[:])
		return hex.EncodeToString(second[:])
	case "hash160":
		s := sha256.Sum256(data)
		r := ripemd160.New()
		r.Write(s[:])
		return hex.EncodeToString(r.Sum(nil))
	case "ripemd160":
		r := ripemd160.New()
		r.Write(data)
		return hex.EncodeToString(r.Sum(nil))
	}
	return ""
}

// anfSha256Compress refuses exactly what the compiled script refuses (F-114:
// a state that is not 32 bytes or a block that is not 64) with the
// diagnostics every tier shares, then compresses like the script.
func anfSha256Compress(args []interface{}) string {
	arg := func(i int) interface{} {
		if i < len(args) {
			return args[i]
		}
		return nil
	}
	state, _ := hex.DecodeString(anfToString(arg(0)))
	block, _ := hex.DecodeString(anfToString(arg(1)))
	if len(state) != 32 {
		panic(&ScriptOpcodeError{Opcode: "sha256Compress", Message: fmt.Sprintf("state must be 32 bytes, got %d", len(state))})
	}
	if len(block) != 64 {
		panic(&ScriptOpcodeError{Opcode: "sha256Compress", Message: fmt.Sprintf("block must be 64 bytes, got %d", len(block))})
	}
	return hex.EncodeToString([]byte(Sha256Compress(ByteString(state), ByteString(block))))
}

// anfSha256Finalize refuses exactly what the compiled script refuses (F-114
// state size, F-142 remaining length, GK-BUG-013 and F-0389 msgBitLen) with the
// diagnostics every tier shares, then pads and compresses like the script.
// msgBitLen is range-checked here as a big.Int: Sha256Finalize takes an
// int64 and could not represent [2^63, 2^64), which the script accepts.
func anfSha256Finalize(args []interface{}) string {
	arg := func(i int) interface{} {
		if i < len(args) {
			return args[i]
		}
		return nil
	}
	state, _ := hex.DecodeString(anfToString(arg(0)))
	remaining, _ := hex.DecodeString(anfToString(arg(1)))
	bitLen := anfToBigInt(arg(2))
	if len(state) != 32 {
		panic(&ScriptOpcodeError{Opcode: "sha256Finalize", Message: fmt.Sprintf("state must be 32 bytes, got %d", len(state))})
	}
	if len(remaining) > 119 {
		panic(&ScriptOpcodeError{Opcode: "sha256Finalize", Message: fmt.Sprintf("remaining must be 0-119 bytes, got %d", len(remaining))})
	}
	if bitLen.Sign() < 0 || bitLen.BitLen() > 64 {
		panic(&ScriptOpcodeError{Opcode: "sha256Finalize", Message: fmt.Sprintf("msgBitLen must be in [0, 2^64), got %s", bitLen.String())})
	}
	excess := new(big.Int).Sub(bitLen, big.NewInt(int64(len(remaining))*8))
	if excess.Sign() < 0 || new(big.Int).Rem(excess, big.NewInt(512)).Sign() != 0 {
		panic(&ScriptOpcodeError{Opcode: "sha256Finalize", Message: fmt.Sprintf("msgBitLen must be 8 * remaining length plus a multiple of 512, got %s", bitLen.String())})
	}
	blocks := 1
	if len(remaining)+1+8 > 64 {
		blocks = 2
	}
	padded := make([]byte, blocks*64)
	copy(padded, remaining)
	padded[len(remaining)] = 0x80
	binary.BigEndian.PutUint64(padded[len(padded)-8:], bitLen.Uint64())
	s := ByteString(state)
	for i := 0; i < blocks; i++ {
		s = Sha256Compress(s, ByteString(padded[i*64:(i+1)*64]))
	}
	return hex.EncodeToString([]byte(s))
}

// ---------------------------------------------------------------------------
// Numeric helpers
// ---------------------------------------------------------------------------

// anfToBigInt converts an interface{} value to *big.Int.
// Handles *big.Int, float64, string (plain or "42n" format), json.Number, int64, int, bool.
func anfToBigInt(v interface{}) *big.Int {
	switch val := v.(type) {
	case *big.Int:
		return new(big.Int).Set(val)
	case int64:
		return big.NewInt(val)
	case int:
		return big.NewInt(int64(val))
	case float64:
		// JSON numbers arrive as float64
		return big.NewInt(int64(val))
	case bool:
		if val {
			return big.NewInt(1)
		}
		return big.NewInt(0)
	case string:
		s := val
		// Handle "42n" bigint format
		if len(s) > 0 && s[len(s)-1] == 'n' {
			s = s[:len(s)-1]
		}
		n := new(big.Int)
		if _, ok := n.SetString(s, 10); ok {
			return n
		}
		return big.NewInt(0)
	}
	return big.NewInt(0)
}

func anfIsTruthy(v interface{}) bool {
	switch val := v.(type) {
	case bool:
		return val
	case *big.Int:
		return val.Sign() != 0
	case int64:
		return val != 0
	case int:
		return val != 0
	case float64:
		return val != 0
	case string:
		return val != "" && val != "0" && val != "false"
	}
	return false
}

func anfToString(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// isHexString checks whether v is a string that looks like a hex-encoded byte string
// (even length, all hex chars). Returns false for numeric strings and booleans.
func isHexString(v interface{}) bool {
	s, ok := v.(string)
	if !ok || len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// anfToInt extracts an int64 from a JSON value (float64, string, etc.).
func anfToInt(v interface{}) int64 {
	switch val := v.(type) {
	case float64:
		return int64(val)
	case int64:
		return val
	case int:
		return int64(val)
	case string:
		n := new(big.Int)
		s := val
		if len(s) > 0 && s[len(s)-1] == 'n' {
			s = s[:len(s)-1]
		}
		if _, ok := n.SetString(s, 10); ok {
			return n.Int64()
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// Byte encoding helpers
// ---------------------------------------------------------------------------

// anfNum2binHex is `num2bin(n, byteLen)` — exactly what OP_NUM2BIN computes
// (NEW-013).
//
// The order of the two steps below is load-bearing. This used to set the sign
// bit on the last MAGNITUDE byte and pad zeros AFTER it, so num2bin(-1, 2)
// produced 8100 while the script produces 0180. The result is the bytes the SDK
// puts in the call transaction, so the wrong order built continuations the
// deployed script rejects — and six of the seven SDKs shared the mistake, which
// is why tier-vs-tier parity never caught it.
//
// The engine pads FIRST and then puts the sign bit on the new most-significant
// byte.
// anfMinimalNumLen is the byte length of n's minimal script-number encoding.
func anfMinimalNumLen(n *big.Int) int {
	if n.Sign() == 0 {
		return 0
	}
	l := (new(big.Int).Abs(n).BitLen() + 7) / 8
	if new(big.Int).Abs(n).BitLen()%8 == 0 {
		l++ // the top magnitude byte uses bit 7: one more byte for the sign
	}
	return l
}

func anfNum2binHex(n *big.Int, byteLen int) string {
	// 1. Minimal BSV script-number encoding: little-endian magnitude with the
	//    sign in bit 7 of the top byte, growing one byte when magnitude data
	//    already occupies that bit.
	negative := n.Sign() < 0
	abs := new(big.Int).Abs(n)

	var bytes []byte
	for abs.Sign() > 0 {
		b := byte(new(big.Int).And(abs, big.NewInt(0xff)).Int64())
		bytes = append(bytes, b)
		abs.Rsh(abs, 8)
	}
	if len(bytes) > 0 {
		if bytes[len(bytes)-1]&0x80 != 0 {
			if negative {
				bytes = append(bytes, 0x80)
			} else {
				bytes = append(bytes, 0x00)
			}
		} else if negative {
			bytes[len(bytes)-1] |= 0x80
		}
	}

	// 2a. Field too narrow for the value (or a negative width): OP_NUM2BIN
	//     rejects this outright ("impossible encoding"). The only caller
	//     (num2bin / int2str) already refuses it, so this is unreachable today;
	//     a future caller must abort the same way rather than truncate or fall
	//     through to the padding below with a width it cannot honour.
	if byteLen < 0 || len(bytes) > byteLen {
		panic(&ScriptOpcodeError{Opcode: "OP_NUM2BIN", Message: fmt.Sprintf(
			"num2bin(%s, %d): the value needs %d bytes; OP_NUM2BIN aborts on a negative or too-narrow size",
			n.String(), byteLen, len(bytes))})
	}
	// An equal-length encoding is already final and needs no sign-bit move.
	if len(bytes) == byteLen {
		return hex.EncodeToString(bytes)
	}

	// 2b. Padded: lift the sign bit off the magnitude, zero-extend, and
	//     re-apply it to the byte that is now most significant.
	var signBit byte
	if len(bytes) > 0 {
		signBit = bytes[len(bytes)-1] & 0x80
		bytes[len(bytes)-1] &^= 0x80
	}
	for len(bytes) < byteLen {
		bytes = append(bytes, 0x00)
	}
	if signBit != 0 {
		bytes[byteLen-1] |= 0x80
	}

	return hex.EncodeToString(bytes)
}

func anfBin2numBigInt(h string) *big.Int {
	if len(h) == 0 {
		return big.NewInt(0)
	}
	bytes := make([]byte, 0, len(h)/2)
	for i := 0; i+1 < len(h); i += 2 {
		b, err := hex.DecodeString(h[i : i+2])
		if err != nil {
			return big.NewInt(0)
		}
		bytes = append(bytes, b[0])
	}
	if len(bytes) == 0 {
		return big.NewInt(0)
	}

	negative := bytes[len(bytes)-1]&0x80 != 0
	if negative {
		bytes[len(bytes)-1] &= 0x7f
	}

	// Little-endian to big.Int
	result := big.NewInt(0)
	for i := len(bytes) - 1; i >= 0; i-- {
		result.Lsh(result, 8)
		result.Or(result, big.NewInt(int64(bytes[i])))
	}

	if negative {
		result.Neg(result)
	}
	return result
}

// ---------------------------------------------------------------------------
// Script-number bitwise / shift semantics (byte-array ops, NOT numeric)
// ---------------------------------------------------------------------------
//
// OP_AND/OP_OR/OP_XOR/OP_INVERT/OP_LSHIFT/OP_RSHIFT operate on the RAW BYTES
// of the operands' minimal script-number encoding, not on their bigint
// value (spec/opcodes.md). AND/OR/XOR require equal-length operands and
// abort otherwise; shifts treat the byte array as a big-endian bit string
// and preserve its length. These mirror the TS reference's
// scriptNumberBitwise/scriptNumberInvert/scriptNumberShift
// (packages/runar-testing/src/vm/utils.ts) so the interpreter (which models
// values as *big.Int) agrees with the deployed script byte-for-byte.

// anfScriptNumEncode encodes a bigint as a Bitcoin script number
// (little-endian sign-magnitude, sign bit in the MSB of the last byte).
// Zero encodes to the empty byte slice. Mirrors anfBin2numBigInt's decode
// convention below.
func anfScriptNumEncode(n *big.Int) []byte {
	if n.Sign() == 0 {
		return []byte{}
	}

	negative := n.Sign() < 0
	abs := new(big.Int).Abs(n)

	var out []byte
	for abs.Sign() > 0 {
		out = append(out, byte(new(big.Int).And(abs, big.NewInt(0xff)).Int64()))
		abs.Rsh(abs, 8)
	}

	last := out[len(out)-1]
	if last&0x80 != 0 {
		if negative {
			out = append(out, 0x80)
		} else {
			out = append(out, 0x00)
		}
	} else if negative {
		out[len(out)-1] = last | 0x80
	}
	return out
}

// scriptOpcodeName maps a bitwise/shift source operator to the Bitcoin
// Script opcode it lowers to, for ScriptOpcodeError messages.
func scriptOpcodeName(op string) string {
	switch op {
	case "&":
		return "OP_AND"
	case "|":
		return "OP_OR"
	case "^":
		return "OP_XOR"
	case "<<":
		return "OP_LSHIFT"
	case ">>":
		return "OP_RSHIFT"
	}
	return op
}

// anfNumericConsumerOpcode maps a source operator to the Bitcoin Script opcode
// it lowers to, but ONLY for operators that consume their operands as SCRIPT
// NUMBERS. Those opcodes decode with fRequireMinimal=true and abort on a
// non-minimally-encoded operand. Returns "" for every other operator —
// notably the byte-array ops `& | ^ ~` (which take non-minimal bytes and only
// require equal length) and the boolean ops `&& ||` (OP_BOOLAND/OP_BOOLOR read
// truthiness, not a decoded number).
func anfNumericConsumerOpcode(op string) string {
	switch op {
	case "+":
		return "OP_ADD"
	case "-":
		return "OP_SUB"
	case "*":
		return "OP_MUL"
	case "/":
		return "OP_DIV"
	case "%":
		return "OP_MOD"
	case "==", "===":
		return "OP_NUMEQUAL"
	case "!=", "!==":
		return "OP_NUMNOTEQUAL"
	case "<":
		return "OP_LESSTHAN"
	case "<=":
		return "OP_LESSTHANOREQUAL"
	case ">":
		return "OP_GREATERTHAN"
	case ">=":
		return "OP_GREATERTHANOREQUAL"
	}
	return ""
}

// anfUnaryOperandContext names the way a unary op consumes its operand, for
// the abort message. `-` lowers to OP_NEGATE (a script-number decode) and `!`
// to OP_NOT (a numeric truthiness decode); both are fRequireMinimal. `~` is a
// byte op handled on its own path and never reaches here numerically.
func anfUnaryOperandContext(op string) string {
	if op == "!" {
		return "boolean coercion"
	}
	return "numeric operand"
}

// anfAssertMinimalNumericOperand aborts when the operand bound to `name`
// carries threaded stack bytes that are NOT the minimal encoding of its
// decoded value — exactly the condition on which a numeric opcode's
// fRequireMinimal decode fails on chain.
//
// Only bindings produced by a byte-array op appear in `scriptBytes`; every
// other value is minimal on chain, so an absent entry is always fine. The
// check is deliberately confined to the numeric consumers (see
// anfNumericConsumerOpcode): OP_AND/OP_OR/OP_XOR/OP_INVERT and a shift's VALUE
// operand legitimately take non-minimal bytes, so rejecting them here would
// break spends the chain accepts (see
// conformance/fuzz-regressions/entries/2026-07-14-chained-shift-or-nonminimal).
func anfAssertMinimalNumericOperand(
	opcode, name string,
	env map[string]interface{},
	scriptBytes map[string][]byte,
) {
	raw, ok := scriptBytes[name]
	if !ok {
		return
	}
	// The bound preimage is a ByteString; a byte-op result is a *big.Int.
	if _, isNumber := env[name].(*big.Int); !isNumber {
		return
	}
	minimal := anfScriptNumEncode(anfBin2numBigInt(hex.EncodeToString(raw)))
	if bytes.Equal(raw, minimal) {
		return
	}
	panic(&ScriptOpcodeError{
		Opcode: opcode,
		Message: fmt.Sprintf(
			"non-minimally encoded script number (operand bytes %s decode to %s, minimal encoding is %s)",
			hex.EncodeToString(raw),
			anfBin2numBigInt(hex.EncodeToString(raw)),
			hex.EncodeToString(minimal),
		),
	})
}

// anfRabinOperandBytes returns the exact stack bytes of a verifyRabinSig
// operand (X-0044): a numeric value's threaded byte-op bytes when it has them,
// else its minimal Script-number encoding; a ByteString's raw bytes (a
// digit-only hex padding such as "10" is bytes, never decimal).
func anfRabinOperandBytes(name string, env map[string]interface{}, scriptBytes map[string][]byte) []byte {
	if raw, ok := scriptBytes[name]; ok {
		return raw
	}
	v, present := env[name]
	if !present || v == nil {
		panic(&ScriptOpcodeError{Opcode: "verifyRabinSig", Message: fmt.Sprintf("operand %q is not bound", name)})
	}
	// B2 (X-0044 round 2): the operand forms the Go SDK itself accepts as a
	// method argument (sdk_contract.go encodeArg): raw []byte, a hex string or
	// a named string type such as ByteString, a bool, and any Go integer kind
	// or *big.Int (nativeInteger). Anything else used to read as 0 through
	// anfToBigInt; it is refused instead.
	switch x := v.(type) {
	case []byte:
		return x
	case bool:
		if x {
			return []byte{0x01}
		}
		return []byte{}
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.String {
		s := rv.String()
		if anfBigintStringRe.MatchString(s) {
			return anfScriptNumEncode(anfToBigInt(s))
		}
		b, err := hex.DecodeString(s)
		if err != nil {
			panic(&ScriptOpcodeError{Opcode: "verifyRabinSig", Message: fmt.Sprintf("operand %q is not hex-encoded bytes", s)})
		}
		return b
	}
	if n, ok := nativeInteger(v); ok {
		return anfScriptNumEncode(n)
	}
	panic(&ScriptOpcodeError{Opcode: "verifyRabinSig", Message: fmt.Sprintf("unsupported operand of type %T", v)})
}

var anfBigintStringRe = regexp.MustCompile(`^-?[0-9]+n$`)

// anfVerifyRabinSig computes verifyRabinSig as the compiled script does
// (X-0044): (sig^2 + padding) mod n == SHA256(msg) mod n, with sig, padding
// and n read as unsigned little-endian integers of their stack bytes (F-144).
//
// Round 2 (review B1): where the compiled script ABORTS this panics with a
// ScriptOpcodeError, in every mode, instead of answering false. The script
// aborts at exactly two OP_VERIFY gates, in this order (measured on the real
// Spend engine): padding >= 65536 (BUG-010) and sig >= n (F-368; n = 0
// always trips it). Answering false let `!verifyRabinSig(..)` and the
// any-of-N `||` pattern report a spend valid that the chain rejects.
func anfVerifyRabinSig(argNames []string, env map[string]interface{}, scriptBytes map[string][]byte) bool {
	if len(argNames) != 4 {
		panic(&ScriptOpcodeError{Opcode: "verifyRabinSig", Message: fmt.Sprintf("expected 4 operands, got %d", len(argNames))})
	}
	ops := make([][]byte, 4)
	for i, name := range argNames {
		ops[i] = anfRabinOperandBytes(name, env, scriptBytes)
	}
	if leBytesToBigInt(ops[2]).Cmp(big.NewInt(rabinPaddingLimit)) >= 0 {
		panic(&ScriptOpcodeError{Opcode: "OP_VERIFY", Message: "verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)"})
	}
	if leBytesToBigInt(ops[1]).Cmp(leBytesToBigInt(ops[3])) >= 0 {
		panic(&ScriptOpcodeError{Opcode: "OP_VERIFY", Message: "verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)"})
	}
	return rabinVerifyImpl(ops[0], ops[1], ops[2], ops[3])
}

// anfVerifyWOTS computes verifyWOTS (the legacy, non-RFC WOTS+) as the
// compiled script does (F-0712). Where the script ABORTS this panics with a
// ScriptOpcodeError instead of answering false: the public key is OP_SPLIT at
// 32 (a shorter key aborts) and the signature size is pinned to 2144 by
// OP_SIZE / OP_EQUALVERIFY (R-135). Otherwise the verdict is OP_EQUAL of the
// recomputed root against pk[32..], so a key of any other length (at least
// 32) is a plain false, which is what wotsVerifyImpl answers for it.
func anfVerifyWOTS(args []interface{}) bool {
	if len(args) != 3 {
		panic(&ScriptOpcodeError{Opcode: "verifyWOTS", Message: fmt.Sprintf("expected 3 operands, got %d", len(args))})
	}
	names := [3]string{"msg", "sig", "pubkey"}
	ops := make([][]byte, 3)
	for i, v := range args {
		s, ok := v.(string)
		b, err := hex.DecodeString(s)
		if !ok || err != nil {
			panic(&ScriptOpcodeError{Opcode: "verifyWOTS", Message: fmt.Sprintf("verifyWOTS: %s must be hex-encoded bytes", names[i])})
		}
		ops[i] = b
	}
	if len(ops[2]) < wotsN {
		panic(&ScriptOpcodeError{Opcode: "OP_SPLIT", Message: fmt.Sprintf("verifyWOTS: public key is %d bytes, shorter than the 32-byte pubSeed split, the script aborts here (OP_SPLIT)", len(ops[2]))})
	}
	if len(ops[1]) != wotsLen*wotsN {
		panic(&ScriptOpcodeError{Opcode: "OP_EQUALVERIFY", Message: fmt.Sprintf("verifyWOTS: signature is %d bytes, not 2144, the script aborts here (OP_EQUALVERIFY)", len(ops[1]))})
	}
	return wotsVerifyImpl(ops[0], ops[1], ops[2])
}

// anfIsNumericByteOp reports whether a `bin_op` should evaluate through the
// byte-threading path rather than anfEvalBinOp's minimal-operand path. It is
// true exactly when the operator is one of the byte-array ops (& | ^ << >>)
// AND the operands are numeric (not a ByteString: result_type is not 'bytes'
// and the operands are not both hex strings). This mirrors the routing
// anfEvalBinOp already uses to distinguish numeric from ByteString bitwise
// ops, so the byte-threading path replaces exactly the single-op
// anfScriptNumBitwise/anfScriptNumShift calls without changing the
// numeric-vs-bytes classification.
func anfIsNumericByteOp(op, resultType string, left, right interface{}) bool {
	switch op {
	case "&", "|", "^", "<<", ">>":
	default:
		return false
	}
	if resultType == "bytes" {
		return false
	}
	if isHexString(left) && isHexString(right) {
		return false
	}
	return true
}

// The *Bytes helpers operate on RAW stack bytes (the exact byte array a value
// would occupy on the deployed script's stack), NOT a value's minimal
// encoding. This matters for CHAINED expressions: a shift/bitwise result can
// be a non-minimal byte array (e.g. `2 << 8` leaves a 1-byte 0x00), and
// feeding it to a length-sensitive `& | ^`/shift must see that real length to
// agree with the deployed script. The interpreter threads these bytes via a
// per-binding side map (see anfEvalValue); values from other sources are
// minimal on-chain, so their bytes come from anfScriptNumEncode.

// anfAliasScriptBytes carries a binding's raw stack bytes across an ALIAS -- a
// binding whose value IS another binding's slot: the `load_const "@ref:<name>"`
// every local rebind lowers to, an `if` adopting its taken arm's last value, a
// `loop` adopting its body's. Without it a chained length-sensitive op
// re-minimizes the aliased value and disagrees with the deployed script
// (NEW-006). The same holds for update_prop and load_prop (F-0488): stack lowering
// renames or copies the slot in every one of these cases, never an OP_BIN2NUM.
//
// CLEARS when the source has no entry: the alias target is a freshly pushed,
// minimal value, so a stale entry left by an earlier binding of the SAME name
// (`let m0 = 4n ^ 4n; m0 = 300n;`) must not be read as this slot's width.
func anfAliasScriptBytes(scriptBytes map[string][]byte, from, to string) {
	if b, ok := scriptBytes[from]; ok {
		scriptBytes[to] = b
	} else {
		delete(scriptBytes, to)
	}
}

// anfCopyPropertyScriptBytes copies (or clears) the raw stack bytes of every
// property across a helper-call boundary.
func anfCopyPropertyScriptBytes(anf *ANFProgram, from, to map[string][]byte) {
	for _, prop := range anf.Properties {
		if b, ok := from[prop.Name]; ok {
			to[prop.Name] = b
		} else {
			delete(to, prop.Name)
		}
	}
}

// anfScriptNumBitwiseBytes implements OP_AND/OP_OR/OP_XOR on raw stack bytes.
// Panics with *ScriptOpcodeError on operand length mismatch, exactly like the
// on-chain opcodes.
func anfScriptNumBitwiseBytes(op string, av, bv []byte) []byte {
	if len(av) != len(bv) {
		panic(&ScriptOpcodeError{Opcode: scriptOpcodeName(op), Message: "operands must be same length"})
	}
	out := make([]byte, len(av))
	for i := range av {
		switch op {
		case "&":
			out[i] = av[i] & bv[i]
		case "|":
			out[i] = av[i] | bv[i]
		default: // "^"
			out[i] = av[i] ^ bv[i]
		}
	}
	return out
}

// anfScriptNumInvertBytes implements OP_INVERT: flip every bit of the raw
// stack bytes (length-preserving).
func anfScriptNumInvertBytes(av []byte) []byte {
	out := make([]byte, len(av))
	for i := range av {
		out[i] = ^av[i]
	}
	return out
}

// anfScriptNumShiftBytes implements OP_LSHIFT/OP_RSHIFT on raw stack bytes as
// a big-endian bit string, preserving byte length (LSHIFT masks off overflow
// MSBs). `shift` is the numeric shift count — read as a number on-chain, so
// only `val`'s bytes are length-significant. Panics with *ScriptOpcodeError on
// a negative shift count, exactly like the on-chain opcodes.
func anfScriptNumShiftBytes(op string, val []byte, shift *big.Int) []byte {
	if shift.Sign() < 0 {
		panic(&ScriptOpcodeError{Opcode: scriptOpcodeName(op), Message: "negative shift"})
	}
	n := shift.Int64()
	if len(val) == 0 || n == 0 {
		out := make([]byte, len(val))
		copy(out, val)
		return out
	}

	num := new(big.Int)
	for i := 0; i < len(val); i++ {
		num.Lsh(num, 8)
		num.Or(num, big.NewInt(int64(val[i])))
	}

	if op == "<<" {
		bitLen := uint(len(val) * 8)
		num.Lsh(num, uint(n))
		mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), bitLen), big.NewInt(1))
		num.And(num, mask)
	} else {
		num.Rsh(num, uint(n))
	}

	out := make([]byte, len(val))
	for i := len(val) - 1; i >= 0; i-- {
		out[i] = byte(new(big.Int).And(num, big.NewInt(0xff)).Int64())
		num.Rsh(num, 8)
	}
	return out
}

// anfScriptNumBitwise implements OP_AND/OP_OR/OP_XOR on two script-number-
// valued bigints (minimal operands). Panics with *ScriptOpcodeError on
// operand length mismatch, exactly like the on-chain opcodes. Used by
// anfEvalBinOp's single-op path; the interpreter's chained path uses
// anfScriptNumBitwiseBytes directly so it can thread non-minimal intermediates.
func anfScriptNumBitwise(op string, a, b *big.Int) *big.Int {
	out := anfScriptNumBitwiseBytes(op, anfScriptNumEncode(a), anfScriptNumEncode(b))
	return anfBin2numBigInt(hex.EncodeToString(out))
}

// anfScriptNumInvert implements OP_INVERT: flip every bit of the operand's
// minimal script-number bytes.
func anfScriptNumInvert(a *big.Int) *big.Int {
	out := anfScriptNumInvertBytes(anfScriptNumEncode(a))
	return anfBin2numBigInt(hex.EncodeToString(out))
}

// anfScriptNumShift implements OP_LSHIFT/OP_RSHIFT: shift the operand's
// minimal bytes as a big-endian bit string, preserving byte length (LSHIFT
// masks off overflow MSBs). Panics with *ScriptOpcodeError on a negative shift
// count, exactly like the on-chain opcodes.
func anfScriptNumShift(op string, a, shift *big.Int) *big.Int {
	out := anfScriptNumShiftBytes(op, anfScriptNumEncode(a), shift)
	return anfBin2numBigInt(hex.EncodeToString(out))
}

// ---------------------------------------------------------------------------
// ANF JSON helpers
// ---------------------------------------------------------------------------

// anfGetStringSlice extracts a []string from a JSON array ([]interface{}).
func anfGetStringSlice(v interface{}) []string {
	arr, ok := v.([]interface{})
	if !ok {
		return nil
	}
	result := make([]string, len(arr))
	for i, item := range arr {
		result[i], _ = item.(string)
	}
	return result
}

// anfGetBindings extracts []ANFBinding from a JSON array of binding objects.
func anfGetBindings(v interface{}) []ANFBinding {
	arr, ok := v.([]interface{})
	if !ok {
		return nil
	}
	bindings := make([]ANFBinding, 0, len(arr))
	for _, item := range arr {
		obj, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := obj["name"].(string)
		val, _ := obj["value"].(map[string]interface{})
		bindings = append(bindings, ANFBinding{
			Name:  name,
			Value: val,
		})
	}
	return bindings
}

// buildNamedArgs maps user-visible ABI params to their resolved argument values
// by name. This produces the named-args map that ComputeNewState expects.
func buildNamedArgs(userParams []ABIParam, resolvedArgs []interface{}) map[string]interface{} {
	named := make(map[string]interface{})
	for i, param := range userParams {
		if i < len(resolvedArgs) {
			named[param.Name] = resolvedArgs[i]
		}
	}
	return named
}
