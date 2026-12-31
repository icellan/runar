package compiler

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/icellan/runar/compilers/go/codegen"
	"github.com/icellan/runar/compilers/go/frontend"
	"github.com/icellan/runar/compilers/go/ir"
)

// buildTimestamp returns the artifact build time as an RFC 3339 string. When
// SOURCE_DATE_EPOCH is set (the reproducible-builds standard, a Unix seconds
// value), that instant is used so byte-identical inputs yield byte-identical
// artifacts across machines and runs; otherwise the current wall-clock time.
func buildTimestamp() string {
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(sec, 0).UTC().Format(time.RFC3339)
		}
	}
	return time.Now().UTC().Format(time.RFC3339)
}

// ---------------------------------------------------------------------------
// Artifact types — mirrors the TypeScript RunarArtifact schema
// ---------------------------------------------------------------------------

// ABIFixedArray describes the fixed-array shape of a grouped ABI
// parameter or state field. `ElementType` is the immediate child type
// (possibly itself a nested `FixedArray<...>` string); `SyntheticNames`
// is the flat leaf list in declaration order so the SDK can walk
// linearly when flattening or regrouping array values.
type ABIFixedArray struct {
	ElementType    string   `json:"elementType"`
	Length         int      `json:"length"`
	SyntheticNames []string `json:"syntheticNames"`
}

// ABIParam describes a parameter in the ABI.
type ABIParam struct {
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	FixedArray *ABIFixedArray `json:"fixedArray,omitempty"`
}

// ABIConstructor describes the constructor ABI.
type ABIConstructor struct {
	Params []ABIParam `json:"params"`
}

// ABIMethod describes a method in the ABI.
type ABIMethod struct {
	Name       string     `json:"name"`
	Params     []ABIParam `json:"params"`
	IsPublic   bool       `json:"isPublic"`
	IsTerminal *bool      `json:"isTerminal,omitempty"`
	// UsesCodePart: unlocking script is prefixed with _codePart (issue #100).
	UsesCodePart *bool `json:"usesCodePart,omitempty"`
	// SigHashType: the BIP-143 sighash type this method's preimage/covenant is
	// built under (from a `@sighash` directive, issue #123), e.g. 0x43 for
	// SINGLE|FORKID. Absent = default ALL|FORKID (0x41); the SDK falls back to
	// 0x41 so existing artifacts are unchanged.
	SigHashType *int `json:"sigHashType,omitempty"`
	// BindingVariant is "all" when the method checks its preimage with the
	// `@bindingVariant all` construction, which only a transaction with nVersion
	// > 1 can satisfy, so the SDK builds version 2 (F-0901). Empty = the default.
	BindingVariant string `json:"bindingVariant,omitempty"`
}

// ABI describes the contract's public interface.
type ABI struct {
	Constructor ABIConstructor `json:"constructor"`
	Methods     []ABIMethod    `json:"methods"`
}

// StateField describes a stateful contract field.
type StateField struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Index int    `json:"index"`
	// CtorParamIndex (F-0182) is the position in abi.constructor.params of the
	// argument that seeds this field at deploy: its position among the
	// deploy-time properties (no InitialValue), the leaves of one FixedArray
	// counted once (see ctorParamIndexOf). Present exactly when InitialValue is absent.
	// Index is a declaration position that counts initialized properties, so
	// it is not a constructor-argument position.
	CtorParamIndex *int           `json:"ctorParamIndex,omitempty"`
	InitialValue   interface{}    `json:"initialValue,omitempty"`
	FixedArray     *ABIFixedArray `json:"fixedArray,omitempty"`
}

// MarshalJSON writes the initial value as ir.InitialValueToJSON does (F-0290).
func (f StateField) MarshalJSON() ([]byte, error) {
	type stateFieldAlias StateField
	a := stateFieldAlias(f)
	a.InitialValue = ir.InitialValueToJSON(a.InitialValue)
	return json.Marshal(a)
}

// ConstructorSlot records a constructor parameter placeholder in the compiled script.
type ConstructorSlot = codegen.ConstructorSlot

// CodeSepIndexSlot records a codeSepIndex placeholder in the compiled script.
type CodeSepIndexSlot = codegen.CodeSepIndexSlot

// CodePartLenSlot is re-exported from codegen (N-051).
type CodePartLenSlot = codegen.CodePartLenSlot

// SourceMapping is re-exported from codegen.
type SourceMapping = codegen.SourceMapping

// RawScriptSpan is re-exported from codegen (N-151).
type RawScriptSpan = codegen.RawScriptSpan

// SourceMap holds the source-level debug mappings (opcode index -> source location).
type SourceMap struct {
	Mappings []SourceMapping `json:"mappings"`
}

// IRDebug holds optional IR snapshots for debugging / conformance checking.
type IRDebug struct {
	ANF   *ir.ANFProgram        `json:"anf,omitempty"`
	Stack []codegen.StackMethod `json:"stack,omitempty"`
}

// Groth16WAMeta records metadata about a witness-assisted Groth16 verifier
// artifact produced by `runarc groth16-wa`. It lets downstream consumers
// sanity-check that the baked-in VK matches what they expect without having
// to re-derive anything from the script bytes.
type Groth16WAMeta struct {
	// NumPubInputs is the number of public inputs the Groth16 circuit was
	// parameterised with. Matches `vk.numPubInputs` from the input JSON.
	NumPubInputs int `json:"numPubInputs"`

	// VKDigest is the SHA-256 hex of the RAW bytes of the source VK JSON
	// file (not a canonical form). It is a pure reproducibility marker:
	// if two artifacts have the same VKDigest, they were compiled from
	// byte-identical VK files. It is NOT a cryptographic commitment to
	// the VK semantics and should not be used for anything load-bearing.
	VKDigest string `json:"vkDigest"`

	// PublicInputs are the public-input scalars pinned into the locking
	// script at compile time, as decimal strings. The emitted verifier
	// asserts the spender's witness-supplied scalars equal these, and
	// recomputes prepared_inputs from them on-chain. They are what makes
	// the artifact a verifier for a SPECIFIC statement rather than for
	// "some statement the spender chose".
	PublicInputs []string `json:"publicInputs,omitempty"`
}

// Artifact is the final compiled output of a Rúnar compiler.
type Artifact struct {
	Version              string             `json:"version"`
	CompilerVersion      string             `json:"compilerVersion"`
	ContractName         string             `json:"contractName"`
	ParentClass          string             `json:"parentClass,omitempty"`
	ABI                  ABI                `json:"abi"`
	Script               string             `json:"script"`
	ASM                  string             `json:"asm"`
	StateFields          []StateField       `json:"stateFields,omitempty"`
	ConstructorSlots     []ConstructorSlot  `json:"constructorSlots,omitempty"`
	CodeSepIndexSlots    []CodeSepIndexSlot `json:"codeSepIndexSlots,omitempty"`
	CodePartLenSlots     []CodePartLenSlot  `json:"codePartLenSlots,omitempty"`
	CodeSeparatorIndex   *int               `json:"codeSeparatorIndex,omitempty"`
	CodeSeparatorIndices []int              `json:"codeSeparatorIndices,omitempty"`
	RawScriptSpans       []RawScriptSpan    `json:"rawScriptSpans,omitempty"`
	PqPubKeyParams       []PqPubKeyParam    `json:"pqPubKeyParams,omitempty"`   // PQ-F1
	ScriptCodeParams     []ScriptCodeParam  `json:"scriptCodeParams,omitempty"` // F-0204
	ScriptCodePaths      []ScriptCodePath   `json:"scriptCodePaths,omitempty"`  // F-0204
	BuildTimestamp       string             `json:"buildTimestamp"`
	ANF                  *ir.ANFProgram     `json:"anf,omitempty"`
	SourceMapData        *SourceMap         `json:"sourceMap,omitempty"`
	IR                   *IRDebug           `json:"ir,omitempty"`

	// Groth16WA is populated only for artifacts produced by the
	// `runarc groth16-wa` backend. Nil for normal Rúnar contract
	// compilations. See Groth16WAMeta for field semantics.
	Groth16WA *Groth16WAMeta `json:"groth16WA,omitempty"`

	// UnsoundPrimitives names every builtin in this script that the project
	// itself does not claim is sound (R-062 / CL-BUG-105). Part of the shared
	// artifact schema, read by every SDK's deploy gate.
	//
	// F-007: this compiler no longer sets it. The only such builtin was
	// `verifySP1FRI`, and compiling it is now always refused, so no artifact
	// this compiler emits can reach it. The field stays for schema parity and
	// so artifacts from older compilers still round-trip; the SDK gates keep
	// refusing those.
	//
	// `omitempty`: an artifact that reaches no unsound primitive is unchanged,
	// byte for byte, from before this field existed.
	UnsoundPrimitives []string `json:"unsoundPrimitives,omitempty"`

	// LeanCertificate records the zero-compiler-axiom Lean 4 proof certificate
	// attached by `--verify-lean` / `--verify-lean-direct`.
	LeanCertificate *LeanCertificate `json:"leanCertificate,omitempty"`
}

// LeanCertificate records the Lean 4 proof certificate emitted by `runarVerify`.
type LeanCertificate struct {
	Theorem           string `json:"theorem"`
	Deployment        string `json:"deployment"`
	Fold              string `json:"fold"`
	CompilerAxioms    int    `json:"compilerAxioms"`
	NativeDecideInTCB bool   `json:"nativeDecideInTCB"`
	ScriptSha256      string `json:"scriptSha256,omitempty"`
}

const (
	schemaVersion   = "runar-v1.0.0-rc.1"
	compilerVersion = "1.0.0-rc.1-go"
)

// ---------------------------------------------------------------------------
// Compilation pipeline
// ---------------------------------------------------------------------------

// CompileFromIR reads an ANF IR JSON file and compiles it to a Rúnar artifact.
func CompileFromIR(irPath string, opts ...CompileOptions) (*Artifact, error) {
	program, err := ir.LoadIR(irPath)
	if err != nil {
		return nil, fmt.Errorf("loading IR: %w", err)
	}

	return compileFromProgram(program, true, disableFoldForIRInput(opts)...)
}

// CompileFromIRBytes compiles from raw ANF IR JSON bytes.
func CompileFromIRBytes(data []byte, opts ...CompileOptions) (*Artifact, error) {
	program, err := ir.LoadIRFromBytes(data)
	if err != nil {
		return nil, fmt.Errorf("loading IR: %w", err)
	}

	return compileFromProgram(program, true, disableFoldForIRInput(opts)...)
}

// disableFoldForIRInput forces the ANF constant-folding pass off when the
// compiler is fed already-lowered ANF IR (the `--ir` path). The ANF fold is a
// source-pipeline optimization; re-running it on pre-lowered IR rewrites
// `bin_op`s to constants but leaves the now-dead operand bindings in place
// (FoldConstants intentionally does no dead-binding elimination — see
// frontend/constant_fold.go:574), which the stack-lowering then emits as
// wasteful push+drop sequences. The result diverges from both the fold-OFF
// goldens and the Zig tier, whose `compileFromIR` never folds IR input
// (compilers/zig/src/main.zig:226). Forcing fold off here makes the IR path
// byte-identical to the goldens across all tiers. Constant folding is still
// exercised on the source path (CompileFromSource).
func disableFoldForIRInput(opts []CompileOptions) []CompileOptions {
	o := mergeOptions(opts)
	o.DisableConstantFolding = true
	return []CompileOptions{o}
}

// buildLowerOptions turns CompileOptions into the codegen options pass 5 needs.
//
// R-162: there were three copies of this wiring and they had drifted. The two
// *WithResult copies set SP1FriParams only, so CompileOptions.Groth16WAVKey was
// silently dropped and the contract was refused with "no Groth16WAConfig was
// supplied" — naming the option the caller had supplied. One function now, so
// every entry point lowers with the same options.
//
// Mode 3: when Groth16WAVKey is set, load the SP1 vk.json and build the
// codegen.Groth16Config that the stack-lowering preamble emitter consumes. The
// compiler package can import bn254witness (which already imports codegen for
// the NAF table); the codegen package cannot, so the loading happens here.
//
// SP1FriParams nil falls back to codegen.DefaultSP1FriParams() (the validated
// PoC tuple). Use `compiler.SP1FriPreset(name)` for the canonical presets.
func buildLowerOptions(o CompileOptions) (codegen.LowerToStackOptions, error) {
	var lowerOpts codegen.LowerToStackOptions
	if o.Groth16WAVKey != "" {
		cfg, err := loadGroth16WAConfig(o.Groth16WAVKey)
		if err != nil {
			return lowerOpts, fmt.Errorf("loading Groth16WAVKey %q: %w", o.Groth16WAVKey, err)
		}
		lowerOpts.Groth16WAConfig = &cfg
	}
	if o.SP1FriParams != nil {
		lowerOpts.SP1FriParams = o.SP1FriParams
	}
	return lowerOpts, nil
}

// typeCheckOptions builds the frontend TypeCheckOptions for o. R2-MSM-UNBOUND:
// the typecheck refuses a method calling assertGroth16WitnessAssistedWithMSM()
// whose statement is not bound, and slots pinned in the vk.json help bind it, so
// the vk.json is read here (and again by buildLowerOptions for codegen).
func typeCheckOptions(o CompileOptions) (frontend.TypeCheckOptions, error) {
	var tco frontend.TypeCheckOptions
	if o.Groth16WAVKey != "" {
		cfg, err := loadGroth16WAConfig(o.Groth16WAVKey)
		if err != nil {
			return tco, fmt.Errorf("loading Groth16WAVKey %q: %w", o.Groth16WAVKey, err)
		}
		tco.Groth16WAPinnedSlots = cfg.PinnedSlots()
	}
	return tco, nil
}

// TypeCheckOptionsFor returns the frontend TypeCheckOptions a compile with o
// type-checks under. runar.CompileCheckWithGroth16VK uses it so its frontend
// check reads the vk.json the same way --groth16-wa-vk does.
func TypeCheckOptionsFor(o CompileOptions) (frontend.TypeCheckOptions, error) {
	return typeCheckOptions(o)
}

// CompileFromProgram compiles a parsed ANF program to a Rúnar artifact.
//
// F-0090: the program is held to the IR loader's rules first (ir.ValidateProgram),
// so a caller-built program is refused exactly as the same program read from an
// IR file is. The IR-file and source entry points call compileFromProgram
// directly: the loader has already run these rules, and the source path's ANF
// comes from this tier's own frontend.
func CompileFromProgram(program *ir.ANFProgram, opts ...CompileOptions) (*Artifact, error) {
	if err := ir.ValidateProgram(program); err != nil {
		return nil, err
	}
	return compileFromProgram(program, true, opts...)
}

// checkProgramRules is the ANF-level refusal gate every entry point that
// compiles a contract to a script must run before stack lowering.
// F-0101: it used to live inline in compileFromProgram only, so the
// *WithResult entry points (the playground's path) never ran it and compiled
// contracts `runar-go --source` refuses.
func checkProgramRules(program *ir.ANFProgram) error {
	// R-012 / F-007: the IR entry points never run frontend.Validate, so the
	// verifySP1FRI refusal has to be re-asserted here against the ANF
	// observable. Unconditional: the verifier is not implemented for v1.
	// See sp1_fri_ir_guard.go.
	if err := guardUnsoundSP1FriIR(program); err != nil {
		return err
	}

	// F-0159 / F-0160: any ANF binding that stack lowering would send to the
	// bn254Pairing or bn254MultiPairing3 builtin arm, refused before fold/DCE
	// so a dead call is refused too. The source path already refused it in
	// the typechecker.
	if err := checkIRNoBn254Pairing(program); err != nil {
		return err
	}

	// F-0173: a method_call must name a private method (or getStateScript);
	// see ir/method_call_targets.go. After F-0159 / F-0160 so a method_call
	// spelling of those builtins keeps its own, more specific diagnostic.
	if err := ir.AssertMethodCallTargets(program); err != nil {
		return err
	}

	// F-004: re-assert the validator rules that decide covenant vs
	// anyone-can-spend (terminal assert, no readonly writes) on the ANF.
	// See ir_frontend_rules.go.
	return checkIRFrontendRules(program)
}

// checkIRNoBn254Pairing mirrors how codegen/stack.go resolves a binding to the
// bn254Pairing builtin:
//   - `call` with func bn254Pairing: lowerCall never consults private methods,
//     so it always reaches the builtin;
//   - `method_call` with method bn254Pairing: lowerMethodCall inlines a
//     PRIVATE (non-public, non-constructor) method of that name if one exists,
//     and otherwise falls through to lowerCall whatever the object is.
//
// So a contract with a private method literally named bn254Pairing keeps
// calling it through method_call.
//
// F-0160 applies the same resolution to bn254MultiPairing3, whatever the
// argument count.
var refusedBN254Builtins = map[string]string{
	"bn254Pairing":       codegen.BN254PairingRefusal,
	"bn254MultiPairing3": codegen.BN254MultiPairing3Refusal,
}

func checkIRNoBn254Pairing(program *ir.ANFProgram) error {
	privateShadow := map[string]bool{}
	for i := range program.Methods {
		m := &program.Methods[i]
		if _, refused := refusedBN254Builtins[m.Name]; refused && !m.IsPublic {
			privateShadow[m.Name] = true
		}
	}
	for i := range program.Methods {
		if err := walkIRBindings(program.Methods[i].Body, func(v *ir.ANFValue) error {
			if msg, ok := refusedBN254Builtins[v.Func]; ok && v.Kind == "call" {
				return errors.New(msg)
			}
			if msg, ok := refusedBN254Builtins[v.Method]; ok && v.Kind == "method_call" && !privateShadow[v.Method] {
				return errors.New(msg)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// compileFromProgram runs passes 4.25 to 6. irInput: the program did not come
// from this tier's frontend, so the --ir rule that needs the lowered ANF applies.
func compileFromProgram(program *ir.ANFProgram, irInput bool, opts ...CompileOptions) (*Artifact, error) {
	o := mergeOptions(opts)

	// F-223: applyConstructorArgs below mutates Properties slice elements in
	// place (program.Properties[i].InitialValue = v, see options.go). Clone
	// the program first so baking never mutates the caller's own
	// *ir.ANFProgram — a caller that loads a program once and calls
	// CompileFromProgram on it twice (e.g. with different ConstructorArgs)
	// would otherwise see the second call's bake leak backward into the
	// object it still holds. Mirrors FoldConstants' own copy-on-write below
	// and the Rust tier's compile_from_program_with_options, which clones
	// its &ir::ANFProgram borrow for the same reason.
	clonedProgram := *program
	clonedProgram.Properties = append([]ir.ANFProperty(nil), program.Properties...)
	program = &clonedProgram

	if err := checkProgramRules(program); err != nil {
		return nil, err
	}

	// Bake constructor args into ANF properties.
	if errs := applyConstructorArgs(program, o.ConstructorArgs); len(errs) > 0 {
		return nil, fmt.Errorf("applyConstructorArgs: %s", strings.Join(errs, "; "))
	}

	// Pass 4.25: Constant folding (on by default)
	if !o.DisableConstantFolding {
		program = frontend.FoldConstantsAndPrune(program)
	}

	// EC optimization — algebraic simplification of EC calls.
	// Delegates internally to frontend/dce.go for dead-binding cleanup
	// after any EC rewrite (see eliminateDeadBindings in anf_optimize.go).
	if !o.DisableEcOptimizer {
		program = frontend.OptimizeEC(program)
	}

	lowerOpts, err := buildLowerOptions(o)
	if err != nil {
		return nil, err
	}

	// Pass 5: Stack lowering
	stackMethods, err := codegen.LowerToStack(program, lowerOpts)
	if err != nil {
		return nil, fmt.Errorf("stack lowering: %w", err)
	}
	// F-0408: no PubKey parameter is copied while its width gate is left out.
	if irInput {
		if err := codegen.CheckIRPubKeyWidthGates(program); err != nil {
			return nil, err
		}
		// F-0987: no local stands in for a property.
		if err := ir.AssertIRLocalNames(program); err != nil {
			return nil, err
		}
		if err := ir.AssertIRMethodCallObjects(program); err != nil {
			return nil, err
		}
		// S5: no property write is missing from its if's results.
		if err := ir.AssertIRIfResults(program); err != nil {
			return nil, err
		}
	}

	// Peephole optimization — runs on Stack IR before emission.
	if !o.DisablePeephole {
		for i := range stackMethods {
			stackMethods[i].Ops = codegen.OptimizeStackOps(stackMethods[i].Ops)
		}
	}

	// Pass 6: Emit
	emitResult, err := codegen.Emit(stackMethods)
	if err != nil {
		return nil, fmt.Errorf("emit: %w", err)
	}

	artifact, err := assembleArtifact(program, emitResult.ScriptHex, emitResult.ScriptAsm, emitResult.ConstructorSlots, emitResult.CodeSepIndexSlots, emitResult.CodePartLenSlots, emitResult.CodeSeparatorIndex, emitResult.CodeSeparatorIndices, emitResult.SourceMap, emitResult.RawScriptSpans, stackMethods, o)
	if err != nil {
		return nil, err
	}
	return artifact, nil
}

// assembleArtifact builds the final output artifact from the compilation products.
func assembleArtifact(program *ir.ANFProgram, scriptHex, scriptAsm string, constructorSlots []ConstructorSlot, codeSepIndexSlots []CodeSepIndexSlot, codePartLenSlots []CodePartLenSlot, codeSeparatorIndex int, codeSeparatorIndices []int, sourceMap []codegen.SourceMapping, rawScriptSpans []RawScriptSpan, stackMethods []codegen.StackMethod, opts CompileOptions) (*Artifact, error) {
	// ---------------------------------------------------------------------
	// Build ABI
	// ---------------------------------------------------------------------
	// Build constructor params, excluding properties with initializers
	// (properties with default values are not constructor parameters).
	// Run the entries through the iterative synthetic-array regrouper so
	// that expanded FixedArray siblings collapse back into a single
	// logical parameter for the user-facing ABI.
	var ctorEntries []regroupEntry
	for i, prop := range program.Properties {
		if prop.InitialValue != nil {
			continue
		}
		ctorEntries = append(ctorEntries, regroupEntry{
			name:  prop.Name,
			typ:   prop.Type,
			chain: append([]ir.ANFSyntheticArrayLevel(nil), prop.SyntheticArrayChain...),
			index: i,
		})
	}
	regroupedCtor, err := regroupSyntheticRuns(ctorEntries)
	if err != nil {
		return nil, err
	}
	constructorParams := []ABIParam{}
	for _, e := range regroupedCtor {
		p := ABIParam{Name: e.name, Type: e.typ}
		if e.fixedArray != nil {
			p.FixedArray = e.fixedArray
		}
		constructorParams = append(constructorParams, p)
	}

	// Build state fields for stateful contracts.
	// Index = declaration position among ALL (expanded) properties, initialized
	// ones included; ordering only. The constructor-argument position is
	// CtorParamIndex (F-0182), set below.
	var stateEntries []regroupEntry
	for i, prop := range program.Properties {
		if prop.Readonly {
			continue
		}
		stateEntries = append(stateEntries, regroupEntry{
			name:         prop.Name,
			typ:          prop.Type,
			chain:        append([]ir.ANFSyntheticArrayLevel(nil), prop.SyntheticArrayChain...),
			initialValue: prop.InitialValue,
			index:        i,
		})
	}
	regroupedState, err := regroupSyntheticRuns(stateEntries)
	if err != nil {
		return nil, err
	}
	var stateFields []StateField
	for _, e := range regroupedState {
		sf := StateField{
			Name:  e.name,
			Type:  e.typ,
			Index: e.index,
		}
		if e.initialValue != nil {
			sf.InitialValue = e.initialValue
		} else {
			cpi := ctorParamIndexOf(program.Properties, e.index)
			sf.CtorParamIndex = &cpi
		}
		if e.fixedArray != nil {
			sf.FixedArray = e.fixedArray
		}
		stateFields = append(stateFields, sf)
	}

	// N-139: statefulness follows parentClass (the TS reference rule for
	// isTerminal and anf), so a StatefulSmartContract with zero mutable fields
	// keeps both. An IR input without parentClass falls back to stateFields
	// (the loader already requires parentClass for any mutable property).
	isStateful := len(stateFields) > 0
	if program.ParentClass != "" {
		isStateful = program.ParentClass == "StatefulSmartContract"
	}
	// Build method ABIs (exclude constructor — it's in abi.constructor, not methods)
	methods := BuildABIMethods(program, stackMethods, isStateful)

	// Only include codeSeparatorIndex when an OP_CODESEPARATOR was emitted (index >= 0)
	var csIndex *int
	if codeSeparatorIndex >= 0 {
		v := codeSeparatorIndex
		csIndex = &v
	}
	// Only include codeSeparatorIndices when non-empty
	var csIndices []int
	if len(codeSeparatorIndices) > 0 {
		csIndices = codeSeparatorIndices
	}

	artifact := &Artifact{
		Version:         schemaVersion,
		CompilerVersion: compilerVersion,
		ContractName:    program.ContractName,
		ParentClass:     program.ParentClass,
		ABI: ABI{
			Constructor: ABIConstructor{Params: constructorParams},
			Methods:     methods,
		},
		Script:               scriptHex,
		ASM:                  scriptAsm,
		StateFields:          stateFields,
		ConstructorSlots:     constructorSlots,
		CodeSepIndexSlots:    codeSepIndexSlots,
		CodePartLenSlots:     codePartLenSlots,
		CodeSeparatorIndex:   csIndex,
		CodeSeparatorIndices: csIndices,
		RawScriptSpans:       rawScriptSpans, // N-151: omitempty, matching the TS assembler
		BuildTimestamp:       buildTimestamp(),
	}

	// PQ-F1: constructor params that are a post-quantum verifier's public key.
	ctorNames := make([]string, len(constructorParams))
	for i, p := range constructorParams {
		ctorNames[i] = p.Name
	}
	artifact.PqPubKeyParams = pqPubKeyParams(program, ctorNames)
	artifact.ScriptCodeParams, artifact.ScriptCodePaths = scriptCodeParams(program, len(codeSeparatorIndices))

	// Always include ANF IR for stateful contracts — the SDK uses it
	// to auto-compute state transitions without requiring manual newState.
	if isStateful {
		artifact.ANF = program
	}

	// Optional source map
	if opts.IncludeSourceMap && len(sourceMap) > 0 {
		artifact.SourceMapData = &SourceMap{Mappings: sourceMap}
	}

	// Optional IR snapshots
	if opts.IncludeIR {
		artifact.IR = &IRDebug{
			ANF:   program,
			Stack: stackMethods,
		}
	}

	return artifact, nil
}

// CompileFromSource compiles a .runar.ts source file through all passes to a Rúnar artifact.
//
// Warning-severity validator diagnostics are dropped on the floor: this
// signature has nowhere to put them. A caller that wants to surface them —
// the CLI does — must call CompileFromSourceCollectingWarnings instead.
func CompileFromSource(sourcePath string, opts ...CompileOptions) (*Artifact, error) {
	artifact, _, err := CompileFromSourceCollectingWarnings(sourcePath, opts...)
	return artifact, err
}

// CompileFromSourceCollectingWarnings is CompileFromSource, plus the
// warning-severity validator diagnostics CompileFromSource has to discard.
//
// CL-BUG-104: `main.go` called CompileFromSource, so every warning the
// validator produced died inside the compile call and the contract author got
// silence. Error handling here is unchanged — same messages, same
// stop-at-first-failure semantics — the only addition is the second return
// value.
func CompileFromSourceCollectingWarnings(sourcePath string, opts ...CompileOptions) (*Artifact, []frontend.Diagnostic, error) {
	o := mergeOptions(opts)
	if err := rejectUnsupportedStopAfterPassOptions(o); err != nil {
		return nil, nil, err
	}

	source, err := os.ReadFile(sourcePath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading source file: %w", err)
	}

	// Pass 1: Parse
	parseResult := frontend.ParseSource(source, sourcePath)
	if len(parseResult.Errors) > 0 {
		return nil, nil, fmt.Errorf("parse errors:\n  %s", strings.Join(parseResult.ErrorStrings(), "\n  "))
	}
	if parseResult.Contract == nil {
		return nil, nil, fmt.Errorf("no contract found in %s", sourcePath)
	}

	// Pass 2: Validate
	validResult := frontend.Validate(parseResult.Contract)
	if len(validResult.Errors) > 0 {
		return nil, nil, fmt.Errorf("validation errors:\n  %s", strings.Join(validResult.ErrorStrings(), "\n  "))
	}
	warnings := validResult.Warnings

	// Pass 3: Type check
	tcOpts, err := typeCheckOptions(o)
	if err != nil {
		return nil, nil, err
	}
	tcResult := frontend.TypeCheckWithOptions(parseResult.Contract, tcOpts)
	if len(tcResult.Errors) > 0 {
		return nil, nil, fmt.Errorf("type check errors:\n  %s", strings.Join(tcResult.ErrorStrings(), "\n  "))
	}

	// Pass 3b: Expand FixedArray properties into scalar siblings.
	// Runs after typecheck and before ANF lowering; downstream passes
	// see only scalar properties and direct-access / dispatch-chain
	// expressions, so no further FixedArray plumbing is required in
	// ANF, stack, or emit.
	// D25: a bound contract gains its hidden spent-outpoint state field here
	// (after typecheck, so user-facing arity rules never see it).
	expandResult := frontend.ExpandFixedArrays(frontend.InjectContinuationBinding(parseResult.Contract))
	if len(expandResult.Errors) > 0 {
		return nil, nil, fmt.Errorf("expand-fixed-arrays errors:\n  %s", strings.Join(diagStrings(expandResult.Errors), "\n  "))
	}
	expandedContract := expandResult.Contract

	// Pass 4: ANF lowering (recover from panics)
	program, err := lowerToANFRecovering(expandedContract)
	if err != nil {
		return nil, nil, err
	}

	// Feed into existing compilation pipeline (passes 4.25+). o was merged
	// (and checked for ParseOnly/ValidateOnly/TypecheckOnly) at the top of
	// this function.

	// R-162 divergence (3), in the other direction: the issue-#109 embedAlways
	// DCE notice ran ONLY in the *WithResult paths, so the API whose entire
	// purpose is collecting warnings emitted none of these.
	warnings = append(warnings, frontend.CollectEmbedAlwaysDCEWarnings(expandedContract, program)...)

	artifact, err := compileFromProgram(program, false, o)
	if err != nil {
		return nil, nil, err
	}
	return artifact, warnings, nil
}

// ParseAndValidateOnlyResult is the result of `ParseAndValidateOnly`. `Err`
// is non-nil iff the parser or validator emitted any error-severity
// diagnostics.
type ParseAndValidateOnlyResult struct {
	Err error

	// Warnings holds the warning-severity validator diagnostics. CL-BUG-104:
	// the CLI had no way to reach them, so `--parse-only` ran the validator
	// and then threw away everything it had to say.
	Warnings []frontend.Diagnostic
}

// ParseAndValidateOnly runs Pass 1 (parse, dispatched by file extension) and
// Pass 2 (validate) and returns. Used by the conformance runner's
// `--parser-only` mode to assert universal frontend coverage without paying
// for typecheck / ANF / stack / emit.
func ParseAndValidateOnly(source []byte, sourcePath string) ParseAndValidateOnlyResult {
	parseResult := frontend.ParseSource(source, sourcePath)
	if len(parseResult.Errors) > 0 {
		return ParseAndValidateOnlyResult{
			Err: fmt.Errorf("parse errors:\n  %s", strings.Join(parseResult.ErrorStrings(), "\n  ")),
		}
	}
	if parseResult.Contract == nil {
		return ParseAndValidateOnlyResult{
			Err: fmt.Errorf("no contract found in %s", sourcePath),
		}
	}
	validResult := frontend.Validate(parseResult.Contract)
	if len(validResult.Errors) > 0 {
		return ParseAndValidateOnlyResult{
			Err: fmt.Errorf("validation errors:\n  %s", strings.Join(validResult.ErrorStrings(), "\n  ")),
		}
	}
	return ParseAndValidateOnlyResult{Err: nil, Warnings: validResult.Warnings}
}

// N-194: ParseOnly / ValidateOnly / TypecheckOnly are honored only by
// CompileFromSourceStrWithResult (and CompileFromSourceWithResult), which
// collect diagnostics into a CompileResult and can represent "stopped
// successfully after an earlier pass, no artifact yet" as a value.
//
// CompileFromSourceCollectingWarnings and CompileSourceToIRCollectingWarnings
// (and their thin wrappers CompileFromSource / CompileSourceToIR) cannot
// represent that outcome — there is no value to put in the *Artifact /
// *ir.ANFProgram return slot after stopping before it exists. Before this
// fix they never checked these fields and ran every later pass anyway, so
// whether the option did anything depended on which entry point the caller
// happened to call rather than on the option itself (the same gap F-217
// fixed in the Rust tier's sibling APIs). Reject explicitly instead, before
// any pass runs, and name the dedicated API that does honor it.
func rejectUnsupportedStopAfterPassOptions(o CompileOptions) error {
	var set []string
	if o.ParseOnly {
		set = append(set, "ParseOnly")
	}
	if o.ValidateOnly {
		set = append(set, "ValidateOnly")
	}
	if o.TypecheckOnly {
		set = append(set, "TypecheckOnly")
	}
	if len(set) == 0 {
		return nil
	}
	return fmt.Errorf(
		"CompileOptions.%s is not supported by this API: it would stop before an artifact "+
			"or ANF program exists, and this API has no way to return a value for that. Use "+
			"CompileFromSourceStrWithResult (or CompileFromSourceWithResult), which honors this "+
			"option and reports partial success via CompileResult.",
		strings.Join(set, " / "))
}

// diagStrings renders a diagnostic slice as a list of error messages for
// `fmt.Errorf` consumption.
func diagStrings(diags []frontend.Diagnostic) []string {
	out := make([]string, len(diags))
	for i, d := range diags {
		out[i] = d.Message
	}
	return out
}

// CompileSourceToIR runs passes 1-4 on a .runar.ts source file and returns the ANF program.
//
// Warning-severity diagnostics are discarded; CompileSourceToIRCollectingWarnings
// returns them.
func CompileSourceToIR(sourcePath string, opts ...CompileOptions) (*ir.ANFProgram, error) {
	program, _, err := CompileSourceToIRCollectingWarnings(sourcePath, opts...)
	return program, err
}

// CompileSourceToIRCollectingWarnings is CompileSourceToIR plus the warnings
// CompileFromSourceCollectingWarnings reports: the validator's warnings and
// the issue-#109 embedAlways DCE notice, computed from the same
// (expanded contract, freshly lowered program) pair.
//
// F-220: `--emit-ir` used CompileSourceToIR, so every warning (the H2
// locktime-bypass advisory among them) was dropped on that path.
func CompileSourceToIRCollectingWarnings(sourcePath string, opts ...CompileOptions) (*ir.ANFProgram, []frontend.Diagnostic, error) {
	o := mergeOptions(opts)
	if err := rejectUnsupportedStopAfterPassOptions(o); err != nil {
		return nil, nil, err
	}

	source, err := os.ReadFile(sourcePath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading source file: %w", err)
	}

	parseResult := frontend.ParseSource(source, sourcePath)
	if len(parseResult.Errors) > 0 {
		return nil, nil, fmt.Errorf("parse errors:\n  %s", strings.Join(parseResult.ErrorStrings(), "\n  "))
	}
	if parseResult.Contract == nil {
		return nil, nil, fmt.Errorf("no contract found in %s", sourcePath)
	}

	validResult := frontend.Validate(parseResult.Contract)
	if len(validResult.Errors) > 0 {
		return nil, nil, fmt.Errorf("validation errors:\n  %s", strings.Join(validResult.ErrorStrings(), "\n  "))
	}
	warnings := validResult.Warnings

	tcOpts, err := typeCheckOptions(o)
	if err != nil {
		return nil, nil, err
	}
	tcResult := frontend.TypeCheckWithOptions(parseResult.Contract, tcOpts)
	if len(tcResult.Errors) > 0 {
		return nil, nil, fmt.Errorf("type check errors:\n  %s", strings.Join(tcResult.ErrorStrings(), "\n  "))
	}

	// D25: a bound contract gains its hidden spent-outpoint state field here
	// (after typecheck, so user-facing arity rules never see it).
	expandResult := frontend.ExpandFixedArrays(frontend.InjectContinuationBinding(parseResult.Contract))
	if len(expandResult.Errors) > 0 {
		return nil, nil, fmt.Errorf("expand-fixed-arrays errors:\n  %s", strings.Join(diagStrings(expandResult.Errors), "\n  "))
	}

	// Pass 4: ANF lowering (recover from panics)
	program, err := lowerToANFRecovering(expandResult.Contract)
	if err != nil {
		return nil, nil, err
	}
	// Terminal-loop parity: the same terminal-assert rule CompileFromProgram
	// applies before emitting hex, so --emit-ir refuses what --hex refuses
	// (and what the other six tiers refuse right after ANF lowering).
	for i := range program.Methods {
		if err := checkIRTerminalAssert(&program.Methods[i]); err != nil {
			return nil, nil, err
		}
	}
	warnings = append(warnings, frontend.CollectEmbedAlwaysDCEWarnings(expandResult.Contract, program)...)

	// o was merged (and checked for ParseOnly/ValidateOnly/TypecheckOnly) at
	// the top of this function.
	// Pass 4.25: Constant folding (on by default)
	if !o.DisableConstantFolding {
		program = frontend.FoldConstantsAndPrune(program)
	}

	if !o.DisableEcOptimizer {
		program = frontend.OptimizeEC(program)
	}
	return program, warnings, nil
}

// ---------------------------------------------------------------------------
// CompileResult — rich compilation output (mirrors TypeScript CompileResult)
// ---------------------------------------------------------------------------

// CompileResult holds the full result of a compilation pipeline run.
// Unlike CompileFromSource (which returns (*Artifact, error) and stops at first
// error), CompileResult collects ALL diagnostics from ALL passes and returns
// partial results (contract AST, ANF IR) as they become available.
type CompileResult struct {
	// Contract is the parsed AST (available after pass 1 — parse).
	Contract *frontend.ContractNode

	// ANF is the A-Normal Form IR (available after pass 4 — ANF lowering).
	ANF *ir.ANFProgram

	// Diagnostics contains ALL diagnostics from ALL passes (errors + warnings).
	Diagnostics []frontend.Diagnostic

	// Success is true only if there are no error-severity diagnostics.
	Success bool

	// Artifact is the final compiled output (available if compilation succeeds).
	Artifact *Artifact

	// ScriptHex is the hex-encoded Bitcoin Script (available if compilation succeeds).
	ScriptHex string

	// ScriptAsm is the human-readable ASM (available if compilation succeeds).
	ScriptAsm string
}

// lowerToANFRecovering runs pass 4 (ANF lowering) under a recover, converting a
// panic into an ordinary error carrying the original message.
//
// Pass 4 panics deliberately: it is how the lowering pass refuses a construct it
// must not emit (e.g. a conditional that both declares outputs and merges two or
// more locals, which used to compile to an unspendable script). Passes 5 and 6
// already trap their panics; without this wrapper a pass-4 refusal escaped the
// compiler as an unrecovered panic + stack trace instead of a diagnostic.
// The "anf lowering panic: " prefix mirrors the "stack lowering panic: " /
// "emit panic: " wording used by the pass-5 / pass-6 recovers.
func lowerToANFRecovering(contract *frontend.ContractNode) (program *ir.ANFProgram, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("anf lowering panic: %v", r)
		}
	}()
	return frontend.LowerToANF(contract), nil
}

// hasErrors returns true if any diagnostic has error severity.
func hasErrors(diagnostics []frontend.Diagnostic) bool {
	for _, d := range diagnostics {
		if d.Severity == frontend.SeverityError {
			return true
		}
	}
	return false
}

// CompileFromSourceWithResult compiles a source file through all passes,
// collecting ALL diagnostics from ALL passes and returning partial results.
// Unlike CompileFromSource, this function never returns an error — all errors
// are captured in the returned CompileResult.Diagnostics slice.
//
// R-162: this used to be 165 lines duplicated from CompileFromSourceStrWithResult,
// differing only in where the bytes came from — and the two copies had drifted.
// It now reads the file and delegates, so there is one body to keep correct.
func CompileFromSourceWithResult(sourcePath string, opts ...CompileOptions) *CompileResult {
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		return &CompileResult{Diagnostics: []frontend.Diagnostic{frontend.MakeDiagnostic(
			fmt.Sprintf("reading source file: %s", err),
			frontend.SeverityError,
			nil,
		)}}
	}
	return CompileFromSourceStrWithResult(string(source), sourcePath, opts...)
}

// CompileFromSourceStrWithResult compiles a source string through all passes,
// collecting ALL diagnostics. The fileName parameter determines which parser to use.
func CompileFromSourceStrWithResult(source string, fileName string, opts ...CompileOptions) *CompileResult {
	result := &CompileResult{}
	o := mergeOptions(opts)

	// Pass 1: Parse
	parseResult := frontend.ParseSource([]byte(source), fileName)
	result.Diagnostics = append(result.Diagnostics, parseResult.Errors...)
	result.Contract = parseResult.Contract

	if hasErrors(result.Diagnostics) || result.Contract == nil {
		if result.Contract == nil && !hasErrors(result.Diagnostics) {
			result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
				fmt.Sprintf("no contract found in %s", fileName),
				frontend.SeverityError,
				nil,
			))
		}
		return result
	}

	if o.ParseOnly {
		result.Success = !hasErrors(result.Diagnostics)
		return result
	}

	// Pass 2: Validate
	validResult := frontend.Validate(result.Contract)
	result.Diagnostics = append(result.Diagnostics, validResult.Errors...)
	result.Diagnostics = append(result.Diagnostics, validResult.Warnings...)

	if hasErrors(result.Diagnostics) {
		return result
	}

	if o.ValidateOnly {
		result.Success = !hasErrors(result.Diagnostics)
		return result
	}

	// Pass 3: Type check
	tcOpts, tcOptErr := typeCheckOptions(o)
	if tcOptErr != nil {
		result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
			tcOptErr.Error(), frontend.SeverityError, nil))
		return result
	}
	tcResult := frontend.TypeCheckWithOptions(result.Contract, tcOpts)
	result.Diagnostics = append(result.Diagnostics, tcResult.Errors...)

	if hasErrors(result.Diagnostics) {
		return result
	}

	if o.TypecheckOnly {
		result.Success = !hasErrors(result.Diagnostics)
		return result
	}

	// Pass 3b: Expand FixedArray properties.
	// D25: inject the hidden spent-outpoint field of a bound contract.
	expandResult := frontend.ExpandFixedArrays(frontend.InjectContinuationBinding(result.Contract))
	result.Diagnostics = append(result.Diagnostics, expandResult.Errors...)
	if hasErrors(result.Diagnostics) {
		return result
	}
	result.Contract = expandResult.Contract

	// Pass 4: ANF lowering (recover from panics)
	anfProgram, anfErr := lowerToANFRecovering(result.Contract)
	if anfErr != nil {
		result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
			anfErr.Error(),
			frontend.SeverityError,
			nil,
		))
		return result
	}
	result.ANF = anfProgram

	// F-0101: the same ANF refusal gate compileFromProgram runs (SP1 FRI
	// guard + checkIRFrontendRules), in the same place: after lowering and
	// before constructor args are baked. Without it this path compiled
	// contracts the CLI refuses (an unpinned D26 locktime gate in a bare-called
	// helper; a terminal stateful method with no assert).
	if err := checkProgramRules(result.ANF); err != nil {
		result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
			err.Error(), frontend.SeverityError, nil))
		return result
	}

	// Bake constructor args into ANF properties.
	if errs := applyConstructorArgs(result.ANF, o.ConstructorArgs); len(errs) > 0 {
		for _, msg := range errs {
			result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
				msg, frontend.SeverityError, nil))
		}
		return result
	}

	// Pass 4.25: Constant folding (on by default)
	if !o.DisableConstantFolding {
		result.ANF = frontend.FoldConstantsAndPrune(result.ANF)
	}

	// Pass 4.5: EC optimization
	if !o.DisableEcOptimizer {
		result.ANF = frontend.OptimizeEC(result.ANF)
	}

	// Issue #109: warn when DCE strips an un-annotated readonly field. Computed
	// from the post-lowering ANF (the surviving load_prop set), mirroring the TS
	// reference's collectReferencedProps(optimizedAnf) placement.
	result.Diagnostics = append(result.Diagnostics,
		frontend.CollectEmbedAlwaysDCEWarnings(result.Contract, result.ANF)...)

	// Pass 5: Stack lowering (recover from panics)
	var stackMethods []codegen.StackMethod
	func() {
		defer func() {
			if r := recover(); r != nil {
				result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
					fmt.Sprintf("stack lowering panic: %v", r),
					frontend.SeverityError,
					nil,
				))
			}
		}()
		var stackErr error
		// R-162: build the SAME lowering options CompileFromProgram builds.
		// This used to set SP1FriParams only, so a caller who supplied
		// CompileOptions.Groth16WAVKey was told to supply the option they had
		// just supplied.
		lowerOpts, optErr := buildLowerOptions(o)
		if optErr != nil {
			result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
				optErr.Error(), frontend.SeverityError, nil))
			return
		}
		stackMethods, stackErr = codegen.LowerToStack(result.ANF, lowerOpts)
		if stackErr != nil {
			result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
				fmt.Sprintf("stack lowering: %s", stackErr),
				frontend.SeverityError,
				nil,
			))
		}
	}()

	if hasErrors(result.Diagnostics) {
		return result
	}

	// Peephole optimization
	if !o.DisablePeephole {
		for i := range stackMethods {
			stackMethods[i].Ops = codegen.OptimizeStackOps(stackMethods[i].Ops)
		}
	}

	// Pass 6: Emit (recover from panics)
	func() {
		defer func() {
			if r := recover(); r != nil {
				result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
					fmt.Sprintf("emit panic: %v", r),
					frontend.SeverityError,
					nil,
				))
			}
		}()
		emitResult, emitErr := codegen.Emit(stackMethods)
		if emitErr != nil {
			result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
				fmt.Sprintf("emit: %s", emitErr),
				frontend.SeverityError,
				nil,
			))
			return
		}

		artifact, aerr := assembleArtifact(result.ANF, emitResult.ScriptHex, emitResult.ScriptAsm, emitResult.ConstructorSlots, emitResult.CodeSepIndexSlots, emitResult.CodePartLenSlots, emitResult.CodeSeparatorIndex, emitResult.CodeSeparatorIndices, emitResult.SourceMap, emitResult.RawScriptSpans, stackMethods, o)
		if aerr != nil {
			result.Diagnostics = append(result.Diagnostics, frontend.MakeDiagnostic(
				aerr.Error(),
				frontend.SeverityError,
				nil,
			))
			return
		}
		result.Artifact = artifact
		result.ScriptHex = emitResult.ScriptHex
		result.ScriptAsm = emitResult.ScriptAsm
	}()

	result.Success = !hasErrors(result.Diagnostics)
	return result
}

// ArtifactToJSON serialises an artifact to pretty-printed JSON.
func ArtifactToJSON(artifact *Artifact) ([]byte, error) {
	return json.MarshalIndent(artifact, "", "  ")
}

// BuildABIMethods derives the artifact's method ABIs from the lowered program:
// params (N-360 @local names trimmed), a non-default sighash mode (#123, and
// the D25 SIGHASH_SINGLE default), isTerminal and usesCodePart. Exported so a
// caller that assembles its own artifact (the integration helpers) uses the
// same rule instead of a copy that drifts.
func BuildABIMethods(program *ir.ANFProgram, stackMethods []codegen.StackMethod, isStateful bool) []ABIMethod {
	var methods []ABIMethod
	for _, method := range program.Methods {
		if method.Name == "constructor" {
			continue
		}
		params := make([]ABIParam, len(method.Params))
		for j, p := range method.Params {
			// N-360: a reassigned property-named public param is bound in the
			// ANF under its `<name>@local` slot; the ABI keeps the source name
			// the caller passes.
			name := p.Name
			if method.IsPublic {
				name = strings.TrimSuffix(name, "@local")
			}
			params[j] = ABIParam{Name: name, Type: p.Type}
		}
		m := ABIMethod{
			Name:     method.Name,
			Params:   params,
			IsPublic: method.IsPublic,
		}
		// Issue #123: carry a non-default @sighash mode into the ABI so the SDK
		// builds the BIP-143 preimage under the same flags the covenant expects.
		// Omitted for the default (0x41) → existing artifacts are byte-identical.
		if method.IsPublic && method.SigHashType != nil && *method.SigHashType != frontend.SighashDefault {
			v := *method.SigHashType
			m.SigHashType = &v
		}
		if method.IsPublic && usesAllVariant(program, method.Body, map[string]bool{}) {
			m.BindingVariant = "all"
		}
		// For stateful contracts, mark public methods without _changePKH as terminal
		if isStateful && method.IsPublic {
			hasChange := false
			for _, p := range method.Params {
				if p.Name == "_changePKH" {
					hasChange = true
					break
				}
			}
			// N-038: a SIGHASH_SINGLE method continues the contract without
			// declaring _changePKH (the change output is not committed), so
			// its continuation is read from the method body instead.
			if !hasChange && method.SigHashType != nil && (*method.SigHashType&0x1f) == 0x03 {
				hasChange, _, _ = scaffoldShape(program, &method)
			}
			if !hasChange {
				t := true
				m.IsTerminal = &t
			}
		}
		// Propagate the authoritative _codePart decision from stack-lowering
		// into the ABI so the SDK supplies _codePart for terminal var-length
		// reads (issue #100).
		for i := range stackMethods {
			if stackMethods[i].Name == method.Name && stackMethods[i].UsesCodePart {
				u := true
				m.UsesCodePart = &u
				break
			}
		}
		methods = append(methods, m)
	}
	return methods
}

// usesAllVariant reports whether a check_preimage in body, or in a private
// helper it calls, has the `@bindingVariant all` construction (F-0901).
func usesAllVariant(program *ir.ANFProgram, body []ir.ANFBinding, seen map[string]bool) bool {
	for _, b := range body {
		v := b.Value
		switch v.Kind {
		case "check_preimage":
			if v.BindingVariant == "all" {
				return true
			}
		case "if":
			if usesAllVariant(program, v.Then, seen) || usesAllVariant(program, v.Else, seen) {
				return true
			}
		case "loop":
			if usesAllVariant(program, v.Body, seen) {
				return true
			}
		case "method_call":
			if seen[v.Method] {
				continue
			}
			seen[v.Method] = true
			for i := range program.Methods {
				h := &program.Methods[i]
				if h.Name == v.Method && !h.IsPublic && usesAllVariant(program, h.Body, seen) {
					return true
				}
			}
		}
	}
	return false
}

// ctorParamIndexOf (F-0182) is the abi.constructor.params position of the
// argument that seeds the property at index: the deploy-time properties
// (no InitialValue) declared before it, counting the expanded leaves of one
// FixedArray (consecutive properties whose outermost chain level names the
// same base) as ONE grouped parameter. No source frontend makes a FixedArray
// deploy-time, so the grouping only matters for a hand-built IR.
func ctorParamIndexOf(props []ir.ANFProperty, index int) int {
	base := func(j int) string {
		if len(props[j].SyntheticArrayChain) == 0 {
			return ""
		}
		return props[j].SyntheticArrayChain[0].Base
	}
	n := 0
	for j := 0; j < index; j++ {
		if props[j].InitialValue != nil {
			continue
		}
		if b := base(j); b != "" && j > 0 && props[j-1].InitialValue == nil && base(j-1) == b {
			continue
		}
		n++
	}
	return n
}

// CtorParamIndexFor (F-0182) returns the ctorParamIndex the artifact
// assembler gives the state field for the ANF property named name: nil when
// the property has an InitialValue (or does not exist), otherwise its
// abi.constructor.params position. Exported so tools that assemble an SDK
// artifact by hand (integration/go/helpers) reuse the assembler's rule
// instead of re-deriving it.
func CtorParamIndexFor(program *ir.ANFProgram, name string) *int {
	for i, p := range program.Properties {
		if p.Name != name {
			continue
		}
		if p.InitialValue != nil {
			return nil
		}
		cpi := ctorParamIndexOf(program.Properties, i)
		return &cpi
	}
	return nil
}
