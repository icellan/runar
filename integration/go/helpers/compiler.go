package helpers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/icellan/runar/compilers/go/codegen"
	"github.com/icellan/runar/compilers/go/compiler"
	"github.com/icellan/runar/compilers/go/frontend"
	"github.com/icellan/runar/compilers/go/ir"
	runar "github.com/icellan/runar/packages/runar-go"
)

// Artifact mirrors the compiler's Artifact type.
type Artifact struct {
	ContractName     string
	Script           string
	ASM              string
	ConstructorSlots []codegen.ConstructorSlot
	ABI              ABI
}

// ABI describes the contract's public interface.
type ABI struct {
	Methods []ABIMethod
}

// ABIMethod describes a method in the ABI.
type ABIMethod struct {
	Name     string
	IsPublic bool
}

// projectRoot returns the absolute path to the project root.
func projectRoot() string {
	_, thisFile, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(thisFile), "..", "..", "..")
}

// CompileContract compiles a .runar.ts source file with constructor args injected.
func CompileContract(sourcePath string, constructorArgs map[string]interface{}) (*Artifact, error) {
	absPath := filepath.Join(projectRoot(), sourcePath)
	source, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("reading source: %w", err)
	}

	parseResult := frontend.ParseSource(source, absPath)
	if len(parseResult.Errors) > 0 {
		return nil, fmt.Errorf("parse errors: %v", parseResult.Errors)
	}
	if parseResult.Contract == nil {
		return nil, fmt.Errorf("no contract found in %s", absPath)
	}

	validResult := frontend.Validate(parseResult.Contract)
	if len(validResult.Errors) > 0 {
		return nil, fmt.Errorf("validation errors: %v", validResult.Errors)
	}

	tcResult := frontend.TypeCheck(parseResult.Contract)
	if len(tcResult.Errors) > 0 {
		return nil, fmt.Errorf("type check errors: %v", tcResult.Errors)
	}

	// F-0722: pass 3b, as the shipped compiler runs it (after typecheck, before
	// ANF lowering); without it a FixedArray property is lowered as a byte blob.
	expandResult := frontend.ExpandFixedArrays(frontend.InjectContinuationBinding(parseResult.Contract))
	if len(expandResult.Errors) > 0 {
		return nil, fmt.Errorf("expand-fixed-arrays errors: %v", expandResult.Errors)
	}
	program := frontend.LowerToANF(expandResult.Contract)

	// Inject constructor args (must use index to modify in place)
	for i := range program.Properties {
		if val, ok := constructorArgs[program.Properties[i].Name]; ok {
			switch v := val.(type) {
			case string:
				program.Properties[i].InitialValue = v
			case float64:
				program.Properties[i].InitialValue = v
			case int64:
				program.Properties[i].InitialValue = float64(v)
			case int:
				program.Properties[i].InitialValue = float64(v)
			case *big.Int:
				program.Properties[i].InitialValue = v
			case []byte:
				program.Properties[i].InitialValue = v
			default:
				return nil, fmt.Errorf("unsupported constructor arg type for %s: %T", program.Properties[i].Name, val)
			}
		}
	}

	return compileFromProgram(program)
}

// optimizeANF runs the same ANF passes the shipped Go compiler applies before
// stack lowering (see compilers/go/compiler/compiler.go CompileFromProgram):
// constant folding (fold-ON, the compiler default) followed by the EC
// optimizer, which also performs dead-binding elimination. The integration
// helper previously skipped both, so its output diverged from the bytes a Go
// user actually deploys (TS-BUG-001). Compiling always happens from source
// here (parse → LowerToANF), never from pre-lowered `--ir` input, so folding
// is unconditionally correct — matching the compiler's source path.
func optimizeANF(program *ir.ANFProgram) *ir.ANFProgram {
	program = frontend.FoldConstantsAndPrune(program)
	program = frontend.OptimizeEC(program)
	return program
}

func compileFromProgram(program *ir.ANFProgram) (*Artifact, error) {
	program = optimizeANF(program)

	stackMethods, err := codegen.LowerToStack(program)
	if err != nil {
		return nil, fmt.Errorf("stack lowering: %w", err)
	}

	for i := range stackMethods {
		stackMethods[i].Ops = codegen.OptimizeStackOps(stackMethods[i].Ops)
	}

	emitResult, err := codegen.Emit(stackMethods)
	if err != nil {
		return nil, fmt.Errorf("emit: %w", err)
	}

	methods := make([]ABIMethod, len(program.Methods))
	for i, m := range program.Methods {
		methods[i] = ABIMethod{Name: m.Name, IsPublic: m.IsPublic}
	}

	_ = time.Now() // suppress unused import

	return &Artifact{
		ContractName:     program.ContractName,
		Script:           emitResult.ScriptHex,
		ASM:              emitResult.ScriptAsm,
		ConstructorSlots: emitResult.ConstructorSlots,
		ABI:              ABI{Methods: methods},
	}, nil
}

// CompileToSDKArtifactAbs compiles a source file at an absolute path and
// returns a runar.RunarArtifact suitable for use with RunarContract.
// Use this when the contract source is outside the Rúnar project tree.
func CompileToSDKArtifactAbs(absPath string) (*runar.RunarArtifact, error) {
	return compileToSDKArtifact(absPath)
}

// CompileToSDKArtifactWithGroth16WAVKey compiles a Mode 3 stateful contract
// (one whose method body calls runar.AssertGroth16WitnessAssistedWithMSM) by
// supplying the SP1-format Groth16 verifying key path that the codegen will
// load and bake into the witness-assisted verifier preamble. The resulting
// artifact is otherwise a standard SDK artifact and can be deployed and
// called via RunarContract just like any other.
//
// vkAbsPath must be an absolute path to a vk.json file matching the schema
// in tests/vectors/sp1/v6.0.0/README.md.
func CompileToSDKArtifactWithGroth16WAVKey(sourcePath string, vkAbsPath string) (*runar.RunarArtifact, error) {
	absPath := filepath.Join(projectRoot(), sourcePath)
	return compileToSDKArtifactWithOptions(absPath, vkAbsPath)
}

// CompileToSDKArtifactAbsWithGroth16WAVKey is the absolute-path variant of
// CompileToSDKArtifactWithGroth16WAVKey. Use this when the contract source
// lives outside the Rúnar project tree (e.g. bsv-evm's
// pkg/covenant/contracts/rollup_groth16_wa.runar.go).
func CompileToSDKArtifactAbsWithGroth16WAVKey(absSourcePath string, vkAbsPath string) (*runar.RunarArtifact, error) {
	return compileToSDKArtifactWithOptions(absSourcePath, vkAbsPath)
}

// CompileToSDKArtifact compiles a source file relative to the Rúnar project
// root and returns a runar.RunarArtifact suitable for use with RunarContract.
func CompileToSDKArtifact(sourcePath string, constructorArgs map[string]interface{}) (*runar.RunarArtifact, error) {
	absPath := filepath.Join(projectRoot(), sourcePath)
	return compileToSDKArtifact(absPath)
}

func compileToSDKArtifact(absPath string) (*runar.RunarArtifact, error) {
	return compileToSDKArtifactWithOptions(absPath, "")
}

// compileToSDKArtifactWithOptions is the worker behind both compileToSDKArtifact
// and CompileToSDKArtifactWithGroth16WAVKey. When groth16WAVKey is non-empty,
// the codegen pass is given a LowerToStackOptions with the loaded VK so the
// witness-assisted Groth16 verifier preamble emitter has access to it.
func compileToSDKArtifactWithOptions(absPath, groth16WAVKey string) (*runar.RunarArtifact, error) {
	// F-0722: this used to hand-roll parse → ... → emit and assemble its own
	// artifact, which skipped pass 3b (ExpandFixedArrays) and the compiler's own
	// artifact assembly, so FixedArray contracts compiled to different bytes
	// (or failed). It now delegates to the shipped compiler entry point and
	// converts the artifact through its JSON form, exactly as downstream
	// consumers load a compiled artifact. Constructor arguments are
	// deliberately not baked in: the compiler emits placeholder opcodes and
	// ConstructorSlots, and RunarContract.buildCodeScript splices the values at
	// deploy time (baking them here AND splicing would append them twice).
	art, err := compiler.CompileFromSource(absPath, compiler.CompileOptions{Groth16WAVKey: groth16WAVKey})
	if err != nil {
		return nil, err
	}
	return sdkArtifactFromCompiler(art)
}

// sdkArtifactFromCompiler converts the compiler's artifact to the SDK type via
// the artifact JSON (the two packages declare separate types with the same
// wire shape), so every field crosses.
func sdkArtifactFromCompiler(art *compiler.Artifact) (*runar.RunarArtifact, error) {
	jsonBytes, err := compiler.ArtifactToJSON(art)
	if err != nil {
		return nil, fmt.Errorf("serializing compiler artifact: %w", err)
	}
	var out runar.RunarArtifact
	if err := json.Unmarshal(jsonBytes, &out); err != nil {
		return nil, fmt.Errorf("decoding compiler artifact: %w", err)
	}
	return &out, nil
}

// CompileContract2 is like CompileContract but takes source as a string.
func CompileContract2(source, fileName string, constructorArgs map[string]interface{}) (*Artifact, error) {
	parseResult := frontend.ParseSource([]byte(source), fileName)
	if len(parseResult.Errors) > 0 {
		return nil, fmt.Errorf("parse errors: %v", parseResult.Errors)
	}
	if parseResult.Contract == nil {
		return nil, fmt.Errorf("no contract found in %s", fileName)
	}

	validResult := frontend.Validate(parseResult.Contract)
	if len(validResult.Errors) > 0 {
		return nil, fmt.Errorf("validation errors: %v", validResult.Errors)
	}

	tcResult := frontend.TypeCheck(parseResult.Contract)
	if len(tcResult.Errors) > 0 {
		return nil, fmt.Errorf("type check errors: %v", tcResult.Errors)
	}

	// F-0722: pass 3b, as in CompileContract.
	expandResult := frontend.ExpandFixedArrays(frontend.InjectContinuationBinding(parseResult.Contract))
	if len(expandResult.Errors) > 0 {
		return nil, fmt.Errorf("expand-fixed-arrays errors: %v", expandResult.Errors)
	}
	program := frontend.LowerToANF(expandResult.Contract)

	for i := range program.Properties {
		if val, ok := constructorArgs[program.Properties[i].Name]; ok {
			switch v := val.(type) {
			case string:
				program.Properties[i].InitialValue = v
			case float64:
				program.Properties[i].InitialValue = v
			case int64:
				program.Properties[i].InitialValue = float64(v)
			case int:
				program.Properties[i].InitialValue = float64(v)
			case *big.Int:
				program.Properties[i].InitialValue = v
			case []byte:
				program.Properties[i].InitialValue = v
			default:
				return nil, fmt.Errorf("unsupported constructor arg type for %s: %T", program.Properties[i].Name, val)
			}
		}
	}

	return compileFromProgram(program)
}

// CompileSourceStringToSDKArtifact compiles a source string to an SDK artifact.
// Unlike CompileContract2, it does NOT inject InitialValue — the SDK's
// RunarContract.buildCodeScript splices values via ConstructorSlots at deploy time.
func CompileSourceStringToSDKArtifact(source, fileName string, constructorArgs map[string]interface{}) (*runar.RunarArtifact, error) {
	// F-0722: delegates to the shipped compiler (see compileToSDKArtifactWithOptions).
	res := compiler.CompileFromSourceStrWithResult(source, fileName)
	if !res.Success || res.Artifact == nil {
		return nil, fmt.Errorf("compile errors: %v", res.Diagnostics)
	}
	return sdkArtifactFromCompiler(res.Artifact)
}

// AstTypeName extracts the type name string from a frontend.TypeNode.
// sdkABIMethods converts compiler.BuildABIMethods' result to the SDK type.
func sdkABIMethods(program *ir.ANFProgram, stackMethods []codegen.StackMethod) ([]runar.ABIMethod, error) {
	isStateful := program.ParentClass == "StatefulSmartContract"
	raw, err := json.Marshal(compiler.BuildABIMethods(program, stackMethods, isStateful))
	if err != nil {
		return nil, fmt.Errorf("abi: %w", err)
	}
	var out []runar.ABIMethod
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("abi: %w", err)
	}
	return out, nil
}

// appendHiddenStateFields adds the mutable ANF properties the AST walk cannot
// see: the D25 _spentOutpointHash that LowerToANF injects for a mixed
// contract. Index is the property position, as for every other state field.
func appendHiddenStateFields(fields []runar.StateField, program *ir.ANFProgram) []runar.StateField {
	have := make(map[string]bool, len(fields))
	for _, f := range fields {
		have[f.Name] = true
	}
	for i, p := range program.Properties {
		if p.Readonly || have[p.Name] || p.Name != frontend.TwinBindingField {
			continue
		}
		fields = append(fields, runar.StateField{Name: p.Name, Type: p.Type, Index: i, InitialValue: p.InitialValue,
			CtorParamIndex: compiler.CtorParamIndexFor(program, p.Name)})
	}
	return fields
}

func AstTypeName(t frontend.TypeNode) string {
	switch v := t.(type) {
	case frontend.PrimitiveType:
		return v.Name
	case frontend.FixedArrayType:
		return fmt.Sprintf("FixedArray<%s,%d>", AstTypeName(v.Element), v.Length)
	case frontend.CustomType:
		return v.Name
	default:
		return "bigint"
	}
}

// ---------------------------------------------------------------------------
// IR → SDK ANF conversion
// ---------------------------------------------------------------------------

// ConvertIRANFToSDK converts the compiler's ir.ANFProgram (typed structs) to
// the SDK's runar.ANFProgram (map[string]interface{} values) so the SDK's
// auto-state computation (ComputeNewState) can interpret the ANF.
func ConvertIRANFToSDK(program *ir.ANFProgram) *runar.ANFProgram {
	sdkProps := make([]runar.ANFProperty, len(program.Properties))
	for i, p := range program.Properties {
		sdkProps[i] = runar.ANFProperty{
			Name:         p.Name,
			Type:         p.Type,
			Readonly:     p.Readonly,
			InitialValue: p.InitialValue,
		}
	}

	sdkMethods := make([]runar.ANFMethod, len(program.Methods))
	for i, m := range program.Methods {
		sdkParams := make([]runar.ANFParam, len(m.Params))
		for j, p := range m.Params {
			sdkParams[j] = runar.ANFParam{Name: p.Name, Type: p.Type}
		}
		sdkMethods[i] = runar.ANFMethod{
			Name:     m.Name,
			Params:   sdkParams,
			Body:     ConvertIRBindings(m.Body),
			IsPublic: m.IsPublic,
		}
	}

	return &runar.ANFProgram{
		ContractName: program.ContractName,
		Properties:   sdkProps,
		Methods:      sdkMethods,
	}
}

func ConvertIRBindings(bindings []ir.ANFBinding) []runar.ANFBinding {
	result := make([]runar.ANFBinding, len(bindings))
	for i, b := range bindings {
		result[i] = runar.ANFBinding{
			Name:  b.Name,
			Value: ConvertIRValue(b.Value),
		}
	}
	return result
}

func ConvertIRValue(v ir.ANFValue) map[string]interface{} {
	m := map[string]interface{}{
		"kind": v.Kind,
	}

	switch v.Kind {
	case "load_param", "load_prop":
		m["name"] = v.Name

	case "load_const":
		// Reconstruct the value from the typed Const* fields (which are json:"-")
		if v.ConstString != nil {
			m["value"] = *v.ConstString
		} else if v.ConstBool != nil {
			m["value"] = *v.ConstBool
		} else if v.ConstBigInt != nil {
			// Use int64 if it fits, otherwise string representation
			if v.ConstInt != nil {
				m["value"] = float64(*v.ConstInt)
			} else {
				m["value"] = v.ConstBigInt.String()
			}
		} else if v.ConstInt != nil {
			m["value"] = float64(*v.ConstInt)
		}

	case "bin_op":
		m["op"] = v.Op
		m["left"] = v.Left
		m["right"] = v.Right
		if v.ResultType != "" {
			m["result_type"] = v.ResultType
		}

	case "unary_op":
		m["op"] = v.Op
		m["operand"] = v.Operand
		if v.ResultType != "" {
			m["result_type"] = v.ResultType
		}

	case "call":
		m["func"] = v.Func
		args := make([]interface{}, len(v.Args))
		for i, a := range v.Args {
			args[i] = a
		}
		m["args"] = args

	case "method_call":
		m["object"] = v.Object
		m["method"] = v.Method
		args := make([]interface{}, len(v.Args))
		for i, a := range v.Args {
			args[i] = a
		}
		m["args"] = args

	case "if":
		m["cond"] = v.Cond
		m["then"] = ConvertBindingsToInterface(v.Then)
		m["else"] = ConvertBindingsToInterface(v.Else)

	case "loop":
		m["count"] = v.Count
		m["iterVar"] = v.IterVar
		m["body"] = ConvertBindingsToInterface(v.Body)

	case "assert":
		m["value"] = v.ValueRef

	case "update_prop":
		m["name"] = v.Name
		m["value"] = v.ValueRef

	case "check_preimage":
		m["preimage"] = v.Preimage

	case "deserialize_state":
		m["preimage"] = v.Preimage

	case "add_output":
		m["satoshis"] = v.Satoshis
		if len(v.StateValues) > 0 {
			sv := make([]interface{}, len(v.StateValues))
			for i, s := range v.StateValues {
				sv[i] = s
			}
			m["stateValues"] = sv
		}
		if v.Preimage != "" {
			m["preimage"] = v.Preimage
		}

	case "add_raw_output":
		m["satoshis"] = v.Satoshis
		m["scriptBytes"] = v.ScriptBytes

	case "add_data_output":
		m["satoshis"] = v.Satoshis
		m["scriptBytes"] = v.ScriptBytes

	case "get_state_script":
		// no extra fields needed
	}

	return m
}

// ConvertBindingsToInterface converts IR bindings to []interface{} of maps,
// matching the format that anfGetBindings expects in the SDK interpreter.
func ConvertBindingsToInterface(bindings []ir.ANFBinding) []interface{} {
	result := make([]interface{}, len(bindings))
	for i, b := range bindings {
		result[i] = map[string]interface{}{
			"name":  b.Name,
			"value": ConvertIRValue(b.Value),
		}
	}
	return result
}

// ComputeHashOutputsFromTxHex manually parses a raw TX hex and computes
// the BIP-143 hashOutputs (double-SHA256 of serialized outputs).
func ComputeHashOutputsFromTxHex(txHex string) string {
	pos := 8 // skip version
	// Input count
	ic, icl := readVI(txHex, pos)
	pos += icl
	// Skip all inputs
	for i := 0; i < ic; i++ {
		pos += 64 + 8 // prevtxid + vout
		sl, sll := readVI(txHex, pos)
		pos += sll + sl*2 + 8 // scriptSig + sequence
	}
	// Output count
	oc, ocl := readVI(txHex, pos)
	pos += ocl
	// Serialize all outputs
	var outputsHex string
	for i := 0; i < oc; i++ {
		valHex := txHex[pos : pos+16]
		pos += 16
		sl, sll := readVI(txHex, pos)
		viHex := txHex[pos : pos+sll]
		pos += sll
		scriptHex := txHex[pos : pos+sl*2]
		pos += sl * 2
		outputsHex += valHex + viHex + scriptHex
		_ = i
	}
	outputsBytes, _ := hex.DecodeString(outputsHex)
	h1 := sha256Sum(outputsBytes)
	h2 := sha256Sum(h1)
	return hex.EncodeToString(h2)
}

func readVI(h string, pos int) (int, int) {
	fb, _ := strconv.ParseUint(h[pos:pos+2], 16, 8)
	if fb < 0xfd {
		return int(fb), 2
	}
	if fb == 0xfd {
		lo, _ := strconv.ParseUint(h[pos+2:pos+4], 16, 8)
		hi, _ := strconv.ParseUint(h[pos+4:pos+6], 16, 8)
		return int(lo) | int(hi)<<8, 6
	}
	if fb == 0xfe {
		b0, _ := strconv.ParseUint(h[pos+2:pos+4], 16, 8)
		b1, _ := strconv.ParseUint(h[pos+4:pos+6], 16, 8)
		b2, _ := strconv.ParseUint(h[pos+6:pos+8], 16, 8)
		b3, _ := strconv.ParseUint(h[pos+8:pos+10], 16, 8)
		return int(b0) | int(b1)<<8 | int(b2)<<16 | int(b3)<<24, 10
	}
	// fb == 0xff: 8-byte little-endian value
	b0, _ := strconv.ParseUint(h[pos+2:pos+4], 16, 8)
	b1, _ := strconv.ParseUint(h[pos+4:pos+6], 16, 8)
	b2, _ := strconv.ParseUint(h[pos+6:pos+8], 16, 8)
	b3, _ := strconv.ParseUint(h[pos+8:pos+10], 16, 8)
	b4, _ := strconv.ParseUint(h[pos+10:pos+12], 16, 8)
	b5, _ := strconv.ParseUint(h[pos+12:pos+14], 16, 8)
	b6, _ := strconv.ParseUint(h[pos+14:pos+16], 16, 8)
	b7, _ := strconv.ParseUint(h[pos+16:pos+18], 16, 8)
	return int(b0) | int(b1)<<8 | int(b2)<<16 | int(b3)<<24 |
		int(b4)<<32 | int(b5)<<40 | int(b6)<<48 | int(b7)<<56, 18
}

func sha256Sum(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

// CompileWithTSCompiler compiles a source string using the TypeScript compiler
// via the Node CLI. Returns the raw artifact JSON bytes.
//
// Performance note: invokes `node --import <tsx-loader-url>` directly
// instead of `npx tsx ...`. The latter pays ~50-200ms of package-manager
// resolution per call which dominates short-test wall time when run in a
// loop.
func CompileWithTSCompiler(source, fileName string) ([]byte, error) {
	// Write source to temp file
	tmpDir, err := os.MkdirTemp("", "runar-ts-compile-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	srcPath := filepath.Join(tmpDir, fileName)
	if err := os.WriteFile(srcPath, []byte(source), 0644); err != nil {
		return nil, err
	}

	outDir := filepath.Join(tmpDir, "out")
	os.MkdirAll(outDir, 0755)

	// Run TS compiler
	root := projectRoot()
	tsxLoader := resolveTsxLoader(root)
	cmd := fmt.Sprintf("node --import %s %s/packages/runar-cli/src/bin.ts compile %s -o %s",
		tsxLoader, root, srcPath, outDir)
	out, err := runCmd(cmd, root, 60*time.Second)
	if err != nil {
		return nil, fmt.Errorf("TS compile: %s: %w", out, err)
	}

	// Read the artifact JSON (filename without the extension + .json)
	baseName := fileName[:len(fileName)-3] // strip .ts
	artifactPath := filepath.Join(outDir, baseName+".json")
	return os.ReadFile(artifactPath)
}

// resolveTsxLoader returns a `file://` URL pointing at tsx's loader.mjs,
// suitable for `node --import <url>`. Falls back to the literal "tsx" if no
// loader is found (Node will then resolve via the cwd's node_modules).
func resolveTsxLoader(root string) string {
	candidates := []string{
		filepath.Join(root, "conformance/node_modules/tsx/dist/loader.mjs"),
		filepath.Join(root, "node_modules/tsx/dist/loader.mjs"),
		filepath.Join(root, "integration/ts/node_modules/tsx/dist/loader.mjs"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return "file://" + p
		}
	}
	return "tsx"
}

func runCmd(cmdStr, dir string, timeout time.Duration) (string, error) {
	cmd := exec.Command("sh", "-c", cmdStr)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}
