package compiler

// F-0090 (AG-BUG-018 / CL-BUG-072, Go tier): the exported CompileFromProgram
// takes an already-built *ir.ANFProgram and ran none of the IR loader's rules
// (ir.LoadIRFromBytes: reserved names, unique method names, ValidateIR's
// known kinds / builtin arity / add_output arity / loop bounds / sighash
// flag, N-096 synthetic array chains, N-205 Rabin key provenance). A library
// caller handing it a program the loader refuses got a locking script.
//
// Each probe starts from a checked-in conformance IR, applies one adversarial
// edit twice — once to the JSON (fed to the loader) and once to the loaded
// object (fed to CompileFromProgram) — and requires the object path to fail
// with the loader's exact diagnostic.
//
// Proves: CompileFromProgram refuses a truncated add_output state list
// (R-126), a verifyRabinSig key taken from a spending parameter (N-205) and a
// builtin called with the wrong arity (R-163), with the loader's words; and a
// valid program still compiles to the checked-in golden hex.
// The value rules of the required-fields layer (sighashFlag, bindingVariant,
// parentClass) and the terminal-assert rule are probed further down.
// Does NOT prove: anything about the source path (which lowers its own ANF
// and does not re-run the loader's rules), the JSON-text-only rules (size and
// nesting bounds; required-field presence / JSON type, which a typed Go
// program cannot violate except through nil slices), or any other tier.

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
)

func f0090ReadIR(t *testing.T, fixture string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "tests", fixture, "expected-ir.json"))
	if err != nil {
		t.Fatalf("read %s: %v", fixture, err)
	}
	return data
}

// f0090Binding returns the binding called name in method, in the JSON map.
func f0090Binding(t *testing.T, doc map[string]interface{}, method, name string) map[string]interface{} {
	t.Helper()
	for _, m := range doc["methods"].([]interface{}) {
		mm := m.(map[string]interface{})
		if mm["name"] != method {
			continue
		}
		for _, b := range mm["body"].([]interface{}) {
			bb := b.(map[string]interface{})
			if bb["name"] == name {
				return bb["value"].(map[string]interface{})
			}
		}
	}
	t.Fatalf("no binding %s.%s", method, name)
	return nil
}

func f0090ObjBinding(t *testing.T, p *ir.ANFProgram, method, name string) *ir.ANFValue {
	t.Helper()
	for i := range p.Methods {
		if p.Methods[i].Name != method {
			continue
		}
		for j := range p.Methods[i].Body {
			if p.Methods[i].Body[j].Name == name {
				return &p.Methods[i].Body[j].Value
			}
		}
	}
	t.Fatalf("no binding %s.%s", method, name)
	return nil
}

func TestF0090_CompileFromProgramRunsLoaderRules(t *testing.T) {
	probes := []struct {
		name, fixture, method, binding string
		editJSON                       func(v map[string]interface{})
		editObj                        func(v *ir.ANFValue)
		wantSubstr                     string
	}{
		{
			name: "R-126 add_output with one state value for two mutable fields", fixture: "cond-write-multi-field",
			method: "bump", binding: "t25",
			editJSON: func(v map[string]interface{}) {
				v["stateValues"] = v["stateValues"].([]interface{})[:1]
			},
			editObj:    func(v *ir.ANFValue) { v.StateValues = v.StateValues[:1] },
			wantSubstr: "state value",
		},
		{
			name: "N-205 verifyRabinSig key from a spending parameter", fixture: "oracle-price",
			method: "settle", binding: "t6",
			editJSON: func(v map[string]interface{}) {
				args := v["args"].([]interface{})
				args[3] = "t4"
			},
			editObj:    func(v *ir.ANFValue) { v.Args[3] = "t4" },
			wantSubstr: "verifyRabinSig",
		},
		{
			name: "R-163 verifyRabinSig with five arguments", fixture: "oracle-price",
			method: "settle", binding: "t6",
			editJSON: func(v map[string]interface{}) {
				v["args"] = append(v["args"].([]interface{}), "t5")
			},
			editObj:    func(v *ir.ANFValue) { v.Args = append(append([]string(nil), v.Args...), "t5") },
			wantSubstr: "argument",
		},
	}
	for _, pr := range probes {
		t.Run(pr.name, func(t *testing.T) {
			raw := f0090ReadIR(t, pr.fixture)

			var doc map[string]interface{}
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.UseNumber()
			if err := dec.Decode(&doc); err != nil {
				t.Fatal(err)
			}
			pr.editJSON(f0090Binding(t, doc, pr.method, pr.binding))
			bad, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			_, loaderErr := ir.LoadIRFromBytes(bad)
			if loaderErr == nil || !strings.Contains(loaderErr.Error(), pr.wantSubstr) {
				t.Fatalf("precondition: the loader must refuse this edit, got %v", loaderErr)
			}

			program, err := ir.LoadIRFromBytes(raw)
			if err != nil {
				t.Fatalf("load %s: %v", pr.fixture, err)
			}
			pr.editObj(f0090ObjBinding(t, program, pr.method, pr.binding))
			art, apiErr := CompileFromProgram(program, CompileOptions{DisableConstantFolding: true})
			if apiErr == nil {
				t.Fatalf("CompileFromProgram accepted a program the loader refuses (%q); emitted %d hex chars", loaderErr, len(art.Script))
			}
			if apiErr.Error() != loaderErr.Error() {
				t.Fatalf("diagnostic differs from the loader's:\n api:    %s\n loader: %s", apiErr, loaderErr)
			}
		})
	}
}

// Positive control: an unedited fixture program still compiles, through the
// API, to the checked-in golden.
func TestF0090_CompileFromProgramValidProgramMatchesGolden(t *testing.T) {
	for _, fixture := range []string{"cond-write-multi-field", "oracle-price"} {
		program, err := ir.LoadIRFromBytes(f0090ReadIR(t, fixture))
		if err != nil {
			t.Fatalf("load %s: %v", fixture, err)
		}
		art, err := CompileFromProgram(program, CompileOptions{DisableConstantFolding: true})
		if err != nil {
			t.Fatalf("%s: %v", fixture, err)
		}
		golden, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "tests", fixture, "expected-script.hex"))
		if err != nil {
			t.Fatal(err)
		}
		if art.Script != strings.TrimSpace(string(golden)) {
			t.Fatalf("%s: hex differs from the golden", fixture)
		}
	}
}

// N-060 / N-065: a parameter spelled like a stack-lowering slot is refused on
// the object path with the loader's words.
func TestF0090_CompileFromProgramRefusesReservedName(t *testing.T) {
	raw := f0090ReadIR(t, "oracle-price")
	var doc map[string]interface{}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	for _, m := range doc["methods"].([]interface{}) {
		mm := m.(map[string]interface{})
		if mm["name"] == "settle" {
			mm["params"] = append(mm["params"].([]interface{}), map[string]interface{}{"name": "__param_x", "type": "bigint"})
		}
	}
	bad, _ := json.Marshal(doc)
	_, loaderErr := ir.LoadIRFromBytes(bad)
	if loaderErr == nil || !strings.Contains(loaderErr.Error(), "__param_x") {
		t.Fatalf("precondition: the loader must refuse a reserved name, got %v", loaderErr)
	}

	program, err := ir.LoadIRFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	for i := range program.Methods {
		if program.Methods[i].Name == "settle" {
			program.Methods[i].Params = append(program.Methods[i].Params, ir.ANFParam{Name: "__param_x", Type: "bigint"})
		}
	}
	_, apiErr := CompileFromProgram(program, CompileOptions{DisableConstantFolding: true})
	if apiErr == nil || apiErr.Error() != loaderErr.Error() {
		t.Fatalf("want the loader's diagnostic %q, got %v", loaderErr, apiErr)
	}
}

// F-0090 r2: the loader's required-fields layer (ir/required_fields.go) also
// carries rules about VALUES, not just field presence: the check_preimage
// sighashFlag set, a public method's flag against its declared sigHashType,
// bindingVariant, and the parentClass enum. Each has an object form, so the
// object path must refuse them with the loader's words. The probes edit
// covenant-vault, a stateless SmartContract whose public `spend` calls
// checkPreimage itself (binding t5): for a StatefulSmartContract the N-101 /
// D25 scaffold checks already refuse a bad flag, with other words.
//
// Proves: CompileFromProgram refuses sighashFlag 999999 (truncates to 0x3f, no
// FORKID: an unspendable covenant), sighashFlag 0x42 under a declared
// sigHashType 65 (the SDK would sign a preimage the script rejects), an
// unknown bindingVariant and an unknown parentClass, each with the loader's
// exact diagnostic.
// Does NOT prove: an explicit sighashFlag 0 (the typed Go value cannot tell it
// from an absent field, which means the default 0x41), or the JSON-text rules
// (size, nesting, required-field presence and JSON type), which have no
// object form.
func TestF0090_CompileFromProgramRunsRequiredFieldsValueRules(t *testing.T) {
	setMethodSigHashType := func(t *testing.T, doc map[string]interface{}, p *ir.ANFProgram, v int) {
		for _, m := range doc["methods"].([]interface{}) {
			if mm := m.(map[string]interface{}); mm["name"] == "spend" {
				mm["sigHashType"] = v
			}
		}
		for i := range p.Methods {
			if p.Methods[i].Name == "spend" {
				vv := v
				p.Methods[i].SigHashType = &vv
			}
		}
	}
	probes := []struct {
		name       string
		edit       func(t *testing.T, doc map[string]interface{}, p *ir.ANFProgram)
		wantSubstr string
	}{
		{
			name: "sighashFlag 999999",
			edit: func(t *testing.T, doc map[string]interface{}, p *ir.ANFProgram) {
				f0090Binding(t, doc, "spend", "t5")["sighashFlag"] = 999999
				f0090ObjBinding(t, p, "spend", "t5").SighashFlag = 999999
			},
			wantSubstr: "no BSV spend can satisfy",
		},
		{
			name: "sighashFlag 0x42 against declared sigHashType 65",
			edit: func(t *testing.T, doc map[string]interface{}, p *ir.ANFProgram) {
				setMethodSigHashType(t, doc, p, 65)
				f0090Binding(t, doc, "spend", "t5")["sighashFlag"] = 0x42
				f0090ObjBinding(t, p, "spend", "t5").SighashFlag = 0x42
			},
			wantSubstr: "the SDK signs a preimage the script rejects",
		},
		{
			name: "bindingVariant bogus",
			edit: func(t *testing.T, doc map[string]interface{}, p *ir.ANFProgram) {
				f0090Binding(t, doc, "spend", "t5")["bindingVariant"] = "bogus"
				f0090ObjBinding(t, p, "spend", "t5").BindingVariant = "bogus"
			},
			wantSubstr: "invalid bindingVariant",
		},
		{
			name: "parentClass Bogus",
			edit: func(t *testing.T, doc map[string]interface{}, p *ir.ANFProgram) {
				doc["parentClass"] = "Bogus"
				p.ParentClass = "Bogus"
			},
			wantSubstr: "parentClass must be one of",
		},
	}
	for _, pr := range probes {
		t.Run(pr.name, func(t *testing.T) {
			raw := f0090ReadIR(t, "covenant-vault")
			var doc map[string]interface{}
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.UseNumber()
			if err := dec.Decode(&doc); err != nil {
				t.Fatal(err)
			}
			program, err := ir.LoadIRFromBytes(raw)
			if err != nil {
				t.Fatal(err)
			}
			pr.edit(t, doc, program)
			bad, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			_, loaderErr := ir.LoadIRFromBytes(bad)
			if loaderErr == nil || !strings.Contains(loaderErr.Error(), pr.wantSubstr) {
				t.Fatalf("precondition: the loader must refuse this edit, got %v", loaderErr)
			}
			art, apiErr := CompileFromProgram(program, CompileOptions{DisableConstantFolding: true})
			if apiErr == nil {
				t.Fatalf("CompileFromProgram accepted a program the loader refuses (%q); emitted %d hex chars", loaderErr, len(art.Script))
			}
			if apiErr.Error() != loaderErr.Error() {
				t.Fatalf("diagnostic differs from the loader's:\n api:    %s\n loader: %s", apiErr, loaderErr)
			}
		})
	}

	// Golden control: the unedited stateless program still compiles to the
	// checked-in hex through the API.
	program, err := ir.LoadIRFromBytes(f0090ReadIR(t, "covenant-vault"))
	if err != nil {
		t.Fatal(err)
	}
	art, err := CompileFromProgram(program, CompileOptions{DisableConstantFolding: true})
	if err != nil {
		t.Fatalf("covenant-vault: %v", err)
	}
	golden, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "tests", "covenant-vault", "expected-script.hex"))
	if err != nil {
		t.Fatal(err)
	}
	if art.Script != strings.TrimSpace(string(golden)) {
		t.Fatalf("covenant-vault: hex differs from the golden")
	}
}

// AG-BUG-018's own assertion: a public method with no terminal assert (the
// anyone-can-spend shape) is refused on the object path exactly as the IR-file
// entry refuses it. The rule is a compile-level frontend rule
// (checkIRFrontendRules), not a loader rule, so parity is against
// CompileFromIRBytes rather than ir.LoadIRFromBytes.
func TestF0090_CompileFromProgramRefusesMissingTerminalAssert(t *testing.T) {
	raw := f0090ReadIR(t, "oracle-price")
	var doc map[string]interface{}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	for _, m := range doc["methods"].([]interface{}) {
		if mm := m.(map[string]interface{}); mm["name"] == "settle" {
			body := mm["body"].([]interface{})
			mm["body"] = body[:len(body)-1]
		}
	}
	bad, _ := json.Marshal(doc)
	_, fileErr := CompileFromIRBytes(bad, CompileOptions{DisableConstantFolding: true})
	if fileErr == nil || !strings.Contains(fileErr.Error(), "assert") {
		t.Fatalf("precondition: the IR-file entry must refuse a missing terminal assert, got %v", fileErr)
	}

	program, err := ir.LoadIRFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	for i := range program.Methods {
		if program.Methods[i].Name == "settle" {
			program.Methods[i].Body = program.Methods[i].Body[:len(program.Methods[i].Body)-1]
		}
	}
	art, apiErr := CompileFromProgram(program, CompileOptions{DisableConstantFolding: true})
	if apiErr == nil {
		t.Fatalf("CompileFromProgram accepted a public method with no terminal assert; emitted %d hex chars", len(art.Script))
	}
	if apiErr.Error() != fileErr.Error() {
		t.Fatalf("diagnostic differs from the IR-file entry's:\n api:  %s\n file: %s", apiErr, fileErr)
	}
}

// F-0090 r3: ir.ValidateProgram checks the program's serialization, which
// carries a constant's RAW value (ANFValue.RawValue / StartRaw), while codegen
// reads the DECODED twin (ConstBool / ConstBigInt / ConstString, loop Start)
// and pushes 0 when it is empty. The loader fills the twin (DecodeConstants);
// a caller who builds the program with json.Unmarshal alone, or edits a
// loaded one, may not. The object entry must then refuse, or compile the
// bytes the IR-file entry compiles for the same JSON — never a different
// script.
//
// The probe is asm-raw-script's UnsafeSmartContract with `unlock` rewritten
// to two constants and a terminal raw_script OP_NUMEQUAL: no assert, so stack
// lowering has no unresolved reference to trip over and an undecoded
// constant reaches the push-0 fallback silently (`00009c` against the file
// path's `57579c`).
//
// Proves: CompileFromProgram does not emit a script that differs from the
// IR-file path's for an undecoded bigint / ByteString / bool constant, refuses
// an undecoded `1e30` constant with the loader's own decode diagnostic,
// refuses a loop whose Start was cleared while StartRaw is set, and refuses a
// constant whose decoded twin disagrees with its raw value.
// Does NOT prove: anything about assert / update_prop ValueRef (an undecoded
// one has no stack slot and stack lowering already fails loudly), property
// InitialValue (recorded gap), or any other tier.
const f0090RawScriptIR = `{
  "contractName": "Anyone",
  "parentClass": "UnsafeSmartContract",
  "properties": [],
  "methods": [
    {"name": "constructor", "isPublic": false, "params": [],
     "body": [{"name": "t0", "value": {"kind": "call", "func": "super", "args": []}}]},
    {"name": "unlock", "isPublic": true, "params": [],
     "body": [%s
       {"name": "t0", "value": {"kind": "load_const", "value": %s}},
       {"name": "t1", "value": {"kind": "load_const", "value": %s}},
       {"name": "t2", "value": {"kind": "raw_script", "bytes": "9c", "in_arity": 2, "out_arity": 1}}
     ]}
  ]
}`

func f0090RawScriptProgram(loop, a, b string) []byte {
	return []byte(fmt.Sprintf(f0090RawScriptIR, loop, a, b))
}

func TestF0090_CompileFromProgramRefusesUndecodedConstants(t *testing.T) {
	o := CompileOptions{DisableConstantFolding: true}
	for _, c := range []struct{ name, a, b string }{
		{"bigint", "7", "7"},
		{"bytestring", `"aabb"`, `"aabb"`},
		{"bool", "true", "true"},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := f0090RawScriptProgram("", c.a, c.b)
			file, err := CompileFromIRBytes(data, o)
			if err != nil {
				t.Fatalf("precondition: the IR-file entry must compile this program: %v", err)
			}
			var program ir.ANFProgram
			if err := json.Unmarshal(data, &program); err != nil {
				t.Fatal(err)
			}
			art, apiErr := CompileFromProgram(&program, o)
			if apiErr == nil && art.Script != file.Script {
				t.Fatalf("CompileFromProgram compiled an undecoded program to %s; the IR-file entry gives %s", art.Script, file.Script)
			}
			if apiErr != nil && !strings.HasPrefix(apiErr.Error(), "IR validation:") {
				t.Fatalf("want an \"IR validation:\" refusal, got %v", apiErr)
			}
		})
	}

	t.Run("float 1e30", func(t *testing.T) {
		data := f0090RawScriptProgram("", "1e30", "7")
		_, loaderErr := ir.LoadIRFromBytes(data)
		if loaderErr == nil {
			t.Fatal("precondition: the loader must refuse a 1e30 constant")
		}
		var program ir.ANFProgram
		if err := json.Unmarshal(data, &program); err != nil {
			t.Fatal(err)
		}
		art, apiErr := CompileFromProgram(&program, o)
		if apiErr == nil {
			t.Fatalf("CompileFromProgram accepted a 1e30 constant the loader refuses (%q); emitted %s", loaderErr, art.Script)
		}
		if apiErr.Error() != loaderErr.Error() {
			t.Fatalf("diagnostic differs from the loader's:\n api:    %s\n loader: %s", apiErr, loaderErr)
		}
	})

	loop := `{"name": "t9", "value": {"kind": "loop", "count": 2, "iterVar": "i", "start": 5, "step": 1,
	  "body": [{"name": "t10", "value": {"kind": "load_param", "name": "i"}}]}},`

	t.Run("loop Start cleared", func(t *testing.T) {
		data := f0090RawScriptProgram(loop, "7", "7")
		file, err := CompileFromIRBytes(data, o)
		if err != nil {
			t.Fatalf("precondition: the IR-file entry must compile this program: %v", err)
		}
		program, err := ir.LoadIRFromBytes(data)
		if err != nil {
			t.Fatal(err)
		}
		f0090ObjBinding(t, program, "unlock", "t9").Start = nil
		art, apiErr := CompileFromProgram(program, o)
		if apiErr == nil && art.Script != file.Script {
			t.Fatalf("CompileFromProgram compiled a loop with no decoded start to %s; the IR-file entry gives %s", art.Script, file.Script)
		}
		if apiErr != nil && !strings.HasPrefix(apiErr.Error(), "IR validation:") {
			t.Fatalf("want an \"IR validation:\" refusal, got %v", apiErr)
		}
	})

	t.Run("decoded twin disagrees with raw value", func(t *testing.T) {
		data := f0090RawScriptProgram("", "7", "7")
		program, err := ir.LoadIRFromBytes(data)
		if err != nil {
			t.Fatal(err)
		}
		v := f0090ObjBinding(t, program, "unlock", "t0")
		v.ConstBigInt = big.NewInt(8)
		eight := int64(8)
		v.ConstInt = &eight
		art, apiErr := CompileFromProgram(program, o)
		if apiErr == nil {
			t.Fatalf("CompileFromProgram compiled a constant whose serialization says 7 and whose decoded value is 8; emitted %s", art.Script)
		}
		if !strings.HasPrefix(apiErr.Error(), "IR validation:") {
			t.Fatalf("want an \"IR validation:\" refusal, got %v", apiErr)
		}
	})
}
