package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	gocompiler "github.com/icellan/runar/compilers/go/compiler"
	"github.com/icellan/runar/compilers/go/frontend"
)

// sourceLang describes how to locate a PriceBet source variant and what
// filename hint to pass to the Go compiler's parser dispatch.
//
// The webapp was originally hardcoded to TypeScript. It now mirrors the
// input-format dispatch already performed by frontend.ParseSource() in
// compilers/go/frontend/parser.go — adding every language the Go compiler
// can parse, including Java (milestone M7-Go / M17 playground wiring).
type sourceLang struct {
	// key is the short id used on the wire ("ts", "sol", "java", ...).
	key string
	// filename is the parser-dispatch hint passed to frontend.ParseSource.
	// Extension must match one of the cases in that function.
	filename string
	// dirs is the ordered list of directories searched (relative to this
	// source file) for a PriceBet variant in the given language.
	dirs []string
}

var sourceLangs = map[string]sourceLang{
	"ts":   {key: "ts", filename: "PriceBet.runar.ts", dirs: []string{"../ts", "."}},
	"sol":  {key: "sol", filename: "PriceBet.runar.sol", dirs: []string{"../sol", "."}},
	"move": {key: "move", filename: "PriceBet.runar.move", dirs: []string{"../move", "."}},
	"go":   {key: "go", filename: "PriceBet.runar.go", dirs: []string{"../go", "."}},
	"rs":   {key: "rs", filename: "PriceBet.runar.rs", dirs: []string{"../rust", "."}},
	"py":   {key: "py", filename: "PriceBet.runar.py", dirs: []string{"../python", "."}},
	"rb":   {key: "rb", filename: "PriceBet.runar.rb", dirs: []string{"../ruby", "."}},
	"zig":  {key: "zig", filename: "PriceBet.runar.zig", dirs: []string{"../zig", "."}},
	// Java: an external canonical copy DOES exist, at
	// examples/end2end-example/java/src/main/java/runar/end2end/PriceBet.runar.java
	// — but it lives inside that example's Gradle source layout, not as a flat
	// file next to this directory, so the "../java" entry below can never
	// resolve to it. The webapp instead serves its own copy (kept deliberately
	// NOT byte-identical to the reference, so tests/r277-webapp-contract-copy-
	// in-sync.test.ts still guards real drift, but required to compile under
	// real javac — see F-190 / CL-BUG-256) so the Java compile path works
	// without reaching into that nested tree.
	"java": {key: "java", filename: "PriceBet.runar.java", dirs: []string{".", "../java"}},
}

// normalizeLang returns the canonical short id for a lang string. Empty
// string and unknown values fall back to "ts" (the default).
func normalizeLang(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "", "ts", "typescript":
		return "ts"
	case "sol", "solidity":
		return "sol"
	case "move":
		return "move"
	case "go", "golang":
		return "go"
	case "rs", "rust":
		return "rs"
	case "py", "python":
		return "py"
	case "rb", "ruby":
		return "rb"
	case "zig":
		return "zig"
	case "java":
		return "java"
	default:
		return "ts"
	}
}

// alicePubKeyHex and bobPubKeyHex fill the contract's slots of those names:
// settle pays alicePubKey when price > strikePrice and bobPubKey otherwise.
// oracleN is the Rabin modulus whose signature settle accepts.
func compilePriceBet(lang, alicePubKeyHex, bobPubKeyHex string, oracleN *big.Int, threshold int) (scriptHex string, scriptAsm string, err error) {
	key := normalizeLang(lang)
	spec, ok := sourceLangs[key]
	if !ok {
		return "", "", fmt.Errorf("unknown source language %q", lang)
	}

	source, err := readContractSource(spec)
	if err != nil {
		return "", "", fmt.Errorf("read contract (%s): %w", key, err)
	}

	parseResult := frontend.ParseSource(source, spec.filename)
	if len(parseResult.Errors) > 0 {
		return "", "", fmt.Errorf("parse %s: %v", key, parseResult.Errors)
	}

	validResult := frontend.Validate(parseResult.Contract)
	if len(validResult.Errors) > 0 {
		return "", "", fmt.Errorf("validate %s: %v", key, validResult.Errors)
	}

	tcResult := frontend.TypeCheck(parseResult.Contract)
	if len(tcResult.Errors) > 0 {
		return "", "", fmt.Errorf("typecheck %s: %v", key, tcResult.Errors)
	}

	// R-091: pass 3b. Without it a FixedArray property never becomes scalar
	// slots, and the demo would silently lower a different contract than the
	// CLI does. It is a no-op for contracts that have none.
	expandResult := frontend.ExpandFixedArrays(parseResult.Contract)
	if len(expandResult.Errors) > 0 {
		return "", "", fmt.Errorf("expand fixed arrays %s: %v", key, expandResult.Errors)
	}

	program := frontend.LowerToANF(expandResult.Contract)

	// The demo's whole point is to bake these four values in, so the patch
	// stays — it is the ONE deliberate difference from a plain CLI compile.
	for i := range program.Properties {
		switch program.Properties[i].Name {
		case "alicePubKey":
			program.Properties[i].InitialValue = alicePubKeyHex
		case "bobPubKey":
			program.Properties[i].InitialValue = bobPubKeyHex
		case "oraclePubKey":
			// F-162: the game's real oracle modulus. It used to be 12345, under
			// which settle accepts sig = 0, padding = SHA256(msg) mod 12345.
			program.Properties[i].InitialValue = new(big.Int).Set(oracleN)
		case "strikePrice":
			program.Properties[i].InitialValue = float64(threshold)
		}
	}

	// R-091: everything AFTER the patch now goes through the official entry
	// point, so the demo gets constant folding, the EC optimizer, dead-binding
	// elimination and the peephole pass — the same passes the CLI runs. Hand
	// rolling LowerToStack + Emit here is what made the playground emit
	// `76a9007c7c87697c7c7c7cac` for a P2PKH the real compiler emits as
	// `76a90088ac`.
	artifact, err := gocompiler.CompileFromProgram(program)
	if err != nil {
		return "", "", fmt.Errorf("compile %s: %w", key, err)
	}

	return artifact.Script, artifact.ASM, nil
}

func readContractSource(spec sourceLang) ([]byte, error) {
	_, thisFile, _, _ := runtime.Caller(0)
	dir := filepath.Dir(thisFile)

	candidates := make([]string, 0, len(spec.dirs))
	for _, d := range spec.dirs {
		candidates = append(candidates, filepath.Join(dir, d, spec.filename))
	}

	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err == nil {
			return data, nil
		}
	}

	return nil, fmt.Errorf("%s not found (tried %v)", spec.filename, candidates)
}

// compileSource compiles an arbitrary Rúnar source string for the playground
// endpoint. The filename argument drives parser dispatch (for example
// "P2PKH.runar.java" selects the Java parser). Unlike compilePriceBet this
// path does not patch property initializers — the caller gets whatever the
// compiler produces from the literal source.
// R-091: this used to run the passes by hand — ParseSource, Validate,
// TypeCheck, LowerToANF, LowerToStack, Emit — and therefore skipped
// ExpandFixedArrays (pass 3b), constant folding, the EC optimizer,
// dead-binding elimination and the peephole pass. The playground showed a
// script the real compiler would never emit, on every contract, not just
// optimiser-heavy ones:
//
//	P2PKH       official 76a90088ac       playground 76a9007c7c87697c7c7c7cac
//	fold-heavy  official 011293009c       playground 537c7c93547c7c93...7c7c9c
//	FixedArray  official a 30-byte dispatch chain; playground 14 bytes of
//	            nonsense, because without pass 3b the property never became
//	            scalar slots
//
// It now calls the same library entry point the CLI uses, so the playground and
// `runar-go --source` cannot disagree. `compiler_pipeline_test.go` pins that.
//
// R-214: the ANF IR comes back too. `CompileFromSourceStrWithResult` has always
// returned it on the result struct and this function used to drop it on the
// floor, so the playground could show WHAT a contract compiles to but never
// WHY — which binding became which push, where the constant folder fired, what
// the fixed-array expansion produced. Stack IR is deliberately not returned:
// no tier serialises it (CLAUDE.md, invariant 2), so there is no canonical
// form to hand out.
func compileSource(source []byte, filename string) (scriptHex string, scriptAsm string, anf json.RawMessage, diags []frontend.Diagnostic, err error) {
	result := gocompiler.CompileFromSourceStrWithResult(string(source), filename)
	if !result.Success {
		var msgs []string
		for _, d := range result.Diagnostics {
			if d.Severity == frontend.SeverityError {
				msgs = append(msgs, d.Message)
			}
		}
		if len(msgs) == 0 {
			msgs = append(msgs, "compilation failed with no error diagnostic")
		}
		return "", "", nil, result.Diagnostics, fmt.Errorf("compile: %s", strings.Join(msgs, "; "))
	}
	if result.ANF != nil {
		if anf, err = json.Marshal(result.ANF); err != nil {
			return "", "", nil, result.Diagnostics, fmt.Errorf("compile: encode ANF IR: %w", err)
		}
	}
	return result.ScriptHex, result.ScriptAsm, anf, result.Diagnostics, nil
}
