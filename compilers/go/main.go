// Command runar-compiler-go is the Go implementation of the Rúnar compiler.
//
// Phase 1: IR consumer mode — accepts ANF IR JSON, emits Bitcoin Script.
// Phase 2: Full compilation from .runar.ts source files.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/icellan/runar/compilers/go/codegen"
	"github.com/icellan/runar/compilers/go/compiler"
	"github.com/icellan/runar/compilers/go/frontend"
	"github.com/icellan/runar/compilers/go/ir"
)

// sourceFileName is the name an artifact or IR gives its source file: POSIX, never absolute, and
// never climbing out of the project, so it is the same on every machine
// (GAP-011, F-0445). Relative to the nearest directory above the source with a
// pnpm-workspace.yaml, else the nearest with a package.json or .git. Without
// either: the path as typed when it is relative and stays below the working
// directory, else the file name.
func sourceFileName(typed string) string {
	abs, err := filepath.Abs(typed)
	if err != nil {
		return filepath.Base(typed)
	}
	exists := func(dir, marker string) bool {
		_, err := os.Stat(filepath.Join(dir, marker))
		return err == nil
	}
	project := ""
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		if exists(dir, "pnpm-workspace.yaml") {
			project = dir
			break
		}
		if project == "" && (exists(dir, "package.json") || exists(dir, ".git")) {
			project = dir
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	if project != "" {
		if rel, err := filepath.Rel(project, abs); err == nil {
			return filepath.ToSlash(rel)
		}
	}
	if filepath.IsLocal(typed) {
		return filepath.ToSlash(filepath.Clean(typed))
	}
	return filepath.Base(abs)
}

// sourceRenamer maps a source path the compiler recorded to its sourceFileName.
// source is the --source argument, or "" for --ir: a relative path from an IR
// already is a name.
func sourceRenamer(source string) func(string) string {
	seen := map[string]string{}
	return func(p string) string {
		if p != source && !filepath.IsAbs(p) {
			return p
		}
		name, ok := seen[p]
		if !ok {
			name = sourceFileName(p)
			seen[p] = name
		}
		return name
	}
}

// renameIRSources gives every source location in the ANF its sourceFileName.
func renameIRSources(program *ir.ANFProgram, rename func(string) string) {
	var walk func([]ir.ANFBinding)
	walk = func(bindings []ir.ANFBinding) {
		for i := range bindings {
			b := &bindings[i]
			if b.SourceLoc != nil {
				b.SourceLoc.File = rename(b.SourceLoc.File)
			}
			walk(b.Value.Then)
			walk(b.Value.Else)
			walk(b.Value.Body)
		}
	}
	if program != nil {
		for _, m := range program.Methods {
			walk(m.Body)
		}
	}
}

// renameArtifactSources does the same for the whole artifact, source map included.
func renameArtifactSources(artifact *compiler.Artifact, rename func(string) string) {
	if artifact.SourceMapData != nil {
		for i := range artifact.SourceMapData.Mappings {
			m := &artifact.SourceMapData.Mappings[i]
			m.SourceFile = rename(m.SourceFile)
		}
	}
	renameIRSources(artifact.ANF, rename)
}

func main() {
	// Subcommand dispatch: if the first arg looks like a subcommand
	// (not a flag), route it to the dedicated handler. This lets us add
	// backends like `groth16-wa` without touching the legacy flag-based
	// path used for `.runar.ts` source / ANF IR compilation.
	if len(os.Args) > 1 && len(os.Args[1]) > 0 && os.Args[1][0] != '-' {
		switch os.Args[1] {
		case "groth16-wa":
			// Strip the subcommand from os.Args so the subcommand's
			// own flag set parses the remainder.
			os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
			if err := runGroth16WA(); err != nil {
				fmt.Fprintf(os.Stderr, "groth16-wa: %v\n", err)
				os.Exit(1)
			}
			return
		case "debug":
			os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
			if err := runDebug(); err != nil {
				fmt.Fprintf(os.Stderr, "debug: %v\n", err)
				os.Exit(1)
			}
			return
		}
		// Unknown non-flag first arg: fall through to the flag parser,
		// which will either accept it (e.g. user passed a stray positional)
		// or error out with a standard flag usage message.
	}

	irFile := flag.String("ir", "", "path to ANF IR JSON file; trusted input only: the checks on it do not catch every unsafe program")
	sourceFile := flag.String("source", "", "path to .runar.ts source file (Phase 2)")
	outputFile := flag.String("output", "", "output artifact path (default: stdout)")
	hexOnly := flag.Bool("hex", false, "output only the script hex (no artifact JSON)")
	asmOnly := flag.Bool("asm", false, "output only the script ASM (no artifact JSON)")
	emitIR := flag.Bool("emit-ir", false, "output only the ANF IR JSON (requires --source)")
	emitIRTo := flag.String("emit-ir-to", "", "write the ANF IR JSON (same bytes as --emit-ir) to this path and CONTINUE compiling (requires --source)")
	parseOnly := flag.Bool("parse-only", false, "stop after parse + validate; exits 0 with 'parser ok' marker (requires --source)")
	disableConstFold := flag.Bool("disable-constant-folding", false, "disable ANF constant folding pass")
	emitSourceMap := flag.String("emit-source-map", "", "after a successful compile, write artifact.sourceMap JSON to this path")
	// N-445: opt out of the artifact's sourceMap key (N-152 made it default).
	// Large artifacts (Bn254Pairing: 831 MB, 566 MB of it sourceMap) exceed
	// V8's max string length and the conformance runner's capture cap.
	noSourceMap := flag.Bool("no-source-map", false, "omit the sourceMap key from the artifact (mutually exclusive with --emit-source-map)")
	// F-305: the main --source/--ir compile path had no way to set
	// CompileOptions.Groth16WAVKey, so a contract whose method body calls
	// runar.AssertGroth16WitnessAssistedWithMSM could only be compiled
	// through the Go library API, never through this CLI — it always failed
	// with "no Groth16WAConfig was supplied to the codegen". This is distinct
	// from the `groth16-wa` subcommand above, which synthesizes a bare
	// fixed-VK verifier and takes no --source file at all. (The raw
	// AssertGroth16WitnessAssisted is a compile error — GK-BUG-006.)
	groth16WAVKey := flag.String("groth16-wa-vk", "", "path to a SP1-format Groth16 vk.json file; required to compile a --source/--ir contract whose method body calls assertGroth16WitnessAssistedWithMSM (bind public inputs 0, 2 and 3 with vk.json pinnedPublicInputs or groth16PublicInput(i) assertions)")
	verifyLean := flag.Bool("verify-lean", false, "verify compiled script byte-for-byte with Lean 4 `runarVerify` and attach leanCertificate")
	verifyLeanDirect := flag.Bool("verify-lean-direct", false, "like --verify-lean, but fail closed if canonical-ctor template fallback is needed (requires direct proof)")
	flag.Parse()

	opts := compiler.CompileOptions{
		DisableConstantFolding: *disableConstFold,
		// N-152: the CLI artifact always carries its sourceMap, like the TS,
		// Rust, Python, Ruby and Zig artifacts do. --emit-source-map only
		// additionally writes the table to its own file.
		IncludeSourceMap: !*noSourceMap,
		Groth16WAVKey:    *groth16WAVKey,
	}

	if *noSourceMap && *emitSourceMap != "" {
		fmt.Fprintln(os.Stderr, "--no-source-map and --emit-source-map are mutually exclusive")
		os.Exit(1)
	}

	if *irFile == "" && *sourceFile == "" {
		fmt.Fprintln(os.Stderr, "Usage: runar-compiler-go [--ir <path> | --source <path>] [--output <path>] [--hex] [--asm] [--emit-ir] [--emit-ir-to <path>] [--no-source-map]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Phase 1: Compile from ANF IR JSON to Bitcoin Script (--ir, trusted input only).")
		fmt.Fprintln(os.Stderr, "Phase 2: Compile from .runar.ts source to Bitcoin Script (--source).")
		os.Exit(1)
	}

	// F-183: --source and --ir are mutually exclusive input modes. The old
	// code picked --source silently whenever both were set (no diagnostic);
	// refuse the combination instead.
	if *sourceFile != "" && *irFile != "" {
		fmt.Fprintln(os.Stderr, "Error: --source and --ir are mutually exclusive; pass exactly one")
		os.Exit(1)
	}

	// F-183: --hex and --asm are mutually exclusive output modes. The old
	// code picked --hex silently whenever both were set; refuse instead.
	if *hexOnly && *asmOnly {
		fmt.Fprintln(os.Stderr, "Error: --hex and --asm are mutually exclusive; pass exactly one")
		os.Exit(1)
	}

	// Handle --parse-only: read source, run parser + validator, print "parser ok"
	// on success, exit non-zero with diagnostics on failure. Used by the
	// `--parser-only` mode of conformance/runner/runner.ts to assert universal
	// front-end coverage without invoking the (slower) emit pipeline.
	if *parseOnly {
		if *sourceFile == "" {
			fmt.Fprintln(os.Stderr, "--parse-only requires --source")
			os.Exit(1)
		}
		src, err := os.ReadFile(*sourceFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read source: %v\n", err)
			os.Exit(1)
		}
		// We import the frontend package here to keep the compile-time
		// graph: the lower-level frontend package is already pulled in by
		// compiler.CompileSourceToIR, so this incurs no extra binary size.
		parseRes := compiler.ParseAndValidateOnly(src, *sourceFile)
		if parseRes.Err != nil {
			fmt.Fprintf(os.Stderr, "parse error: %s\n", parseRes.Err.Error())
			os.Exit(1)
		}
		// CL-BUG-104: warnings ride stderr here too, so both CLI paths agree
		// about whether the compiler talks. Matches the Rust tier's
		// `--parse-only` handler (compilers/rust/src/main.rs).
		for _, w := range parseRes.Warnings {
			fmt.Fprintf(os.Stderr, "warning: %s\n", w.FormatMessage())
		}
		fmt.Println("parser ok")
		return
	}

	// Handle --emit-ir: dump ANF IR JSON, then exit — UNLESS
	// --emit-source-map was also requested. The source map (GAP-011's
	// SourceMapData) is only populated by the full compile (stack-lowering
	// + emit), which this IR-only snapshot (passes 1-4) never runs, so an
	// unconditional return here used to silently drop the --emit-source-map
	// file with no diagnostic (F-183). When --emit-source-map is also set we
	// fall through — the same way --emit-ir-to already does — into the
	// normal compile below so SourceMapData gets populated and the
	// --emit-source-map block further down can write it; emitIRHandled then
	// stops us before the final hex/asm/artifact output, since --emit-ir's
	// contract is "stdout carries only the IR".
	emitIRHandled := false
	if *emitIR {
		if *sourceFile == "" {
			fmt.Fprintln(os.Stderr, "--emit-ir requires --source")
			os.Exit(1)
		}
		irJSON, irWarnings, err := sourceToIRJSON(*sourceFile, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(irJSON))
		if *emitSourceMap == "" {
			// F-220: this early return skips the full compile, which is where
			// warnings are otherwise printed, so print them here. When
			// --emit-source-map is set we fall through and the full compile
			// prints them; printing here too would print each one twice.
			for _, w := range irWarnings {
				fmt.Fprintf(os.Stderr, "warning: %s\n", w.FormatMessage())
			}
			return
		}
		emitIRHandled = true
	}

	// Handle --emit-ir-to: write the SAME bytes --emit-ir would print to a
	// file, then CONTINUE into the normal compile so one process can hand
	// back both the ANF IR and the script hex. The conformance runner uses
	// `--source X --hex --emit-ir-to Y` to collect both artifacts from a
	// single spawn instead of one `--emit-ir` run plus one `--hex` run.
	if *emitIRTo != "" {
		if *sourceFile == "" {
			fmt.Fprintln(os.Stderr, "--emit-ir-to requires --source")
			os.Exit(1)
		}
		// Warnings are discarded here: the full compile below prints them.
		irJSON, _, err := sourceToIRJSON(*sourceFile, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*emitIRTo, append(irJSON, '\n'), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing IR: %v\n", err)
			os.Exit(1)
		}
	}

	var artifact *compiler.Artifact
	var warnings []frontend.Diagnostic
	var err error

	if *sourceFile != "" {
		artifact, warnings, err = compiler.CompileFromSourceCollectingWarnings(*sourceFile, opts)
	} else {
		artifact, err = compiler.CompileFromIR(*irFile, opts)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Compilation error: %v\n", err)
		os.Exit(1)
	}

	// CL-BUG-104: advisory validator diagnostics go to stderr, one per line,
	// matching the Rust (`warning: {}`) and Zig (`printDiagnostics`) tiers.
	// They are advisory: the exit code stays 0 and stdout still carries only
	// the artifact bytes.
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w.FormatMessage())
	}

	renameArtifactSources(artifact, sourceRenamer(*sourceFile))

	// --emit-source-map: write the artifact's SourceMap field as
	// canonical JSON ({"mappings":[...]}) to the requested path. Always
	// emits the wrapper object so downstream tooling sees a uniform shape
	// even when the underlying mapping table is empty.
	if *emitSourceMap != "" {
		sm := artifact.SourceMapData
		if sm == nil {
			sm = &compiler.SourceMap{Mappings: []codegen.SourceMapping{}}
		}
		smBytes, smErr := json.MarshalIndent(sm, "", "  ")
		if smErr != nil {
			fmt.Fprintf(os.Stderr, "Source map serialization error: %v\n", smErr)
			os.Exit(1)
		}
		if err := os.WriteFile(*emitSourceMap, append(smBytes, '\n'), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing source map: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Source map written to %s\n", *emitSourceMap)
	}

	// --emit-ir already printed the IR above; having fallen through only to
	// populate and write the source map, stop here rather than also print
	// the full hex/asm/artifact output.
	if emitIRHandled {
		return
	}

	if *verifyLean || *verifyLeanDirect {
		var anfBytes []byte
		var anfErr error
		if *irFile != "" {
			anfBytes, anfErr = os.ReadFile(*irFile)
		} else if *sourceFile != "" {
			// Wave 66: always obtain true pre-optimization Pass-4 ANF (before Pass 4.25
			// constant folding and Pass 4.5 EC optimization) for BOTH stateless and stateful
			// contracts so Lean verifies every post-Pass-4 optimization inside its own proved
			// pipeline (avoiding missing artifact.ANF on stateless and double-folding on stateful).
			preOptOpts := opts
			preOptOpts.DisableConstantFolding = true
			preOptOpts.DisableEcOptimizer = true
			anfBytes, _, anfErr = sourceToIRJSON(*sourceFile, preOptOpts)
		} else if artifact.ANF != nil {
			anfBytes, anfErr = json.Marshal(artifact.ANF)
		} else {
			anfErr = fmt.Errorf("ANF IR not available for Lean verification")
		}
		if anfErr != nil {
			fmt.Fprintf(os.Stderr, "Lean verification error: %v\n", anfErr)
			os.Exit(1)
		}
		foldOn := *sourceFile != "" && !*disableConstFold
		ecOptOn := true
		cert, lErr := verifyArtifactWithLean(anfBytes, artifact.Script, foldOn, ecOptOn, *verifyLeanDirect)
		if lErr != nil {
			fmt.Fprintf(os.Stderr, "%v\n", lErr)
			os.Exit(1)
		}
		artifact.LeanCertificate = cert
		fmt.Fprintf(os.Stderr, "Lean 4 verified: %s (%s, %s, compilerAxioms=%d)\n", cert.Theorem, cert.Deployment, cert.Fold, cert.CompilerAxioms)
	}

	// Determine output
	var output string
	if *hexOnly {
		output = artifact.Script
	} else if *asmOnly {
		output = artifact.ASM
	} else {
		jsonBytes, err := compiler.ArtifactToJSON(artifact)
		if err != nil {
			fmt.Fprintf(os.Stderr, "JSON serialization error: %v\n", err)
			os.Exit(1)
		}
		output = string(jsonBytes)
	}

	// Write output
	if *outputFile != "" {
		if err := os.WriteFile(*outputFile, []byte(output), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing output: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Output written to %s\n", *outputFile)
	} else {
		fmt.Println(output)
	}
}

// groth16PubInputFlag collects repeated --pub flags into the public-input
// vector pinned into the emitted verifier. Values are decimal integers; the
// range check against the BN254 scalar field happens in CompileGroth16WA.
type groth16PubInputFlag []*big.Int

func (f *groth16PubInputFlag) String() string {
	parts := make([]string, len(*f))
	for i, v := range *f {
		parts[i] = v.String()
	}
	return strings.Join(parts, ",")
}

func (f *groth16PubInputFlag) Set(v string) error {
	n, ok := new(big.Int).SetString(strings.TrimSpace(v), 10)
	if !ok {
		return fmt.Errorf("--pub %q is not a decimal integer", v)
	}
	*f = append(*f, n)
	return nil
}

// runGroth16WA implements the `runarc groth16-wa` subcommand. It reads a
// `.groth16.vk.json` verifying key file and emits a Rúnar artifact JSON
// containing the witness-assisted BN254 Groth16 verifier locking script
// pre-baked for that specific VK.
//
// The caller has already stripped the "groth16-wa" word from os.Args, so
// this function uses its own flag set rather than the package-level one
// used by the legacy flag-based modes.
//
// Usage:
//
//	runar-compiler-go groth16-wa --vk path/to/vk.json --out path/to/out.runar.json
//	                              [--name MyVerifier] [--modulo-threshold 0]
func runGroth16WA() error {
	fs := flag.NewFlagSet("groth16-wa", flag.ExitOnError)
	vkPath := fs.String("vk", "", "path to .groth16.vk.json verifying key file (required)")
	outPath := fs.String("out", "", "output artifact JSON path (required)")
	contractName := fs.String("name", "", "contract name in the output artifact (default \"Groth16Verifier\")")
	moduloThreshold := fs.Int("modulo-threshold", 0, "bytes threshold for deferred mod reduction; 0 = strict (recommended, ~1.4 MB for SP1 v6's MSM-bound verifier); 2048 follows the nChain paper but is MUCH slower on today's interpreters")
	var pubInputs groth16PubInputFlag
	fs.Var(&pubInputs, "pub", "public-input scalar to pin into the verifier, as a decimal integer; repeat once per public input (required)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: runar-compiler-go groth16-wa --vk <vk.json> --out <artifact.json> --pub <scalar> [--pub <scalar> ...] [--name <ContractName>] [--modulo-threshold <int>]")
		fmt.Fprintln(fs.Output())
		fmt.Fprintln(fs.Output(), "Compiles a BN254 Groth16 witness-assisted verifier with a fixed verifying key")
		fmt.Fprintln(fs.Output(), "baked in. The resulting Rúnar artifact can be deployed as a stateless contract")
		fmt.Fprintln(fs.Output(), "via the Rúnar SDK. See spec/groth16_wa_vk.schema.json for the input format.")
		fmt.Fprintln(fs.Output())
		fmt.Fprintln(fs.Output(), "The public inputs are pinned into the script alongside the verifying key: the")
		fmt.Fprintln(fs.Output(), "verifier recomputes IC[0] + sum(pub_j * IC[j+1]) on-chain and requires the")
		fmt.Fprintln(fs.Output(), "spender's scalars to equal these. Without --pub the artifact would accept a")
		fmt.Fprintln(fs.Output(), "proof of any statement the spender picked for themselves, so it is required.")
		fmt.Fprintln(fs.Output())
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}

	if *vkPath == "" {
		fs.Usage()
		return fmt.Errorf("--vk is required")
	}
	if *outPath == "" {
		fs.Usage()
		return fmt.Errorf("--out is required")
	}

	artifact, err := compiler.CompileGroth16WA(*vkPath, compiler.Groth16WAOpts{
		ContractName:    *contractName,
		ModuloThreshold: *moduloThreshold,
		PublicInputs:    pubInputs,
	})
	if err != nil {
		return err
	}

	jsonBytes, err := compiler.ArtifactToJSON(artifact)
	if err != nil {
		return fmt.Errorf("serialize artifact: %w", err)
	}

	if err := os.WriteFile(*outPath, jsonBytes, 0644); err != nil {
		return fmt.Errorf("write %s: %w", *outPath, err)
	}

	// Size readout is the most important piece of feedback for this
	// command — the script bytes are what the user is going to deploy.
	scriptBytes := len(artifact.Script) / 2
	fmt.Fprintf(os.Stderr, "groth16-wa: wrote %s\n", *outPath)
	fmt.Fprintf(os.Stderr, "  contract: %s\n", artifact.ContractName)
	fmt.Fprintf(os.Stderr, "  script:   %d bytes (%.1f KB)\n", scriptBytes, float64(scriptBytes)/1024)
	if artifact.Groth16WA != nil {
		fmt.Fprintf(os.Stderr, "  pub ins:  %d\n", artifact.Groth16WA.NumPubInputs)
		fmt.Fprintf(os.Stderr, "  vk sha256: %s\n", artifact.Groth16WA.VKDigest)
	}
	return nil
}

// sourceToIRJSON runs passes 1-4 on a source file and renders the ANF IR as
// the canonical indented JSON that `--emit-ir` prints. Shared by `--emit-ir`
// (stdout) and `--emit-ir-to` (file) so the two modes are byte-identical by
// construction — the conformance runner compares one against the other's
// goldens.
//
// It also returns the warnings CompileSourceToIRCollectingWarnings collected
// (F-220): `--emit-ir` prints them when it skips the full compile.
func sourceToIRJSON(sourcePath string, opts compiler.CompileOptions) ([]byte, []frontend.Diagnostic, error) {
	program, warnings, err := compiler.CompileSourceToIRCollectingWarnings(sourcePath, opts)
	if err != nil {
		return nil, nil, fmt.Errorf("Compilation error: %v", err)
	}
	renameIRSources(program, sourceRenamer(sourcePath))
	// Serialize to generic map and ensure "if" values always have an
	// "else" field (even if empty) to match TS compiler IR format.
	// Go's omitempty drops empty slices, but TS always emits else: [].
	fullJSON, err := json.Marshal(program)
	if err != nil {
		return nil, nil, fmt.Errorf("JSON error: %v", err)
	}
	var raw map[string]interface{}
	// UseNumber() keeps every JSON number as its verbatim source text.
	// Without it encoding/json decodes numbers into float64 for an
	// interface{} target, which silently rounds every integer above 2^53 —
	// `9007199254740993` re-marshals as `9007199254740992`, so `--emit-ir`
	// hands a corrupted constant to whichever tier consumes it while this
	// binary's own `--hex` (which never round-trips through the map) stays
	// correct.
	dec := json.NewDecoder(bytes.NewReader(fullJSON))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil, nil, fmt.Errorf("JSON error: %v", err)
	}
	ensureIRFields(raw)
	irJSON, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("JSON error: %v", err)
	}
	return irJSON, warnings, nil
}

// ensureIRFields walks a generic JSON map and patches up fields that Go's
// omitempty drops but the TS compiler always emits:
//   - "else": [] on "if" ANF nodes
//   - "preimage": "" on "add_output" ANF nodes
func ensureIRFields(v interface{}) {
	switch val := v.(type) {
	case map[string]interface{}:
		if kind, ok := val["kind"]; ok {
			if kind == "if" {
				if _, hasElse := val["else"]; !hasElse {
					val["else"] = []interface{}{}
				}
			}
			if kind == "call" || kind == "method_call" {
				if _, hasArgs := val["args"]; !hasArgs {
					val["args"] = []interface{}{}
				}
			}
			if kind == "add_output" {
				if _, hasPreimage := val["preimage"]; !hasPreimage {
					val["preimage"] = ""
				}
			}
		}
		for _, child := range val {
			ensureIRFields(child)
		}
	case []interface{}:
		for _, item := range val {
			ensureIRFields(item)
		}
	}
}
