package main

import (
	_ "embed"
	"fmt"
	"math/big"

	gocompiler "github.com/icellan/runar/compilers/go/compiler"
	"github.com/icellan/runar/compilers/go/frontend"
	"github.com/icellan/runar/compilers/go/ir"
)

func compileBlackjackBet(playerPubKeyHex, housePubKeyHex string, oraclePubKey *big.Int, oracleThreshold int64, betAmount int64) (scriptHex string, scriptAsm string, err error) {
	artifact, err := compileBlackjackArtifact(playerPubKeyHex, housePubKeyHex, oraclePubKey, oracleThreshold, betAmount)
	if err != nil {
		return "", "", err
	}
	return artifact.Script, artifact.ASM, nil
}

func compileBlackjackArtifact(playerPubKeyHex, housePubKeyHex string, oraclePubKey *big.Int, oracleThreshold int64, betAmount int64) (*gocompiler.Artifact, error) {
	source, err := readContractSource()
	if err != nil {
		return nil, fmt.Errorf("read contract: %w", err)
	}

	// The demo bakes these seven values in; that patch is the one deliberate
	// difference from a plain CLI compile and it stays.
	return compileThroughAppPath(source, "BlackjackBet.runar.ts", func(program *ir.ANFProgram) {
		for i := range program.Properties {
			switch program.Properties[i].Name {
			case "playerPubKey":
				program.Properties[i].InitialValue = playerPubKeyHex
			case "housePubKey":
				program.Properties[i].InitialValue = housePubKeyHex
			case "oraclePubKey":
				program.Properties[i].InitialValue = new(big.Int).Set(oraclePubKey)
			case "oracleThreshold":
				program.Properties[i].InitialValue = float64(oracleThreshold)
			case "betAmount":
				program.Properties[i].InitialValue = float64(betAmount)
			case "p2pkhPrefix":
				program.Properties[i].InitialValue = "1976a914"
			case "p2pkhSuffix":
				program.Properties[i].InitialValue = "88ac"
			}
		}
	})
}

// compileThroughAppPath is the demo's compile pipeline: parse, validate,
// typecheck, expand fixed arrays (pass 3b), lower to ANF, let `patch` edit the
// ANF program, then the official entry point (constant folding, the EC
// optimizer, dead-binding elimination, the peephole pass). compileBlackjackBet
// calls it with the demo's property patch; the pipeline tests call it with a
// FixedArray fixture so that pass 3b is exercised by the path the app really
// uses (F-1162).
func compileThroughAppPath(source []byte, fileName string, patch func(program *ir.ANFProgram)) (*gocompiler.Artifact, error) {
	parseResult := frontend.ParseSource(source, fileName)
	if len(parseResult.Errors) > 0 {
		return nil, fmt.Errorf("parse: %v", parseResult.Errors)
	}

	validResult := frontend.Validate(parseResult.Contract)
	if len(validResult.Errors) > 0 {
		return nil, fmt.Errorf("validate: %v", validResult.Errors)
	}

	tcResult := frontend.TypeCheck(parseResult.Contract)
	if len(tcResult.Errors) > 0 {
		return nil, fmt.Errorf("typecheck: %v", tcResult.Errors)
	}

	// R-091: pass 3b, missing here as it was in the sibling webapp.
	expandResult := frontend.ExpandFixedArrays(parseResult.Contract)
	if len(expandResult.Errors) > 0 {
		return nil, fmt.Errorf("expand fixed arrays: %v", expandResult.Errors)
	}

	program := frontend.LowerToANF(expandResult.Contract)
	if patch != nil {
		patch(program)
	}

	// R-091: everything after the patch goes through the official entry point,
	// so this demo gets constant folding, the EC optimizer, dead-binding
	// elimination and the peephole pass — the passes a hand-rolled
	// LowerToStack + Emit skips.
	artifact, err := gocompiler.CompileFromProgram(program)
	if err != nil {
		return nil, fmt.Errorf("compile: %w", err)
	}
	return artifact, nil
}

// contractSource is the contract this demo compiles. It is embedded because
// the packaged binary runs from an image that holds nothing but the executable
// (F-0224); looking for the file on disk found it only in a source checkout.
//
//go:embed BlackjackBet.runar.ts
var contractSource []byte

func readContractSource() ([]byte, error) {
	if len(contractSource) == 0 {
		return nil, fmt.Errorf("embedded BlackjackBet.runar.ts is empty")
	}
	return contractSource, nil
}
