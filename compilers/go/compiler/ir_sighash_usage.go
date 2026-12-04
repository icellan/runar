package compiler

import (
	"fmt"
	"regexp"

	"github.com/icellan/runar/compilers/go/ir"
)

// F-0128: the @sighash field-usage rules (frontend/sighash_validate.go, issue
// #123) on the --ir path. IR input skips the validator, so a public method
// declaring a relaxed sigHashType compiled even when it read a preimage field
// that mode zeroes or bound outputs that mode does not commit to. The rules
// are re-derived on the ANF in the source rule order, with diagnostics shared
// verbatim by all seven tiers (TS reference:
// packages/runar-compiler/src/passes/ir-sighash-usage.ts, which documents the
// ANF reading of each source usage and what the ANF cannot carry).
//
// Per public method that declares a sigHashType, walking its body at every
// depth and into each private method a method_call reaches:
//
//	hashPrevouts read    call extractHashPrevouts
//	hashSequence read    call extractHashSequence
//	hashOutputs read     call extractOutputHash / extractOutputs
//	prevout-script bind  load_param _prevOutScript_<digits>
//	output assertion     load_param _serialisedOutputs
//	state / data outputs add_output, add_raw_output / add_data_output, counted
//	                     in the public method's own body only (a delegated
//	                     output intrinsic keeps N-055's diagnostic)
//	state continuation   StatefulSmartContract and scaffoldShape needsChange

var irPrevOutScriptWitness = regexp.MustCompile(`^_prevOutScript_[0-9]+$`)

type irSighashScan struct {
	hashPrevouts, hashSequence, hashOutputs []string
	prevoutScript, outputAsserts            int
	stateOutputs, dataOutputs               int
}

func scanIRSighashMethod(program *ir.ANFProgram, m *ir.ANFMethod) irSighashScan {
	var scan irSighashScan
	privates := map[string]*ir.ANFMethod{}
	for i := range program.Methods {
		if !program.Methods[i].IsPublic && program.Methods[i].Name != "constructor" {
			if _, seen := privates[program.Methods[i].Name]; !seen {
				privates[program.Methods[i].Name] = &program.Methods[i]
			}
		}
	}
	visiting := map[string]bool{}
	var walk func(bindings []ir.ANFBinding, inHelper bool)
	walk = func(bindings []ir.ANFBinding, inHelper bool) {
		for i := range bindings {
			v := &bindings[i].Value
			switch v.Kind {
			case "call":
				switch v.Func {
				case "extractHashPrevouts":
					scan.hashPrevouts = append(scan.hashPrevouts, v.Func)
				case "extractHashSequence":
					scan.hashSequence = append(scan.hashSequence, v.Func)
				case "extractOutputHash", "extractOutputs":
					scan.hashOutputs = append(scan.hashOutputs, v.Func)
				}
			case "load_param":
				if irPrevOutScriptWitness.MatchString(v.Name) {
					scan.prevoutScript++
				}
				if v.Name == "_serialisedOutputs" {
					scan.outputAsserts++
				}
			case "add_output", "add_raw_output":
				if !inHelper {
					scan.stateOutputs++
				}
			case "add_data_output":
				if !inHelper {
					scan.dataOutputs++
				}
			case "method_call":
				if t, ok := privates[v.Method]; ok && !visiting[t.Name] {
					visiting[t.Name] = true
					walk(t.Body, true)
					delete(visiting, t.Name)
				}
			case "if":
				walk(v.Then, inHelper)
				walk(v.Else, inHelper)
			case "loop":
				walk(v.Body, inHelper)
			}
		}
	}
	walk(m.Body, false)
	return scan
}

func irSighashMethodViolation(program *ir.ANFProgram, m *ir.ANFMethod, stateful bool) error {
	if m.SigHashType == nil {
		return nil
	}
	mode := *m.SigHashType
	base := mode & 0x1f
	acp := mode&0x80 != 0
	p := fmt.Sprintf("IR validation: method '%s' declares sigHashType %d", m.Name, mode)
	scan := scanIRSighashMethod(program, m)
	needsContinuation := false
	if stateful {
		needsContinuation, _, _ = scaffoldShape(program, m)
	}

	if acp {
		if len(scan.hashPrevouts) > 0 {
			return fmt.Errorf("%s: '%s' reads hashPrevouts, which ANYONECANPAY zeroes; the covenant cannot constrain the input set", p, scan.hashPrevouts[0])
		}
		if scan.prevoutScript > 0 {
			return fmt.Errorf("%s: 'extractPrevOutputScript' binds a companion input's prevout script, but ANYONECANPAY zeroes hashPrevouts, so the input set is unconstrained", p)
		}
	}
	if !(base == 0x01 && !acp) && len(scan.hashSequence) > 0 {
		return fmt.Errorf("%s: '%s' reads hashSequence, which every mode other than SIGHASH_ALL zeroes", p, scan.hashSequence[0])
	}
	if base == 0x02 {
		if needsContinuation {
			return fmt.Errorf("%s: the method binds a state continuation through hashOutputs, but NONE commits to no outputs", p)
		}
		if len(scan.hashOutputs) > 0 {
			return fmt.Errorf("%s: '%s' reads hashOutputs, which NONE zeroes", p, scan.hashOutputs[0])
		}
		if scan.outputAsserts > 0 {
			return fmt.Errorf("%s: 'requireOutputP2PKH' asserts an output, but NONE commits to no outputs", p)
		}
		if n := scan.stateOutputs + scan.dataOutputs; n > 0 {
			return fmt.Errorf("%s: the method emits %d output(s), but NONE commits to no outputs", p, n)
		}
	}
	if base == 0x03 {
		if scan.outputAsserts > 0 {
			return fmt.Errorf("%s: 'requireOutputP2PKH' asserts an output at a fixed index, but SINGLE commits only to the output at this input's index", p)
		}
		mutateOnly := needsContinuation && scan.stateOutputs == 0 && scan.dataOutputs == 0
		stateOutputs := scan.stateOutputs
		if stateOutputs == 0 && needsContinuation {
			stateOutputs = 1
		}
		if committed := stateOutputs + scan.dataOutputs; !mutateOnly && committed > 1 {
			return fmt.Errorf("%s: SINGLE commits only to the output at this input's index, but the method binds %d outputs", p, committed)
		}
	}
	return nil
}

// checkIRSighashUsage returns the first @sighash field-usage violation, public
// methods in declaration order. parentClass is the declared or inferred one.
func checkIRSighashUsage(program *ir.ANFProgram, parentClass string) error {
	stateful := parentClass == "StatefulSmartContract"
	for i := range program.Methods {
		m := &program.Methods[i]
		if !m.IsPublic || m.Name == "constructor" {
			continue
		}
		if err := irSighashMethodViolation(program, m, stateful); err != nil {
			return err
		}
	}
	return nil
}
