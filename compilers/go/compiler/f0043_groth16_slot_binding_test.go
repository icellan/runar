package compiler

// F-0043 (CL-BUG-001, GK-BUG-001): the R2-MSM-UNBOUND gate counted the proved
// statement as bound when ANY one of the five public inputs was fixed. For an
// SP1 proof that is not enough. SP1's own verifier (SP1VerifierGroth16.sol,
// v6.0.0) fixes three inputs besides the output digest:
//
//   - pub_0, the program verifying-key hash. The Groth16 key is shared by
//     every SP1 program, so without it any program's proof counts.
//   - pub_2, the exit code, must be 0. Without it a run that failed counts.
//   - pub_3, the vk root, must be the constant of the SP1 version. The circuit
//     only publishes it, so without it a proof can be built with other
//     recursion programs that claim any program and any output.
//
// User decision (2026-12-28): slots 0, 2 and 3 must each be bound, by a pin in
// the vk.json or by a top-level assert in the body. The two combine per slot.
//
// Proves: the frontend, --source and --ir each refuse every tested set that
// misses one of the three slots, and accept the three slots however they are
// split between pins and asserts; StatelessGroth16WA, executed, refuses a
// valid proof that differs only in pub_0, only in pub_2 or only in pub_3.
// The vk root compiled into the two integration contracts is SP1's VK_ROOT.
// Does not prove: that a user contract binds the right values, or that pub_1 (the
// digest of the committed values) is tied to anything; both are the author's
// job. No proof built with a foreign vk root is run: the proofs here come from
// a synthetic key whose exponents are known.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

func f0043Body(slots ...int) string {
	lines := []string{"\trunar.Assert(x == 1)"}
	for _, i := range slots {
		lines = append(lines, fmt.Sprintf("\trunar.Assert(runar.Groth16PublicInput(%d) == c.Pinned)", i))
	}
	return strings.Join(lines, "\n")
}

// f0043VK is the real SP1 v6 key with the given slots pinned.
func f0043VK(t *testing.T, slots ...int) string {
	t.Helper()
	if len(slots) == 0 {
		return sp1VKPath(t)
	}
	return writePinnedVK(t, sp1VKPath(t), pinsFrom(sp1PublicInputs(t), slots...))
}

func f0043RequireRefusal(t *testing.T, err error, what string) {
	t.Helper()
	r2MSMRequireUnbound(t, err, what)
	if !strings.Contains(err.Error(), "public inputs 0, 2 and 3") {
		t.Fatalf("%s: the diagnostic must name public inputs 0, 2 and 3; got: %v", what, err)
	}
}

func TestGroth16WAMSM_F0043_RefusesMissingSlot(t *testing.T) {
	for _, c := range []struct {
		name       string
		body, pins []int
	}{
		{"body_0", []int{0}, nil},
		{"body_1", []int{1}, nil},
		{"body_2", []int{2}, nil},
		{"body_3", []int{3}, nil},
		{"body_4", []int{4}, nil},
		{"body_all_but_0", []int{1, 2, 3, 4}, nil},
		{"body_all_but_2", []int{0, 1, 3, 4}, nil},
		{"body_all_but_3", []int{0, 1, 2, 4}, nil},
		{"pin_0", nil, []int{0}},
		{"pin_1", nil, []int{1}},
		{"pin_2", nil, []int{2}},
		{"pin_3", nil, []int{3}},
		{"pin_4", nil, []int{4}},
		{"pin_all_but_0", nil, []int{1, 2, 3, 4}},
		{"pin_all_but_2", nil, []int{0, 1, 3, 4}},
		{"pin_all_but_3", nil, []int{0, 1, 2, 4}},
		{"body_1_2_pin_3_4", []int{1, 2}, []int{3, 4}},
		{"body_0_1_pin_3_4", []int{0, 1}, []int{3, 4}},
		{"body_0_1_pin_2_4", []int{0, 1}, []int{2, 4}},
		{"body_0_2_pin_0_2", []int{0, 2}, []int{0, 2}},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			opts := CompileOptions{Groth16WAVKey: f0043VK(t, c.pins...)}
			src := r2MSMWriteContract(t, "Missing", f0043Body(c.body...))
			t.Run("frontend", func(t *testing.T) {
				_, err := CompileSourceToIR(src, opts)
				f0043RequireRefusal(t, err, "frontend")
			})
			t.Run("source", func(t *testing.T) {
				_, err := CompileFromSource(src, opts)
				f0043RequireRefusal(t, err, "--source")
			})
			t.Run("ir", func(t *testing.T) {
				// A key that pins all three slots gets the body past the frontend.
				prog, err := CompileSourceToIR(src, CompileOptions{Groth16WAVKey: f0043VK(t, 0, 2, 3)})
				if err != nil {
					t.Fatalf("CompileSourceToIR (0, 2 and 3 pinned): %v", err)
				}
				_, err = CompileFromProgram(prog, opts)
				f0043RequireRefusal(t, err, "--ir")
			})
		})
	}
}

// TestGroth16WAMSM_F0043_RefusesRetargetedIR changes one index constant of a
// body that binds slots 0, 2 and 3 to 1. Only the --ir copy of the rule sees it.
func TestGroth16WAMSM_F0043_RefusesRetargetedIR(t *testing.T) {
	for _, slot := range []string{"0", "2", "3"} {
		slot := slot
		t.Run("slot_"+slot, func(t *testing.T) {
			prog, err := CompileSourceToIR(r2MSMWriteContract(t, "Retarget", f0043Body(0, 2, 3)))
			if err != nil {
				t.Fatalf("CompileSourceToIR: %v", err)
			}
			n := 0
			for mi := range prog.Methods {
				body := prog.Methods[mi].Body
				for _, b := range body {
					if b.Value.Kind != "call" || b.Value.Func != "groth16PublicInput" {
						continue
					}
					for bi := range body {
						if body[bi].Name == b.Value.Args[0] && string(body[bi].Value.RawValue) == slot {
							body[bi].Value = ir.ANFValue{Kind: "load_const", RawValue: json.RawMessage("1")}
							n++
						}
					}
				}
			}
			if n != 1 {
				t.Fatalf("premise: want one groth16PublicInput index constant %s, retargeted %d", slot, n)
			}
			if err := ir.DecodeConstants(prog); err != nil {
				t.Fatalf("DecodeConstants: %v", err)
			}
			_, err = CompileFromProgram(prog, CompileOptions{Groth16WAVKey: f0043VK(t)})
			f0043RequireRefusal(t, err, "--ir with index "+slot+" retargeted to 1")
		})
	}
}

// TestGroth16WAMSM_F0043_RefusesSlotComparedWithParameter: comparing one of the
// three slots with a method parameter leaves it to the spender, whichever it is.
func TestGroth16WAMSM_F0043_RefusesSlotComparedWithParameter(t *testing.T) {
	bound := "runar.Assert(runar.Groth16PublicInput(%d) == c.Pinned)"
	for _, slot := range []int{0, 2, 3} {
		slot := slot
		t.Run(fmt.Sprintf("slot_%d", slot), func(t *testing.T) {
			good := fmt.Sprintf(bound, slot)
			body := strings.Replace(f0043Body(0, 2, 3), good, strings.Replace(good, "c.Pinned", "x", 1), 1)
			src := r2MSMWriteContract(t, "ParamSlot", body)
			_, err := CompileSourceToIR(src)
			f0043RequireRefusal(t, err, "frontend")
			prog, err := CompileSourceToIR(src, CompileOptions{Groth16WAVKey: f0043VK(t, 0, 2, 3)})
			if err != nil {
				t.Fatalf("CompileSourceToIR (0, 2 and 3 pinned): %v", err)
			}
			_, err = CompileFromProgram(prog, CompileOptions{Groth16WAVKey: f0043VK(t)})
			f0043RequireRefusal(t, err, "--ir")
		})
	}
}

func TestGroth16WAMSM_F0043_AcceptsSlots023(t *testing.T) {
	for _, c := range []struct {
		name       string
		body, pins []int
	}{
		{"body_0_2_3", []int{0, 2, 3}, nil},
		{"body_any_order", []int{3, 1, 0, 2}, nil},
		{"pin_0_2_3", nil, []int{0, 2, 3}},
		{"body_0_pin_2_3", []int{0}, []int{2, 3}},
		{"body_2_3_pin_0", []int{2, 3}, []int{0}},
		{"body_0_2_pin_3", []int{0, 2}, []int{3}},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			opts := CompileOptions{Groth16WAVKey: f0043VK(t, c.pins...)}
			src := r2MSMWriteContract(t, "Bound023", f0043Body(c.body...))
			if _, err := CompileFromSource(src, opts); err != nil {
				t.Fatalf("--source: %v", err)
			}
			prog, err := CompileSourceToIR(src, opts)
			if err != nil {
				t.Fatalf("frontend: %v", err)
			}
			if _, err := CompileFromProgram(prog, opts); err != nil {
				t.Fatalf("--ir: %v", err)
			}
		})
	}
}

// TestGroth16WAMSM_F0043_ContractsCarrySP1VKRoot: the integration contracts fix
// slot 3 to a byte string. A wrong byte there would lock every output for good,
// so the compiled constant is compared with VK_ROOT() as SP1 publishes it
// (succinctlabs/sp1-contracts, contracts/src/v6.0.0/SP1VerifierGroth16.sol)
// and with slot 3 of the SP1 fixture.
func TestGroth16WAMSM_F0043_ContractsCarrySP1VKRoot(t *testing.T) {
	const vkRoot = "008cd56e10c2fe24795cff1e1d1f40d3a324528d315674da45d26afb376e8670"
	want, ok := new(big.Int).SetString(vkRoot, 16)
	if !ok {
		t.Fatal("bad VK_ROOT literal")
	}
	if fixture := sp1PublicInputs(t)[3]; fixture.Cmp(want) != 0 {
		t.Fatalf("fixture slot 3 is %s, VK_ROOT is %s", fixture, want)
	}
	for _, name := range []string{"StatelessGroth16WA", "RollupGroth16WAMSM"} {
		name := name
		t.Run(name, func(t *testing.T) {
			src, err := filepath.Abs(filepath.Join("..", "..", "..", "integration", "go", "contracts", name+".runar.go"))
			if err != nil {
				t.Fatal(err)
			}
			for _, noFold := range []bool{false, true} {
				art, err := CompileFromSource(src, CompileOptions{Groth16WAVKey: sp1VKPath(t), DisableConstantFolding: noFold})
				if err != nil {
					t.Fatalf("compile: %v", err)
				}
				for _, p := range art.ABI.Constructor.Params {
					if strings.EqualFold(p.Name, "vkRoot") {
						t.Fatal("the vk root is a constructor arg; a typo in it locks the output")
					}
				}
				// <32 bytes> OP_BIN2NUM OP_NUMEQUALVERIFY
				found := regexp.MustCompile("20([0-9a-f]{64})819d").FindAllStringSubmatch(art.Script, -1)
				if len(found) != 1 {
					t.Fatalf("want one 32-byte constant compared as a number, found %d", len(found))
				}
				le, err := hex.DecodeString(found[0][1])
				if err != nil {
					t.Fatal(err)
				}
				slices.Reverse(le) // script numbers are little-endian
				if got := new(big.Int).SetBytes(le); got.Cmp(want) != 0 {
					t.Fatalf("compiled vk root is %064x, want %s", got, vkRoot)
				}
			}
		})
	}
}

// TestGroth16WAMSM_F0043_StatelessContractRefusesOtherStatement runs the
// integration contract against valid proofs that each change one input.
func TestGroth16WAMSM_F0043_StatelessContractRefusesOtherStatement(t *testing.T) {
	s := newSynthGroth16(t)
	honest := honestPublicInputs(t)
	src, err := filepath.Abs(filepath.Join("..", "..", "..", "integration", "go", "contracts", "StatelessGroth16WA.runar.go"))
	if err != nil {
		t.Fatal(err)
	}
	art, err := CompileFromSource(src, CompileOptions{
		Groth16WAVKey:   s.vkPath,
		ConstructorArgs: map[string]interface{}{"programVKeyHash": honest[0]},
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(art.ConstructorSlots) != 0 {
		t.Fatalf("constructor args were not baked in: %+v", art.ConstructorSlots)
	}
	run := func(pubs []*big.Int) error {
		proof := s.proofFor(pubs)
		s.sanityCheck(t, proof, pubs)
		w, err := bn254witness.BuildFromProofWithInputs(s.vk, proof, pubs)
		if err != nil {
			t.Fatalf("BuildFromProofWithInputs: %v", err)
		}
		return executeArtifactWithWitness(t, art, w)
	}
	if err := run(honest); err != nil {
		t.Fatalf("control: the honest proof must be accepted: %v", err)
	}
	for _, slot := range []int{0, 2, 3} {
		slot := slot
		t.Run(fmt.Sprintf("slot_%d", slot), func(t *testing.T) {
			pubs := append([]*big.Int(nil), honest...)
			pubs[slot] = new(big.Int).Add(honest[slot], big.NewInt(1))
			if err := run(pubs); err == nil {
				t.Fatalf("SECURITY: a valid proof with another public input %d was accepted", slot)
			}
		})
	}
}
