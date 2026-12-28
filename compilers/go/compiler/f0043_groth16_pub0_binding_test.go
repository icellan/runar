package compiler

// F-0043 (CL-BUG-001, GK-BUG-001): the R2-MSM-UNBOUND gate counted the proved
// statement as bound when ANY one of the five public inputs was fixed. The
// SP1 Groth16 verifying key is shared by every SP1 program; only pub_0, the
// program verifying-key hash, says which program was proved. A contract that
// fixed only pub_2 (the exit code, 0 for every successful run) could be spent
// with a proof of any program that exits 0.
//
// User decision (2026-12-28): pub_0 must be bound, by a pin in the vk.json or
// by a top-level assert in the body. No other slot, alone or together with
// others, counts.
//
// Proves: the frontend, --source and --ir each refuse every set of slots
// without pub_0, whether it is fixed by the vk.json, the body or both, and
// still accept pub_0 fixed by either one next to other slots.
// Does not prove: that a contract binding only pub_0 is safe. pub_2 (the exit
// code) and pub_3 (the vk root), which SP1's own verifier checks, and pub_1
// (the committed values) may still be left to the spender.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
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
	if !strings.Contains(err.Error(), "groth16PublicInput(0)") {
		t.Fatalf("%s: the diagnostic must name groth16PublicInput(0), the slot to bind; got: %v", what, err)
	}
}

func TestGroth16WAMSM_F0043_RefusesStatementWithoutPub0(t *testing.T) {
	for _, c := range []struct {
		name       string
		body, pins []int
	}{
		{"body_1", []int{1}, nil},
		{"body_2", []int{2}, nil},
		{"body_3", []int{3}, nil},
		{"body_4", []int{4}, nil},
		{"body_1_2_3_4", []int{1, 2, 3, 4}, nil},
		{"pin_1", nil, []int{1}},
		{"pin_2", nil, []int{2}},
		{"pin_3", nil, []int{3}},
		{"pin_4", nil, []int{4}},
		{"pin_1_2_3_4", nil, []int{1, 2, 3, 4}},
		{"body_1_pin_2_3_4", []int{1}, []int{2, 3, 4}},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			opts := CompileOptions{Groth16WAVKey: f0043VK(t, c.pins...)}
			src := r2MSMWriteContract(t, "NoPub0", f0043Body(c.body...))
			t.Run("frontend", func(t *testing.T) {
				_, err := CompileSourceToIR(src, opts)
				f0043RequireRefusal(t, err, "frontend")
			})
			t.Run("source", func(t *testing.T) {
				_, err := CompileFromSource(src, opts)
				f0043RequireRefusal(t, err, "--source")
			})
			t.Run("ir", func(t *testing.T) {
				// A key that pins pub_0 gets the body past the frontend.
				prog, err := CompileSourceToIR(src, CompileOptions{Groth16WAVKey: f0043VK(t, 0)})
				if err != nil {
					t.Fatalf("CompileSourceToIR (pub_0 pinned): %v", err)
				}
				_, err = CompileFromProgram(prog, opts)
				f0043RequireRefusal(t, err, "--ir")
			})
		})
	}
}

// TestGroth16WAMSM_F0043_RefusesRetargetedIR retargets the index constant of
// a body that binds pub_0 to pub_2. Only the --ir copy of the rule sees it.
func TestGroth16WAMSM_F0043_RefusesRetargetedIR(t *testing.T) {
	prog, err := CompileSourceToIR(r2MSMWriteContract(t, "Retarget", f0043Body(0)))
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
				if body[bi].Name == b.Value.Args[0] {
					body[bi].Value = ir.ANFValue{Kind: "load_const", RawValue: json.RawMessage("2")}
					n++
				}
			}
		}
	}
	if n != 1 {
		t.Fatalf("premise: want one groth16PublicInput index constant, retargeted %d", n)
	}
	if err := ir.DecodeConstants(prog); err != nil {
		t.Fatalf("DecodeConstants: %v", err)
	}
	_, err = CompileFromProgram(prog, CompileOptions{Groth16WAVKey: f0043VK(t)})
	f0043RequireRefusal(t, err, "--ir with the index retargeted to 2")
}

func TestGroth16WAMSM_F0043_AcceptsPub0(t *testing.T) {
	for _, c := range []struct {
		name       string
		body, pins []int
	}{
		{"body_0", []int{0}, nil},
		{"body_2_then_0", []int{2, 0}, nil},
		{"pin_0", nil, []int{0}},
		{"body_0_pin_2_3", []int{0}, []int{2, 3}},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			opts := CompileOptions{Groth16WAVKey: f0043VK(t, c.pins...)}
			src := r2MSMWriteContract(t, "WithPub0", f0043Body(c.body...))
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
