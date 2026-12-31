package compiler

// F-0310: two forgeries no other test ran against a complete Groth16 verifier.
//
//  1. The zero residue witness: c = 0, c⁻¹ = 0, or both. The Miller loop starts
//     from c⁻¹ and multiplies by powers of c and c⁻¹, so a zero wipes the
//     pairing product and what is left no longer depends on the statement.
//  2. A proof of another program: valid in every respect, but public input 0 is
//     not the ProgramVKeyHash the contract body fixes.
//
// As in F-0307, a zero-residue case also pins WHICH assertion aborts: the
// script cut just before the c·c⁻¹ == 1 check accepts the forged witness, the
// script cut just after it does not.
//
// Proves: the raw, WithMSM and CompileGroth16WA verifiers refuse the zero
// residues at the inverse check, for the honest SP1 v6.0.0 statement and for a
// false one; a body asserting groth16PublicInput(0) == c.ProgramVKeyHash
// refuses a valid proof whose public input 0 differs.
// Does not prove: that every other non-invertible c is refused (the general
// c·c⁻¹ != 1 cases are GK-BUG-005's), or that a node refuses these spends.

import (
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// f0310VerifiesFromInverse: the inverse check, the scaling-index range check and
// the final comparison are the last OP_VERIFYs of the verifier, in that order.
const f0310VerifiesFromInverse = 3

// The name keeps the TestGroth16WAMSM prefix: CI runs that group without the
// race detector, which the interpreter runs here would exhaust.
func TestGroth16WAMSM_F0310_RejectsZeroResidueWitness(t *testing.T) {
	vk, err := bn254witness.LoadSP1VKFromFile(sp1VKPath(t))
	if err != nil {
		t.Fatalf("LoadSP1VKFromFile: %v", err)
	}
	pubs := sp1PublicInputs(t)
	proof := sp1RawProof(t)

	// A false statement the pins and the MSM cannot catch: the same public
	// inputs with proof.A replaced by the G1 generator.
	falseProof := proof
	falseProof.A = [2]*big.Int{big.NewInt(1), big.NewInt(2)}
	f, err := bn254witness.MillerLoopProduct(vk, falseProof, pubs)
	if err != nil {
		t.Fatalf("MillerLoopProduct: %v", err)
	}
	if gk005FinalExpIsOne(f) {
		t.Fatal("premise: the false statement verifies off-chain")
	}

	zero := func() (z [12]*big.Int) {
		for i := range z {
			z[i] = new(big.Int)
		}
		return z
	}
	forgeries := []struct {
		name string
		edit func(w *bn254witness.Witness)
	}{
		{"c=0", func(w *bn254witness.Witness) { w.ResidueC = zero() }},
		{"cInv=0", func(w *bn254witness.Witness) { w.ResidueCInv = zero() }},
		{"c=0,cInv=0", func(w *bn254witness.Witness) { w.ResidueC, w.ResidueCInv = zero(), zero() }},
	}

	for _, v := range f0307Verifiers(t, vk, pubs) {
		t.Run(v.name, func(t *testing.T) {
			witness := func(t *testing.T, proof bn254witness.Proof) *bn254witness.Witness {
				t.Helper()
				build := bn254witness.GenerateWitness
				if v.msm {
					build = bn254witness.BuildFromProofWithInputs
				}
				w, err := build(vk, proof, pubs)
				if err != nil {
					t.Fatalf("witness: %v", err)
				}
				return w
			}
			if err := v.execute(t, v.lockHex, witness(t, proof)); err != nil {
				t.Fatalf("control: the honest residue witness must be accepted: %v", err)
			}

			var verifies []f0307Op
			for _, op := range f0307Parse(t, v.lockHex) {
				if op.code == 0x69 {
					verifies = append(verifies, op)
				}
			}
			// The inverse check is the third OP_VERIFY from the end: only the
			// scaling-index range check and the final comparison follow it.
			inverse := verifies[len(verifies)-f0310VerifiesFromInverse]
			const op1 = "51"
			before := v.lockHex[:2*inverse.start] + op1
			after := v.lockHex[:2*inverse.end] + op1
			for name, p := range map[string]bn254witness.Proof{"honest": proof, "false": falseProof} {
				if err := v.execute(t, after, witness(t, p)); err != nil {
					t.Fatalf("control: the %s statement's own residue pair must pass the inverse check: %v", name, err)
				}
			}

			for _, st := range []struct {
				name  string
				proof bn254witness.Proof
			}{{"HonestStatement", proof}, {"FalseStatement", falseProof}} {
				for _, forgery := range forgeries {
					t.Run(st.name+"/"+forgery.name, func(t *testing.T) {
						w := witness(t, st.proof)
						forgery.edit(w)
						if err := v.execute(t, v.lockHex, w); err == nil {
							t.Fatalf("SECURITY: the %s verifier ACCEPTED a zero residue witness", v.name)
						}
						if err := v.execute(t, before, w); err != nil {
							t.Fatalf("aborted before the inverse check: %v", err)
						}
						if err := v.execute(t, after, w); err == nil || !strings.Contains(err.Error(), "OP_VERIFY failed") {
							t.Fatalf("the inverse check did not abort: %v", err)
						}
					})
				}
			}
		})
	}
}

// Each statement below is spent against two locks that differ only in the
// ProgramVKeyHash baked into them. The proof the wrong lock refuses is the one
// the right lock accepts, so only the body's comparison can be the reason.
func TestGroth16WAMSM_F0310_RejectsWrongProgramVKeyHash(t *testing.T) {
	s := newSynthGroth16(t)
	src := `
package contracts

import runar "github.com/icellan/runar/packages/runar-go"

type VKeyBound struct {
	runar.SmartContract

	ProgramVKeyHash runar.Bigint ` + "`" + `runar:"readonly"` + "`" + `
	VkRoot          runar.Bigint ` + "`" + `runar:"readonly"` + "`" + `
}

func (c *VKeyBound) Verify() {
	runar.AssertGroth16WitnessAssistedWithMSM()
	runar.Assert(runar.Groth16PublicInput(2) == 0)
	runar.Assert(runar.Groth16PublicInput(3) == c.VkRoot)
	runar.Assert(runar.Groth16PublicInput(0) == c.ProgramVKeyHash)
}
`
	srcPath := filepath.Join(t.TempDir(), "VKeyBound.runar.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	statements := [][]*big.Int{honestPublicInputs(t), attackerPublicInputs(t)}
	locks := make([]*Artifact, len(statements))
	witnesses := make([]*bn254witness.Witness, len(statements))
	for i, pubs := range statements {
		art, err := CompileFromSource(srcPath, CompileOptions{
			Groth16WAVKey:   s.vkPath,
			ConstructorArgs: map[string]interface{}{"programVKeyHash": pubs[0], "vkRoot": pubs[3]},
		})
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		if len(art.ConstructorSlots) != 0 {
			t.Fatalf("constructor args were not baked in: %+v", art.ConstructorSlots)
		}
		proof := s.proofFor(pubs)
		s.sanityCheck(t, proof, pubs)
		w, err := bn254witness.BuildFromProofWithInputs(s.vk, proof, pubs)
		if err != nil {
			t.Fatalf("BuildFromProofWithInputs: %v", err)
		}
		locks[i], witnesses[i] = art, w
	}
	for l, art := range locks {
		for p, w := range witnesses {
			t.Run(fmt.Sprintf("lock%d_proof%d", l, p), func(t *testing.T) {
				err := executeArtifactWithWitness(t, art, w)
				if l == p {
					if err != nil {
						t.Fatalf("control: a valid proof of the pinned program must be accepted: %v", err)
					}
					return
				}
				if err == nil {
					t.Fatal("SECURITY: a valid proof of another program was ACCEPTED")
				}
				// The slot 0 check is the last thing the script evaluates (slots 2
				// and 3 are equal in both statements) and leaves its
				// result on the stack, so its refusal is a false top item, not an
				// abort inside the verifier.
				if !strings.Contains(err.Error(), "false stack entry") {
					t.Fatalf("refused inside the verifier, not by the body: %v", err)
				}
			})
		}
	}
}
