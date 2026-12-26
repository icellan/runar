//go:build integration

package integration

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	bn254 "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// F-0974: on-chain negatives for what the witness-assisted Groth16 verifiers
// bind besides the pairing equation itself: the vk.json pins, the canonical
// range of a public input, membership of proof.B in G2, and the owner key.
//
// Every attack here is broadcast, so the node's script interpreter is what
// refuses it, and every attack has a control showing that the same spend is
// accepted once the one thing under test is put right. These tests start from
// a contract that already refuses the attacks; the controls are what makes
// each refusal evidence about the check it names.
//
// What this file does NOT prove: that no other statement-binding hole exists,
// or anything about the raw, statement-unbound verifier that
// groth16_wa_test.go deploys to test the verifier math.

// synthGroth16VK is a verifying key whose discrete logs are known, so a VALID
// proof can be made for any five public inputs. With the SP1 key only the one
// recorded proof exists, and a changed public input would fail the pairing
// whether or not the pins are enforced.
//
//	alpha = 7·G1, beta = 11·G2, gamma = 13·G2, delta = 17·G2, IC[j] = ic[j]·G1
type synthGroth16VK struct {
	vk bn254witness.VerifyingKey
	ic [6]int64
}

func synthG1(k *big.Int) bn254.G1Affine {
	_, _, g1, _ := bn254.Generators()
	var p bn254.G1Affine
	p.ScalarMultiplication(&g1, new(big.Int).Mod(k, fr.Modulus()))
	return p
}

func synthG2(k int64) bn254.G2Affine {
	_, _, _, g2 := bn254.Generators()
	var p bn254.G2Affine
	p.ScalarMultiplication(&g2, big.NewInt(k))
	return p
}

func newSynthGroth16VK() *synthGroth16VK {
	s := &synthGroth16VK{ic: [6]int64{2, 3, 5, 7, 11, 13}}
	ic := make([]bn254.G1Affine, len(s.ic))
	for i, k := range s.ic {
		ic[i] = synthG1(big.NewInt(k))
	}
	s.vk = bn254witness.NewVerifyingKeyFromPositive(
		synthG1(big.NewInt(7)), synthG2(11), synthG2(13), synthG2(17), ic)
	return s
}

// witnessFor returns a witness bundle carrying a valid proof that the five
// public inputs are pubs: with B = G2 and C = G1 the verification equation
// needs A = (7·11 + 13·(ic[0] + sum pubs[j]·ic[j+1]) + 17)·G1.
func (s *synthGroth16VK) witnessFor(t *testing.T, pubs []*big.Int) *bn254witness.Witness {
	t.Helper()
	a := big.NewInt(s.ic[0])
	for j, p := range pubs {
		a.Add(a, new(big.Int).Mul(p, big.NewInt(s.ic[j+1])))
	}
	a.Mul(a, big.NewInt(13)).Add(a, big.NewInt(7*11+17))
	proof := bn254witness.GnarkProofToWitnessInputs(synthG1(a), synthG2(1), synthG1(big.NewInt(1)))
	w, err := bn254witness.BuildFromProofWithInputs(s.vk, proof, pubs)
	if err != nil {
		t.Fatalf("BuildFromProofWithInputs: %v", err)
	}
	return w
}

// writePinned writes the key as a vk.json that pins public inputs 0, 2 and 3
// to the values in pubs, the slots writePinnedSP1V6VK pins.
func (s *synthGroth16VK) writePinned(t *testing.T, pubs []*big.Int) string {
	t.Helper()
	g1 := func(p [2]*big.Int) map[string]string {
		return map[string]string{"x": p[0].String(), "y": p[1].String()}
	}
	g2 := func(p [4]*big.Int) map[string]string {
		return map[string]string{"x0": p[0].String(), "x1": p[1].String(), "y0": p[2].String(), "y1": p[3].String()}
	}
	ic := make([]map[string]string, len(s.vk.IC))
	for i, p := range s.vk.IC {
		ic[i] = g1(*p)
	}
	pins := map[string]string{}
	for _, i := range []int{0, 2, 3} {
		pins[strconv.Itoa(i)] = pubs[i].String()
	}
	out, err := json.Marshal(map[string]interface{}{
		"version": "synthetic", "curve": "bn254", "numPubInputs": 5, "convention": "sp1-negated",
		"alphaG1": g1(s.vk.AlphaG1), "betaNegG2": g2(s.vk.BetaNegG2),
		"gammaNegG2": g2(s.vk.GammaNegG2), "deltaNegG2": g2(s.vk.DeltaNegG2),
		"ic": ic, "pinnedPublicInputs": pins,
	})
	if err != nil {
		t.Fatalf("encode synthetic vk.json: %v", err)
	}
	p := filepath.Join(t.TempDir(), "vk.synthetic.json")
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatalf("write synthetic vk.json: %v", err)
	}
	return p
}

// advanceRollupGroth16WA deploys RollupGroth16WA compiled with vkPath and
// broadcasts one otherwise honest advanceState carrying w.
func advanceRollupGroth16WA(t *testing.T, vkPath string, w *bn254witness.Witness) (*helpers.BatchRPCProvider, int, error) {
	t.Helper()
	contract, wallet := deployRollupGroth16WA(t, vkPath)
	provider := helpers.NewBatchRPCProvider()
	t.Cleanup(func() { provider.MineAll() })
	signer, err := helpers.SDKSignerFromWallet(wallet)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	before := provider.BroadcastAttempts
	_, _, err = contract.Call("advanceState", []interface{}{hexStateRoot(1), int64(1)},
		provider, signer, &runar.CallOptions{Groth16WAWitness: w})
	return provider, before, err
}

func requireGroth16ScriptRejection(t *testing.T, provider *helpers.BatchRPCProvider, before int, err error) {
	t.Helper()
	if bad := helpers.CheckNodeRejected(provider, before, err, helpers.ScriptVerifyFailed); bad != nil {
		t.Fatalf("not a node rejection: %v", bad)
	}
	t.Logf("rejected as expected: %v", err)
}

// TestRollupGroth16WA_AdvanceState_RejectsUnpinnedExitCode spends
// RollupGroth16WA with a VALID proof of another statement: public input 2, the
// exit code, is one more than the pinned value. The proof, the MSM and the
// pairing all hold, so only the pin can refuse it.
//
// Control: the same witness advances a contract that is compiled from the same
// key and pins that other exit code.
func TestRollupGroth16WA_AdvanceState_RejectsUnpinnedExitCode(t *testing.T) {
	pinned, err := bn254witness.LoadSP1PublicInputs(sp1V6FixturePath(t, "groth16_public_inputs.txt"))
	if err != nil {
		t.Fatalf("LoadSP1PublicInputs: %v", err)
	}
	other := append([]*big.Int(nil), pinned...)
	other[2] = new(big.Int).Add(pinned[2], big.NewInt(1))

	key := newSynthGroth16VK()
	w := key.witnessFor(t, other)

	if _, _, err := advanceRollupGroth16WA(t, key.writePinned(t, other), w); err != nil {
		t.Fatalf("control: a contract pinning this exit code must accept the proof: %v", err)
	}
	provider, before, err := advanceRollupGroth16WA(t, key.writePinned(t, pinned), w)
	requireGroth16ScriptRejection(t, provider, before, err)
}

// TestRollupGroth16WA_AdvanceState_RejectsNonCanonicalPublicInput replaces
// public input 1 with pub_1 + r, r being the order of the group. The sum over
// the IC points is the same, so the recorded SP1 proof still verifies, but a
// contract reading the input would see a different integer. Slot 1 is not
// pinned, so only the range check in the preamble can refuse it.
//
// Control: TestRollupGroth16WA_AdvanceState accepts this witness with pub_1.
func TestRollupGroth16WA_AdvanceState_RejectsNonCanonicalPublicInput(t *testing.T) {
	fix := getGroth16WAFixture(t)
	pubs := append([]*big.Int(nil), fix.publicInputs...)
	pubs[1] = new(big.Int).Add(pubs[1], fr.Modulus())
	// The checked builder refuses the value off chain, which would leave the
	// script untested.
	w, err := bn254witness.BuildFromProofWithInputsUnchecked(fix.vk, fix.proof, pubs)
	if err != nil {
		t.Fatalf("BuildFromProofWithInputsUnchecked: %v", err)
	}
	honest := loadSP1V6MSMWitness(t)
	for i := range honest.PreparedInputs {
		if w.PreparedInputs[i].Cmp(honest.PreparedInputs[i]) != 0 {
			t.Fatalf("premise broken: pub_1 + r changed prepared_inputs[%d]", i)
		}
	}

	provider, before, err := advanceRollupGroth16WA(t, writePinnedSP1V6VK(t), w)
	requireGroth16ScriptRejection(t, provider, before, err)
}

// twistTorsionPoint returns a point of order 10069, the smallest prime factor
// of the twist cofactor h = 2p - r. It is on the twist and outside G2.
// Jacobian double-and-add is used because gnark's ScalarMultiplication assumes
// a point of order r.
func twistTorsionPoint(t *testing.T) bn254.G2Affine {
	t.Helper()
	mul := func(base bn254.G2Jac, k *big.Int) bn254.G2Jac {
		acc := base
		for i := k.BitLen() - 2; i >= 0; i-- {
			acc.DoubleAssign()
			if k.Bit(i) == 1 {
				acc.AddAssign(&base)
			}
		}
		return acc
	}
	q := big.NewInt(10069)
	h := new(big.Int).Sub(new(big.Int).Lsh(fp.Modulus(), 1), fr.Modulus())
	cofactor, rem := new(big.Int).QuoRem(new(big.Int).Mul(h, fr.Modulus()), q, new(big.Int))
	if rem.Sign() != 0 {
		t.Fatal("10069 does not divide the order of the twist")
	}
	for seed := uint64(1); seed < 64; seed++ {
		var u bn254.E2
		u.A0.SetUint64(seed)
		u.A1.SetUint64(5)
		on := bn254.MapToCurve2(&u)
		var j bn254.G2Jac
		j.FromAffine(&on)
		pt := mul(j, cofactor)
		if pt.Z.IsZero() {
			continue
		}
		if o := mul(pt, q); !o.Z.IsZero() {
			t.Fatal("torsion point does not have order 10069")
		}
		var a bn254.G2Affine
		a.FromJacobian(&pt)
		return a
	}
	t.Fatal("no torsion point found")
	return bn254.G2Affine{}
}

// TestGroth16WASDK_RejectsBadProofBAndNonOwner attacks one deployed
// CompileGroth16WA verifier with a proof.B off the twist, a proof.B on the
// twist but outside G2, and the honest witness signed by another key.
//
// Control: afterwards the owner spends the same output with the honest
// witness, so none of the refusals came from the output or the harness.
//
// The two proof.B vectors also break the pairing equation, so "the node
// refused" alone would not show which check fired. A false pairing product
// ends in OP_VERIFY (see TestGroth16WASDK_RejectsTamperedWitness), the curve
// and subgroup checks end in OP_EQUALVERIFY; SV Node names the opcode, and the
// test requires the latter. Teranode's wording is not pinned.
func TestGroth16WASDK_RejectsBadProofBAndNonOwner(t *testing.T) {
	fix := getGroth16WAFixture(t)
	artifact := buildGroth16WAArtifactFromCompiler(t, sp1FixtureDirForIntegration(t)+"/vk.json", fix.publicInputs)
	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	g, _, _ := deployGroth16WASDK(t, artifact, provider, 50000)
	payTo := runar.BuildP2PKHScript(helpers.NewWallet().Address)

	b, err := bigToG2(fix.proof.B)
	if err != nil {
		t.Fatalf("proof.B: %v", err)
	}
	var one fp.Element
	one.SetOne()
	offTwist := b
	offTwist.Y.A0.Add(&offTwist.Y.A0, &one)
	if offTwist.IsOnCurve() {
		t.Fatal("premise broken: the shifted proof.B is on the twist")
	}
	torsion := twistTorsionPoint(t)
	var offSubgroup bn254.G2Affine
	offSubgroup.Add(&b, &torsion)
	if !offSubgroup.IsOnCurve() || offSubgroup.IsInSubGroup() {
		t.Fatal("premise broken: proof.B + torsion must be on the twist and outside G2")
	}

	for _, tc := range []struct {
		name string
		b    bn254.G2Affine
	}{{"off_twist_B", offTwist}, {"wrong_subgroup_B", offSubgroup}} {
		t.Run(tc.name, func(t *testing.T) {
			w, err := bn254witness.BuildFromProofWithInputs(fix.vk, bn254witness.Proof{
				A: fix.proof.A, B: bn254witness.G2AffineToBig(tc.b), C: fix.proof.C,
			}, fix.publicInputs)
			if err != nil {
				t.Fatalf("BuildFromProofWithInputs: %v", err)
			}
			before := provider.BroadcastAttempts
			_, _, err = g.CallWithWitness(provider, nil, w, "", payTo)
			requireGroth16ScriptRejection(t, provider, before, err)
			if !helpers.IsTeranode() && !strings.Contains(err.Error(), "OP_EQUALVERIFY") {
				t.Fatalf("refused, but not by a curve or subgroup check: %v", err)
			}
		})
	}

	honest, err := bn254witness.BuildFromProofWithInputs(fix.vk, fix.proof, fix.publicInputs)
	if err != nil {
		t.Fatalf("BuildFromProofWithInputs: %v", err)
	}
	t.Run("non_owner_signature", func(t *testing.T) {
		thief, err := helpers.SDKSignerFromWallet(helpers.NewWallet())
		if err != nil {
			t.Fatalf("SDKSignerFromWallet: %v", err)
		}
		before := provider.BroadcastAttempts
		_, _, err = g.CallWithWitness(provider, thief, honest, "", payTo)
		requireGroth16ScriptRejection(t, provider, before, err)
	})

	if _, _, err := g.CallWithWitness(provider, nil, honest, "", payTo); err != nil {
		t.Fatalf("control: the owner must still be able to spend the output: %v", err)
	}
}
