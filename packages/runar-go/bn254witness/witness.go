// Package bn254witness produces witness bundles for the Rúnar
// witness-assisted BN254 Groth16 verifiers emitted by compilers/go/codegen:
// the deployable, MSM-binding EmitGroth16VerifierWitnessAssistedWithMSM
// (built by `runarc groth16-wa` / compiler.CompileGroth16WA) and the raw
// EmitGroth16VerifierWitnessAssisted used by tests.
//
// # Why witness-assisted verification
//
// Groth16 verification on BN254 is dominated by two costly operations:
// field inversions inside the Miller loop gradients, and the final
// exponentiation. Neither fits comfortably inside a Bitcoin Script budget.
// Witness-assisted verification moves both operations off-chain: the
// prover computes the per-iteration Miller loop gradients and a residue
// witness — c, c^-1 in Fp12 and an index s in {0, 1, 2} with
// f·ω^s == c^λ, λ = 6x+2+p−p²+p³ (Novakovic & Eagen, eprint 2024/640) —
// and pushes them onto the stack alongside the proof. Such a c exists iff
// the pairing product is 1, so the on-chain verifier never computes a
// final exponentiation: it folds c into the Miller loop's squarings and
// checks that the product is one (GK-BUG-005 — this replaced a
// witness-assisted final exponentiation that trusted its witnesses). The
// prover also folds the public inputs into a single G1 accumulator
// (prepared_inputs) off-chain and pushes it. The MSM-binding verifier does
// not trust that point: it recomputes IC[0] + Σ pub_i·IC[i+1] on chain
// (pinned inputs are folded in at generation time) and requires equality,
// whereas the raw verifier only checks that the point is on the curve.
//
// This package is the off-chain half of that protocol. It takes a
// verifying key, a proof, and a list of public input scalars, and produces
// a Witness bundle that matches, byte-for-byte, the stack layout the
// emitted verifier script expects at entry.
//
// # The two canonical input paths
//
// SP1 path — load fixtures straight from the SP1 Groth16 prover output:
//
//	vk, err := bn254witness.LoadSP1VKFromFile("vk.json")
//	proof, err := bn254witness.ParseSP1RawProof(rawProofHex)
//	pubs, err := bn254witness.LoadSP1PublicInputs("groth16_public_inputs.txt")
//	w, err := bn254witness.BuildFromProofWithInputs(vk, proof, pubs)
//	ops := w.ToStackOps()
//
// Gnark path — build the VK from gnark-crypto affine points directly
// (useful for custom circuits or synthetic test instances):
//
//	vk := bn254witness.NewVerifyingKeyFromPositive(alphaG1, betaG2, gammaG2, deltaG2, icG1)
//	proof := bn254witness.GnarkProofToWitnessInputs(arG1, bsG2, krsG1)
//	w, err := bn254witness.BuildFromProofWithInputs(vk, proof, pubs)
//
// BuildFromProofWithInputs emits the MSM-binding layout that the deployable
// verifier consumes. That verifier is built by `runarc groth16-wa` /
// compiler.CompileGroth16WA with the public inputs pinned and an owner key
// slot, and is deployed and spent through runar.Groth16WAContract
// (NewGroth16WAContract, Deploy, CallWithWitness). See README.md's quick
// start and integration/go/groth16_wa_sdk_test.go for the full flow.
//
// GenerateWitness emits the layout of the raw verifier,
// codegen.EmitGroth16VerifierWitnessAssisted. SOUNDNESS WARNING: the raw
// verifier does NOT bind public inputs. The prover supplies the
// prepared-inputs accumulator and the script only on-curve checks it, so
// the script attests that SOME statement was proven under the VK, not a
// specific one, and it carries no owner signature. Use it for tests of the
// verifier math only, never to lock funds.
//
// # Fp2 ordering
//
// Rúnar stores Fp2 elements as (real, imaginary) — real part first. This
// matches gnark-crypto's in-memory E2 type (A0 = real, A1 = imag) and the
// `_0`/`_1` naming used by SP1's Solidity verifier. It does NOT match the
// byte layout gnark-crypto uses when writing G2 points to disk (that
// format is imag-first). The converters in this package do the right
// thing for each source:
//
//   - GnarkVKToWitnessInputs / NewVerifyingKeyFromPositive /
//     GnarkProofToWitnessInputs take in-memory gnark-crypto affines, no swap.
//   - ParseSP1RawProof takes raw WriteRawTo bytes and does the swap.
//   - LoadSP1VKFromFile takes the Rúnar SP1 vk.json schema, which already
//     uses x0=real, x1=imag.
//
// # Negation convention
//
// The emitted verifier uses the SP1 rearrangement of Groth's 2016 equation:
//
//	e(A, B) · e(L, -γ) · e(C, -δ) · e(α, -β) = 1
//
// so β, γ, and δ are stored PRE-NEGATED in VerifyingKey.BetaNegG2,
// GammaNegG2, DeltaNegG2. α is positive. If you are starting from positive
// β, γ, δ (e.g. a gnark-built VK), use NewVerifyingKeyFromPositive which
// applies the negation for you. For SP1 inputs, the vk.json already stores
// the negated values verbatim, so LoadSP1VKFromFile applies no arithmetic to
// them — it only deserialises and then runs VerifyingKey.Validate, which
// rejects keys whose points are non-canonical, at infinity, off their curve,
// or (on G2) outside the prime-order subgroup.
//
// # Iteration alignment
//
// The Miller loop iterates over codegen.Bn254SixXPlus2NAF() — the NAF
// representation of |6x+2|. This package drives its internal triple Miller
// loop from the same slice, so the captured gradients land in exactly the
// slots the verifier checks. Any deviation in iteration count or digit
// order produces gradients in the wrong slot and the on-chain verifier
// will reject.
//
// See README.md and example_test.go in this package directory for a
// runnable quick start, and tests/vectors/sp1/v6.0.0/ for a real SP1 v6
// fixture.
package bn254witness

import (
	"fmt"
	"math/big"

	bn254 "github.com/consensys/gnark-crypto/ecc/bn254"

	"github.com/icellan/runar/compilers/go/codegen"
)

// Witness is the complete prover-supplied bundle, in the exact order
// EmitGroth16VerifierWitnessAssisted expects at stack initialization.
//
// The fields below are documented bottom-to-top from the verifier's view:
// Q is pushed first (deepest), ProofC is pushed last (top of stack).
// ToStackOps emits this order.
//
// Note: public inputs themselves are NOT carried in the witness — the
// prover folds them into PreparedInputs off-chain. Callers pass the
// public input scalars to GenerateWitness and the helper computes the
// G1 accumulator. This lets the witness generator handle the zero-input
// case (0*IC = identity) that the strict on-chain add helper cannot
// represent.
type Witness struct {
	// Q is the BN254 field prime, pushed as _q at the deepest position.
	// The verifier verifies q == Bn254FieldPrime() at the start.
	Q *big.Int

	// MillerGradients is a flat slice of Fp values, interleaved per Miller
	// loop iteration as: d1_0, d1_1, d2_0, d2_1, d3_0, d3_1 (the three
	// pairs' doubling gradients), then if naf[i] != 0, a1_0, a1_1, a2_0,
	// a2_1, a3_0, a3_1 (the addition gradients). The number of iterations
	// is len(codegen.Bn254SixXPlus2NAF()) - 1 (msbIdx down to 0).
	MillerGradients []*big.Int

	// ResidueC is the residue witness c (12 Fp values in gnark flat order:
	// C0.B0.A0, C0.B0.A1, ..., C1.B2.A1) with
	//
	//	c^λ == f · ω^ResidueScaling,   λ = 6x + 2 + p − p² + p³,
	//
	// f the exact product the verifier's Miller loop computes (see
	// MillerLoopProduct) and ω = codegen.Bn254ResidueOmega27(). Such a c
	// exists iff the pairing check holds; it replaces the final
	// exponentiation (GK-BUG-005). It is not unique: c·κ for any κ with
	// κ^λ = 1 verifies too.
	ResidueC [12]*big.Int

	// ResidueCInv is c^-1. The verifier checks c · c^-1 == 1.
	ResidueCInv [12]*big.Int

	// ResidueScaling is s ∈ {0, 1, 2}: the verifier multiplies f by ω^s.
	// It is the unique s that makes f·ω^s a cube; anything outside
	// {0, 1, 2} aborts the verifier.
	ResidueScaling int

	// PreparedInputs is the off-chain-computed G1 point
	//   IC[0] + sum_{j} (publicInputs[j] * IC[j+1])
	// stored in Rúnar [x, y] order. The on-chain verifier does a single
	// on-curve check and uses this as the G1 input for pair 2 (against
	// -gamma_G2). Because the sum is computed off-chain, zero-valued
	// public inputs are handled natively (0*IC = identity is the additive
	// unit and contributes nothing).
	PreparedInputs [2]*big.Int

	// ProofBSubgroupGradients is the flat witness for the G2 prime-order-
	// subgroup check on proof.B (see codegen.emitWAG2SubgroupCheck). It is
	// the left-to-right double-and-add expansion of the fixed scalar
	// 6·x² in the relation ψ(B) == [6·x²]·B, with one Fp² gradient per
	// double (126 of them) followed by one per addition (69 of them):
	// 390 Fp values total. Populated by GenerateWitness when proof.B is
	// supplied; ToStackOps pushes the gradients between PreparedInputs
	// and ProofA so they land at the tracker slots
	// emitWAG2FixedScalarMul reads via the "_sgd" prefix.
	ProofBSubgroupGradients []*big.Int

	// PublicInputs is the list of 5 SP1 public-input scalars, populated
	// when the witness targets the MSM-binding verifier variant
	// (EmitGroth16VerifierWitnessAssistedWithMSM) instead of the raw one.
	// When populated, ToStackOps emits these 5 scalars between the residue
	// witness and PreparedInputs, matching the MSM variant's initNames
	// layout.
	//
	// When all five entries are nil, the witness targets the raw variant
	// and the 5 scalars are omitted from the stack layout.
	PublicInputs [5]*big.Int

	// ProofA is the proof's A point (G1 affine, [x, y]).
	ProofA [2]*big.Int

	// ProofB is the proof's B point (G2 affine in Rúnar order: [x0, x1, y0, y1]
	// where x = x0 + x1*u, y = y0 + y1*u, real part first).
	ProofB [4]*big.Int

	// ProofC is the proof's C point (G1 affine, [x, y]).
	ProofC [2]*big.Int
}

// VerifyingKey is the input form of a Groth16 verification key. Mirrors
// the codegen.Groth16Config shape; G2 points must be in Rúnar (real, imag)
// order AND PRE-NEGATED (matching the SP1 Solidity verifier convention
// where β, γ, δ are stored as BETA_NEG, GAMMA_NEG, DELTA_NEG in the VK).
//
// The verifier checks the SP1 rearrangement:
//
//	e(A, B) · e(L, -γ) · e(C, -δ) · e(α, -β) = 1
//
// so the fields below hold -β, -γ, -δ. α is positive. If you have
// POSITIVE β, γ, δ values (e.g. from a custom prover), use
// NewVerifyingKeyFromPositive to do the negation for you.
//
// Use GnarkProofToWitnessInputs or ParseSP1RawProof to convert from external
// formats — those helpers apply the Fp2 swap correctly.
type VerifyingKey struct {
	AlphaG1    [2]*big.Int    // (x, y) in Fp, positive
	BetaNegG2  [4]*big.Int    // -β, (x0, x1, y0, y1) in Rúnar order
	GammaNegG2 [4]*big.Int    // -γ, (x0, x1, y0, y1) in Rúnar order
	DeltaNegG2 [4]*big.Int    // -δ, (x0, x1, y0, y1) in Rúnar order
	IC         []*[2]*big.Int // IC[0], IC[1], ..., IC[numPubInputs] (G1 points)
}

// Proof is the input form of a Groth16 proof in Rúnar conventions.
// G2 (proof.B) is in (real, imag) order. Use GnarkProofToWitnessInputs or
// ParseSP1RawProof to convert from external formats.
type Proof struct {
	A [2]*big.Int
	B [4]*big.Int
	C [2]*big.Int
}

// GenerateWitness runs the off-chain computation that produces the complete
// witness bundle for a given VK + proof + public inputs. It validates that
// the input lengths are consistent (len(IC) == len(publicInputs)+1) and that
// the VK passes VerifyingKey.Validate, and returns an error otherwise.
//
// The math is performed using gnark-crypto Fp/Fp2/Fp12 primitives. The
// Miller loop iteration is driven by codegen.Bn254SixXPlus2NAF() to stay
// in lockstep with the on-chain verifier.
//
// Note on zero public inputs: this helper computes the MSM
// (IC[0] + sum(pub_j * IC[j+1])) off-chain, so zero scalars are handled
// natively (0*IC = identity, the additive unit). Callers no longer need
// to pre-filter zero values.
func GenerateWitness(vk VerifyingKey, proof Proof, publicInputs []*big.Int) (*Witness, error) {
	return generateWitness(vk, proof, publicInputs, computePreparedInputs)
}

// generateWitnessUnchecked is GenerateWitness without the canonicity check
// on publicInputs (it folds them into prepared_inputs via
// computePreparedInputsUnchecked instead of computePreparedInputs). It
// exists ONLY so that BuildFromProofWithInputsUnchecked (test-only) can
// build the adversarial witnesses the on-chain MSM-binding preamble
// (N-035, R86a) must reject. Do not call this outside tests.
func generateWitnessUnchecked(vk VerifyingKey, proof Proof, publicInputs []*big.Int) (*Witness, error) {
	return generateWitness(vk, proof, publicInputs, computePreparedInputsUnchecked)
}

// generateWitness is the shared implementation behind GenerateWitness and
// generateWitnessUnchecked; preparedInputsFn selects whether publicInputs
// is canonicity-checked (computePreparedInputs) or not
// (computePreparedInputsUnchecked).
func generateWitness(
	vk VerifyingKey, proof Proof, publicInputs []*big.Int,
	preparedInputsFn func(ic []*[2]*big.Int, publicInputs []*big.Int) ([2]*big.Int, error),
) (*Witness, error) {
	if len(vk.IC) != len(publicInputs)+1 {
		return nil, fmt.Errorf(
			"bn254witness: VK has %d IC points but %d public inputs (expected %d IC)",
			len(vk.IC), len(publicInputs), len(publicInputs)+1,
		)
	}
	// F-1669: a key built with the gnark converters is checked here, as
	// LoadSP1VKFromFile checks a loaded one.
	if err := vk.Validate(); err != nil {
		return nil, fmt.Errorf("bn254witness: verifying key: %w", err)
	}

	w := &Witness{
		Q:      codegen.Bn254FieldPrime(),
		ProofA: [2]*big.Int{new(big.Int).Set(proof.A[0]), new(big.Int).Set(proof.A[1])},
		ProofB: [4]*big.Int{new(big.Int).Set(proof.B[0]), new(big.Int).Set(proof.B[1]), new(big.Int).Set(proof.B[2]), new(big.Int).Set(proof.B[3])},
		ProofC: [2]*big.Int{new(big.Int).Set(proof.C[0]), new(big.Int).Set(proof.C[1])},
	}

	// 1. Compute prepared_inputs = IC[0] + sum(pub_j * IC[j+1]) off-chain.
	//    Handles zero inputs naturally: 0*IC = identity, which is the
	//    additive unit and contributes nothing to the accumulator.
	preparedInputs, err := preparedInputsFn(vk.IC, publicInputs)
	if err != nil {
		return nil, fmt.Errorf("bn254witness: prepared_inputs: %w", err)
	}
	w.PreparedInputs = preparedInputs

	// 1b. Compute the subgroup-check gradient chain for proof.B — one
	//     Fp² slope per doubling (126) and per addition (69) in the
	//     expansion of [6·x²]·B. The on-chain preamble calls
	//     emitWAG2SubgroupCheck on proof.B to close the previously
	//     documented subgroup-check gap; this chain is the witness it
	//     consumes. (Gap is closed — see bn254_subgroup_check_test.go.)
	subgroupGradients, err := computeSubgroupGradients(proof.B)
	if err != nil {
		return nil, fmt.Errorf("bn254witness: subgroup gradients: %w", err)
	}
	w.ProofBSubgroupGradients = subgroupGradients

	// 2-3. Triple Miller loop with gradient capture, times MillerLoop(α, -β):
	//      the exact Fp12 value the verifier's residue check is applied to.
	gradients, f, err := millerLoopProduct(vk, proof, preparedInputs)
	if err != nil {
		return nil, err
	}
	w.MillerGradients = gradients

	// 4. Residue witness (c, c^-1, s) with f·ω^s == c^λ. For a FALSE
	//    statement no such c exists; the bundle is still returned (with the
	//    same formula's c) so callers can show the verifier rejects it.
	c, cInv, sIdx, _, err := computeResidueWitness(f)
	if err != nil {
		return nil, fmt.Errorf("bn254witness: residue witness: %w", err)
	}
	w.ResidueC = c
	w.ResidueCInv = cInv
	w.ResidueScaling = sIdx

	return w, nil
}

// millerLoopProduct runs the verifier's triple Miller loop (capturing its
// gradients) over
//
//	Pair 1: (proof_A, proof_B)         — both positive
//	Pair 2: (prepared_inputs, -gamma)  — gamma pre-negated in VK
//	Pair 3: (proof_C, -delta)          — delta pre-negated in VK
//
// and multiplies the result by the precomputed MillerLoop(α, -β). Pair order
// MUST match EmitGroth16VerifierWitnessAssisted's Step 3 so the gradients
// land in the right slots.
func millerLoopProduct(vk VerifyingKey, proof Proof, preparedInputs [2]*big.Int) ([]*big.Int, [12]*big.Int, error) {
	gradients, fAfterLoop, err := tripleMillerLoopWithGradients(
		proof.A, proof.B,
		preparedInputs, vk.GammaNegG2,
		proof.C, vk.DeltaNegG2,
	)
	if err != nil {
		return nil, [12]*big.Int{}, fmt.Errorf("bn254witness: Miller loop: %w", err)
	}
	alphaNegBetaFp12, err := PrecomputeAlphaNegBeta(vk.AlphaG1, vk.BetaNegG2)
	if err != nil {
		return nil, [12]*big.Int{}, fmt.Errorf("bn254witness: precompute MillerLoop(α,-β): %w", err)
	}
	f, err := fp12Mul12(fAfterLoop, alphaNegBetaFp12)
	if err != nil {
		return nil, [12]*big.Int{}, fmt.Errorf("bn254witness: Fp12 mul with alpha-neg-beta: %w", err)
	}
	return gradients, f, nil
}

// MillerLoopProduct returns the exact Fp12 value (gnark flat order) the
// witness-assisted verifier's residue check is applied to for this VK,
// proof and public-input vector: the triple Miller loop with the script's
// Py-scaled affine lines, times MillerLoop(α, -β). The Groth16 equation
// holds iff this value raised to (p¹²−1)/r is 1, and the verifier accepts
// iff the witness's c satisfies c^λ == product·ω^s.
//
// Exposed for adversarial tests that construct residue witnesses directly.
func MillerLoopProduct(vk VerifyingKey, proof Proof, publicInputs []*big.Int) ([12]*big.Int, error) {
	if len(vk.IC) != len(publicInputs)+1 {
		return [12]*big.Int{}, fmt.Errorf(
			"bn254witness: VK has %d IC points but %d public inputs (expected %d IC)",
			len(vk.IC), len(publicInputs), len(publicInputs)+1,
		)
	}
	preparedInputs, err := computePreparedInputs(vk.IC, publicInputs)
	if err != nil {
		return [12]*big.Int{}, fmt.Errorf("bn254witness: prepared_inputs: %w", err)
	}
	_, f, err := millerLoopProduct(vk, proof, preparedInputs)
	return f, err
}

// ToStackOps emits the push sequence that initializes the verifier's stack,
// in the exact order EmitGroth16VerifierWitnessAssisted expects.
//
// The order is: q, MillerGradients (interleaved per iteration), ResidueC,
// ResidueCInv, ResidueScaling, [PublicInputs], PreparedInputs (x, y), the
// proof.B subgroup gradients, ProofA (x, y), ProofB (x0, x1, y0, y1),
// ProofC (x, y).
func (w *Witness) ToStackOps() []codegen.StackOp {
	ops := make([]codegen.StackOp, 0, 1+len(w.MillerGradients)+25+5+2+len(w.ProofBSubgroupGradients)+8)

	// 1. q
	ops = append(ops, pushBig(w.Q))

	// 2. Miller gradients (already in flat, interleaved order)
	for _, g := range w.MillerGradients {
		ops = append(ops, pushBig(g))
	}

	// 3. Residue witness: c, c^-1 (12 Fp values each, flat order), then s.
	for _, fp12 := range [2][12]*big.Int{w.ResidueC, w.ResidueCInv} {
		for i := 0; i < 12; i++ {
			ops = append(ops, pushBig(fp12[i]))
		}
	}
	ops = append(ops, pushBig(big.NewInt(int64(w.ResidueScaling))))

	// 4a. 5 SP1 public-input scalars — only emitted when populated (the
	// MSM-binding variant). The raw variant leaves these nil and the
	// stack layout collapses to the legacy shape.
	if w.hasPublicInputs() {
		for i := 0; i < 5; i++ {
			ops = append(ops, pushBig(w.PublicInputs[i]))
		}
	}

	// 4. prepared_inputs (G1, 2 Fp)
	ops = append(ops, pushBig(w.PreparedInputs[0]), pushBig(w.PreparedInputs[1]))

	// 4b. G2 subgroup-check gradients for proof.B (390 Fp values: 126
	// doublings × 2 + 69 additions × 2). Pushed after PreparedInputs and
	// before the proof points so the tracker's "_sgd_d_*" / "_sgd_a_*"
	// slot names line up with the layout declared by
	// codegen.appendSubgroupGradientNames.
	for _, g := range w.ProofBSubgroupGradients {
		ops = append(ops, pushBig(g))
	}

	// 5. Proof points: A (x, y), B (x0, x1, y0, y1), C (x, y)
	ops = append(ops, pushBig(w.ProofA[0]), pushBig(w.ProofA[1]))
	ops = append(ops, pushBig(w.ProofB[0]), pushBig(w.ProofB[1]), pushBig(w.ProofB[2]), pushBig(w.ProofB[3]))
	ops = append(ops, pushBig(w.ProofC[0]), pushBig(w.ProofC[1]))

	return ops
}

// hasPublicInputs reports whether the witness targets the MSM-binding
// verifier variant. It returns true when any of the 5 PublicInputs slots
// is non-nil.
func (w *Witness) hasPublicInputs() bool {
	for i := 0; i < 5; i++ {
		if w.PublicInputs[i] != nil {
			return true
		}
	}
	return false
}

// BuildFromProofWithInputs generates a witness bundle for the MSM-binding
// variant of the verifier. It is a thin wrapper over GenerateWitness that
// ALSO populates Witness.PublicInputs with the first 5 scalars of the
// supplied publicInputs slice, matching the MSM variant's expectation of
// exactly 5 on-chain public inputs.
//
// The off-chain MSM computation inside GenerateWitness continues to use
// the full publicInputs slice, so the prepared_inputs G1 point is the
// correct mathematical accumulator.
//
// Returns an error if len(publicInputs) != 5 (the MSM variant's current
// fixed arity; extending this requires codegen changes).
func BuildFromProofWithInputs(vk VerifyingKey, proof Proof, publicInputs []*big.Int) (*Witness, error) {
	if len(publicInputs) != 5 {
		return nil, fmt.Errorf(
			"BuildFromProofWithInputs: expected 5 public inputs, got %d",
			len(publicInputs),
		)
	}
	w, err := GenerateWitness(vk, proof, publicInputs)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 5; i++ {
		w.PublicInputs[i] = new(big.Int).Set(publicInputs[i])
	}
	return w, nil
}

// BuildFromProofWithInputsUnchecked is the TEST-ONLY counterpart to
// BuildFromProofWithInputs: it skips the canonicity check on publicInputs
// (added for N-232 per user decision R86a) and builds a witness that
// carries the RAW, possibly non-canonical pub_i values together with a
// prepared_inputs accumulator computed as if they had been reduced mod r.
//
// It exists so that tests which deliberately construct a non-canonical
// public input (e.g. pub_0 = r, or pub_0 + k*r) can still obtain the exact
// adversarial witness bundle the on-chain MSM-binding preamble (N-035) is
// designed to reject, and thereby prove that the SCRIPT — not the SDK
// builder — is what refuses it. See
// compilers/go/compiler/groth16_wa_binding_test.go,
// TestGroth16WAMSM_RejectsNonCanonicalPublicInput and
// TestGroth16WAMSM_PublicInputAtOrderRRejected.
//
// Production code must use BuildFromProofWithInputs, which refuses
// non-canonical inputs instead of silently reducing them.
func BuildFromProofWithInputsUnchecked(vk VerifyingKey, proof Proof, publicInputs []*big.Int) (*Witness, error) {
	if len(publicInputs) != 5 {
		return nil, fmt.Errorf(
			"BuildFromProofWithInputsUnchecked: expected 5 public inputs, got %d",
			len(publicInputs),
		)
	}
	w, err := generateWitnessUnchecked(vk, proof, publicInputs)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 5; i++ {
		w.PublicInputs[i] = new(big.Int).Set(publicInputs[i])
	}
	return w, nil
}

// pushBig produces a StackOp that pushes the given big.Int as a Bitcoin
// Script number.
func pushBig(n *big.Int) codegen.StackOp {
	return codegen.StackOp{
		Op:    "push",
		Value: codegen.PushValue{Kind: "bigint", BigInt: new(big.Int).Set(n)},
	}
}

// fp12Mul12 multiplies two flat-Fp12 values (12 Fp each, gnark order) using
// gnark-crypto's E12 type. Used to combine the Miller loop output with the
// precomputed e(alpha, beta).
func fp12Mul12(a, b [12]*big.Int) ([12]*big.Int, error) {
	var ae, be bn254.E12
	if err := flatFp12ToE12(a, &ae); err != nil {
		return [12]*big.Int{}, fmt.Errorf("decode a: %w", err)
	}
	if err := flatFp12ToE12(b, &be); err != nil {
		return [12]*big.Int{}, fmt.Errorf("decode b: %w", err)
	}
	var r bn254.E12
	r.Mul(&ae, &be)
	return e12ToFlatFp12(&r), nil
}
