package compiler

// F-0307: complete witness-assisted Groth16 verifiers fed bad proof points.
//
// The small-order and off-curve vectors in compilers/go/codegen drive the
// check helpers, or the generic pairing builtins, on their own. A verifier
// that stopped calling a helper, called it after the Miller loop or handed it
// another point would keep all of those green. Here the vectors go through
// the whole verifier in three forms: the raw emitter, the WithMSM emitter and
// the CompileGroth16WA artifact (peephole-optimised, public inputs pinned,
// spent with a real owner signature), with the SP1 v6.0.0 key and proof.
//
// "The script failed" would prove little, because the residue check at the
// end rejects nearly any wrong proof. So each case also pins WHICH assertion
// aborts, the n-th OP_EQUALVERIFY or OP_VERIFY of the locking script: the
// script cut just before it accepts the witness, the script cut just after it
// does not. (The go-sdk debugger hook reports the position directly but copies
// the whole script at every step.) The input checks come in this order:
//
//	OP_EQUALVERIFY  0        q is the field prime
//	                1, 2, 3  prepared_inputs, A, C on the curve
//	                4, 5     B on the twist (real, imaginary part)
//	                6..395   subgroup gradients (126 doublings, 69 additions)
//	                396..399 psi(B) == [6x^2]B
//	OP_VERIFY       0..9     0 <= limb < p: prepared_inputs, A, C, B
//	                10..78   Tx != Px in each subgroup addition
//	                79..83   0 <= pub_i < r (not in the raw verifier)
//
// Does not prove: that a small-order B could be turned into an accepted
// forgery if the subgroup check were absent. No such proof is constructed.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	bn254 "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/icellan/runar/compilers/go/codegen"
	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

const (
	f0307EqualVerifies = 400 // input-check OP_EQUALVERIFYs, see the table above
	f0307Verifies      = 79  // input-check OP_VERIFYs before the pub_i checks
)

// f0307Mul is plain double-and-add. gnark's ScalarMultiplication assumes a
// point of order r, which these vectors are not.
func f0307Mul(p bn254.G2Affine, k *big.Int) bn254.G2Jac {
	var base, acc bn254.G2Jac
	base.FromAffine(&p)
	acc.X.SetOne()
	acc.Y.SetOne() // Z = 0: infinity
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc.DoubleAssign()
		if k.Bit(i) == 1 {
			acc.AddAssign(&base)
		}
	}
	return acc
}

func f0307G2(p [4]*big.Int) bn254.G2Affine {
	var q bn254.G2Affine
	q.X.A0.SetBigInt(p[0])
	q.X.A1.SetBigInt(p[1])
	q.Y.A0.SetBigInt(p[2])
	q.Y.A1.SetBigInt(p[3])
	return q
}

type f0307Point struct {
	name string
	b    [4]*big.Int
}

// f0307OffSubgroupPoints returns twist points outside G2, each checked with
// arithmetic that does not use the psi identity under test.
func f0307OffSubgroupPoints(t *testing.T, honestB [4]*big.Int) []f0307Point {
	t.Helper()
	r := fr.Modulus()
	q := big.NewInt(10069) // smallest prime factor of the twist cofactor
	h := new(big.Int).Sub(new(big.Int).Lsh(codegen.Bn254FieldPrime(), 1), r)

	var seed bn254.E2
	seed.A0.SetUint64(1)
	seed.A1.SetUint64(5)
	raw := bn254.MapToCurve2(&seed) // no cofactor clearing

	cof, rem := new(big.Int).QuoRem(new(big.Int).Mul(h, r), q, new(big.Int))
	if rem.Sign() != 0 {
		t.Fatal("premise: 10069 does not divide the twist order")
	}
	smallJ := f0307Mul(raw, cof)
	var small bn254.G2Affine
	small.FromJacobian(&smallJ)
	if ord := f0307Mul(small, q); smallJ.Z.IsZero() || !ord.Z.IsZero() {
		t.Fatal("premise: the point does not have order 10069")
	}

	honest := f0307G2(honestB)
	var mixed bn254.G2Affine
	mixed.Add(&honest, &small)

	var out []f0307Point
	for _, v := range []struct {
		name string
		p    bn254.G2Affine
	}{{"Order10069", small}, {"HonestPlusOrder10069", mixed}, {"UnclearedMapToCurve", raw}} {
		if rp := f0307Mul(v.p, r); !v.p.IsOnCurve() || rp.Z.IsZero() {
			t.Fatalf("premise: %s is not a twist point outside G2", v.name)
		}
		out = append(out, f0307Point{v.name, bn254witness.G2AffineToBig(v.p)})
	}
	return out
}

// f0307Op is one opcode of a locking script and the byte range it occupies.
type f0307Op struct {
	code       byte
	data       []byte
	start, end int
}

func f0307Parse(t *testing.T, lockHex string) []f0307Op {
	t.Helper()
	b, err := hex.DecodeString(lockHex)
	if err != nil {
		t.Fatal(err)
	}
	var ops []f0307Op
	for i := 0; i < len(b); {
		start, code := i, b[i]
		i++
		n := 0
		switch {
		case code <= 0x4b:
			n = int(code)
		case code == 0x4c:
			n = int(b[i])
			i++
		case code == 0x4d || code == 0x4e:
			t.Fatal("unexpected OP_PUSHDATA2/4 in the verifier")
		}
		ops = append(ops, f0307Op{code, b[i : i+n], start, i + n})
		i += n
	}
	return ops
}

// f0307Verifier is one deployable form of the verifier. endOfChecks is the
// first constant pushed after the input checks on the proof points. execute
// runs the witness against lockHex, which is the verifier or a prefix of it.
type f0307Verifier struct {
	name        string
	msm         bool
	lockHex     string
	endOfChecks *big.Int
	execute     func(t *testing.T, lockHex string, w *bn254witness.Witness) error
}

func f0307ScriptNum(n *big.Int) []byte {
	b := n.Bytes()
	slices.Reverse(b)
	if b[len(b)-1]&0x80 != 0 {
		b = append(b, 0)
	}
	return b
}

func f0307Verifiers(t *testing.T, vk bn254witness.VerifyingKey, pubs []*big.Int) []f0307Verifier {
	t.Helper()
	cfg, err := loadGroth16WAConfig(sp1VKPath(t))
	if err != nil {
		t.Fatalf("loadGroth16WAConfig: %v", err)
	}
	emitted := func(name string, msm bool, end *big.Int, emit func(func(codegen.StackOp), codegen.Groth16Config)) f0307Verifier {
		var ops []codegen.StackOp
		emit(func(op codegen.StackOp) { ops = append(ops, op) }, cfg)
		res, err := codegen.Emit([]codegen.StackMethod{{Name: "verify", Ops: ops}})
		if err != nil {
			t.Fatalf("%s: emit: %v", name, err)
		}
		return f0307Verifier{name, msm, res.ScriptHex, end,
			func(t *testing.T, lockHex string, w *bn254witness.Witness) error {
				lock, err := script.NewFromHex(lockHex)
				if err != nil {
					t.Fatal(err)
				}
				unlock, err := script.NewFromHex(groth16WitnessHex(t, w))
				if err != nil {
					t.Fatal(err)
				}
				return interpreter.NewEngine().Execute(
					interpreter.WithScripts(lock, unlock),
					interpreter.WithAfterGenesis(), interpreter.WithAfterChronicle(), interpreter.WithForkID())
			}}
	}

	art, err := CompileGroth16WA(sp1VKPath(t), Groth16WAOpts{PublicInputs: pubs})
	if err != nil {
		t.Fatalf("CompileGroth16WA: %v", err)
	}
	owner := groth16TestKey(0x11)
	artLock := groth16DeployedLockHex(t, art, owner.PubKey().Compressed())
	return []f0307Verifier{
		emitted("Raw", false, vk.GammaNegG2[0], codegen.EmitGroth16VerifierWitnessAssisted),
		emitted("WithMSM", true, fr.Modulus(), codegen.EmitGroth16VerifierWitnessAssistedWithMSM),
		{"CompiledArtifact", true, artLock, fr.Modulus(),
			func(t *testing.T, lockHex string, w *bn254witness.Witness) error {
				tx, prevOut := groth16SpendTx(t, lockHex, groth16PayTo(0x11))
				groth16SetUnlock(t, tx, groth16HonestUnlockHex(t, art, tx, groth16WitnessHex(t, w), owner))
				return groth16ExecuteSpend(tx, prevOut)
			}},
	}
}

// The name keeps the TestGroth16WAMSM prefix: CI runs that group without the
// race detector, which the interpreter runs here would exhaust.
func TestGroth16WAMSM_F0307_RejectsBadProofPoints(t *testing.T) {
	if testing.Short() {
		t.Skip("executes the ~1.5 MB SP1 verifier on the go-sdk interpreter")
	}
	vk, err := bn254witness.LoadSP1VKFromFile(sp1VKPath(t))
	if err != nil {
		t.Fatalf("LoadSP1VKFromFile: %v", err)
	}
	pubs := sp1PublicInputs(t)
	proof := sp1RawProof(t)
	badPoints := f0307OffSubgroupPoints(t, proof.B)
	p, r := codegen.Bn254FieldPrime(), fr.Modulus()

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
			ops := f0307Parse(t, v.lockHex)
			positions := func(ops []f0307Op, code byte) (at []f0307Op) {
				for _, op := range ops {
					if op.code == code {
						at = append(at, op)
					}
				}
				return at
			}
			checks := map[string][]f0307Op{
				"OP_EQUALVERIFY": positions(ops, 0x88),
				"OP_VERIFY":      positions(ops, 0x69),
			}
			// mustAbortAt requires the abort at the n-th `op` of the locking
			// script, lo <= n <= hi.
			mustAbortAt := func(t *testing.T, w *bn254witness.Witness, op string, lo, hi int) {
				t.Helper()
				if err := v.execute(t, v.lockHex, w); err == nil {
					t.Fatalf("SECURITY: the %s verifier ACCEPTED the bad proof", v.name)
				}
				if hi >= len(checks[op]) {
					t.Fatalf("the script has only %d %s, no #%d", len(checks[op]), op, hi)
				}
				const op1 = "51"
				before := v.lockHex[:2*checks[op][lo].start] + op1
				if err := v.execute(t, before, w); err != nil {
					t.Fatalf("aborted before %s #%d: %v", op, lo, err)
				}
				after := v.lockHex[:2*checks[op][hi].end] + op1
				if err := v.execute(t, after, w); err == nil || !strings.Contains(err.Error(), op+" failed") {
					t.Fatalf("%s #%d..%d did not abort: %v", op, lo, hi, err)
				}
			}

			t.Run("InputChecksPrecedePairing", func(t *testing.T) {
				want := f0307ScriptNum(v.endOfChecks)
				end := slices.IndexFunc(ops, func(o f0307Op) bool { return bytes.Equal(o.data, want) })
				if end < 0 {
					t.Fatal("end-of-checks constant not found")
				}
				eq, ver := len(positions(ops[:end], 0x88)), len(positions(ops[:end], 0x69))
				if eq != f0307EqualVerifies || ver != f0307Verifies {
					t.Fatalf("%d OP_EQUALVERIFY and %d OP_VERIFY input checks, want %d and %d",
						eq, ver, f0307EqualVerifies, f0307Verifies)
				}
			})

			t.Run("Control_HonestProofAccepted", func(t *testing.T) {
				if err := v.execute(t, v.lockHex, witness(t, proof)); err != nil {
					t.Fatalf("honest SP1 proof rejected: %v", err)
				}
			})

			for _, bad := range badPoints {
				t.Run("OffSubgroupB_"+bad.name, func(t *testing.T) {
					// Honest gradients for the bad point itself, so every
					// step passes and only the comparison can refuse it.
					forged := proof
					forged.B = bad.b
					mustAbortAt(t, witness(t, forged), "OP_EQUALVERIFY", f0307EqualVerifies-4, f0307EqualVerifies-1)
				})
			}

			t.Run("CraftedWitness_ChainOfHonestB", func(t *testing.T) {
				forged := proof
				forged.B = badPoints[0].b
				w := witness(t, forged)
				w.ProofBSubgroupGradients = witness(t, proof).ProofBSubgroupGradients
				mustAbortAt(t, w, "OP_EQUALVERIFY", 6, 7)
			})
			t.Run("CraftedWitness_LastDoublingSlope", func(t *testing.T) {
				forged := proof
				forged.B = badPoints[0].b
				w := witness(t, forged)
				doublings, _ := codegen.Bn254SubgroupCheckGradientCount()
				g := &w.ProofBSubgroupGradients[2*(doublings-1)]
				*g = new(big.Int).Add(*g, big.NewInt(1))
				mustAbortAt(t, w, "OP_EQUALVERIFY", f0307EqualVerifies-6, f0307EqualVerifies-5)
			})

			// Replaced on the honest witness: no gradient or residue is read
			// before the check that must refuse these.
			add := func(d *big.Int) func(*big.Int) *big.Int {
				return func(x *big.Int) *big.Int { return new(big.Int).Add(x, d) }
			}
			one, minusP := add(big.NewInt(1)), add(new(big.Int).Neg(p))
			zero := func(*big.Int) *big.Int { return new(big.Int) }
			type edit struct {
				name   string
				coords func(w *bn254witness.Witness) []*big.Int
				change func(*big.Int) *big.Int
				op     string
				lo, hi int
			}
			a := func(w *bn254witness.Witness) []*big.Int { return w.ProofA[:] }
			ay := func(w *bn254witness.Witness) []*big.Int { return w.ProofA[1:] }
			b := func(w *bn254witness.Witness) []*big.Int { return w.ProofB[:] }
			by0 := func(w *bn254witness.Witness) []*big.Int { return w.ProofB[2:3] }
			c := func(w *bn254witness.Witness) []*big.Int { return w.ProofC[:] }
			cy := func(w *bn254witness.Witness) []*big.Int { return w.ProofC[1:] }
			piy := func(w *bn254witness.Witness) []*big.Int { return w.PreparedInputs[1:] }
			edits := []edit{
				{"OffCurve_PreparedInputs", piy, one, "OP_EQUALVERIFY", 1, 1},
				{"OffCurve_A", ay, one, "OP_EQUALVERIFY", 2, 2},
				{"OffCurve_C", cy, one, "OP_EQUALVERIFY", 3, 3},
				{"OffCurve_B", by0, one, "OP_EQUALVERIFY", 4, 5},
				{"AllZero_A", a, zero, "OP_EQUALVERIFY", 2, 2},
				{"AllZero_C", c, zero, "OP_EQUALVERIFY", 3, 3},
				{"AllZero_B", b, zero, "OP_EQUALVERIFY", 4, 5},
			}
			// 0 <= limb < p, for every limb of A, C and B.
			for k, limb := range []struct {
				name string
				at   func(w *bn254witness.Witness) []*big.Int
			}{
				{"ax", func(w *bn254witness.Witness) []*big.Int { return w.ProofA[:1] }}, {"ay", ay},
				{"cx", func(w *bn254witness.Witness) []*big.Int { return w.ProofC[:1] }}, {"cy", cy},
				{"bx0", func(w *bn254witness.Witness) []*big.Int { return w.ProofB[:1] }},
				{"bx1", func(w *bn254witness.Witness) []*big.Int { return w.ProofB[1:2] }},
				{"by0", by0},
				{"by1", func(w *bn254witness.Witness) []*big.Int { return w.ProofB[3:] }},
			} {
				edits = append(edits,
					edit{"OutOfRange_" + limb.name + "_plus_p", limb.at, add(p), "OP_VERIFY", 2 + k, 2 + k},
					edit{"OutOfRange_" + limb.name + "_minus_p", limb.at, minusP, "OP_VERIFY", 2 + k, 2 + k})
			}
			if v.msm {
				for i := 0; i < 5; i++ {
					pub := func(w *bn254witness.Witness) []*big.Int { return w.PublicInputs[i : i+1] }
					edits = append(edits,
						edit{fmt.Sprintf("OutOfRange_pub%d_plus_r", i), pub, add(r), "OP_VERIFY", f0307Verifies + i, f0307Verifies + i},
						edit{fmt.Sprintf("OutOfRange_pub%d_minus_r", i), pub, add(new(big.Int).Neg(r)), "OP_VERIFY", f0307Verifies + i, f0307Verifies + i})
				}
			}
			for _, e := range edits {
				t.Run(e.name, func(t *testing.T) {
					w := witness(t, proof)
					coords := e.coords(w)
					for i := range coords {
						coords[i] = e.change(coords[i])
					}
					mustAbortAt(t, w, e.op, e.lo, e.hi)
				})
			}
		})
	}
}
