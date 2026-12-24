package sp1fri

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// F-0136 (AG-BUG-040): a FRI commit-phase round with log_arity 0.
//
// Such a round folds nothing (arity 1: no siblings, the fold is the identity),
// so it adds 0 to the arity sum and the log_global_max_height check cannot see
// it. It still absorbs a prover-chosen commitment and PoW witness and draws a
// beta, so each one is a free re-roll of every later Fiat-Shamir challenge,
// the query indices included.
//
// The attack built here: take the genuine minimal-guest proof and append one
// log_arity-0 round whose commitment is a Merkle tree over the final
// polynomial's evaluations on the final domain. Every position of that tree
// opens to exactly the value the (identity) fold carries, so the dummy round
// is self-consistent wherever the queries land. The prover then grinds the
// dummy round's PoW witness until the re-rolled query indices fall back on the
// positions the honest input openings already cover. Against HEAD 1cb330e76,
// under the pinned minimal-guest config (commit/query PoW 1 bit), dummy witness
// 1855 with query witness 1 made Verify return nil for this forged proof.
//
// What these tests prove:
//   - that forged proof, and a log_arity-0 round in front of the real round,
//     are refused with ErrZeroLogArity;
//   - the refusal comes before the per-round transcript loop: 100000 zero
//     rounds with arbitrary (failing) PoW witnesses get ErrZeroLogArity, not a
//     PoW or MMCS error, and return promptly;
//   - a consistent log_arity above max_log_arity is still refused, and the
//     honest minimal-guest proof still verifies.
//
// What they do not prove: that a dishonest prover cannot grind query indices
// by other means (that is what the query PoW is for), nor anything about the
// on-chain FRI script. Non-canonical public values (the second half of
// AG-BUG-040) are covered by TestVerifyRefusesNonCanonicalPublicValues
// (F-0067), not here.

// forgeArityZeroRounds returns the honest minimal-guest proof with n
// log_arity-0 rounds appended after the real round. witnesses[r] is the
// canonical PoW witness of dummy round r.
func forgeArityZeroRounds(t *testing.T, n int, witnesses []uint32, queryWitness uint32) *Proof {
	t.Helper()
	p := loadMinimalGuestProof(t)
	cfg := minimalGuestConfig
	logGlobal := cfg.degreeBits + cfg.logBlowup
	logFinal := cfg.logBlowup + cfg.logFinalPolyLen

	// Leaves: the final polynomial at the point the verifier's final check
	// uses for each folded index, so the identity fold matches it everywhere.
	finalPoly := convertExt4Vec(p.OpeningProof.FinalPoly)
	var level [][8]uint32
	for pos := 0; pos < 1<<logFinal; pos++ {
		x := Ext4FromBase(KbPow(KbTwoAdicGenerator(logGlobal), reverseBitsLen(uint64(pos), logGlobal)))
		e := Ext4Zero()
		for i := len(finalPoly) - 1; i >= 0; i-- {
			e = Ext4Add(Ext4Mul(e, x), finalPoly[i])
		}
		level = append(level, Poseidon2HashSlice([]uint32{e[0], e[1], e[2], e[3]}))
	}
	levels := [][][8]uint32{level}
	for len(level) > 1 {
		var next [][8]uint32
		for i := 0; i < len(level); i += 2 {
			next = append(next, Poseidon2Compress(level[i], level[i+1]))
		}
		levels = append(levels, next)
		level = next
	}
	toMonty := func(d [8]uint32) KbDigest {
		var out KbDigest
		for i, v := range d {
			out[i] = KbFromCanonical(v)
		}
		return out
	}
	root := toMonty(level[0])
	path := func(pos int) []KbDigest {
		var out []KbDigest
		for l := 0; l < len(levels)-1; l++ {
			out = append(out, toMonty(levels[l][pos^1]))
			pos >>= 1
		}
		return out
	}

	// Recover each query's honest index from its trace-batch input opening.
	idx := make([]int, len(p.OpeningProof.QueryProofs))
	for q, qp := range p.OpeningProof.QueryProofs {
		b := qp.InputProof[0]
		vals := [][]uint32{CanonicalSlice(b.OpenedValues[0])}
		idx[q] = -1
		for i := 0; i < 1<<logGlobal; i++ {
			if VerifyBatch(p.Commitments.Trace, []Dimensions{{Width: len(vals[0]), Height: 1 << logGlobal}},
				uint64(i), vals, b.OpeningProof) == nil {
				idx[q] = i
				break
			}
		}
		if idx[q] < 0 {
			t.Fatalf("could not recover the index of query %d", q)
		}
	}

	realReduction := logGlobal - logFinal
	for r := 0; r < n; r++ {
		p.OpeningProof.CommitPhaseCommits = append(p.OpeningProof.CommitPhaseCommits, MerkleCap{root})
		p.OpeningProof.CommitPowWitnesses = append(p.OpeningProof.CommitPowWitnesses, KbFromCanonical(witnesses[r]))
		for q := range p.OpeningProof.QueryProofs {
			p.OpeningProof.QueryProofs[q].CommitPhaseOpenings = append(p.OpeningProof.QueryProofs[q].CommitPhaseOpenings,
				CommitPhaseProofStep{LogArity: 0, OpeningProof: path(idx[q] >> realReduction)})
		}
	}
	p.OpeningProof.QueryPowWitness = KbFromCanonical(queryWitness)
	return p
}

// verifyWithin runs fn with a deadline so a regression cannot hang CI.
func verifyWithin(t *testing.T, d time.Duration, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("verifier did not return within %v", d)
		return nil
	}
}

func TestVerifyRefusesGroundZeroLogArityRound(t *testing.T) {
	pis := []uint32{0, 1, 21}
	if err := Verify(loadMinimalGuestProof(t), pis); err != nil {
		t.Fatalf("honest minimal-guest proof rejected: %v", err)
	}
	forged := forgeArityZeroRounds(t, 1, []uint32{1855}, 1)
	err := verifyWithin(t, 30*time.Second, func() error { return Verify(forged, pis) })
	if err == nil {
		t.Fatalf("Verify ACCEPTED a proof carrying a ground log_arity-0 commit-phase round")
	}
	if !errors.Is(err, ErrZeroLogArity) {
		t.Fatalf("expected ErrZeroLogArity, got: %v", err)
	}
}

func TestVerifyRefusesLeadingZeroLogArityRound(t *testing.T) {
	p := loadMinimalGuestProof(t)
	fp := &p.OpeningProof
	fp.CommitPhaseCommits = append([]MerkleCap{fp.CommitPhaseCommits[0]}, fp.CommitPhaseCommits...)
	fp.CommitPowWitnesses = append([]KbElement{fp.CommitPowWitnesses[0]}, fp.CommitPowWitnesses...)
	for q := range fp.QueryProofs {
		ops := fp.QueryProofs[q].CommitPhaseOpenings
		fp.QueryProofs[q].CommitPhaseOpenings = append([]CommitPhaseProofStep{{LogArity: 0}}, ops...)
	}
	err := Verify(p, []uint32{0, 1, 21})
	if !errors.Is(err, ErrZeroLogArity) {
		t.Fatalf("expected ErrZeroLogArity, got: %v", err)
	}
}

func TestVerifyRefusesZeroLogArityBeforeRoundLoop(t *testing.T) {
	const n = 100000
	forged := forgeArityZeroRounds(t, n, make([]uint32, n), 0)
	start := time.Now()
	err := verifyWithin(t, 30*time.Second, func() error { return Verify(forged, []uint32{0, 1, 21}) })
	if !errors.Is(err, ErrZeroLogArity) {
		t.Fatalf("expected ErrZeroLogArity before the per-round loop, got: %v", err)
	}
	t.Logf("%d zero rounds refused in %v", n, time.Since(start))
}

func TestVerifyRefusesLogArityAboveMax(t *testing.T) {
	p := loadMinimalGuestProof(t)
	for q := range p.OpeningProof.QueryProofs {
		p.OpeningProof.QueryProofs[q].CommitPhaseOpenings[0].LogArity = uint8(minimalGuestConfig.maxLogArity + 1)
	}
	err := Verify(p, []uint32{0, 1, 21})
	if err == nil || !strings.Contains(err.Error(), "> max_log_arity") {
		t.Fatalf("expected the max_log_arity rejection, got: %v", err)
	}
}
