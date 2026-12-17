package runar

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"testing"
)

// F-0577: interpreter edge paths used to clamp or raise raw runtime panics
// (which runMethod re-panics) instead of the *ScriptOpcodeError sentinel.
//
//   - extractPrevOutputScript's 3-arg prefixLen was clamped up to the witness
//     length when too large and sliced witness[:negative] (runtime panic) when
//     negative. On chain the prefix is an OP_SPLIT position, which aborts when
//     out of range, so the interpreter must abort too.
//   - the hash builtins indexed args[0] with no arity guard.
//
// What this proves: the typed error is raised for prefixLen 999 on a 4-byte
// witness, for a negative and for an int64-overflowing prefixLen, and for
// zero-arg hash calls; in-range prefix lengths (0, 2, len) still work.
// What it does not prove: arity validation for every other builtin (only the
// hash builtins and extractPrevOutputScript are guarded).

func f0577Fixture(witness []byte) *InterpreterFixture {
	fix := NewInterpreterFixture()
	fix.SetPrevOutScript(0, witness)
	return fix
}

func f0577Hash256Hex(b []byte) string {
	s1 := sha256.Sum256(b)
	s2 := sha256.Sum256(s1[:])
	return hex.EncodeToString(s2[:])
}

func f0577ExpectOpcodeError(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		rec := recover()
		if rec == nil {
			t.Fatalf("%s: expected a panic with *ScriptOpcodeError, got a return value", name)
		}
		if _, ok := rec.(*ScriptOpcodeError); !ok {
			t.Fatalf("%s: expected *ScriptOpcodeError, got %T (%v)", name, rec, rec)
		}
	}()
	f()
}

func TestF0577_ExtractPrevOutputScript_PrefixLenOutOfRange(t *testing.T) {
	witness := []byte{0xde, 0xad, 0xbe, 0xef}
	cases := map[string]*big.Int{
		"999 on a 4-byte witness": big.NewInt(999),
		"len+1":                   big.NewInt(5),
		"negative":                big.NewInt(-1),
		"int64 overflow":          new(big.Int).Lsh(big.NewInt(1), 70),
	}
	for name, prefixLen := range cases {
		t.Run(name, func(t *testing.T) {
			f0577ExpectOpcodeError(t, name, func() {
				// Hash of the whole witness: the old clamp made 999 behave as
				// len(witness) and so PASS the hash check.
				anfEvalCall("extractPrevOutputScript",
					[]interface{}{big.NewInt(0), f0577Hash256Hex(witness), prefixLen},
					nil, f0577Fixture(witness), "m")
			})
		})
	}
}

func TestF0577_ExtractPrevOutputScript_PrefixLenInRangeStillWorks(t *testing.T) {
	witness := []byte{0xde, 0xad, 0xbe, 0xef}
	for _, n := range []int{0, 2, 4} {
		got := anfEvalCall("extractPrevOutputScript",
			[]interface{}{big.NewInt(0), f0577Hash256Hex(witness[:n]), big.NewInt(int64(n))},
			nil, f0577Fixture(witness), "m")
		if got != hex.EncodeToString(witness) {
			t.Fatalf("prefixLen %d: got %v", n, got)
		}
	}
}

func TestF0577_BuiltinArity(t *testing.T) {
	for _, fn := range []string{"sha256", "hash256", "hash160", "ripemd160"} {
		t.Run(fn+" with no args", func(t *testing.T) {
			f0577ExpectOpcodeError(t, fn, func() { anfEvalCall(fn, nil, nil, nil, "m") })
		})
	}
	t.Run("extractPrevOutputScript with one arg", func(t *testing.T) {
		f0577ExpectOpcodeError(t, "extractPrevOutputScript", func() {
			anfEvalCall("extractPrevOutputScript", []interface{}{big.NewInt(0)}, nil, f0577Fixture([]byte{1}), "m")
		})
	})
}
