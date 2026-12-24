package runar

import (
	"fmt"
	"strings"
	"testing"
)

// F-0324 (CL-BUG-242, AG-BUG-083): SLHKeygen sliced the seed without checking
// its length. A seed shorter than 3n panicked with an unrelated "slice bounds
// out of range", and a LONGER one was silently truncated, so two different
// seeds produced the same key. SLHSign sliced sk the same way: a short sk
// panicked opaquely, and an over-long one signed with the first 4n bytes.
// SLHKeygen(nil) also discarded the rand.Read error.
//
// Proves: a seed that is not exactly 3n bytes and an sk that is not exactly
// 4n bytes are refused with a panic that names the required length (the
// functions return no error, and their signatures are kept); exact lengths
// still work.
// Does not prove: the rand.Read failure branch (crypto/rand cannot be made to
// fail from a test); slhVerify length handling (it already returns false on a
// wrong pk length; not changed here).
func f0324PanicMessage(f func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			msg = fmt.Sprint(r)
		}
	}()
	f()
	return ""
}

func TestF0324_SLHKeygenAndSignRefuseWrongLengths(t *testing.T) {
	p := SLH_SHA2_128f // n = 16: seed 48 bytes, sk 64 bytes
	for _, l := range []int{47, 49, 0} {
		msg := f0324PanicMessage(func() { SLHKeygen(p, make([]byte, l)) })
		if !strings.Contains(msg, "seed must be 48 bytes") {
			t.Errorf("seed of %d bytes: want a panic naming the 48-byte length, got %q", l, msg)
		}
	}
	kp := SLHKeygen(p, make([]byte, 48))
	for _, sk := range [][]byte{kp.SK[:63], append(append([]byte{}, kp.SK...), 0), nil} {
		msg := f0324PanicMessage(func() { SLHSign(p, []byte("m"), sk) })
		if !strings.Contains(msg, "sk must be 64 bytes") {
			t.Errorf("sk of %d bytes: want a panic naming the 64-byte length, got %q", len(sk), msg)
		}
	}
	if !SLHVerify(p, []byte("m"), SLHSign(p, []byte("m"), kp.SK), kp.PK) {
		t.Error("exact-length keygen + sign must still verify")
	}
}
