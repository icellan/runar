package runar

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	gocompiler "github.com/icellan/runar/compilers/go/compiler"
)

// F-0552 (CL-BUG-172, compiler-pipeline-a-213, -214): WotsKeygen used the first
// 32 seed bytes only and zero-padded a short seed, so different seeds gave the
// same key. WotsSign indexed 67 key elements without a check. No test ran a
// native signature through the compiled verifyWOTS script, so the two could
// have drifted apart. (SLHKeygen / SLHSign lengths: F-0324.)
//
// Does not prove: anything about RFC 8391; this is the simplified legacy scheme.

const f0552Source = `import { SmartContract, assert, verifyWOTS } from 'runar-lang';
import type { ByteString } from 'runar-lang';
class F0552 extends SmartContract {
  constructor() { super(); }
  public spend(msg: ByteString, sig: ByteString, pk: ByteString) {
    assert(verifyWOTS(msg, sig, pk));
  }
}
`

func f0552Script(t *testing.T) *script.Script {
	t.Helper()
	res := gocompiler.CompileFromSourceStrWithResult(f0552Source, "F0552.runar.ts")
	if !res.Success {
		t.Fatalf("compile: %+v", res.Diagnostics)
	}
	lock, err := script.NewFromHex(res.Artifact.Script)
	if err != nil {
		t.Fatal(err)
	}
	return lock
}

func f0552Accepts(t *testing.T, locking *script.Script, msg, sig, pk []byte) bool {
	t.Helper()
	unlock := &script.Script{}
	for _, a := range [][]byte{msg, sig, pk} {
		if err := unlock.AppendPushData(a); err != nil {
			t.Fatal(err)
		}
	}
	return interpreter.NewEngine().Execute(
		interpreter.WithScripts(locking, unlock),
		interpreter.WithAfterGenesis(),
		interpreter.WithAfterChronicle(),
		interpreter.WithForkID(),
	) == nil
}

func f0552Seed(b byte) []byte {
	s := sha256.Sum256([]byte{b})
	return s[:]
}

func TestWots_NativeSigVerifiesInCompiledScript(t *testing.T) {
	locking := f0552Script(t)
	kp := WotsKeygen(f0552Seed(1), f0552Seed(2))
	for _, m := range []string{"", "native signature, compiled verifier", "another message"} {
		msg := []byte(m)
		sig := WotsSign(msg, kp.SK, kp.PubSeed)
		if !f0552Accepts(t, locking, msg, sig, kp.PK) {
			t.Errorf("%q: the script refuses a native signature", m)
		}
		if f0552Accepts(t, locking, append([]byte("x"), msg...), sig, kp.PK) {
			t.Errorf("%q: the script accepts the signature for another message", m)
		}

		// Anyone can hash a revealed chain element one step further. The
		// result matches no digit of this message, so both sides must refuse.
		digest := sha256.Sum256(msg)
		forged := append([]byte{}, sig...)
		for i, d := range wotsAllDigits(digest[:]) {
			if d < wotsW-1 {
				copy(forged[i*wotsN:], wotsChain(sig[i*wotsN:(i+1)*wotsN], d, 1, kp.PubSeed, i))
				break
			}
		}
		long := append(append([]byte{}, sig...), 0)
		for name, bad := range map[string][]byte{"advanced chain": forged, "2145 bytes": long, "2143 bytes": sig[:len(sig)-1]} {
			if f0552Accepts(t, locking, msg, bad, kp.PK) {
				t.Errorf("%q: the script accepts a signature with %s", m, name)
			}
			if VerifyWOTS(ByteString(msg), ByteString(bad), ByteString(kp.PK)) {
				t.Errorf("%q: VerifyWOTS accepts a signature with %s", m, name)
			}
		}
	}
}

func TestF0552_WotsKeygenAndSignRefuseWrongLengths(t *testing.T) {
	ok := f0552Seed(1)
	kp := WotsKeygen(ok, ok)
	shortElement := append([][]byte{}, kp.SK...)
	shortElement[66] = shortElement[66][:31]
	for name, c := range map[string]struct {
		f    func()
		want string
	}{
		"short seed":      {func() { WotsKeygen(ok[:31], ok) }, "WotsKeygen: seed must be 32 bytes, got 31"},
		"long seed":       {func() { WotsKeygen(append(ok[:32:32], 1), ok) }, "WotsKeygen: seed must be 32 bytes, got 33"},
		"empty seed":      {func() { WotsKeygen([]byte{}, ok) }, "WotsKeygen: seed must be 32 bytes, got 0"},
		"short pubSeed":   {func() { WotsKeygen(ok, ok[:31]) }, "WotsKeygen: pubSeed must be 32 bytes, got 31"},
		"long pubSeed":    {func() { WotsKeygen(ok, append(ok[:32:32], 1)) }, "WotsKeygen: pubSeed must be 32 bytes, got 33"},
		"short sk":        {func() { WotsSign(nil, kp.SK[:66], ok) }, "WotsSign: sk must have 67 elements, got 66"},
		"nil sk":          {func() { WotsSign(nil, nil, ok) }, "WotsSign: sk must have 67 elements, got 0"},
		"long sk":         {func() { WotsSign(nil, append(kp.SK[:67:67], ok), ok) }, "WotsSign: sk must have 67 elements, got 68"},
		"short element":   {func() { WotsSign(nil, shortElement, ok) }, "WotsSign: sk[66] must be 32 bytes, got 31"},
		"short sign seed": {func() { WotsSign(nil, kp.SK, ok[:31]) }, "WotsSign: pubSeed must be 32 bytes, got 31"},
	} {
		if msg := f0324PanicMessage(c.f); !strings.Contains(msg, c.want) {
			t.Errorf("%s: want a panic containing %q, got %q", name, c.want, msg)
		}
	}
	random := WotsKeygen(nil, nil)
	if !VerifyWOTS("m", ByteString(WotsSign([]byte("m"), random.SK, random.PubSeed)), ByteString(random.PK)) {
		t.Error("nil seeds must still give a working random key")
	}
}
