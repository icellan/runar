package runar

import (
	"strings"
	"testing"
)

// F-0977: the native intent intrinsics returned an empty value or did nothing, so
// a contract that relies on them passed any native test. They make the assertion
// of the compiled script now, on the witnesses a test sets.
//
// Does not prove: the binding of the outputs to hashOutputs, which needs a
// preimage; the compiled script makes it.
func TestF0977_IntentMocksAssertWhatTheScriptAsserts(t *testing.T) {
	script := ByteString("\x76\xa9\x88\xac")
	pkh := ByteString(strings.Repeat("\x11", 20))
	output := Num2Bin(5000, 8) + "\x19\x76\xa9\x14" + pkh + "\x88\xac"
	h := func(b ByteString) ByteString { return ByteString(Hash256(b)) }

	bind := func(hash ByteString, prefix ...int64) func() {
		return func() {
			if got := ExtractPrevOutputScript(2, hash, prefix...); got != script {
				t.Errorf("ExtractPrevOutputScript returned %x", got)
			}
		}
	}
	pay := func(index int64, pkh ByteString, amount int64) func() {
		return func() { RequireOutputP2PKH(index, pkh, amount) }
	}

	for _, tc := range []struct {
		name            string
		script, outputs ByteString
		locktime        int64
		run             func()
		passes          bool
	}{
		{"script", script, "", 0, bind(h(script)), true},
		{"other script", script + "\x00", "", 0, bind(h(script)), false},
		{"no script", "", "", 0, bind(h(script)), false},
		{"other label", script, "", 0, func() { ExtractPrevOutputScript(1, h(script)) }, false},
		{"prefix", script, "", 0, bind(h(script[:3]), 3), true},
		{"wrong prefix", script, "", 0, bind(h(script[:3]), 4), false},
		{"prefix past the end", script, "", 0, bind(h(script), 5), false},

		{"output", "", output, 0, pay(0, pkh, 5000), true},
		{"output and more", "", output + "\x00", 0, pay(0, pkh, 5000), true},
		{"no outputs", "", "", 0, pay(0, pkh, 5000), false},
		{"other amount", "", output, 0, pay(0, pkh, 5001), false},
		{"other key hash", "", output, 0, pay(0, ByteString(strings.Repeat("\x22", 20)), 5000), false},
		{"not at output 0", "", "\x00" + output, 0, pay(0, pkh, 5000), false},
		{"index 1", "", output, 0, pay(1, pkh, 5000), false},
		{"short key hash", "", output, 0, pay(0, pkh[:19], 5000), false},

		{"height", "", "", 499999999, func() {
			if h := CurrentBlockHeight(); h != 499999999 {
				t.Errorf("CurrentBlockHeight = %d", h)
			}
		}, true},
		{"timestamp", "", "", 500000000, func() { CurrentBlockHeight() }, false},
	} {
		func() {
			defer SetMockPrevOutputScript(2, tc.script)()
			defer SetMockSerialisedOutputs(tc.outputs)()
			defer SetMockLocktime(tc.locktime)()
			defer func() {
				if passed := recover() == nil; passed != tc.passes {
					t.Errorf("%s: passed = %v, want %v", tc.name, passed, tc.passes)
				}
			}()
			tc.run()
		}()
	}
	if ExtractLocktime("") != 0 || ExtractSequence("") != 0xfffffffe || mockSerialisedOutputs != "" {
		t.Error("the mocks were not restored")
	}
}

// ResetMocks undoes every SetMock* call, so a test that forgets to restore one
// value cannot change the result of a later test.
func TestF0977_ResetMocks(t *testing.T) {
	defer ResetMocks()
	SetMockLocktime(7)
	SetMockSequence(8)
	SetMockPrevOutputScript(2, "x")
	SetMockSerialisedOutputs("y")
	SetMockContinuationAmount(9)
	ResetMocks()
	if ExtractLocktime("") != 0 || ExtractSequence("") != 0xfffffffe || ContinuationAmount() != 10000 ||
		mockPrevOutputScripts[2] != "" || mockSerialisedOutputs != "" {
		t.Error("a mock value is left after ResetMocks")
	}
}
