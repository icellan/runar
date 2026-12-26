package runar

import (
	"strings"
	"testing"
)

// F-0451, Go side: private keys outside [1, n-1], token discovery without
// constructor slots, artifact names in generated source, nil arguments and
// the step a ScriptVM error lands on.

func TestF0451_LocalSignerRefusesAKeyOutOfRange(t *testing.T) {
	const top = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd03641"
	for _, key := range []string{strings.Repeat("0", 64), top + "41", top + "42", strings.Repeat("f", 64)} {
		if _, err := NewLocalSigner(key); err == nil {
			t.Errorf("key %s was accepted", key)
		}
	}
	for _, key := range []string{strings.Repeat("0", 63) + "1", top + "40"} {
		if _, err := NewLocalSigner(key); err != nil {
			t.Errorf("key %s was refused: %v", key, err)
		}
	}
}

func TestF0451_TokenWalletFindsAnInstanceWithoutConstructorSlots(t *testing.T) {
	cases := map[string]struct {
		artifact *RunarArtifact
		deployed string
	}{
		// codeSepIndex 1 is baked as OP_1 over the OP_0 placeholder.
		"codeSepIndex": {&RunarArtifact{Script: "76a900ac",
			CodeSepIndexSlots: []CodeSepIndexSlot{{ByteOffset: 2, CodeSepIndex: 1}}}, "76a951ac"},
		// The deployed code part is 8 bytes long.
		"codePartLen": {&RunarArtifact{Script: "76a90400000000ac",
			CodePartLenSlots: []CodePartLenSlot{{ByteOffset: 3}}}, "76a90408000000ac"},
	}
	for name, c := range cases {
		c.artifact.StateFields = []StateField{{Name: "balance", Type: "bigint"}}
		discover := func(code string) int {
			provider := NewMockProvider("testnet")
			signer := NewMockSigner("", "")
			addr, _ := signer.GetAddress()
			provider.AddUtxo(addr, UTXO{Txid: strings.Repeat("aa", 32), Satoshis: 1000, Script: code + "6a0100"})
			utxos, err := NewTokenWallet(c.artifact, provider, signer).GetUtxos()
			if err != nil {
				t.Fatal(err)
			}
			return len(utxos)
		}
		if n := discover(c.deployed); n != 1 {
			t.Errorf("%s: deployed instance: got %d matches", name, n)
		}
		if n := discover(c.deployed[:len(c.deployed)-2] + "ad"); n != 0 {
			t.Errorf("%s: other script: got %d matches", name, n)
		}
	}
}

func f0451Panics(f func()) (panicked bool) {
	defer func() { panicked = recover() != nil }()
	f()
	return false
}

func TestF0451_GenerateGoRefusesANameThatIsNotAnIdentifier(t *testing.T) {
	build := func(contract, ctor, method, param, state string) *RunarArtifact {
		return &RunarArtifact{
			ContractName: contract,
			ABI: ABI{
				Constructor: ABIConstructor{Params: []ABIParam{{Name: ctor, Type: "bigint"}}},
				Methods:     []ABIMethod{{Name: method, IsPublic: true, Params: []ABIParam{{Name: param, Type: "bigint"}}}},
			},
			StateFields: []StateField{{Name: state, Type: "bigint"}},
		}
	}
	if f0451Panics(func() { GenerateGo(build("Vault", "owner", "spend", "_x1", "count")) }) {
		t.Fatal("ordinary names were refused")
	}
	for _, bad := range []string{"X struct{}\nfunc init() {}\ntype Y", "a\"); evil(\"", "a b", "", "a\n", "1a", "$x"} {
		for i := 0; i < 5; i++ {
			names := []string{"Vault", "owner", "spend", "amount", "count"}
			names[i] = bad
			if !f0451Panics(func() { GenerateGo(build(names[0], names[1], names[2], names[3], names[4])) }) {
				t.Errorf("name %q at position %d was accepted", bad, i)
			}
		}
	}
}

func TestF0451_EncodeArgRefusesNil(t *testing.T) {
	if !f0451Panics(func() { encodeArg(nil) }) {
		t.Fatal("nil was encoded")
	}
}

func TestF0451_ScriptVMPutsTheErrorOnTheOpcodeThatFailed(t *testing.T) {
	type row struct {
		offset          int
		opcode, context string
		failed          bool
	}
	for _, c := range []struct {
		unlocking, locking string
		want               []row
	}{
		{"51", "0069", []row{{0, "OP_1", "unlocking", false}, {0, "OP_0", "locking", false}, {1, "OP_VERIFY", "locking", true}}},
		{"", "69", []row{{0, "OP_VERIFY", "locking", true}}}, // the very first opcode fails
	} {
		vm := NewScriptVM(VMOptions{})
		if err := vm.LoadHex(c.unlocking, c.locking); err != nil {
			t.Fatal(err)
		}
		var got []row
		for s := vm.Step(); s != nil; s = vm.Step() {
			got = append(got, row{s.Offset, s.Opcode, s.Context, s.Error != ""})
		}
		if len(got) != len(c.want) {
			t.Fatalf("%s: got %v, want %v", c.locking, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s step %d: got %v, want %v", c.locking, i, got[i], c.want[i])
			}
		}
	}
}
