package contract

import (
	"bytes"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

func wotsPlusKey() runar.WOTSPlusKeyPair {
	ots := make([]byte, 20)
	ots[19] = 3 // OTS address type 0, leaf 3
	lt := make([]byte, 20)
	lt[15], lt[19] = 1, 3 // L-tree address type 1, leaf 3
	return runar.WotsPlusKeygen(bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x13}, 32), ots, lt)
}

func newWallet(kp runar.WOTSPlusKeyPair) *PostQuantumWOTSPlusWallet {
	return &PostQuantumWOTSPlusWallet{
		EcdsaPubKeyHash: runar.Alice.PubKeyHash,
		WotsPubKeyHash:  runar.Sha256(runar.ByteString(kp.PubKey)),
	}
}

func TestPostQuantumWOTSPlusWallet_Spend(t *testing.T) {
	kp := wotsPlusKey()
	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)
	wotsSig := runar.WotsPlusSign([]byte(runar.Sha256(runar.ByteString(ecdsaSig))), kp)
	newWallet(kp).Spend(runar.ByteString(wotsSig), runar.ByteString(kp.PubKey), ecdsaSig, runar.Alice.PubKey)
}

func TestPostQuantumWOTSPlusWallet_TamperedSigFails(t *testing.T) {
	kp := wotsPlusKey()
	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)
	wotsSig := runar.WotsPlusSign([]byte(runar.Sha256(runar.ByteString(ecdsaSig))), kp)
	wotsSig[100] ^= 0xff
	defer func() {
		if recover() == nil {
			t.Fatal("expected assertion failure for a tampered WOTS+ signature")
		}
	}()
	newWallet(kp).Spend(runar.ByteString(wotsSig), runar.ByteString(kp.PubKey), ecdsaSig, runar.Alice.PubKey)
}

func TestPostQuantumWOTSPlusWallet_WrongDigestFails(t *testing.T) {
	kp := wotsPlusKey()
	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)
	wotsSig := runar.WotsPlusSign(bytes.Repeat([]byte{0x77}, 32), kp)
	defer func() {
		if recover() == nil {
			t.Fatal("expected assertion failure for WOTS+ over a different digest")
		}
	}()
	newWallet(kp).Spend(runar.ByteString(wotsSig), runar.ByteString(kp.PubKey), ecdsaSig, runar.Alice.PubKey)
}

func TestPostQuantumWOTSPlusWallet_Compile(t *testing.T) {
	if err := runar.CompileCheck("PostQuantumWOTSPlusWallet.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
