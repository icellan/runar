package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

func setupP256Keys() (ecdsaPubKey runar.PubKey, ecdsaPubKeyHash runar.Addr, kp runar.P256KeyPair, p256PubKeyHash runar.ByteString) {
	ecdsaPubKey = runar.Alice.PubKey
	ecdsaPubKeyHash = runar.Alice.PubKeyHash

	kp = runar.P256Keygen()
	p256PubKeyHash = runar.Hash160(runar.ByteString(kp.PKCompressed))
	return
}

func TestP256Wallet_Spend(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, kp, p256PubKeyHash := setupP256Keys()

	c := &P256Wallet{
		EcdsaPubKeyHash: ecdsaPubKeyHash,
		P256PubKeyHash:  p256PubKeyHash,
	}

	// Real secp256k1 signature (sig bytes ARE the P-256 message)
	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)

	// P-256-sign the secp256k1 signature bytes
	p256Sig := runar.P256Sign([]byte(ecdsaSig), kp.SK)

	c.Spend(runar.ByteString(p256Sig), runar.ByteString(kp.PKCompressed), ecdsaSig, ecdsaPubKey)
}

func TestP256Wallet_Spend_TamperedP256Sig(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, kp, p256PubKeyHash := setupP256Keys()

	c := &P256Wallet{
		EcdsaPubKeyHash: ecdsaPubKeyHash,
		P256PubKeyHash:  p256PubKeyHash,
	}

	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)
	p256Sig := runar.P256Sign([]byte(ecdsaSig), kp.SK)
	p256Sig[0] ^= 0xff // tamper

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail with tampered P-256 signature")
		}
	}()
	c.Spend(runar.ByteString(p256Sig), runar.ByteString(kp.PKCompressed), ecdsaSig, ecdsaPubKey)
}

// F-0845: the case TestP256Wallet_Spend_WrongECDSASig used to be named for.
// The secp256k1 signature is VALID and both key-hash commitments match; the
// P-256 key signs a different, benign message instead of the secp256k1
// signature bytes. Every earlier gate passes (asserted below), so the only
// assert that can fire is VerifyECDSAP256's binding of the P-256 signature to
// the secp256k1 signature bytes.
func TestP256Wallet_Spend_P256SignedDifferentMessage(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, kp, p256PubKeyHash := setupP256Keys()

	c := &P256Wallet{
		EcdsaPubKeyHash: ecdsaPubKeyHash,
		P256PubKeyHash:  p256PubKeyHash,
	}

	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)
	otherMsgSig := runar.P256Sign([]byte("a different benign test message"), kp.SK)

	// Earlier gates all pass.
	if runar.Hash160(ecdsaPubKey) != ecdsaPubKeyHash {
		t.Fatal("setup: secp256k1 pubkey hash commitment does not match")
	}
	if !runar.CheckSig(ecdsaSig, ecdsaPubKey) {
		t.Fatal("setup: secp256k1 signature must be valid so the P-256 layer is reached")
	}
	if runar.Hash160(runar.ByteString(kp.PKCompressed)) != p256PubKeyHash {
		t.Fatal("setup: P-256 pubkey hash commitment does not match")
	}
	// The P-256 signature is a genuine signature by the committed key, over the wrong bytes.
	if !runar.VerifyECDSAP256(runar.ByteString("a different benign test message"), runar.ByteString(otherMsgSig), runar.ByteString(kp.PKCompressed)) {
		t.Fatal("setup: the P-256 signature must verify over the message it actually signed")
	}
	if runar.VerifyECDSAP256(runar.ByteString(ecdsaSig), runar.ByteString(otherMsgSig), runar.ByteString(kp.PKCompressed)) {
		t.Fatal("P-256 signature over a different message must not verify over the secp256k1 sig bytes")
	}

	// And the honest spend with the same keys passes, so the only difference is the P-256 message.
	honest := runar.P256Sign([]byte(ecdsaSig), kp.SK)
	c.Spend(runar.ByteString(honest), runar.ByteString(kp.PKCompressed), ecdsaSig, ecdsaPubKey)

	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected spend to fail when P-256 signed a different message")
		}
		if r != "runar: assertion failed" {
			t.Fatalf("expected the contract assertion failure, got unrelated panic: %v", r)
		}
	}()
	c.Spend(runar.ByteString(otherMsgSig), runar.ByteString(kp.PKCompressed), ecdsaSig, ecdsaPubKey)
}

// Truncated secp256k1 signature: rejected at the secp256k1 CheckSig gate
// (an encoding / secp256k1-layer failure), before the P-256 layer is reached.
// Renamed from TestP256Wallet_Spend_WrongECDSASig, whose name and comment
// claimed to test P-256 message binding.
func TestP256Wallet_Spend_TruncatedSecp256k1Sig(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, kp, p256PubKeyHash := setupP256Keys()

	c := &P256Wallet{
		EcdsaPubKeyHash: ecdsaPubKeyHash,
		P256PubKeyHash:  p256PubKeyHash,
	}

	// P-256-sign one secp256k1 sig, but provide a truncated (invalid) one
	ecdsaSig1 := runar.SignTestMessage(runar.Alice.PrivKey)
	p256Sig := runar.P256Sign([]byte(ecdsaSig1), kp.SK)

	ecdsaSig2 := runar.Sig([]byte{0x30, 0xFF})

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail with a truncated secp256k1 signature")
		}
	}()
	c.Spend(runar.ByteString(p256Sig), runar.ByteString(kp.PKCompressed), ecdsaSig2, ecdsaPubKey)
}

func TestP256Wallet_Spend_WrongECDSAPubKeyHash(t *testing.T) {
	_, ecdsaPubKeyHash, kp, p256PubKeyHash := setupP256Keys()

	c := &P256Wallet{
		EcdsaPubKeyHash: ecdsaPubKeyHash,
		P256PubKeyHash:  p256PubKeyHash,
	}

	// Different secp256k1 pubkey whose hash160 won't match
	wrongECDSAPubKey := runar.Bob.PubKey

	ecdsaSig := runar.SignTestMessage(runar.Bob.PrivKey)
	p256Sig := runar.P256Sign([]byte(ecdsaSig), kp.SK)

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail with wrong secp256k1 public key hash")
		}
	}()
	c.Spend(runar.ByteString(p256Sig), runar.ByteString(kp.PKCompressed), ecdsaSig, wrongECDSAPubKey)
}

func TestP256Wallet_Spend_WrongP256PubKeyHash(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, _, p256PubKeyHash := setupP256Keys()

	c := &P256Wallet{
		EcdsaPubKeyHash: ecdsaPubKeyHash,
		P256PubKeyHash:  p256PubKeyHash,
	}

	// Different P-256 keypair whose hash160 won't match
	wrongKP := runar.P256Keygen()

	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)
	p256Sig := runar.P256Sign([]byte(ecdsaSig), wrongKP.SK)

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail with wrong P-256 public key hash")
		}
	}()
	c.Spend(runar.ByteString(p256Sig), runar.ByteString(wrongKP.PKCompressed), ecdsaSig, ecdsaPubKey)
}

func TestP256Wallet_Compile(t *testing.T) {
	if err := runar.CompileCheck("P256Wallet.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
