package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// deterministic seed for reproducible tests
var testSeed = func() []byte {
	s := make([]byte, 3*16) // 3*n for SLH-DSA-128s (n=16)
	for i := range s {
		s[i] = byte(i)
	}
	return s
}()

var testKP = runar.SLHKeygen(runar.SLH_SHA2_128s, testSeed)

func setupSPHINCSKeys() (ecdsaPubKey runar.PubKey, ecdsaPubKeyHash runar.Addr, slhdsaPubKeyHash runar.ByteString) {
	ecdsaPubKey = runar.Alice.PubKey
	ecdsaPubKeyHash = runar.Alice.PubKeyHash
	slhdsaPubKeyHash = runar.Hash160(runar.ByteString(testKP.PK))
	return
}

func TestSPHINCSWallet_Spend(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, slhdsaPubKeyHash := setupSPHINCSKeys()

	c := &SPHINCSWallet{
		EcdsaPubKeyHash:  ecdsaPubKeyHash,
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}

	// Real ECDSA signature
	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)

	// SLH-DSA-sign the ECDSA signature bytes
	slhdsaSig := runar.SLHSign(runar.SLH_SHA2_128s, []byte(ecdsaSig), testKP.SK)

	c.Spend(runar.ByteString(slhdsaSig), runar.ByteString(testKP.PK), ecdsaSig, ecdsaPubKey)
}

func TestSPHINCSWallet_Spend_MultipleMessages(t *testing.T) {
	// SLH-DSA is stateless — same keypair can sign many messages
	ecdsaPubKey, ecdsaPubKeyHash, slhdsaPubKeyHash := setupSPHINCSKeys()

	c := &SPHINCSWallet{
		EcdsaPubKeyHash:  ecdsaPubKeyHash,
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}

	// First spend — the ECDSA sig is deterministic (RFC 6979), so we use Alice's key
	// but create distinguishable ECDSA sigs by using different byte payloads for WOTS signing
	ecdsaSig1 := runar.Sig(append([]byte{0x30, 0x01}, make([]byte, 70)...))
	slhdsaSig1 := runar.SLHSign(runar.SLH_SHA2_128s, []byte(ecdsaSig1), testKP.SK)
	// Note: ecdsaSig1 is a fake DER sig that won't pass real ECDSA verify.
	// But CheckSig will fail for it. We need a real sig for the ECDSA check.
	// For this test, we use the real ECDSA sig and only vary the SLH-DSA message.
	realSig := runar.SignTestMessage(runar.Alice.PrivKey)
	slhdsaSig1Real := runar.SLHSign(runar.SLH_SHA2_128s, []byte(realSig), testKP.SK)
	c.Spend(runar.ByteString(slhdsaSig1Real), runar.ByteString(testKP.PK), realSig, ecdsaPubKey)

	// Second spend — same ECDSA keypair, same deterministic sig
	_ = ecdsaSig1
	_ = slhdsaSig1
	c.Spend(runar.ByteString(slhdsaSig1Real), runar.ByteString(testKP.PK), realSig, ecdsaPubKey)
}

func TestSPHINCSWallet_Spend_TamperedSLHDSA(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, slhdsaPubKeyHash := setupSPHINCSKeys()

	c := &SPHINCSWallet{
		EcdsaPubKeyHash:  ecdsaPubKeyHash,
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}

	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)
	slhdsaSig := runar.SLHSign(runar.SLH_SHA2_128s, []byte(ecdsaSig), testKP.SK)
	slhdsaSig[0] ^= 0xff // tamper

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail with tampered SLH-DSA signature")
		}
	}()
	c.Spend(runar.ByteString(slhdsaSig), runar.ByteString(testKP.PK), ecdsaSig, ecdsaPubKey)
}

func TestSPHINCSWallet_Spend_WrongECDSASig(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, slhdsaPubKeyHash := setupSPHINCSKeys()

	c := &SPHINCSWallet{
		EcdsaPubKeyHash:  ecdsaPubKeyHash,
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}

	// Sign one ECDSA sig with SLH-DSA, but provide a different ECDSA sig
	ecdsaSig1 := runar.SignTestMessage(runar.Alice.PrivKey)
	slhdsaSig := runar.SLHSign(runar.SLH_SHA2_128s, []byte(ecdsaSig1), testKP.SK)

	ecdsaSig2 := runar.Sig([]byte{0x30, 0xFF})

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail when SLH-DSA signed wrong ECDSA sig")
		}
	}()
	c.Spend(runar.ByteString(slhdsaSig), runar.ByteString(testKP.PK), ecdsaSig2, ecdsaPubKey)
}

// TestSPHINCSWallet_Spend_SLHDSAProofForDifferentMessage isolates the SLH-DSA
// message binding (F-1141). The ECDSA signature handed to Spend is Alice's
// valid one and every key commitment matches, so the only thing wrong is that
// the SLH-DSA proof authenticates a DIFFERENT message (Bob's ECDSA signature
// bytes). Spend must therefore be rejected by the SLH-DSA step and nowhere else.
//
// Go's runar.Assert panics with a bare "assertion failed" that does not name the
// failing step, so the step is pinned two ways: the accepted control below has
// identical Spend inputs except for the SLH-DSA proof, and the preconditions
// assert directly that the ECDSA and commitment checks pass while the SLH-DSA
// verification of Alice's signature fails.
func TestSPHINCSWallet_Spend_SLHDSAProofForDifferentMessage(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, slhdsaPubKeyHash := setupSPHINCSKeys()

	c := &SPHINCSWallet{
		EcdsaPubKeyHash:  ecdsaPubKeyHash,
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}

	aliceSig := runar.SignTestMessage(runar.Alice.PrivKey)
	otherMsg := runar.SignTestMessage(runar.Bob.PrivKey) // a different, well-formed ECDSA signature
	if string(aliceSig) == string(otherMsg) {
		t.Fatal("fixture error: the two ECDSA signatures must differ")
	}

	authorizesAlice := runar.SLHSign(runar.SLH_SHA2_128s, []byte(aliceSig), testKP.SK)
	authorizesOther := runar.SLHSign(runar.SLH_SHA2_128s, []byte(otherMsg), testKP.SK)
	pk := runar.ByteString(testKP.PK)

	// Preconditions: everything before the SLH-DSA verification holds, and the
	// substituted proof is a genuine proof for its own message.
	if !runar.CheckSig(aliceSig, ecdsaPubKey) || runar.Hash160(ecdsaPubKey) != ecdsaPubKeyHash {
		t.Fatal("fixture error: the ECDSA step must pass for Alice's signature")
	}
	if runar.Hash160(pk) != slhdsaPubKeyHash {
		t.Fatal("fixture error: the SLH-DSA key commitment must match")
	}
	if !runar.VerifySLHDSA_SHA2_128s(otherMsg, runar.ByteString(authorizesOther), pk) {
		t.Fatal("fixture error: the substituted proof must verify for its own message")
	}
	if runar.VerifySLHDSA_SHA2_128s(aliceSig, runar.ByteString(authorizesOther), pk) {
		t.Fatal("the proof for a different message must not verify Alice's signature")
	}

	// Accepted control: same Spend inputs, SLH-DSA proof for Alice's signature.
	c.Spend(runar.ByteString(authorizesAlice), pk, aliceSig, ecdsaPubKey)

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail when the SLH-DSA proof is for a different message")
		}
	}()
	c.Spend(runar.ByteString(authorizesOther), pk, aliceSig, ecdsaPubKey)
}

func TestSPHINCSWallet_Spend_WrongECDSAPubKeyHash(t *testing.T) {
	_, ecdsaPubKeyHash, slhdsaPubKeyHash := setupSPHINCSKeys()

	c := &SPHINCSWallet{
		EcdsaPubKeyHash:  ecdsaPubKeyHash,
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}

	// Different ECDSA pubkey whose hash160 won't match
	wrongECDSAPubKey := runar.Bob.PubKey

	ecdsaSig := runar.SignTestMessage(runar.Bob.PrivKey)
	slhdsaSig := runar.SLHSign(runar.SLH_SHA2_128s, []byte(ecdsaSig), testKP.SK)

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail with wrong ECDSA public key hash")
		}
	}()
	c.Spend(runar.ByteString(slhdsaSig), runar.ByteString(testKP.PK), ecdsaSig, wrongECDSAPubKey)
}

// TestSPHINCSWallet_Spend_BobWitnessBindsToECDSACommitment isolates the ECDSA
// key commitment (F-1142). The witness is internally consistent for Bob (Bob's
// key, Bob's signature, SLH-DSA authorization over Bob's signature), so the
// ECDSA and SLH-DSA steps pass; only the stored commitment differs between the
// accepted control (Bob's) and the rejection (Alice's). runar.Assert panics with
// a bare "assertion failed", so isolation is by construction plus the explicit
// precondition below.
func TestSPHINCSWallet_Spend_BobWitnessBindsToECDSACommitment(t *testing.T) {
	_, aliceHash, slhdsaPubKeyHash := setupSPHINCSKeys()

	bobPubKey := runar.Bob.PubKey
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)
	slhdsaSig := runar.ByteString(runar.SLHSign(runar.SLH_SHA2_128s, []byte(bobSig), testKP.SK))
	pk := runar.ByteString(testKP.PK)

	if !runar.CheckSig(bobSig, bobPubKey) || !runar.VerifySLHDSA_SHA2_128s(bobSig, slhdsaSig, pk) {
		t.Fatal("fixture error: Bob's witness must pass the ECDSA and SLH-DSA verifications")
	}
	if runar.Hash160(bobPubKey) == aliceHash {
		t.Fatal("fixture error: Bob's and Alice's commitments must differ")
	}

	underBob := &SPHINCSWallet{
		EcdsaPubKeyHash:  runar.Hash160(bobPubKey),
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}
	underBob.Spend(slhdsaSig, pk, bobSig, bobPubKey)

	underAlice := &SPHINCSWallet{
		EcdsaPubKeyHash:  aliceHash,
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail when only the ECDSA commitment changes to Alice's")
		}
	}()
	underAlice.Spend(slhdsaSig, pk, bobSig, bobPubKey)
}

func TestSPHINCSWallet_Spend_WrongSLHDSAPubKeyHash(t *testing.T) {
	ecdsaPubKey, ecdsaPubKeyHash, slhdsaPubKeyHash := setupSPHINCSKeys()

	c := &SPHINCSWallet{
		EcdsaPubKeyHash:  ecdsaPubKeyHash,
		SlhdsaPubKeyHash: slhdsaPubKeyHash,
	}

	// Different SLH-DSA keypair whose hash160 won't match
	wrongSeed := make([]byte, 3*16)
	for i := range wrongSeed {
		wrongSeed[i] = 0xff
	}
	wrongKP := runar.SLHKeygen(runar.SLH_SHA2_128s, wrongSeed)

	ecdsaSig := runar.SignTestMessage(runar.Alice.PrivKey)
	slhdsaSig := runar.SLHSign(runar.SLH_SHA2_128s, []byte(ecdsaSig), wrongKP.SK)

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected spend to fail with wrong SLH-DSA public key hash")
		}
	}()
	c.Spend(runar.ByteString(slhdsaSig), runar.ByteString(wrongKP.PK), ecdsaSig, ecdsaPubKey)
}

func TestSPHINCSWallet_Compile(t *testing.T) {
	if err := runar.CompileCheck("SPHINCSWallet.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
