package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// The owner of every contract in this file, and her signature.
var (
	owner    = runar.Alice.PubKey
	ownerSig = runar.SignTestMessage(runar.Alice.PrivKey)
)


// Simulated referenced output layout:
// 16 bytes prefix + 32 bytes state root + 8 bytes suffix
var (
	prefix    = runar.ByteString([]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00})
	stateRoot = runar.ByteString([]byte{
		0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
		0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
		0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
		0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
	})
	suffix          = runar.ByteString([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
	referencedOutput = prefix + stateRoot + suffix
	outputHash       = runar.Hash256(referencedOutput)
)

// ---------------------------------------------------------------------------
// verifyAndExtract
// ---------------------------------------------------------------------------

func TestCrossCovenantRef_VerifyAndExtract(t *testing.T) {
	c := &CrossCovenantRef{SourceScriptHash: outputHash, Owner: owner}
	c.VerifyAndExtract(ownerSig, referencedOutput, stateRoot, 16)
}

// assertionFailed is the panic value runar.Assert raises on a false condition.
const assertionFailed = "runar: assertion failed"

// refusalOf runs fn and classifies how it ended: refused is true only for the
// contract assertion, unrelated carries any other panic value (F-1252).
func refusalOf(fn func()) (refused bool, unrelated any) {
	defer func() {
		if r := recover(); r != nil {
			if r == assertionFailed {
				refused = true
			} else {
				unrelated = r
			}
		}
	}()
	fn()
	return false, nil
}

func mustRefuse(t *testing.T, what string, fn func()) {
	t.Helper()
	refused, unrelated := refusalOf(fn)
	if unrelated != nil {
		t.Fatalf("%s: expected the contract assertion failure, got an unrelated panic: %v", what, unrelated)
	}
	if !refused {
		t.Fatalf("%s: the contract ACCEPTED where it must refuse", what)
	}
}

func TestRefusalOf_ClassifiesPanics(t *testing.T) {
	if refused, unrelated := refusalOf(func() { panic("slice bounds out of range") }); refused || unrelated == nil {
		t.Fatalf("an unrelated panic must not count as a refusal: refused=%v unrelated=%v", refused, unrelated)
	}
	if refused, unrelated := refusalOf(func() { runar.Assert(false) }); !refused || unrelated != nil {
		t.Fatalf("runar.Assert(false) must count as a refusal: refused=%v unrelated=%v", refused, unrelated)
	}
}

// F-1252: each row mismatches exactly ONE of the two conditions VerifyAndExtract
// checks (the hash256 digest, the extracted root) and keeps the other valid.
// The two conditions are evaluated here, outside the refusal boundary and
// without calling the contract, so a row cannot pass because both were broken.
// Both conditions end in the same runar.Assert panic, so the isolation comes
// from these preconditions, not from the panic text.
func TestCrossCovenantRef_VerifyAndExtract_RejectsEachConditionIndependently(t *testing.T) {
	tamperedOutput := runar.ByteString([]byte{0xff}) + referencedOutput[1:]
	wrongRoot := runar.ByteString(make([]byte, 32))

	for _, k := range []struct {
		name                       string
		output, root               runar.ByteString
		digestMatches, rootMatches bool
	}{
		{"tampered output, root bytes untouched", tamperedOutput, stateRoot, false, true},
		{"wrong expected root, digest matches", referencedOutput, wrongRoot, true, false},
	} {
		t.Run(k.name, func(t *testing.T) {
			if (runar.Hash256(k.output) == outputHash) != k.digestMatches {
				t.Fatalf("fixture error: digest match should be %v", k.digestMatches)
			}
			if (runar.Substr(k.output, 16, 32) == k.root) != k.rootMatches {
				t.Fatalf("fixture error: root match should be %v", k.rootMatches)
			}
			c := &CrossCovenantRef{SourceScriptHash: outputHash, Owner: owner}
			mustRefuse(t, k.name, func() { c.VerifyAndExtract(ownerSig, k.output, k.root, 16) })
		})
	}
}

// ---------------------------------------------------------------------------
// verifyAndExtractNumeric
// ---------------------------------------------------------------------------

func TestCrossCovenantRef_VerifyAndExtractNumeric(t *testing.T) {
	// Build an output with a numeric value embedded at offset 16
	numPrefix := runar.ByteString(make([]byte, 16))
	// Embed the value 42 as a 4-byte LE signed-magnitude value
	numValue := runar.Num2Bin(42, 4)
	numSuffix := runar.ByteString(make([]byte, 8))
	numOutput := numPrefix + numValue + numSuffix
	numHash := runar.Hash256(numOutput)

	c := &CrossCovenantRef{SourceScriptHash: numHash, Owner: owner}
	c.VerifyAndExtractNumeric(ownerSig, numOutput, 42, 16, 4)
}

// ---------------------------------------------------------------------------
// Compile check
// ---------------------------------------------------------------------------

func TestCrossCovenantRef_Compile(t *testing.T) {
	if err := runar.CompileCheck("CrossCovenantRef.runar.go"); err != nil {
		t.Fatalf("Runar compile check failed: %v", err)
	}
}

// F-0201: every public value is valid; only the signature is by another key.
func TestCrossCovenantRef_WrongSigner(t *testing.T) {
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)
	c := &CrossCovenantRef{SourceScriptHash: outputHash, Owner: owner}
	mustRefuse(t, "VerifyAndExtract signed by Bob", func() {
		c.VerifyAndExtract(bobSig, referencedOutput, stateRoot, 16)
	})

	numOutput := runar.ByteString(make([]byte, 16)) + runar.Num2Bin(42, 4)
	n := &CrossCovenantRef{SourceScriptHash: runar.Hash256(numOutput), Owner: owner}
	n.VerifyAndExtractNumeric(ownerSig, numOutput, 42, 16, 4) // control
	mustRefuse(t, "VerifyAndExtractNumeric signed by Bob", func() {
		n.VerifyAndExtractNumeric(bobSig, numOutput, 42, 16, 4)
	})
}
