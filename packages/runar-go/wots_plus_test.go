package runar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// RFC 8391 WOTS+ against bytes emitted by the RFC's reference implementation
// (xmss-reference 171ccbd): tests/vectors/wots-rfc8391/.
type wotsPlusVector struct {
	Name      string `json:"name"`
	SkSeed    string `json:"skSeed"`
	PubSeed   string `json:"pubSeed"`
	Msg       string `json:"msg"`
	OtsAddr   string `json:"otsAddr"`
	LtreeAddr string `json:"ltreeAddr"`
	Pk        string `json:"pk"`
	Sig       string `json:"sig"`
	Leaf      string `json:"leaf"`
}

func loadWotsPlusVectors(t *testing.T) []wotsPlusVector {
	t.Helper()
	return loadWotsPlusVectorFile(t, "xmss-reference-vectors.json", 5)
}

func loadWotsPlusVectorFile(t *testing.T, name string, want int) []wotsPlusVector {
	t.Helper()
	raw, err := os.ReadFile("../../tests/vectors/wots-rfc8391/" + name)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v []wotsPlusVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(v) != want {
		t.Fatalf("expected %d reference vectors in %s, got %d", want, name, len(v))
	}
	return v
}

func wpHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWotsPlus_ReferenceVectors(t *testing.T) {
	for _, v := range loadWotsPlusVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			ots := wpHex(t, v.OtsAddr)[:20]
			lt := wpHex(t, v.LtreeAddr)[:20]
			kp := WotsPlusKeygen(wpHex(t, v.SkSeed), wpHex(t, v.PubSeed), ots, lt)
			if got := hex.EncodeToString(kp.PubKey[72:]); got != v.Leaf {
				t.Fatalf("leaf mismatch:\n got %s\nwant %s", got, v.Leaf)
			}
			sig := WotsPlusSign(wpHex(t, v.Msg), kp)
			if got := hex.EncodeToString(sig); got != v.Sig {
				t.Fatalf("signature does not match the reference byte for byte")
			}
			if !VerifyWOTSPlus(ByteString(wpHex(t, v.Msg)), ByteString(wpHex(t, v.Sig)), ByteString(kp.PubKey)) {
				t.Fatal("reference signature rejected")
			}
		})
	}
}

func TestWotsPlus_FullPublicKeyMatchesReference(t *testing.T) {
	for _, v := range loadWotsPlusVectors(t) {
		ots := wpHex(t, v.OtsAddr)[:20]
		pub, sk := wpHex(t, v.PubSeed), wpHex(t, v.SkSeed)
		var pk []byte
		for i := 0; i < wotsPlusLen; i++ {
			pk = append(pk, wotsPlusChain(wotsPlusSecret(sk, pub, ots, i), 0, wotsPlusW-1, pub, ots, i)...)
		}
		if hex.EncodeToString(pk) != v.Pk {
			t.Fatalf("%s: WOTS+ public key does not match the reference", v.Name)
		}
	}
}

func TestWotsPlus_Rejects(t *testing.T) {
	kp := WotsPlusKeygen(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32), make([]byte, 20), make([]byte, 20))
	msg := bytes.Repeat([]byte{0x42}, 32)
	sig := WotsPlusSign(msg, kp)
	if !VerifyWOTSPlus(ByteString(msg), ByteString(sig), ByteString(kp.PubKey)) {
		t.Fatal("honest signature rejected")
	}
	bad := append([]byte{}, sig...)
	bad[100] ^= 1
	other := bytes.Repeat([]byte{0x43}, 32)
	cases := map[string][3][]byte{
		"tampered sig":     {msg, bad, kp.PubKey},
		"other msg":        {other, sig, kp.PubKey},
		"msg + 0x00":       {append(append([]byte{}, msg...), 0), sig, kp.PubKey},
		"short msg":        {msg[:31], sig, kp.PubKey},
		"sig + 0x00":       {msg, append(append([]byte{}, sig...), 0), kp.PubKey},
		"pubkey truncated": {msg, sig, kp.PubKey[:103]},
	}
	for name, c := range cases {
		if VerifyWOTSPlus(ByteString(c[0]), ByteString(c[1]), ByteString(c[2])) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Deterministic random vectors from the same reference (random seeds, digests
// and all five address words): tests/vectors/wots-rfc8391/xmss-reference-extra-driver.c.
func TestWotsPlus_RandomReferenceVectors(t *testing.T) {
	for _, v := range loadWotsPlusVectorFile(t, "xmss-reference-random-vectors.json", 24) {
		ots := wpHex(t, v.OtsAddr)[:20]
		lt := wpHex(t, v.LtreeAddr)[:20]
		kp := WotsPlusKeygen(wpHex(t, v.SkSeed), wpHex(t, v.PubSeed), ots, lt)
		if hex.EncodeToString(kp.PubKey[72:]) != v.Leaf {
			t.Fatalf("%s: leaf differs from the reference", v.Name)
		}
		if hex.EncodeToString(WotsPlusSign(wpHex(t, v.Msg), kp)) != v.Sig {
			t.Fatalf("%s: signature differs from the reference", v.Name)
		}
		if !VerifyWOTSPlus(ByteString(wpHex(t, v.Msg)), ByteString(wpHex(t, v.Sig)), ByteString(kp.PubKey)) {
			t.Fatalf("%s: reference signature rejected", v.Name)
		}
	}
}
