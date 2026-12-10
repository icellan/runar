package runar

// RFC 8391 WOTS+ (WOTSP-SHA2_256: n = 32, w = 16, len = 67) with the XMSS
// L-tree: the native-Go counterpart of the verifyWOTSPlus builtin. Port of
// packages/runar-testing/src/crypto/wots-plus.ts, checked byte for byte
// against the RFC reference implementation (tests/vectors/wots-rfc8391/).
//
//	PRF(SEED, ADRS) = SHA-256(toByte(3,32) || SEED || ADRS)
//	F(KEY, M)       = SHA-256(toByte(0,32) || KEY || M)
//	H(KEY, M)       = SHA-256(toByte(1,32) || KEY || M)
//
// Public key (104 bytes): pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32),
// an address being ADRS words 0..4 (big-endian). Secret-key expansion follows
// xmss-reference / NIST SP 800-208 (only relevant for reproducing vectors).

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
)

const (
	wotsPlusN            = 32
	wotsPlusW            = 16
	wotsPlusLen1         = 64
	wotsPlusLen          = 67
	wotsPlusAddressBytes = 20
	// WotsPlusPubKeyBytes is the verifyWOTSPlus public-key length.
	WotsPlusPubKeyBytes = wotsPlusN + 2*wotsPlusAddressBytes + wotsPlusN // 104
	// WotsPlusSigBytes is the verifyWOTSPlus signature length.
	WotsPlusSigBytes = wotsPlusLen * wotsPlusN // 2144
)

func wpToByte(x byte) []byte {
	b := make([]byte, 32)
	b[31] = x
	return b
}

func wpSha(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func wpAdrs(prefix []byte, w5, w6, w7 uint32) []byte {
	a := make([]byte, 32)
	copy(a, prefix)
	binary.BigEndian.PutUint32(a[20:], w5)
	binary.BigEndian.PutUint32(a[24:], w6)
	binary.BigEndian.PutUint32(a[28:], w7)
	return a
}

func wpXor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func wpPRF(seed, adrs []byte) []byte { return wpSha(wpToByte(3), seed, adrs) }

func wotsPlusChain(x []byte, start, steps int, pubSeed, otsAddress []byte, chainIndex int) []byte {
	tmp := x
	for k := start; k < start+steps; k++ {
		key := wpPRF(pubSeed, wpAdrs(otsAddress, uint32(chainIndex), uint32(k), 0))
		bm := wpPRF(pubSeed, wpAdrs(otsAddress, uint32(chainIndex), uint32(k), 1))
		tmp = wpSha(wpToByte(0), key, wpXor(tmp, bm))
	}
	return tmp
}

// wotsPlusDigits: base_w(msg, 16, 64) plus the 3 RFC 8391 checksum digits.
func wotsPlusDigits(msg []byte) []int {
	d := make([]int, 0, wotsPlusLen)
	csum := 0
	for _, b := range msg {
		d = append(d, int(b>>4), int(b&15))
	}
	for _, v := range d {
		csum += wotsPlusW - 1 - v
	}
	csum <<= 4
	return append(d, (csum>>12)&15, (csum>>8)&15, (csum>>4)&15)
}

func wotsPlusLtree(wotsPk, pubSeed, ltreeAddress []byte) []byte {
	nodes := make([][]byte, wotsPlusLen)
	for i := range nodes {
		nodes[i] = wotsPk[i*wotsPlusN : (i+1)*wotsPlusN]
	}
	for height := 0; len(nodes) > 1; height++ {
		next := make([][]byte, 0, (len(nodes)+1)/2)
		for i := 0; i+1 < len(nodes); i += 2 {
			idx := uint32(i / 2)
			key := wpPRF(pubSeed, wpAdrs(ltreeAddress, uint32(height), idx, 0))
			bm1 := wpPRF(pubSeed, wpAdrs(ltreeAddress, uint32(height), idx, 1))
			bm2 := wpPRF(pubSeed, wpAdrs(ltreeAddress, uint32(height), idx, 2))
			next = append(next, wpSha(wpToByte(1), key, wpXor(nodes[i], bm1), wpXor(nodes[i+1], bm2)))
		}
		if len(nodes)%2 == 1 {
			next = append(next, nodes[len(nodes)-1])
		}
		nodes = next
	}
	return nodes[0]
}

func wotsPlusSecret(skSeed, pubSeed, otsAddress []byte, i int) []byte {
	return wpSha(wpToByte(4), skSeed, pubSeed, wpAdrs(otsAddress, uint32(i), 0, 0))
}

// WOTSPlusKeyPair is an RFC 8391 WOTS+ key pair for verifyWOTSPlus.
type WOTSPlusKeyPair struct {
	SkSeed       []byte
	PubSeed      []byte
	OtsAddress   []byte
	LtreeAddress []byte
	// PubKey is pubSeed || otsAddress || ltreeAddress || leaf (104 bytes).
	PubKey []byte
}

// WotsPlusKeygen derives a key pair from 32-byte seeds and 20-byte OTS and
// L-tree addresses (ADRS words 0..4).
func WotsPlusKeygen(skSeed, pubSeed, otsAddress, ltreeAddress []byte) WOTSPlusKeyPair {
	if len(skSeed) != wotsPlusN || len(pubSeed) != wotsPlusN ||
		len(otsAddress) != wotsPlusAddressBytes || len(ltreeAddress) != wotsPlusAddressBytes {
		panic("WotsPlusKeygen: seeds must be 32 bytes and addresses 20 bytes")
	}
	pk := make([]byte, 0, WotsPlusSigBytes)
	for i := 0; i < wotsPlusLen; i++ {
		pk = append(pk, wotsPlusChain(wotsPlusSecret(skSeed, pubSeed, otsAddress, i), 0, wotsPlusW-1, pubSeed, otsAddress, i)...)
	}
	leaf := wotsPlusLtree(pk, pubSeed, ltreeAddress)
	pub := make([]byte, 0, WotsPlusPubKeyBytes)
	pub = append(append(append(append(pub, pubSeed...), otsAddress...), ltreeAddress...), leaf...)
	return WOTSPlusKeyPair{SkSeed: skSeed, PubSeed: pubSeed, OtsAddress: otsAddress, LtreeAddress: ltreeAddress, PubKey: pub}
}

// WotsPlusSign signs a 32-byte digest. One-time: never sign twice with one key.
func WotsPlusSign(msg []byte, kp WOTSPlusKeyPair) []byte {
	if len(msg) != wotsPlusN {
		panic("WotsPlusSign: msg must be a 32-byte digest")
	}
	digits := wotsPlusDigits(msg)
	sig := make([]byte, 0, WotsPlusSigBytes)
	for i := 0; i < wotsPlusLen; i++ {
		sig = append(sig, wotsPlusChain(wotsPlusSecret(kp.SkSeed, kp.PubSeed, kp.OtsAddress, i), 0, digits[i], kp.PubSeed, kp.OtsAddress, i)...)
	}
	return sig
}

func wotsPlusVerifyImpl(msg, sig, pubkey []byte) bool {
	if len(msg) != wotsPlusN || len(sig) != WotsPlusSigBytes || len(pubkey) != WotsPlusPubKeyBytes {
		return false
	}
	pubSeed := pubkey[:wotsPlusN]
	otsAddress := pubkey[wotsPlusN : wotsPlusN+wotsPlusAddressBytes]
	ltreeAddress := pubkey[wotsPlusN+wotsPlusAddressBytes : wotsPlusN+2*wotsPlusAddressBytes]
	leaf := pubkey[wotsPlusN+2*wotsPlusAddressBytes:]
	digits := wotsPlusDigits(msg)
	pk := make([]byte, 0, WotsPlusSigBytes)
	for i := 0; i < wotsPlusLen; i++ {
		pk = append(pk, wotsPlusChain(sig[i*wotsPlusN:(i+1)*wotsPlusN], digits[i], wotsPlusW-1-digits[i], pubSeed, otsAddress, i)...)
	}
	return subtle.ConstantTimeCompare(wotsPlusLtree(pk, pubSeed, ltreeAddress), leaf) == 1
}

// VerifyWOTSPlus performs real RFC 8391 WOTS+ verification against an XMSS
// leaf (see the verifyWOTSPlus builtin). msg must be the 32-byte digest.
func VerifyWOTSPlus(msg ByteString, sig ByteString, pubkey ByteString) bool {
	return wotsPlusVerifyImpl([]byte(msg), []byte(sig), []byte(pubkey))
}
