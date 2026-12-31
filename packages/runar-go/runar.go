// Package runar provides types and crypto functions for Rúnar smart contract
// development in Go. Contracts import this package to get IDE support,
// type checking, and the ability to run native Go tests.
//
// Crypto functions (CheckSig, VerifyRabinSig, VerifyWOTS, etc.) perform real
// verification using the go-sdk ECDSA library and modular arithmetic.
// CheckPreimage remains mocked (always returns true) since it requires a full
// transaction context. Hash functions (Hash160, Hash256, etc.) compute real hashes.
//
// Test key pairs (Alice, Bob, Charlie) and SignTestMessage() provide deterministic
// ECDSA keys and signatures for contract testing.
//
// Byte types use string as the underlying type so == comparison works
// naturally in contract code, matching Rúnar's === semantics.
package runar

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strings"

	"golang.org/x/crypto/ripemd160"
)

// ---------------------------------------------------------------------------
// Scalar types — aliases so Go arithmetic operators work directly
// ---------------------------------------------------------------------------
//
// Bitcoin Script natively supports arbitrary-precision integers via
// variable-length push encoding. The Rúnar compiler pipeline (parse ->
// validate -> typecheck -> ANF -> stack -> emit) carries integer values
// through internally as math/big.Int, so any valid Rúnar literal of any
// size compiles byte-identically across the six compiler ports.
//
// The native Go _runtime_ types in this package (used for writing
// ".runar.go" contracts and running them as native Go unit tests) remain
// int64-backed because Go lacks operator overloading: a *big.Int-typed
// field would not support c.Value + 1, c.Value > 0, etc. in contract
// source. Contracts that need genuinely arbitrary-precision integers
// (>= 2^63) should be written in `.runar.ts` / `.runar.sol` / `.runar.move`
// / `.runar.py` / `.runar.zig` / `.runar.rb` — the Go compiler accepts
// those source formats and produces byte-identical Bitcoin Script.
//
// For users who need to work with values > int64 from Go code, the helper
// functions AbsBig, GcdBig, PowBig, MulDivBig, PercentOfBig, SqrtBig,
// Log2Big, Num2BinBig, Bin2NumBig below accept and return *big.Int and
// never overflow.

// Int is a Rúnar integer (maps to Bitcoin Script numbers).
type Int = int64

// Bigint is an alias for Int. See the note above for why this is int64 rather
// than *big.Int — the short version is that Go has no operator overloading, so
// a wide alias would take `+` away from contract source and quietly turn `==`
// into pointer identity. Use BigintBig for values that can exceed it; both
// names lower to the same `bigint` primitive and emit the same Script.
type Bigint = int64

// BigintBig is an arbitrary-precision integer for cases where Bigint (int64)
// would silently truncate — notably BN254 G2 coordinates (254-bit) and SP1
// Groth16 public inputs. Use the *Big suffixed BN254 helpers
// (Bn254G1ScalarMulBigP, Bn254MultiPairing4Big, Bn254MultiPairing3Big) with
// this type in Go-mock tests that consume gnark-generated fixtures. The
// compiled Bitcoin Script handles arbitrary-width scalars natively via
// runar-sdk's encodePushBigInt; BigintBig simply keeps the Go-side mock
// honest.
type BigintBig = *big.Int

// Bool is a Rúnar boolean.
type Bool = bool

// ---------------------------------------------------------------------------
// Byte-string types — backed by string so == works for equality checks
// ---------------------------------------------------------------------------

// ByteString is an arbitrary byte sequence.
type ByteString string

// HexToBytes returns the bytes a hex string spells. It is the explicit hex
// spelling of a ByteString literal in a .runar.go contract: the compiler reads
// runar.HexToBytes("006a") as the two bytes 00 6a, and so does this function,
// whereas a bare "006a" is four ASCII bytes natively and is refused by the
// compiler (N-448). Odd length or a non-hex digit panics, as the Zig
// runar.hexToBytes does at compile time.
func HexToBytes(hexStr string) ByteString {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		panic("runar.HexToBytes: " + err.Error())
	}
	return ByteString(b)
}

// PubKey is a public key (compressed or uncompressed).
type PubKey = ByteString

// Sig is a DER-encoded signature.
type Sig = ByteString

// Addr is a 20-byte address (typically a hash160 of a public key).
type Addr = ByteString

// Sha256Digest is a 32-byte SHA-256 hash digest (type annotation).
//
// Note: this type was previously named `Sha256`, but that collided with the
// `.runar.go` DSL parser, which maps the identifier `Sha256` to the `sha256`
// builtin (OP_SHA256 in Script). With the old alias, `runar.Sha256(x)` read
// as a Go type-conversion (no-op) under native `go test` and as a real
// SHA-256 hash under Script compilation — two different semantics for the
// same source expression. Renaming the TYPE to `Sha256Digest` frees the
// identifier `Sha256` so it can be a real FUNCTION (see Sha256 below) whose
// Go-mock semantics match the Script emission exactly.
type Sha256Digest = ByteString

// Ripemd160Hash is a 20-byte RIPEMD-160 hash.
type Ripemd160Hash = ByteString

// SigHashPreimage is the sighash preimage for transaction validation.
type SigHashPreimage = ByteString

// RabinSig is a Rabin signature.
type RabinSig = ByteString

// RabinPubKey is a Rabin public key.
type RabinPubKey = ByteString

// Point is a 64-byte EC point (x[32] || y[32], big-endian, no prefix).
//
// Note: P256Point (NIST P-256, 64 bytes) and P384Point (NIST P-384, 96 bytes)
// are declared in `p256.go` and `p384.go` respectively, alongside their
// off-chain helper code.
type Point = ByteString

// ---------------------------------------------------------------------------
// Base contract structs
// ---------------------------------------------------------------------------

// SmartContract is the base struct for stateless Rúnar contracts.
// Embed this in your contract struct.
type SmartContract struct{}

// OutputKind discriminates OutputSnapshot entries by the intrinsic that
// recorded them. "state" comes from AddOutput (multi-output state
// continuation), "data" comes from AddDataOutput (additional arbitrary-script
// outputs that are included in the continuation hash after state outputs
// and before the change output).
type OutputKind string

const (
	// OutputKindState is the default kind for entries recorded by AddOutput.
	OutputKindState OutputKind = "state"
	// OutputKindData is recorded by AddDataOutput.
	OutputKindData OutputKind = "data"
)

// OutputSnapshot records a single output from AddOutput / AddDataOutput.
// Values holds the declared state values (for state outputs) or a single
// ByteString script (for data outputs); Kind identifies which intrinsic
// produced the entry.
type OutputSnapshot struct {
	Satoshis int64
	Values   []any
	Kind     OutputKind
}

// StatefulSmartContract is the base struct for stateful Rúnar contracts.
// Embed this in your contract struct. Provides AddOutput / AddDataOutput
// and state tracking.
type StatefulSmartContract struct {
	outputs     []OutputSnapshot
	dataOutputs []OutputSnapshot
	TxPreimage  SigHashPreimage
}

// AddOutput records a new state output with the given satoshis and state values.
// The values should match the mutable properties in declaration order.
func (s *StatefulSmartContract) AddOutput(satoshis int64, values ...any) {
	s.outputs = append(s.outputs, OutputSnapshot{
		Satoshis: num2BinOperand(satoshis),
		Values:   outputValues(values),
		Kind:     OutputKindState,
	})
}

// AddRawOutput records a new state output with the given satoshis and
// arbitrary script bytes (instead of the contract's own codePart). In
// Bitcoin Script this creates an output with caller-specified locking
// script — used e.g. for token pegs and bridge outputs. It is a state-level
// output (counted alongside AddOutput in the continuation hash), not a
// data output.
func (s *StatefulSmartContract) AddRawOutput(satoshis int64, scriptBytes ByteString) {
	s.outputs = append(s.outputs, OutputSnapshot{
		Satoshis: num2BinOperand(satoshis),
		Values:   []any{scriptBytes},
		Kind:     OutputKindState,
	})
}

// AddDataOutput records an additional transaction output that is NOT a state
// continuation. The scriptBytes are used as the output's locking script
// verbatim. In compiled Bitcoin Script the auto-injected continuation hash
// verification covers data outputs in declaration order, AFTER all state
// outputs and BEFORE the change output.
func (s *StatefulSmartContract) AddDataOutput(satoshis int64, scriptBytes ByteString) {
	s.dataOutputs = append(s.dataOutputs, OutputSnapshot{
		Satoshis: num2BinOperand(satoshis),
		Values:   []any{scriptBytes},
		Kind:     OutputKindData,
	})
}

// GetStateScript returns a mock state script (empty bytes in test mode).
func (s *StatefulSmartContract) GetStateScript() ByteString {
	return ""
}

// Outputs returns the state outputs recorded during the last method
// execution (from AddOutput). Use DataOutputs for AddDataOutput entries.
func (s *StatefulSmartContract) Outputs() []OutputSnapshot {
	return s.outputs
}

// DataOutputs returns the data outputs recorded during the last method
// execution (from AddDataOutput).
func (s *StatefulSmartContract) DataOutputs() []OutputSnapshot {
	return s.dataOutputs
}

// ResetOutputs clears recorded outputs (call between test method invocations).
func (s *StatefulSmartContract) ResetOutputs() {
	s.outputs = nil
	s.dataOutputs = nil
}

// ---------------------------------------------------------------------------
// UnsafeSmartContract — the asm-escape-hatch base struct
// ---------------------------------------------------------------------------

// UnsafeSmartContract is the base struct for stateless Rúnar contracts that
// need the raw-script escape hatch (Asm). Embed this in your contract struct.
// Like SmartContract, all properties must be readonly — UnsafeSmartContract
// trades the type-checked subset only for the bytes inside Asm calls, not for
// mutable state. Use StatefulSmartContract for mutable state.
type UnsafeSmartContract struct{}

// GetStateScript returns a mock state script (empty bytes in test mode).
// Mirrors StatefulSmartContract.GetStateScript; exposed here so unsafe
// contracts can still build state-continuation outputs by hand when they
// wrap them in Asm.
func (u *UnsafeSmartContract) GetStateScript() ByteString {
	return ""
}

// AsmArgs is the structured argument for the Asm compiler intrinsic. The Rúnar
// Go-contract frontend intercepts Asm(...) calls at parse time and lowers them
// to a raw_script ANF node; this struct only exists so native `go test`
// compilation of contract source succeeds.
type AsmArgs struct {
	// Body is an even-length hex string of the raw Bitcoin Script opcode
	// bytes to embed verbatim. The compiler does not re-encode or validate
	// the semantics of these bytes — only that the string is valid hex with
	// an even length.
	Body string
	// InArity is the number of stack items the embedded bytes consume on
	// entry. Defaults to 0.
	InArity int
	// OutArity is the number of stack items the embedded bytes leave on
	// exit. Defaults to 1 so that the common "terminal value of a public
	// method" case works without ceremony.
	OutArity int
}

// Asm embeds a raw Bitcoin Script byte sequence in a contract method. Only
// callable from inside a contract that embeds UnsafeSmartContract — the
// compiler enforces this. The Go-contract surface spelling is the positional
// form Asm(body, inArity, outArity); the compiler normalises every frontend
// to the same raw_script ANF node.
//
// This runtime stub panics: Asm is a compile-time intrinsic and cannot be
// executed off-chain.
func Asm(body string, inArity int, outArity int) {
	panic("Asm() cannot be called at runtime — compile this contract with the Rúnar compiler")
}

// ---------------------------------------------------------------------------
// Control flow
// ---------------------------------------------------------------------------

// Assert panics if the condition is false, mirroring Bitcoin Script OP_VERIFY.
//
// Called from a contract's .runar.go file, it also panics when the contract runs
// with Go's integer operators instead of Script's; see TestMain.
func Assert(cond bool) {
	requireScriptOperators(1)
	if !cond {
		panic("runar: assertion failed")
	}
}

// ---------------------------------------------------------------------------
// Crypto functions — real ECDSA and Rabin verification, mocked preimage
// ---------------------------------------------------------------------------

// CheckSig performs real ECDSA signature verification against TestMessageDigest.
// The signature must be DER-encoded and the public key must be a valid
// compressed or uncompressed secp256k1 key.
func CheckSig(sig Sig, pk PubKey) bool {
	return ecdsaVerify([]byte(sig), []byte(pk), TestMessageDigest[:])
}

// CheckMultiSig performs real ordered multi-signature verification.
// Each signature is verified against the corresponding public key in order,
// matching Bitcoin's OP_CHECKMULTISIG semantics (ordered, 1:1 pairing).
func CheckMultiSig(sigs []Sig, pks []PubKey) bool {
	if len(sigs) > len(pks) {
		return false
	}
	pkIdx := 0
	for _, sig := range sigs {
		matched := false
		for pkIdx < len(pks) {
			if ecdsaVerify([]byte(sig), []byte(pks[pkIdx]), TestMessageDigest[:]) {
				pkIdx++
				matched = true
				break
			}
			pkIdx++
		}
		if !matched {
			return false
		}
	}
	return true
}

// CheckPreimage always returns true in test mode.
// Real preimage verification requires a full transaction context.
func CheckPreimage(preimage SigHashPreimage) bool {
	return true
}

// VerifyRabinSig performs real Rabin signature verification using modular arithmetic.
// Checks that (sig^2 + padding) mod pubkey == SHA256(msg).
func VerifyRabinSig(msg ByteString, sig RabinSig, padding ByteString, pk RabinPubKey) bool {
	return rabinVerifyImpl([]byte(msg), []byte(sig), []byte(padding), []byte(pk))
}

// VerifyWOTS performs real WOTS+ signature verification using SHA-256 hash chains.
func VerifyWOTS(msg ByteString, sig ByteString, pubkey ByteString) bool {
	return wotsVerifyImpl([]byte(msg), []byte(sig), []byte(pubkey))
}

// SLH-DSA (SPHINCS+) verification. 128s/128f are FIPS 205 (which specifies
// SHA-256 for them). 192s/192f/256s/256f are a SHA-256-only variant at the
// FIPS 205 parameter shapes, NOT FIPS 205: FIPS 205 needs SHA-512 there, which
// Bitcoin Script cannot express (#137), so a standard signature will not verify.

func VerifySLHDSA_SHA2_128s(msg ByteString, sig ByteString, pubkey ByteString) bool {
	return SLHVerify(SLH_SHA2_128s, []byte(msg), []byte(sig), []byte(pubkey))
}
func VerifySLHDSA_SHA2_128f(msg ByteString, sig ByteString, pubkey ByteString) bool {
	return SLHVerify(SLH_SHA2_128f, []byte(msg), []byte(sig), []byte(pubkey))
}

// VerifySLHDSA_SHA2_192s: SHA-256-only variant at the SLH-DSA-SHA2-192s shapes;
// not FIPS 205 (#137). Matches the on-chain verifier.
func VerifySLHDSA_SHA2_192s(msg ByteString, sig ByteString, pubkey ByteString) bool {
	return SLHVerify(SLH_SHA2_192s, []byte(msg), []byte(sig), []byte(pubkey))
}

// VerifySLHDSA_SHA2_192f: SHA-256-only variant at the SLH-DSA-SHA2-192f shapes;
// not FIPS 205 (#137). Matches the on-chain verifier.
func VerifySLHDSA_SHA2_192f(msg ByteString, sig ByteString, pubkey ByteString) bool {
	return SLHVerify(SLH_SHA2_192f, []byte(msg), []byte(sig), []byte(pubkey))
}

// VerifySLHDSA_SHA2_256s: SHA-256-only variant at the SLH-DSA-SHA2-256s shapes;
// not FIPS 205 (#137). Matches the on-chain verifier.
func VerifySLHDSA_SHA2_256s(msg ByteString, sig ByteString, pubkey ByteString) bool {
	return SLHVerify(SLH_SHA2_256s, []byte(msg), []byte(sig), []byte(pubkey))
}

// VerifySLHDSA_SHA2_256f: SHA-256-only variant at the SLH-DSA-SHA2-256f shapes;
// not FIPS 205 (#137). Matches the on-chain verifier.
func VerifySLHDSA_SHA2_256f(msg ByteString, sig ByteString, pubkey ByteString) bool {
	return SLHVerify(SLH_SHA2_256f, []byte(msg), []byte(sig), []byte(pubkey))
}

// VerifySP1FRI is the off-chain SIMULATION MOCK for the SP1 v6.0.2 STARK / FRI
// verifier intrinsic.
//
// Used by rollup / proof-bridge covenants. See docs/sp1-fri-verifier.md for
// the API shape + transcript order, docs/sp1-proof-format.md for the
// serialized proof byte layout, and docs/fri-verifier-measurements.md for
// the canonical "Status — Not production-ready" disclaimer that governs
// every reference to this function.
//
// MOCK SEMANTICS — read carefully:
//   - Native (off-chain) invocation always returns true. No proof is
//     verified; proofBlob / publicValues / sp1VKeyHash are not inspected.
//   - This is intentionally a mock so covenant authors can run their
//     state-transition unit tests without bundling an SP1 proof
//     generator into the test harness. Use it like an `assert(true)`
//     placeholder; do NOT treat a `true` return as evidence the proof
//     is valid.
//
// ON-CHAIN SEMANTICS — REFUSED AT COMPILE TIME IN v1 (F-007):
//   - The Go compiler's validator rejects every contract that calls
//     verifySP1FRI (SP1FriNotImplementedError), and there is no override.
//     The verifier body is not implemented: the per-query MMCS openings, the
//     FRI fold/colinearity chain, the final-polynomial equality and the
//     out-of-domain constraint check are not emitted, so a compiled body
//     could never accept a spend. Do not rely on this function for
//     verification of any kind.
//   - The partial codegen kept in the Go reference compiler
//     (compilers/go/codegen/sp1_fri.go) is not reachable through a normal
//     compile. The TS / Rust / Python / Zig / Ruby / Java tiers carry the
//     parser surface only. See docs/sp1-fri-verifier.md §8.0 and
//     docs/fri-verifier-measurements.md.
func VerifySP1FRI(proofBlob ByteString, publicValues ByteString, sp1VKeyHash ByteString) bool {
	_ = proofBlob
	_ = publicValues
	_ = sp1VKeyHash
	return true
}

// ---------------------------------------------------------------------------
// EC (elliptic curve) functions — real secp256k1 arithmetic for testing.
// In compiled Bitcoin Script, these map to EC codegen opcodes.
// ---------------------------------------------------------------------------

// EC functions are in ec.go

// ---------------------------------------------------------------------------
// Real hash functions
// ---------------------------------------------------------------------------

// Hash160 computes RIPEMD160(SHA256(data)), producing a 20-byte address.
func Hash160(data PubKey) Addr {
	h := sha256.Sum256([]byte(data))
	r := ripemd160.New()
	r.Write(h[:])
	return Addr(r.Sum(nil))
}

// Hash256 computes SHA256(SHA256(data)), producing a 32-byte hash.
func Hash256(data ByteString) Sha256Digest {
	h1 := sha256.Sum256([]byte(data))
	h2 := sha256.Sum256(h1[:])
	return Sha256Digest(h2[:])
}

// Sha256 computes a single SHA-256 hash. Matches the DSL parser mapping:
// in `.runar.go` sources `runar.Sha256(x)` compiles to OP_SHA256 in Script,
// and this function gives it identical semantics under `go test`. Previously
// the identifier `Sha256` was a type alias for ByteString, so the call form
// was a no-op Go type-conversion — a silent divergence between the two
// compile paths. The type now lives under `Sha256Digest`.
func Sha256(data ByteString) Sha256Digest {
	h := sha256.Sum256([]byte(data))
	return Sha256Digest(h[:])
}

// Sha256Hash is a compatibility alias for Sha256. Prefer Sha256 directly.
func Sha256Hash(data ByteString) Sha256Digest { return Sha256(data) }

// Ripemd160Func computes a RIPEMD-160 hash.
func Ripemd160Func(data ByteString) Ripemd160Hash {
	r := ripemd160.New()
	r.Write([]byte(data))
	return Ripemd160Hash(r.Sum(nil))
}

// ---------------------------------------------------------------------------
// BLAKE3 single-block compression (real implementation)
// ---------------------------------------------------------------------------
//
// Standard little-endian BLAKE3 with counter=0, flags=11 (CHUNK_START |
// CHUNK_END | ROOT) and block_len set to the real message length. All seven
// runtimes (TS, Go, Rust, Python, Zig, Ruby, Java) MUST produce byte-identical
// output for the same inputs — see blake3_test.go for the pinned
// cross-language vectors.
//
// This is *not* a generic BLAKE3 hash of an arbitrary-length message: the
// emitted Bitcoin Script can only express a single compression invocation,
// so the off-chain runtime intentionally exposes the same restricted
// primitive. For message sizes ≤ 64 bytes Blake3Hash applies zero-padding
// before calling the compression function with the IV as chaining value.

// blake3IVWords is the BLAKE3 initialization vector (8 u32 words, little-endian
// when serialized to bytes). Identical to the SHA-256 IV.
var blake3IVWords = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

// blake3MsgPerm is the BLAKE3 message word permutation applied between
// rounds (see BLAKE3 spec §2.4).
var blake3MsgPerm = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

func blake3Rotr32(x uint32, n uint) uint32 {
	return (x >> n) | (x << (32 - n))
}

func blake3G(s *[16]uint32, a, b, c, d int, mx, my uint32) {
	s[a] = s[a] + s[b] + mx
	s[d] = blake3Rotr32(s[d]^s[a], 16)
	s[c] = s[c] + s[d]
	s[b] = blake3Rotr32(s[b]^s[c], 12)
	s[a] = s[a] + s[b] + my
	s[d] = blake3Rotr32(s[d]^s[a], 8)
	s[c] = s[c] + s[d]
	s[b] = blake3Rotr32(s[b]^s[c], 7)
}

func blake3Round(s *[16]uint32, m *[16]uint32) {
	blake3G(s, 0, 4, 8, 12, m[0], m[1])
	blake3G(s, 1, 5, 9, 13, m[2], m[3])
	blake3G(s, 2, 6, 10, 14, m[4], m[5])
	blake3G(s, 3, 7, 11, 15, m[6], m[7])
	blake3G(s, 0, 5, 10, 15, m[8], m[9])
	blake3G(s, 1, 6, 11, 12, m[10], m[11])
	blake3G(s, 2, 7, 8, 13, m[12], m[13])
	blake3G(s, 3, 4, 9, 14, m[14], m[15])
}

// blake3CompressImpl is the byte-level single-block compression. cv must be
// 32 bytes, block must be 64 bytes; both are interpreted as little-endian u32
// words (standard BLAKE3). blockLen is the state word v[14] — the real message
// length for blake3Hash, or 64 for a full-block compress. Output is 32
// little-endian bytes.
func blake3CompressImpl(cv, block []byte, blockLen uint32) []byte {
	// N-161: refuse wrong operand sizes, matching the on-chain F-114 guard
	// and the TS interpreter (no silent pad / truncate).
	if len(cv) != 32 {
		panic(fmt.Sprintf("blake3Compress: chaining value must be 32 bytes, got %d", len(cv)))
	}
	if len(block) != 64 {
		panic(fmt.Sprintf("blake3Compress: block must be 64 bytes, got %d", len(block)))
	}

	var h [8]uint32
	for i := 0; i < 8; i++ {
		h[i] = binary.LittleEndian.Uint32(cv[i*4 : i*4+4])
	}
	var m [16]uint32
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint32(block[i*4 : i*4+4])
	}

	state := [16]uint32{
		h[0], h[1], h[2], h[3],
		h[4], h[5], h[6], h[7],
		blake3IVWords[0], blake3IVWords[1], blake3IVWords[2], blake3IVWords[3],
		0,        // counter low
		0,        // counter high
		blockLen, // blockLen (real message length for blake3Hash; 64 for full-block compress)
		11,       // flags = CHUNK_START | CHUNK_END | ROOT
	}

	msg := m
	for r := 0; r < 7; r++ {
		blake3Round(&state, &msg)
		if r < 6 {
			var permuted [16]uint32
			for i, p := range blake3MsgPerm {
				permuted[i] = msg[p]
			}
			msg = permuted
		}
	}

	out := make([]byte, 32)
	for i := 0; i < 8; i++ {
		w := state[i] ^ state[i+8]
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], w)
	}
	return out
}

// Blake3Compress is the BLAKE3 single full-block compression with blockLen=64,
// counter=0, flags=11. chainingValue must be 32 bytes and block must be 64
// bytes; both are interpreted as 8 / 16 little-endian u32 words (standard
// BLAKE3). Output is 32 little-endian bytes. Matches the on-chain codegen.
func Blake3Compress(chainingValue, block ByteString) ByteString {
	return ByteString(blake3CompressImpl([]byte(chainingValue), []byte(block), 64))
}

// Blake3Hash is the standard BLAKE3 hash for messages up to 64 bytes (single
// block). The IV is the chaining value, the message is zero-padded to 64 bytes,
// and the real message length is used as block_len — so the output matches the
// official BLAKE3 reference for ALL inputs 0..64 bytes. Matches the on-chain
// codegen.
func Blake3Hash(message ByteString) ByteString {
	cv := make([]byte, 32)
	for i, w := range blake3IVWords {
		binary.LittleEndian.PutUint32(cv[i*4:i*4+4], w)
	}
	padded := make([]byte, 64)
	msg := []byte(message)
	// The compiled script aborts on >64 bytes (OP_NUM2BIN with a negative
	// padding size), so the mock must fail too rather than truncate.
	if len(msg) > 64 {
		panic(fmt.Sprintf("blake3Hash: message must be <= 64 bytes, got %d", len(msg)))
	}
	copy(padded, msg)
	return ByteString(blake3CompressImpl(cv, padded, uint32(len(msg))))
}

// ---------------------------------------------------------------------------
// SHA-256 compression / finalization (FIPS 180-4 Section 6.2.2)
// ---------------------------------------------------------------------------

// sha256K contains the 64 round constants for SHA-256.
var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

// Sha256Compress performs a single SHA-256 compression function (FIPS 180-4 Section 6.2.2).
// state must be 32 bytes (8 big-endian uint32 words H[0..7]).
// block must be 64 bytes (the 512-bit message block).
// Returns the updated 32-byte state.
func Sha256Compress(state, block ByteString) ByteString {
	if len(state) != 32 {
		panic("Sha256Compress: state must be 32 bytes")
	}
	if len(block) != 64 {
		panic("Sha256Compress: block must be 64 bytes")
	}

	// Parse state into 8 uint32 words
	var h [8]uint32
	for i := 0; i < 8; i++ {
		h[i] = binary.BigEndian.Uint32([]byte(state)[i*4 : i*4+4])
	}

	// Parse block into 16 uint32 words and expand to 64
	var w [64]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32([]byte(block)[i*4 : i*4+4])
	}
	for t := 16; t < 64; t++ {
		// sigma0(x) = ROTR(7,x) ^ ROTR(18,x) ^ SHR(3,x)
		x := w[t-15]
		s0 := (x>>7 | x<<25) ^ (x>>18 | x<<14) ^ (x >> 3)
		// sigma1(x) = ROTR(17,x) ^ ROTR(19,x) ^ SHR(10,x)
		x = w[t-2]
		s1 := (x>>17 | x<<15) ^ (x>>19 | x<<13) ^ (x >> 10)
		w[t] = s1 + w[t-7] + s0 + w[t-16]
	}

	// Initialize working variables
	a, b, c, d, e, f, g, hh := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]

	// 64 compression rounds
	for t := 0; t < 64; t++ {
		// Sigma1(e) = ROTR(6,e) ^ ROTR(11,e) ^ ROTR(25,e)
		S1 := (e>>6 | e<<26) ^ (e>>11 | e<<21) ^ (e>>25 | e<<7)
		// Ch(e,f,g) = (e AND f) XOR (NOT e AND g)
		ch := (e & f) ^ (^e & g)
		temp1 := hh + S1 + ch + sha256K[t] + w[t]
		// Sigma0(a) = ROTR(2,a) ^ ROTR(13,a) ^ ROTR(22,a)
		S0 := (a>>2 | a<<30) ^ (a>>13 | a<<19) ^ (a>>22 | a<<10)
		// Maj(a,b,c) = (a AND b) XOR (a AND c) XOR (b AND c)
		maj := (a & b) ^ (a & c) ^ (b & c)
		temp2 := S0 + maj

		hh = g
		g = f
		f = e
		e = d + temp1
		d = c
		c = b
		b = a
		a = temp1 + temp2
	}

	// Add working variables to current hash value
	h[0] += a
	h[1] += b
	h[2] += c
	h[3] += d
	h[4] += e
	h[5] += f
	h[6] += g
	h[7] += hh

	// Encode result as 32 big-endian bytes
	out := make([]byte, 32)
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint32(out[i*4:i*4+4], h[i])
	}
	return ByteString(out)
}

// Sha256Finalize applies FIPS 180-4 padding to the remaining bytes and performs
// the final compression round(s).
// state must be 32 bytes (the intermediate hash state).
// remaining is the unprocessed trailing bytes.
// msgBitLen is the total message length in bits: 8*len(remaining) plus 512 for
// each block already compressed into state.
// Returns the final 32-byte SHA-256 digest.
func Sha256Finalize(state, remaining ByteString, msgBitLen int64) ByteString {
	if len(state) != 32 {
		panic("Sha256Finalize: state must be 32 bytes")
	}
	// The compiled script's two-block path pads to 120 bytes and aborts on a
	// longer tail; returning a truncated digest here would never match it (F-142).
	if len(remaining) > 119 {
		panic("Sha256Finalize: remaining must be 0-119 bytes")
	}
	// GK-BUG-013: the compiled script refuses a msgBitLen outside [0, 2^64)
	// (the 9th byte of its 9-byte OP_NUM2BIN form must be 0x00). An int64
	// cannot reach 2^64, so only a negative needs refusing; uint64() below
	// would wrap it to 2^64 - |n|.
	if msgBitLen < 0 {
		panic(fmt.Sprintf("Sha256Finalize: msgBitLen must be in [0, 2^64), got %d", msgBitLen))
	}
	// F-0389: the state sits on a 64-byte block boundary, so the total length is
	// 512*k + 8*len(remaining), k >= 0. The compiled script aborts on any other.
	if d := msgBitLen - int64(len(remaining))*8; d < 0 || d%512 != 0 {
		panic(fmt.Sprintf("Sha256Finalize: msgBitLen must be 8 * remaining length plus a multiple of 512, got %d", msgBitLen))
	}

	// Start padding: append 0x80
	padded := append([]byte(nil), []byte(remaining)...)
	padded = append(padded, 0x80)

	if len(padded)+8 <= 64 {
		// Fits in one block: zero-pad to 56 bytes, then append 8-byte BE bit length
		for len(padded) < 56 {
			padded = append(padded, 0)
		}
		var bitLen [8]byte
		binary.BigEndian.PutUint64(bitLen[:], uint64(msgBitLen))
		padded = append(padded, bitLen[:]...)
		return Sha256Compress(state, ByteString(padded))
	}

	// Needs two blocks: zero-pad to 120 bytes, then append 8-byte BE bit length
	for len(padded) < 120 {
		padded = append(padded, 0)
	}
	var bitLen [8]byte
	binary.BigEndian.PutUint64(bitLen[:], uint64(msgBitLen))
	padded = append(padded, bitLen[:]...)

	// Compress first block
	intermediate := Sha256Compress(state, ByteString(padded[:64]))
	// Compress second block
	return Sha256Compress(intermediate, ByteString(padded[64:128]))
}

// ---------------------------------------------------------------------------
// Mock preimage extraction functions
// ---------------------------------------------------------------------------

var (
	mockLocktime int64
	mockSequence int64 = 0xfffffffe
)

// ExtractLocktime returns 0 in test mode, unless a test has set another value
// with SetMockLocktime.
//
// A placeholder: no preimage is read, so a passing native test says nothing about
// the real transaction's value (docs/testing-guide.md).
func ExtractLocktime(p SigHashPreimage) int64 { return mockLocktime }

// SetMockLocktime sets what ExtractLocktime and CurrentBlockHeight return in
// test mode and returns a func that restores the previous value.
func SetMockLocktime(v int64) (restore func()) {
	prev := mockLocktime
	mockLocktime = v
	return func() { mockLocktime = prev }
}

// ExtractOutputHash returns the preimage's hashOutputs field in test mode:
// the 32 bytes ending 8 bytes before the end (end-relative, matching the
// compiled opcode sequence OP_SIZE 40 OP_SUB OP_SPLIT OP_NIP 32 OP_SPLIT
// OP_DROP). Falls back to 32 zero bytes when the preimage is unset or
// shorter than 40 bytes.
// N-246: this used to echo the leading 32 bytes (nVersion + most of
// hashPrevouts in a real preimage), ported from the TS/Java fix (N-245/N-188).
func ExtractOutputHash(p SigHashPreimage) Sha256Digest {
	if len(p) >= 40 {
		result := make([]byte, 32)
		copy(result, p[len(p)-40:len(p)-8])
		return Sha256Digest(result)
	}
	return Sha256Digest(make([]byte, 32))
}

// ExtractAmount returns 10000 in test mode.
//
// A placeholder: no preimage is read, so a passing native test says nothing about
// the real transaction's value (docs/testing-guide.md).
func ExtractAmount(p SigHashPreimage) int64 { return 10000 }

// ExtractVersion returns 1 in test mode.
func ExtractVersion(p SigHashPreimage) int64 { return 1 }

// ExtractSequence returns 0xfffffffe in test mode, unless a test has set
// another value with SetMockSequence. That is
// the SDK's own non-final default (`resolveInputSequence`), the value the
// TypeScript TestContract interpreter returns, and the value all the SDK ANF
// interpreters return. It used to be 0xffffffff, the FINALITY SENTINEL — the
// one value that makes a #131 finality guard fail off-chain and makes
// nLockTime a consensus no-op on-chain (W7).
//
// A placeholder: no preimage is read, so a passing native test says nothing about
// the real transaction's value (docs/testing-guide.md).
func ExtractSequence(p SigHashPreimage) int64 { return mockSequence }

// SetMockSequence sets what ExtractSequence returns in test mode and returns a
// func that restores the previous value. 0xffffffff is a final input, for which
// nLockTime is not enforced.
func SetMockSequence(v int64) (restore func()) {
	prev := mockSequence
	mockSequence = v
	return func() { mockSequence = prev }
}

// ExtractHashPrevouts returns Hash256(72 zero bytes) in test mode.
// This is consistent with passing allPrevouts = 72 zero bytes in tests,
// since ExtractOutpoint also returns 36 zero bytes.
func ExtractHashPrevouts(p SigHashPreimage) Sha256Digest {
	return Hash256(ByteString(make([]byte, 72)))
}

// ExtractHashSequence returns Hash256 of a single 0xfffffffe nSequence
// (the SDK non-final default) in test mode, matching ExtractSequence.
func ExtractHashSequence(p SigHashPreimage) Sha256Digest {
	return Hash256(ByteString([]byte{0xfe, 0xff, 0xff, 0xff}))
}

// ExtractOutpoint returns 36 zero bytes in test mode.
func ExtractOutpoint(p SigHashPreimage) ByteString { return ByteString(make([]byte, 36)) }

// ExtractScriptCode returns empty bytes in test mode. Honest merge is pinned
// by Spend, not native mocks.
func ExtractScriptCode(p SigHashPreimage) ByteString { return ByteString("") }

// mockPrevOutputScripts and mockSerialisedOutputs stand for the witnesses that
// the compiler injects for the two intent intrinsics below. On-chain the
// spender supplies them in the unlocking script; a test sets them here.
var (
	mockPrevOutputScripts = map[int64]ByteString{}
	mockSerialisedOutputs ByteString
)

// SetMockPrevOutputScript sets the script that ExtractPrevOutputScript(inputIndex,
// ...) checks and returns in test mode, and returns a func that restores the
// previous one. Without it the script is empty.
func SetMockPrevOutputScript(inputIndex int64, script ByteString) (restore func()) {
	prev := mockPrevOutputScripts[inputIndex]
	mockPrevOutputScripts[inputIndex] = script
	return func() { mockPrevOutputScripts[inputIndex] = prev }
}

// SetMockSerialisedOutputs sets the serialised transaction outputs that
// RequireOutputP2PKH checks in test mode, and returns a func that restores the
// previous value. Without it there are none.
func SetMockSerialisedOutputs(outputs ByteString) (restore func()) {
	prev := mockSerialisedOutputs
	mockSerialisedOutputs = outputs
	return func() { mockSerialisedOutputs = prev }
}

// ResetMocks undoes every SetMock* call. The mock values are process globals, so a
// test that sets one restores it with the returned func or with
// t.Cleanup(runar.ResetMocks); otherwise later tests see it.
func ResetMocks() {
	mockLocktime = 0
	mockSequence = 0xfffffffe
	mockPrevOutputScripts = map[int64]ByteString{}
	mockSerialisedOutputs = ""
	mockContinuationAmount = 10000
}

// ExtractPrevOutputScript is the native form of the cross-input
// previous-output script witness-bridge intrinsic. It makes the assertion the
// compiler emits, on the script set with SetMockPrevOutputScript:
// hash256(witness) == expectedScriptHash (2-arg form), or
// hash256(substr(witness, 0, prefixLen)) == expectedScriptPrefixHash
// (3-arg prefix-binding form, BSVM Phase 13 Crit-2). It does not check that the
// witness is the script of any real input; neither does the compiled script.
//
// It used to return an empty ByteString and assert nothing (F-0977).
func ExtractPrevOutputScript(inputIndex int64, expectedScriptHash ByteString, prefixLen ...int64) ByteString {
	witness := mockPrevOutputScripts[inputIndex]
	hashed := witness
	if len(prefixLen) > 0 {
		Assert(prefixLen[0] >= 0 && prefixLen[0] <= int64(len(witness)))
		hashed = witness[:prefixLen[0]]
	}
	Assert(ByteString(Hash256(hashed)) == expectedScriptHash)
	return witness
}

// RequireOutputP2PKH is the native form of the P2PKH-output-binding intrinsic:
// it asserts that the outputs set with SetMockSerialisedOutputs start with a
// P2PKH output that pays amount to pubkeyHash. The compiler accepts output
// index 0 only. The compiled script also binds the outputs to the preimage's
// hashOutputs, which needs a preimage and is not modelled here.
//
// It used to do nothing (F-0977).
func RequireOutputP2PKH(outputIndex int64, pubkeyHash ByteString, amount int64) {
	Assert(outputIndex == 0 && len(pubkeyHash) == 20)
	expected := Num2Bin(amount, 8) + "\x19\x76\xa9\x14" + pubkeyHash + "\x88\xac"
	Assert(strings.HasPrefix(string(mockSerialisedOutputs), string(expected)))
}

// CurrentBlockHeight is the native form of the locktime-as-height shorthand:
// ExtractLocktime(txPreimage), asserted to be < 500000000 (a block height, not
// a timestamp).
func CurrentBlockHeight() int64 {
	Assert(mockLocktime < 500000000)
	return mockLocktime
}

// ContinuationAmount is the test-mode stub for the read-only view of the
// satoshis the call puts in the next state UTXO (F-024 / R14). On-chain the
// compiler lowers it to the injected `_newAmount` witness, which it has
// already bound to `>= ExtractAmount(txPreimage)`. Returns 10000 — the mock
// input amount ExtractAmount returns, i.e. an honest continuation — unless a
// test has set another value with SetMockContinuationAmount.
func ContinuationAmount() int64 { return mockContinuationAmount }

var mockContinuationAmount int64 = 10000

// SetMockContinuationAmount sets what ContinuationAmount returns in test mode
// and returns a func that restores the previous value. ExtractAmount stays
// 10000, so a native test of an author rule such as
// `ContinuationAmount() == ExtractAmount(c.TxPreimage) + bet` sets 10000 + bet
// for the paying call and anything else for a non-paying one (N-027).
func SetMockContinuationAmount(v int64) (restore func()) {
	prev := mockContinuationAmount
	mockContinuationAmount = v
	return func() { mockContinuationAmount = prev }
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

// Num2Bin converts an integer to a byte string of the specified length
// using Bitcoin Script's little-endian signed magnitude encoding.
//
// `length` must be wide enough for the value INCLUDING its sign bit, or this
// panics, exactly as OP_NUM2BIN fails. math.MinInt64 therefore needs nine
// bytes, not eight: in eight the sign bit and the top magnitude bit are the
// same bit, and the result decodes as 0. This comment used to claim the
// opposite.
func Num2Bin(v int64, length int64) ByteString {
	return Num2BinBig(big.NewInt(v), length)
}

// Num2BinBig is the arbitrary-precision form of Num2Bin. Accepts any
// *big.Int; the result is the little-endian sign-magnitude encoding padded to
// `length` bytes.
//
// A value the requested size cannot hold PANICS. It used to truncate to the
// low `length` bytes, documented as "matches int64 wrap-around semantics" —
// OP_NUM2BIN has no wrap-around semantics, it FAILS when the number does not
// fit the size, so the truncated bytes were a value the emitted script never
// produces and nothing told the caller. The sign occupies a bit, so 255 needs
// two bytes and 127 needs one.
func Num2BinBig(v *big.Int, length int64) ByteString {
	if length < 0 {
		panic(fmt.Sprintf("runar: Num2Bin length %d is negative", length))
	}
	buf := make([]byte, length)
	if v == nil || v.Sign() == 0 {
		return ByteString(buf)
	}
	abs := new(big.Int).Abs(v)
	// abs.Bytes() is big-endian; fill buf little-endian.
	be := abs.Bytes()
	// Minimal sign-magnitude width: the magnitude bytes, plus one more when
	// the top magnitude byte already uses the bit the sign needs.
	need := int64(len(be))
	if be[0]&0x80 != 0 {
		need++
	}
	if need > length {
		panic(fmt.Sprintf("runar: Num2Bin cannot encode %s in %d byte(s) — it needs %d; "+
			"OP_NUM2BIN fails on a size too small for the number, it does not wrap",
			v, length, need))
	}
	for i, b := range be {
		j := len(be) - 1 - i
		if int64(j) < length {
			buf[j] = b
		}
	}
	if v.Sign() < 0 {
		buf[length-1] |= 0x80
	}
	return ByteString(buf[:length])
}

// Bin2Num converts a byte string (Bitcoin Script LE signed-magnitude) back to
// an integer. Inverse of Num2Bin.
//
// A decoded value outside int64 PANICS. It used to return the low 64 bits —
// "graceful truncation", which handed the caller a number that was simply the
// wrong one: Bin2Num of 123456789012345678901234567890 encoded in 16 bytes
// returned -4362896299872285998 while OP_BIN2NUM left the whole value on the
// stack. Use Bin2NumBig for the wide answer; the .runar.go parser maps both
// mocks to the same `bin2num` builtin, so reaching for it costs no script
// bytes.
//
// The boundary is the VALUE, not the push width: a 16-byte push of 1000 is
// 1000, and the emitted opcodes accept it.
func Bin2Num(data ByteString) int64 {
	r := Bin2NumBig(data)
	if r == nil {
		return 0
	}
	if !r.IsInt64() {
		panic(fmt.Sprintf("runar: Bin2Num decoded %s, which does not fit int64 — "+
			"OP_BIN2NUM has no such limit; use Bin2NumBig, which the .runar.go "+
			"parser lowers to the same bin2num builtin", r))
	}
	return r.Int64()
}

// Bin2NumBig is the arbitrary-precision form of Bin2Num. Decodes a
// little-endian sign-magnitude Bitcoin Script number into a *big.Int.
func Bin2NumBig(data ByteString) *big.Int {
	if len(data) == 0 {
		return new(big.Int)
	}
	last := data[len(data)-1]
	negative := (last & 0x80) != 0
	// Build magnitude from the bytes, clearing the sign bit on the MSB.
	be := make([]byte, len(data))
	for i := 0; i < len(data); i++ {
		be[i] = data[len(data)-1-i]
	}
	be[0] &= 0x7f
	mag := new(big.Int).SetBytes(be)
	if negative {
		mag.Neg(mag)
	}
	return mag
}

// Pack is the MINIMAL script-number encoding of v: little-endian, sign in the
// top bit, no padding, and empty for 0. Compiles to
// OP_BIN2NUM OP_SIZE OP_NUM2BIN, so the result is minimal even for an
// unlocking argument the spender padded. Use Num2Bin for a fixed width.
func Pack(v int64) ByteString {
	n := big.NewInt(v)
	return Num2BinBig(n, int64(anfMinimalNumLen(n)))
}

// Unpack decodes a script number of any width: the inverse of Pack and the
// same operation as Bin2Num. Like Bin2Num it PANICS on a value outside int64.
func Unpack(data ByteString) int64 {
	return Bin2Num(data)
}

// BigintBig operator helpers. Go does not allow arithmetic/comparison
// operators on *big.Int values, so contracts that type fields as
// BigintBig cannot spell `a < b`, `a == b`, or `a % b` directly. These
// helpers provide the same semantics as the Script-side operators
// (value comparison, two's-complement arithmetic) and are registered in
// the Go-contract DSL so the compiler rewrites calls like
// `runar.BigintBigLess(a, b)` into a plain Script less-than node.
//
// Keep these aligned with the Script lowering: BigintBigLess → `<`,
// BigintBigLessEq → `<=`, BigintBigGreater → `>`, BigintBigGreaterEq → `>=`,
// BigintBigEqual → `==`, BigintBigNotEqual → `!=`, BigintBigAdd → `+`,
// BigintBigSub → `-`, BigintBigMul → `*`, BigintBigMod → `%`,
// BigintBigDiv → `/`.

// BigintBigLess returns a < b.
func BigintBigLess(a, b *big.Int) bool {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return a.Cmp(b) < 0
}

// BigintBigLessEq returns a <= b.
func BigintBigLessEq(a, b *big.Int) bool {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return a.Cmp(b) <= 0
}

// BigintBigGreater returns a > b.
func BigintBigGreater(a, b *big.Int) bool {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return a.Cmp(b) > 0
}

// BigintBigGreaterEq returns a >= b.
func BigintBigGreaterEq(a, b *big.Int) bool {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return a.Cmp(b) >= 0
}

// BigintBigEqual returns a == b by value (not pointer identity).
func BigintBigEqual(a, b *big.Int) bool {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return a.Cmp(b) == 0
}

// BigintBigNotEqual returns a != b by value (not pointer identity).
func BigintBigNotEqual(a, b *big.Int) bool {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return a.Cmp(b) != 0
}

// BigintBigAdd returns a + b, always freshly allocated.
func BigintBigAdd(a, b *big.Int) *big.Int {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return new(big.Int).Add(a, b)
}

// BigintBigSub returns a - b, always freshly allocated.
func BigintBigSub(a, b *big.Int) *big.Int {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return new(big.Int).Sub(a, b)
}

// BigintBigMul returns a * b, always freshly allocated.
func BigintBigMul(a, b *big.Int) *big.Int {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil {
		b = new(big.Int)
	}
	return new(big.Int).Mul(a, b)
}

// BigintBigMod returns a mod b using truncated semantics (Go's `%` on
// signed integers), matching Script's OP_MOD. For the classical
// non-negative remainder use Safemod's big variant. Panics when b is
// zero (nil counts as zero): OP_MOD aborts the script, so there is no
// value to return (N-102; same as Safemod).
func BigintBigMod(a, b *big.Int) *big.Int {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil || b.Sign() == 0 {
		panic("BigintBigMod: modulo by zero")
	}
	q := new(big.Int).Quo(a, b) // truncated quotient
	r := new(big.Int).Mul(q, b)
	return r.Sub(a, r)
}

// BigintBigDiv returns a / b using truncated semantics (Go's integer
// division), matching Script's OP_DIV. Panics when b is zero (nil counts
// as zero): OP_DIV aborts the script, so there is no value to return
// (N-102; same as Safediv).
func BigintBigDiv(a, b *big.Int) *big.Int {
	if a == nil {
		a = new(big.Int)
	}
	if b == nil || b.Sign() == 0 {
		panic("BigintBigDiv: division by zero")
	}
	return new(big.Int).Quo(a, b)
}

// Len returns the length of a byte string as an integer.
func Len(data ByteString) int64 {
	return int64(len(data))
}

// Cat concatenates two byte strings.
func Cat(a, b ByteString) ByteString {
	return a + b
}

// Substr returns a substring of a byte string.
func Substr(data ByteString, start, length int64) ByteString {
	return data[start : start+length]
}

// Split returns the bytes of `data` from `index` onwards -- the RIGHT half of
// the cut. It is single-valued: `spec/grammar.md` gives
// `split(data: ByteString, index: bigint): ByteString`, and the compiler emits
// `OP_SPLIT OP_NIP`, dropping the left half at the split site. A Go mock that
// returned a (left, right) pair would contradict the language and reintroduce
// the stack-desync defect closed by commit 2ea3b737; see
// conformance/split_residue_execution_test.go for the spend that pins it.
//
// Out-of-range indices panic, matching Substr above: at script level OP_SPLIT
// aborts the whole evaluation, so there is no in-band error value to return.
func Split(data ByteString, index int64) ByteString {
	if index < 0 || index > int64(len(data)) {
		panic("runar.Split: index out of range")
	}
	return data[index:]
}

// Left returns the leftmost `length` bytes of `data` -- the other side of the
// same cut Split makes. Compiles to `OP_SPLIT OP_DROP`.
func Left(data ByteString, length int64) ByteString {
	if length < 0 || length > int64(len(data)) {
		panic("runar.Left: length out of range")
	}
	return data[:length]
}

// Right returns the rightmost `length` bytes of `data`. Compiles to
// `OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP` (05-stack-lower.ts#lowerRight):
// `length` is already an operand on the stack, and the two shuffles put it under
// the size so OP_SUB computes `size - length`. The split offset is therefore
// measured from the END, which is why Right(d, n) is NOT Split(d, n) -- Split
// counts from the start.
//
// All three keep only one half of the cut, by three different routes: `left` is
// a plain table entry (`left: ['OP_SPLIT', 'OP_DROP']`), `split` is the table
// entry `['OP_SPLIT']` with an OP_NIP appended in the same pass, and `right`
// needs the operand shuffle above and so has its own lowering.
func Right(data ByteString, length int64) ByteString {
	if length < 0 || length > int64(len(data)) {
		panic("runar.Right: length out of range")
	}
	return data[int64(len(data))-length:]
}

// Int2Str converts an integer to a fixed-width byte string. It is the alias
// spelling docs/formats/go.md documents for the `int2str` builtin, which every
// tier lowers to OP_NUM2BIN -- the same opcode as num2bin -- so this delegates
// to Num2Bin rather than reimplementing the encoding. One implementation is
// what stops the two from drifting apart.
func Int2Str(value int64, byteLen int64) ByteString {
	return Num2Bin(value, byteLen)
}

// Int2str is the lower-cased-`s` spelling. Both resolve to the `int2str`
// builtin in the Go surface parser -- `Int2Str` through an explicit entry in
// mapGoBuiltin, `Int2str` through the default leading-character rule -- so the
// SDK has to accept both or a contract that compiles fails to build as Go.
func Int2str(value int64, byteLen int64) ByteString {
	return Num2Bin(value, byteLen)
}

// Ripemd160 computes a RIPEMD-160 hash.
//
// `Ripemd160` is BOTH a Rúnar type name and a Rúnar builtin name in the
// `.runar.go` surface: compilers/go/frontend/parser_gocontract.go maps it in
// mapGoType AND in mapGoBuiltin. Go cannot bind one identifier to both, so the
// SDK has to pick one, and it picks the FUNCTION deliberately:
//
//   - As a function, writing `runar.Ripemd160` in type position is a loud
//     compile error.
//   - As a type, `runar.Ripemd160(x)` would silently compile as a conversion
//     returning x unchanged -- dropping the hash entirely. That is exactly the
//     defect two of the seven tiers shipped, which made the baked digest the
//     spending key; see
//     conformance/go_surface_hash_spelling_execution_test.go.
//
// Fail loud over fail open. The digest TYPE is spelled Ripemd160Hash here, and
// all seven `.runar.go` type tables now map that spelling onto the Ripemd160
// primitive, exactly as they map `Sha256Digest` onto Sha256. They did not until
// R-Ripemd160Hash: the surface accepted the bare name `Ripemd160` in type
// position -- which this package does not declare as a type at all -- and
// refused the one it does, which is what held examples/go/state-ripemd160 and
// examples/go/byte-builtins out of the Go build. conformance/subtype-parity/
// GoDigestTypeSpellings.runar.go is the gate that keeps the two spellings
// resolving to the same primitive.
//
// Ripemd160Func is the same function under its original name; this is a
// one-line delegation to it, not a second implementation, and
// conformance/go_sdk_byte_builtins_execution_test.go asserts the two agree.
func Ripemd160(data ByteString) Ripemd160Hash {
	return Ripemd160Func(data)
}

// ReverseBytes returns a reversed copy of a byte string. Panics past 520
// bytes: the compiled reverseBytes ends in OP_0 OP_EQUALVERIFY (D12 BM-F3), so
// the script ABORTS on a longer input rather than reversing it.
func ReverseBytes(data ByteString) ByteString {
	if len(data) > 520 {
		panic(fmt.Sprintf("reverseBytes: input of %d bytes exceeds the 520-byte limit; the script aborts", len(data)))
	}
	b := []byte(data)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return ByteString(b)
}

// Abs returns the absolute value of n. Panics on math.MinInt64, whose absolute
// value is 2^63 — exactly one past int64 — rather than returning a narrowed
// answer; use AbsBig, which the .runar.go parser lowers to the same abs builtin.
func Abs(n int64) int64 {
	if n == math.MinInt64 {
		// This used to return MinInt64 — a NEGATIVE absolute value — under a
		// comment claiming it "preserves Bitcoin Script semantics". It does the
		// opposite. Script numbers are arbitrary-width after Genesis, so the
		// emitted OP_ABS leaves +2^63 and the mock left -2^63: a contract
		// guarding `assert(abs(x) > 0)` was refused off-chain and SPENT on
		// chain. The agreement table missed it because its only row was
		// Abs(-7), which fits int64 — the same shape as the bin2num row that
		// tested 1000.
		panic("runar: Abs(math.MinInt64) is 2^63, which does not fit int64 — " +
			"OP_ABS has no such limit; use AbsBig, which the .runar.go parser " +
			"lowers to the same abs builtin")
	}
	if n < 0 {
		return -n
	}
	return n
}

// AbsBig returns the arbitrary-precision absolute value.
func AbsBig(n *big.Int) *big.Int {
	if n == nil {
		return new(big.Int)
	}
	return new(big.Int).Abs(n)
}

// Min returns the smaller of two values.
func Min(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// Max returns the larger of two values.
func Max(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// Within returns true if min <= value < max.
func Within(value, min, max int64) bool {
	return value >= min && value < max
}

// Safediv divides a by b, truncating toward zero like OP_DIV. It panics if b is
// zero, and for MinInt64 / -1: the script computes 2^63 there, which int64
// cannot hold (F-0199).
func Safediv(a, b int64) int64 {
	if b == 0 {
		panic("safediv: division by zero")
	}
	return checkedDiv(a, b)
}

// Safemod computes a % b, panicking if b is zero.
func Safemod(a, b int64) int64 {
	if b == 0 {
		panic("safemod: modulo by zero")
	}
	return a % b
}

// Clamp constrains value to the range [lo, hi]. The compiled script is
// `<value> <lo> OP_MAX <hi> OP_MIN`, i.e. min(max(value, lo), hi), so with
// lo > hi, hi wins (N-030).
func Clamp(value, lo, hi int64) int64 {
	return Min(Max(value, lo), hi)
}

// Sign returns -1, 0, or 1 depending on the sign of n.
func Sign(n int64) int64 {
	if n > 0 {
		return 1
	}
	if n < 0 {
		return -1
	}
	return 0
}

// Pow computes base^exp for non-negative exponents. Panics on int64 overflow
// of the _final_ result.
func Pow(base, exp int64) int64 {
	if exp < 0 {
		panic("pow: negative exponent")
	}
	// The compiled script guards `OP_DUP 0 33 OP_WITHIN OP_VERIFY` and ABORTS
	// for any exponent above 32, even where the power is trivial (F-134).
	if exp > 32 {
		panic("pow: exponent outside the supported domain (exp > 32)")
	}
	r := PowBig(big.NewInt(base), big.NewInt(exp))
	if !r.IsInt64() {
		panic("pow: int64 overflow — PowBig is a native Go *big.Int helper only; it is not a .runar.go builtin")
	}
	return r.Int64()
}

// PowBig computes base^exp for non-negative exponents in arbitrary precision.
func PowBig(base, exp *big.Int) *big.Int {
	if exp == nil || exp.Sign() < 0 {
		panic("pow: negative exponent")
	}
	if base == nil {
		return new(big.Int)
	}
	return new(big.Int).Exp(base, exp, nil)
}

// MulDiv computes (a * b) / c using big.Int internally so that the
// intermediate product a*b doesn't overflow. Panics only if the final
// quotient does not fit in int64, or if c is zero.
func MulDiv(a, b, c int64) int64 {
	if c == 0 {
		panic("mulDiv: division by zero")
	}
	r := MulDivBig(big.NewInt(a), big.NewInt(b), big.NewInt(c))
	if !r.IsInt64() {
		panic("mulDiv: int64 overflow in quotient — MulDivBig is a native Go *big.Int helper only; it is not a .runar.go builtin")
	}
	return r.Int64()
}

// MulDivBig computes (a * b) / c in arbitrary precision.
func MulDivBig(a, b, c *big.Int) *big.Int {
	if c == nil || c.Sign() == 0 {
		panic("mulDiv: division by zero")
	}
	prod := new(big.Int).Mul(a, b)
	return new(big.Int).Quo(prod, c)
}

// PercentOf computes (amount * bps) / 10000 (basis points). Uses big.Int
// internally; panics only if the result overflows int64.
func PercentOf(amount, bps int64) int64 {
	r := PercentOfBig(big.NewInt(amount), big.NewInt(bps))
	if !r.IsInt64() {
		panic("percentOf: int64 overflow — PercentOfBig is a native Go *big.Int helper only; it is not a .runar.go builtin")
	}
	return r.Int64()
}

// PercentOfBig computes (amount * bps) / 10000 in arbitrary precision.
func PercentOfBig(amount, bps *big.Int) *big.Int {
	prod := new(big.Int).Mul(amount, bps)
	return new(big.Int).Quo(prod, big.NewInt(10000))
}

// Sqrt computes the integer square root. Uses big.Int internally.
func Sqrt(n int64) int64 {
	if n < 0 {
		panic("sqrt: negative input")
	}
	r := SqrtBig(big.NewInt(n))
	return r.Int64()
}

// SqrtBig computes the integer square root in arbitrary precision.
func SqrtBig(n *big.Int) *big.Int {
	if n == nil || n.Sign() < 0 {
		panic("sqrt: negative input")
	}
	return new(big.Int).Sqrt(n)
}

// Gcd computes the greatest common divisor via Euclidean algorithm.
// Uses big.Int internally so MinInt64 is handled correctly; panics only
// if the result itself does not fit in int64 (which requires a mathematical
// oddity: GCD always fits in the smaller operand's magnitude, so this
// branch only triggers on MinInt64 inputs).
func Gcd(a, b int64) int64 {
	r := GcdBig(big.NewInt(a), big.NewInt(b))
	if !r.IsInt64() {
		// This used to return MaxInt64 as an "overflow sentinel", which is a
		// wrong ANSWER rather than an error: Gcd(MinInt64, 0) is 2^63 and the
		// emitted script computes exactly that. A sentinel the caller does not
		// check is indistinguishable from a result.
		panic(fmt.Sprintf("runar: Gcd(%d, %d) = %s, which does not fit int64 — "+
			"the emitted script has no such limit; use GcdBig, which the "+
			".runar.go parser lowers to the same gcd builtin", a, b, r))
	}
	return r.Int64()
}

// GcdBig computes the greatest common divisor in arbitrary precision, as the
// compiled script does: exactly 256 unrolled Euclid steps on |a|, |b|. When
// those do not reach a zero remainder (possible only when both operands are
// beyond ~2^177) the script aborts, and this panics (N-030, F-0049). Any int64
// pair needs far fewer steps.
func GcdBig(a, b *big.Int) *big.Int {
	x, y := new(big.Int), new(big.Int)
	if a != nil {
		x.Abs(a)
	}
	if b != nil {
		y.Abs(b)
	}
	for i := 0; i < 256 && y.Sign() != 0; i++ {
		x, y = y, new(big.Int).Rem(x, y)
	}
	if y.Sign() != 0 {
		panic("gcd: operands need more than 256 Euclid rounds")
	}
	return x
}

// Divmod returns the quotient of a / b.
func Divmod(a, b int64) int64 {
	if b == 0 {
		panic("divmod: division by zero")
	}
	return checkedDiv(a, b)
}

// Log2 returns the exact floor(log2(n)). It panics for n <= 0, where the
// compiled script aborts (N-103).
func Log2(n int64) int64 {
	return Log2Big(big.NewInt(n))
}

// Log2Big returns the exact floor(log2(n)) for any *big.Int > 0. It panics
// for n <= 0, where the compiled script aborts (N-103).
func Log2Big(n *big.Int) int64 {
	if n == nil || n.Sign() <= 0 {
		panic("log2: non-positive input")
	}
	return int64(n.BitLen() - 1)
}

// ToBool returns true if n is non-zero.
func ToBool(n int64) bool {
	return n != 0
}

// ---------------------------------------------------------------------------
// Baby Bear field arithmetic (p = 2^31 - 2^27 + 1 = 2013265921)
// ---------------------------------------------------------------------------

const bbP int64 = 2013265921

// requireFieldElements panics unless every x is in [0, p). The compiled script
// gates each operand of the public field builtins to that range with OP_WITHIN
// OP_VERIFY (R-119); reducing a non-canonical operand here would pass a native
// test for a witness the script refuses (F-0389).
func requireFieldElements(name string, p int64, xs ...int64) {
	for i, x := range xs {
		if x < 0 || x >= p {
			panic(fmt.Sprintf("%s: argument %d is %d, which is not a field element: "+
				"the compiled script requires 0 <= x < %d", name, i, x, p))
		}
	}
}

// BbFieldAdd returns (a + b) mod p.
func BbFieldAdd(a, b int64) int64 {
	requireFieldElements("bbFieldAdd", bbP, a, b)
	return (a + b) % bbP
}

// BbFieldSub returns (a - b + p) mod p.
func BbFieldSub(a, b int64) int64 {
	requireFieldElements("bbFieldSub", bbP, a, b)
	return ((a-b)%bbP + bbP) % bbP
}

// BbFieldMul returns (a * b) mod p.
func BbFieldMul(a, b int64) int64 {
	requireFieldElements("bbFieldMul", bbP, a, b)
	return (a * b) % bbP
}

// BbFieldInv returns the multiplicative inverse of a mod p via Fermat's little theorem.
func BbFieldInv(a int64) int64 {
	requireFieldElements("bbFieldInv", bbP, a)
	result := int64(1)
	base := ((a % bbP) + bbP) % bbP
	exp := bbP - 2
	for exp > 0 {
		if exp&1 == 1 {
			result = (result * base) % bbP
		}
		base = (base * base) % bbP
		exp >>= 1
	}
	return result
}

// ---------------------------------------------------------------------------
// Baby Bear quartic extension field (Fp4 over Fp, W = 11)
// ---------------------------------------------------------------------------
//
// Fp4 = Fp[X] / (X^4 - 11). An element (a0, a1, a2, a3) represents
// a0 + a1*X + a2*X^2 + a3*X^3. Multiplication uses X^4 = W = 11.
//
// Product formula for (a0,a1,a2,a3) * (b0,b1,b2,b3):
//   r0 = a0*b0 + W*(a1*b3 + a2*b2 + a3*b1)
//   r1 = a0*b1 + a1*b0 + W*(a2*b3 + a3*b2)
//   r2 = a0*b2 + a1*b1 + a2*b0 + W*(a3*b3)
//   r3 = a0*b3 + a1*b2 + a2*b1 + a3*b0

const bbW int64 = 11

// BbExt4Mul0 returns component 0 of the quartic extension field product.
func BbExt4Mul0(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64 {
	requireFieldElements("bbExt4Mul0", bbP, a0, a1, a2, a3, b0, b1, b2, b3)
	r := BbFieldMul(a0, b0)
	t := BbFieldAdd(BbFieldMul(a1, b3), BbFieldAdd(BbFieldMul(a2, b2), BbFieldMul(a3, b1)))
	r = BbFieldAdd(r, BbFieldMul(bbW, t))
	return r
}

// BbExt4Mul1 returns component 1 of the quartic extension field product.
func BbExt4Mul1(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64 {
	requireFieldElements("bbExt4Mul1", bbP, a0, a1, a2, a3, b0, b1, b2, b3)
	r := BbFieldAdd(BbFieldMul(a0, b1), BbFieldMul(a1, b0))
	t := BbFieldAdd(BbFieldMul(a2, b3), BbFieldMul(a3, b2))
	r = BbFieldAdd(r, BbFieldMul(bbW, t))
	return r
}

// BbExt4Mul2 returns component 2 of the quartic extension field product.
func BbExt4Mul2(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64 {
	requireFieldElements("bbExt4Mul2", bbP, a0, a1, a2, a3, b0, b1, b2, b3)
	r := BbFieldAdd(BbFieldMul(a0, b2), BbFieldAdd(BbFieldMul(a1, b1), BbFieldMul(a2, b0)))
	r = BbFieldAdd(r, BbFieldMul(bbW, BbFieldMul(a3, b3)))
	return r
}

// BbExt4Mul3 returns component 3 of the quartic extension field product.
func BbExt4Mul3(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64 {
	requireFieldElements("bbExt4Mul3", bbP, a0, a1, a2, a3, b0, b1, b2, b3)
	return BbFieldAdd(BbFieldMul(a0, b3),
		BbFieldAdd(BbFieldMul(a1, b2),
			BbFieldAdd(BbFieldMul(a2, b1), BbFieldMul(a3, b0))))
}

// BbExt4Inv0 returns component 0 of the quartic extension field inverse.
func BbExt4Inv0(a0, a1, a2, a3 int64) int64 {
	requireFieldElements("bbExt4Inv0", bbP, a0, a1, a2, a3)
	return bbExt4Inv(a0, a1, a2, a3)[0]
}

// BbExt4Inv1 returns component 1 of the quartic extension field inverse.
func BbExt4Inv1(a0, a1, a2, a3 int64) int64 {
	requireFieldElements("bbExt4Inv1", bbP, a0, a1, a2, a3)
	return bbExt4Inv(a0, a1, a2, a3)[1]
}

// BbExt4Inv2 returns component 2 of the quartic extension field inverse.
func BbExt4Inv2(a0, a1, a2, a3 int64) int64 {
	requireFieldElements("bbExt4Inv2", bbP, a0, a1, a2, a3)
	return bbExt4Inv(a0, a1, a2, a3)[2]
}

// BbExt4Inv3 returns component 3 of the quartic extension field inverse.
func BbExt4Inv3(a0, a1, a2, a3 int64) int64 {
	requireFieldElements("bbExt4Inv3", bbP, a0, a1, a2, a3)
	return bbExt4Inv(a0, a1, a2, a3)[3]
}

// bbExt4Inv computes the quartic extension field inverse over BabyBear.
// Same algorithm as kbExt4Inv but uses the BabyBear field arithmetic and
// the BabyBear quartic non-residue bbW.
func bbExt4Inv(a0, a1, a2, a3 int64) [4]int64 {
	// conj(a) for x^4 - W: (a0, -a1, a2, -a3).
	c0, c1, c2, c3 := a0, BbFieldSub(0, a1), a2, BbFieldSub(0, a3)

	// a * conj(a) — lands in the Fp2 subfield (components 1,3 = 0).
	p0 := BbExt4Mul0(a0, a1, a2, a3, c0, c1, c2, c3)
	p2 := BbExt4Mul2(a0, a1, a2, a3, c0, c1, c2, c3)

	// Invert the Fp2 element (p0, p2) in Fp[y]/(y^2 - W):
	//   inv(p0 + p2*y) = (p0 - p2*y) / (p0^2 - W*p2^2)
	normSq := BbFieldSub(BbFieldMul(p0, p0), BbFieldMul(bbW, BbFieldMul(p2, p2)))
	normInv := BbFieldInv(normSq)

	inv0 := BbFieldMul(p0, normInv)
	inv2 := BbFieldSub(0, BbFieldMul(p2, normInv))

	// result = conj(a) * (inv0, 0, inv2, 0)
	r0 := BbFieldAdd(BbFieldMul(c0, inv0), BbFieldMul(bbW, BbFieldMul(c2, inv2)))
	r1 := BbFieldAdd(BbFieldMul(c1, inv0), BbFieldMul(bbW, BbFieldMul(c3, inv2)))
	r2 := BbFieldAdd(BbFieldMul(c0, inv2), BbFieldMul(c2, inv0))
	r3 := BbFieldAdd(BbFieldMul(c1, inv2), BbFieldMul(c3, inv0))

	return [4]int64{r0, r1, r2, r3}
}

// ---------------------------------------------------------------------------
// KoalaBear field arithmetic (p = 2^31 - 2^24 + 1 = 2,130,706,433)
// ---------------------------------------------------------------------------

const kbP int64 = 2130706433

// KbFieldAdd returns (a + b) mod p.
func KbFieldAdd(a, b int64) int64 {
	requireFieldElements("kbFieldAdd", kbP, a, b)
	return (a + b) % kbP
}

// KbFieldSub returns (a - b + p) mod p.
func KbFieldSub(a, b int64) int64 {
	requireFieldElements("kbFieldSub", kbP, a, b)
	return ((a-b)%kbP + kbP) % kbP
}

// KbFieldMul returns (a * b) mod p.
func KbFieldMul(a, b int64) int64 {
	requireFieldElements("kbFieldMul", kbP, a, b)
	return (a * b) % kbP
}

// KbFieldInv returns the multiplicative inverse of a mod p via Fermat's little theorem.
func KbFieldInv(a int64) int64 {
	requireFieldElements("kbFieldInv", kbP, a)
	result := int64(1)
	base := ((a % kbP) + kbP) % kbP
	exp := kbP - 2
	for exp > 0 {
		if exp&1 == 1 {
			result = (result * base) % kbP
		}
		base = (base * base) % kbP
		exp >>= 1
	}
	return result
}

// ---------------------------------------------------------------------------
// KoalaBear quartic extension field (x^4 - 3, W = 3)
// ---------------------------------------------------------------------------

const kbW int64 = 3

// KbExt4Mul0 returns component 0 of the quartic extension field product over KoalaBear.
func KbExt4Mul0(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64 {
	requireFieldElements("kbExt4Mul0", kbP, a0, a1, a2, a3, b0, b1, b2, b3)
	r := KbFieldMul(a0, b0)
	t := KbFieldAdd(KbFieldMul(a1, b3), KbFieldAdd(KbFieldMul(a2, b2), KbFieldMul(a3, b1)))
	r = KbFieldAdd(r, KbFieldMul(kbW, t))
	return r
}

// KbExt4Mul1 returns component 1 of the quartic extension field product over KoalaBear.
func KbExt4Mul1(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64 {
	requireFieldElements("kbExt4Mul1", kbP, a0, a1, a2, a3, b0, b1, b2, b3)
	r := KbFieldAdd(KbFieldMul(a0, b1), KbFieldMul(a1, b0))
	t := KbFieldAdd(KbFieldMul(a2, b3), KbFieldMul(a3, b2))
	r = KbFieldAdd(r, KbFieldMul(kbW, t))
	return r
}

// KbExt4Mul2 returns component 2 of the quartic extension field product over KoalaBear.
func KbExt4Mul2(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64 {
	requireFieldElements("kbExt4Mul2", kbP, a0, a1, a2, a3, b0, b1, b2, b3)
	r := KbFieldAdd(KbFieldMul(a0, b2), KbFieldAdd(KbFieldMul(a1, b1), KbFieldMul(a2, b0)))
	r = KbFieldAdd(r, KbFieldMul(kbW, KbFieldMul(a3, b3)))
	return r
}

// KbExt4Mul3 returns component 3 of the quartic extension field product over KoalaBear.
func KbExt4Mul3(a0, a1, a2, a3, b0, b1, b2, b3 int64) int64 {
	requireFieldElements("kbExt4Mul3", kbP, a0, a1, a2, a3, b0, b1, b2, b3)
	return KbFieldAdd(KbFieldMul(a0, b3),
		KbFieldAdd(KbFieldMul(a1, b2),
			KbFieldAdd(KbFieldMul(a2, b1), KbFieldMul(a3, b0))))
}

// KbExt4Inv0 returns component 0 of the quartic extension field inverse over KoalaBear.
func KbExt4Inv0(a0, a1, a2, a3 int64) int64 {
	requireFieldElements("kbExt4Inv0", kbP, a0, a1, a2, a3)
	r := kbExt4Inv(a0, a1, a2, a3)
	return r[0]
}

// KbExt4Inv1 returns component 1 of the quartic extension field inverse over KoalaBear.
func KbExt4Inv1(a0, a1, a2, a3 int64) int64 {
	requireFieldElements("kbExt4Inv1", kbP, a0, a1, a2, a3)
	r := kbExt4Inv(a0, a1, a2, a3)
	return r[1]
}

// KbExt4Inv2 returns component 2 of the quartic extension field inverse over KoalaBear.
func KbExt4Inv2(a0, a1, a2, a3 int64) int64 {
	requireFieldElements("kbExt4Inv2", kbP, a0, a1, a2, a3)
	r := kbExt4Inv(a0, a1, a2, a3)
	return r[2]
}

// KbExt4Inv3 returns component 3 of the quartic extension field inverse over KoalaBear.
func KbExt4Inv3(a0, a1, a2, a3 int64) int64 {
	requireFieldElements("kbExt4Inv3", kbP, a0, a1, a2, a3)
	r := kbExt4Inv(a0, a1, a2, a3)
	return r[3]
}

// kbExt4Inv computes the inverse of a quartic extension field element.
// Uses the formula: inv(a) = conj(a) / norm(a), where norm(a) is in Fp2,
// then inv(norm) is computed and multiplied back.
func kbExt4Inv(a0, a1, a2, a3 int64) [4]int64 {
	// norm = a * conj(a) where conj swaps sign of odd components
	// For x^4 - W: conj(a0,a1,a2,a3) = (a0,-a1,a2,-a3)
	// norm_0 = a0^2 + W*a2^2 - W*(2*a1*a3)  -- but this is actually the Fp2 norm
	// Simpler: compute via brute-force: find b such that a*b = 1
	// Using the standard quartic inverse formula:
	// Let t0 = a0^2, t1 = a1^2, t2 = a2^2, t3 = a3^2
	// s0 = t0 - W*(a1*a3*2 - t2*W) -- this gets complex

	// Simpler approach: compute a * conj(a) to get Fp2 element, then invert
	// conj(a) for x^4-W: (a0, -a1, a2, -a3)
	c0, c1, c2, c3 := a0, KbFieldSub(0, a1), a2, KbFieldSub(0, a3)

	// product = a * conj(a) — should land in Fp2 (components 1,3 = 0)
	p0 := KbExt4Mul0(a0, a1, a2, a3, c0, c1, c2, c3)
	p2 := KbExt4Mul2(a0, a1, a2, a3, c0, c1, c2, c3)
	// p1 and p3 should be 0, forming Fp2 element (p0, p2)

	// Now invert the Fp2 element (p0, p2) where the Fp2 is x^2 - W
	// inv(p0 + p2*x^2) = (p0 - p2*x^2) / (p0^2 - W*p2^2)
	normSq := KbFieldSub(KbFieldMul(p0, p0), KbFieldMul(kbW, KbFieldMul(p2, p2)))
	normInv := KbFieldInv(normSq)

	inv0 := KbFieldMul(p0, normInv)
	inv2 := KbFieldSub(0, KbFieldMul(p2, normInv))

	// result = conj(a) * inv(norm) = (c0,c1,c2,c3) * (inv0, 0, inv2, 0)
	r0 := KbFieldAdd(KbFieldMul(c0, inv0), KbFieldMul(kbW, KbFieldMul(c2, inv2)))
	r1 := KbFieldAdd(KbFieldMul(c1, inv0), KbFieldMul(kbW, KbFieldMul(c3, inv2)))
	r2 := KbFieldAdd(KbFieldMul(c0, inv2), KbFieldMul(c2, inv0))
	r3 := KbFieldAdd(KbFieldMul(c1, inv2), KbFieldMul(c3, inv0))

	return [4]int64{r0, r1, r2, r3}
}

// ---------------------------------------------------------------------------
// Poseidon2 KoalaBear compression (mock for testing)
// ---------------------------------------------------------------------------

// poseidon2KBWidth is the state width.
const poseidon2KBWidth = 16

// poseidon2KBSbox computes x^3 mod p.
func poseidon2KBSbox(x int64) int64 {
	x2 := KbFieldMul(x, x)
	return KbFieldMul(x, x2)
}

// poseidon2KBExternalMDS4 applies circ(2,3,1,1) to a 4-element block.
func poseidon2KBExternalMDS4(a, b, c, d int64) (int64, int64, int64, int64) {
	sum := KbFieldAdd(KbFieldAdd(a, b), KbFieldAdd(c, d))
	out0 := KbFieldAdd(sum, KbFieldAdd(a, KbFieldMul(b, 2)))
	out1 := KbFieldAdd(sum, KbFieldAdd(b, KbFieldMul(c, 2)))
	out2 := KbFieldAdd(sum, KbFieldAdd(c, KbFieldMul(d, 2)))
	out3 := KbFieldAdd(sum, KbFieldAdd(d, KbFieldMul(a, 2)))
	return out0, out1, out2, out3
}

// poseidon2KBRoundConstants holds the round constants for all 28 rounds.
// Each round has 16 constants. For external rounds, all 16 are used.
// For internal rounds (4-23), only element [0] is used (rest are zero).
//
// From Plonky3 p3-koala-bear 0.5.2:
//
//	KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, _INTERNAL, _EXTERNAL_FINAL
var poseidon2KBRoundConstants = [28][poseidon2KBWidth]int64{
	// External initial rounds (0-3)
	{2128964168, 288780357, 316938561, 2126233899, 426817493, 1714118888, 1045008582, 1738510837, 889721787, 8866516, 681576474, 419059826, 1596305521, 1583176088, 1584387047, 1529751136},
	{1863858111, 1072044075, 517831365, 1464274176, 1138001621, 428001039, 245709561, 1641420379, 1365482496, 770454828, 693167409, 757905735, 136670447, 436275702, 525466355, 1559174242},
	{1030087950, 869864998, 322787870, 267688717, 948964561, 740478015, 679816114, 113662466, 2066544572, 1744924186, 367094720, 1380455578, 1842483872, 416711434, 1342291586, 1692058446},
	{1493348999, 1113949088, 210900530, 1071655077, 610242121, 1136339326, 2020858841, 1019840479, 678147278, 1678413261, 1361743414, 61132629, 1209546658, 64412292, 1936878279, 1980661727},

	// Internal rounds (4-23) — only element [0] is used
	{1423960925, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{2101391318, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1915532054, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{275400051, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1168624859, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1141248885, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{356546469, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1165250474, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1320543726, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{932505663, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1204226364, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1452576828, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1774936729, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{926808140, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1184948056, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1186493834, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{843181003, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{185193011, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{452207447, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{510054082, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},

	// External final rounds (24-27)
	{1139268644, 630873441, 669538875, 462500858, 876500520, 1214043330, 383937013, 375087302, 636912601, 307200505, 390279673, 1999916485, 1518476730, 1606686591, 1410677749, 1581191572},
	{1004269969, 143426723, 1747283099, 1016118214, 1749423722, 66331533, 1177761275, 1581069649, 1851371119, 852520128, 1499632627, 1820847538, 150757557, 884787840, 619710451, 1651711087},
	{505263814, 212076987, 1482432120, 1458130652, 382871348, 417404007, 2066495280, 1996518884, 902934924, 582892981, 1337064375, 1199354861, 2102596038, 1533193853, 1436311464, 2012303432},
	{839997195, 1225781098, 2011967775, 575084315, 1309329169, 786393545, 995788880, 1702925345, 1444525226, 908073383, 1811535085, 1531002367, 1635653662, 1585100155, 867006515, 879151050},
}

// poseidon2KBPermute applies the Poseidon2 permutation to a 16-element state.
// Uses real round constants from Plonky3 p3-koala-bear (SP1 v6.0.2).
func poseidon2KBPermute(state *[poseidon2KBWidth]int64) {
	externalMDS := func() {
		// Step 1: Apply circ(2,3,1,1) to each group of 4
		for g := 0; g < 4; g++ {
			state[g*4], state[g*4+1], state[g*4+2], state[g*4+3] =
				poseidon2KBExternalMDS4(state[g*4], state[g*4+1], state[g*4+2], state[g*4+3])
		}
		// Step 2: Cross-group mixing — add sum of position-equivalent elements
		var sums [4]int64
		for k := 0; k < 4; k++ {
			for j := 0; j < poseidon2KBWidth; j += 4 {
				sums[k] = KbFieldAdd(sums[k], state[j+k])
			}
		}
		for i := 0; i < poseidon2KBWidth; i++ {
			state[i] = KbFieldAdd(state[i], sums[i%4])
		}
	}

	// kbHalve computes x/2 in the field.
	kbHalve := func(x int64) int64 {
		if x%2 == 0 {
			return x / 2
		}
		return (x + kbP) / 2
	}
	// kbDiv2Exp computes x / 2^n in the field.
	kbDiv2Exp := func(x int64, n uint) int64 {
		for i := uint(0); i < n; i++ {
			x = kbHalve(x)
		}
		return x
	}

	internalDiffusion := func() {
		// Exact port of Plonky3 internal_layer_mat_mul for KoalaBear width-16.
		// V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/8, 1/2^24, -1/2^8, -1/8, -1/16, -1/2^24]
		partSum := int64(0)
		for i := 1; i < poseidon2KBWidth; i++ {
			partSum = KbFieldAdd(partSum, state[i])
		}
		fullSum := KbFieldAdd(partSum, state[0])
		state[0] = KbFieldSub(partSum, state[0])

		state[1] = KbFieldAdd(state[1], fullSum)
		state[2] = KbFieldAdd(KbFieldMul(state[2], 2), fullSum)
		state[3] = KbFieldAdd(kbHalve(state[3]), fullSum)
		state[4] = KbFieldAdd(fullSum, KbFieldAdd(KbFieldMul(state[4], 2), state[4]))
		state[5] = KbFieldAdd(fullSum, KbFieldMul(KbFieldMul(state[5], 2), 2))
		state[6] = KbFieldSub(fullSum, kbHalve(state[6]))
		state[7] = KbFieldSub(fullSum, KbFieldAdd(KbFieldMul(state[7], 2), state[7]))
		state[8] = KbFieldSub(fullSum, KbFieldMul(KbFieldMul(state[8], 2), 2))
		state[9] = KbFieldAdd(kbDiv2Exp(state[9], 8), fullSum)
		state[10] = KbFieldAdd(kbDiv2Exp(state[10], 3), fullSum)
		state[11] = KbFieldAdd(kbDiv2Exp(state[11], 24), fullSum)
		state[12] = KbFieldSub(fullSum, kbDiv2Exp(state[12], 8))
		state[13] = KbFieldSub(fullSum, kbDiv2Exp(state[13], 3))
		state[14] = KbFieldSub(fullSum, kbDiv2Exp(state[14], 4))
		state[15] = KbFieldSub(fullSum, kbDiv2Exp(state[15], 24))
	}

	// Initial MDS before external rounds (Plonky3's external_initial_permute_state)
	externalMDS()

	// Phase 1: 4 external rounds (rounds 0-3)
	for r := 0; r < 4; r++ {
		for i := 0; i < poseidon2KBWidth; i++ {
			state[i] = KbFieldAdd(state[i], poseidon2KBRoundConstants[r][i])
		}
		for i := 0; i < poseidon2KBWidth; i++ {
			state[i] = poseidon2KBSbox(state[i])
		}
		externalMDS()
	}

	// Phase 2: 20 internal rounds (rounds 4-23)
	for r := 0; r < 20; r++ {
		state[0] = KbFieldAdd(state[0], poseidon2KBRoundConstants[4+r][0])
		state[0] = poseidon2KBSbox(state[0])
		internalDiffusion()
	}

	// Phase 3: 4 external rounds (rounds 24-27)
	for r := 0; r < 4; r++ {
		for i := 0; i < poseidon2KBWidth; i++ {
			state[i] = KbFieldAdd(state[i], poseidon2KBRoundConstants[24+r][i])
		}
		for i := 0; i < poseidon2KBWidth; i++ {
			state[i] = poseidon2KBSbox(state[i])
		}
		externalMDS()
	}
}

// poseidon2KBCompress compresses two 8-element digests into one 8-element digest.
func poseidon2KBCompress(left, right [8]int64) [8]int64 {
	var state [poseidon2KBWidth]int64
	copy(state[0:8], left[:])
	copy(state[8:16], right[:])
	poseidon2KBPermute(&state)
	var digest [8]int64
	copy(digest[:], state[0:8])
	return digest
}

// poseidon2RootPackBase is the radix the emitter packs the root in. It MUST
// stay equal to codegen.poseidon2RootPackBase (compilers/go/codegen/
// poseidon2_merkle.go) — that constant is unexported, so the two are kept in
// step by execution instead: TestMerkleRootPoseidon2KBv_AgreesWithEmittedScript
// runs the compiled script against this function's output.
var poseidon2RootPackBase = new(big.Int).Lsh(big.NewInt(1), 32)

// PackPoseidon2KBRoot folds an 8-element KoalaBear Poseidon2 digest into the
// single arbitrary-precision integer that `merkleRootPoseidon2KB` returns:
//
//	packed = Σ root_i · (2^32)^i        (root_7 most significant)
//
// This mirrors codegen.EmitPoseidon2RootPack. Every limb is < p < 2^32, so the
// packing is injective — equality on the packed value is equality on all eight
// limbs.
func PackPoseidon2KBRoot(root [8]int64) *big.Int {
	acc := new(big.Int)
	for i := 7; i >= 0; i-- {
		acc.Mul(acc, poseidon2RootPackBase)
		acc.Add(acc, big.NewInt(root[i]))
	}
	return acc
}

// MerkleRootPoseidon2KBv is a variadic wrapper for contract compatibility.
// Takes individual int64 arguments: leaf[0..7], proof[0..depth*8-1], index, depth.
//
// It returns the SAME value the compiled script leaves on the stack: the
// base-2^32 packing of all eight root limbs (see PackPoseidon2KBRoot and
// codegen.EmitPoseidon2RootPack).
//
// Why *big.Int and not runar.Bigint (N-090). The packed root occupies up to
// 256 bits. `runar.Bigint` is int64 — it cannot hold the answer for any root
// with a nonzero top limb, which is essentially all of them, so a Bigint
// return is a guarantee of disagreement with the script rather than an
// approximation of it. This function used to return result[0], one ~31-bit
// limb of eight, and nothing caught it: BasefoldVerifier.runar.go, its only
// caller, had a compile test and no execution test, and a compile test cannot
// observe a value mismatch. The Rúnar-side type is arbitrary-precision
// `bigint`, so the compiled script and the deployment SDK were always fine;
// only this mock was narrow.
//
// Contracts written in the `.runar.go` DSL must therefore type the field they
// compare against as `runar.BigintBig` and compare with
// `runar.BigintBigEqual` — the same shape the BN254 `*Big` wrappers already
// use for 254-bit field elements, and it compiles to the identical `===`.
func MerkleRootPoseidon2KBv(args ...int64) *big.Int {
	if len(args) < 10 {
		panic("MerkleRootPoseidon2KBv: need at least 10 args (8 leaf + index + depth)")
	}
	depth := args[len(args)-1]
	index := args[len(args)-2]
	var leaf [8]int64
	copy(leaf[:], args[0:8])
	proof := args[8 : len(args)-2]
	return PackPoseidon2KBRoot(MerkleRootPoseidon2KB(leaf, proof, index, depth))
}

// MerkleRootPoseidon2KB computes a Poseidon2 KoalaBear Merkle root.
// leaf is 8 field elements, proof is depth*8 field elements (consecutive siblings),
// index determines left/right at each level, depth is the tree depth.
// Returns the 8-element root digest.
//
// Panics where the compiler or the compiled script refuses: a depth outside
// 1..32, a proof that is not depth*8 limbs, a non-canonical limb, or an index
// outside [0, 2^depth).
func MerkleRootPoseidon2KB(leaf [8]int64, proof []int64, index, depth int64) [8]int64 {
	requireMerkleDomain("merkleRootPoseidon2KB", index, depth, 32)
	if int64(len(proof)) != 8*depth {
		panic(fmt.Sprintf("merkleRootPoseidon2KB: proof is %d elements, expected exactly %d (8 * depth)", len(proof), 8*depth))
	}
	requireFieldElements("merkleRootPoseidon2KB", kbP, leaf[:]...)
	requireFieldElements("merkleRootPoseidon2KB", kbP, proof...)
	current := leaf
	for i := int64(0); i < depth; i++ {
		var sibling [8]int64
		copy(sibling[:], proof[i*8:(i+1)*8])
		bit := (index >> uint(i)) & 1
		if bit == 1 {
			current = poseidon2KBCompress(sibling, current)
		} else {
			current = poseidon2KBCompress(current, sibling)
		}
	}
	return current
}

// ---------------------------------------------------------------------------
// Merkle proof verification
// ---------------------------------------------------------------------------

// requireMerkleDomain panics unless depth is one the compiler accepts and index
// is in [0, 2^depth). The script reads only the low depth bits of the index, so
// it refuses any other bit instead of aliasing another leaf (R-120).
func requireMerkleDomain(name string, index, depth, maxDepth int64) {
	if depth < 1 || depth > maxDepth {
		panic(fmt.Sprintf("%s: depth must be between 1 and %d, got %d", name, maxDepth, depth))
	}
	// A non-negative int64 is always below 2^63, so depth 63 and 64 need no
	// upper check; the shift yields 0 there.
	if index < 0 || index>>uint(depth) != 0 {
		panic(fmt.Sprintf("%s: index %d is outside [0, 2^%d)", name, index, depth))
	}
}

// MerkleRootSha256 computes a Merkle root using SHA-256 as the hash function.
// leaf is a 32-byte hash, proof is depth*32 concatenated sibling hashes,
// index determines left/right at each level, depth is the tree depth.
// Panics where the compiler or the compiled script refuses: a depth outside
// 1..64, an index outside [0, 2^depth), or a proof that is not depth*32 bytes.
// The script does not check the leaf length, so neither does this.
func MerkleRootSha256(leaf ByteString, proof ByteString, index, depth int64) ByteString {
	return merkleRootImpl("merkleRootSha256", leaf, proof, index, depth, Sha256)
}

// MerkleRootHash256 computes a Merkle root using Hash256 (double SHA-256).
// Same parameters as MerkleRootSha256 but uses Hash256 instead.
func MerkleRootHash256(leaf ByteString, proof ByteString, index, depth int64) ByteString {
	return merkleRootImpl("merkleRootHash256", leaf, proof, index, depth, Hash256)
}

func merkleRootImpl(name string, leaf ByteString, proof ByteString, index, depth int64, hashFn func(ByteString) ByteString) ByteString {
	requireMerkleDomain(name, index, depth, 64)
	if int64(len(proof)) != 32*depth {
		panic(fmt.Sprintf("%s: proof is %d bytes, expected exactly %d (32 * depth)", name, len(proof), 32*depth))
	}
	current := leaf
	for i := int64(0); i < depth; i++ {
		sibling := proof[i*32 : (i+1)*32]
		bit := (index >> uint(i)) & 1
		var preimage ByteString
		if bit == 1 {
			preimage = sibling + current
		} else {
			preimage = current + sibling
		}
		current = hashFn(preimage)
	}
	return current
}

// ---------------------------------------------------------------------------
// Groth16 verification
// ---------------------------------------------------------------------------

// Groth16Verify verifies a Groth16/BN254 proof against the given public
// values and verifying key hash. The proofBlob is a 256-byte serialized
// Groth16 proof wrapping the SP1 STARK.
//
// Mock: always returns true. The compiled Bitcoin Script performs the
// real BN254 pairing check via the Groth16 verifier codegen.
func Groth16Verify(proofBlob ByteString, publicValues ByteString, vkHash ByteString) bool {
	_ = proofBlob
	_ = publicValues
	_ = vkHash
	return true
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// MockPreimage returns a dummy sighash preimage for testing.
func MockPreimage() SigHashPreimage {
	return SigHashPreimage(make([]byte, 181))
}
