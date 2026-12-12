/-!
# Crypto.HashBackend — concrete hash specs

Concrete `def`s for hash algorithms that previously appeared as bare
`axiom`s in `RunarVerification.ANF.Eval` (`Crypto` namespace).

This module **does not** depend on the ANF interpreter, the Stack
layer, or the Pipeline. It is a leaf module of pure `ByteArray` →
`ByteArray` algorithms. `ANF/Eval.lean` imports this module and
rebinds the named primitives in its own `Crypto` namespace so the
client surface (`Crypto.blake3Hash`, `Crypto.blake3Compress`,
`Crypto.sha256Compress`, `Crypto.sha256Finalize`) is unchanged.

## What ships here

* `Blake3.blake3Compress` — single-block BLAKE3 compression function
  `(chainingValue : ByteArray) → (block : ByteArray) → ByteArray` (BUG-101
  standard little-endian word encoding, `block_len = 64`).
* `Blake3.blake3Hash` — single-block hash entry
  `(message : ByteArray) → ByteArray` (BUG-101 standard little-endian,
  zero-pads `message` to 64 bytes, `block_len = message.size`, IV as CV,
  flags `CHUNK_START | CHUNK_END | ROOT = 11`).
* `Sha256.sha256Compress` — single-block FIPS 180-4 SHA-256 compression
  function `(state : ByteArray) → (block : ByteArray) → ByteArray` (32B BE
  chaining state, 64B BE message block, 32B BE updated state).
* `Sha256.sha256Finalize` — FIPS 180-4 SHA-256 finalization
  `(state : ByteArray) → (remaining : ByteArray) → (msgBitLen : Int) → ByteArray`
  (appends `0x80`, zero-pads to 56 or 120 bytes, appends 8B BE `msgBitLen`,
  and compresses 1 or 2 blocks).

## References

* BLAKE3 spec §2.1: <https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf>
* FIPS 180-4 §6.2: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf>
-/

namespace RunarVerification.Crypto.HashBackend

/-! ## Shared 32-bit word utilities -/

/-- 32-bit right rotation. `n` is taken `mod 32`. -/
def rotr32 (x : UInt32) (n : Nat) : UInt32 :=
  let nMod : Nat := n % 32
  if nMod = 0 then x
  else
    let nL : UInt32 := (32 - nMod).toUInt32
    let nR : UInt32 := nMod.toUInt32
    (x >>> nR) ||| (x <<< nL)

/-- Read a `UInt32` from 4 big-endian bytes at offset `i`. -/
def beU32At (b : ByteArray) (i : Nat) : UInt32 :=
  let b0 : UInt32 := (if i     < b.size then b.get! i     else 0).toUInt32
  let b1 : UInt32 := (if i + 1 < b.size then b.get! (i+1) else 0).toUInt32
  let b2 : UInt32 := (if i + 2 < b.size then b.get! (i+2) else 0).toUInt32
  let b3 : UInt32 := (if i + 3 < b.size then b.get! (i+3) else 0).toUInt32
  (b0 <<< 24) ||| (b1 <<< 16) ||| (b2 <<< 8) ||| b3

/-- Read a `UInt32` from 4 little-endian bytes at offset `i`. -/
def leU32At (b : ByteArray) (i : Nat) : UInt32 :=
  let b0 : UInt32 := (if i     < b.size then b.get! i     else 0).toUInt32
  let b1 : UInt32 := (if i + 1 < b.size then b.get! (i+1) else 0).toUInt32
  let b2 : UInt32 := (if i + 2 < b.size then b.get! (i+2) else 0).toUInt32
  let b3 : UInt32 := (if i + 3 < b.size then b.get! (i+3) else 0).toUInt32
  b0 ||| (b1 <<< 8) ||| (b2 <<< 16) ||| (b3 <<< 24)

/-- Encode a `UInt32` as 4 big-endian bytes. -/
def u32ToBE (n : UInt32) : ByteArray :=
  let b0 : UInt8 := ((n >>> 24) &&& 0xff).toUInt8
  let b1 : UInt8 := ((n >>> 16) &&& 0xff).toUInt8
  let b2 : UInt8 := ((n >>> 8)  &&& 0xff).toUInt8
  let b3 : UInt8 := (n          &&& 0xff).toUInt8
  ByteArray.mk #[b0, b1, b2, b3]

/-- Encode a `UInt32` as 4 little-endian bytes. -/
def u32ToLE (n : UInt32) : ByteArray :=
  let b0 : UInt8 := (n          &&& 0xff).toUInt8
  let b1 : UInt8 := ((n >>> 8)  &&& 0xff).toUInt8
  let b2 : UInt8 := ((n >>> 16) &&& 0xff).toUInt8
  let b3 : UInt8 := ((n >>> 24) &&& 0xff).toUInt8
  ByteArray.mk #[b0, b1, b2, b3]

/-- Encode a natural number (mod 2^64) as 8 big-endian bytes. -/
def u64ToBE (n : Nat) : ByteArray :=
  let hi : UInt32 := UInt32.ofNat (n / 2 ^ 32)
  let lo : UInt32 := UInt32.ofNat n
  u32ToBE hi ++ u32ToBE lo

/-! ## BLAKE3 (BUG-101 standard little-endian) -/

namespace Blake3

/-- BLAKE3 IV (8 × 32-bit words). Matches first 8 SHA-256 IV constants. -/
def IV : Array UInt32 :=
  #[ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
   , 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 ]

/-- BLAKE3 message permutation. -/
def MSG_PERMUTATION : Array Nat :=
  #[ 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 ]

/-- Domain-separation flags for a single-block root chunk:
`CHUNK_START | CHUNK_END | ROOT = 1 | 2 | 8 = 11`. -/
def FULL_FLAGS : UInt32 := 11

/-- Default BLAKE3 block length for `blake3Compress` (`v[14] = 64`). -/
def BLOCK_LEN : UInt32 := 64

abbrev rotr32 := HashBackend.rotr32
abbrev beU32At := HashBackend.beU32At
abbrev leU32At := HashBackend.leU32At
abbrev u32ToBE := HashBackend.u32ToBE
abbrev u32ToLE := HashBackend.u32ToLE

/-- Split a 32-byte chaining-value `ByteArray` into 8 LE-encoded words (BUG-101). -/
def cvToWords (cv : ByteArray) : Array UInt32 :=
  Array.ofFn (n := 8) (fun i => leU32At cv (4 * i.val))

/-- Split a 64-byte block `ByteArray` into 16 LE-encoded words (BUG-101). -/
def blockToWords (block : ByteArray) : Array UInt32 :=
  Array.ofFn (n := 16) (fun i => leU32At block (4 * i.val))

/-- Pack 8 words into a 32-byte LE-encoded `ByteArray` (BUG-101). -/
def wordsToLE32 (ws : Array UInt32) : ByteArray :=
  u32ToLE (ws.getD 0 0) ++ u32ToLE (ws.getD 1 0) ++
  u32ToLE (ws.getD 2 0) ++ u32ToLE (ws.getD 3 0) ++
  u32ToLE (ws.getD 4 0) ++ u32ToLE (ws.getD 5 0) ++
  u32ToLE (ws.getD 6 0) ++ u32ToLE (ws.getD 7 0)

/-- Apply one BLAKE3 G quarter-round to state indices `(a, b, c, d)`
with message words `(mx, my)`. -/
def gMix (st : Array UInt32) (a b c d : Nat) (mx my : UInt32) : Array UInt32 :=
  let va := st.getD a 0
  let vb := st.getD b 0
  let vc := st.getD c 0
  let vd := st.getD d 0
  let va := va + vb + mx
  let vd := rotr32 (vd ^^^ va) 16
  let vc := vc + vd
  let vb := rotr32 (vb ^^^ vc) 12
  let va := va + vb + my
  let vd := rotr32 (vd ^^^ va) 8
  let vc := vc + vd
  let vb := rotr32 (vb ^^^ vc) 7
  let st := st.set! a va
  let st := st.set! b vb
  let st := st.set! c vc
  st.set! d vd

/-- One BLAKE3 round: 4 column-mixing G calls + 4 diagonal-mixing G calls. -/
def round (st : Array UInt32) (m : Array UInt32) (schedule : Array Nat) :
    Array UInt32 :=
  let pick (pos : Nat) : UInt32 := m.getD (schedule.getD pos 0) 0
  let st := gMix st 0 4  8 12 (pick 0)  (pick 1)
  let st := gMix st 1 5  9 13 (pick 2)  (pick 3)
  let st := gMix st 2 6 10 14 (pick 4)  (pick 5)
  let st := gMix st 3 7 11 15 (pick 6)  (pick 7)
  let st := gMix st 0 5 10 15 (pick 8)  (pick 9)
  let st := gMix st 1 6 11 12 (pick 10) (pick 11)
  let st := gMix st 2 7  8 13 (pick 12) (pick 13)
  let st := gMix st 3 4  9 14 (pick 14) (pick 15)
  st

/-- Permute a 16-element schedule by `MSG_PERMUTATION`. -/
def permuteSchedule (current : Array Nat) : Array Nat :=
  Array.ofFn (n := 16) (fun i =>
    current.getD (MSG_PERMUTATION.getD i.val 0) 0)

/-- Iterate `permuteSchedule` `k` times. -/
def iterPermute : Nat → Array Nat → Array Nat
  | 0,     s => s
  | k + 1, s => iterPermute k (permuteSchedule s)

/-- Initial schedule: identity `#[0, 1, 2, ..., 15]`. -/
def initialSchedule : Array Nat :=
  Array.ofFn (n := 16) (fun i => i.val)

/-- Schedule used at round index `r` (`0 ≤ r < 7`). -/
def scheduleAt (r : Nat) : Array Nat :=
  iterPermute r initialSchedule

/-- Initial 16-word state for a single-block compression with
chaining-value words `cv` (length 8), counter = 0, `blockLen`, and `flags`. -/
def initState (cv : Array UInt32) (blockLen flags : UInt32) : Array UInt32 :=
  #[ cv.getD 0 0, cv.getD 1 0, cv.getD 2 0, cv.getD 3 0
   , cv.getD 4 0, cv.getD 5 0, cv.getD 6 0, cv.getD 7 0
   , IV.getD 0 0, IV.getD 1 0, IV.getD 2 0, IV.getD 3 0
   , 0          , 0          , blockLen   , flags ]

/-- Run 7 rounds of `round` starting at round index `r`. -/
def runRounds (r : Nat) (st : Array UInt32) (m : Array UInt32) :
    Array UInt32 :=
  if h : r ≥ 7 then st
  else
    let st' := round st m (scheduleAt r)
    runRounds (r + 1) st' m
termination_by 7 - r
decreasing_by
  simp_wf
  omega

/-- Output mixing: `out[i] = state[i] ^ state[i + 8]` for `i = 0..7`. -/
def outputMix (st : Array UInt32) : Array UInt32 :=
  Array.ofFn (n := 8) (fun i =>
    (st.getD i.val 0) ^^^ (st.getD (i.val + 8) 0))

/-- BLAKE3 single-block compression function in word form, parameterized by
`blockLen` (`64` for `blake3Compress`, `msg.size.toUInt32` for `blake3Hash`). -/
def compressWords (cv : Array UInt32) (m : Array UInt32)
    (blockLen flags : UInt32) : Array UInt32 :=
  let st0 := initState cv blockLen flags
  let stF := runRounds 0 st0 m
  outputMix stF

/-- BLAKE3 single-block compression on `ByteArray` payloads (BUG-101 standard
little-endian). `blockLen` is fixed to `64` and `flags = 11`. -/
def blake3Compress (cv : ByteArray) (block : ByteArray) : ByteArray :=
  let cvW := cvToWords cv
  let mW := blockToWords block
  wordsToLE32 (compressWords cvW mW BLOCK_LEN FULL_FLAGS)

/-- Zero-pad `msg` on the right to length 64. -/
def padTo64 (msg : ByteArray) : ByteArray :=
  if msg.size ≥ 64 then
    msg.extract 0 64
  else
    let padLen : Nat := 64 - msg.size
    msg ++ (ByteArray.mk (Array.replicate padLen (0 : UInt8)))

/-- 32-byte BLAKE3 IV in little-endian word encoding (BUG-101). -/
def IV_LE : ByteArray := wordsToLE32 IV

/-- BLAKE3 single-block hash (BUG-101 standard little-endian, real
`blockLen = msg.size`). Zero-pads `msg` to 64 bytes and compresses with `IV`
and `blockLen = msg.size.toUInt32`. -/
def blake3Hash (msg : ByteArray) : ByteArray :=
  let mW := blockToWords (padTo64 msg)
  wordsToLE32 (compressWords IV mW msg.size.toUInt32 FULL_FLAGS)

end Blake3

/-! ## SHA-256 (FIPS 180-4 single-block compress + finalize) -/

namespace Sha256

/-- FIPS 180-4 §4.2.2 round constants `K[0..63]`. -/
def K : Nat → UInt32
  | 0  => 0x428a2f98 | 1  => 0x71374491 | 2  => 0xb5c0fbcf | 3  => 0xe9b5dba5
  | 4  => 0x3956c25b | 5  => 0x59f111f1 | 6  => 0x923f82a4 | 7  => 0xab1c5ed5
  | 8  => 0xd807aa98 | 9  => 0x12835b01 | 10 => 0x243185be | 11 => 0x550c7dc3
  | 12 => 0x72be5d74 | 13 => 0x80deb1fe | 14 => 0x9bdc06a7 | 15 => 0xc19bf174
  | 16 => 0xe49b69c1 | 17 => 0xefbe4786 | 18 => 0x0fc19dc6 | 19 => 0x240ca1cc
  | 20 => 0x2de92c6f | 21 => 0x4a7484aa | 22 => 0x5cb0a9dc | 23 => 0x76f988da
  | 24 => 0x983e5152 | 25 => 0xa831c66d | 26 => 0xb00327c8 | 27 => 0xbf597fc7
  | 28 => 0xc6e00bf3 | 29 => 0xd5a79147 | 30 => 0x06ca6351 | 31 => 0x14292967
  | 32 => 0x27b70a85 | 33 => 0x2e1b2138 | 34 => 0x4d2c6dfc | 35 => 0x53380d13
  | 36 => 0x650a7354 | 37 => 0x766a0abb | 38 => 0x81c2c92e | 39 => 0x92722c85
  | 40 => 0xa2bfe8a1 | 41 => 0xa81a664b | 42 => 0xc24b8b70 | 43 => 0xc76c51a3
  | 44 => 0xd192e819 | 45 => 0xd6990624 | 46 => 0xf40e3585 | 47 => 0x106aa070
  | 48 => 0x19a4c116 | 49 => 0x1e376c08 | 50 => 0x2748774c | 51 => 0x34b0bcb5
  | 52 => 0x391c0cb3 | 53 => 0x4ed8aa4a | 54 => 0x5b9cca4f | 55 => 0x682e6ff3
  | 56 => 0x748f82ee | 57 => 0x78a5636f | 58 => 0x84c87814 | 59 => 0x8cc70208
  | 60 => 0x90befffa | 61 => 0xa4506ceb | 62 => 0xbef9a3f7 | 63 => 0xc67178f2
  | _  => 0

/-- `Σ0(x) = ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22)`. -/
def bigSigma0 (x : UInt32) : UInt32 :=
  rotr32 x 2 ^^^ rotr32 x 13 ^^^ rotr32 x 22

/-- `Σ1(x) = ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25)`. -/
def bigSigma1 (x : UInt32) : UInt32 :=
  rotr32 x 6 ^^^ rotr32 x 11 ^^^ rotr32 x 25

/-- `σ0(x) = ROTR(x, 7) ^ ROTR(x, 18) ^ (x >>> 3)`. -/
def smallSigma0 (x : UInt32) : UInt32 :=
  rotr32 x 7 ^^^ rotr32 x 18 ^^^ (x >>> 3)

/-- `σ1(x) = ROTR(x, 17) ^ ROTR(x, 19) ^ (x >>> 10)`. -/
def smallSigma1 (x : UInt32) : UInt32 :=
  rotr32 x 17 ^^^ rotr32 x 19 ^^^ (x >>> 10)

/-- `Ch(e, f, g) = (e & f) ^ (~e & g)`. -/
def ch (e f g : UInt32) : UInt32 :=
  (e &&& f) ^^^ ((~~~ e) &&& g)

/-- `Maj(a, b, c) = (a & b) | (c & (a ^ b))` (identical to `(a&b)^(a&c)^(b&c)`). -/
def maj (a b c : UInt32) : UInt32 :=
  (a &&& b) ||| (c &&& (a ^^^ b))

/-- Expand 16 initial message words into the 64-word schedule `W[0..63]`. -/
def expandStep (w : List UInt32) : UInt32 :=
  -- `w` is stored newest-first (`W[t-1]` at head, `W[t-16]` at index 15).
  let w2  := w.getD 1 0
  let w7  := w.getD 6 0
  let w15 := w.getD 14 0
  let w16 := w.getD 15 0
  smallSigma1 w2 + w7 + smallSigma0 w15 + w16

/-- Append `count` expanded words to the newest-first schedule `w`. -/
def expandLoop : Nat → List UInt32 → List UInt32
  | 0,     w => w
  | n + 1, w => expandLoop n (expandStep w :: w)

/-- Build the 64-word schedule (stored newest-first: `W[63]` at index 0, `W[0]` at index 63)
from a 64-byte big-endian message block. -/
def scheduleRev (block : ByteArray) : List UInt32 :=
  let initRev : List UInt32 :=
    (List.range 16).reverse.map (fun i => beU32At block (4 * i))
  expandLoop 48 initRev

/-- 8-word working state `(a, b, c, d, e, f, g, h)`. -/
structure WorkState where
  a : UInt32
  b : UInt32
  c : UInt32
  d : UInt32
  e : UInt32
  f : UInt32
  g : UInt32
  h : UInt32
  deriving BEq, Repr

/-- One SHA-256 compression round at index `t` with message word `wt`. -/
def compressRound (t : Nat) (wt : UInt32) (st : WorkState) : WorkState :=
  let t1 := bigSigma1 st.e + ch st.e st.f st.g + st.h + K t + wt
  let t2 := bigSigma0 st.a + maj st.a st.b st.c
  { a := t1 + t2
    b := st.a
    c := st.b
    d := st.c
    e := st.d + t1
    f := st.e
    g := st.f
    h := st.g }

/-- Run `count` rounds starting at `t`, reading `W[t]` from `wRev` (where `W[63 - i]`
is at index `i`, so `W[t]` is at index `63 - t`). -/
def compressRounds (wRev : List UInt32) : Nat → Nat → WorkState → WorkState
  | _, 0,     st => st
  | t, n + 1, st =>
      compressRounds wRev (t + 1) n (compressRound t (wRev.getD (63 - t) 0) st)

/-- FIPS 180-4 single-block SHA-256 compression on a 32-byte BE chaining state
and 64-byte BE message block, returning the updated 32-byte BE state. -/
def sha256Compress (state block : ByteArray) : ByteArray :=
  let h0 := beU32At state 0
  let h1 := beU32At state 4
  let h2 := beU32At state 8
  let h3 := beU32At state 12
  let h4 := beU32At state 16
  let h5 := beU32At state 20
  let h6 := beU32At state 24
  let h7 := beU32At state 28
  let wRev := scheduleRev block
  let fin := compressRounds wRev 0 64 ⟨h0, h1, h2, h3, h4, h5, h6, h7⟩
  u32ToBE (h0 + fin.a) ++ u32ToBE (h1 + fin.b) ++
  u32ToBE (h2 + fin.c) ++ u32ToBE (h3 + fin.d) ++
  u32ToBE (h4 + fin.e) ++ u32ToBE (h5 + fin.f) ++
  u32ToBE (h6 + fin.g) ++ u32ToBE (h7 + fin.h)

/-- FIPS 180-4 SHA-256 finalization: appends `0x80`, zero-pads to 56 bytes
(1-block path, `remaining.size ≤ 55`) or 120 bytes (2-block path,
`56 ≤ remaining.size ≤ 119`), appends the 8-byte BE `msgBitLen`, and runs
1 or 2 compressions against `state`. -/
def sha256Finalize (state remaining : ByteArray) (msgBitLen : Int) : ByteArray :=
  let bitLenBE := u64ToBE msgBitLen.toNat
  let withMarker := remaining ++ ByteArray.mk #[0x80]
  if withMarker.size < 57 then
    let padZeros := ByteArray.mk (Array.replicate (56 - withMarker.size) (0 : UInt8))
    let block := withMarker ++ padZeros ++ bitLenBE
    sha256Compress state block
  else
    let padZeros := ByteArray.mk (Array.replicate (120 - withMarker.size) (0 : UInt8))
    let twoBlocks := withMarker ++ padZeros ++ bitLenBE
    let block1 := twoBlocks.extract 0 64
    let block2 := twoBlocks.extract 64 twoBlocks.size
    sha256Compress (sha256Compress state block1) block2

end Sha256

end RunarVerification.Crypto.HashBackend
