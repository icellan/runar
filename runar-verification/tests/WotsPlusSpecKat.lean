import Lean.Data.Json
import RunarVerification.Crypto.WotsPlusSpec

/-!
# RFC 8391 WOTS+ KAT self-check for `Crypto.WotsPlusSpec`

Validates `RunarVerification.Crypto.WotsPlusSpec` against all official
`xmss-reference` / `go-xmssmt` known-answer test vectors in
`tests/vectors/wots-rfc8391/xmss-reference-vectors.json`, using a pure-Lean
FIPS 180-4 SHA-256 implementation (pinned by NIST FIPS 180-4 `#guard`s).

For each vector:
1. Checks that `WotsPlusSpec.pkFromSig` recovers all 67 × 32 = 2144 bytes of `pk`
   byte-for-byte.
2. Checks that `WotsPlusSpec.computeLeaf` recovers the exact 32-byte L-tree `leaf`.
3. Checks that `WotsPlusSpec.verifyWOTSPlus` accepts the valid tuple.
4. Checks negative tamper cases: bit-flipped `msg`, bit-flipped `sig`, bit-flipped
   `leaf`, truncated/extended `msg`, `sig`, and `pubkey` (71, 72, 103, 105 bytes).
-/

namespace Tests.WotsPlusSpecKat

open RunarVerification.Crypto.WotsPlusSpec

/-! ## Pure-Lean FIPS 180-4 SHA-256 -/

private def sha256K : Array UInt32 :=
  #[ 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
   , 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
   , 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
   , 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
   , 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
   , 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
   , 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
   , 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 ]

private def sha256IV : Array UInt32 :=
  #[ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
   , 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 ]

@[inline] private def rotr32 (x : UInt32) (n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

private def u32BE (b : ByteArray) (i : Nat) : UInt32 :=
  ((b.get! i).toUInt32 <<< 24) |||
  ((b.get! (i + 1)).toUInt32 <<< 16) |||
  ((b.get! (i + 2)).toUInt32 <<< 8) |||
  (b.get! (i + 3)).toUInt32

private def compressBlock (h : Array UInt32) (padded : ByteArray) (off : Nat) : Array UInt32 := Id.run do
  let mut w : Array UInt32 := Array.replicate 64 0
  for i in [:16] do
    w := w.set! i (u32BE padded (off + 4 * i))
  for i in [16:64] do
    let w15 := w[i - 15]!
    let w2  := w[i - 2]!
    let s0 := (rotr32 w15 7) ^^^ (rotr32 w15 18) ^^^ (w15 >>> 3)
    let s1 := (rotr32 w2 17) ^^^ (rotr32 w2 19) ^^^ (w2 >>> 10)
    w := w.set! i (w[i - 16]! + s0 + w[i - 7]! + s1)
  let mut a := h[0]!
  let mut b := h[1]!
  let mut c := h[2]!
  let mut d := h[3]!
  let mut e := h[4]!
  let mut f := h[5]!
  let mut g := h[6]!
  let mut hh := h[7]!
  for i in [:64] do
    let S1 := (rotr32 e 6) ^^^ (rotr32 e 11) ^^^ (rotr32 e 25)
    let ch := (e &&& f) ^^^ ((~~~e) &&& g)
    let temp1 := hh + S1 + ch + sha256K[i]! + w[i]!
    let S0 := (rotr32 a 2) ^^^ (rotr32 a 13) ^^^ (rotr32 a 22)
    let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
    let temp2 := S0 + maj
    hh := g
    g := f
    f := e
    e := d + temp1
    d := c
    c := b
    b := a
    a := temp1 + temp2
  return #[ h[0]! + a, h[1]! + b, h[2]! + c, h[3]! + d
          , h[4]! + e, h[5]! + f, h[6]! + g, h[7]! + hh ]

def sha256 (msg : ByteArray) : ByteArray := Id.run do
  let bitLen : UInt64 := (msg.size * 8).toUInt64
  let rem := (msg.size + 1) % 64
  let zeroPad := if rem ≤ 56 then 56 - rem else 120 - rem
  let mut padded := msg.push 0x80
  for _ in [:zeroPad] do
    padded := padded.push 0
  for shift in #[56, 48, 40, 32, 24, 16, 8, 0] do
    padded := padded.push ((bitLen >>> shift.toUInt64) &&& 0xff).toUInt8
  let mut h := sha256IV
  let blocks := padded.size / 64
  for blk in [:blocks] do
    h := compressBlock h padded (blk * 64)
  let mut out := ByteArray.emptyWithCapacity 32
  for i in [:8] do
    let w := h[i]!
    out := out.push ((w >>> 24) &&& 0xff).toUInt8
    out := out.push ((w >>> 16) &&& 0xff).toUInt8
    out := out.push ((w >>> 8) &&& 0xff).toUInt8
    out := out.push (w &&& 0xff).toUInt8
  return out

private def hexDigit (n : UInt8) : Char :=
  if n < 10 then Char.ofNat ('0'.toNat + n.toNat)
  else Char.ofNat ('a'.toNat + (n.toNat - 10))

private def toHex (b : ByteArray) : String := Id.run do
  let mut out := ""
  for byte in b.data do
    out := out.push (hexDigit (byte >>> 4))
    out := out.push (hexDigit (byte &&& 0x0f))
  return out

private def parseHexNibble (c : Char) : Except String UInt8 :=
  if '0' ≤ c && c ≤ '9' then .ok (c.toNat - '0'.toNat).toUInt8
  else if 'a' ≤ c && c ≤ 'f' then .ok (c.toNat - 'a'.toNat + 10).toUInt8
  else if 'A' ≤ c && c ≤ 'F' then .ok (c.toNat - 'A'.toNat + 10).toUInt8
  else .error s!"invalid hex char: {c}"

private def fromHex (s : String) : Except String ByteArray := do
  let chars := s.toList
  if chars.length % 2 ≠ 0 then
    throw s!"odd hex length: {chars.length}"
  let rec go : List Char → Array UInt8 → Except String (Array UInt8)
    | [], acc => .ok acc
    | hi :: lo :: rest, acc => do
        let h ← parseHexNibble hi
        let l ← parseHexNibble lo
        go rest (acc.push ((h <<< 4) ||| l))
    | _, _ => throw "unexpected odd tail"
  let arr ← go chars #[]
  return ByteArray.mk arr

-- FIPS 180-4 NIST SHA-256 self-check guards
#guard toHex (sha256 ByteArray.empty) ==
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
#guard toHex (sha256 ("abc".toUTF8)) ==
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
#guard toHex (sha256 ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".toUTF8)) ==
  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"

private def flipBit (b : ByteArray) (idx : Nat) : ByteArray :=
  if idx < b.size then b.set! idx (b.get! idx ^^^ 0x01) else b

private def concatBytes (xs : List ByteArray) : ByteArray :=
  xs.foldl (· ++ ·) ByteArray.empty

def checkVector (v : Lean.Json) : Except String String := do
  let name ← v.getObjValAs? String "name"
  let pubSeedHex ← v.getObjValAs? String "pubSeed"
  let msgHex ← v.getObjValAs? String "msg"
  let otsAddrHex ← v.getObjValAs? String "otsAddr"
  let ltreeAddrHex ← v.getObjValAs? String "ltreeAddr"
  let pkHex ← v.getObjValAs? String "pk"
  let sigHex ← v.getObjValAs? String "sig"
  let leafHex ← v.getObjValAs? String "leaf"

  let pubSeed ← fromHex pubSeedHex
  let msg ← fromHex msgHex
  let otsAddr ← fromHex otsAddrHex
  let ltreeAddr ← fromHex ltreeAddrHex
  let expectedPk ← fromHex pkHex
  let sig ← fromHex sigHex
  let expectedLeaf ← fromHex leafHex

  let otsPrefix := otsAddr.extract 0 20
  let ltreePrefix := ltreeAddr.extract 0 20
  let pubkey := pubSeed ++ otsPrefix ++ ltreePrefix ++ expectedLeaf

  -- 1. Check pkFromSig matches all 2144 bytes of pk
  let recoveredPk := concatBytes (pkFromSig sha256 msg sig pubSeed otsPrefix)
  if toHex recoveredPk ≠ toHex expectedPk then
    throw s!"[{name}] pkFromSig mismatch"

  -- 2. Check computeLeaf matches the 32-byte L-tree leaf
  let leaf := computeLeaf sha256 msg sig pubSeed otsPrefix ltreePrefix
  if toHex leaf ≠ toHex expectedLeaf then
    throw s!"[{name}] leaf mismatch: got {toHex leaf}, expected {toHex expectedLeaf}"

  -- 3. Check verifyWOTSPlus accepts the valid tuple
  if !verifyWOTSPlus sha256 msg sig pubkey then
    throw s!"[{name}] verifyWOTSPlus rejected valid signature"

  -- 4. Negative tamper checks
  if verifyWOTSPlus sha256 (flipBit msg 0) sig pubkey then
    throw s!"[{name}] accepted bit-flipped msg"
  if verifyWOTSPlus sha256 msg (flipBit sig 0) pubkey then
    throw s!"[{name}] accepted bit-flipped sig[0]"
  if verifyWOTSPlus sha256 msg (flipBit sig 2143) pubkey then
    throw s!"[{name}] accepted bit-flipped sig[2143]"
  if verifyWOTSPlus sha256 msg sig (flipBit pubkey 103) then
    throw s!"[{name}] accepted bit-flipped leaf"
  if verifyWOTSPlus sha256 (msg.extract 0 31) sig pubkey then
    throw s!"[{name}] accepted 31-byte msg"
  if verifyWOTSPlus sha256 msg (sig.extract 0 2143) pubkey then
    throw s!"[{name}] accepted 2143-byte sig"
  if verifyWOTSPlus sha256 msg sig (pubkey.extract 0 71) then
    throw s!"[{name}] accepted 71-byte pubkey"
  if verifyWOTSPlus sha256 msg sig (pubkey.extract 0 72) then
    throw s!"[{name}] accepted 72-byte pubkey"
  if verifyWOTSPlus sha256 msg sig (pubkey.extract 0 103) then
    throw s!"[{name}] accepted 103-byte pubkey"
  if verifyWOTSPlus sha256 msg sig (pubkey.push 0) then
    throw s!"[{name}] accepted 105-byte pubkey"

  return s!"PASS: {name} (pk 2144B, leaf 32B, +10 negative checks)"

end Tests.WotsPlusSpecKat

def main : IO UInt32 := do
  let path : System.FilePath := "../tests/vectors/wots-rfc8391/xmss-reference-vectors.json"
  let contents ← IO.FS.readFile path
  match Lean.Json.parse contents with
  | .error e =>
      IO.eprintln s!"JSON parse error: {e}"
      return 1
  | .ok (.arr elems) =>
      if elems.size == 0 then
        IO.eprintln "No KAT vectors found"
        return 1
      for v in elems do
        match Tests.WotsPlusSpecKat.checkVector v with
        | .ok msg => IO.println msg
        | .error e =>
            IO.eprintln s!"FAIL: {e}"
            return 1
      IO.println s!"All {elems.size} RFC 8391 xmss-reference KAT vectors passed."
      return 0
  | .ok _ =>
      IO.eprintln "Expected JSON array of KAT vectors"
      return 1
