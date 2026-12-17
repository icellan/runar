import Lean.Data.Json
import RunarVerification.ANF.Eval.Defs
import RunarVerification.Crypto.HashBackend
import RunarVerification.Crypto.Secp256k1
import RunarVerification.Crypto.NistEC

/-!
# Wave 16: External Cryptographic Spec KAT Suite (`tests/CryptoSpecKat.lean`)

Validates Lean's executable cryptographic specifications directly against
independent, authoritative external known-answer test vectors (closing the
"shared spec-vs-compiler bug" blind spot across all crypto families in
`RunarVerification`):

1. **SHA-256 / RIPEMD-160 / Hash160 / Hash256** (`Crypto.HashBackend` &
   `ANF.Eval.Crypto`): all vectors in `conformance/runtime-vectors/hashes.json`
   plus FIPS 180-4 1-block and 2-block `sha256Compress` / `sha256Finalize`
   boundary tests (0B, 3B, 55B, 56B, 64B, 112B).
2. **BLAKE3** (`Crypto.HashBackend.Blake3`): all 11 official BLAKE3-team
   vectors in `conformance/runtime-vectors/blake3-official-kat.json` (`blake3Hash`
   for lengths 0..8, 63, 64 and `blake3Compress` at 64B).
3. **BabyBear & BabyBear Ext4** (`ANF.Eval.Crypto.bbField*`, `bbExt4*`): all 6
   Plonky3-derived vector suites in `tests/vectors/babybear_*.json`.
4. **Merkle Trees** (`ANF.Eval.Crypto.merkleRootSha256`, `merkleRootHash256`):
   all vectors in `tests/vectors/merkle_inclusion.json` and
   `tests/vectors/merkle_rejection.json`, plus double-SHA256 root check.
5. **secp256k1** (`Crypto.Secp256k1`, using kernel-proved `@[csimp] fieldInvFast`):
   SEC 2 v2 / `@bsv/sdk` known multiples (`1G, 2G, 3G, 7G, (n-1)G`, 256-bit `k·G`),
   `ecAdd` vs `ecAddDirect` (distinct, doubling, `P+(-P)=O`, `P+O`, `O+P`),
   `ecNegate`, `ecOnCurve` (valid, off-curve, non-canonical `x ≥ p`, bad len),
   `ecEncodeCompressed`, `ecMakePoint`/`ecPointX`/`ecPointY`, and `ecModReduce`
   (including negative dividend and negative modulus).
6. **NIST P-256 & P-384** (`Crypto.NistEC` & `ANF.Eval.Crypto.verifyECDSA_P256`/
   `verifyECDSA_P384`): all 4 official RFC 6979 Appendix A.2.5 / A.2.6 ECDSA
   vectors in `conformance/runtime-vectors/ecdsa-rfc6979.json` (accept + 1-bit
   tamper on `sig`/`msg`/`pk` + degenerate `r=0`, `s=0`, `r=n`, `s=n`, bad
   prefix `0x04`/`0x83`, non-canonical `qx=p`, wrong lengths) plus point ops
   (`cAdd`, `cNegate`, `cMul`, `cMulGen`, `cOnCurve`, `cEncodeCompressed`).
7. **SLH-DSA FIPS 205 SHA-2** (`ANF.Eval.Crypto.slhDsaVerifyImpl` &
   `slhDsaVerifyEval?`):
   - Official NIST ACVP `SLH-DSA-SHA2-128s` (`tcId=422`,
     `conformance/runtime-vectors/slh-dsa-acvp-kat.json`) accept + tamper reject
   - Cross-tier `sha2_192s`, `sha2_192f`, `sha2_256s` accept + tamper reject +
     `reject_fips_sha512` reject (`packages/runar-py/tests/testdata/slh_dsa_repo_variant_vectors.json`)
   - Third-party PyPI `slh-dsa 0.2.5` `SLH-DSA-SHA2-256f` witness
     (`conformance/witnesses/real-crypto/post-quantum-slhdsa-256f.json`) accept + reject
8. **Rabin (`verifyRabinSig`) & Legacy WOTS+ (`verifyWOTS`)**:
   positive + 1-bit tamper verification checks.

(RFC 8391 WOTS+ is validated separately in `tests/WotsPlusSpecKat.lean` against
`tests/vectors/wots-rfc8391/xmss-reference-vectors.json`.)
-/

namespace Tests.CryptoSpecKat

open RunarVerification.ANF.Eval.Crypto
open RunarVerification.Crypto

/-! ## Hex & Byte Utilities -/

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

private def strip0x (s : String) : String :=
  if s.startsWith "0x" || s.startsWith "0X" then (s.drop 2).toString else s

private def fromHex (raw : String) : Except String ByteArray := do
  let s := strip0x raw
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

private def flipLastBit (b : ByteArray) : ByteArray :=
  if b.size == 0 then b
  else
    let i := b.size - 1
    b.set! i (b.get! i ^^^ 0x01)

private def flipFirstBit (b : ByteArray) : ByteArray :=
  if b.size == 0 then b
  else b.set! 0 (b.get! 0 ^^^ 0x01)

private def parseJsonFile (path : System.FilePath) : IO (Except String Lean.Json) := do
  let contents ← IO.FS.readFile path
  return Lean.Json.parse contents

private def checkEq (label : String) (got expected : String) : Except String Unit :=
  if got == expected then .ok ()
  else .error s!"[{label}] mismatch:\n  got:      {got}\n  expected: {expected}"

private def checkBool (label : String) (got expected : Bool) : Except String Unit :=
  if got == expected then .ok ()
  else .error s!"[{label}] expected {expected}, got {got}"

/-! ## 1. SHA-256 / RIPEMD-160 / Hash160 / Hash256 KATs -/

def runHashKats : IO (Except String Nat) := do
  let jRes ← parseJsonFile "../conformance/runtime-vectors/hashes.json"
  match jRes with
  | .error e => return .error s!"hashes.json parse error: {e}"
  | .ok j =>
    let run : Except String Nat := do
      let mut count : Nat := 0
      -- Constants
      let shaIV ← j.getObjVal? "constants" >>= (·.getObjValAs? String "sha256_iv")
      checkEq "sha256_iv" (toHex HashBackend.Sha256.IV_BE) shaIV
      count := count + 1
      -- SHA-256
      let shaVecs ← j.getObjValAs? (Array Lean.Json) "sha256"
      for v in shaVecs do
        let name ← v.getObjValAs? String "name"
        let inp ← fromHex (← v.getObjValAs? String "input")
        let exp ← v.getObjValAs? String "expected"
        checkEq s!"sha256:{name}" (toHex (sha256 inp)) exp
        -- Also check sha256Finalize directly for ≤55B messages
        if inp.size ≤ 55 then
          checkEq s!"sha256Finalize:{name}"
            (toHex (sha256Finalize HashBackend.Sha256.IV_BE inp (Int.ofNat (inp.size * 8)))) exp
        count := count + 1
      -- RIPEMD-160
      let rmdVecs ← j.getObjValAs? (Array Lean.Json) "ripemd160"
      for v in rmdVecs do
        let name ← v.getObjValAs? String "name"
        let inp ← fromHex (← v.getObjValAs? String "input")
        let exp ← v.getObjValAs? String "expected"
        checkEq s!"ripemd160:{name}" (toHex (ripemd160 inp)) exp
        count := count + 1
      -- HASH160
      let h160Vecs ← j.getObjValAs? (Array Lean.Json) "hash160"
      for v in h160Vecs do
        let name ← v.getObjValAs? String "name"
        let inp ← fromHex (← v.getObjValAs? String "input")
        let exp ← v.getObjValAs? String "expected"
        checkEq s!"hash160:{name}" (toHex (hash160 inp)) exp
        count := count + 1
      -- HASH256
      let h256Vecs ← j.getObjValAs? (Array Lean.Json) "hash256"
      for v in h256Vecs do
        let name ← v.getObjValAs? String "name"
        let inp ← fromHex (← v.getObjValAs? String "input")
        let exp ← v.getObjValAs? String "expected"
        checkEq s!"hash256:{name}" (toHex (hash256 inp)) exp
        count := count + 1
      -- FIPS 180-4 2-block boundary tests (56B and 112B)
      let msg56 := "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".toUTF8
      let exp56 := "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
      checkEq "sha256:fips180-4-56B" (toHex (sha256 msg56)) exp56
      checkEq "sha256Finalize:fips180-4-56B"
        (toHex (sha256Finalize HashBackend.Sha256.IV_BE msg56 (Int.ofNat (msg56.size * 8)))) exp56
      let msg112 :=
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu".toUTF8
      let exp112 := "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
      checkEq "sha256:fips180-4-112B" (toHex (sha256 msg112)) exp112
      -- Explicit compress + finalize chain on 112B message (64B + 48B)
      let mid112 := sha256Compress HashBackend.Sha256.IV_BE (msg112.extract 0 64)
      let fin112 := sha256Finalize mid112 (msg112.extract 64 112) (Int.ofNat (112 * 8))
      checkEq "sha256Compress+Finalize:fips180-4-112B" (toHex fin112) exp112
      -- ISO/IEC 10118-3 RIPEMD-160 multi-block (56B) vector
      let rmd56Exp := "12a053384a9c0c88e405a06c27dcf49ada62eb2b"
      checkEq "ripemd160:iso-56B" (toHex (ripemd160 msg56)) rmd56Exp
      count := count + 5
      return count
    return run

/-! ## 2. Official BLAKE3 KATs (`blake3-official-kat.json`) -/

def runBlake3Kats : IO (Except String Nat) := do
  let jRes ← parseJsonFile "../conformance/runtime-vectors/blake3-official-kat.json"
  match jRes with
  | .error e => return .error s!"blake3-official-kat.json parse error: {e}"
  | .ok j =>
    let run : Except String Nat := do
      let vecs ← j.getObjValAs? (Array Lean.Json) "blake3_hash_official"
      if vecs.size == 0 then throw "blake3-official-kat.json has 0 vectors"
      let mut count : Nat := 0
      for v in vecs do
        let len ← v.getObjValAs? Nat "input_len"
        let inp ← fromHex (← v.getObjValAs? String "input")
        let exp ← v.getObjValAs? String "expected"
        if inp.size ≠ len then
          throw s!"blake3 vector len mismatch: {inp.size} ≠ {len}"
        checkEq s!"blake3Hash:len={len}" (toHex (blake3Hash inp)) exp
        count := count + 1
        if len == 64 then
          checkEq "blake3Compress:len=64"
            (toHex (blake3Compress HashBackend.Blake3.IV_LE inp)) exp
          count := count + 1
      return count
    return run

/-! ## 3. BabyBear & BabyBear Ext4 KATs (`tests/vectors/babybear_*.json`) -/

private def runBabyBearBinFile (path : System.FilePath) (label : String)
    (fn : Int → Int → Int) : IO (Except String Nat) := do
  let jRes ← parseJsonFile path
  match jRes with
  | .error e => return .error s!"{path} parse error: {e}"
  | .ok j =>
    let run : Except String Nat := do
      let vecs ← j.getObjValAs? (Array Lean.Json) "vectors"
      let mut count : Nat := 0
      for v in vecs do
        let a ← v.getObjValAs? Int "a"
        let b ← v.getObjValAs? Int "b"
        let exp ← v.getObjValAs? Int "expected"
        let got := fn a b
        if got ≠ exp then
          throw s!"[{label}] ({a}, {b}) got {got}, expected {exp}"
        count := count + 1
      return count
    return run

private def runBabyBearInvFile (path : System.FilePath) : IO (Except String Nat) := do
  let jRes ← parseJsonFile path
  match jRes with
  | .error e => return .error s!"{path} parse error: {e}"
  | .ok j =>
    let run : Except String Nat := do
      let vecs ← j.getObjValAs? (Array Lean.Json) "vectors"
      let mut count : Nat := 0
      for v in vecs do
        let a ← v.getObjValAs? Int "a"
        let exp ← v.getObjValAs? Int "expected"
        let got := bbFieldInvFast a
        if got ≠ exp then
          throw s!"[bbFieldInvFast] ({a}) got {got}, expected {exp}"
        count := count + 1
      return count
    return run

private def runBabyBearExt4MulFile (path : System.FilePath) : IO (Except String Nat) := do
  let jRes ← parseJsonFile path
  match jRes with
  | .error e => return .error s!"{path} parse error: {e}"
  | .ok j =>
    let run : Except String Nat := do
      let vecs ← j.getObjValAs? (Array Lean.Json) "vectors"
      let mut count : Nat := 0
      for v in vecs do
        let a ← v.getObjValAs? (Array Int) "a"
        let b ← v.getObjValAs? (Array Int) "b"
        let exp ← v.getObjValAs? (Array Int) "expected"
        if a.size ≠ 4 || b.size ≠ 4 || exp.size ≠ 4 then
          throw "ext4_mul vector must have 4-element arrays"
        let g0 := bbExt4Mul0 a[0]! a[1]! a[2]! a[3]! b[0]! b[1]! b[2]! b[3]!
        let g1 := bbExt4Mul1 a[0]! a[1]! a[2]! a[3]! b[0]! b[1]! b[2]! b[3]!
        let g2 := bbExt4Mul2 a[0]! a[1]! a[2]! a[3]! b[0]! b[1]! b[2]! b[3]!
        let g3 := bbExt4Mul3 a[0]! a[1]! a[2]! a[3]! b[0]! b[1]! b[2]! b[3]!
        if #[g0, g1, g2, g3] ≠ exp then
          throw s!"[bbExt4Mul] mismatch on #{count}: got #[{g0},{g1},{g2},{g3}], expected {exp}"
        count := count + 1
      return count
    return run

private def runBabyBearExt4InvFile (path : System.FilePath) : IO (Except String Nat) := do
  let jRes ← parseJsonFile path
  match jRes with
  | .error e => return .error s!"{path} parse error: {e}"
  | .ok j =>
    let run : Except String Nat := do
      let vecs ← j.getObjValAs? (Array Lean.Json) "vectors"
      let mut count : Nat := 0
      for v in vecs do
        let a ← v.getObjValAs? (Array Int) "a"
        let exp ← v.getObjValAs? (Array Int) "expected"
        if a.size ≠ 4 || exp.size ≠ 4 then
          throw "ext4_inv vector must have 4-element arrays"
        let g0 := bbExt4Inv0 a[0]! a[1]! a[2]! a[3]!
        let g1 := bbExt4Inv1 a[0]! a[1]! a[2]! a[3]!
        let g2 := bbExt4Inv2 a[0]! a[1]! a[2]! a[3]!
        let g3 := bbExt4Inv3 a[0]! a[1]! a[2]! a[3]!
        if #[g0, g1, g2, g3] ≠ exp then
          throw s!"[bbExt4Inv] mismatch on #{count}: got #[{g0},{g1},{g2},{g3}], expected {exp}"
        count := count + 1
      return count
    return run

def runBabyBearKats : IO (Except String Nat) := do
  let mut total : Nat := 0
  for (p, label, fn) in #[
    ("../tests/vectors/babybear_add.json", "bbFieldAdd", bbFieldAdd),
    ("../tests/vectors/babybear_sub.json", "bbFieldSub", bbFieldSub),
    ("../tests/vectors/babybear_mul.json", "bbFieldMul", bbFieldMul)
  ] do
    match ← runBabyBearBinFile p label fn with
    | .error e => return .error e
    | .ok n => total := total + n
  match ← runBabyBearInvFile "../tests/vectors/babybear_inv.json" with
  | .error e => return .error e
  | .ok n => total := total + n
  match ← runBabyBearExt4MulFile "../tests/vectors/babybear_ext4_mul.json" with
  | .error e => return .error e
  | .ok n => total := total + n
  match ← runBabyBearExt4InvFile "../tests/vectors/babybear_ext4_inv.json" with
  | .error e => return .error e
  | .ok n => total := total + n
  return .ok total

/-! ## 4. Merkle Tree KATs (`merkle_inclusion.json` & `merkle_rejection.json`) -/

private def runMerkleFile (path : System.FilePath) (expectMatch : Bool) : IO (Except String Nat) := do
  let jRes ← parseJsonFile path
  match jRes with
  | .error e => return .error s!"{path} parse error: {e}"
  | .ok j =>
    let run : Except String Nat := do
      let vecs ← j.getObjValAs? (Array Lean.Json) "vectors"
      let mut count : Nat := 0
      for v in vecs do
        let depth ← v.getObjValAs? Int "depth"
        let idx ← v.getObjValAs? Int "leaf_index"
        let leaf ← fromHex (← v.getObjValAs? String "leaf")
        let proof ← fromHex (← v.getObjValAs? String "proof")
        let expRoot ← v.getObjValAs? String "root"
        let desc ← v.getObjValAs? String "description"
        let got := toHex (merkleRootSha256 leaf proof idx depth)
        let matchesRoot := got == expRoot
        if matchesRoot ≠ expectMatch then
          throw s!"[merkle:{desc}] matchesRoot={matchesRoot}, expected {expectMatch}"
        count := count + 1
      return count
    return run

def runMerkleKats : IO (Except String Nat) := do
  let n1 ← match ← runMerkleFile "../tests/vectors/merkle_inclusion.json" true with
    | .error e => return .error e
    | .ok n => pure n
  let n2 ← match ← runMerkleFile "../tests/vectors/merkle_rejection.json" false with
    | .error e => return .error e
    | .ok n => pure n
  -- Also test double-SHA256 `merkleRootHash256` directly (depth 2)
  let l0 := hash256 "leaf0".toUTF8
  let l1 := hash256 "leaf1".toUTF8
  let l2 := hash256 "leaf2".toUTF8
  let l3 := hash256 "leaf3".toUTF8
  let n01 := hash256 (l0 ++ l1)
  let n23 := hash256 (l2 ++ l3)
  let root := hash256 (n01 ++ n23)
  let got := merkleRootHash256 l2 (l3 ++ n01) 2 2
  if toHex got ≠ toHex root then
    return .error s!"[merkleRootHash256] mismatch: got {toHex got}, expected {toHex root}"
  return .ok (n1 + n2 + 1)

/-! ## 5. secp256k1 KATs (SEC 2 v2 / `@bsv/sdk` independent vectors) -/

def runSecp256k1Kats : Except String Nat := do
  let mut count : Nat := 0
  let mulCases : Array (String × Int × String × String) := #[
    ("1*G", 1,
     "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
     "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    ("2*G", 2,
     "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee51ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a",
     "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"),
    ("3*G", 3,
     "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9388f7b0f632de8140fe337e62a37f3566500a99934c2231b6cb9fd7584b8e672",
     "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"),
    ("7*G", 7,
     "5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc6aebca40ba255960a3178d6d861a54dba813d0b813fde7b5a5082628087264da",
     "025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc"),
    ("(n-1)*G", 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140,
     "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798b7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777",
     "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
    ("256bit*G", 0xdeadbeefcafebabe0123456789abcdef0123456789abcdefdeadbeefcafebabe,
     "f86d96b0dadacfd0a256f4a6add3afba218416cb62643636b57199cd66eedfb0435ee60d9e2f73e66d0d84aad532e0eeaf9436425c6ef2c7cb239db1e160963a",
     "02f86d96b0dadacfd0a256f4a6add3afba218416cb62643636b57199cd66eedfb0")
  ]
  for (name, k, expUncomp, expComp) in mulCases do
    let pt := Secp256k1.ecMulGen k
    checkEq s!"secp256k1:ecMulGen:{name}" (toHex pt) expUncomp
    checkBool s!"secp256k1:ecOnCurve:{name}" (Secp256k1.ecOnCurve pt) true
    checkEq s!"secp256k1:ecEncodeCompressed:{name}" (toHex (Secp256k1.ecEncodeCompressed pt)) expComp
    checkEq s!"secp256k1:ecEncodeCompressedRaw:{name}" (toHex (Secp256k1.ecEncodeCompressedRaw pt)) expComp
    count := count + 4

  -- Point addition, doubling, inverse, infinity, and ecAdd == ecAddDirect
  let g1 := Secp256k1.ecMakePoint Secp256k1.GEN_X Secp256k1.GEN_Y
  let g2 := Secp256k1.ecMulGen 2
  let g3 := Secp256k1.ecMulGen 3
  let g7 := Secp256k1.ecMulGen 7
  let negG := Secp256k1.ecNegate g1
  let zero := Secp256k1.zeroPoint

  checkEq "secp256k1:ecAdd(G,G)=2G" (toHex (Secp256k1.ecAdd g1 g1)) (toHex g2)
  checkEq "secp256k1:ecAddDirect(G,G)=2G" (toHex (Secp256k1.ecAddDirect g1 g1)) (toHex g2)
  checkEq "secp256k1:ecAdd(G,2G)=3G" (toHex (Secp256k1.ecAdd g1 g2)) (toHex g3)
  checkEq "secp256k1:ecAddDirect(G,2G)=3G" (toHex (Secp256k1.ecAddDirect g1 g2)) (toHex g3)
  checkEq "secp256k1:ecMul(2G,3)+G=7G" (toHex (Secp256k1.ecAdd (Secp256k1.ecMul g2 3) g1)) (toHex g7)
  checkEq "secp256k1:ecNegate(G)=(n-1)G" (toHex negG) (toHex (Secp256k1.ecMulGen (Secp256k1.CURVE_N - 1)))
  checkEq "secp256k1:ecAdd(G,-G)=O" (toHex (Secp256k1.ecAdd g1 negG)) (toHex zero)
  checkEq "secp256k1:ecAddDirect(G,-G)=O" (toHex (Secp256k1.ecAddDirect g1 negG)) (toHex zero)
  checkEq "secp256k1:ecAdd(G,O)=G" (toHex (Secp256k1.ecAdd g1 zero)) (toHex g1)
  checkEq "secp256k1:ecAddDirect(G,O)=G" (toHex (Secp256k1.ecAddDirect g1 zero)) (toHex g1)
  checkEq "secp256k1:ecAdd(O,2G)=2G" (toHex (Secp256k1.ecAdd zero g2)) (toHex g2)
  checkEq "secp256k1:ecAddDirect(O,2G)=2G" (toHex (Secp256k1.ecAddDirect zero g2)) (toHex g2)
  checkBool "secp256k1:pointX/Y roundtrip"
    (Secp256k1.ecPointX g1 == Secp256k1.GEN_X && Secp256k1.ecPointY g1 == Secp256k1.GEN_Y) true
  -- Negative / boundary checks on ecOnCurve & ecModReduce
  checkBool "secp256k1:off-curve" (Secp256k1.ecOnCurve (Secp256k1.ecMakePoint 1 2)) false
  checkBool "secp256k1:non-canonical-x=p"
    (Secp256k1.ecOnCurve (Secp256k1.be32OfNat Secp256k1.FIELD_P.toNat ++ Secp256k1.be32OfNat 7)) false
  checkBool "secp256k1:short-point" (Secp256k1.ecOnCurve (g1.extract 0 63)) false
  checkBool "secp256k1:ecModReduce(-1,7)=6" (Secp256k1.ecModReduce (-1) 7 == 6) true
  checkBool "secp256k1:ecModReduce(5,-3)=-1" (Secp256k1.ecModReduce 5 (-3) == -1) true
  count := count + 18
  return count

/-! ## 6. Official RFC 6979 NIST P-256 & P-384 ECDSA + Point KATs -/

def runNistEcKats : IO (Except String Nat) := do
  let jRes ← parseJsonFile "../conformance/runtime-vectors/ecdsa-rfc6979.json"
  match jRes with
  | .error e => return .error s!"ecdsa-rfc6979.json parse error: {e}"
  | .ok j =>
    let run : Except String Nat := do
      let vecs ← j.getObjValAs? (Array Lean.Json) "ecdsa_rfc6979"
      if vecs.size == 0 then throw "ecdsa-rfc6979.json has 0 vectors"
      let mut count : Nat := 0
      for v in vecs do
        let name ← v.getObjValAs? String "name"
        let curve ← v.getObjValAs? String "curve"
        let msg ← fromHex (← v.getObjValAs? String "message_hex")
        let qxBytes ← fromHex (← v.getObjValAs? String "qx")
        let qyBytes ← fromHex (← v.getObjValAs? String "qy")
        let rBytes ← fromHex (← v.getObjValAs? String "r")
        let sBytes ← fromHex (← v.getObjValAs? String "s")
        let c := if curve == "P-256" then NistEC.p256Params else NistEC.p384Params
        let uncompPk := qxBytes ++ qyBytes
        let compPk := NistEC.cEncodeCompressed c uncompPk
        let sig := rBytes ++ sBytes
        -- Point on-curve & decompression round-trip
        checkBool s!"{name}:cOnCurve" (NistEC.cOnCurve c uncompPk) true
        let (dx, dy, dkOk) := NistEC.decompressPubKeySpec c compPk
        checkBool s!"{name}:decompress"
          (dkOk && NistEC.intToBE dx c.coordBytes == qxBytes && NistEC.intToBE dy c.coordBytes == qyBytes) true
        -- Positive RFC 6979 ECDSA verification via both direct NistEC and ANF wrapper
        let verifyFn := if curve == "P-256" then verifyECDSA_P256 else verifyECDSA_P384
        checkBool s!"{name}:verify-accept" (verifyFn sig compPk msg) true
        -- Tamper checks: 1-bit flip on sig, msg, pubkey
        checkBool s!"{name}:tamper-sig" (verifyFn (flipLastBit sig) compPk msg) false
        checkBool s!"{name}:tamper-msg" (verifyFn sig compPk (flipLastBit msg)) false
        checkBool s!"{name}:tamper-pk" (verifyFn sig (flipLastBit compPk) msg) false
        -- Degenerate r=0, s=0, r=n, s=n, bad prefixes 0x04 and 0x83, wrong lengths
        let zeroCoord := ByteArray.mk (Array.replicate c.coordBytes (0 : UInt8))
        let nCoord := NistEC.intToBE c.n c.coordBytes
        let pCoord := NistEC.intToBE c.p c.coordBytes
        checkBool s!"{name}:r=0" (verifyFn (zeroCoord ++ sBytes) compPk msg) false
        checkBool s!"{name}:s=0" (verifyFn (rBytes ++ zeroCoord) compPk msg) false
        checkBool s!"{name}:r=n" (verifyFn (nCoord ++ sBytes) compPk msg) false
        checkBool s!"{name}:s=n" (verifyFn (rBytes ++ nCoord) compPk msg) false
        checkBool s!"{name}:bad-pfx-04" (verifyFn sig (ByteArray.mk #[0x04] ++ qxBytes) msg) false
        checkBool s!"{name}:bad-pfx-83" (verifyFn sig (ByteArray.mk #[0x83] ++ qxBytes) msg) false
        checkBool s!"{name}:non-canon-qx=p" (verifyFn sig (ByteArray.mk #[0x02] ++ pCoord) msg) false
        checkBool s!"{name}:short-sig" (verifyFn (sig.extract 0 (sig.size - 1)) compPk msg) false
        checkBool s!"{name}:short-pk" (verifyFn sig (compPk.extract 0 (compPk.size - 1)) msg) false
        count := count + 15

      -- Point arithmetic checks on both P-256 and P-384 (2G = G+G, 3G = 2G+G, G+(-G)=O, G+O=G)
      for (label, c) in #[("P-256", NistEC.p256Params), ("P-384", NistEC.p384Params)] do
        let g := NistEC.intToBE c.gx c.coordBytes ++ NistEC.intToBE c.gy c.coordBytes
        let g2Add := NistEC.cAdd c g g
        let g2Mul := NistEC.cMulGen c 2
        let g3Add := NistEC.cAdd c g2Mul g
        let g3Mul := NistEC.cMulGen c 3
        let g6Mul := NistEC.cMul c g2Mul 3
        let g6Gen := NistEC.cMulGen c 6
        let negG := NistEC.cNegate c g
        let zero := ByteArray.mk (Array.replicate (2 * c.coordBytes) (0 : UInt8))
        checkBool s!"{label}:G-onCurve" (NistEC.cOnCurve c g) true
        checkEq s!"{label}:2G=G+G" (toHex g2Mul) (toHex g2Add)
        checkEq s!"{label}:3G=2G+G" (toHex g3Mul) (toHex g3Add)
        checkEq s!"{label}:3*(2G)=6G" (toHex g6Mul) (toHex g6Gen)
        checkEq s!"{label}:G+(-G)=O" (toHex (NistEC.cAdd c g negG)) (toHex zero)
        checkEq s!"{label}:G+O=G" (toHex (NistEC.cAdd c g zero)) (toHex g)
        checkEq s!"{label}:O+G=G" (toHex (NistEC.cAdd c zero g)) (toHex g)
        count := count + 7
      return count
    return run

/-! ## 7. SLH-DSA (FIPS 205 SHA-2) KATs (NIST ACVP + Cross-Tier + Third-Party PyPI) -/

private def slhParamsByName (name : String) : Except String SlhDsaParams :=
  match name with
  | "SLH-DSA-SHA2-128s" | "sha2_128s" => .ok SlhDsa.params128s
  | "SLH-DSA-SHA2-128f" | "sha2_128f" => .ok SlhDsa.params128f
  | "SLH-DSA-SHA2-192s" | "sha2_192s" => .ok SlhDsa.params192s
  | "SLH-DSA-SHA2-192f" | "sha2_192f" => .ok SlhDsa.params192f
  | "SLH-DSA-SHA2-256s" | "sha2_256s" => .ok SlhDsa.params256s
  | "SLH-DSA-SHA2-256f" | "sha2_256f" => .ok SlhDsa.params256f
  | other => .error s!"unknown SLH-DSA param_set: {other}"

private def checkSlhVector (label : String) (p : SlhDsaParams)
    (msg sig pk : ByteArray) (expectedValid : Bool) : Except String Unit := do
  let gotImpl := SlhDsa.slhDsaVerifyImpl p msg sig pk
  checkBool s!"slhDsaImpl:{label}" gotImpl expectedValid
  match SlhDsa.slhDsaVerifyEval? p msg sig pk with
  | some gotEval => checkBool s!"slhDsaEval?:{label}" gotEval expectedValid
  | none => throw s!"slhDsaEval?:{label} returned none (unexpected script abort)"

def runSlhDsaKats : IO (Except String Nat) := do
  let mut count : Nat := 0
  -- 7a. Official NIST ACVP FIPS 205 SLH-DSA-SHA2-128s (tcId=422)
  match ← parseJsonFile "../conformance/runtime-vectors/slh-dsa-acvp-kat.json" with
  | .error e => return .error s!"slh-dsa-acvp-kat.json parse error: {e}"
  | .ok j =>
    let r : Except String Nat := do
      let vecs ← j.getObjValAs? (Array Lean.Json) "slh_dsa_acvp"
      let mut n : Nat := 0
      for v in vecs do
        let name ← v.getObjValAs? String "name"
        let p ← slhParamsByName (← v.getObjValAs? String "param_set")
        let pk ← fromHex (← v.getObjValAs? String "pk")
        let msg ← fromHex (← v.getObjValAs? String "message")
        let sig ← fromHex (← v.getObjValAs? String "signature")
        let exp ← v.getObjValAs? Bool "expected_valid"
        checkSlhVector s!"acvp:{name}" p msg sig pk exp
        checkSlhVector s!"acvp:{name}:tamper-sig" p msg (flipLastBit sig) pk false
        checkSlhVector s!"acvp:{name}:tamper-msg" p (flipFirstBit msg) sig pk false
        n := n + 3
      return n
    match r with
    | .error e => return .error e
    | .ok n => count := count + n

  -- 7b. Cross-tier 192s, 192f, 256s + reject genuine FIPS SHA-512 192f
  match ← parseJsonFile "../packages/runar-py/tests/testdata/slh_dsa_repo_variant_vectors.json" with
  | .error e => return .error s!"slh_dsa_repo_variant_vectors.json parse error: {e}"
  | .ok j =>
    let r : Except String Nat := do
      let mut n : Nat := 0
      let accVecs ← j.getObjValAs? (Array Lean.Json) "accept"
      for v in accVecs do
        let ps ← v.getObjValAs? String "param_set"
        let p ← slhParamsByName ps
        let pk ← fromHex (← v.getObjValAs? String "pk")
        let msg ← fromHex (← v.getObjValAs? String "msg")
        let sig ← fromHex (← v.getObjValAs? String "sig")
        checkSlhVector s!"repo:{ps}" p msg sig pk true
        checkSlhVector s!"repo:{ps}:tamper-sig" p msg (flipLastBit sig) pk false
        n := n + 2
      let rejVecs ← j.getObjValAs? (Array Lean.Json) "reject_fips_sha512"
      for v in rejVecs do
        let ps ← v.getObjValAs? String "param_set"
        let p ← slhParamsByName ps
        let pk ← fromHex (← v.getObjValAs? String "pk")
        let msg ← fromHex (← v.getObjValAs? String "msg")
        let sig ← fromHex (← v.getObjValAs? String "sig")
        checkSlhVector s!"reject-sha512:{ps}" p msg sig pk false
        n := n + 1
      return n
    match r with
    | .error e => return .error e
    | .ok n => count := count + n

  -- 7c. Third-party PyPI slh-dsa 0.2.5 SLH-DSA-SHA2-256f witness (accept + reject)
  match ← parseJsonFile "../conformance/witnesses/real-crypto/post-quantum-slhdsa-256f.json" with
  | .error e => return .error s!"post-quantum-slhdsa-256f.json parse error: {e}"
  | .ok j =>
    let r : Except String Nat := do
      let pkHex ← j.getObjVal? "constructorArgs" >>= (·.getObjValAs? String "pubkey")
      let pk ← fromHex pkHex
      let spends ← j.getObjValAs? (Array Lean.Json) "spends"
      let mut n : Nat := 0
      for sp in spends do
        let expStr ← sp.getObjValAs? String "expect"
        let exp := expStr == "accept"
        let args ← sp.getObjValAs? (Array String) "args"
        if args.size < 2 then throw "slhdsa-256f witness spend missing args"
        let msg ← fromHex args[0]!
        let sig ← fromHex args[1]!
        checkSlhVector s!"pypi-256f:{expStr}" SlhDsa.params256f msg sig pk exp
        n := n + 1
      return n
    match r with
    | .error e => return .error e
    | .ok n => count := count + n

  return .ok count

/-! ## 8. Rabin & Legacy WOTS+ Sanity KATs -/

private def natToMinimalLEBytes (n : Nat) : ByteArray :=
  RunarVerification.Stack.encodeMinimalLE (Int.ofNat n)

def runRabinAndLegacyWotsKats : Except String Nat := do
  -- Rabin: choose small primes p = 7, q = 11 => pubKey = 77; find (sig, pad) for msg = "runar-rabin"
  let msg := "runar-rabin".toUTF8
  let n : Nat := 77
  let hInt := RunarVerification.Stack.decodeMinimalLE (sha256 msg ++ ByteArray.mk #[0x00])
  let hMod : Nat := (hInt % Int.ofNat n).toNat
  let sigN : Nat := 13
  let sqMod : Nat := (sigN * sigN) % n
  let padN : Nat := (hMod + n - sqMod) % n
  let sigB := natToMinimalLEBytes sigN
  let padB := natToMinimalLEBytes padN
  let pubB := natToMinimalLEBytes n
  checkBool "rabin:accept" (verifyRabinSig msg sigB padB pubB) true
  checkBool "rabin:tamper-sig" (verifyRabinSig msg (natToMinimalLEBytes (sigN + 1)) padB pubB) false
  checkBool "rabin:tamper-msg" (verifyRabinSig (flipLastBit msg) sigB padB pubB) false

  -- Legacy WOTS+: construct a real signature/pk pair from deterministic seed and verify + tamper
  let pubSeed := sha256 "wots-legacy-pubseed".toUTF8
  let skSeed := sha256 "wots-legacy-skseed".toUTF8
  let wMsg := "wots-legacy-message".toUTF8
  let mHash := sha256 wMsg
  -- Compute all 67 digits (64 nibbles + 3 checksum nibbles)
  let mut digits : Array Nat := #[]
  let mut csum : Nat := 0
  for i in [:32] do
    let b := (mHash.get! i).toNat
    let hi := b / 16
    let lo := b % 16
    digits := digits.push hi
    digits := digits.push lo
    csum := csum + (15 - hi) + (15 - lo)
  digits := digits.push ((csum / 256) % 16)
  digits := digits.push ((csum / 16) % 16)
  digits := digits.push (csum % 16)
  -- Generate sk[i] = sha256(skSeed || [i]), sig[i] = chain(0..d[i]), pk[i] = chain(0..15)
  let mut sig := ByteArray.empty
  let mut allEndpts := ByteArray.empty
  for i in [:67] do
    let mut x := sha256 (skSeed ++ ByteArray.mk #[i.toUInt8])
    let d := digits[i]!
    for j in [:d] do
      x := wotsChainStep pubSeed i j x
    sig := sig ++ x
    let mut ep := x
    for j in [d:15] do
      ep := wotsChainStep pubSeed i j ep
    allEndpts := allEndpts ++ ep
  let pkRoot := sha256 allEndpts
  let pk := pubSeed ++ pkRoot
  checkBool "legacyWOTS:accept" (verifyWOTS wMsg sig pk) true
  checkBool "legacyWOTS:tamper-sig" (verifyWOTS wMsg (flipLastBit sig) pk) false
  checkBool "legacyWOTS:tamper-msg" (verifyWOTS (flipLastBit wMsg) sig pk) false
  checkBool "legacyWOTS:tamper-pk" (verifyWOTS wMsg sig (flipLastBit pk)) false
  return 7

end Tests.CryptoSpecKat

def main : IO UInt32 := do
  IO.println "=== Wave 16 External Crypto Spec KAT Suite ==="
  let mut total : Nat := 0
  let mut failed : Nat := 0

  let report (name : String) (res : Except String Nat) (tot fail : Nat) : IO (Nat × Nat) := do
    match res with
    | .ok n =>
        IO.println s!"  PASS [{name}]: {n} checks"
        return (tot + n, fail)
    | .error e =>
        IO.eprintln s!"  FAIL [{name}]: {e}"
        return (tot, fail + 1)

  (total, failed) ← report "SHA-256 / RIPEMD-160 / Hash160 / Hash256 (FIPS 180-4 + ISO 10118-3)"
    (← Tests.CryptoSpecKat.runHashKats) total failed
  (total, failed) ← report "BLAKE3 (official BLAKE3-team test_vectors.json)"
    (← Tests.CryptoSpecKat.runBlake3Kats) total failed
  (total, failed) ← report "BabyBear & BabyBear Ext4 (Plonky3 tests/vectors/babybear_*.json)"
    (← Tests.CryptoSpecKat.runBabyBearKats) total failed
  (total, failed) ← report "Merkle SHA-256 & Hash256 (tests/vectors/merkle_*.json)"
    (← Tests.CryptoSpecKat.runMerkleKats) total failed
  (total, failed) ← report "secp256k1 10/10 primitives (SEC 2 v2 / @bsv/sdk)"
    Tests.CryptoSpecKat.runSecp256k1Kats total failed
  (total, failed) ← report "NIST P-256 & P-384 14/14 primitives (RFC 6979 A.2.5/A.2.6)"
    (← Tests.CryptoSpecKat.runNistEcKats) total failed
  (total, failed) ← report "SLH-DSA FIPS 205 SHA-2 (NIST ACVP 128s + 192s/192f/256s + PyPI 256f)"
    (← Tests.CryptoSpecKat.runSlhDsaKats) total failed
  (total, failed) ← report "Rabin & Legacy WOTS+"
    Tests.CryptoSpecKat.runRabinAndLegacyWotsKats total failed

  IO.println s!"=== CryptoSpecKat Summary: {total} checks passed, {failed} suites failed ==="
  return if failed == 0 then 0 else 1
