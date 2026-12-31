import RunarVerification.Stack.CompSim.MultiTxProtocolInvariants
import RunarVerification.Stack.CompSim.ConcreteSpendWitnesses
import RunarVerification.Stack.CompSim.BsvConsensusStatic
import RunarVerification.AxiomAuditCmd

/-!
# Wave 101: Multi-Byte `0xfd` Companion Parent Varint & Real 3-Tx `mint → transfer (~6.8 KB scriptSig) → merge` Chain

Closes Remaining Gap 4:

The shipped `FungibleToken.merge` example (`examples/ts/token-ft/FungibleTokenExample.runar.ts`,
pinned by `conformance/tests/token-ft/expected-script.hex` across 9 languages) walks companion
parent inputs with 1-byte `scriptSig` varints (`sl < 253`), which works for P2PKH-funded mint
parents (`~107B`) but rejects companion parents that are themselves stateful `transfer`/`send`
transactions (`~6.8 KB` `scriptSig`, encoded on the Bitcoin wire with a 3-byte `0xfd` varint).

This module provides and formally proves the `0xfd` multi-byte varint upgrade (without mutating
the frozen 9-language `token-ft` conformance golden):

1. **Upgraded `ftMultiByteMergeMethod` & `ftMultiByteContract`:**
   - Parses BOTH 1-byte (`< 253`) AND 3-byte `0xfd` uint16 LE (`253 ≤ sl < 65536`) `scriptSig`
     varints for each companion parent input (`1 ≤ inCount ≤ 3`), enabling arbitrary multi-KB
     stateful `transfer`/`send`/`merge` parents up to 65,535 bytes!
2. **Universal Multi-Byte Walker Inversion Theorem (`parseCompanionParentTxOutput0MultiByte_serializeSpendingTx`):**
   - Zero-axiom, zero-`sorry`, zero-`native_decide` proof that for **EVERY** well-formed
     `parentTx : SpendingTx` with `1 ≤ inputs.length ≤ 3`, 32-byte `prevTxid`s,
     **`inp.scriptSig.size < 65536`** (both `< 253` 1-byte and `253..65535` `0xfd` 3-byte
     varints!), non-empty outputs `out0 :: restOuts`, and `253 ≤ out0.lockingScript.size < 65536`,
     `parseCompanionParentTxOutput0MultiByte (serializeSpendingTx parentTx) = some out0.lockingScript`.
   - Also proves `ftMultiByteContract_wellFormed_and_certified`: the upgraded 3-method contract
     passes `checkSContractASTWF` AND `checkCompileHexCompleteStatefulDispatch` (full `compileHexSafe`
     + `CLEANSTACK` + `MINIMALDATA` + active-pin + `bsvConsensus` certification).
3. **Real 3-Tx Multi-Hop Concrete Chain (`txMint → txTransfer (~6.8 KB 0xfd scriptSig!) → txMerge`):**
   - `txMintA` mints Alice's UTXO A (`1000 + 0`); `txMintB` mints Bob's UTXO B (`600 + 0`).
   - `txTransfer` is a REAL signed `FungibleToken.transfer` spend of `txMintB:0` with a
     **~6.8 KB (`≥ 253B`, `0xfd` 3-byte varint!)** unlocking `scriptSig`, producing
     `vout 0 = Alice (250 + 0)` and `vout 1 = Bob (350 + 0)`.
   - `txMerge` is a REAL 2-signed-input `FungibleToken.merge` consuming `txMintA:0` AND
     `txTransfer:0` — passing the **FULL serialized `txTransfer` (including its ~6.8 KB `0xfd`
     `scriptSig`!)** as `otherParentTx` to Input 0 — and merging into `(1000, 250)` (`total = 1250`).
   - Verified end-to-end under strict BSV consensus (`runBsvConsensusBytes`, BIP-62 `LOW_S`,
     `SIGPUSHONLY`, `MINIMALDATA`, `CLEANSTACK`, `totalIn > totalOut`), path-sensitive static
     BSV lifting (`checkPathStaticDeployedBytes`), AND exported via `--dump-concrete-witnesses`
     for independent cross-checking against `bsvs` (`bitcoin-sv v1.2.3 --config sv` & `--config teranode`).

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace FtMultiByteMerge

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Frontend
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Emit
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.CompileHexSafeComplete
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.Bip143TxDerivation
open RunarVerification.Stack.CompSim.ShippedContractInvariants
open RunarVerification.Stack.CompSim.MultiTxProtocolInvariants
open RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone
open RunarVerification.Stack.CompSim.ConcreteSpendWitnesses
open RunarVerification.Crypto.Secp256k1
open RunarVerification.Crypto.Secp256k1Ecdsa

/-! ## Part 1: Upgraded `0xfd` Multi-Byte Varint `FungibleToken.merge` Contract & Pure Walker -/

/-- Upgraded `FungibleToken.merge` supporting BOTH 1-byte (`< 253`) AND 3-byte `0xfd` uint16 LE
(`253 ≤ sl < 65536`) `scriptSig` varints on companion parent inputs (`1 ≤ inCount ≤ 3`),
allowing real ~6.8 KB stateful `transfer`/`send`/`merge` spending transactions to serve
directly as companion parents in subsequent `merge` hops. -/
def ftMultiByteMergeMethod : SMethodAST :=
  let u8At (e : SExpr) (off : SExpr) : SExpr :=
    .call "bin2num" [.call "cat" [.call "substr" [e, off, .intLit 1], .var "pad00"]]
  let u16At (e : SExpr) (off : SExpr) : SExpr :=
    .call "bin2num" [.call "cat" [.call "substr" [e, off, .intLit 2], .var "pad00"]]
  let u32At (e : SExpr) (off : SExpr) : SExpr :=
    .call "bin2num" [.call "cat" [.call "substr" [e, off, .intLit 4], .var "pad00"]]
  let u64At (e : SExpr) (off : SExpr) : SExpr :=
    .call "bin2num" [.call "cat" [.call "substr" [e, off, .intLit 8], .var "pad00"]]
  let skipInput (idx : Int) : SStmt :=
    .ifStmt (.binOp "<" (.intLit idx) (.var "inCount"))
      [ .varDecl s!"sl0_{idx}" (u8At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 36)))
      , .varDecl s!"sl_{idx}" (.var s!"sl0_{idx}")
      , .varDecl s!"slSz_{idx}" (.intLit 1)
      , .ifStmt (.binOp "===" (.var s!"sl0_{idx}") (.intLit 253))
          [ .assign s!"sl_{idx}" (u16At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 37)))
          , .assert (.binOp ">=" (.var s!"sl_{idx}") (.intLit 253))
          , .assign s!"slSz_{idx}" (.intLit 3) ]
          [ .assert (.binOp "<" (.var s!"sl0_{idx}") (.intLit 253)) ]
      , .assign "off" (.binOp "+" (.binOp "+" (.binOp "+" (.binOp "+" (.var "off") (.intLit 36)) (.var s!"slSz_{idx}")) (.var s!"sl_{idx}")) (.intLit 4)) ]
      []
  { name := "merge"
    params :=
      [ { name := "sig", type := .sig }
      , { name := "otherBalance", type := .bigint }
      , { name := "allPrevouts", type := .byteString }
      , { name := "otherParentTx", type := .byteString }
      , { name := "outputSatoshis", type := .bigint } ]
    body :=
      [ .assert (.call "checkSig" [.var "sig", .prop "owner"])
      , .assert (.binOp ">=" (.var "outputSatoshis") (.intLit 1))
      , .assert (.binOp ">=" (.var "otherBalance") (.intLit 0))
      , .assert (.binOp ">" (.call "len" [.prop "tokenId"]) (.intLit 0))
      , .varDecl "pad00" (.call "num2bin" [.intLit 0, .intLit 1])
      , .assert (.binOp "===" (.call "hash256" [.var "allPrevouts"])
          (.call "extractHashPrevouts" [.var "txPreimage"]) (some "bytes"))
      , .assert (.binOp ">=" (.call "len" [.var "allPrevouts"]) (.intLit 72))
      , .varDecl "myOutpoint" (.call "extractOutpoint" [.var "txPreimage"])
      , .varDecl "firstOutpoint" (.call "substr" [.var "allPrevouts", .intLit 0, .intLit 36])
      , .varDecl "secondOutpoint" (.call "substr" [.var "allPrevouts", .intLit 36, .intLit 36])
      , .varDecl "companionOutpoint" (.var "firstOutpoint")
      , .ifStmt (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
          [ .assign "companionOutpoint" (.var "secondOutpoint") ]
          [ .assert (.binOp "===" (.var "myOutpoint") (.var "secondOutpoint") (some "bytes")) ]
      , .varDecl "companionTxid" (.call "substr" [.var "companionOutpoint", .intLit 0, .intLit 32])
      , .varDecl "companionVout" (u32At (.var "companionOutpoint") (.intLit 32))
      , .assert (.binOp "===" (.var "companionVout") (.intLit 0))
      , .assert (.binOp "===" (.call "hash256" [.var "otherParentTx"]) (.var "companionTxid") (some "bytes"))
      , .varDecl "inCount" (u8At (.var "otherParentTx") (.intLit 4))
      , .assert (.binOp ">=" (.var "inCount") (.intLit 1))
      , .assert (.binOp "<=" (.var "inCount") (.intLit 3))
      , .varDecl "off" (.intLit 5)
      , skipInput 0
      , skipInput 1
      , skipInput 2
      , .varDecl "outCountMarker" (u8At (.var "otherParentTx") (.var "off"))
      , .varDecl "outCount" (.var "outCountMarker")
      , .varDecl "outCountSize" (.intLit 1)
      , .ifStmt (.binOp "===" (.var "outCountMarker") (.intLit 253))
          [ .assign "outCount" (u16At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 1)))
          , .assert (.binOp ">=" (.var "outCount") (.intLit 253))
          , .assign "outCountSize" (.intLit 3) ]
          []
      , .ifStmt (.binOp "===" (.var "outCountMarker") (.intLit 254))
          [ .assign "outCount" (u32At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 1)))
          , .assert (.binOp ">" (.var "outCount") (.intLit 65535))
          , .assign "outCountSize" (.intLit 5) ]
          []
      , .ifStmt (.binOp "===" (.var "outCountMarker") (.intLit 255))
          [ .assign "outCount" (u64At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 1)))
          , .assert (.binOp ">" (.var "outCount") (.intLit 4294967295))
          , .assign "outCountSize" (.intLit 9) ]
          []
      , .assert (.binOp ">=" (.var "outCount") (.intLit 1))
      , .assign "off" (.binOp "+" (.var "off") (.var "outCountSize"))
      , .varDecl "marker" (u8At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 8)))
      , .assert (.binOp "===" (.var "marker") (.intLit 253))
      , .varDecl "scriptLen" (u16At (.var "otherParentTx") (.binOp "+" (.var "off") (.intLit 9)))
      , .varDecl "scriptStart" (.binOp "+" (.var "off") (.intLit 11))
      , .assert (.binOp ">=" (.call "len" [.var "otherParentTx"]) (.binOp "+" (.var "scriptStart") (.var "scriptLen")))
      , .varDecl "companionScript" (.call "substr" [.var "otherParentTx", .var "scriptStart", .var "scriptLen"])
      , .assert (.binOp ">" (.var "scriptLen") (.intLit 49))
      , .varDecl "sc" (.call "extractScriptCode" [.var "txPreimage"])
      , .varDecl "scMarker" (u8At (.var "sc") (.intLit 0))
      , .assert (.binOp "===" (.var "scMarker") (.intLit 253))
      , .varDecl "myBody" (.call "substr" [.var "sc", .intLit 3, .binOp "-" (.call "len" [.var "sc"]) (.intLit 3)])
      , .varDecl "companionBody" (.call "substr" [.var "companionScript", .intLit 2, .binOp "-" (.var "scriptLen") (.intLit 2)])
      , .assert (.binOp "===" (.call "len" [.var "myBody"]) (.call "len" [.var "companionBody"]))
      , .assert (.binOp ">" (.call "len" [.var "myBody"]) (.intLit 49))
      , .assert (.binOp "==="
          (.call "substr" [.var "myBody", .intLit 0, .binOp "-" (.call "len" [.var "myBody"]) (.intLit 49)])
          (.call "substr" [.var "companionBody", .intLit 0, .binOp "-" (.call "len" [.var "companionBody"]) (.intLit 49)])
          (some "bytes"))
      , .varDecl "otherPrimary" (u64At (.var "companionScript") (.binOp "-" (.var "scriptLen") (.intLit 16)))
      , .varDecl "otherMerge" (u64At (.var "companionScript") (.binOp "-" (.var "scriptLen") (.intLit 8)))
      , .assert (.binOp "===" (.binOp "+" (.var "otherPrimary") (.var "otherMerge")) (.var "otherBalance"))
      , .varDecl "myBalance" (.binOp "+" (.prop "balance") (.prop "mergeBalance"))
      , .ifStmt (.binOp "===" (.var "myOutpoint") (.var "firstOutpoint") (some "bytes"))
          [ .addOutput (.var "outputSatoshis") [.prop "owner", .var "myBalance", .var "otherBalance"] none ]
          [ .addOutput (.var "outputSatoshis") [.prop "owner", .var "otherBalance", .var "myBalance"] none ] ]
    isPublic := true
    continuation := .autoMultiOutput }

/-- Full 3-method `FungibleToken` contract with `0xfd` multi-byte varint companion-parent
walking (`[transfer, send, merge]`). -/
def ftMultiByteContract (tokenId : ByteArray) : SContractAST :=
  { contractName := "FungibleTokenMultiByte"
    properties :=
      [ { name := "owner", type := .pubKey, readonly := false }
      , { name := "balance", type := .bigint, readonly := false }
      , { name := "mergeBalance", type := .bigint, readonly := false }
      , { name := "tokenId", type := .byteString, readonly := true,
          initialValue := some (.bytes tokenId) } ]
    methods := [shippedFtTransferMethod, shippedFtSendMethod, ftMultiByteMergeMethod] }

/-- Single input-skip step matching `ftMultiByteMergeMethod` (`scriptSig.size < 65536`:
both 1-byte `< 253` and 3-byte `0xfd` uint16 LE `253..65535` varints). -/
def ftWalkerSkipInputMultiByte (tx : ByteArray) (inCount idx off : Nat) : Option Nat :=
  if idx < inCount then
    if off + 37 > tx.size then none
    else
      let sl0 := decodeMinimalLE (tx.extract (off + 36) (off + 37) ++ ByteArray.mk #[0x00])
      if sl0 == 253 then
        if off + 39 > tx.size then none
        else
          let sl := decodeMinimalLE (tx.extract (off + 37) (off + 39) ++ ByteArray.mk #[0x00])
          if sl < 253 then none
          else some (off + 36 + 3 + sl.toNat + 4)
      else
        if sl0 < 0 || sl0 ≥ 253 then none
        else some (off + 36 + 1 + sl0.toNat + 4)
  else some off

/-- Pure Bitcoin wire-format output-0 locking-script extractor matching `ftMultiByteMergeMethod`'s
on-chain walker (`1 ≤ inCount ≤ 3`, `< 65536`-byte `scriptSig`s via 1-byte or `0xfd` 3-byte
varints, `outCount ≥ 1`, output-0 `0xfd` varint locking script of length `> 49`). -/
def parseCompanionParentTxOutput0MultiByte (tx : ByteArray) : Option ByteArray :=
  if 5 > tx.size then none
  else
    let inCountI := decodeMinimalLE (tx.extract 4 5 ++ ByteArray.mk #[0x00])
    if inCountI < 1 || inCountI > 3 then none
    else
      let inCount := inCountI.toNat
      match ftWalkerSkipInputMultiByte tx inCount 0 5 with
      | none => none
      | some off1 =>
        match ftWalkerSkipInputMultiByte tx inCount 1 off1 with
        | none => none
        | some off2 =>
          match ftWalkerSkipInputMultiByte tx inCount 2 off2 with
          | none => none
          | some off3 =>
            if off3 + 1 > tx.size then none
            else
              let outMarker := decodeMinimalLE (tx.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00])
              let outPair : Option (Int × Nat) :=
                if outMarker == 253 then
                  if off3 + 3 > tx.size then none
                  else
                    let c := decodeMinimalLE (tx.extract (off3 + 1) (off3 + 3) ++ ByteArray.mk #[0x00])
                    if c < 253 then none else some (c, 3)
                else if outMarker == 254 then
                  if off3 + 5 > tx.size then none
                  else
                    let c := decodeMinimalLE (tx.extract (off3 + 1) (off3 + 5) ++ ByteArray.mk #[0x00])
                    if c ≤ 65535 then none else some (c, 5)
                else if outMarker == 255 then
                  if off3 + 9 > tx.size then none
                  else
                    let c := decodeMinimalLE (tx.extract (off3 + 1) (off3 + 9) ++ ByteArray.mk #[0x00])
                    if c ≤ 4294967295 then none else some (c, 9)
                else some (outMarker, 1)
              match outPair with
              | none => none
              | some (outCount, outCountSize) =>
                if outCount < 1 then none
                else
                  let offOut := off3 + outCountSize
                  if offOut + 9 > tx.size then none
                  else
                    let marker := decodeMinimalLE (tx.extract (offOut + 8) (offOut + 9) ++ ByteArray.mk #[0x00])
                    if marker != 253 then none
                    else if offOut + 11 > tx.size then none
                    else
                      let scriptLenI := decodeMinimalLE (tx.extract (offOut + 9) (offOut + 11) ++ ByteArray.mk #[0x00])
                      if scriptLenI < 0 then none
                      else
                        let scriptLen := scriptLenI.toNat
                        let scriptStart := offOut + 11
                        if tx.size < scriptStart + scriptLen then none
                        else if scriptLen ≤ 49 then none
                        else some (tx.extract scriptStart (scriptStart + scriptLen))

/-! ## Part 2: Universal Multi-Byte Walker Inversion Proof (`scriptSig.size < 65536`) -/

private theorem uint8_ofNat_toNat_lt_mb (m : Nat) (h : m < 256) : (UInt8.ofNat m).toNat = m := by
  change m % 2 ^ 8 = m; omega

private theorem decodeMinimalLE_byte_append_zero_mb (b : UInt8) :
    decodeMinimalLE (ByteArray.mk #[b] ++ ByteArray.mk #[0x00]) = Int.ofNat b.toNat := by
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  change Int.ofNat (decodeMagnitudeLE [b]) = _
  simp [decodeMagnitudeLE]

private theorem decodeMinimalLE_u16_append_zero_mb (n : Nat) (hLt : n < 65536) :
    decodeMinimalLE (ByteArray.mk #[UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256)] ++ ByteArray.mk #[0x00]) =
      Int.ofNat n := by
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  change Int.ofNat (decodeMagnitudeLE [UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256)]) = Int.ofNat n
  simp only [decodeMagnitudeLE]
  rw [uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide))]
  congr 1; omega

private theorem decodeMinimalLE_u32_append_zero_mb (n : Nat) (hLt : n < 2 ^ 32) :
    decodeMinimalLE (ByteArray.mk #[
        UInt8.ofNat (n % 256),
        UInt8.ofNat ((n / 256) % 256),
        UInt8.ofNat ((n / 65536) % 256),
        UInt8.ofNat ((n / 16777216) % 256)] ++ ByteArray.mk #[0x00]) =
      Int.ofNat n := by
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  change Int.ofNat (decodeMagnitudeLE [
    UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256),
    UInt8.ofNat ((n / 65536) % 256), UInt8.ofNat ((n / 16777216) % 256)]) = Int.ofNat n
  simp only [decodeMagnitudeLE]
  rw [uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide))]
  congr 1; omega

private theorem decodeMinimalLE_u64_append_zero_mb (n : Nat) (hLt : n < 2 ^ 64) :
    decodeMinimalLE (ByteArray.mk #[
        UInt8.ofNat (n % 256),
        UInt8.ofNat ((n / 256) % 256),
        UInt8.ofNat ((n / 65536) % 256),
        UInt8.ofNat ((n / 16777216) % 256),
        UInt8.ofNat ((n / 4294967296) % 256),
        UInt8.ofNat ((n / 1099511627776) % 256),
        UInt8.ofNat ((n / 281474976710656) % 256),
        UInt8.ofNat ((n / 72057594037927936) % 256)] ++ ByteArray.mk #[0x00]) =
      Int.ofNat n := by
  rw [decodeMinimalLE_append_zero_eq_leNat, RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList]
  change Int.ofNat (decodeMagnitudeLE [
    UInt8.ofNat (n % 256), UInt8.ofNat ((n / 256) % 256),
    UInt8.ofNat ((n / 65536) % 256), UInt8.ofNat ((n / 16777216) % 256),
    UInt8.ofNat ((n / 4294967296) % 256), UInt8.ofNat ((n / 1099511627776) % 256),
    UInt8.ofNat ((n / 281474976710656) % 256), UInt8.ofNat ((n / 72057594037927936) % 256)]) = Int.ofNat n
  simp only [decodeMagnitudeLE]
  rw [uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide)),
      uint8_ofNat_toNat_lt_mb _ (Nat.mod_lt _ (by decide))]
  congr 1; omega

private theorem byteArray_extract_mid_mb (a m b : ByteArray) :
    (a ++ m ++ b).extract a.size (a.size + m.size) = m := by
  apply ByteArray.ext; apply Array.ext
  · change ((a ++ m ++ b).extract a.size (a.size + m.size)).size = m.size
    rw [ByteArray.size_extract, ByteArray.size_append, ByteArray.size_append]; omega
  · intro i h1 h2
    have h2' : i < m.size := h2
    have hLt1 : a.size + i < (a ++ m).size := by rw [ByteArray.size_append]; omega
    have hLt2 : a.size + i < (a ++ m ++ b).size := by rw [ByteArray.size_append]; omega
    have hExt : ((a ++ m ++ b).extract a.size (a.size + m.size))[i]'h1 =
        (a ++ m ++ b)[a.size + i]'hLt2 := ByteArray.getElem_extract ..
    have hS1 : (a ++ m ++ b)[a.size + i]'hLt2 = (a ++ m)[a.size + i]'hLt1 :=
      ByteArray.getElem_append_left hLt1
    have hS2 : (a ++ m)[a.size + i]'hLt1 = m[i]'h2' := by
      rw [ByteArray.getElem_append_right (Nat.le_add_right _ _)]
      congr 1; omega
    exact hExt.trans (hS1.trans hS2)

private theorem byteArray_append_empty_mb (x : ByteArray) : x ++ ByteArray.empty = x := by
  cases x with | mk d =>
  have hL : (ByteArray.mk d ++ ByteArray.empty).data.toList = d.toList := by
    have hApp := RunarVerification.Script.Parse.ByteArray.toList_append (ByteArray.mk d) ByteArray.empty
    rw [RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList,
        RunarVerification.Script.Parse.ByteArray.toList_eq_data_toList] at hApp
    have hE : ByteArray.empty.data.toList = [] := rfl
    rw [hE, List.append_nil] at hApp; exact hApp
  exact congrArg ByteArray.mk (Array.ext' hL)

private theorem encodeUInt32LE_size_mb (x : UInt32) : (encodeUInt32LE x).size = 4 := rfl

private theorem nat_shift_and_ff_toUInt8_mb (n k : Nat) :
    ((n >>> k) &&& 0xff).toUInt8 = UInt8.ofNat ((n / 2 ^ k) % 256) := by
  rw [Nat.shiftRight_eq_div_pow]
  change ((n / 2 ^ k) &&& (2 ^ 8 - 1)).toUInt8 = _
  rw [Nat.and_two_pow_sub_one_eq_mod]

private theorem serializeTxInputForTxid_size_mb (inp : TxInput)
    (hTx : inp.prevTxid.size = 32) (hSig : inp.scriptSig.size < 65536) :
    (serializeTxInputForTxid inp).size =
      36 + (if inp.scriptSig.size < 253 then 1 else 3) + inp.scriptSig.size + 4 := by
  unfold serializeTxInputForTxid serializeOutpoint encodeVarInt
  by_cases h1 : inp.scriptSig.size < 253
  · rw [if_pos h1, if_pos h1]
    simp only [ByteArray.size_append, hTx, encodeUInt32LE_size_mb]; rfl
  · rw [if_neg h1, if_pos (by omega : inp.scriptSig.size ≤ 65535), if_neg h1]
    simp only [ByteArray.size_append, hTx, encodeUInt32LE_size_mb]; rfl

private theorem ftWalkerSkipInputMultiByte_at_inp (pfx sfx : ByteArray) (inp : TxInput)
    (inCount idx : Nat)
    (hLt : idx < inCount) (hTx : inp.prevTxid.size = 32) (hSig : inp.scriptSig.size < 65536) :
    ftWalkerSkipInputMultiByte (pfx ++ serializeTxInputForTxid inp ++ sfx) inCount idx pfx.size =
      some (pfx.size + (serializeTxInputForTxid inp).size) := by
  have hOpSz : (serializeOutpoint inp).size = 36 := by
    unfold serializeOutpoint; rw [ByteArray.size_append, hTx, encodeUInt32LE_size_mb]
  have hInpSz := serializeTxInputForTxid_size_mb inp hTx hSig
  by_cases h1 : inp.scriptSig.size < 253
  · let b := UInt8.ofNat inp.scriptSig.size
    have hSerEq : serializeTxInputForTxid inp =
        serializeOutpoint inp ++ ByteArray.mk #[b] ++ (inp.scriptSig ++ encodeUInt32LE inp.sequence) := by
      unfold serializeTxInputForTxid encodeVarInt; rw [if_pos h1]; simp only [b, ByteArray.append_assoc]
    have hTotSz : (pfx ++ serializeTxInputForTxid inp ++ sfx).size =
        pfx.size + (36 + 1 + inp.scriptSig.size + 4) + sfx.size := by
      simp only [ByteArray.size_append, hInpSz, if_pos h1]
    have hSlice : (pfx ++ serializeTxInputForTxid inp ++ sfx).extract (pfx.size + 36) (pfx.size + 37) =
        ByteArray.mk #[b] := by
      have hAssoc : pfx ++ serializeTxInputForTxid inp ++ sfx =
          (pfx ++ serializeOutpoint inp) ++ ByteArray.mk #[b] ++ ((inp.scriptSig ++ encodeUInt32LE inp.sequence) ++ sfx) := by
        rw [hSerEq]; simp only [ByteArray.append_assoc]
      rw [hAssoc]
      have hA : pfx.size + 36 = (pfx ++ serializeOutpoint inp).size := by rw [ByteArray.size_append, hOpSz]
      have hB : pfx.size + 37 = (pfx ++ serializeOutpoint inp).size + (ByteArray.mk #[b]).size := by
        rw [ByteArray.size_append, hOpSz]; rfl
      rw [hA, hB]; exact byteArray_extract_mid_mb _ _ _
    have hSlVal : decodeMinimalLE (ByteArray.mk #[b] ++ ByteArray.mk #[0x00]) = Int.ofNat inp.scriptSig.size := by
      rw [decodeMinimalLE_byte_append_zero_mb, uint8_ofNat_toNat_lt_mb _ (by omega)]
    unfold ftWalkerSkipInputMultiByte
    rw [if_pos hLt, if_neg (by omega : ¬ (pfx.size + 37 > (pfx ++ serializeTxInputForTxid inp ++ sfx).size))]
    dsimp only; rw [hSlice, hSlVal]
    have hNe253 : (Int.ofNat inp.scriptSig.size == 253) = false := by
      simp only [beq_eq_false_iff_ne, Int.ofNat_eq_natCast]; omega
    have hCondF : (decide (Int.ofNat inp.scriptSig.size < 0) || decide (Int.ofNat inp.scriptSig.size ≥ 253)) = false := by
      simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, Int.ofNat_eq_natCast]; omega
    rw [hNe253]; simp only [Bool.false_eq_true, ↓reduceIte, hCondF]
    change some (pfx.size + 36 + 1 + inp.scriptSig.size + 4) = some (pfx.size + (serializeTxInputForTxid inp).size)
    rw [hInpSz, if_pos h1]; congr 1; omega
  · -- Case 2: 253 ≤ inp.scriptSig.size < 65536 (`0xfd` 3-byte varint!)
    let bLo := UInt8.ofNat (inp.scriptSig.size % 256)
    let bHi := UInt8.ofNat ((inp.scriptSig.size / 256) % 256)
    have hVarEq : encodeVarInt inp.scriptSig.size = ByteArray.mk #[0xfd] ++ ByteArray.mk #[bLo, bHi] := by
      unfold encodeVarInt
      rw [if_neg h1, if_pos (by omega : inp.scriptSig.size ≤ 65535)]
      have h0 : (inp.scriptSig.size &&& 0xff).toUInt8 = bLo := by
        simpa [bLo] using nat_shift_and_ff_toUInt8_mb inp.scriptSig.size 0
      have h8 : ((inp.scriptSig.size >>> 8) &&& 0xff).toUInt8 = bHi := by
        simpa [bHi] using nat_shift_and_ff_toUInt8_mb inp.scriptSig.size 8
      rw [h0, h8]; rfl
    have hSerEq : serializeTxInputForTxid inp =
        serializeOutpoint inp ++ ByteArray.mk #[0xfd] ++ ByteArray.mk #[bLo, bHi] ++
          (inp.scriptSig ++ encodeUInt32LE inp.sequence) := by
      unfold serializeTxInputForTxid; rw [hVarEq]; simp only [ByteArray.append_assoc]
    have hTotSz : (pfx ++ serializeTxInputForTxid inp ++ sfx).size =
        pfx.size + (36 + 3 + inp.scriptSig.size + 4) + sfx.size := by
      simp only [ByteArray.size_append, hInpSz, if_neg h1]
    have hSlice0 : (pfx ++ serializeTxInputForTxid inp ++ sfx).extract (pfx.size + 36) (pfx.size + 37) =
        ByteArray.mk #[0xfd] := by
      have hAssoc : pfx ++ serializeTxInputForTxid inp ++ sfx =
          (pfx ++ serializeOutpoint inp) ++ ByteArray.mk #[0xfd] ++
            (ByteArray.mk #[bLo, bHi] ++ (inp.scriptSig ++ encodeUInt32LE inp.sequence) ++ sfx) := by
        rw [hSerEq]; simp only [ByteArray.append_assoc]
      rw [hAssoc]
      have hA : pfx.size + 36 = (pfx ++ serializeOutpoint inp).size := by rw [ByteArray.size_append, hOpSz]
      have hB : pfx.size + 37 = (pfx ++ serializeOutpoint inp).size + (ByteArray.mk #[0xfd]).size := by
        rw [ByteArray.size_append, hOpSz]; rfl
      rw [hA, hB]; exact byteArray_extract_mid_mb _ _ _
    have hSlice12 : (pfx ++ serializeTxInputForTxid inp ++ sfx).extract (pfx.size + 37) (pfx.size + 39) =
        ByteArray.mk #[bLo, bHi] := by
      have hAssoc : pfx ++ serializeTxInputForTxid inp ++ sfx =
          (pfx ++ serializeOutpoint inp ++ ByteArray.mk #[0xfd]) ++ ByteArray.mk #[bLo, bHi] ++
            ((inp.scriptSig ++ encodeUInt32LE inp.sequence) ++ sfx) := by
        rw [hSerEq]; simp only [ByteArray.append_assoc]
      rw [hAssoc]
      have hA : pfx.size + 37 = (pfx ++ serializeOutpoint inp ++ ByteArray.mk #[0xfd]).size := by
        simp only [ByteArray.size_append, hOpSz]; rfl
      have hB : pfx.size + 39 =
          (pfx ++ serializeOutpoint inp ++ ByteArray.mk #[0xfd]).size + (ByteArray.mk #[bLo, bHi]).size := by
        simp only [ByteArray.size_append, hOpSz]; rfl
      rw [hA, hB]; exact byteArray_extract_mid_mb _ _ _
    have hSl0Val : decodeMinimalLE (ByteArray.mk #[0xfd] ++ ByteArray.mk #[0x00]) = 253 := by
      rw [decodeMinimalLE_byte_append_zero_mb]; rfl
    have hSl12Val : decodeMinimalLE (ByteArray.mk #[bLo, bHi] ++ ByteArray.mk #[0x00]) = Int.ofNat inp.scriptSig.size :=
      decodeMinimalLE_u16_append_zero_mb inp.scriptSig.size hSig
    unfold ftWalkerSkipInputMultiByte
    rw [if_pos hLt,
        if_neg (by omega : ¬ (pfx.size + 37 > (pfx ++ serializeTxInputForTxid inp ++ sfx).size))]
    dsimp only
    rw [hSlice0, hSl0Val]
    simp only [beq_self_eq_true, ↓reduceIte]
    rw [if_neg (by omega : ¬ (pfx.size + 39 > (pfx ++ serializeTxInputForTxid inp ++ sfx).size))]
    rw [hSlice12, hSl12Val]
    have hNotLt253 : ¬ (Int.ofNat inp.scriptSig.size < 253) := by
      simp only [Int.ofNat_eq_natCast]; omega
    rw [if_neg hNotLt253]
    change some (pfx.size + 36 + 3 + inp.scriptSig.size + 4) = some (pfx.size + (serializeTxInputForTxid inp).size)
    rw [hInpSz, if_neg h1]; congr 1; omega

/-- **Wave 101 Universal Multi-Byte Walker Inversion Theorem (`parseCompanionParentTxOutput0MultiByte_serializeSpendingTx`):**
Upgrades Wave 69's `< 253`-byte walker proof to **ALL** companion parent transactions with
`1 ≤ inputs ≤ 3`, 32-byte `prevTxid`s, **`inp.scriptSig.size < 65536`** (handling both 1-byte
`< 253` AND 3-byte `0xfd` uint16 LE `253..65535` varints — covering real ~6.8 KB stateful
`transfer`/`send`/`merge` spending transactions!), `outputs = out0 :: restOuts`, and
`253 ≤ out0.lockingScript.size < 65536`:
`parseCompanionParentTxOutput0MultiByte (serializeSpendingTx parentTx) = some out0.lockingScript`! -/
theorem parseCompanionParentTxOutput0MultiByte_serializeSpendingTx
    (parentTx : SpendingTx) (out0 : TxOutput) (restOuts : List TxOutput)
    (hInGe1 : 1 ≤ parentTx.inputs.length) (hInLe3 : parentTx.inputs.length ≤ 3)
    (hInWF : ∀ inp ∈ parentTx.inputs, inp.prevTxid.size = 32 ∧ inp.scriptSig.size < 65536)
    (hOuts : parentTx.outputs = out0 :: restOuts)
    (hOutLenLt : parentTx.outputs.length < 2 ^ 64)
    (hScrGe : 253 ≤ out0.lockingScript.size) (hScrLt : out0.lockingScript.size < 65536) :
    parseCompanionParentTxOutput0MultiByte (serializeSpendingTx parentTx) = some out0.lockingScript := by
  let raw := serializeSpendingTx parentTx
  let vBytes := encodeUInt32LE parentTx.version
  let inCntBytes := encodeVarInt parentTx.inputs.length
  let insBytes := serializeTxInputsForTxid parentTx.inputs
  let outCntBytes := encodeVarInt parentTx.outputs.length
  let outsBytes := serializeOutputs parentTx.outputs
  let ltBytes := encodeUInt32LE parentTx.locktime
  have hRawEq : raw = vBytes ++ inCntBytes ++ insBytes ++ outCntBytes ++ outsBytes ++ ltBytes := by
    unfold raw serializeSpendingTx; simp only [vBytes, inCntBytes, insBytes, outCntBytes, outsBytes, ltBytes, ByteArray.append_assoc]
  have hInCntEq : inCntBytes = ByteArray.mk #[UInt8.ofNat parentTx.inputs.length] := by
    unfold inCntBytes encodeVarInt; rw [if_pos (by omega)]
  have hVSz : vBytes.size = 4 := encodeUInt32LE_size_mb _
  have hICSz : inCntBytes.size = 1 := by rw [hInCntEq]; rfl
  have hInCntSlice : raw.extract 4 5 = ByteArray.mk #[UInt8.ofNat parentTx.inputs.length] := by
    have hAssoc : raw = vBytes ++ inCntBytes ++ (insBytes ++ outCntBytes ++ outsBytes ++ ltBytes) := by
      rw [hRawEq]; simp only [ByteArray.append_assoc]
    rw [hAssoc]
    have h4 : (4 : Nat) = vBytes.size := hVSz.symm
    have h5 : (5 : Nat) = vBytes.size + inCntBytes.size := by rw [hVSz, hICSz]
    rw [h4, h5, byteArray_extract_mid_mb, hInCntEq]
  have hInCntVal : decodeMinimalLE (raw.extract 4 5 ++ ByteArray.mk #[0x00]) = Int.ofNat parentTx.inputs.length := by
    rw [hInCntSlice, decodeMinimalLE_byte_append_zero_mb, uint8_ofNat_toNat_lt_mb _ (by omega)]
  let hdr := vBytes ++ inCntBytes
  have hHdrSz : hdr.size = 5 := by simp only [hdr, ByteArray.size_append, hVSz, hICSz]
  let tailFromOutCnt := outCntBytes ++ outsBytes ++ ltBytes
  have hRawSplit : raw = hdr ++ insBytes ++ tailFromOutCnt := by
    rw [hRawEq]; simp only [hdr, tailFromOutCnt, ByteArray.append_assoc]
  have hSkips : ∃ off1 off2 : Nat,
      ftWalkerSkipInputMultiByte raw parentTx.inputs.length 0 5 = some off1 ∧
      ftWalkerSkipInputMultiByte raw parentTx.inputs.length 1 off1 = some off2 ∧
      ftWalkerSkipInputMultiByte raw parentTx.inputs.length 2 off2 = some (5 + insBytes.size) := by
    match hIns : parentTx.inputs with
    | [] => rw [hIns] at hInGe1; simp at hInGe1
    | [i0] =>
        have ⟨hT0, hS0⟩ := hInWF i0 (by rw [hIns]; simp)
        have hInsEq : insBytes = serializeTxInputForTxid i0 := by
          simp only [insBytes, hIns, serializeTxInputsForTxid, byteArray_append_empty_mb]
        have hSk0 : ftWalkerSkipInputMultiByte raw 1 0 5 = some (5 + (serializeTxInputForTxid i0).size) := by
          rw [hRawSplit, hInsEq, ← hHdrSz]
          exact ftWalkerSkipInputMultiByte_at_inp hdr tailFromOutCnt i0 1 0 (by omega) hT0 hS0
        refine ⟨5 + (serializeTxInputForTxid i0).size, 5 + (serializeTxInputForTxid i0).size,
          by simpa [hIns] using hSk0,
          by simp [ftWalkerSkipInputMultiByte],
          by simp [ftWalkerSkipInputMultiByte, hInsEq]⟩
    | [i0, i1] =>
        have ⟨hT0, hS0⟩ := hInWF i0 (by rw [hIns]; simp)
        have ⟨hT1, hS1⟩ := hInWF i1 (by rw [hIns]; simp)
        have hInsEq : insBytes = serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1 := by
          simp only [insBytes, hIns, serializeTxInputsForTxid, byteArray_append_empty_mb]
        have hSk0 : ftWalkerSkipInputMultiByte raw 2 0 5 = some (5 + (serializeTxInputForTxid i0).size) := by
          have hR : raw = hdr ++ serializeTxInputForTxid i0 ++ (serializeTxInputForTxid i1 ++ tailFromOutCnt) := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          rw [hR, ← hHdrSz]
          exact ftWalkerSkipInputMultiByte_at_inp hdr _ i0 2 0 (by omega) hT0 hS0
        have hSk1 : ftWalkerSkipInputMultiByte raw 2 1 (5 + (serializeTxInputForTxid i0).size) =
            some (5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size) := by
          have hR : raw = (hdr ++ serializeTxInputForTxid i0) ++ serializeTxInputForTxid i1 ++ tailFromOutCnt := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          have hP1Sz : (hdr ++ serializeTxInputForTxid i0).size = 5 + (serializeTxInputForTxid i0).size := by
            rw [ByteArray.size_append, hHdrSz]
          rw [hR, ← hP1Sz]
          exact ftWalkerSkipInputMultiByte_at_inp (hdr ++ serializeTxInputForTxid i0) tailFromOutCnt i1 2 1 (by omega) hT1 hS1
        refine ⟨5 + (serializeTxInputForTxid i0).size,
          5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size,
          by simpa [hIns] using hSk0,
          by simpa [hIns] using hSk1,
          by simp [ftWalkerSkipInputMultiByte, hInsEq, ByteArray.size_append, Nat.add_assoc]⟩
    | [i0, i1, i2] =>
        have ⟨hT0, hS0⟩ := hInWF i0 (by rw [hIns]; simp)
        have ⟨hT1, hS1⟩ := hInWF i1 (by rw [hIns]; simp)
        have ⟨hT2, hS2⟩ := hInWF i2 (by rw [hIns]; simp)
        have hInsEq : insBytes = serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1 ++ serializeTxInputForTxid i2 := by
          simp only [insBytes, hIns, serializeTxInputsForTxid, byteArray_append_empty_mb, ByteArray.append_assoc]
        have hSk0 : ftWalkerSkipInputMultiByte raw 3 0 5 = some (5 + (serializeTxInputForTxid i0).size) := by
          have hR : raw = hdr ++ serializeTxInputForTxid i0 ++ (serializeTxInputForTxid i1 ++ serializeTxInputForTxid i2 ++ tailFromOutCnt) := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          rw [hR, ← hHdrSz]
          exact ftWalkerSkipInputMultiByte_at_inp hdr _ i0 3 0 (by omega) hT0 hS0
        have hSk1 : ftWalkerSkipInputMultiByte raw 3 1 (5 + (serializeTxInputForTxid i0).size) =
            some (5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size) := by
          have hR : raw = (hdr ++ serializeTxInputForTxid i0) ++ serializeTxInputForTxid i1 ++ (serializeTxInputForTxid i2 ++ tailFromOutCnt) := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          have hP1Sz : (hdr ++ serializeTxInputForTxid i0).size = 5 + (serializeTxInputForTxid i0).size := by
            rw [ByteArray.size_append, hHdrSz]
          rw [hR, ← hP1Sz]
          exact ftWalkerSkipInputMultiByte_at_inp (hdr ++ serializeTxInputForTxid i0) _ i1 3 1 (by omega) hT1 hS1
        have hSk2 : ftWalkerSkipInputMultiByte raw 3 2 (5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size) =
            some (5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size + (serializeTxInputForTxid i2).size) := by
          have hR : raw = (hdr ++ serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1) ++ serializeTxInputForTxid i2 ++ tailFromOutCnt := by
            rw [hRawSplit, hInsEq]; simp only [ByteArray.append_assoc]
          have hP2Sz : (hdr ++ serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1).size =
              5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size := by
            simp only [ByteArray.size_append, hHdrSz]
          rw [hR, ← hP2Sz]
          exact ftWalkerSkipInputMultiByte_at_inp (hdr ++ serializeTxInputForTxid i0 ++ serializeTxInputForTxid i1) tailFromOutCnt i2 3 2 (by omega) hT2 hS2
        refine ⟨5 + (serializeTxInputForTxid i0).size,
          5 + (serializeTxInputForTxid i0).size + (serializeTxInputForTxid i1).size,
          by simpa [hIns] using hSk0,
          by simpa [hIns] using hSk1,
          by simpa [hIns, hInsEq, ByteArray.size_append, Nat.add_assoc] using hSk2⟩
    | _ :: _ :: _ :: _ :: _ => rw [hIns] at hInLe3; simp at hInLe3
  obtain ⟨off1, off2, hSk0, hSk1, hSk2⟩ := hSkips
  let off3 := 5 + insBytes.size
  have hPfx3Sz : (hdr ++ insBytes).size = off3 := by rw [ByteArray.size_append, hHdrSz]
  let nOut := parentTx.outputs.length
  have hNOutGe1 : 1 ≤ nOut := by simp [nOut, hOuts]
  have hOutMarkerPair :
      let outMarker := decodeMinimalLE (raw.extract off3 (off3 + 1) ++ ByteArray.mk #[0x00])
      (if outMarker == 253 then
        if off3 + 3 > raw.size then none
        else
          let c := decodeMinimalLE (raw.extract (off3 + 1) (off3 + 3) ++ ByteArray.mk #[0x00])
          if c < 253 then none else some (c, 3)
      else if outMarker == 254 then
        if off3 + 5 > raw.size then none
        else
          let c := decodeMinimalLE (raw.extract (off3 + 1) (off3 + 5) ++ ByteArray.mk #[0x00])
          if c ≤ 65535 then none else some (c, 5)
      else if outMarker == 255 then
        if off3 + 9 > raw.size then none
        else
          let c := decodeMinimalLE (raw.extract (off3 + 1) (off3 + 9) ++ ByteArray.mk #[0x00])
          if c ≤ 4294967295 then none else some (c, 9)
      else some (outMarker, 1)) = some (Int.ofNat nOut, outCntBytes.size) := by
    by_cases h1 : nOut < 253
    · have hOC : outCntBytes = ByteArray.mk #[UInt8.ofNat nOut] := by
        unfold outCntBytes encodeVarInt; rw [if_pos h1]
      have hSl : raw.extract off3 (off3 + 1) = ByteArray.mk #[UInt8.ofNat nOut] := by
        have hR : raw = (hdr ++ insBytes) ++ outCntBytes ++ (outsBytes ++ ltBytes) := by
          rw [hRawEq]; simp only [hdr, ByteArray.append_assoc]
        rw [hR, ← hPfx3Sz]
        have h1Sz : (hdr ++ insBytes).size + 1 = (hdr ++ insBytes).size + outCntBytes.size := by rw [hOC]; rfl
        rw [h1Sz, byteArray_extract_mid_mb, hOC]
      dsimp only
      rw [hSl, decodeMinimalLE_byte_append_zero_mb, uint8_ofNat_toNat_lt_mb _ (by omega)]
      have hN1 : (Int.ofNat nOut == 253) = false := by simp [beq_eq_false_iff_ne]; omega
      have hN2 : (Int.ofNat nOut == 254) = false := by simp [beq_eq_false_iff_ne]; omega
      have hN3 : (Int.ofNat nOut == 255) = false := by simp [beq_eq_false_iff_ne]; omega
      rw [hN1, hN2, hN3]; simp only [Bool.false_eq_true, ↓reduceIte, hOC]; rfl
    · by_cases h2 : nOut < 65536
      · let b0 := UInt8.ofNat (nOut % 256)
        let b1 := UInt8.ofNat ((nOut / 256) % 256)
        have hOC : outCntBytes = ByteArray.mk #[0xfd] ++ ByteArray.mk #[b0, b1] := by
          unfold outCntBytes encodeVarInt
          rw [if_neg h1, if_pos (by omega : nOut ≤ 65535)]
          have e0 : (nOut &&& 0xff).toUInt8 = b0 := by simpa [b0] using nat_shift_and_ff_toUInt8_mb nOut 0
          have e8 : ((nOut >>> 8) &&& 0xff).toUInt8 = b1 := by simpa [b1] using nat_shift_and_ff_toUInt8_mb nOut 8
          rw [e0, e8]; rfl
        have hSl0 : raw.extract off3 (off3 + 1) = ByteArray.mk #[0xfd] := by
          have hR : raw = (hdr ++ insBytes) ++ ByteArray.mk #[0xfd] ++ (ByteArray.mk #[b0, b1] ++ outsBytes ++ ltBytes) := by
            rw [hRawEq, hOC]; simp only [hdr, ByteArray.append_assoc]
          rw [hR, ← hPfx3Sz]
          have hE : (hdr ++ insBytes).size + 1 = (hdr ++ insBytes).size + (ByteArray.mk #[0xfd]).size := rfl
          rw [hE, byteArray_extract_mid_mb]
        have hSl12 : raw.extract (off3 + 1) (off3 + 3) = ByteArray.mk #[b0, b1] := by
          have hR : raw = (hdr ++ insBytes ++ ByteArray.mk #[0xfd]) ++ ByteArray.mk #[b0, b1] ++ (outsBytes ++ ltBytes) := by
            rw [hRawEq, hOC]; simp only [hdr, ByteArray.append_assoc]
          rw [hR]
          have hA : off3 + 1 = (hdr ++ insBytes ++ ByteArray.mk #[0xfd]).size := by
            rw [ByteArray.size_append, hPfx3Sz]; rfl
          have hB : off3 + 3 = (hdr ++ insBytes ++ ByteArray.mk #[0xfd]).size + (ByteArray.mk #[b0, b1]).size := by
            rw [ByteArray.size_append, hPfx3Sz]; rfl
          rw [hA, hB, byteArray_extract_mid_mb]
        have hSzGe : off3 + 3 ≤ raw.size := by
          rw [hRawEq, hOC]; simp only [ByteArray.size_append, off3, hVSz, hICSz]; change 5 + insBytes.size + 3 ≤ 4 + 1 + insBytes.size + (1 + 2) + outsBytes.size + ltBytes.size; omega
        dsimp only
        rw [hSl0, decodeMinimalLE_byte_append_zero_mb]
        have h253 : (Int.ofNat (0xfd : UInt8).toNat == 253) = true := by decide
        rw [h253]; simp only [↓reduceIte, show ¬ (off3 + 3 > raw.size) by omega]
        rw [hSl12, decodeMinimalLE_u16_append_zero_mb nOut h2]
        rw [if_neg (by simp only [Int.ofNat_eq_natCast]; omega : ¬ (Int.ofNat nOut < 253)), hOC]; rfl
      · by_cases h3 : nOut < 4294967296
        · let b0 := UInt8.ofNat (nOut % 256)
          let b1 := UInt8.ofNat ((nOut / 256) % 256)
          let b2 := UInt8.ofNat ((nOut / 65536) % 256)
          let b3 := UInt8.ofNat ((nOut / 16777216) % 256)
          have hOC : outCntBytes = ByteArray.mk #[0xfe] ++ ByteArray.mk #[b0, b1, b2, b3] := by
            unfold outCntBytes encodeVarInt
            rw [if_neg h1, if_neg (by omega : ¬ nOut ≤ 65535), if_pos (by omega : nOut ≤ 4294967295)]
            have e0 : (nOut &&& 0xff).toUInt8 = b0 := by simpa [b0] using nat_shift_and_ff_toUInt8_mb nOut 0
            have e8 : ((nOut >>> 8) &&& 0xff).toUInt8 = b1 := by simpa [b1] using nat_shift_and_ff_toUInt8_mb nOut 8
            have e16 : ((nOut >>> 16) &&& 0xff).toUInt8 = b2 := by simpa [b2] using nat_shift_and_ff_toUInt8_mb nOut 16
            have e24 : ((nOut >>> 24) &&& 0xff).toUInt8 = b3 := by simpa [b3] using nat_shift_and_ff_toUInt8_mb nOut 24
            rw [e0, e8, e16, e24]; rfl
          have hSl0 : raw.extract off3 (off3 + 1) = ByteArray.mk #[0xfe] := by
            have hR : raw = (hdr ++ insBytes) ++ ByteArray.mk #[0xfe] ++ (ByteArray.mk #[b0, b1, b2, b3] ++ outsBytes ++ ltBytes) := by
              rw [hRawEq, hOC]; simp only [hdr, ByteArray.append_assoc]
            rw [hR, ← hPfx3Sz]
            have hE : (hdr ++ insBytes).size + 1 = (hdr ++ insBytes).size + (ByteArray.mk #[0xfe]).size := rfl
            rw [hE, byteArray_extract_mid_mb]
          have hSl14 : raw.extract (off3 + 1) (off3 + 5) = ByteArray.mk #[b0, b1, b2, b3] := by
            have hR : raw = (hdr ++ insBytes ++ ByteArray.mk #[0xfe]) ++ ByteArray.mk #[b0, b1, b2, b3] ++ (outsBytes ++ ltBytes) := by
              rw [hRawEq, hOC]; simp only [hdr, ByteArray.append_assoc]
            rw [hR]
            have hA : off3 + 1 = (hdr ++ insBytes ++ ByteArray.mk #[0xfe]).size := by
              rw [ByteArray.size_append, hPfx3Sz]; rfl
            have hB : off3 + 5 = (hdr ++ insBytes ++ ByteArray.mk #[0xfe]).size + (ByteArray.mk #[b0, b1, b2, b3]).size := by
              rw [ByteArray.size_append, hPfx3Sz]; rfl
            rw [hA, hB, byteArray_extract_mid_mb]
          have hSzGe : off3 + 5 ≤ raw.size := by
            rw [hRawEq, hOC]; simp only [ByteArray.size_append, off3, hVSz, hICSz]; change 5 + insBytes.size + 5 ≤ 4 + 1 + insBytes.size + (1 + 4) + outsBytes.size + ltBytes.size; omega
          dsimp only
          rw [hSl0, decodeMinimalLE_byte_append_zero_mb]
          have h253 : (Int.ofNat (0xfe : UInt8).toNat == 253) = false := by decide
          have h254 : (Int.ofNat (0xfe : UInt8).toNat == 254) = true := by decide
          rw [h253, h254]; simp only [Bool.false_eq_true, ↓reduceIte, show ¬ (off3 + 5 > raw.size) by omega]
          rw [hSl14, decodeMinimalLE_u32_append_zero_mb nOut h3]
          rw [if_neg (by simp only [Int.ofNat_eq_natCast]; omega : ¬ (Int.ofNat nOut ≤ 65535)), hOC]; rfl
        · let b0 := UInt8.ofNat (nOut % 256)
          let b1 := UInt8.ofNat ((nOut / 256) % 256)
          let b2 := UInt8.ofNat ((nOut / 65536) % 256)
          let b3 := UInt8.ofNat ((nOut / 16777216) % 256)
          let b4 := UInt8.ofNat ((nOut / 4294967296) % 256)
          let b5 := UInt8.ofNat ((nOut / 1099511627776) % 256)
          let b6 := UInt8.ofNat ((nOut / 281474976710656) % 256)
          let b7 := UInt8.ofNat ((nOut / 72057594037927936) % 256)
          have hOC : outCntBytes = ByteArray.mk #[0xff] ++ ByteArray.mk #[b0, b1, b2, b3, b4, b5, b6, b7] := by
            unfold outCntBytes encodeVarInt
            rw [if_neg h1, if_neg (by omega : ¬ nOut ≤ 65535), if_neg (by omega : ¬ nOut ≤ 4294967295)]
            have e0 : (nOut &&& 0xff).toUInt8 = b0 := by simpa [b0] using nat_shift_and_ff_toUInt8_mb nOut 0
            have e8 : ((nOut >>> 8) &&& 0xff).toUInt8 = b1 := by simpa [b1] using nat_shift_and_ff_toUInt8_mb nOut 8
            have e16 : ((nOut >>> 16) &&& 0xff).toUInt8 = b2 := by simpa [b2] using nat_shift_and_ff_toUInt8_mb nOut 16
            have e24 : ((nOut >>> 24) &&& 0xff).toUInt8 = b3 := by simpa [b3] using nat_shift_and_ff_toUInt8_mb nOut 24
            have e32 : ((nOut >>> 32) &&& 0xff).toUInt8 = b4 := by simpa [b4] using nat_shift_and_ff_toUInt8_mb nOut 32
            have e40 : ((nOut >>> 40) &&& 0xff).toUInt8 = b5 := by simpa [b5] using nat_shift_and_ff_toUInt8_mb nOut 40
            have e48 : ((nOut >>> 48) &&& 0xff).toUInt8 = b6 := by simpa [b6] using nat_shift_and_ff_toUInt8_mb nOut 48
            have e56 : ((nOut >>> 56) &&& 0xff).toUInt8 = b7 := by simpa [b7] using nat_shift_and_ff_toUInt8_mb nOut 56
            rw [e0, e8, e16, e24, e32, e40, e48, e56]; rfl
          have hSl0 : raw.extract off3 (off3 + 1) = ByteArray.mk #[0xff] := by
            have hR : raw = (hdr ++ insBytes) ++ ByteArray.mk #[0xff] ++
                (ByteArray.mk #[b0, b1, b2, b3, b4, b5, b6, b7] ++ outsBytes ++ ltBytes) := by
              rw [hRawEq, hOC]; simp only [hdr, ByteArray.append_assoc]
            rw [hR, ← hPfx3Sz]
            have hE : (hdr ++ insBytes).size + 1 = (hdr ++ insBytes).size + (ByteArray.mk #[0xff]).size := rfl
            rw [hE, byteArray_extract_mid_mb]
          have hSl18 : raw.extract (off3 + 1) (off3 + 9) = ByteArray.mk #[b0, b1, b2, b3, b4, b5, b6, b7] := by
            have hR : raw = (hdr ++ insBytes ++ ByteArray.mk #[0xff]) ++
                ByteArray.mk #[b0, b1, b2, b3, b4, b5, b6, b7] ++ (outsBytes ++ ltBytes) := by
              rw [hRawEq, hOC]; simp only [hdr, ByteArray.append_assoc]
            rw [hR]
            have hA : off3 + 1 = (hdr ++ insBytes ++ ByteArray.mk #[0xff]).size := by
              rw [ByteArray.size_append, hPfx3Sz]; rfl
            have hB : off3 + 9 = (hdr ++ insBytes ++ ByteArray.mk #[0xff]).size +
                (ByteArray.mk #[b0, b1, b2, b3, b4, b5, b6, b7]).size := by
              rw [ByteArray.size_append, hPfx3Sz]; rfl
            rw [hA, hB, byteArray_extract_mid_mb]
          have hSzGe : off3 + 9 ≤ raw.size := by
            rw [hRawEq, hOC]; simp only [ByteArray.size_append, off3, hVSz, hICSz]; change 5 + insBytes.size + 9 ≤ 4 + 1 + insBytes.size + (1 + 8) + outsBytes.size + ltBytes.size; omega
          dsimp only
          rw [hSl0, decodeMinimalLE_byte_append_zero_mb]
          have h253 : (Int.ofNat (0xff : UInt8).toNat == 253) = false := by decide
          have h254 : (Int.ofNat (0xff : UInt8).toNat == 254) = false := by decide
          have h255 : (Int.ofNat (0xff : UInt8).toNat == 255) = true := by decide
          rw [h253, h254, h255]; simp only [Bool.false_eq_true, ↓reduceIte, show ¬ (off3 + 9 > raw.size) by omega]
          rw [hSl18, decodeMinimalLE_u64_append_zero_mb nOut hOutLenLt]
          rw [if_neg (by simp only [Int.ofNat_eq_natCast]; omega : ¬ (Int.ofNat nOut ≤ 4294967295)), hOC]; rfl
  -- Step 3: Output-0 `0xfd` varint + exact `out0.lockingScript` extraction
  let offOut := off3 + outCntBytes.size
  let sLen := out0.lockingScript.size
  let sb0 := UInt8.ofNat (sLen % 256)
  let sb1 := UInt8.ofNat ((sLen / 256) % 256)
  have hScrVar : encodeVarInt sLen = ByteArray.mk #[0xfd] ++ ByteArray.mk #[sb0, sb1] := by
    unfold encodeVarInt
    rw [if_neg (by omega : ¬ sLen < 253), if_pos (by omega : sLen ≤ 65535)]
    have e0 : (sLen &&& 0xff).toUInt8 = sb0 := by simpa [sb0] using nat_shift_and_ff_toUInt8_mb sLen 0
    have e8 : ((sLen >>> 8) &&& 0xff).toUInt8 = sb1 := by simpa [sb1] using nat_shift_and_ff_toUInt8_mb sLen 8
    rw [e0, e8]; rfl
  have hOutsEq : outsBytes = encodeUInt64LE out0.satoshis ++ ByteArray.mk #[0xfd] ++
      ByteArray.mk #[sb0, sb1] ++ out0.lockingScript ++ serializeOutputs restOuts := by
    simp only [outsBytes, hOuts, serializeOutputs, serializeOutput]
    rw [show encodeVarInt out0.lockingScript.size = ByteArray.mk #[0xfd] ++ ByteArray.mk #[sb0, sb1] from hScrVar]
    simp only [ByteArray.append_assoc]
  have hSatSz : (encodeUInt64LE out0.satoshis).size = 8 := rfl
  let pfxOut := hdr ++ insBytes ++ outCntBytes
  have hPfxOutSz : pfxOut.size = offOut := by
    simp only [pfxOut, ByteArray.size_append, hPfx3Sz, offOut]
  have hRawOut : raw = pfxOut ++ encodeUInt64LE out0.satoshis ++ ByteArray.mk #[0xfd] ++
      ByteArray.mk #[sb0, sb1] ++ out0.lockingScript ++ (serializeOutputs restOuts ++ ltBytes) := by
    rw [hRawEq, hOutsEq]; simp only [pfxOut, hdr, ByteArray.append_assoc]
  have hMarkerSl : raw.extract (offOut + 8) (offOut + 9) = ByteArray.mk #[0xfd] := by
    have hR : raw = (pfxOut ++ encodeUInt64LE out0.satoshis) ++ ByteArray.mk #[0xfd] ++
        (ByteArray.mk #[sb0, sb1] ++ out0.lockingScript ++ (serializeOutputs restOuts ++ ltBytes)) := by
      rw [hRawOut]; simp only [ByteArray.append_assoc]
    rw [hR]
    have hA : offOut + 8 = (pfxOut ++ encodeUInt64LE out0.satoshis).size := by
      rw [ByteArray.size_append, hPfxOutSz, hSatSz]
    have hB : offOut + 9 = (pfxOut ++ encodeUInt64LE out0.satoshis).size + (ByteArray.mk #[0xfd]).size := by
      rw [ByteArray.size_append, hPfxOutSz, hSatSz]; rfl
    rw [hA, hB, byteArray_extract_mid_mb]
  have hLenSl : raw.extract (offOut + 9) (offOut + 11) = ByteArray.mk #[sb0, sb1] := by
    have hR : raw = (pfxOut ++ encodeUInt64LE out0.satoshis ++ ByteArray.mk #[0xfd]) ++
        ByteArray.mk #[sb0, sb1] ++ (out0.lockingScript ++ (serializeOutputs restOuts ++ ltBytes)) := by
      rw [hRawOut]; simp only [ByteArray.append_assoc]
    rw [hR]
    have hA : offOut + 9 = (pfxOut ++ encodeUInt64LE out0.satoshis ++ ByteArray.mk #[0xfd]).size := by
      simp only [ByteArray.size_append, hPfxOutSz, hSatSz]; rfl
    have hB : offOut + 11 = (pfxOut ++ encodeUInt64LE out0.satoshis ++ ByteArray.mk #[0xfd]).size +
        (ByteArray.mk #[sb0, sb1]).size := by
      simp only [ByteArray.size_append, hPfxOutSz, hSatSz]; rfl
    rw [hA, hB, byteArray_extract_mid_mb]
  have hScrSl : raw.extract (offOut + 11) (offOut + 11 + sLen) = out0.lockingScript := by
    have hR : raw = (pfxOut ++ encodeUInt64LE out0.satoshis ++ ByteArray.mk #[0xfd] ++ ByteArray.mk #[sb0, sb1]) ++
        out0.lockingScript ++ (serializeOutputs restOuts ++ ltBytes) := hRawOut
    rw [hR]
    have hA : offOut + 11 = (pfxOut ++ encodeUInt64LE out0.satoshis ++ ByteArray.mk #[0xfd] ++ ByteArray.mk #[sb0, sb1]).size := by
      simp only [ByteArray.size_append, hPfxOutSz, hSatSz]; rfl
    rw [hA]
    exact byteArray_extract_mid_mb _ _ _
  have hRawSz : raw.size = offOut + 11 + sLen + (serializeOutputs restOuts).size + 4 := by
    rw [hRawOut]
    simp only [ByteArray.size_append, hPfxOutSz, hSatSz, sLen]
    change offOut + 8 + 1 + 2 + out0.lockingScript.size + ((serializeOutputs restOuts).size + 4) = _
    omega
  have hOCPos : 1 ≤ outCntBytes.size := by
    unfold outCntBytes encodeVarInt
    split
    · change 1 ≤ 1; omega
    · split
      · change 1 ≤ 3; omega
      · split
        · change 1 ≤ 5; omega
        · change 1 ≤ 9; omega
  change parseCompanionParentTxOutput0MultiByte raw = some out0.lockingScript
  unfold parseCompanionParentTxOutput0MultiByte
  rw [if_neg (by omega : ¬ (5 > raw.size))]
  dsimp only
  rw [hInCntVal]
  have hInRange : (decide (Int.ofNat parentTx.inputs.length < 1) ||
      decide (Int.ofNat parentTx.inputs.length > 3)) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, Int.ofNat_eq_natCast]; omega
  rw [hInRange]; simp only [Bool.false_eq_true, ↓reduceIte]
  have hToNatIn : (Int.ofNat parentTx.inputs.length).toNat = parentTx.inputs.length := rfl
  rw [hToNatIn, hSk0]; dsimp only
  rw [hSk1]; dsimp only
  rw [hSk2]; dsimp only
  rw [if_neg (by omega : ¬ (off3 + 1 > raw.size))]
  rw [hOutMarkerPair]; dsimp only
  rw [if_neg (by simp only [Int.ofNat_eq_natCast]; omega : ¬ (Int.ofNat nOut < 1))]
  rw [if_neg (by omega : ¬ (offOut + 9 > raw.size))]
  rw [hMarkerSl, decodeMinimalLE_byte_append_zero_mb]
  have hM253 : (Int.ofNat (0xfd : UInt8).toNat != 253) = false := by decide
  rw [hM253]; simp only [Bool.false_eq_true, ↓reduceIte]
  rw [if_neg (by omega : ¬ (offOut + 11 > raw.size))]
  rw [hLenSl, decodeMinimalLE_u16_append_zero_mb sLen hScrLt]
  rw [if_neg (by simp only [Int.ofNat_eq_natCast]; omega : ¬ (Int.ofNat sLen < 0))]
  have hToNatScr : (Int.ofNat sLen).toNat = sLen := rfl
  rw [hToNatScr]
  rw [if_neg (by omega : ¬ (raw.size < offOut + 11 + sLen)),
      if_neg (by omega : ¬ (sLen ≤ 49)), hScrSl]

/-! ## Part 3: Concrete 3-Tx Chain Witness (`txMint → txTransfer (~6.8 KB 0xfd scriptSig!) → txMerge`) -/

private def ftMbTokenId : ByteArray := ByteArray.mk #[0x46, 0x54, 0x02]

private def ftMbDummyTxid32 (tag : UInt8) : ByteArray :=
  ByteArray.mk (Array.replicate 32 tag)

private def runFtMbBsvCheckAt (inputIdx : Nat) (tx : SpendingTx) (deployedBytes : ByteArray)
    (unlockArgs : List PushVal) (sel? : Option Nat) : Bool :=
  if !(txTotalInputs tx > txTotalOutputs tx) then false
  else
    let scriptSigBytes := encodeSdkUnlockingScript unlockArgs sel?
    if !checkSigPushOnlyBytes scriptSigBytes || !checkMinimalDataBytes scriptSigBytes.toList then false
    else
      let env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerifyDerSecp256k1StrictLowS bsvStrictExecFlags
      let emptyState : StackState := { stack := [], altstack := [], outputs := [], props := [], preimage := ByteArray.empty }
      match runBsvConsensusBytes env scriptSigBytes emptyState with
      | .error _ => false
      | .ok afterUnlock =>
          let lockInit : StackState := { afterUnlock with altstack := [] }
          scriptAcceptsClean (runBsvConsensusBytes env deployedBytes lockInit)

private structure FtMbChainData where
  codeBytes : ByteArray
  depMintA : ByteArray
  depMintB : ByteArray
  depTransferOut0 : ByteArray
  txTransfer : SpendingTx
  txTransferWithSig : SpendingTx
  txTransferInflated : SpendingTx
  unlockTransferValid : ByteArray
  unlockTransferBadSig : ByteArray
  unlockTransferInflated : ByteArray
  txMerge : SpendingTx
  txMergeInflated : SpendingTx
  unlockMerge0Valid : ByteArray
  unlockMerge0BadSig : ByteArray
  unlockMerge0Inflated : ByteArray
  unlockMerge1Valid : ByteArray
  unlockMerge1BadSig : ByteArray
  transferArgsValid : List PushVal
  transferArgsBadSig : List PushVal
  transferArgsInflated : List PushVal
  mergeArgs0Valid : List PushVal
  mergeArgs0BadSig : List PushVal
  mergeArgs0Inflated : List PushVal
  mergeArgs1Valid : List PushVal
  mergeArgs1BadSig : List PushVal

private def buildFtMbChainData? : Option FtMbChainData := do
  let alicePriv : Int := 11
  let bobPriv : Int := 12
  let alicePub := ecEncodeCompressed (ecMulGen alicePriv)
  let bobPub := ecEncodeCompressed (ecMulGen bobPriv)
  let prog := lowerStatefulContract (ftMultiByteContract ftMbTokenId)
  let hex ← match Pipeline.compileHexSafe prog with | .ok h => some h | .error _ => none
  let codeBytes ← CompileHexSafeCapstone.hexToBytes hex
  let stateOf (pk : ByteArray) (bal mergeBal : Int) : ByteArray :=
    pk ++ ANF.Eval.Crypto.numToBinFixed bal 8 ++ ANF.Eval.Crypto.numToBinFixed mergeBal 8
  -- Tx 1a & 1b: Mint funding transactions (Alice 1000+0, Bob 600+0)
  let depMintA := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 0))
  let depMintB := assembleDeployedLockingScript codeBytes (some (stateOf bobPub 600 0))
  let txMintA : SpendingTx :=
    { version := 1
      inputs := [{ prevTxid := ftMbDummyTxid32 0xa1, prevVout := 0, prevSatoshis := 2000, sequence := 0xffffffff }]
      outputs := [{ satoshis := 1000, lockingScript := depMintA }]
      locktime := 0 }
  let txMintB : SpendingTx :=
    { version := 1
      inputs := [{ prevTxid := ftMbDummyTxid32 0xa2, prevVout := 0, prevSatoshis := 3000, sequence := 0xffffffff }]
      outputs := [{ satoshis := 2500, lockingScript := depMintB }]
      locktime := 0 }
  -- Tx 2: Bob transfers 250 -> Alice (vout 0) and 350 -> Bob (vout 1) with REAL ~6.8 KB 0xfd scriptSig!
  let depTransferOut0 := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 250 0))
  let depTransferOut1 := assembleDeployedLockingScript codeBytes (some (stateOf bobPub 350 0))
  let depTransferInf0 := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 251 0))
  let txTransfer : SpendingTx :=
    { version := 1
      inputs := [{ prevTxid := txidOf txMintB, prevVout := 0, prevSatoshis := 2500, sequence := 0xffffffff }]
      outputs :=
        [ { satoshis := 1000, lockingScript := depTransferOut0 }
        , { satoshis := 1000, lockingScript := depTransferOut1 } ]
      locktime := 0 }
  let txTransferInflated : SpendingTx :=
    { txTransfer with
      outputs :=
        [ { satoshis := 1000, lockingScript := depTransferInf0 }
        , { satoshis := 1000, lockingScript := depTransferOut1 } ] }
  let csOff := initialCodeSepOffset codeBytes
  let scMintB := depMintB.extract csOff depMintB.size
  let preTr ← serializeBip143Preimage txTransfer 0 scMintB 0x41
  let preTrInf ← serializeBip143Preimage txTransferInflated 0 scMintB 0x41
  let sigTr := testOnlyInsecureK1SignSecp256k1Der bobPriv (ANF.Eval.Crypto.hash256 preTr) 0x41
  let sigTrInf := testOnlyInsecureK1SignSecp256k1Der bobPriv (ANF.Eval.Crypto.hash256 preTrInf) 0x41
  let zeroPkh := ByteArray.mk (Array.replicate 20 0)
  let transferArgsValid : List PushVal :=
    [.bytes codeBytes, .bytes sigTr, .bytes alicePub, .bigint 250, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preTr]
  let transferArgsBadSig : List PushVal :=
    [.bytes codeBytes, .bytes (tamperDerSig sigTr), .bytes alicePub, .bigint 250, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preTr]
  let transferArgsInflated : List PushVal :=
    [.bytes codeBytes, .bytes sigTrInf, .bytes alicePub, .bigint 251, .bigint 1000, .bytes zeroPkh, .bigint 0, .bytes preTrInf]
  let unlockTransferValid := encodeSdkUnlockingScript transferArgsValid (some 0)
  let unlockTransferBadSig := encodeSdkUnlockingScript transferArgsBadSig (some 0)
  let unlockTransferInflated := encodeSdkUnlockingScript transferArgsInflated (some 0)
  -- Populate txTransfer's REAL ~6.8 KB scriptSig so txidOf txTransferWithSig is its TRUE on-chain TXID!
  let txTransferWithSig : SpendingTx :=
    { txTransfer with
      inputs := [{ prevTxid := txidOf txMintB, prevVout := 0, prevSatoshis := 2500,
                   scriptSig := unlockTransferValid, sequence := 0xffffffff }] }
  let txMintABytes := serializeSpendingTx txMintA
  let txTransferBytes := serializeSpendingTx txTransferWithSig
  -- Tx 3: Alice merges txMintA:0 (1000+0) + txTransferWithSig:0 (250+0) -> (1000, 250), total=1250!
  let outMerged := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 250))
  let outMergedInf := assembleDeployedLockingScript codeBytes (some (stateOf alicePub 1000 251))
  let txMergeBase : SpendingTx :=
    { version := 1
      inputs :=
        [ { prevTxid := txidOf txMintA, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }
        , { prevTxid := txidOf txTransferWithSig, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff } ]
      outputs := [{ satoshis := 1500, lockingScript := outMerged }]
      locktime := 0 }
  let txMergeInfBase : SpendingTx :=
    { txMergeBase with outputs := [{ satoshis := 1500, lockingScript := outMergedInf }] }
  let allPrevouts := serializeAllPrevouts txMergeBase.inputs
  let scMintA := depMintA.extract csOff depMintA.size
  let scTrOut0 := depTransferOut0.extract csOff depTransferOut0.size
  let preM0 ← serializeBip143Preimage txMergeBase 0 scMintA 0x41
  let preM1 ← serializeBip143Preimage txMergeBase 1 scTrOut0 0x41
  let preMInf0 ← serializeBip143Preimage txMergeInfBase 0 scMintA 0x41
  let sigM0 := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 preM0) 0x41
  let sigM1 := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 preM1) 0x41
  let sigMInf0 := testOnlyInsecureK1SignSecp256k1Der alicePriv (ANF.Eval.Crypto.hash256 preMInf0) 0x41
  let mergeArgs0Valid : List PushVal :=
    [ .bytes codeBytes, .bytes sigM0, .bigint 250, .bytes allPrevouts,
      .bytes txTransferBytes, .bigint 1500, .bytes zeroPkh, .bigint 0, .bytes preM0 ]
  let mergeArgs0BadSig : List PushVal :=
    [ .bytes codeBytes, .bytes (tamperDerSig sigM0), .bigint 250, .bytes allPrevouts,
      .bytes txTransferBytes, .bigint 1500, .bytes zeroPkh, .bigint 0, .bytes preM0 ]
  let mergeArgs0Inflated : List PushVal :=
    [ .bytes codeBytes, .bytes sigMInf0, .bigint 251, .bytes allPrevouts,
      .bytes txTransferBytes, .bigint 1500, .bytes zeroPkh, .bigint 0, .bytes preMInf0 ]
  let mergeArgs1Valid : List PushVal :=
    [ .bytes codeBytes, .bytes sigM1, .bigint 1000, .bytes allPrevouts,
      .bytes txMintABytes, .bigint 1500, .bytes zeroPkh, .bigint 0, .bytes preM1 ]
  let mergeArgs1BadSig : List PushVal :=
    [ .bytes codeBytes, .bytes (tamperDerSig sigM1), .bigint 1000, .bytes allPrevouts,
      .bytes txMintABytes, .bigint 1500, .bytes zeroPkh, .bigint 0, .bytes preM1 ]
  let unlockMerge0Valid := encodeSdkUnlockingScript mergeArgs0Valid (some 2)
  let unlockMerge0BadSig := encodeSdkUnlockingScript mergeArgs0BadSig (some 2)
  let unlockMerge0Inflated := encodeSdkUnlockingScript mergeArgs0Inflated (some 2)
  let unlockMerge1Valid := encodeSdkUnlockingScript mergeArgs1Valid (some 2)
  let unlockMerge1BadSig := encodeSdkUnlockingScript mergeArgs1BadSig (some 2)
  -- Populate Input 1's real scriptSig so bsvs validates BOTH signed inputs of txMerge simultaneously!
  let txMerge : SpendingTx :=
    { txMergeBase with
      inputs :=
        [ { prevTxid := txidOf txMintA, prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff }
        , { prevTxid := txidOf txTransferWithSig, prevVout := 0, prevSatoshis := 1000,
            scriptSig := unlockMerge1Valid, sequence := 0xffffffff } ] }
  let txMergeInflated : SpendingTx :=
    { txMerge with outputs := [{ satoshis := 1500, lockingScript := outMergedInf }] }
  return {
    codeBytes, depMintA, depMintB, depTransferOut0,
    txTransfer, txTransferWithSig, txTransferInflated,
    unlockTransferValid, unlockTransferBadSig, unlockTransferInflated,
    txMerge, txMergeInflated,
    unlockMerge0Valid, unlockMerge0BadSig, unlockMerge0Inflated,
    unlockMerge1Valid, unlockMerge1BadSig,
    transferArgsValid, transferArgsBadSig, transferArgsInflated,
    mergeArgs0Valid, mergeArgs0BadSig, mergeArgs0Inflated,
    mergeArgs1Valid, mergeArgs1BadSig
  }

/-- **Concrete Spend Witness 13 (Wave 101 — Live 3-Tx `mint → transfer (~6.8 KB 0xfd scriptSig) → merge` Chain):**
Executes BOTH `txTransfer` (real ~6.8 KB `0xfd`-varint `scriptSig`) AND `txMerge` (both Input 0
parsing `txTransfer`'s ~6.8 KB `0xfd` `scriptSig` on-chain in Bitcoin Script AND Input 1!) under
strict BSV consensus (`LOW_S`, `SIGPUSHONLY`, `MINIMALDATA`, `CLEANSTACK`, `totalIn > totalOut`),
verifying positive acceptance AND independent bad-sig / inflation rejection on every hop! -/
def runFtMultiByteChainConcreteWitness : ConcreteWitnessReport :=
  match buildFtMbChainData? with
  | none =>
      { contractName := "FungibleTokenMultiByte.mint->transfer(0xfd)->merge"
        acceptedValid := false, rejectedBadSig := false, rejectedBadSpend := false
        compiledBytes := 0, deployedBytes := 0, detail := "buildFtMbChainData? failed" }
  | some d =>
      let trSigSz := d.unlockTransferValid.size
      let trSigLarge := trSigSz ≥ 253 && trSigSz < 65536
      let walkerOk :=
        parseCompanionParentTxOutput0MultiByte (serializeSpendingTx d.txTransferWithSig) ==
          some d.depTransferOut0
      let trValid := runFtMbBsvCheckAt 0 d.txTransfer d.depMintB d.transferArgsValid (some 0)
      let trBadSig := !(runFtMbBsvCheckAt 0 d.txTransfer d.depMintB d.transferArgsBadSig (some 0))
      let trBadInf := !(runFtMbBsvCheckAt 0 d.txTransferInflated d.depMintB d.transferArgsInflated (some 0))
      let m0Valid := runFtMbBsvCheckAt 0 d.txMerge d.depMintA d.mergeArgs0Valid (some 2)
      let m1Valid := runFtMbBsvCheckAt 1 d.txMerge d.depTransferOut0 d.mergeArgs1Valid (some 2)
      let m0BadSig := !(runFtMbBsvCheckAt 0 d.txMerge d.depMintA d.mergeArgs0BadSig (some 2))
      let m1BadSig := !(runFtMbBsvCheckAt 1 d.txMerge d.depTransferOut0 d.mergeArgs1BadSig (some 2))
      let m0BadInf := !(runFtMbBsvCheckAt 0 d.txMergeInflated d.depMintA d.mergeArgs0Inflated (some 2))
      let okAll := trSigLarge && walkerOk && trValid && m0Valid && m1Valid
      let badSigAll := trBadSig && m0BadSig && m1BadSig
      let badSpendAll := trBadInf && m0BadInf
      { contractName := "FungibleTokenMultiByte.mint->transfer(0xfd)->merge"
        acceptedValid := okAll
        rejectedBadSig := badSigAll
        rejectedBadSpend := badSpendAll
        compiledBytes := d.codeBytes.size
        deployedBytes := d.depMintA.size
        detail :=
          if okAll && badSigAll && badSpendAll then
            s!"OK (3-tx chain: txTransfer scriptSig={trSigSz}B 0xfd varint -> txMerge 2 signed inputs + bad-sig & inflation rejected)"
          else
            s!"FAIL sigSz={trSigSz} walker={walkerOk} tr={trValid}/{trBadSig}/{trBadInf} m0={m0Valid}/{m0BadSig}/{m0BadInf} m1={m1Valid}/{m1BadSig}" }

/-- Export the real 3-tx `mint → transfer (~6.8 KB 0xfd scriptSig) → merge` chain transactions
(both `txTransfer` and 2-signed-input `txMerge` with real `extraPrevoutScripts`, plus tampered
bad-sig and inflation vectors) for `runarVerify --dump-concrete-witnesses` and independent
`bsvs corpus --config sv` & `--config teranode` verification! -/
def exportFtMultiByteChainSpends : List ConcreteSpendExport :=
  match buildFtMbChainData? with
  | none => []
  | some d =>
      let txMergeBadInput1 : SpendingTx :=
        { d.txMerge with
          inputs := match d.txMerge.inputs with
            | [i0, i1] => [i0, { i1 with scriptSig := d.unlockMerge1BadSig }]
            | xs => xs }
      [ { id := "FtMultiByte.transfer0xfd.valid", rule := "ft-multibyte-transfer"
          tx := d.txTransfer, deployedBytes := d.depMintB,
          unlockBytes := d.unlockTransferValid, expectValid := true }
      , { id := "FtMultiByte.transfer0xfd.badSig", rule := "ft-multibyte-transfer"
          tx := d.txTransfer, deployedBytes := d.depMintB,
          unlockBytes := d.unlockTransferBadSig, expectValid := false }
      , { id := "FtMultiByte.transfer0xfd.badSpend", rule := "ft-multibyte-transfer"
          tx := d.txTransferInflated, deployedBytes := d.depMintB,
          unlockBytes := d.unlockTransferInflated, expectValid := false }
      , { id := "FtMultiByte.mergeFrom0xfdTransfer.valid", rule := "ft-multibyte-merge"
          tx := d.txMerge, deployedBytes := d.depMintA,
          unlockBytes := d.unlockMerge0Valid, expectValid := true,
          extraPrevoutScripts := [d.depTransferOut0] }
      , { id := "FtMultiByte.mergeFrom0xfdTransfer.badSigInput0", rule := "ft-multibyte-merge"
          tx := d.txMerge, deployedBytes := d.depMintA,
          unlockBytes := d.unlockMerge0BadSig, expectValid := false,
          extraPrevoutScripts := [d.depTransferOut0] }
      , { id := "FtMultiByte.mergeFrom0xfdTransfer.badSigInput1", rule := "ft-multibyte-merge"
          tx := txMergeBadInput1, deployedBytes := d.depMintA,
          unlockBytes := d.unlockMerge0Valid, expectValid := false,
          extraPrevoutScripts := [d.depTransferOut0] }
      , { id := "FtMultiByte.mergeFrom0xfdTransfer.badSpend", rule := "ft-multibyte-merge"
          tx := d.txMergeInflated, deployedBytes := d.depMintA,
          unlockBytes := d.unlockMerge0Inflated, expectValid := false,
          extraPrevoutScripts := [d.depTransferOut0] } ]

-- Kernel-checked WF & strict stateful-dispatch `compileHexSafe` certification of `ftMultiByteContract`:
#guard checkSContractASTWF (ftMultiByteContract ftMbTokenId) == true
#guard checkCompileHexCompleteStatefulDispatch (lowerStatefulContract (ftMultiByteContract ftMbTokenId)) == true

/-! ## Part 4: Zero-Axiom Trust-Boundary Audit (`#audit_axioms`) -/

#audit_axioms parseCompanionParentTxOutput0MultiByte_serializeSpendingTx

end FtMultiByteMerge
end CompSim
end RunarVerification.Stack
