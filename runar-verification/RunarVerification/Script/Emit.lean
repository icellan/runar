import RunarVerification.Script.Emit.Defs

/-!
# Bitcoin Script — Emit proofs

Soundness and encoding lemmas for `RunarVerification.Script.Emit.Defs`.
Re-exports `RunarVerification.Script.Emit.Defs` so all existing
`import RunarVerification.Script.Emit` callers see the full surface.
-/

namespace RunarVerification.Script
namespace Emit

open RunarVerification.Stack
open RunarVerification.Script

private theorem absToBytesLE_zero : absToBytesLE 0 = [] := by
  rw [absToBytesLE.eq_1]; rfl

private theorem absToBytesLE_lt256 (n : Nat) (h1 : n ≠ 0) (h2 : n < 256) :
    absToBytesLE n = [UInt8.ofNat (n &&& 0xff)] := by
  rw [absToBytesLE.eq_1, dif_neg h1]
  have h0 : n >>> 8 = 0 := by rw [Nat.shiftRight_eq_div_pow]; omega
  calc UInt8.ofNat (n &&& 0xff) :: absToBytesLE (n >>> 8)
      = UInt8.ofNat (n &&& 0xff) :: absToBytesLE 0 :=
        congrArg (fun k => UInt8.ofNat (n &&& 0xff) :: absToBytesLE k) h0
    _ = [UInt8.ofNat (n &&& 0xff)] :=
        congrArg (UInt8.ofNat (n &&& 0xff) :: ·) absToBytesLE_zero

private theorem absToBytesLE_256 : absToBytesLE 256 = [0x00, 0x01] := by
  rw [absToBytesLE.eq_1, dif_neg (by decide : (256 : Nat) ≠ 0)]
  have h1 : (256 : Nat) >>> 8 = 1 := by decide
  have hlo : UInt8.ofNat (256 &&& 0xff) = (0x00 : UInt8) := by decide
  rw [hlo]
  calc (0x00 : UInt8) :: absToBytesLE (256 >>> 8)
      = (0x00 : UInt8) :: absToBytesLE 1 := congrArg (fun k => (0x00 : UInt8) :: absToBytesLE k) h1
    _ = [0x00, 0x01] := by rw [absToBytesLE_lt256 1 (by decide) (by decide)]; rfl

private theorem absToBytesLE_2144 : absToBytesLE 2144 = [0x60, 0x08] := by
  rw [absToBytesLE.eq_1, dif_neg (by decide : (2144 : Nat) ≠ 0)]
  have h8 : (2144 : Nat) >>> 8 = 8 := by decide
  have hlo : UInt8.ofNat (2144 &&& 0xff) = (0x60 : UInt8) := by decide
  rw [hlo]
  calc (0x60 : UInt8) :: absToBytesLE (2144 >>> 8)
      = (0x60 : UInt8) :: absToBytesLE 8 := congrArg (fun k => (0x60 : UInt8) :: absToBytesLE k) h8
    _ = [0x60, 0x08] := by rw [absToBytesLE_lt256 8 (by decide) (by decide)]; rfl

theorem encodeScriptNumber_20 : encodeScriptNumber 20 = ByteArray.mk #[0x14] := by
  unfold encodeScriptNumber absNat; dsimp only
  rw [show Int.natAbs 20 = 20 from rfl, absToBytesLE_lt256 20 (by decide) (by decide)]; decide

theorem encodeScriptNumber_31 : encodeScriptNumber 31 = ByteArray.mk #[0x1f] := by
  unfold encodeScriptNumber absNat; dsimp only
  rw [show Int.natAbs 31 = 31 from rfl, absToBytesLE_lt256 31 (by decide) (by decide)]; decide

theorem encodeScriptNumber_32 : encodeScriptNumber 32 = ByteArray.mk #[0x20] := by
  unfold encodeScriptNumber absNat; dsimp only
  rw [show Int.natAbs 32 = 32 from rfl, absToBytesLE_lt256 32 (by decide) (by decide)]; decide

theorem encodeScriptNumber_64 : encodeScriptNumber 64 = ByteArray.mk #[0x40] := by
  unfold encodeScriptNumber absNat; dsimp only
  rw [show Int.natAbs 64 = 64 from rfl, absToBytesLE_lt256 64 (by decide) (by decide)]; decide

theorem encodeScriptNumber_256 : encodeScriptNumber 256 = ByteArray.mk #[0x00, 0x01] := by
  unfold encodeScriptNumber absNat; dsimp only
  rw [show Int.natAbs 256 = 256 from rfl, absToBytesLE_256]; decide

theorem encodeScriptNumber_2144 : encodeScriptNumber 2144 = ByteArray.mk #[0x60, 0x08] := by
  unfold encodeScriptNumber absNat; dsimp only
  rw [show Int.natAbs 2144 = 2144 from rfl, absToBytesLE_2144]; decide


namespace PatchProof

private def noPatchState (bytes : ByteArray) : PatchState :=
  { bytes := bytes,
    constructorSlotsRev := [],
    codeSepIndexSlotsRev := [],
    possibleCodeSeparatorOffsets := [0] }

private theorem loop_eq_append_extract
    (bs acc : ByteArray) (i j : Nat) (hij : j + i = bs.size) :
    ByteArray.foldlM.loop (m := Id)
        (fun a b => pure (a.push b)) bs bs.size (Nat.le_refl _) i j acc
      = acc ++ bs.extract j bs.size := by
  induction i generalizing j acc with
  | zero =>
    have hj_eq : j = bs.size := by omega
    unfold ByteArray.foldlM.loop
    by_cases hjlt : j < bs.size
    · omega
    · simp only [hjlt, ↓reduceDIte]
      have hempty : bs.extract j bs.size = ByteArray.empty := by
        apply ByteArray.ext
        simp [hj_eq]
      rw [hempty]
      show acc = acc ++ ByteArray.empty
      rw [ByteArray.append_empty]
  | succ i ih =>
    have hjlt : j < bs.size := by omega
    unfold ByteArray.foldlM.loop
    simp only [hjlt, ↓reduceDIte]
    show (Id.run do
      let b ← (pure (acc.push bs[j]) : Id ByteArray)
      ByteArray.foldlM.loop (m := Id)
        (fun a b' => pure (a.push b')) bs bs.size (Nat.le_refl _) i (j+1) b
      ) = acc ++ bs.extract j bs.size
    simp only [Id.run, pure_bind]
    rw [ih (acc.push bs[j]) (j+1) (by omega)]
    have hsplit :
        bs.extract j bs.size
          = bs.extract j (j+1) ++ bs.extract (j+1) bs.size :=
      ByteArray.extract_eq_extract_append_extract (j+1)
        (Nat.le_succ j) (by omega)
    rw [hsplit, ← ByteArray.append_assoc,
        ByteArray.extract_add_one (by omega),
        ByteArray.append_toByteArray_singleton]
    rfl

theorem foldl_push_eq_append (acc bs : ByteArray) :
    bs.foldl (init := acc) (fun a b => a.push b) = acc ++ bs := by
  show (Id.run <| ByteArray.foldlM (m := Id)
        (fun a b => pure (a.push b)) acc bs 0 bs.size) = acc ++ bs
  unfold ByteArray.foldlM
  simp only [Nat.le_refl, ↓reduceDIte, Id.run]
  have h := loop_eq_append_extract bs acc bs.size 0 (by omega)
  show ByteArray.foldlM.loop (m := Id)
        (fun a b => pure (a.push b)) bs bs.size (Nat.le_refl _) (bs.size - 0) 0 acc
      = acc ++ bs
  rw [Nat.sub_zero, h]
  rw [ByteArray.extract_zero_size]

theorem appendBA_eq_append (acc bs : ByteArray) :
    appendBA acc bs = acc ++ bs := by
  unfold appendBA
  exact foldl_push_eq_append acc bs

def flatStackOpHasNoPatchSites : StackOp → Bool
  | .placeholder _ _ => false
  | .pushCodesepIndex => false
  | .opcode _ => false
  | .ifOp _ _ => false
  | _ => true

def flatOpsHaveNoPatchSites : List StackOp → Bool
  | [] => true
  | op :: rest => flatStackOpHasNoPatchSites op && flatOpsHaveNoPatchSites rest

private theorem emitStackOpPatchedChecked_flat_no_patch_sites_eq_emitStackOp
    (op : StackOp) (acc : ByteArray)
    (hNoPatch : flatStackOpHasNoPatchSites op = true) :
    emitStackOpPatchedChecked op (noPatchState acc)
      = .ok (noPatchState (acc ++ emitStackOp op)) := by
  cases op with
  | push v =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | dup =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | swap =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | roll d =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | pick d =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | pickStruct d =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | drop =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | nip =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | over =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | rot =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | tuck =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]
  | opcode name =>
      simp [flatStackOpHasNoPatchSites] at hNoPatch
  | ifOp thn els =>
      simp [flatStackOpHasNoPatchSites] at hNoPatch
  | placeholder i n =>
      simp [flatStackOpHasNoPatchSites] at hNoPatch
  | pushCodesepIndex =>
      simp [flatStackOpHasNoPatchSites] at hNoPatch
  | rawBytes b =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState,
        PatchState.append, appendBA_eq_append]

private theorem emitOpsPatchedAuxChecked_flat_no_patch_sites_eq_emitOps :
    ∀ (ops : List StackOp) (acc : ByteArray),
      flatOpsHaveNoPatchSites ops = true →
      emitOpsPatchedAuxChecked ops (noPatchState acc)
        = .ok (noPatchState (acc ++ emitOps ops))
  | [], acc, _ => by
      simp [emitOpsPatchedAuxChecked, emitOps, noPatchState]
  | op :: rest, acc, hNoPatch => by
      have hOp : flatStackOpHasNoPatchSites op = true := by
        cases h : flatStackOpHasNoPatchSites op <;>
          simp [flatOpsHaveNoPatchSites, h] at hNoPatch ⊢
      have hRest : flatOpsHaveNoPatchSites rest = true := by
        cases h : flatOpsHaveNoPatchSites rest <;>
          simp [flatOpsHaveNoPatchSites, h] at hNoPatch ⊢
      unfold emitOpsPatchedAuxChecked
      rw [emitStackOpPatchedChecked_flat_no_patch_sites_eq_emitStackOp
        op acc hOp]
      change
        emitOpsPatchedAuxChecked rest (noPatchState (acc ++ emitStackOp op))
          = Except.ok (noPatchState (acc ++ emitOps (op :: rest)))
      rw [emitOpsPatchedAuxChecked_flat_no_patch_sites_eq_emitOps
        rest (acc ++ emitStackOp op) hRest]
      simp [emitOps, noPatchState, ByteArray.append_assoc]

theorem emitOpsWithCodeSepPatches_flat_no_patch_sites_bytes_eq_emitOps
    (ops : List StackOp) (r : EmitResult)
    (hNoPatch : flatOpsHaveNoPatchSites ops = true)
    (hPatch : emitOpsWithCodeSepPatches ops = .ok r) :
    r.bytes = emitOps ops := by
  unfold emitOpsWithCodeSepPatches at hPatch
  change
    (do
      let st ← emitOpsPatchedAuxChecked ops (noPatchState ByteArray.empty)
      Except.ok st.finish) = Except.ok r at hPatch
  rw [emitOpsPatchedAuxChecked_flat_no_patch_sites_eq_emitOps ops ByteArray.empty
    hNoPatch] at hPatch
  simp [noPatchState, PatchState.finish] at hPatch
  cases hPatch
  rfl

theorem emitWithCodeSepPatches_single_public_flat_no_patch_sites_bytes_eq_emit
    (p : StackProgram) (m : StackMethod) (r : EmitResult)
    (hPublic : publicMethodsOf p = [m])
    (hNoPatch : flatOpsHaveNoPatchSites m.ops = true)
    (hPatch : emitWithCodeSepPatches p = .ok r) :
    r.bytes = emit p := by
  unfold emitWithCodeSepPatches at hPatch
  rw [hPublic] at hPatch
  simp at hPatch
  unfold emit
  rw [hPublic]
  simp only
  exact emitOpsWithCodeSepPatches_flat_no_patch_sites_bytes_eq_emitOps
    m.ops r hNoPatch hPatch

/-! ### Generalised: nested IFs

The flat predicate `flatOpsHaveNoPatchSites` rejects `.ifOp` outright,
which is too restrictive for the public-method bodies emitted by the
production compiler (the peephole pipeline routinely produces nested
IFs even when no code-separator / placeholder sites exist).

The mutual predicate `opsHaveNoPatchSites` (defined in `Emit`) allows
`.ifOp` provided every branch is itself patch-site-free. The lemmas
below extend the no-patch-sites byte-equality bridge to that wider
subset by mutual recursion on `stackOpHasNoPatchSites` /
`opsHaveNoPatchSites`.

The state-preservation invariant we ride on is that whenever
`opsHaveNoPatchSites ops = true`, processing `ops` through the patched
emitter does not modify `possibleCodeSeparatorOffsets`. Because the
top-level entry begins with `possibleCodeSeparatorOffsets := [0]`
(`noPatchState ByteArray.empty`), every recursive call stays at
`[0]` and `natListUnion [0] [0] = [0]` discharges the IF-join
bookkeeping. -/

private theorem natListUnion_singleton_zero_self :
    natListUnion [0] [0] = [0] := by
  decide

private theorem noPatchState_appendByte (acc : ByteArray) (b : UInt8) :
    (noPatchState acc).appendByte b
      = noPatchState (acc ++ ByteArray.mk #[b]) := by
  have hpush : ∀ (a : ByteArray) (x : UInt8),
      a.push x = a ++ ByteArray.mk #[x] := by
    intro a x; apply ByteArray.ext; simp
  simp [noPatchState, PatchState.appendByte, hpush]

private theorem noPatchState_append_bytes (acc bs : ByteArray) :
    (noPatchState acc).append bs = noPatchState (acc ++ bs) := by
  simp [noPatchState, PatchState.append, appendBA_eq_append]

mutual

private theorem emitStackOpPatchedChecked_no_patch_sites_eq_emitStackOp
    (op : StackOp) (acc : ByteArray)
    (hNoPatch : stackOpHasNoPatchSites op = true) :
    emitStackOpPatchedChecked op (noPatchState acc)
      = .ok (noPatchState (acc ++ emitStackOp op)) := by
  cases op with
  | push v =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | dup =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | swap =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | roll d =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | pick d =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | pickStruct d =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | drop =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | nip =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | over =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | rot =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | tuck =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | opcode name =>
      by_cases hCs : name = "OP_CODESEPARATOR"
      · subst hCs
        simp [stackOpHasNoPatchSites] at hNoPatch
      · -- The `.opcode name` case for non-`OP_CODESEPARATOR` reduces to
        -- the catch-all `op, st => .ok (st.append (emitStackOp op))` branch.
        have hUnfold :
            emitStackOpPatchedChecked (.opcode name) (noPatchState acc)
              = .ok ((noPatchState acc).append (emitStackOp (.opcode name))) := by
          unfold emitStackOpPatchedChecked
          split <;> first
            | rfl
            | (rename_i hname; injection hname with hname'; exact absurd hname' hCs)
            | (rename_i hname; cases hname)
        rw [hUnfold, noPatchState_append_bytes]
  | placeholder i n =>
      simp [stackOpHasNoPatchSites] at hNoPatch
  | pushCodesepIndex =>
      simp [stackOpHasNoPatchSites] at hNoPatch
  | rawBytes b =>
      simp [emitStackOpPatchedChecked, emitStackOp, noPatchState_append_bytes]
  | ifOp thn els =>
      -- Common preparation for every IF case: extract `thn` no-patch-sites
      -- and run the inductive step on `thn`.
      have hThn : opsHaveNoPatchSites thn = true := by
        cases els with
        | none =>
            simp [stackOpHasNoPatchSites] at hNoPatch; exact hNoPatch
        | some elsB =>
            cases elsB with
            | nil =>
                simp [stackOpHasNoPatchSites, opsHaveNoPatchSites] at hNoPatch
                exact hNoPatch
            | cons elsHead elsTail =>
                have h := hNoPatch
                simp [stackOpHasNoPatchSites] at h
                exact h.1
      have hIH1 := emitOpsPatchedAuxChecked_no_patch_sites_eq_emitOps thn
        (acc ++ ByteArray.mk #[0x63]) hThn
      -- Unfold the .ifOp branch of emitStackOpPatchedChecked.
      unfold emitStackOpPatchedChecked
      -- Use `simp only` to rewrite the inner bind chain via hIH1.
      rw [noPatchState_appendByte]
      -- Reduce: `emitOpsPatchedAuxChecked thn (noPatchState (acc ++ #[0x63])) = .ok ...`
      simp only [hIH1, Bind.bind, Except.bind]
      -- Goal now has substituted `stThen := noPatchState (acc ++ #[0x63] ++ emitOps thn)`.
      -- Split into the three sub-cases of `els`.
      cases els with
      | none =>
          -- Reduces to a single `.ok (... appendByte 0x68)`.
          show Except.ok _ = _
          simp [noPatchState, natListUnion_singleton_zero_self,
            PatchState.appendByte, emitStackOp]
          apply ByteArray.ext
          simp
      | some elsB =>
          cases elsB with
          | nil =>
              show Except.ok _ = _
              simp [noPatchState, natListUnion_singleton_zero_self,
                PatchState.appendByte, emitStackOp]
              apply ByteArray.ext
              simp
          | cons elsHead elsTail =>
              have hEls : opsHaveNoPatchSites (elsHead :: elsTail) = true := by
                have h := hNoPatch
                simp [stackOpHasNoPatchSites] at h
                exact h.2
              -- After the outer bind has substituted `stThen := noPatchState ...`,
              -- the residual state-record on which `elsB` runs equals
              -- `noPatchState (acc ++ #[0x63] ++ emitOps thn ++ #[0x67])`.
              have hStart :
                  ({ (noPatchState
                        (acc ++ ByteArray.mk #[0x63] ++ emitOps thn)).appendByte 0x67 with
                      possibleCodeSeparatorOffsets :=
                        (noPatchState (acc ++ ByteArray.mk #[0x63])).possibleCodeSeparatorOffsets }
                    : PatchState)
                    = noPatchState
                        (acc ++ ByteArray.mk #[0x63] ++ emitOps thn
                          ++ ByteArray.mk #[0x67]) := by
                rw [noPatchState_appendByte]
                simp [noPatchState]
              simp only [hStart]
              have hIH2 := emitOpsPatchedAuxChecked_no_patch_sites_eq_emitOps
                (elsHead :: elsTail)
                (acc ++ ByteArray.mk #[0x63] ++ emitOps thn ++ ByteArray.mk #[0x67]) hEls
              rw [hIH2]
              show Except.ok _ = _
              simp [noPatchState, natListUnion_singleton_zero_self,
                PatchState.appendByte, emitStackOp]
              apply ByteArray.ext
              simp [ByteArray.append_assoc]

private theorem emitOpsPatchedAuxChecked_no_patch_sites_eq_emitOps
    (ops : List StackOp) (acc : ByteArray)
    (hNoPatch : opsHaveNoPatchSites ops = true) :
    emitOpsPatchedAuxChecked ops (noPatchState acc)
      = .ok (noPatchState (acc ++ emitOps ops)) := by
  cases ops with
  | nil =>
      simp [emitOpsPatchedAuxChecked, emitOps, noPatchState]
  | cons op rest =>
      have hOp : stackOpHasNoPatchSites op = true := by
        cases h : stackOpHasNoPatchSites op <;>
          simp [opsHaveNoPatchSites, h] at hNoPatch ⊢
      have hRest : opsHaveNoPatchSites rest = true := by
        cases h : opsHaveNoPatchSites rest <;>
          simp [opsHaveNoPatchSites, h] at hNoPatch ⊢
      unfold emitOpsPatchedAuxChecked
      rw [emitStackOpPatchedChecked_no_patch_sites_eq_emitStackOp op acc hOp]
      change
        emitOpsPatchedAuxChecked rest (noPatchState (acc ++ emitStackOp op))
          = Except.ok (noPatchState (acc ++ emitOps (op :: rest)))
      rw [emitOpsPatchedAuxChecked_no_patch_sites_eq_emitOps rest (acc ++ emitStackOp op) hRest]
      simp [emitOps, noPatchState, ByteArray.append_assoc]

end

theorem emitOpsWithCodeSepPatches_no_patch_sites_bytes_eq_emitOps
    (ops : List StackOp) (r : EmitResult)
    (hNoPatch : opsHaveNoPatchSites ops = true)
    (hPatch : emitOpsWithCodeSepPatches ops = .ok r) :
    r.bytes = emitOps ops := by
  unfold emitOpsWithCodeSepPatches at hPatch
  change
    (do
      let st ← emitOpsPatchedAuxChecked ops (noPatchState ByteArray.empty)
      Except.ok st.finish) = Except.ok r at hPatch
  rw [emitOpsPatchedAuxChecked_no_patch_sites_eq_emitOps ops ByteArray.empty
    hNoPatch] at hPatch
  simp [noPatchState, PatchState.finish] at hPatch
  cases hPatch
  rfl

theorem emitWithCodeSepPatches_single_public_no_patch_sites_bytes_eq_emit
    (p : StackProgram) (m : StackMethod) (r : EmitResult)
    (hPublic : publicMethodsOf p = [m])
    (hNoPatch : opsHaveNoPatchSites m.ops = true)
    (hPatch : emitWithCodeSepPatches p = .ok r) :
    r.bytes = emit p := by
  unfold emitWithCodeSepPatches at hPatch
  rw [hPublic] at hPatch
  simp at hPatch
  unfold emit
  rw [hPublic]
  simp only
  exact emitOpsWithCodeSepPatches_no_patch_sites_bytes_eq_emitOps
    m.ops r hNoPatch hPatch

end PatchProof

theorem emitWithCodeSepPatches_single_public_empty_ops_bytes_eq_emitFast
    (p : StackProgram) (m : StackMethod) (r : EmitResult)
    (hPublic : publicMethodsOf p = [m])
    (hOps : m.ops = [])
    (hPatch : emitWithCodeSepPatches p = .ok r) :
    r.bytes = emitFast p := by
  unfold emitWithCodeSepPatches at hPatch
  rw [hPublic] at hPatch
  simp at hPatch
  rw [hOps] at hPatch
  cases hPatch
  unfold emitFast
  rw [hPublic]
  simp [hOps, emitOpsFast, emitOpsFastAux, PatchState.finish]

private theorem emit_ba_toList_loop_eq (bs : ByteArray) :
    ∀ (k i : Nat) (acc : List UInt8),
      bs.size - i = k →
      ByteArray.toList.loop bs i acc =
        acc.reverse ++ bs.data.toList.drop i := by
  intro k
  induction k with
  | zero =>
      intro i acc hk
      have hi : bs.size ≤ i := by omega
      unfold ByteArray.toList.loop
      rw [if_neg (Nat.not_lt.mpr hi)]
      have hlen : bs.data.toList.length ≤ i := hi
      rw [List.drop_eq_nil_of_le hlen, List.append_nil]
  | succ k ih =>
      intro i acc hk
      have hi : i < bs.size := by omega
      unfold ByteArray.toList.loop
      rw [if_pos hi]
      rw [ih (i + 1) (bs.get! i :: acc) (by omega)]
      have hidx : i < bs.data.toList.length := hi
      have hgetEq : bs.get! i = bs.data.toList[i]'hidx := by
        show bs.data[i]! = _
        rw [getElem!_pos bs.data i hi]
        rfl
      rw [List.drop_eq_getElem_cons hidx, ← hgetEq, List.reverse_cons, List.append_assoc]
      rfl

private theorem emit_ba_toList_eq (bs : ByteArray) : bs.toList = bs.data.toList := by
  unfold ByteArray.toList
  simpa using emit_ba_toList_loop_eq bs bs.size 0 [] (by omega)

theorem emitOpsWithCodeSepPatches_sample :
    (match emitOpsWithCodeSepPatches
        [.push (.bigint 7), .opcode "OP_CODESEPARATOR", .pushCodesepIndex] with
     | .ok r =>
         r.bytes.toList == [0x57, 0xab, 0x51]
           && r.constructorSlots == []
           && r.codeSepIndexSlots ==
                [{ offset := 2, codeSeparatorOffset := 1, encodedSize := 1 }]
     | .error _ => false) = true := by
  simp [emitOpsWithCodeSepPatches, emitOpsPatchedAuxChecked, emitStackOpPatchedChecked,
    PatchState.finish, PatchState.append, PatchState.appendByte, emitStackOp,
    encodePushVal, encodePushBigInt, appendBA, Bind.bind, Except.bind, emit_ba_toList_eq]
  decide

theorem emitOpsWithCodeSepPatches_constructorSlot_sample :
    (match emitOpsWithCodeSepPatches
        [.placeholder 3 "owner", .opcode "OP_CODESEPARATOR", .pushCodesepIndex] with
     | .ok r =>
         r.bytes.toList == [0x00, 0xab, 0x51]
           && r.constructorSlots ==
                [{ offset := 0, paramIndex := 3, paramName := "owner" }]
           && r.codeSepIndexSlots ==
                [{ offset := 2, codeSeparatorOffset := 1, encodedSize := 1 }]
     | .error _ => false) = true := by
  simp [emitOpsWithCodeSepPatches, emitOpsPatchedAuxChecked, emitStackOpPatchedChecked,
    PatchState.finish, PatchState.append, PatchState.appendByte,
    encodePushBigInt, appendBA, Bind.bind, Except.bind, emit_ba_toList_eq]
  decide

theorem emitWithCodeSepPatches_dispatchOffset_sample :
    (let p : StackProgram :=
      { contractName := "C",
        methods :=
          [{ name := "a",
             ops := [.opcode "OP_CODESEPARATOR", .pushCodesepIndex],
             maxStackDepth := 0 },
           { name := "b", ops := [], maxStackDepth := 0 }] }
    match emitWithCodeSepPatches p with
    | .ok r =>
        r.bytes.toList ==
            [0x76, 0x00, 0x9c, 0x63, 0x75, 0xab, 0x55,
             0x67, 0x51, 0x9d, 0x68]
          && r.codeSepIndexSlots ==
              [{ offset := 6, codeSeparatorOffset := 5, encodedSize := 1 }]
     | .error _ => false) = true := by
  simp [emitWithCodeSepPatches, publicMethodsOf, PatchState.finish,
    Bind.bind, Except.bind, emit_ba_toList_eq]
  decide

theorem emitWithCodeSepPatches_dispatchBranchReset_sample :
    (let p : StackProgram :=
      { contractName := "C",
        methods :=
          [{ name := "a",
             ops := [.opcode "OP_CODESEPARATOR"],
             maxStackDepth := 0 },
           { name := "b",
             ops := [.pushCodesepIndex],
             maxStackDepth := 0 }] }
    match emitWithCodeSepPatches p with
    | .ok r =>
        r.bytes.toList ==
            [0x76, 0x00, 0x9c, 0x63, 0x75, 0xab,
             0x67, 0x51, 0x9d, 0x00, 0x68]
          && r.codeSepIndexSlots ==
              [{ offset := 9, codeSeparatorOffset := 0, encodedSize := 1 }]
    | .error _ => false) = true := by
  simp [emitWithCodeSepPatches, publicMethodsOf, PatchState.finish,
    Bind.bind, Except.bind, emit_ba_toList_eq]
  decide

theorem emitOpsWithCodeSepPatches_branchLocalElse_sample :
    (match emitOpsWithCodeSepPatches
        [.ifOp [.opcode "OP_CODESEPARATOR"] (some [.pushCodesepIndex])] with
     | .ok r =>
         r.bytes.toList == [0x63, 0xab, 0x67, 0x00, 0x68]
           && r.codeSepIndexSlots ==
                [{ offset := 3, codeSeparatorOffset := 0, encodedSize := 1 }]
     | .error _ => false) = true := by
  simp [emitOpsWithCodeSepPatches, emitOpsPatchedAuxChecked, emitStackOpPatchedChecked,
    PatchState.finish, PatchState.append, PatchState.appendByte,
    encodePushBigInt, appendBA, Bind.bind, Except.bind, emit_ba_toList_eq]
  decide

theorem emitOpsWithCodeSepPatches_ambiguousJoin_sample :
    (match emitOpsWithCodeSepPatches
        [.ifOp [.opcode "OP_CODESEPARATOR"] none, .pushCodesepIndex] with
     | .error (.ambiguousCodeSepIndex 3 [1, 0]) => true
     | _ => false) = true := by
  simp [emitOpsWithCodeSepPatches, emitOpsPatchedAuxChecked, emitStackOpPatchedChecked,
    PatchState.appendByte, natListUnion, Bind.bind, Except.bind]
  decide

end Emit
end RunarVerification.Script
