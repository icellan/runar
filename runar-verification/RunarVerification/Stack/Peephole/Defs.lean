import RunarVerification.Stack.Syntax

/-!
# Stack IR — Peephole Optimizer Definitions (Executable Core)

Pure executable definitions and kernel-proved `@[csimp]` tail-recursive runtime twins
for all peephole passes (`peepholePassAll`, `peepholePostFold`,
`peepholeChainFold`, `peepholeRollPickFold`).

Imports ONLY `RunarVerification.Stack.Syntax` (zero dependency on `Stack.Eval`,
`ANF.Eval`, or proof modules) so `Pipeline.Defs` and test executables never
rebuild when peephole or VM proofs change.
-/

namespace RunarVerification.Stack
namespace Peephole

open RunarVerification.Stack

def applyDropAfterPush : List StackOp → List StackOp
  | [] => []
  | (.push _) :: .drop :: rest => applyDropAfterPush rest
  | op :: rest => op :: applyDropAfterPush rest


def applyDupDrop : List StackOp → List StackOp
  | [] => []
  | .dup :: .drop :: rest => applyDupDrop rest
  | op :: rest => op :: applyDupDrop rest


def applyDoubleSwap : List StackOp → List StackOp
  | [] => []
  | .swap :: .swap :: rest => applyDoubleSwap rest
  | op :: rest => op :: applyDoubleSwap rest


def applyEqualVerifyFuse : List StackOp → List StackOp
  | [] => []
  | .opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest =>
      .opcode "OP_EQUALVERIFY" :: applyEqualVerifyFuse rest
  | op :: rest => op :: applyEqualVerifyFuse rest


def applyCheckSigVerifyFuse : List StackOp → List StackOp
  | [] => []
  | .opcode "OP_CHECKSIG" :: .opcode "OP_VERIFY" :: rest =>
      .opcode "OP_CHECKSIGVERIFY" :: applyCheckSigVerifyFuse rest
  | op :: rest => op :: applyCheckSigVerifyFuse rest


def applyNumEqualVerifyFuse : List StackOp → List StackOp
  | [] => []
  | .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest =>
      .opcode "OP_NUMEQUALVERIFY" :: applyNumEqualVerifyFuse rest
  | op :: rest => op :: applyNumEqualVerifyFuse rest


def peepholePass (ops : List StackOp) : List StackOp :=
  applyEqualVerifyFuse <|
    applyCheckSigVerifyFuse <|
      applyNumEqualVerifyFuse <|
        applyDoubleSwap <|
          applyDupDrop <|
            applyDropAfterPush ops


def applyDoubleNot : List StackOp → List StackOp
  | [] => []
  | .opcode "OP_NOT" :: .opcode "OP_NOT" :: rest => applyDoubleNot rest
  | op :: rest => op :: applyDoubleNot rest


def applyDoubleNegate : List StackOp → List StackOp
  | [] => []
  | .opcode "OP_NEGATE" :: .opcode "OP_NEGATE" :: rest => applyDoubleNegate rest
  | op :: rest => op :: applyDoubleNegate rest


def applyAddZero : List StackOp → List StackOp
  | [] => []
  | .push (.bigint 0) :: .opcode "OP_ADD" :: rest => applyAddZero rest
  | op :: rest => op :: applyAddZero rest


def applyOneAdd : List StackOp → List StackOp
  | [] => []
  | .push (.bigint 1) :: .opcode "OP_ADD" :: rest => .opcode "OP_1ADD" :: applyOneAdd rest
  | op :: rest => op :: applyOneAdd rest


def applyPushOneAdd : List StackOp → List StackOp
  | [] => []
  | .push (.bigint a) :: .opcode "OP_1ADD" :: rest =>
      .push (.bigint (a + 1)) :: applyPushOneAdd rest
  | op :: rest => op :: applyPushOneAdd rest


def applyPushOneSub : List StackOp → List StackOp
  | [] => []
  | .push (.bigint a) :: .opcode "OP_1SUB" :: rest =>
      .push (.bigint (a - 1)) :: applyPushOneSub rest
  | op :: rest => op :: applyPushOneSub rest


def applySubZero : List StackOp → List StackOp
  | [] => []
  | .push (.bigint 0) :: .opcode "OP_SUB" :: rest => applySubZero rest
  | op :: rest => op :: applySubZero rest


def applyDoubleSha256 : List StackOp → List StackOp
  | [] => []
  | .opcode "OP_SHA256" :: .opcode "OP_SHA256" :: rest =>
      .opcode "OP_HASH256" :: applyDoubleSha256 rest
  | op :: rest => op :: applyDoubleSha256 rest


def peepholePassProved (ops : List StackOp) : List StackOp :=
  applyDoubleSha256 <|
    applyOneAdd <|
      applySubZero <|
        applyAddZero <|
          applyDoubleNegate <|
            applyDoubleNot <|
              applyDropAfterPush ops


def peepholePassFull (ops : List StackOp) : List StackOp :=
  applyCheckSigVerifyFuse <|
    applyNumEqualVerifyFuse <|
      applyDoubleSwap <|
        applyDupDrop <|
          applyDoubleSha256 <|
            applyOneAdd <|
              applySubZero <|
                applyAddZero <|
                  applyDoubleNegate <|
                    applyDoubleNot <|
                      applyDropAfterPush ops


def applyOneSub : List StackOp → List StackOp
  | [] => []
  | .push (.bigint 1) :: .opcode "OP_SUB" :: rest => .opcode "OP_1SUB" :: applyOneSub rest
  | op :: rest => op :: applyOneSub rest


def applyDoubleOver : List StackOp → List StackOp
  | [] => []
  | .over :: .over :: rest => .opcode "OP_2DUP" :: applyDoubleOver rest
  | op :: rest => op :: applyDoubleOver rest


def applyDoubleDrop : List StackOp → List StackOp
  | [] => []
  | .drop :: .drop :: rest => .opcode "OP_2DROP" :: applyDoubleDrop rest
  | op :: rest => op :: applyDoubleDrop rest


def applyZeroNumEqual : List StackOp → List StackOp
  | [] => []
  -- Leave `[push 0, OP_NUMEQUAL, OP_VERIFY]` for `applyNumEqualVerifyFuse`
  -- (TS one-pass: SWAP SWAP elim and NUMEQUAL+VERIFY fuse in the same
  -- left-to-right scan, so PUSH 0 never sits next to a bare NUMEQUAL).
  | .push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest =>
      .push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" ::
        applyZeroNumEqual rest
  | .push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest =>
      .opcode "OP_NOT" :: applyZeroNumEqual rest
  | op :: rest => op :: applyZeroNumEqual rest


def applyPushPushAdd : List StackOp → List StackOp
  | [] => []
  | .push (.bigint a) :: .push (.bigint b) :: .opcode "OP_ADD" :: rest =>
      .push (.bigint (a + b)) :: applyPushPushAdd rest
  | op :: rest => op :: applyPushPushAdd rest


def applyPushPushSub : List StackOp → List StackOp
  | [] => []
  | .push (.bigint a) :: .push (.bigint b) :: .opcode "OP_SUB" :: rest =>
      .push (.bigint (a - b)) :: applyPushPushSub rest
  | op :: rest => op :: applyPushPushSub rest


def applyPushPushMul : List StackOp → List StackOp
  | [] => []
  | .push (.bigint a) :: .push (.bigint b) :: .opcode "OP_MUL" :: rest =>
      .push (.bigint (a * b)) :: applyPushPushMul rest
  | op :: rest => op :: applyPushPushMul rest


def applyPushAddPushAdd : List StackOp → List StackOp
  | [] => []
  | .push (.bigint a) :: .opcode "OP_ADD" ::
    .push (.bigint b) :: .opcode "OP_ADD" :: rest =>
      .push (.bigint (a + b)) :: .opcode "OP_ADD" :: applyPushAddPushAdd rest
  | op :: rest => op :: applyPushAddPushAdd rest


def applyPushAddPushSub : List StackOp → List StackOp
  | [] => []
  | .push (.bigint a) :: .opcode "OP_SUB" ::
    .push (.bigint b) :: .opcode "OP_SUB" :: rest =>
      .push (.bigint (a + b)) :: .opcode "OP_SUB" :: applyPushAddPushSub rest
  | op :: rest => op :: applyPushAddPushSub rest


def applyCheckMultiSigVerifyFuse : List StackOp → List StackOp
  | [] => []
  | .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest =>
      .opcode "OP_CHECKMULTISIGVERIFY" :: applyCheckMultiSigVerifyFuse rest
  | op :: rest => op :: applyCheckMultiSigVerifyFuse rest

/-- True when `op` provably leaves a canonical boolean (`0`/`1` or `Bool`) on the stack.
Mirrors `producesCanonicalBool` in `packages/runar-compiler/src/optimizer/peephole.ts` (F-001). -/
def producesCanonicalBool : StackOp → Bool
  | .opcode "OP_EQUAL"              => true
  | .opcode "OP_NUMEQUAL"           => true
  | .opcode "OP_NUMNOTEQUAL"        => true
  | .opcode "OP_LESSTHAN"           => true
  | .opcode "OP_GREATERTHAN"        => true
  | .opcode "OP_LESSTHANOREQUAL"    => true
  | .opcode "OP_GREATERTHANOREQUAL" => true
  | .opcode "OP_BOOLAND"            => true
  | .opcode "OP_BOOLOR"             => true
  | .opcode "OP_WITHIN"             => true
  | .opcode "OP_NOT"                => true
  | .opcode "OP_0NOTEQUAL"          => true
  | .opcode "OP_CHECKSIG"           => true
  | .opcode "OP_CHECKMULTISIG"      => true
  | .push (.bool _)                 => true
  | .push (.bigint 0)               => true
  | .push (.bigint 1)               => true
  | _                               => false

/-- Guarded double-NOT elimination (F-001): eliminates `[OP_NOT, OP_NOT]` only
when the preceding op satisfies `producesCanonicalBool`, mirroring the 3-op
`<canonical-bool producer>, OP_NOT, OP_NOT → <canonical-bool producer>` rule
in `packages/runar-compiler/src/optimizer/peephole.ts` (including repeated
`OP_NOT` pairs produced by TS's fixed-point loop). -/
def applyGuardedDoubleNotAux (prevCanonBool : Bool) : List StackOp → List StackOp
  | [] => []
  | .opcode "OP_NOT" :: .opcode "OP_NOT" :: rest =>
      if prevCanonBool then
        applyGuardedDoubleNotAux true rest
      else
        .opcode "OP_NOT" :: applyGuardedDoubleNotAux true (.opcode "OP_NOT" :: rest)
  | op :: rest =>
      op :: applyGuardedDoubleNotAux (producesCanonicalBool op) rest

def applyGuardedDoubleNot (ops : List StackOp) : List StackOp :=
  applyGuardedDoubleNotAux false ops


def peepholePassFullPlus (ops : List StackOp) : List StackOp :=
  applyCheckSigVerifyFuse <|
    applyNumEqualVerifyFuse <|
      applyDoubleSwap <|
        applyDupDrop <|
          applyDoubleSha256 <|
            applyOneAdd <|
              applySubZero <|
                applyAddZero <|
                  applyDoubleNegate <|
                    applyDoubleNot <|
                      applyDropAfterPush <|
                        applyEqualVerifyFuse ops


/-! ## Tail-recursive runtime implementations (Phase 4-D)

The structural-recursive `apply*` definitions above keep their auto-generated
`.eq_*` and `.induct` equation lemmas — which the soundness proofs in this
file directly reference — but they are NOT tail-recursive. The
non-tail recursive `op :: applyXxx rest` form builds `cons` frames on
the way back up the call stack, which overflows the Lean interpreter's
per-thread stack on op lists with tens of thousands of entries (e.g.
SHA-256 partial-block codegen produces ~70K-op lists).

We provide a tail-recursive runtime twin for each `apply*` rule and
attach it via a kernel-proved `@[csimp]` equality theorem (`@f = @f.tr`).
Both compiled native code AND the Lean bytecode interpreter use the TR
implementation, while definitional unfolding, `simp`, and proof-side
reasoning still see the original structural definition — with zero
unproved `@[implemented_by]` trust assumptions.

Each TR shadow uses the standard accumulator-then-reverse pattern:
walk the input list with a tail call, prepending to an accumulator,
and reverse the accumulator on the empty tail.

These shadows and `@[csimp]` theorems are placed BEFORE `peepholePassAllFlat`
(and any caller of the rules) so that when the compiler emits C code for the
chain, it substitutes the proved-equal TR implementation at each call site. -/

private def applyDropAfterPush.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | (.push _) :: .drop :: rest, acc => applyDropAfterPush.tr.go rest acc
  | op :: rest, acc => applyDropAfterPush.tr.go rest (op :: acc)

@[inline] def applyDropAfterPush.tr (ops : List StackOp) : List StackOp :=
  applyDropAfterPush.tr.go ops []

private theorem applyDropAfterPush_tr_go_eq (ops acc : List StackOp) :
    applyDropAfterPush.tr.go ops acc = acc.reverse ++ applyDropAfterPush ops := by
  fun_induction applyDropAfterPush.tr.go ops acc <;> simp_all [applyDropAfterPush]

@[csimp] theorem applyDropAfterPush_eq_tr : @applyDropAfterPush = @applyDropAfterPush.tr := by
  funext ops; simpa [applyDropAfterPush.tr] using (applyDropAfterPush_tr_go_eq ops []).symm

private def applyDupDrop.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .dup :: .drop :: rest, acc => applyDupDrop.tr.go rest acc
  | op :: rest, acc => applyDupDrop.tr.go rest (op :: acc)

@[inline] def applyDupDrop.tr (ops : List StackOp) : List StackOp :=
  applyDupDrop.tr.go ops []

private theorem applyDupDrop_tr_go_eq (ops acc : List StackOp) :
    applyDupDrop.tr.go ops acc = acc.reverse ++ applyDupDrop ops := by
  fun_induction applyDupDrop.tr.go ops acc <;> simp_all [applyDupDrop]

@[csimp] theorem applyDupDrop_eq_tr : @applyDupDrop = @applyDupDrop.tr := by
  funext ops; simpa [applyDupDrop.tr] using (applyDupDrop_tr_go_eq ops []).symm

private def applyDoubleSwap.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .swap :: .swap :: rest, acc => applyDoubleSwap.tr.go rest acc
  | op :: rest, acc => applyDoubleSwap.tr.go rest (op :: acc)

@[inline] def applyDoubleSwap.tr (ops : List StackOp) : List StackOp :=
  applyDoubleSwap.tr.go ops []

private theorem applyDoubleSwap_tr_go_eq (ops acc : List StackOp) :
    applyDoubleSwap.tr.go ops acc = acc.reverse ++ applyDoubleSwap ops := by
  fun_induction applyDoubleSwap.tr.go ops acc <;> simp_all [applyDoubleSwap]

@[csimp] theorem applyDoubleSwap_eq_tr : @applyDoubleSwap = @applyDoubleSwap.tr := by
  funext ops; simpa [applyDoubleSwap.tr] using (applyDoubleSwap_tr_go_eq ops []).symm

private def applyEqualVerifyFuse.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest, acc =>
      applyEqualVerifyFuse.tr.go rest (.opcode "OP_EQUALVERIFY" :: acc)
  | op :: rest, acc => applyEqualVerifyFuse.tr.go rest (op :: acc)

@[inline] def applyEqualVerifyFuse.tr (ops : List StackOp) : List StackOp :=
  applyEqualVerifyFuse.tr.go ops []

private theorem applyEqualVerifyFuse_tr_go_eq (ops acc : List StackOp) :
    applyEqualVerifyFuse.tr.go ops acc = acc.reverse ++ applyEqualVerifyFuse ops := by
  fun_induction applyEqualVerifyFuse.tr.go ops acc <;> simp_all [applyEqualVerifyFuse]

@[csimp] theorem applyEqualVerifyFuse_eq_tr : @applyEqualVerifyFuse = @applyEqualVerifyFuse.tr := by
  funext ops; simpa [applyEqualVerifyFuse.tr] using (applyEqualVerifyFuse_tr_go_eq ops []).symm

private def applyCheckSigVerifyFuse.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .opcode "OP_CHECKSIG" :: .opcode "OP_VERIFY" :: rest, acc =>
      applyCheckSigVerifyFuse.tr.go rest (.opcode "OP_CHECKSIGVERIFY" :: acc)
  | op :: rest, acc => applyCheckSigVerifyFuse.tr.go rest (op :: acc)

@[inline] def applyCheckSigVerifyFuse.tr (ops : List StackOp) : List StackOp :=
  applyCheckSigVerifyFuse.tr.go ops []

private theorem applyCheckSigVerifyFuse_tr_go_eq (ops acc : List StackOp) :
    applyCheckSigVerifyFuse.tr.go ops acc = acc.reverse ++ applyCheckSigVerifyFuse ops := by
  fun_induction applyCheckSigVerifyFuse.tr.go ops acc <;> simp_all [applyCheckSigVerifyFuse]

@[csimp] theorem applyCheckSigVerifyFuse_eq_tr :
    @applyCheckSigVerifyFuse = @applyCheckSigVerifyFuse.tr := by
  funext ops; simpa [applyCheckSigVerifyFuse.tr] using (applyCheckSigVerifyFuse_tr_go_eq ops []).symm

private def applyNumEqualVerifyFuse.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest, acc =>
      applyNumEqualVerifyFuse.tr.go rest (.opcode "OP_NUMEQUALVERIFY" :: acc)
  | op :: rest, acc => applyNumEqualVerifyFuse.tr.go rest (op :: acc)

@[inline] def applyNumEqualVerifyFuse.tr (ops : List StackOp) : List StackOp :=
  applyNumEqualVerifyFuse.tr.go ops []

private theorem applyNumEqualVerifyFuse_tr_go_eq (ops acc : List StackOp) :
    applyNumEqualVerifyFuse.tr.go ops acc = acc.reverse ++ applyNumEqualVerifyFuse ops := by
  fun_induction applyNumEqualVerifyFuse.tr.go ops acc <;> simp_all [applyNumEqualVerifyFuse]

@[csimp] theorem applyNumEqualVerifyFuse_eq_tr :
    @applyNumEqualVerifyFuse = @applyNumEqualVerifyFuse.tr := by
  funext ops; simpa [applyNumEqualVerifyFuse.tr] using (applyNumEqualVerifyFuse_tr_go_eq ops []).symm

private def applyDoubleNot.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .opcode "OP_NOT" :: .opcode "OP_NOT" :: rest, acc => applyDoubleNot.tr.go rest acc
  | op :: rest, acc => applyDoubleNot.tr.go rest (op :: acc)

@[inline] def applyDoubleNot.tr (ops : List StackOp) : List StackOp :=
  applyDoubleNot.tr.go ops []

private theorem applyDoubleNot_tr_go_eq (ops acc : List StackOp) :
    applyDoubleNot.tr.go ops acc = acc.reverse ++ applyDoubleNot ops := by
  fun_induction applyDoubleNot.tr.go ops acc <;> simp_all [applyDoubleNot]

@[csimp] theorem applyDoubleNot_eq_tr : @applyDoubleNot = @applyDoubleNot.tr := by
  funext ops; simpa [applyDoubleNot.tr] using (applyDoubleNot_tr_go_eq ops []).symm

private def applyDoubleNegate.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .opcode "OP_NEGATE" :: .opcode "OP_NEGATE" :: rest, acc => applyDoubleNegate.tr.go rest acc
  | op :: rest, acc => applyDoubleNegate.tr.go rest (op :: acc)

@[inline] def applyDoubleNegate.tr (ops : List StackOp) : List StackOp :=
  applyDoubleNegate.tr.go ops []

private theorem applyDoubleNegate_tr_go_eq (ops acc : List StackOp) :
    applyDoubleNegate.tr.go ops acc = acc.reverse ++ applyDoubleNegate ops := by
  fun_induction applyDoubleNegate.tr.go ops acc <;> simp_all [applyDoubleNegate]

@[csimp] theorem applyDoubleNegate_eq_tr : @applyDoubleNegate = @applyDoubleNegate.tr := by
  funext ops; simpa [applyDoubleNegate.tr] using (applyDoubleNegate_tr_go_eq ops []).symm

private def applyAddZero.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint 0) :: .opcode "OP_ADD" :: rest, acc => applyAddZero.tr.go rest acc
  | op :: rest, acc => applyAddZero.tr.go rest (op :: acc)

@[inline] def applyAddZero.tr (ops : List StackOp) : List StackOp :=
  applyAddZero.tr.go ops []

private theorem applyAddZero_tr_go_eq (ops acc : List StackOp) :
    applyAddZero.tr.go ops acc = acc.reverse ++ applyAddZero ops := by
  fun_induction applyAddZero.tr.go ops acc <;> simp_all [applyAddZero]

@[csimp] theorem applyAddZero_eq_tr : @applyAddZero = @applyAddZero.tr := by
  funext ops; simpa [applyAddZero.tr] using (applyAddZero_tr_go_eq ops []).symm

private def applyOneAdd.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint 1) :: .opcode "OP_ADD" :: rest, acc =>
      applyOneAdd.tr.go rest (.opcode "OP_1ADD" :: acc)
  | op :: rest, acc => applyOneAdd.tr.go rest (op :: acc)

@[inline] def applyOneAdd.tr (ops : List StackOp) : List StackOp :=
  applyOneAdd.tr.go ops []

private theorem applyOneAdd_tr_go_eq (ops acc : List StackOp) :
    applyOneAdd.tr.go ops acc = acc.reverse ++ applyOneAdd ops := by
  fun_induction applyOneAdd.tr.go ops acc <;> simp_all [applyOneAdd]

@[csimp] theorem applyOneAdd_eq_tr : @applyOneAdd = @applyOneAdd.tr := by
  funext ops; simpa [applyOneAdd.tr] using (applyOneAdd_tr_go_eq ops []).symm

private def applySubZero.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint 0) :: .opcode "OP_SUB" :: rest, acc => applySubZero.tr.go rest acc
  | op :: rest, acc => applySubZero.tr.go rest (op :: acc)

@[inline] def applySubZero.tr (ops : List StackOp) : List StackOp :=
  applySubZero.tr.go ops []

private theorem applySubZero_tr_go_eq (ops acc : List StackOp) :
    applySubZero.tr.go ops acc = acc.reverse ++ applySubZero ops := by
  fun_induction applySubZero.tr.go ops acc <;> simp_all [applySubZero]

@[csimp] theorem applySubZero_eq_tr : @applySubZero = @applySubZero.tr := by
  funext ops; simpa [applySubZero.tr] using (applySubZero_tr_go_eq ops []).symm

private def applyDoubleSha256.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .opcode "OP_SHA256" :: .opcode "OP_SHA256" :: rest, acc =>
      applyDoubleSha256.tr.go rest (.opcode "OP_HASH256" :: acc)
  | op :: rest, acc => applyDoubleSha256.tr.go rest (op :: acc)

@[inline] def applyDoubleSha256.tr (ops : List StackOp) : List StackOp :=
  applyDoubleSha256.tr.go ops []

private theorem applyDoubleSha256_tr_go_eq (ops acc : List StackOp) :
    applyDoubleSha256.tr.go ops acc = acc.reverse ++ applyDoubleSha256 ops := by
  fun_induction applyDoubleSha256.tr.go ops acc <;> simp_all [applyDoubleSha256]

@[csimp] theorem applyDoubleSha256_eq_tr : @applyDoubleSha256 = @applyDoubleSha256.tr := by
  funext ops; simpa [applyDoubleSha256.tr] using (applyDoubleSha256_tr_go_eq ops []).symm

private def applyOneSub.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint 1) :: .opcode "OP_SUB" :: rest, acc =>
      applyOneSub.tr.go rest (.opcode "OP_1SUB" :: acc)
  | op :: rest, acc => applyOneSub.tr.go rest (op :: acc)

@[inline] def applyOneSub.tr (ops : List StackOp) : List StackOp :=
  applyOneSub.tr.go ops []

private theorem applyOneSub_tr_go_eq (ops acc : List StackOp) :
    applyOneSub.tr.go ops acc = acc.reverse ++ applyOneSub ops := by
  fun_induction applyOneSub.tr.go ops acc <;> simp_all [applyOneSub]

@[csimp] theorem applyOneSub_eq_tr : @applyOneSub = @applyOneSub.tr := by
  funext ops; simpa [applyOneSub.tr] using (applyOneSub_tr_go_eq ops []).symm

private def applyDoubleOver.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .over :: .over :: rest, acc =>
      applyDoubleOver.tr.go rest (.opcode "OP_2DUP" :: acc)
  | op :: rest, acc => applyDoubleOver.tr.go rest (op :: acc)

@[inline] def applyDoubleOver.tr (ops : List StackOp) : List StackOp :=
  applyDoubleOver.tr.go ops []

private theorem applyDoubleOver_tr_go_eq (ops acc : List StackOp) :
    applyDoubleOver.tr.go ops acc = acc.reverse ++ applyDoubleOver ops := by
  fun_induction applyDoubleOver.tr.go ops acc <;> simp_all [applyDoubleOver]

@[csimp] theorem applyDoubleOver_eq_tr : @applyDoubleOver = @applyDoubleOver.tr := by
  funext ops; simpa [applyDoubleOver.tr] using (applyDoubleOver_tr_go_eq ops []).symm

private def applyDoubleDrop.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .drop :: .drop :: rest, acc =>
      applyDoubleDrop.tr.go rest (.opcode "OP_2DROP" :: acc)
  | op :: rest, acc => applyDoubleDrop.tr.go rest (op :: acc)

@[inline] def applyDoubleDrop.tr (ops : List StackOp) : List StackOp :=
  applyDoubleDrop.tr.go ops []

private theorem applyDoubleDrop_tr_go_eq (ops acc : List StackOp) :
    applyDoubleDrop.tr.go ops acc = acc.reverse ++ applyDoubleDrop ops := by
  fun_induction applyDoubleDrop.tr.go ops acc <;> simp_all [applyDoubleDrop]

@[csimp] theorem applyDoubleDrop_eq_tr : @applyDoubleDrop = @applyDoubleDrop.tr := by
  funext ops; simpa [applyDoubleDrop.tr] using (applyDoubleDrop_tr_go_eq ops []).symm

private def applyZeroNumEqual.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest, acc =>
      applyZeroNumEqual.tr.go rest
        (.opcode "OP_VERIFY" :: .opcode "OP_NUMEQUAL" :: .push (.bigint 0) :: acc)
  | .push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest, acc =>
      applyZeroNumEqual.tr.go rest (.opcode "OP_NOT" :: acc)
  | op :: rest, acc => applyZeroNumEqual.tr.go rest (op :: acc)

@[inline] def applyZeroNumEqual.tr (ops : List StackOp) : List StackOp :=
  applyZeroNumEqual.tr.go ops []

private theorem applyZeroNumEqual_tr_go_eq (ops acc : List StackOp) :
    applyZeroNumEqual.tr.go ops acc = acc.reverse ++ applyZeroNumEqual ops := by
  fun_induction applyZeroNumEqual.tr.go ops acc <;> simp_all [applyZeroNumEqual]

@[csimp] theorem applyZeroNumEqual_eq_tr : @applyZeroNumEqual = @applyZeroNumEqual.tr := by
  funext ops; simpa [applyZeroNumEqual.tr] using (applyZeroNumEqual_tr_go_eq ops []).symm

private def applyPushPushAdd.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint a) :: .push (.bigint b) :: .opcode "OP_ADD" :: rest, acc =>
      applyPushPushAdd.tr.go rest (.push (.bigint (a + b)) :: acc)
  | op :: rest, acc => applyPushPushAdd.tr.go rest (op :: acc)

@[inline] def applyPushPushAdd.tr (ops : List StackOp) : List StackOp :=
  applyPushPushAdd.tr.go ops []

private theorem applyPushPushAdd_tr_go_eq (ops acc : List StackOp) :
    applyPushPushAdd.tr.go ops acc = acc.reverse ++ applyPushPushAdd ops := by
  fun_induction applyPushPushAdd.tr.go ops acc <;> simp_all [applyPushPushAdd]

@[csimp] theorem applyPushPushAdd_eq_tr : @applyPushPushAdd = @applyPushPushAdd.tr := by
  funext ops; simpa [applyPushPushAdd.tr] using (applyPushPushAdd_tr_go_eq ops []).symm

private def applyPushPushSub.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint a) :: .push (.bigint b) :: .opcode "OP_SUB" :: rest, acc =>
      applyPushPushSub.tr.go rest (.push (.bigint (a - b)) :: acc)
  | op :: rest, acc => applyPushPushSub.tr.go rest (op :: acc)

@[inline] def applyPushPushSub.tr (ops : List StackOp) : List StackOp :=
  applyPushPushSub.tr.go ops []

private theorem applyPushPushSub_tr_go_eq (ops acc : List StackOp) :
    applyPushPushSub.tr.go ops acc = acc.reverse ++ applyPushPushSub ops := by
  fun_induction applyPushPushSub.tr.go ops acc <;> simp_all [applyPushPushSub]

@[csimp] theorem applyPushPushSub_eq_tr : @applyPushPushSub = @applyPushPushSub.tr := by
  funext ops; simpa [applyPushPushSub.tr] using (applyPushPushSub_tr_go_eq ops []).symm

private def applyPushPushMul.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint a) :: .push (.bigint b) :: .opcode "OP_MUL" :: rest, acc =>
      applyPushPushMul.tr.go rest (.push (.bigint (a * b)) :: acc)
  | op :: rest, acc => applyPushPushMul.tr.go rest (op :: acc)

@[inline] def applyPushPushMul.tr (ops : List StackOp) : List StackOp :=
  applyPushPushMul.tr.go ops []

private theorem applyPushPushMul_tr_go_eq (ops acc : List StackOp) :
    applyPushPushMul.tr.go ops acc = acc.reverse ++ applyPushPushMul ops := by
  fun_induction applyPushPushMul.tr.go ops acc <;> simp_all [applyPushPushMul]

@[csimp] theorem applyPushPushMul_eq_tr : @applyPushPushMul = @applyPushPushMul.tr := by
  funext ops; simpa [applyPushPushMul.tr] using (applyPushPushMul_tr_go_eq ops []).symm

private def applyPushAddPushAdd.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint a) :: .opcode "OP_ADD" ::
    .push (.bigint b) :: .opcode "OP_ADD" :: rest, acc =>
      applyPushAddPushAdd.tr.go rest
        (.opcode "OP_ADD" :: .push (.bigint (a + b)) :: acc)
  | op :: rest, acc => applyPushAddPushAdd.tr.go rest (op :: acc)

@[inline] def applyPushAddPushAdd.tr (ops : List StackOp) : List StackOp :=
  applyPushAddPushAdd.tr.go ops []

private theorem applyPushAddPushAdd_tr_go_eq (ops acc : List StackOp) :
    applyPushAddPushAdd.tr.go ops acc = acc.reverse ++ applyPushAddPushAdd ops := by
  fun_induction applyPushAddPushAdd.tr.go ops acc <;> simp_all [applyPushAddPushAdd]

@[csimp] theorem applyPushAddPushAdd_eq_tr : @applyPushAddPushAdd = @applyPushAddPushAdd.tr := by
  funext ops; simpa [applyPushAddPushAdd.tr] using (applyPushAddPushAdd_tr_go_eq ops []).symm

private def applyPushAddPushSub.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint a) :: .opcode "OP_SUB" ::
    .push (.bigint b) :: .opcode "OP_SUB" :: rest, acc =>
      applyPushAddPushSub.tr.go rest
        (.opcode "OP_SUB" :: .push (.bigint (a + b)) :: acc)
  | op :: rest, acc => applyPushAddPushSub.tr.go rest (op :: acc)

@[inline] def applyPushAddPushSub.tr (ops : List StackOp) : List StackOp :=
  applyPushAddPushSub.tr.go ops []

private theorem applyPushAddPushSub_tr_go_eq (ops acc : List StackOp) :
    applyPushAddPushSub.tr.go ops acc = acc.reverse ++ applyPushAddPushSub ops := by
  fun_induction applyPushAddPushSub.tr.go ops acc <;> simp_all [applyPushAddPushSub]

@[csimp] theorem applyPushAddPushSub_eq_tr : @applyPushAddPushSub = @applyPushAddPushSub.tr := by
  funext ops; simpa [applyPushAddPushSub.tr] using (applyPushAddPushSub_tr_go_eq ops []).symm

private def applyCheckMultiSigVerifyFuse.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest, acc =>
      applyCheckMultiSigVerifyFuse.tr.go rest (.opcode "OP_CHECKMULTISIGVERIFY" :: acc)
  | op :: rest, acc => applyCheckMultiSigVerifyFuse.tr.go rest (op :: acc)

@[inline] def applyCheckMultiSigVerifyFuse.tr (ops : List StackOp) : List StackOp :=
  applyCheckMultiSigVerifyFuse.tr.go ops []

private theorem applyCheckMultiSigVerifyFuse_tr_go_eq (ops acc : List StackOp) :
    applyCheckMultiSigVerifyFuse.tr.go ops acc = acc.reverse ++ applyCheckMultiSigVerifyFuse ops := by
  fun_induction applyCheckMultiSigVerifyFuse.tr.go ops acc <;> simp_all [applyCheckMultiSigVerifyFuse]

@[csimp] theorem applyCheckMultiSigVerifyFuse_eq_tr :
    @applyCheckMultiSigVerifyFuse = @applyCheckMultiSigVerifyFuse.tr := by
  funext ops
  simpa [applyCheckMultiSigVerifyFuse.tr] using (applyCheckMultiSigVerifyFuse_tr_go_eq ops []).symm

/-! The Phase 7.1 `[push N, OP_1ADD]` / `[push N, OP_1SUB]` consolidation
rules were added after the block above and never got their TR twins, so
`peepholePostFold` still ran the structural recursion at runtime. That is
what aborted the process (SIGABRT / exit 134, "Stack overflow detected")
on the `p256-wallet` and `p384-wallet` fixtures: a single-public-method
contract puts its whole ~1.9 MB / ~3.9 MB script in ONE op list, so the
`op :: applyPushOneAdd rest` frames (80 bytes each) exceed the 8 MB main
thread stack past ~105K ops. The multi-method `p256-primitives` /
`p384-primitives` fixtures emit the same total volume split across three
method bodies and stayed under the limit, which is why only the wallets
crashed. -/

private def applyPushOneAdd.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint a) :: .opcode "OP_1ADD" :: rest, acc =>
      applyPushOneAdd.tr.go rest (.push (.bigint (a + 1)) :: acc)
  | op :: rest, acc => applyPushOneAdd.tr.go rest (op :: acc)

@[inline] def applyPushOneAdd.tr (ops : List StackOp) : List StackOp :=
  applyPushOneAdd.tr.go ops []

private theorem applyPushOneAdd_tr_go_eq (ops acc : List StackOp) :
    applyPushOneAdd.tr.go ops acc = acc.reverse ++ applyPushOneAdd ops := by
  fun_induction applyPushOneAdd.tr.go ops acc <;> simp_all [applyPushOneAdd]

@[csimp] theorem applyPushOneAdd_eq_tr : @applyPushOneAdd = @applyPushOneAdd.tr := by
  funext ops; simpa [applyPushOneAdd.tr] using (applyPushOneAdd_tr_go_eq ops []).symm

private def applyPushOneSub.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint a) :: .opcode "OP_1SUB" :: rest, acc =>
      applyPushOneSub.tr.go rest (.push (.bigint (a - 1)) :: acc)
  | op :: rest, acc => applyPushOneSub.tr.go rest (op :: acc)

@[inline] def applyPushOneSub.tr (ops : List StackOp) : List StackOp :=
  applyPushOneSub.tr.go ops []

private theorem applyPushOneSub_tr_go_eq (ops acc : List StackOp) :
    applyPushOneSub.tr.go ops acc = acc.reverse ++ applyPushOneSub ops := by
  fun_induction applyPushOneSub.tr.go ops acc <;> simp_all [applyPushOneSub]

@[csimp] theorem applyPushOneSub_eq_tr : @applyPushOneSub = @applyPushOneSub.tr := by
  funext ops; simpa [applyPushOneSub.tr] using (applyPushOneSub_tr_go_eq ops []).symm

private def applyGuardedDoubleNotAux.tr.go (prevCanonBool : Bool) :
    List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .opcode "OP_NOT" :: .opcode "OP_NOT" :: rest, acc =>
      if prevCanonBool then
        applyGuardedDoubleNotAux.tr.go true rest acc
      else
        applyGuardedDoubleNotAux.tr.go true (.opcode "OP_NOT" :: rest) (.opcode "OP_NOT" :: acc)
  | op :: rest, acc =>
      applyGuardedDoubleNotAux.tr.go (producesCanonicalBool op) rest (op :: acc)

@[inline] def applyGuardedDoubleNotAux.tr (prevCanonBool : Bool)
    (ops : List StackOp) : List StackOp :=
  applyGuardedDoubleNotAux.tr.go prevCanonBool ops []

private theorem applyGuardedDoubleNotAux_tr_go_eq (prevCanonBool : Bool)
    (ops acc : List StackOp) :
    applyGuardedDoubleNotAux.tr.go prevCanonBool ops acc =
      acc.reverse ++ applyGuardedDoubleNotAux prevCanonBool ops := by
  fun_induction applyGuardedDoubleNotAux.tr.go prevCanonBool ops acc <;>
    simp_all [applyGuardedDoubleNotAux]

@[csimp] theorem applyGuardedDoubleNotAux_eq_tr :
    @applyGuardedDoubleNotAux = @applyGuardedDoubleNotAux.tr := by
  funext b ops
  simpa [applyGuardedDoubleNotAux.tr] using (applyGuardedDoubleNotAux_tr_go_eq b ops []).symm

@[inline] def applyGuardedDoubleNot.tr (ops : List StackOp) : List StackOp :=
  applyGuardedDoubleNotAux.tr.go false ops []

@[csimp] theorem applyGuardedDoubleNot_eq_tr :
    @applyGuardedDoubleNot = @applyGuardedDoubleNot.tr := by
  funext ops
  simpa [applyGuardedDoubleNot, applyGuardedDoubleNot.tr] using
    (applyGuardedDoubleNotAux_tr_go_eq false ops []).symm

/-! ## End of tail-recursive runtime implementations. -/

/-! ## Proven peephole rules applied in TS-reference order (Wave 20a: F-001 aligned).

Used by `Pipeline.peepholeProgram` to maximize byte-exact match against
TS goldens. Soundness for arbitrary input isn't claimed by this
composition — see `peepholePassFullPlus_sound` for the strongest
soundness statement, which covers 12 of the rules under `wellTypedRun`
and `equalVerifyFuse_eitherStrict` preconditions.

Rule ordering mirrors `packages/runar-compiler/src/optimizer/peephole.ts`.
Wave 20a (F-001): removed `applyAddZero`, `applySubZero`, and `applyDoubleNegate`
from the executed pipeline and replaced unguarded `applyDoubleNot` with
`applyGuardedDoubleNot` (matching TS `peephole.ts`'s CScriptNum minimal-encoding
fixes). The legacy `applyAddZero`/`applySubZero`/`applyDoubleNegate`/`applyDoubleNot`
definitions remain intact above for `peepholePassFullPlus`.

N-457: `applyCheckMultiSigVerifyFuse` (`[OP_CHECKMULTISIG, OP_VERIFY] →
[OP_CHECKMULTISIGVERIFY]`, TS's fourth VERIFY fuse) sits inside `passAllInner15`,
just after `applyDoubleSha256`, rather than beside the other three fuses: it is
WT-preserving, so placing it there keeps the statements of
`peepholePassAllFlat_sound` and `peepholePassAllFlat_preconditions` unchanged.
The position is byte-neutral: no other rule consumes or produces an
`[OP_CHECKMULTISIG, OP_VERIFY]` window, and the three VERIFY fuses that run
after it each key on a different predecessor opcode. -/

/-- Wave 0 perf staging: split the WT-preserving inner chain into four stages
so Lean never runs exponential $O(2^{20})$ defeq checks across nested recursive
matchers. -/
def passStage1 (ops : List StackOp) : List StackOp :=
  applyPushPushAdd (applyDoubleSwap (applyDupDrop (applyDropAfterPush ops)))

def passStage2 (ops : List StackOp) : List StackOp :=
  applyPushPushMul (applyPushPushSub ops)

def passStage3 (ops : List StackOp) : List StackOp :=
  applyGuardedDoubleNot (applyOneSub (applyOneAdd ops))

def passStage4 (ops : List StackOp) : List StackOp :=
  applyCheckMultiSigVerifyFuse
    (applyDoubleSha256 (applyDoubleDrop (applyDoubleOver ops)))

/-- Abbreviation for the inner WT-preserving chain (everything strictly
inner than `applyZeroNumEqual` in `peepholePassAllFlat`).

Exposed (non-`private`) so that `Pipeline`-level callers can state the
genuine `wellTypedRun` / `eitherStrict` preconditions that
`peepholePassAllFlat_sound` requires for the two non-WT-preserving outer
rules. -/
def passAllInner15 (ops : List StackOp) : List StackOp :=
  passStage4 (passStage3 (passStage2 (passStage1 ops)))

def peepholePassAllFlat (ops : List StackOp) : List StackOp :=
  applyEqualVerifyFuse <|
   applyCheckSigVerifyFuse <|
    applyNumEqualVerifyFuse <|
     applyZeroNumEqual <|
      passAllInner15 ops

theorem passStage1_def (ops : List StackOp) :
    passStage1 ops =
      applyPushPushAdd (applyDoubleSwap (applyDupDrop (applyDropAfterPush ops))) := rfl

theorem passStage2_def (ops : List StackOp) :
    passStage2 ops =
      applyPushPushMul (applyPushPushSub ops) := rfl

theorem passStage3_def (ops : List StackOp) :
    passStage3 ops =
      applyGuardedDoubleNot (applyOneSub (applyOneAdd ops)) := rfl

theorem passStage4_def (ops : List StackOp) :
    passStage4 ops =
      applyCheckMultiSigVerifyFuse
        (applyDoubleSha256 (applyDoubleDrop (applyDoubleOver ops))) := rfl

theorem passAllInner15_def (ops : List StackOp) :
    passAllInner15 ops = passStage4 (passStage3 (passStage2 (passStage1 ops))) := rfl

theorem peepholePassAllFlat_eq_outer_inner (ops : List StackOp) :
    peepholePassAllFlat ops =
      applyEqualVerifyFuse (applyCheckSigVerifyFuse
        (applyNumEqualVerifyFuse (applyZeroNumEqual (passAllInner15 ops)))) := rfl

attribute [irreducible] passStage1 passStage2 passStage3 passStage4 passAllInner15 peepholePassAllFlat

/-! ### Recursive peephole driver

`peepholePassAll` applies `peepholePassAllFlat` to each method's ops
list AND recurses into the branches of every `.ifOp`. Mirrors TS
`peephole.ts:467-479`.

The naive structural recursion is non-tail-recursive at runtime: each
step waits for the recursive result before calling
`peepholePassAllFlat`. For very long op lists (e.g. the ~140k-byte
`sha256-finalize` fixture) the Lean **interpreter** overflows its
per-thread stack.

We restructure as two passes that each remain stack-bounded:

1. `preprocessIfOps`: walk the list once, recursing only into `.ifOp`
   branches (depth = `ifOp` nesting, small in practice).
2. `peepholePassAllTRgo`: tail-recursive foldl on the reversed list
   that re-applies `peepholePassAllFlat` to each cons. Constant stack.

Right-fold semantics:
  `peepholePassAll [a₀,…,aₙ] = flat(a₀' :: flat(a₁' :: … flat(aₙ' :: [])))`
where `aᵢ'` is `aᵢ` with `ifOp` branches recursively descended. -/

/-- Tail-recursive linear fold helper: walks reversed input `xs` and
applies the flat pass to each cons. Branches must already be processed
by the caller. -/
def peepholePassAllTRgo : List StackOp → List StackOp → List StackOp
  | [],          acc => acc
  | op :: rest,  acc =>
      peepholePassAllTRgo rest (peepholePassAllFlat (op :: acc))

mutual

/-- One step of branch processing: rewrite a single op, descending
recursively only into `.ifOp` branches. Recursion depth = `ifOp` nesting
(small). The outer list traversal is delegated to a tail-recursive
helper.

**Phase 7.9.c**: branch bodies are also passed through
`peepholePassAllFlat` in forward (left-to-right) order, matching the
TS reference. The previous code used the buggy `peepholePassAllTRgo`
streaming driver which fused pairs from the END of consecutive runs
rather than the head (causing e.g. `[drop, drop, drop]` inside a
chain-step then-branch to lower to `[drop, OP_2DROP]` instead of TS's
`[OP_2DROP, drop]`). -/
def preprocessOp : StackOp → StackOp
  | .ifOp thn els =>
      let thn' := peepholePassAllFlat ((preprocessOpListReversedAux thn []).reverse)
      let els' : Option (List StackOp) :=
        match els with
        | some e => some (peepholePassAllFlat ((preprocessOpListReversedAux e []).reverse))
        | none   => none
      .ifOp thn' els'
  | other => other

/-- Tail-recursive list traversal that applies `preprocessOp` to each
element and prepends to the accumulator. The result comes back in
**reverse order**, which is exactly what `peepholePassAllTRgo`
consumes — so callers can skip a separate `.reverse`. -/
def preprocessOpListReversedAux : List StackOp → List StackOp → List StackOp
  | [], acc          => acc
  | op :: rest, acc  => preprocessOpListReversedAux rest (preprocessOp op :: acc)

end

/-- Forward-order branch processor: walks `ops` left-to-right with a
tail-recursive accumulator, descending recursively only into `.ifOp`
branches. -/
def preprocessIfOps (ops : List StackOp) : List StackOp :=
  (preprocessOpListReversedAux ops []).reverse

/-- Recursive peephole driver.

**Phase 7.9.c fix**: previously this used a tail-recursive `TRgo`
streaming driver that re-applied `peepholePassAllFlat` on each cons
of the (reversed) op list. That semantics is a *right-fold* — it
fuses pairs starting from the END of consecutive runs — which
diverges from the TS reference for odd-length runs. For example:

  TS  on `[drop, drop, drop, over, over]` → `[OP_2DROP, drop, OP_2DUP]`
  TRgo on the same                       → `[drop, OP_2DROP, OP_2DUP]`

(TS scans left-to-right once and pairs consecutive `drop` ops from
the head; TRgo, by re-running `peepholePassAllFlat` on each cons,
ends up pairing them from the tail.)

The fix is to apply `peepholePassAllFlat` ONCE to the
forward-ordered op list (after `.ifOp` branch preprocessing). Each
of the 19 `apply*` rules inside `peepholePassAllFlat` already does
its own left-to-right scan via the `op :: applyX rest` pattern; the
runtime is tail-recursive via the `@[csimp]`-proved `*.tr`
attributes (see `applyDoubleDrop.tr` etc.), so stack depth remains
bounded even for ~100K-op fixtures.

`preprocessIfOps` (forward-order) handles the recursion into
`.ifOp` branches; the resulting list is fed to `peepholePassAllFlat`
in its natural left-to-right order. -/
def peepholePassAll (ops : List StackOp) : List StackOp :=
  peepholePassAllFlat (preprocessIfOps ops)

/-! ## Phase 7.1 — Post-pass: catch `[push N, OP_1ADD]` and
`[push N, OP_1SUB]` patterns left over after the streaming
`peepholePassAll` driver.

The streaming driver applies `applyOneAdd`/`applyOneSub` greedily
when each op is consed, sometimes folding `[push 1, OP_ADD]` to
`[OP_1ADD]` BEFORE the upcoming `[push N]` has been streamed in
to form a `[push N, push 1, OP_ADD]` triple that
`applyPushPushAdd` would have folded directly to `[push (N+1)]`.
This post-pass catches the missed consolidation: any
`[push N, OP_1ADD]` (resp. `OP_1SUB`) becomes `[push (N+1)]`
(resp. `[push (N-1)]`).

Recurses into `.ifOp` branches via `postFoldOp` (mutual). -/

mutual

def postFoldOp : StackOp → StackOp
  | .ifOp thn els =>
      let thn' := applyPushOneSub (applyPushOneAdd (postFoldList thn))
      let els' : Option (List StackOp) :=
        match els with
        | some e => some (applyPushOneSub (applyPushOneAdd (postFoldList e)))
        | none   => none
      .ifOp thn' els'
  | other => other

def postFoldList : List StackOp → List StackOp
  | [] => []
  | op :: rest => postFoldOp op :: postFoldList rest

end

mutual

private def postFoldOpTR : StackOp → StackOp
  | .ifOp thn els =>
      let thn' := applyPushOneSub (applyPushOneAdd (postFoldListTR.go thn []))
      let els' : Option (List StackOp) :=
        match els with
        | some e => some (applyPushOneSub (applyPushOneAdd (postFoldListTR.go e [])))
        | none   => none
      .ifOp thn' els'
  | other => other
termination_by op => sizeOf op

private def postFoldListTR.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | op :: rest, acc => postFoldListTR.go rest (postFoldOpTR op :: acc)
termination_by ops _ => sizeOf ops

end

@[inline] private def postFoldListTR (ops : List StackOp) : List StackOp :=
  postFoldListTR.go ops []

private theorem postFoldTR_ind :
    ∀ (sz : Nat),
      (∀ (op : StackOp), sizeOf op ≤ sz → postFoldOpTR op = postFoldOp op) ∧
      (∀ (ops acc : List StackOp), sizeOf ops ≤ sz →
        postFoldListTR.go ops acc = acc.reverse ++ postFoldList ops) := by
  intro sz
  induction sz using Nat.strongRecOn with
  | ind n ih =>
      constructor
      · intro op hSz
        cases op with
        | ifOp thn els =>
            have hT : sizeOf thn < n := by
              have : sizeOf thn < sizeOf (StackOp.ifOp thn els) := by simp_wf; omega
              omega
            cases els with
            | none =>
                simp only [postFoldOpTR, postFoldOp, (ih (sizeOf thn) hT).2 thn [] (Nat.le_refl _),
                  List.reverse_nil, List.nil_append]
            | some e =>
                have hE : sizeOf e < n := by
                  have : sizeOf e < sizeOf (StackOp.ifOp thn (some e)) := by simp_wf; omega
                  omega
                simp only [postFoldOpTR, postFoldOp,
                  (ih (sizeOf thn) hT).2 thn [] (Nat.le_refl _),
                  (ih (sizeOf e) hE).2 e [] (Nat.le_refl _),
                  List.reverse_nil, List.nil_append]
        | _ => simp [postFoldOpTR, postFoldOp]
      · intro ops acc hSz
        cases ops with
        | nil => simp [postFoldListTR.go, postFoldList]
        | cons op rest =>
            have hOp : sizeOf op < n := by
              have : sizeOf op < sizeOf (op :: rest) := by simp_wf; omega
              omega
            have hRest : sizeOf rest < n := by
              have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
              omega
            simp only [postFoldListTR.go, postFoldList,
              (ih (sizeOf op) hOp).1 op (Nat.le_refl _),
              (ih (sizeOf rest) hRest).2 rest _ (Nat.le_refl _),
              List.reverse_cons, List.append_assoc, List.singleton_append]

@[csimp] private theorem postFoldList_eq_postFoldListTR :
    postFoldList = postFoldListTR := by
  funext ops
  unfold postFoldListTR
  have h := (postFoldTR_ind (sizeOf ops)).2 ops [] (Nat.le_refl _)
  simpa using h.symm

@[csimp] private theorem postFoldOp_eq_postFoldOpTR :
    postFoldOp = postFoldOpTR := by
  funext op
  exact ((postFoldTR_ind (sizeOf op)).1 op (Nat.le_refl _)).symm

/-- Apply the Phase 7.1 push+1ADD / push+1SUB consolidation pass
to `ops`, including recursive descent into `.ifOp` branches. -/
def peepholePostFold (ops : List StackOp) : List StackOp :=
  applyPushOneSub (applyPushOneAdd (postFoldList ops))


def chainFoldFixpointFlat (fuel : Nat) (ops : List StackOp) :
    List StackOp :=
  match fuel with
  | 0 => ops
  | k + 1 =>
    let next := applyPushAddPushSub (applyPushAddPushAdd ops)
    if next.length = ops.length then ops else chainFoldFixpointFlat k next
termination_by fuel

mutual

/-- One step of the chain-fold post-pass: rewrite a single op,
descending recursively into `.ifOp` branches. Recursion depth = `.ifOp`
nesting level (small in practice). The outer list traversal is delegated
to `chainFoldListTR.go` (a tail-recursive accumulator-based walker). -/
def chainFoldOp : StackOp → StackOp
  | .ifOp thn els =>
      let thn' := chainFoldFixpointFlat 64 (chainFoldListTRgo thn [])
      let els' : Option (List StackOp) :=
        match els with
        | some e => some (chainFoldFixpointFlat 64 (chainFoldListTRgo e []))
        | none   => none
      .ifOp thn' els'
  | other => other
termination_by op => sizeOf op

/-- Tail-recursive list traversal: walks `ops` and prepends
`chainFoldOp op` to `acc`. Returns the accumulator in REVERSE order — the
caller passes the result to `chainFoldFixpointFlat` which is
order-independent up to the final `.reverse`, so we reverse here once. -/
def chainFoldListTRgo : List StackOp → List StackOp →
    List StackOp
  | [],         acc => acc.reverse
  | op :: rest, acc => chainFoldListTRgo rest (chainFoldOp op :: acc)
termination_by ops _ => sizeOf ops

end

/-- Apply the Phase 7.9.b chain-fold consolidation pass to `ops`,
including recursive descent into `.ifOp` branches and fixpoint iteration
of the chain-fold rules at every level.

Mirrors TS `peephole.ts:402-432` (`chainAdd` / `chainSub` 4-op rules)
which run inside the TS optimizer's outer fixpoint loop. -/
def peepholeChainFold (ops : List StackOp) : List StackOp :=
  chainFoldFixpointFlat 64 (chainFoldListTRgo ops [])


def rollPickRewriteOne : StackOp → List StackOp
  | .roll 0 => []
  | .roll 1 => [.swap]
  | .roll 2 => [.rot]
  | .pick 0 => [.dup]
  | .pick 1 => [.over]
  | other   => [other]


def applyRollPickFold : List StackOp → List StackOp
  | []          => []
  | op :: rest  => rollPickRewriteOne op ++ applyRollPickFold rest

/-- Tail-recursive runtime twin of `applyRollPickFold` (same rationale as
the `apply*.tr` block above). `reverseAux` prepends each rewrite's output
in reverse, so the final `acc.reverse` restores the original order for
rewrites of any length — not just the 0-or-1-element outputs
`rollPickRewriteOne` produces today. -/
private def applyRollPickFold.tr.go : List StackOp → List StackOp → List StackOp
  | [],         acc => acc.reverse
  | op :: rest, acc =>
      applyRollPickFold.tr.go rest ((rollPickRewriteOne op).reverseAux acc)

@[inline] def applyRollPickFold.tr (ops : List StackOp) : List StackOp :=
  applyRollPickFold.tr.go ops []

private theorem applyRollPickFold_tr_go_eq :
    ∀ (ops acc : List StackOp),
      applyRollPickFold.tr.go ops acc = acc.reverse ++ applyRollPickFold ops
  | [], acc => by simp [applyRollPickFold.tr.go, applyRollPickFold]
  | op :: rest, acc => by
      rw [applyRollPickFold.tr.go, applyRollPickFold,
          applyRollPickFold_tr_go_eq rest ((rollPickRewriteOne op).reverseAux acc)]
      simp [List.reverseAux_eq]

@[csimp] theorem applyRollPickFold_eq_tr : @applyRollPickFold = @applyRollPickFold.tr := by
  funext ops; simpa [applyRollPickFold.tr] using (applyRollPickFold_tr_go_eq ops []).symm


def applyRot3Elim : List StackOp → List StackOp
  | [] => []
  | .rot :: .rot :: .rot :: rest => applyRot3Elim rest
  | op :: rest => op :: applyRot3Elim rest

/-- Tail-recursive runtime twin of `applyRot3Elim` (same rationale as the
`apply*.tr` block above: one method body of the wallet fixtures is far
longer than the native stack allows for structural recursion). -/
private def applyRot3Elim.tr.go : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .rot :: .rot :: .rot :: rest, acc => applyRot3Elim.tr.go rest acc
  | op :: rest, acc => applyRot3Elim.tr.go rest (op :: acc)

@[inline] def applyRot3Elim.tr (ops : List StackOp) : List StackOp :=
  applyRot3Elim.tr.go ops []

private theorem applyRot3Elim_tr_go_eq (ops acc : List StackOp) :
    applyRot3Elim.tr.go ops acc = acc.reverse ++ applyRot3Elim ops := by
  fun_induction applyRot3Elim.tr.go ops acc <;> simp_all [applyRot3Elim]

@[csimp] theorem applyRot3Elim_eq_tr : @applyRot3Elim = @applyRot3Elim.tr := by
  funext ops; simpa [applyRot3Elim.tr] using (applyRot3Elim_tr_go_eq ops []).symm


def rollPickFixpointFlat (_fuel : Nat) (ops : List StackOp) :
    List StackOp :=
  applyRot3Elim (applyRollPickFold ops)

mutual

/-- One step of the roll/pick post-pass: rewrite a single op, descending
recursively into `.ifOp` branches. Recursion depth = `.ifOp` nesting
(small). The outer list traversal is delegated to `rollPickListTRgo`. -/
def rollPickOp : StackOp → StackOp
  | .ifOp thn els =>
      let thn' := rollPickFixpointFlat 64 (rollPickListTRgo thn [])
      let els' : Option (List StackOp) :=
        match els with
        | some e => some (rollPickFixpointFlat 64 (rollPickListTRgo e []))
        | none   => none
      .ifOp thn' els'
  | other => other

/-- Tail-recursive list traversal: walks `ops` and prepends `rollPickOp op`
to `acc`. Returns the accumulator in REVERSE order — caller hands the
result to `rollPickFixpointFlat` (order-independent up to the final
`.reverse` already done here). -/
def rollPickListTRgo : List StackOp → List StackOp →
    List StackOp
  | [],         acc => acc.reverse
  | op :: rest, acc => rollPickListTRgo rest (rollPickOp op :: acc)

end

/-- Apply the Phase 7.9.d roll/pick fold consolidation pass to `ops`,
including recursive descent into `.ifOp` branches and fixpoint iteration
of the 5 roll/pick rules at every level.

Mirrors TS `peephole.ts:268-317` (Roll/Pick depth simplification block)
which runs inside the TS optimizer's outer fixpoint loop. -/
def peepholeRollPickFold (ops : List StackOp) : List StackOp :=
  rollPickFixpointFlat 64 (rollPickListTRgo ops [])


end Peephole
end RunarVerification.Stack
