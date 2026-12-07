import RunarVerification.Stack.Syntax

/-!
# RFC 8391 WOTS+ codegen (`verifyWOTSPlus`)

Op-for-op port of `packages/runar-compiler/src/passes/wots-plus-codegen.ts`
(`emitVerifyWOTSPlus` / `emitChain` / `emitLtree`): RFC 8391 WOTS+
(WOTSP-SHA2_256, n = 32, w = 16, len = 67) verification with the XMSS L-tree.
See that file for the scheme, the stack layout and the size notes.

* `wotsPlusBodyOps` — body emitted *after* `[..., msg, sig, pubkey]`.
  After the body: `[..., bool]`. Net depth: -2.

Op kinds follow the TS reference — typed `.swap` / `.drop` where TS emits
`{op:'swap'}` / `{op:'drop'}`, opcode strings elsewhere — with one exception:
the body's leading ROT is typed (see `wotsPlusBodyOps`).

No axiom: like `Stack.Wots`, this module is pure codegen. Byte agreement with
the reference compilers is checked by `tests/PipelineGolden.lean` on the
`post-quantum-wots-plus` fixture.
-/

namespace RunarVerification.Stack
namespace WotsPlus

open RunarVerification.Stack

@[inline] def op (s : String) : StackOp := .opcode s
@[inline] def int (n : Int) : StackOp := .push (.bigint n)
@[inline] def bytes (b : List UInt8) : StackOp := .push (.bytes (ByteArray.mk b.toArray))

/-- Big-endian 4-byte encoding of `x`. -/
def be4 (x : Nat) : List UInt8 :=
  [(x / 16777216 % 256).toUInt8, (x / 65536 % 256).toUInt8, (x / 256 % 256).toUInt8, (x % 256).toUInt8]

def N : Nat := 32
def LEN : Nat := 67
def LEN1 : Nat := 64
def SIG_BYTES : Nat := 67 * 32
def ADDRESS_BYTES : Nat := 20

/-- Chain step `step` (TS `emitChain` loop body). -/
def chainStep (step : Nat) : List StackOp :=
  [int 2, op "OP_PICK"] ++
  (if step = 0 then [op "OP_NOT"] else [int step, op "OP_LESSTHANOREQUAL"]) ++
  [ .ifOp
      [ op "OP_OVER", bytes (be4 step ++ [0, 0, 0]), op "OP_CAT"
      , op "OP_DUP", bytes [0], op "OP_CAT", op "OP_SHA256"
      , .swap, bytes [1], op "OP_CAT", op "OP_SHA256"
      , op "OP_ROT", op "OP_XOR", op "OP_CAT"
      , int 4, op "OP_PICK", .swap, op "OP_CAT", op "OP_SHA256" ]
      none ]

/-- One WOTS+ chain. Entry `Z P sig csum endpts digit`; exit `Z P sigRest csum' endpts'`. -/
def chain (chainIndex : Nat) : List StackOp :=
  [ op "OP_DUP", int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
  , .swap, op "OP_TOALTSTACK"
  , .swap, op "OP_TOALTSTACK"
  , .swap, int N, op "OP_SPLIT", op "OP_TOALTSTACK"
  , int 2, op "OP_PICK", bytes (be4 chainIndex), op "OP_CAT", .swap ] ++
  (List.range 15).flatMap chainStep ++
  [ op "OP_NIP", op "OP_NIP"
  , op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"
  , op "OP_ROT", op "OP_ADD"
  , .swap, int 3, op "OP_ROLL", op "OP_CAT" ]

/-- One L-tree node at (`height`, `index`). -/
def ltreeNode (height index : Nat) : List StackOp :=
  [ int 64, op "OP_SPLIT", op "OP_TOALTSTACK"
  , int 2, op "OP_PICK", bytes (be4 height ++ be4 index ++ [0, 0, 0]), op "OP_CAT"
  , op "OP_DUP", bytes [1], op "OP_CAT", op "OP_SHA256"
  , .swap, op "OP_DUP", bytes [2], op "OP_CAT", op "OP_SHA256"
  , .swap, bytes [0], op "OP_CAT", op "OP_SHA256"
  , op "OP_TOALTSTACK"
  , op "OP_CAT", op "OP_XOR"
  , op "OP_FROMALTSTACK", .swap, op "OP_CAT"
  , int 0, int 31, op "OP_NUM2BIN", int 1, op "OP_CAT"
  , .swap, op "OP_CAT", op "OP_SHA256"
  , op "OP_CAT", op "OP_FROMALTSTACK" ]

/-- One L-tree level over `len` nodes. -/
def ltreeLevel (height len : Nat) : List StackOp :=
  (List.range (len / 2)).flatMap (ltreeNode height) ++
  (if len % 2 = 1 then [op "OP_CAT"] else [.drop]) ++
  [op "OP_0", .swap]

/-- The 67-node L-tree: levels 67, 34, 17, 9, 5, 3, 2. Entry `PL "" buf`; exit `PL "" root`. -/
def ltree : List StackOp :=
  let rec go (height len fuel : Nat) : List StackOp :=
    match fuel with
    | 0 => []
    | fuel + 1 => if len ≤ 1 then [] else ltreeLevel height len ++ go (height + 1) ((len + 1) / 2) fuel
  go 0 LEN 8

/-- Message byte `b`: split, nibbles, two chains (TS `emitVerifyWOTSPlus` loop). -/
def msgByte (b : Nat) : List StackOp :=
  let last := b = N - 1
  (if last then [] else [int 1, op "OP_SPLIT", .swap]) ++
  [ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
  , op "OP_DUP", int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ] ++
  (if last then [op "OP_TOALTSTACK"] else [op "OP_TOALTSTACK", .swap, op "OP_TOALTSTACK"]) ++
  chain (2 * b) ++
  (if last then [op "OP_FROMALTSTACK"]
   else [op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", .swap, op "OP_TOALTSTACK"]) ++
  chain (2 * b + 1) ++
  (if last then [] else [op "OP_FROMALTSTACK"])

/-- Checksum chain `c` (chain `64 + c`). -/
def checksumChain (c : Nat) : List StackOp :=
  [op "OP_TOALTSTACK", int 0, op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"] ++
  chain (LEN1 + c) ++ [.swap, .drop]

/-- `verifyWOTSPlus(msg, sig, pubkey) -> bool`. Entry `msg sig pubkey`; exit `bool`. -/
def wotsPlusBodyOps : List StackOp :=
  -- No pubkey gate (see the TS reference): any length other than 104 fails
  -- the final leaf comparison.
  -- The leading ROT is the typed `.rot` (same byte, 0x7b): the operand loads
  -- often end in `rot, rot`, and TS's N-376 ROT^3 elimination matches the
  -- typed and opcode-string forms alike, while `Peephole.applyRot3Elim`
  -- matches only `.rot`. Typed here, the run cancels in both.
  [ .rot, op "OP_SIZE", int N, op "OP_EQUALVERIFY"
  , op "OP_ROT", op "OP_ROT"
  , int N, op "OP_SPLIT"
  , int ADDRESS_BYTES, op "OP_SPLIT"
  , int ADDRESS_BYTES, op "OP_SPLIT"
  , op "OP_TOALTSTACK"
  , int 0, int 32, op "OP_NUM2BIN", int 3, op "OP_ROLL"
  , int 0, int 31, op "OP_NUM2BIN", int 3, op "OP_CAT"
  , .swap, op "OP_CAT"
  , op "OP_ROT", op "OP_OVER", .swap, op "OP_CAT", op "OP_TOALTSTACK"
  , op "OP_ROT", op "OP_CAT"
  , op "OP_2SWAP"
  , op "OP_SIZE", int SIG_BYTES, op "OP_EQUALVERIFY"
  , int 0, op "OP_0", int 3, op "OP_ROLL" ] ++
  (List.range N).flatMap msgByte ++
  [ .swap
  , op "OP_DUP", int 16, op "OP_MOD", op "OP_TOALTSTACK"
  , op "OP_DUP", int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
  , int 256, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ] ++
  (List.range 3).flatMap checksumChain ++
  [ .swap, .drop
  , op "OP_ROT", op "OP_ROT", op "OP_2DROP"
  , op "OP_FROMALTSTACK", .swap, op "OP_0", .swap ] ++
  ltree ++
  [ op "OP_FROMALTSTACK", op "OP_EQUAL", op "OP_NIP", op "OP_NIP" ]

end WotsPlus
end RunarVerification.Stack
