import RunarVerification.Stack.Syntax
import RunarVerification.Stack.Eval

/-!
# BLAKE3 codegen — Phase 4 (port of `packages/runar-compiler/src/passes/blake3-codegen.ts`)

Mirrors the TypeScript reference one-to-one:

* `b3CompressOps` — full compression-function StackOp list
  (TS `generateCompressOps` at `blake3-codegen.ts:260-388`).
  Stack on entry: `[..., chainingValue(32 BE), block(64 BE)]`.
  Stack on exit:  `[..., hash(32 BE)]`.
  Net depth: -1.
* `b3HashOps` — single-block hash entry point
  (TS `emitBlake3Hash` at `blake3-codegen.ts:418-447`).
  Stack on entry: `[..., message(≤ 64 bytes BE)]`.
  Stack on exit:  `[..., hash(32 BE)]`.
  Net depth: 0.

The TypeScript Emitter tracks main- and alt-stack depth at codegen time,
emitting `pushI(BigInt(d))` + a `pick`/`roll` op pair for non-trivial
depths. Lean's `StackOp.pick d` / `StackOp.roll d` already encode the
depth-push in the `Emit` pass, so a single Lean StackOp corresponds to
a TS `pushI` + `pick`/`roll` pair.

The depth tracking inside the Emitter (the `assert` calls in the TS
reference) is a codegen-time consistency check — it has no effect on
the emitted bytes. We do not replicate it.
-/

namespace RunarVerification.Stack
namespace Blake3

open RunarVerification.Stack

/-! ## Tiny aliases (mirroring `shaPushI`, `shaOpc` in `Stack.Lower`) -/

@[inline] def b3Opc (s : String) : StackOp := .opcode s
@[inline] def b3PushI (n : Int) : StackOp := .push (.bigint n)

/-- Push a 32-bit value as 4 little-endian bytes (TS `pushB(u32ToLE n)`). -/
@[inline] def b3PushU32LE (n : UInt32) : StackOp :=
  let b0 : UInt8 := (n &&& 0xff).toUInt8
  let b1 : UInt8 := ((n >>> 8) &&& 0xff).toUInt8
  let b2 : UInt8 := ((n >>> 16) &&& 0xff).toUInt8
  let b3 : UInt8 := ((n >>> 24) &&& 0xff).toUInt8
  .push (.bytes (ByteArray.mk #[b0, b1, b2, b3]))

/-- Push a 32-bit value as 4 big-endian bytes (TS `pushB(u32ToBE n)`). -/
@[inline] def u32ToBEBytes (n : UInt32) : Array UInt8 :=
  let b0 : UInt8 := ((n >>> 24) &&& 0xff).toUInt8
  let b1 : UInt8 := ((n >>> 16) &&& 0xff).toUInt8
  let b2 : UInt8 := ((n >>> 8) &&& 0xff).toUInt8
  let b3 : UInt8 := (n &&& 0xff).toUInt8
  #[b0, b1, b2, b3]

/-- 32-bit value as 4 little-endian bytes (TS `u32ToLE n`). -/
@[inline] def u32ToLEBytes (n : UInt32) : Array UInt8 :=
  let b0 : UInt8 := (n &&& 0xff).toUInt8
  let b1 : UInt8 := ((n >>> 8) &&& 0xff).toUInt8
  let b2 : UInt8 := ((n >>> 16) &&& 0xff).toUInt8
  let b3 : UInt8 := ((n >>> 24) &&& 0xff).toUInt8
  #[b0, b1, b2, b3]

/-- Emit `pick(d)` per TS Emitter: 0 → dup, 1 → over, else `pickStruct d`.
The TS reference emits a single `pick` opcode (no preceding push at the
StackOp layer); the depth becomes a byte-level push inside `Emit`. We
use `pickStruct` (no-pop) for byte parity with TS. -/
@[inline] def b3Pick (d : Nat) : List StackOp :=
  match d with
  | 0     => [.dup]
  | 1     => [.over]
  | n + 2 => [.pickStruct (n + 2)]

/-- Emit `roll(d)` per TS Emitter: 0 → [], 1 → swap, 2 → rot, else `roll d`. -/
@[inline] def b3Roll (d : Nat) : List StackOp :=
  match d with
  | 0     => []
  | 1     => [.swap]
  | 2     => [.rot]
  | n + 3 => [.roll (n + 3)]

/-! ## Word-level utilities (4-byte LE / BE conversions and arithmetic) -/

/-- Reverse 4 bytes on TOS (LE↔BE). 12 ops. TS `reverseBytes4`. -/
def b3ReverseBytes4 : List StackOp :=
  [ b3PushI 1, b3Opc "OP_SPLIT"
  , b3PushI 1, b3Opc "OP_SPLIT"
  , b3PushI 1, b3Opc "OP_SPLIT"
  , .swap, b3Opc "OP_CAT"
  , .swap, b3Opc "OP_CAT"
  , .swap, b3Opc "OP_CAT" ]

/-- LE → numeric. 3 ops. TS `le2num`. -/
def b3Le2Num : List StackOp :=
  [ .push (.bytes (ByteArray.mk #[0x00]))
  , b3Opc "OP_CAT"
  , b3Opc "OP_BIN2NUM" ]

/-- numeric → 4-byte LE. 5 ops. TS `num2le`. -/
def b3Num2Le : List StackOp :=
  [ b3PushI 5, b3Opc "OP_NUM2BIN"
  , b3PushI 4, b3Opc "OP_SPLIT", .drop ]

/-- ROTR(x, n) on a BE 4-byte value. 7 ops. TS `rotrBE`. -/
def b3RotrBE (n : Nat) : List StackOp :=
  [ .dup
  , b3PushI (Int.ofNat n), b3Opc "OP_RSHIFT"
  , .swap
  , b3PushI (Int.ofNat (32 - n)), b3Opc "OP_LSHIFT"
  , b3Opc "OP_OR" ]

/-- ROTR(x, 16) on LE 4-byte value: swap halves. 4 ops. TS `rotr16_LE`. -/
def b3Rotr16LE : List StackOp :=
  [ b3PushI 2, b3Opc "OP_SPLIT"
  , .swap, b3Opc "OP_CAT" ]

/-- ROTR(x, 8) on LE 4-byte value. 4 ops. TS `rotr8_LE`. -/
def b3Rotr8LE : List StackOp :=
  [ b3PushI 1, b3Opc "OP_SPLIT"
  , .swap, b3Opc "OP_CAT" ]

/-- ROTR(x, n) on LE 4-byte value via LE→BE→rotrBE→BE→LE. 31 ops. -/
def b3RotrLEGeneral (n : Nat) : List StackOp :=
  b3ReverseBytes4 ++ b3RotrBE n ++ b3ReverseBytes4

/-- 32-bit add on LE values. 13 ops. -/
def b3Add32 : List StackOp :=
  b3Le2Num ++ [.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"] ++ b3Num2Le

/-- Add N LE values: top N converted, summed, packed back. -/
def b3AddNAux : Nat → List StackOp
  | 0     => []
  | n + 1 => [.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"] ++ b3AddNAux n

def b3AddN (n : Nat) : List StackOp :=
  if n < 2 then []
  else b3Le2Num ++ b3AddNAux (n - 1) ++ b3Num2Le

/-! ### Bulk byte-order conversion -/

/-- Helper: emit `n × (reverseBytes4; TOALT)` then `n × FROMALT`.
TS `beWordsToLE(n)`. -/
def b3BeWordsToLEAux1 : Nat → List StackOp
  | 0     => []
  | n + 1 => b3ReverseBytes4 ++ [b3Opc "OP_TOALTSTACK"] ++ b3BeWordsToLEAux1 n

def b3BeWordsToLEAux2 : Nat → List StackOp
  | 0     => []
  | n + 1 => [b3Opc "OP_FROMALTSTACK"] ++ b3BeWordsToLEAux2 n

def b3BeWordsToLE (n : Nat) : List StackOp :=
  b3BeWordsToLEAux1 n ++ b3BeWordsToLEAux2 n

/-- Repeat (push 4; OP_SPLIT) `n` times. TS `for (i = 0; i < n; i++) split4()`. -/
def b3Split4N : Nat → List StackOp
  | 0     => []
  | n + 1 => [b3PushI 4, b3Opc "OP_SPLIT"] ++ b3Split4N n

/-! ## BLAKE3 constants -/

/-- BLAKE3 IV (8 × 32-bit words). Matches first 8 SHA-256 IV constants. -/
def b3IV : Array UInt32 :=
  #[ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
   , 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 ]

/-- BLAKE3 message permutation. Index `i` of the next round's message
order is the previous round's `MSG_PERMUTATION[i]`-th word. -/
def b3MsgPermutation : Array Nat :=
  #[ 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 ]

/-- Domain-separation flag: `CHUNK_START | CHUNK_END | ROOT = 1 | 2 | 8 = 11`. -/
def b3FullFlags : UInt32 := 11

/-- Permute a 16-entry message schedule for the next round. -/
def b3PermuteSchedule (current : Array Nat) : Array Nat :=
  Array.ofFn (n := 16) (fun i => current[b3MsgPermutation[i.val]!]!)

def b3ComputeMsgScheduleAux : Nat → Array Nat → Array (Array Nat) → Array (Array Nat)
  | 0, _, acc => acc
  | n + 1, cur, acc => b3ComputeMsgScheduleAux n (b3PermuteSchedule cur) (acc.push cur)

/-- Compute the message schedule (which message-word index appears at
each position in each of the 7 rounds). Returns `schedule[round][pos]`. -/
def b3ComputeMsgSchedule : Array (Array Nat) :=
  b3ComputeMsgScheduleAux 7 (Array.ofFn (n := 16) (fun i => i.val)) #[]

/-! ## State tracker (pure model of TS `StateTracker`) -/

/-- `StateTracker` wraps an `Array Int` of length 16 — `positions[i]` is
the depth-from-TOS of state word `v[i]`, or `-1` if it has been
shipped to the alt stack. -/
abbrev StateTracker := Array Int

def b3InitTracker : StateTracker :=
  -- v[0] at depth 15 (deepest), v[15] at depth 0 (TOS).
  #[15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]

@[inline] def stDepth (t : StateTracker) (i : Nat) : Nat :=
  -- Convert the stored Int (always nonneg here) back to Nat.
  t[i]!.toNat

/-- After rolling word `i` from its current depth `d` to TOS, every
other word with depth in `[0, d)` shifts down by one (i.e. its depth
*from TOS* increases). Word `i` lands at depth 0. -/
def b3OnRollToTop (t : StateTracker) (i : Nat) : StateTracker :=
  let d : Int := t[i]!
  let upd (j : Nat) : Int :=
    if j == i then 0
    else
      let dj := t[j]!
      if dj ≥ 0 ∧ dj < d then dj + 1 else dj
  #[upd 0, upd 1, upd 2, upd 3, upd 4, upd 5, upd 6, upd 7,
    upd 8, upd 9, upd 10, upd 11, upd 12, upd 13, upd 14, upd 15]

/-! ## G function (quarter-round) -/

/-- Half of the G function. Stack entry: `[a, b, c, d, m]` (m=TOS, 5 items).
Stack exit: `[a', b', c', d']` (d'=TOS, 4 items). Net depth: -1.

Operations:
  a' = a + b + m
  d' = (d ^ a') >>> rotD   (rotation on LE)
  c' = c + d'
  b' = (original_b ^ c') >>> rotB

Mirrors TS `emitHalfG` (`blake3-codegen.ts:118-162`). -/
def b3EmitHalfG (rotD rotB : Nat) : List StackOp :=
  -- Save original b for step 4 (b is at depth 3)
  b3Pick 3 ++ [b3Opc "OP_TOALTSTACK"]
  -- Step 1: a' = a + b + m
  -- Stack: [a, b, c, d, m] — a=4, b=3, c=2, d=1, m=0
  ++ b3Roll 3            -- [a, c, d, m, b]
  ++ b3Roll 4            -- [c, d, m, b, a]
  ++ b3AddN 3            -- [c, d, a']
  -- Step 2: d' = (d ^ a') >>> rotD
  -- Stack: [c, d, a'] — c=2, d=1, a'=0
  ++ [.dup]              -- [c, d, a', a']
  ++ [.rot]              -- [c, a', a', d]
  ++ [b3Opc "OP_XOR"]    -- [c, a', (d^a')]
  ++ (if rotD = 16 then b3Rotr16LE
      else if rotD = 8 then b3Rotr8LE
      else b3RotrLEGeneral rotD)
  -- Step 3: c' = c + d'
  -- Stack: [c, a', d']
  ++ [.dup]              -- [c, a', d', d']
  ++ b3Roll 3            -- [a', d', d', c]
  ++ b3Add32             -- [a', d', c']
  -- Step 4: b' = (original_b ^ c') >>> rotB
  -- Stack: [a', d', c']
  ++ [b3Opc "OP_FROMALTSTACK"]   -- [a', d', c', b]
  ++ [.over]                     -- [a', d', c', b, c']
  ++ [b3Opc "OP_XOR"]            -- [a', d', c', (b^c')]
  ++ b3RotrLEGeneral rotB        -- [a', d', c', b']
  -- Rearrange: [a', d', c', b'] → [a', b', c', d']
  ++ [.swap]                     -- [a', d', b', c']
  ++ [.rot]                      -- [a', b', c', d']

/-- Full G function (quarter-round). Stack entry: `[a, b, c, d, mx, my]`
(my=TOS, 6 items). Stack exit: `[a', b', c', d']` (d'=TOS, 4 items).
Net depth: -2. Mirrors TS `emitG` (`blake3-codegen.ts:170-187`). -/
def b3EmitG : List StackOp :=
  -- Save my to alt for phase 2
  [b3Opc "OP_TOALTSTACK"]               -- [a, b, c, d, mx]
  -- Phase 1: first half with mx, ROTR(16) and ROTR(12)
  ++ b3EmitHalfG 16 12
  -- Restore my for phase 2
  ++ [b3Opc "OP_FROMALTSTACK"]          -- [a', b', c', d', my]
  -- Phase 2: second half with my, ROTR(8) and ROTR(7)
  ++ b3EmitHalfG 8 7

/-! ## G call with state-tracker management -/

/-- One `emitGCall` (TS `blake3-codegen.ts:199-228`):
* Roll each of `[ai, bi, ci, di]` to TOS in sequence (updating tracker).
* Pick `mx` and `my` from the message-word region (16 deep below state).
* Run G (consumes 6, produces 4).
* Snap tracker positions for `[ai, bi, ci, di]` to `[3, 2, 1, 0]`.
-/
def b3EmitGCall
    (t : StateTracker) (ai bi ci di mxIdx myIdx : Nat) :
    (List StackOp × StateTracker) :=
  let o0 := b3Roll (stDepth t ai)
  let t1 := b3OnRollToTop t ai
  let o1 := b3Roll (stDepth t1 bi)
  let t2 := b3OnRollToTop t1 bi
  let o2 := b3Roll (stDepth t2 ci)
  let t3 := b3OnRollToTop t2 ci
  let o3 := b3Roll (stDepth t3 di)
  let t4 := b3OnRollToTop t3 di
  let ops := o0 ++ o1 ++ o2 ++ o3
    ++ b3Pick (16 + (15 - mxIdx))
    ++ b3Pick (16 + (15 - myIdx) + 1)
    ++ b3EmitG
  let t5 := (((t4.set! ai 3).set! bi 2).set! ci 1).set! di 0
  (ops, t5)

/-! ## Round emission -/

/-- Emit all 8 G calls for one round (4 column + 4 diagonal).
`s` is the round's message schedule. -/
def b3EmitRound (t : StateTracker) (s : Array Nat) :
    (List StackOp × StateTracker) :=
  let (o1, t1) := b3EmitGCall t  0 4  8 12 s[0]!  s[1]!
  let (o2, t2) := b3EmitGCall t1 1 5  9 13 s[2]!  s[3]!
  let (o3, t3) := b3EmitGCall t2 2 6 10 14 s[4]!  s[5]!
  let (o4, t4) := b3EmitGCall t3 3 7 11 15 s[6]!  s[7]!
  let (o5, t5) := b3EmitGCall t4 0 5 10 15 s[8]!  s[9]!
  let (o6, t6) := b3EmitGCall t5 1 6 11 12 s[10]! s[11]!
  let (o7, t7) := b3EmitGCall t6 2 7  8 13 s[12]! s[13]!
  let (o8, t8) := b3EmitGCall t7 3 4  9 14 s[14]! s[15]!
  (o1 ++ o2 ++ o3 ++ o4 ++ o5 ++ o6 ++ o7 ++ o8, t8)

def b3EmitAllRoundsAux (schedule : Array (Array Nat)) :
    Nat → Nat → StateTracker → List StackOp → (List StackOp × StateTracker)
  | _, 0, t, ops => (ops, t)
  | r, n + 1, t, ops =>
      let (o, t') := b3EmitRound t schedule[r]!
      b3EmitAllRoundsAux schedule (r + 1) n t' (ops ++ o)

/-- Emit all 7 rounds. -/
def b3EmitAllRounds : (List StackOp × StateTracker) :=
  b3EmitAllRoundsAux b3ComputeMsgSchedule 0 7 b3InitTracker []

/-! ## Phase 4 — canonical reorder using alt stack -/

def b3CanonicalReorderStep (t : StateTracker) (i : Nat) :
    (List StackOp × StateTracker) :=
  let d : Nat := stDepth t i
  let t1 := b3OnRollToTop t i
  let upd (j : Nat) : Int :=
    if j == i then -1
    else
      let dj := t1[j]!
      if dj ≥ 0 then dj - 1 else dj
  let t2 : StateTracker :=
    #[upd 0, upd 1, upd 2, upd 3, upd 4, upd 5, upd 6, upd 7,
      upd 8, upd 9, upd 10, upd 11, upd 12, upd 13, upd 14, upd 15]
  (b3Roll d ++ [b3Opc "OP_TOALTSTACK"], t2)

def b3CanonicalReorderAux :
    Nat → Nat → StateTracker → List StackOp → (List StackOp × StateTracker)
  | _, 0, t, ops => (ops, t)
  | k, n + 1, t, ops =>
      let (o, t') := b3CanonicalReorderStep t (15 - k)
      b3CanonicalReorderAux (k + 1) n t' (ops ++ o)

/-- Mirror TS `blake3-codegen.ts:336-348`. For `i = 15..0`:
* Roll word `i` to TOS.
* TOALTSTACK.
* For all `j ≠ i` with `positions[j] ≥ 0`, decrement (the main stack
  shrunk by one because we shipped a word to alt).
* Set `positions[i] = -1`. -/
def b3CanonicalReorder (t : StateTracker) :
    (List StackOp × StateTracker) :=
  b3CanonicalReorderAux 0 16 t []

/-! ## XOR-and-pack output stage (TS `blake3-codegen.ts:357-388`) -/

/-- After canonical reorder, the 16 state words sit on alt in order
`v15, v14, ..., v0` (alt is LIFO; the loop pushed v15 first, so it's at
the bottom). Pop them all to main: 16 × FROMALT. -/
def b3FromAltN : Nat → List StackOp
  | 0     => []
  | n + 1 => [b3Opc "OP_FROMALTSTACK"] ++ b3FromAltN n

/-- For `k = 0..7`, bring `v[7-k]` to TOS via `roll(8-k)` and XOR with
`v[15-k]`, ship result to alt. After 8 iterations, alt holds (bottom→top)
`h7..h0`, and main holds `[m0..m15]`. -/
def b3XorPairsAux : Nat → Nat → List StackOp
  | _, 0     => []
  | k, n + 1 => b3Roll (8 - k) ++ [b3Opc "OP_XOR", b3Opc "OP_TOALTSTACK"]
                ++ b3XorPairsAux (k + 1) n

def b3XorPairs : List StackOp := b3XorPairsAux 0 8

/-- Pack `h0..h7` (main stack, h7 = TOS) into a 32-byte little-endian
digest `h0_LE || h1_LE || ... || h7_LE` (BUG-101: standard BLAKE3 output
is little-endian, and a 4-byte Bitcoin Script byte-string IS a LE word,
so there is no per-word reversal — just concatenate the top two words 7
times). TS `generateCompressOps` output stage:
```
for (i = 1..7) { em.binOp('OP_CAT'); }   // h[7-i] || accumulated
```
-/
def b3PackOutputAux : Nat → List StackOp
  | 0     => []
  | n + 1 => [b3Opc "OP_CAT"] ++ b3PackOutputAux n

def b3PackOutput : List StackOp :=
  b3PackOutputAux 7

/-- Drop 16 message words from below the result. 16 × (swap; drop). -/
def b3DropMessageWords : Nat → List StackOp
  | 0     => []
  | n + 1 => [.swap, .drop] ++ b3DropMessageWords n

/-! ## Full compression op list -/

/-- Compute the IV-LE pushes (i = 0..3): pushB(u32ToLE(IV[i])). -/
def b3IVPushes : List StackOp :=
  [ b3PushU32LE b3IV[0]!
  , b3PushU32LE b3IV[1]!
  , b3PushU32LE b3IV[2]!
  , b3PushU32LE b3IV[3]! ]

/-- Generate the full compression op list (BUG-101: standard little-endian
BLAKE3, single-block). Stack on entry: `[..., chainingValue(32 LE),
block(64 LE)]`. Stack on exit: `[..., hash(32 LE)]`. Net depth: -1.

`blockLenFromAlt`: when `true`, `v[14]` (block_len) is popped from the alt
stack (the real message length supplied by `b3HashOps`); when `false` it is
the constant 64 (a full-block `blake3Compress`). Mirrors TS
`generateCompressOps(7, blockLenFromAlt)` (`blake3-codegen.ts:273`). The raw
4-byte chunks are already little-endian words, so there is NO per-word
`beWordsToLE` conversion.

`guardOperands` (F-114): abort unless the block is exactly 64 bytes and the
chaining value exactly 32 bytes (`OP_SIZE <n> OP_EQUALVERIFY`). Mirrors TS
`generateCompressOps(7, blockLenFromAlt, guardOperands)`; only the
`blake3Compress` builtin path sets it. -/
def b3CompressOpsGen (blockLenFromAlt : Bool) (guardOperands : Bool := false) : List StackOp :=
  -- F-114: [CV, block] → abort unless len(block) == 64
  (if guardOperands then [b3Opc "OP_SIZE", b3PushI 64, b3Opc "OP_EQUALVERIFY"] else [])
  -- ============================================================
  -- Phase 1: Unpack block into 16 LE message words
  -- ============================================================
  -- Split block (64 LE) into 16 × 4-byte little-endian words (raw chunks
  -- are already LE words — no conversion).
  ++ b3Split4N 15
  -- Stack: [CV, m0..m15]   m15=TOS

  -- ============================================================
  -- Phase 2: Initialize 16-word state on top of message words
  -- ============================================================
  -- Move CV to alt (currently at depth 16, below the 16 msg words).
  ++ b3Roll 16
  -- F-114: [m0..m15, CV] → abort unless len(CV) == 32
  ++ (if guardOperands then [b3Opc "OP_SIZE", b3PushI 32, b3Opc "OP_EQUALVERIFY"] else [])
  ++ [b3Opc "OP_TOALTSTACK"]
  -- Stack: [m0..m15]   Alt: [CV]

  -- Get CV back, split into 8 LE words (raw chunks are already LE words).
  ++ [b3Opc "OP_FROMALTSTACK"]
  ++ b3Split4N 7
  -- Stack: [m0..m15, cv0..cv7]   cv7=TOS

  -- v[8..11] = IV[0..3]
  ++ b3IVPushes
  -- v[12] = counter_low = 0
  ++ [b3PushU32LE 0]
  -- v[13] = counter_high = 0
  ++ [b3PushU32LE 0]
  -- v[14] = block_len — from alt (real message length) or the constant 64.
  ++ (if blockLenFromAlt then [b3Opc "OP_FROMALTSTACK"] else [b3PushU32LE 64])
  -- v[15] = flags = 11
  ++ [b3PushU32LE b3FullFlags]
  -- Stack: [m0..m15, v0..v15]   v15=TOS

  -- ============================================================
  -- Phase 3: 7 rounds of G calls
  -- ============================================================
  ++ (let r := b3EmitAllRounds
      let (rOps, tEnd) := r
      let (reorderOps, _) := b3CanonicalReorder tEnd
      rOps ++ reorderOps ++ b3FromAltN 16)
  -- Stack: [m0..m15, v0..v15]   v15=TOS, all in canonical order

  -- ============================================================
  -- Phase 5: XOR pairs h[i] = v[i] ^ v[i+8] (8 pairs).
  -- ============================================================
  ++ b3XorPairs
  -- Alt now holds h7..h0 bottom-up. Main: [m0..m15].
  ++ b3FromAltN 8
  -- Main: [m0..m15, h0..h7]   h7=TOS

  -- ============================================================
  -- Phase 6: Pack into 32-byte LE digest and drop message words.
  -- ============================================================
  ++ b3PackOutput
  ++ b3DropMessageWords 16

/-- Full-block compression (block_len = 64 constant). The `blake3Compress`
builtin path; also pinned by `runOps_b3CompressOps_eq`. -/
def b3CompressOps : List StackOp := b3CompressOpsGen false (guardOperands := true)

/-- Compression with block_len taken from the alt stack (the `b3HashOps`
path, which pushes the real message length there). -/
def b3CompressOpsHash : List StackOp := b3CompressOpsGen true

/-! ## Single-block hash entry point -/

/-- 32-byte little-endian BLAKE3 IV (concatenation of `u32ToLE(IV[0..7])`).
BUG-101: standard BLAKE3 loads the chaining value as little-endian words. -/
def b3IVBytes32 : ByteArray :=
  let bs : Array UInt8 :=
    (u32ToLEBytes b3IV[0]!) ++ (u32ToLEBytes b3IV[1]!)
    ++ (u32ToLEBytes b3IV[2]!) ++ (u32ToLEBytes b3IV[3]!)
    ++ (u32ToLEBytes b3IV[4]!) ++ (u32ToLEBytes b3IV[5]!)
    ++ (u32ToLEBytes b3IV[6]!) ++ (u32ToLEBytes b3IV[7]!)
  ByteArray.mk bs

/-- Generate the full single-block hash op list (BUG-101: standard BLAKE3,
little-endian, real message length as `block_len`). Stack on entry:
`[..., message]` where message has length ≤ 64. Stack on exit:
`[..., hash(32 LE)]`. Net depth: 0. Mirrors TS `emitBlake3Hash`
(`blake3-codegen.ts:439`). -/
def b3HashOps : List StackOp :=
  -- Capture block_len = message length as a 4-byte little-endian value on
  -- the alt stack (consumed as v[14] inside the compression).
  [ b3Opc "OP_SIZE"             -- [message, len]
  , b3Opc "OP_DUP"              -- [message, len, len]
  , b3PushI 4
  , b3Opc "OP_NUM2BIN"          -- [message, len, blockLenLE(4)]
  , b3Opc "OP_TOALTSTACK"       -- [message, len]   Alt: [blockLenLE]
  -- Pad message to 64 bytes by appending `64 - len` zero bytes.
  , b3PushI 64
  , .swap
  , b3Opc "OP_SUB"              -- [message, 64-len]
  , b3PushI 0
  , .swap
  , b3Opc "OP_NUM2BIN"          -- [message, zeros]
  , b3Opc "OP_CAT"              -- [paddedMessage(64)]
  -- Push IV as 32-byte LE chaining value, swap to put paddedMessage on top.
  , .push (.bytes b3IVBytes32)
  , .swap ]
  -- Splice compression ops (block_len taken from the alt stack).
  ++ b3CompressOpsHash

/-! ## Codegen-to-spec equivalence (Phase B3)

The codegen-to-spec link below is taken as an **axiom**, not a proved
theorem, because composing the byte-level Bitcoin Script semantics of
the ~1000 emitted `StackOp`s (16 message-word unpacks, 7 rounds × 8
quarter-round G-calls, canonical reorder, XOR-and-pack output stage)
into the BLAKE3 reference function would require:

* Concrete Lean models of `OP_LSHIFT`, `OP_RSHIFT`, `OP_AND`, `OP_OR`,
  `OP_XOR` on `ByteArray` operands of the exact lengths the codegen
  produces (4-byte LE / BE words and 32-byte hash blocks);
* A `bin2num` / `num2bin` 4-byte-LE bijection lemma the codegen uses
  for `add32`;
* A proof that the codegen's state-tracker accounting (`StateTracker`)
  preserves the BLAKE3 round-function ordering at the bit level.

This is `≈3 days` of work per the phase plan; the axiom shim
matches the **B10 Rabin** pattern (codegen-to-spec link sits in the
crypto family's own `Stack/*.lean` to avoid an import cycle with
`Crypto/Spec.lean`), per the project's plan-level guidance.

**Soundness story.** The trust commitment is twofold:

1. `Crypto.blake3Hash` and `Crypto.blake3Compress` are bare function
   symbols in `ANF/Eval.lean`; this module asserts that the emitted
   `StackOp` list `b3HashOps` (resp. `b3CompressOps`) executes to
   those symbols' values on the documented stack shapes.
2. Runtime confidence that those symbols match the BLAKE3 reference
   implementation is handled outside Lean by the TypeScript reference
   in `packages/runar-compiler/src/passes/blake3-codegen.ts` and its
   conformance fixtures; the BLAKE3 algorithm is specified in:
     **"BLAKE3: one function, fast everywhere"**, Jack O'Connor,
     Jean-Philippe Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn,
     §2 (compression function `F`) + §3 (Merkle-tree mode).
     <https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf>

The codegen-to-spec axioms below assert *byte equivalence between the
emitted op sequence and the spec'd hash function*. They do **not**
assert collision-resistance or any other cryptographic property of
BLAKE3 itself — those properties remain external assumptions.
-/

/-! ## Codegen-to-Spec Proofs (Wave 4d — Legacy Axioms Retired)

The two legacy Phase B3 axioms `runOps_b3HashOps_eq` and `runOps_b3CompressOps_eq`
that previously lived here have been **retired** (Wave 4d) and replaced by
zero-axiom, kernel-checked theorems in
`RunarVerification/Stack/CompSim/Blake3Proof.lean`
(`runOps_b3CompressOps_eq`, `runOps_b3HashOps_eq`, `runOps_b3CompressOps_sim`,
`runOps_b3HashOps_sim`). -/

end Blake3
end RunarVerification.Stack
