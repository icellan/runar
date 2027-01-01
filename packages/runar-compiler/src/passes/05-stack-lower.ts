/**
 * Pass 5: Stack Lower — converts ANF IR to Stack IR.
 *
 * The fundamental challenge: ANF uses named temporaries but Bitcoin Script
 * operates on an anonymous stack. We maintain a "stack map" that tracks
 * which named value lives at which stack position, then emit PICK/ROLL/DUP
 * operations to shuttle values to the top when they are needed.
 */

import type {
  ANFProgram,
  ANFMethod,
  ANFBinding,
  ANFValue,
  ANFProperty,
} from '../ir/index.js';
import type {
  StackProgram,
  StackMethod,
  StackOp,
} from '../ir/index.js';
import { UnknownANFKindError, MERGED_LOCAL_TEMP_PREFIX } from 'runar-ir-schema';
import { emitVerifySLHDSA } from './slh-dsa-codegen.js';
import { emitVerifyWOTS } from './wots-codegen.js';
import { emitVerifyWOTSPlus } from './wots-plus-codegen.js';
import { emitVerifyRabinSig } from './rabin-codegen.js';
import {
  emitEcAdd, emitEcMul, emitEcMulGen, emitEcNegate,
  emitEcOnCurve, emitEcModReduce, emitEcEncodeCompressed,
  emitEcMakePoint, emitEcPointX, emitEcPointY,
} from './ec-codegen.js';
import { emitCheckPreimageBindingRaw, type BindingVariant } from './oppushtx-codegen.js';
import {
  emitBn254FieldAdd, emitBn254FieldSub, emitBn254FieldMul,
  emitBn254FieldInv, emitBn254FieldNeg,
  emitBn254G1Add, emitBn254G1ScalarMul, emitBn254G1Negate, emitBn254G1OnCurve,
} from './bn254-codegen.js';
import { emitSha256Compress, emitSha256Finalize } from './sha256-codegen.js';
import { emitBlake3Compress, emitBlake3Hash } from './blake3-codegen.js';
import {
  emitBBFieldAdd, emitBBFieldSub, emitBBFieldMul, emitBBFieldInv,
  emitBBExt4Mul0, emitBBExt4Mul1, emitBBExt4Mul2, emitBBExt4Mul3,
  emitBBExt4Inv0, emitBBExt4Inv1, emitBBExt4Inv2, emitBBExt4Inv3,
} from './babybear-codegen.js';
import {
  emitKBFieldAdd, emitKBFieldSub, emitKBFieldMul, emitKBFieldInv,
  emitKBExt4Mul0, emitKBExt4Mul1, emitKBExt4Mul2, emitKBExt4Mul3,
  emitKBExt4Inv0, emitKBExt4Inv1, emitKBExt4Inv2, emitKBExt4Inv3,
} from './koalabear-codegen.js';
import { emitMerkleRootSha256, emitMerkleRootHash256 } from './merkle-codegen.js';
import {
  emitP256Add, emitP256Mul, emitP256MulGen, emitP256Negate, emitP256OnCurve,
  emitP256EncodeCompressed, emitVerifyECDSA_P256,
  emitP384Add, emitP384Mul, emitP384MulGen, emitP384Negate, emitP384OnCurve,
  emitP384EncodeCompressed, emitVerifyECDSA_P384,
} from './p256-p384-codegen.js';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const MAX_STACK_DEPTH = 800;

/**
 * The largest exponent `pow(base, exp)` computes, and therefore the largest one
 * the emitted script ACCEPTS — `lowerPow` unrolls exactly this many conditional
 * multiplies and refuses anything outside `0 <= exp <= POW_EXPONENT_LIMIT`.
 *
 * The same number lives in `optimizer/constant-fold.ts` (which must decline to
 * fold outside it) and in `runar-testing`'s interpreter (which must throw
 * outside it). All three have to move together or `pow` means different things
 * folded, executed and interpreted — that was R-169's `pow` half.
 */
const POW_EXPONENT_LIMIT = 32;

// ---------------------------------------------------------------------------
// BIP-143 sighash preimage layout
// ---------------------------------------------------------------------------
//
// R-288: the fixed tail that follows scriptCode was hand-derived at four call
// sites, twice in one order and twice in the other, and every one of them
// pushed the literal 52. They agreed, but by coincidence of four independent
// derivations — a layout change or a typo had four places to be wrong in.
//
// The preimage ends:
//
//     ... scriptCode || amount(8) || nSequence(4) || hashOutputs(32)
//                    || nLocktime(4) || sighashType(4)
//
// so everything after scriptCode is a known, fixed width. Sizes are named once
// here and the totals are added up rather than written down.

/** `amount`: the spent output's value, little-endian int64. */
const BIP143_AMOUNT_BYTES = 8;
/** `nSequence` of the input being signed. */
const BIP143_NSEQUENCE_BYTES = 4;
/** `hashOutputs`: a double-SHA256 digest. */
const BIP143_HASH_OUTPUTS_BYTES = 32;
/** `nLocktime` of the spending transaction. */
const BIP143_NLOCKTIME_BYTES = 4;
/** `sighashType`, little-endian uint32. */
const BIP143_SIGHASH_TYPE_BYTES = 4;

/** Everything after `amount`: nSequence + hashOutputs + nLocktime + sighashType. */
const BIP143_TAIL_AFTER_AMOUNT_BYTES =
  BIP143_NSEQUENCE_BYTES +
  BIP143_HASH_OUTPUTS_BYTES +
  BIP143_NLOCKTIME_BYTES +
  BIP143_SIGHASH_TYPE_BYTES;

/**
 * Everything after scriptCode. `OP_SIZE <this> OP_SUB OP_SPLIT` cuts a preimage
 * at the end of scriptCode, which is what all four sites want.
 */
const BIP143_TAIL_WITH_AMOUNT_BYTES = BIP143_AMOUNT_BYTES + BIP143_TAIL_AFTER_AMOUNT_BYTES;

/**
 * Value of one hex digit, or -1 if `code` is not `[0-9a-fA-F]`.
 *
 * R-087: `parseInt(pair, 16)` is not a validator. It decodes a valid PREFIX
 * and discards the rest, skips leading whitespace, and honours a sign — so
 * `'0g'` -> 0, `'a!'` -> 10, `' f'` -> 15, `'+f'` -> 15. Only a pair whose
 * FIRST character is invalid yields NaN, and `new Uint8Array([NaN])[0]` is 0,
 * so that case decoded to the byte 0x00 rather than failing. Both decoders
 * below feed the `--ir` surface, which runs no typecheck, so malformed
 * external IR became a silently different locking script.
 *
 * Digit-at-a-time so a blob the size of an SLH-DSA script costs one compare
 * chain per nibble and allocates nothing. Go's `encoding/hex.DecodeString`,
 * which the reference tier uses on both paths, accepts exactly this set.
 */
function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30; // '0'-'9'
  if (code >= 0x61 && code <= 0x66) return code - 0x57; // 'a'-'f'
  if (code >= 0x41 && code <= 0x46) return code - 0x37; // 'A'-'F'
  return -1;
}

/**
 * Local hex-to-Uint8Array helper. Avoids a runar-testing dependency
 * (runar-testing depends on runar-compiler, so the reverse direction
 * would create a cycle).
 */
function decodeHexBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error(`raw_script bytes must have even hex length, got ${hex.length}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = hexNibble(hex.charCodeAt(i * 2));
    const lo = hexNibble(hex.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) {
      throw new Error(`raw_script bytes contain non-hex character near offset ${i * 2}`);
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Builtin function → opcode mapping
// ---------------------------------------------------------------------------

const BUILTIN_OPCODES: Record<string, string[]> = {
  sha256: ['OP_SHA256'],
  ripemd160: ['OP_RIPEMD160'],
  hash160: ['OP_HASH160'],
  hash256: ['OP_HASH256'],
  checkSig: ['OP_CHECKSIG'],
  checkMultiSig: ['OP_CHECKMULTISIG'],
  // Note: `len` maps to OP_SIZE but has special stack handling below
  // because OP_SIZE leaves the original value on stack (stack: [original, size]).
  // The handler emits OP_NIP to remove the original, keeping only the size.
  len: ['OP_SIZE'],
  cat: ['OP_CAT'],
  num2bin: ['OP_NUM2BIN'],
  bin2num: ['OP_BIN2NUM'],
  abs: ['OP_ABS'],
  min: ['OP_MIN'],
  max: ['OP_MAX'],
  within: ['OP_WITHIN'],
  split: ['OP_SPLIT'],
  left: ['OP_SPLIT', 'OP_DROP'],
  int2str: ['OP_NUM2BIN'],
  bool: ['OP_0NOTEQUAL'],
  unpack: ['OP_BIN2NUM'],
};

// ---------------------------------------------------------------------------
// Binary operator → opcode mapping
// ---------------------------------------------------------------------------

/**
 * Maps binary operators to their opcodes.
 *
 * NOTE: For `===` / `!==`, the default opcodes here are OP_NUMEQUAL / OP_NUMEQUAL+OP_NOT,
 * which is correct for numeric (bigint) operands. When the ANF bin_op node carries
 * `result_type: "bytes"` (set by pass 04 for ByteString/PubKey/Sig/Sha256 etc.
 * operands), the stack lowerer overrides these with OP_EQUAL / OP_EQUAL+OP_NOT.
 */
const BINOP_OPCODES: Record<string, string[]> = {
  '+': ['OP_ADD'],
  '-': ['OP_SUB'],
  '*': ['OP_MUL'],
  '/': ['OP_DIV'],
  '%': ['OP_MOD'],
  '===': ['OP_NUMEQUAL'],
  '!==': ['OP_NUMEQUAL', 'OP_NOT'],
  '<': ['OP_LESSTHAN'],
  '>': ['OP_GREATERTHAN'],
  '<=': ['OP_LESSTHANOREQUAL'],
  '>=': ['OP_GREATERTHANOREQUAL'],
  '&&': ['OP_BOOLAND'],
  '||': ['OP_BOOLOR'],
  '&': ['OP_AND'],
  '|': ['OP_OR'],
  '^': ['OP_XOR'],
  '<<': ['OP_LSHIFT'],
  '>>': ['OP_RSHIFT'],
};

// ---------------------------------------------------------------------------
// Unary operator → opcode mapping
// ---------------------------------------------------------------------------

const UNARYOP_OPCODES: Record<string, string[]> = {
  '!': ['OP_NOT'],
  '-': ['OP_NEGATE'],
  '~': ['OP_INVERT'],
};

// ---------------------------------------------------------------------------
// Stack map — tracks named values on the stack
// ---------------------------------------------------------------------------

/**
 * The stack map is an array where each element is either a variable name
 * or null (for anonymous/consumed slots). Index 0 is the bottom of the
 * stack, last element is the top.
 */
class StackMap {
  private slots: (string | null)[];

  constructor(initial: string[] = []) {
    this.slots = [...initial];
  }

  /** Current stack depth. */
  get depth(): number {
    return this.slots.length;
  }

  /** Push a named value onto the top. */
  push(name: string | null): void {
    this.slots.push(name);
  }

  /** Pop the top of the stack (returns the name or null). */
  pop(): string | null {
    if (this.slots.length === 0) {
      throw new Error('Stack underflow');
    }
    return this.slots.pop()!;
  }

  /** Find the depth of a named value from the top of the stack (0 = top). */
  findDepth(name: string): number {
    for (let i = this.slots.length - 1; i >= 0; i--) {
      if (this.slots[i] === name) {
        return this.slots.length - 1 - i;
      }
    }
    throw new Error(`Value '${name}' not found on stack (stack has ${this.slots.length} items: [${this.slots.join(', ')}])`);
  }

  /** Check if a named value exists on the stack. */
  has(name: string): boolean {
    return this.slots.includes(name);
  }

  /** How many slots carry the given name (F-0165). */
  count(name: string): number {
    let n = 0;
    for (const s of this.slots) if (s === name) n++;
    return n;
  }

  /** Whether a slot has no name. */
  hasUnnamed(): boolean {
    return this.slots.includes(null);
  }

  /** Remove a value at a given position from bottom (used after ROLL). */
  removeAtDepth(depthFromTop: number): string | null {
    const index = this.slots.length - 1 - depthFromTop;
    if (index < 0 || index >= this.slots.length) {
      throw new Error(`Invalid stack depth: ${depthFromTop}`);
    }
    const [removed] = this.slots.splice(index, 1);
    return removed ?? null;
  }

  /** Peek at a depth without modifying. */
  peekAtDepth(depthFromTop: number): string | null {
    const index = this.slots.length - 1 - depthFromTop;
    if (index < 0 || index >= this.slots.length) {
      throw new Error(`Invalid stack depth: ${depthFromTop}`);
    }
    return this.slots[index] ?? null;
  }

  /** Clone the stack map. */
  clone(): StackMap {
    const m = new StackMap();
    m.slots = [...this.slots];
    return m;
  }

  /** Swap the top two elements. */
  swap(): void {
    const len = this.slots.length;
    if (len < 2) throw new Error('Stack underflow on swap');
    const tmp = this.slots[len - 1]!;
    this.slots[len - 1] = this.slots[len - 2]!;
    this.slots[len - 2] = tmp;
  }

  /** Duplicate the top element. */
  dup(): void {
    if (this.slots.length < 1) throw new Error('Stack underflow on dup');
    this.slots.push(this.slots[this.slots.length - 1]!);
  }

  /** Debug string of the slot names (bottom -> top) for error messages. */
  debugSlots(): string {
    return this.slots.join(', ');
  }

  /** Get the set of all named (non-null) slot values. */
  namedSlots(): Set<string> {
    const names = new Set<string>();
    for (const s of this.slots) {
      if (s !== null) names.add(s);
    }
    return names;
  }

  /** Rename a slot at a given depth from top. */
  renameAtDepth(depthFromTop: number, newName: string | null): void {
    const index = this.slots.length - 1 - depthFromTop;
    if (index < 0 || index >= this.slots.length) {
      throw new Error(`Invalid stack depth for rename: ${depthFromTop}`);
    }
    this.slots[index] = newName;
  }

}

// ---------------------------------------------------------------------------
// Use analysis — determine last-use sites for each variable
// ---------------------------------------------------------------------------

function computeLastUses(
  bindings: ANFBinding[],
  inheritedArrays?: ReadonlyMap<string, string[]>,
): Map<string, number> {
  const lastUse = new Map<string, number>();

  // Pre-scan: map each array_literal binding to its element refs. Used to
  // propagate last-use across the array indirection (the array binding is
  // pure metadata in the stack-lowerer — see lowerArrayLiteral — so its
  // elements must remain live until the array's consumer, not until the
  // array_literal binding itself).
  //
  // F-081: an if-arm or loop body can consume an array declared in an
  // ENCLOSING scope. Its bindings do not contain that array_literal, so the
  // enclosing scope's array metadata is seeded first; without it an element
  // reached only through the outer array had no last-use here and was
  // consumed at its first read.
  //
  // Followed in binding order: a name bound to a second array keeps the first
  // one's elements alive for the reads before that.
  const arrayElems = new Map<string, string[]>(inheritedArrays ?? []);

  for (let i = 0; i < bindings.length; i++) {
    const { name, value } = bindings[i]!;
    const refs = collectRefs(value);
    // If this binding is itself an array_literal, do NOT advance its
    // elements' last-use to here — defer to the array's consumer.
    if (value.kind === 'array_literal') {
      arrayElems.set(name, [...value.elements]);
      continue;
    }
    if (value.kind === 'load_const' && typeof value.value === 'string' && value.value.startsWith('@ref:')) {
      // F-081: `const sigs = [a, b]` lowers to `t = array_literal` plus the
      // alias `sigs = @ref:t`, and checkMultiSig reads the ALIAS. Without
      // following it the elements got no last-use at all and were consumed
      // at the first checkMultiSig, so a second read failed.
      const elems = arrayElems.get(value.value.slice(5));
      if (elems) arrayElems.set(name, [...elems]);
    }
    for (const ref of refs) {
      lastUse.set(ref, i);
      const elems = arrayElems.get(ref);
      if (elems) {
        for (const e of elems) {
          lastUse.set(e, i);
        }
      }
    }
  }

  return lastUse;
}

/**
 * Collect every binding name defined anywhere in a binding sequence,
 * recursing into nested if-branches and loop bodies. Used by lowerLoop to
 * distinguish loop-internal (re)definitions from true outer-scope refs.
 */
function collectDeepBindingNames(bindings: ANFBinding[]): Set<string> {
  const names = new Set<string>();
  const walk = (bs: ANFBinding[]): void => {
    for (const b of bs) {
      names.add(b.name);
      if (b.value.kind === 'if') {
        walk(b.value.then);
        walk(b.value.else);
      } else if (b.value.kind === 'loop') {
        walk(b.value.body);
      }
    }
  };
  walk(bindings);
  return names;
}

/**
 * Locals a loop body REBINDS and then READS AGAIN in the same iteration.
 *
 * `computeLastUses` maps a name to the MAXIMUM index that references it, so
 * for a body like
 *
 *     t3   = acc + step     (index 1 — reads the value carried in)
 *     acc  = @ref:t3        (index 2 — rebinds: renames t3's slot to `acc`)
 *     t4   = wacc + acc     (index 3 — reads the value just rebound)
 *
 * `acc` gets last-use 3. Index 1 is therefore NOT a last use and copies
 * (PICK) instead of consuming, leaving the incoming slot on the stack under
 * the same name as the rebound one; index 3 then IS the last use, and
 * `StackMap.findDepth` resolves to the topmost match — so it consumes the
 * UPDATED value and leaves the dead incoming one. The next iteration reads
 * that dead slot, and every iteration recomputes from the pre-loop value:
 * `for (let i = 0n; i < N; i++) { acc = acc + step; wacc = wacc + acc; }`
 * produced `wacc = step*N` where the source says `step*N*(N+1)/2` — silently
 * in a stateless contract, and as a permanently unspendable UTXO in a
 * stateful one (the covenant commits to a continuation the SDK never builds).
 * `outerRefs` above does not cover it: `acc` is excluded there precisely
 * because the body binds it.
 *
 * The value these names hold at the end of an iteration is live at the start
 * of the next one, so `lowerLoop` protects them from consumption exactly like
 * an outer ref. The incoming slot each rebinding shadows is left behind and
 * drained with the rest of the frame at method exit — a name always resolves
 * to its newest slot, so the reads stay correct.
 *
 * Both halves of the predicate are load-bearing:
 *   - read BEFORE the first rebinding: the name is carried IN from the
 *     enclosing scope, rather than being a body-private temp that merely
 *     happens to be read after it is bound;
 *   - read AFTER the last rebinding: without it the rebound value is dead at
 *     the end of the iteration and consuming it is correct. This is what
 *     keeps every shipped accumulator (`sum = sum + i`, `off = off + len`)
 *     byte-for-byte unchanged.
 *
 * NESTED loops: the scan runs over `flattenNestedLoopBodies(body)`, not over
 * `body` itself. A name rebound only inside an INNER loop is bound at no
 * top-level index of the outer body, so the raw scan classified it as neither
 * an outer ref (`deepBodyBindingNames` excludes it — the body does bind it,
 * deeply) nor a carried rebind, and the outer loop never marked it live. The
 * inner loop's final iteration then consumed it, because `usedAfterLoop` asks
 * the enclosing scope and the enclosing scope had not been told either, so
 * every outer iteration restarted from the slot the previous one left behind:
 * `for (i<2) { for (j<2) { acc = acc + step; wacc = wacc + acc; } }` with
 * step = 3 produced `wacc = 24` where the source says 30. Splicing the inner
 * body in at the loop's position preserves the read/rebind/read ordering the
 * inner level already sees, so the outer level draws the same conclusion.
 */
function collectLoopCarriedRebinds(body: ANFBinding[]): Set<string> {
  const flat = flattenNestedLoopBodies(body);

  const firstBind = new Map<string, number>();
  const lastBind = new Map<string, number>();
  for (let i = 0; i < flat.length; i++) {
    const name = flat[i]!.name;
    if (!firstBind.has(name)) firstBind.set(name, i);
    lastBind.set(name, i);
  }

  const readBeforeBind = new Set<string>();
  const readAfterBind = new Set<string>();
  for (let i = 0; i < flat.length; i++) {
    for (const ref of collectRefs(flat[i]!.value)) {
      const first = firstBind.get(ref);
      if (first !== undefined && i < first) readBeforeBind.add(ref);
      const last = lastBind.get(ref);
      if (last !== undefined && i > last) readAfterBind.add(ref);
    }
  }

  const carried = new Set<string>();
  for (const name of readBeforeBind) {
    if (readAfterBind.has(name)) carried.add(name);
  }
  return carried;
}

/**
 * A binding sequence with every nested `loop` binding — and every `if`
 * binding — replaced, in place, by its own (recursively flattened) body.
 *
 * Only `collectLoopCarriedRebinds` uses this, and only to order reads against
 * rebindings. Neither replaced binding contributes a stack slot that predicate
 * reasons about, so dropping it loses nothing; splicing the sub-body in at its
 * position is what lets an enclosing loop see a rebinding one level down.
 *
 * `if` arms ARE spliced, in `then ++ else` order, even though they are
 * alternatives rather than a sequence. The predicate asks only "is this name
 * read, then rebound, then read again", and treating the arms as a sequence
 * can only ADD names to the carried set, never remove one — conservative in
 * the safe direction. Without it a local rebound ONLY inside an `if` arm was
 * bound at no index the predicate could see: neither an outer ref
 * (`deepBodyBindingNames` excludes it, since the body does bind it, deeply)
 * nor a carried rebind. The loop consumed it and the next iteration had
 * nothing to read, so `for (i<2) { if (i<5) { acc = acc + step; }
 * wacc = wacc + acc; }` was REJECTED outright with
 * `Value 'acc' not found on stack` — the loud face of the same gap the
 * merged-local protection in `lowerIf` fixes silently at K>=2.
 *
 * The `if` binding itself is NOT re-appended after its arms. Appending it
 * would count the arms' reads a second time at an index past every arm
 * rebinding, making a local that BOTH arms rebind look "read after its last
 * rebinding" — which protected a K=1 alias that must stay consumable and
 * broke `if (c) { acc = acc + s } else { acc = acc + 1n }` in a loop.
 *
 * A body with no nested loop and no `if` is returned entry-for-entry
 * unchanged, which is what makes this byte-neutral for every flat loop.
 */
function flattenNestedLoopBodies(body: ANFBinding[]): ANFBinding[] {
  if (!body.some(b => b.value.kind === 'loop' || b.value.kind === 'if')) return body;
  const flat: ANFBinding[] = [];
  for (const b of body) {
    if (b.value.kind === 'loop') {
      flat.push(...flattenNestedLoopBodies(b.value.body));
    } else if (b.value.kind === 'if') {
      flat.push(...flattenNestedLoopBodies(b.value.then));
      flat.push(...flattenNestedLoopBodies(b.value.else));
    } else {
      flat.push(b);
    }
  }
  return flat;
}

/**
 * F-0032: which names a binding sequence reads and rebinds, path by path.
 *
 * The two arms of an `if` are alternatives: a rebinding in one arm only is not
 * on every path, and a read in one arm does not see the other arm's
 * rebinding. A loop body counts as run once, which gives the same three sets as
 * running it any larger number of times; a loop with a zero count binds
 * nothing (its reads are still counted, as `collectRefs` counts them).
 */
interface NameFlow {
  /** Read on some path before that path rebinds the name. */
  readFirst: Set<string>;
  /** Rebound on every path. */
  alwaysBound: Set<string>;
  /** Read on some path and not rebound after that read. */
  readLast: Set<string>;
}

function nameFlow(bindings: ANFBinding[]): NameFlow {
  const readFirst = new Set<string>();
  const alwaysBound = new Set<string>();
  const readLast = new Set<string>();
  const append = (f: NameFlow): void => {
    for (const n of f.readFirst) if (!alwaysBound.has(n)) readFirst.add(n);
    for (const n of f.alwaysBound) {
      alwaysBound.add(n);
      readLast.delete(n);
    }
    for (const n of f.readLast) readLast.add(n);
  };
  const none: Set<string> = new Set();
  for (const { name, value } of bindings) {
    if (value.kind === 'if') {
      const cond = new Set([value.cond]);
      append({ readFirst: cond, alwaysBound: none, readLast: cond });
      const t = nameFlow(value.then);
      const e = nameFlow(value.else);
      append({
        readFirst: new Set([...t.readFirst, ...e.readFirst]),
        alwaysBound: new Set([...t.alwaysBound].filter((n) => e.alwaysBound.has(n))),
        readLast: new Set([...t.readLast, ...e.readLast]),
      });
    } else if (value.kind === 'loop') {
      const f = nameFlow(value.body);
      append(value.count > 0 ? f : { ...f, alwaysBound: none });
    } else {
      const refs = new Set(collectRefs(value));
      append({ readFirst: refs, alwaysBound: none, readLast: refs });
    }
    append({ readFirst: none, alwaysBound: new Set([name]), readLast: none });
  }
  return { readFirst, alwaysBound, readLast };
}

/**
 * F-0032: for each of `names`, the index of the last binding of `bindings`
 * that rebinds it on every path, or -1.
 */
function lastRebinds(names: ReadonlySet<string>, bindings: ANFBinding[]): Map<string, number> {
  const last = new Map<string, number>();
  if (names.size === 0) return last;
  for (const n of names) last.set(n, -1);
  bindings.forEach((b, i) => {
    for (const n of nameFlow([b]).alwaysBound) if (names.has(n)) last.set(n, i);
  });
  return last;
}

/**
 * F-0032: the names whose LAST read in a loop body can consume the value the
 * lap ends with: the read is not followed by a rebinding on some path.
 *
 * `computeLastUses` knows nothing past the end of the body, so that read ROLLs
 * the slot away. When the next lap or the code after the loop still reads the
 * name, it finds the slot of an EARLIER value under the same name:
 * `for (i<2) { acc = step + i; w = w + acc; } assert(acc === e)` checked `e`
 * against the value `acc` had before the loop, byte-identically in all seven
 * tiers. `lowerLoop` keeps such a slot when the value is live at the end of
 * the lap.
 *
 * `x + x` is left out: a name read by both operands is copied for each of them
 * (`operandConsume`), so its slot survives anyway.
 */
function lastReadsReachingEnd(body: ANFBinding[]): Set<string> {
  const reaching = new Set<string>();
  const decided = new Set<string>();
  for (let i = body.length - 1; i >= 0; i--) {
    const v = body[i]!.value;
    const f = nameFlow([body[i]!]);
    for (const n of f.readLast) {
      if (!decided.has(n) && !(v.kind === 'bin_op' && v.left === v.right)) reaching.add(n);
    }
    for (const n of f.alwaysBound) decided.add(n);
    for (const n of collectRefs(v)) decided.add(n);
  }
  return reaching;
}

function collectRefs(value: ANFValue): string[] {
  const refs: string[] = [];

  switch (value.kind) {
    case 'load_param':
      // Track param name so last-use analysis keeps the param on the stack
      // (via PICK) until its final load_param, then consumes it (via ROLL).
      refs.push(value.name);
      break;
    case 'load_prop':
    case 'get_state_script':
      break;
    case 'load_const':
      // load_const with @ref: values reference another binding
      if (typeof value.value === 'string' && value.value.startsWith('@ref:')) {
        refs.push(value.value.slice(5));
      }
      break;
    case 'add_output':
      refs.push(value.satoshis, ...value.stateValues);
      if (value.preimage) refs.push(value.preimage);
      break;
    case 'add_raw_output':
      refs.push(value.satoshis, value.scriptBytes);
      break;
    case 'add_data_output':
      refs.push(value.satoshis, value.scriptBytes);
      break;
    case 'bin_op':
      refs.push(value.left, value.right);
      break;
    case 'unary_op':
      refs.push(value.operand);
      break;
    case 'call':
      refs.push(...value.args);
      break;
    case 'method_call':
      refs.push(value.object, ...value.args);
      break;
    case 'if':
      refs.push(value.cond);
      for (const b of value.then) {
        refs.push(...collectRefs(b.value));
      }
      for (const b of value.else) {
        refs.push(...collectRefs(b.value));
      }
      break;
    case 'loop':
      for (const b of value.body) {
        refs.push(...collectRefs(b.value));
      }
      break;
    case 'assert':
      refs.push(value.value);
      break;
    case 'update_prop':
      refs.push(value.value);
      break;
    case 'check_preimage':
      refs.push(value.preimage);
      break;
    case 'deserialize_state':
      refs.push(value.preimage);
      break;
    case 'array_literal':
      refs.push(...value.elements);
      break;
    case 'raw_script':
      // No operand refs — the raw byte span has no SSA inputs visible to
      // the optimizer. Stack effect is declared via in_arity / out_arity.
      break;
    default: {
      const unknown = value as { kind: string };
      throw new UnknownANFKindError(unknown.kind, 'stack-lower.collectRefs');
    }
  }

  return refs;
}

/**
 * The caller-scope stack slots a private method reads: every `load_param`
 * name that is not one of its own parameters, and every `load_prop` name
 * that is not a contract property (`this.txPreimage` and
 * `currentBlockHeight()` in a helper lower to `load_prop txPreimage`, which
 * reads the CALLER's preimage slot), including what the helpers it calls
 * read, minus its own parameters (those are bound by the call). Searched
 * through if arms and loop bodies.
 *
 * Private methods are inlined, so these are reads of the caller's slots at
 * the call site. `computeLastUses` cannot see them (`collectRefs` of a
 * `method_call` is its arguments only), and without
 * `extendLastUsesForHelpers` the caller consumed its preimage at its own last
 * read, BEFORE the helper read it: "method parameter 'txPreimage' is not on
 * the stack", or "property 'txPreimage' ... is neither on the stack".
 *
 * N-264: an explicit work list, not recursion, over both the nesting of a
 * body and the call graph (a D-deep helper chain whose calls sit under K
 * nested ifs). A call cycle (only reachable via `--ir`) contributes nothing.
 */
function helperOuterReads(
  method: ANFMethod,
  privateMethods: ReadonlyMap<string, ANFMethod>,
  propertyNames: ReadonlySet<string>,
  memo: Map<string, ReadonlySet<string>>,
): ReadonlySet<string> {
  const direct = (m: ANFMethod): { reads: Set<string>; callees: ANFMethod[] } => {
    const reads = new Set<string>();
    const callees: ANFMethod[] = [];
    // F-0165: `iters` holds the iteration variables of the loops enclosing a
    // block of THIS method. A loop reads its iterator through `load_param
    // <iterVar>`, and that read resolves to the iterator's own slot, never to
    // a caller slot of the same name; counting it made the caller protect its
    // same-named slot across the call, so a helper local of that name was
    // left above it and answered the caller's later read.
    const work: Array<{ bs: ANFBinding[]; iters: ReadonlySet<string> }> = [{ bs: m.body, iters: new Set() }];
    while (work.length > 0) {
      const { bs, iters } = work.pop()!;
      for (const b of bs) {
        const v = b.value;
        if (v.kind === 'load_param') {
          if (!iters.has(v.name)) reads.add(v.name);
        } else if (v.kind === 'load_prop' && !propertyNames.has(v.name)) reads.add(v.name);
        else if (v.kind === 'if') work.push({ bs: v.then, iters }, { bs: v.else, iters });
        else if (v.kind === 'loop') work.push({ bs: v.body, iters: new Set([...iters, v.iterVar]) });
        else if (v.kind === 'method_call') {
          const callee = privateMethods.get(v.method);
          if (callee) callees.push(callee);
        }
      }
    }
    return { reads, callees };
  };
  const onPath = new Set<string>();
  const stack: Array<{ m: ANFMethod; info?: ReturnType<typeof direct> }> = [{ m: method }];
  while (stack.length > 0) {
    const top = stack[stack.length - 1]!;
    if (memo.has(top.m.name)) {
      stack.pop();
      continue;
    }
    if (!top.info) {
      top.info = direct(top.m);
      onPath.add(top.m.name);
      for (const c of top.info.callees) {
        if (!memo.has(c.name) && !onPath.has(c.name)) stack.push({ m: c });
      }
      continue;
    }
    stack.pop();
    const reads = new Set(top.info.reads);
    for (const c of top.info.callees) for (const n of memo.get(c.name) ?? []) reads.add(n);
    for (const p of top.m.params) reads.delete(p.name);
    memo.set(top.m.name, reads);
    onPath.delete(top.m.name);
  }
  return memo.get(method.name) ?? new Set();
}

/**
 * X-0004 / X-0005: every name an inlined private method can put a slot under:
 * its parameters, the bindings of its body (temporaries included, through if
 * arms and loop bodies) and its loops' iteration variables. Names of the
 * methods IT calls are not included: each of those calls is inlined, and
 * hidden from, on its own.
 */
function inlinedHelperNames(method: ANFMethod): string[] {
  const names = new Set<string>(method.params.map((p) => p.name));
  const work: ANFBinding[][] = [method.body];
  while (work.length > 0) {
    for (const b of work.pop()!) {
      names.add(b.name);
      const v = b.value;
      if (v.kind === 'if') work.push(v.then, v.else);
      else if (v.kind === 'loop') {
        names.add(v.iterVar);
        work.push(v.body);
      }
    }
  }
  return [...names];
}

/** Marks an output of an `asm()` span that an inlined helper left on the stack. */
const SPAN_OUTPUT_SUFFIX = '#@asm';

const ARM_OUTPUT_MESSAGE =
  'an asm() span in an arm of an `if` leaves an output below a later value of that arm. ' +
  'A conditional leaves at most one value, so the output would be dropped and a later ' +
  'asm() span would pop the wrong operands. Let the arm end with the span, and give it one output.';

/**
 * {@link helperOuterReads} memo, shared by every lowering context of one
 * contract: branch-arm contexts share the contract's `privateMethods` map, so
 * it keys the memo (a per-context memo recomputed the chain in every arm).
 */
const helperReadsMemos = new WeakMap<ReadonlyMap<string, ANFMethod>, Map<string, ReadonlySet<string>>>();

// ---------------------------------------------------------------------------
// Core lowering context
// ---------------------------------------------------------------------------

// ===========================================================================
// Fixed operand arities for the delegated EC / field codegen families.
//
// Each `emit*` entry point in ec-codegen.ts / p256-p384-codegen.ts /
// bn254-codegen.ts / babybear-codegen.ts / koalabear-codegen.ts has a fixed
// documented stack contract (e.g. emitEcPointX = "Stack in: [point]",
// emitEcAdd = "Stack in: [point_a, point_b]"). The lowerers below pop
// `args.length` stack-map entries before delegating, so a call whose arity
// differs from the emitter's contract silently desyncs the stack map from the
// runtime stack — later operands are addressed at the wrong depth and the
// method epilogue's cleanup is short by the difference. Rejected up front,
// with no defensive opcodes, so correct-arity calls are byte-identical.
//
// Rejecting here rather than only in 03-typecheck.ts also covers the `--ir`
// input path, which never runs a typecheck.
// ===========================================================================
const EC_BUILTIN_ARITY: Record<string, number> = {
  ecAdd: 2, ecMul: 2, ecMulGen: 1, ecNegate: 1, ecOnCurve: 1,
  ecModReduce: 2, ecEncodeCompressed: 1, ecMakePoint: 2, ecPointX: 1, ecPointY: 1,
};

const NIST_EC_BUILTIN_ARITY: Record<string, number> = {
  p256Add: 2, p256Mul: 2, p256MulGen: 1, p256Negate: 1, p256OnCurve: 1, p256EncodeCompressed: 1,
  p384Add: 2, p384Mul: 2, p384MulGen: 1, p384Negate: 1, p384OnCurve: 1, p384EncodeCompressed: 1,
};

const BN254_BUILTIN_ARITY: Record<string, number> = {
  bn254FieldAdd: 2, bn254FieldSub: 2, bn254FieldMul: 2, bn254FieldInv: 1, bn254FieldNeg: 1,
  bn254G1Add: 2, bn254G1ScalarMul: 2, bn254G1Negate: 1, bn254G1OnCurve: 1,
};

const BB_FIELD_BUILTIN_ARITY: Record<string, number> = {
  bbFieldAdd: 2, bbFieldSub: 2, bbFieldMul: 2, bbFieldInv: 1,
  bbExt4Mul0: 8, bbExt4Mul1: 8, bbExt4Mul2: 8, bbExt4Mul3: 8,
  bbExt4Inv0: 4, bbExt4Inv1: 4, bbExt4Inv2: 4, bbExt4Inv3: 4,
};

const KB_FIELD_BUILTIN_ARITY: Record<string, number> = {
  kbFieldAdd: 2, kbFieldSub: 2, kbFieldMul: 2, kbFieldInv: 1,
  kbExt4Mul0: 8, kbExt4Mul1: 8, kbExt4Mul2: 8, kbExt4Mul3: 8,
  kbExt4Inv0: 4, kbExt4Inv1: 4, kbExt4Inv2: 4, kbExt4Inv3: 4,
};

/**
 * Reject a delegated codegen call whose argument count does not match the
 * emitter's fixed stack contract. `undefined` (unknown name) is left alone —
 * the caller's `switch` default already throws a more specific error.
 */
function checkFixedArity(table: Record<string, number>, func: string, args: string[]): void {
  const expected = table[func];
  if (expected !== undefined && args.length !== expected) {
    throw new Error(
      `${func} requires exactly ${expected} argument${expected === 1 ? '' : 's'}, ` +
      `got ${args.length}`,
    );
  }
}

/**
 * N-264: a suspended step of the lowering — `lowerBindings`, `lowerBinding`,
 * `lowerIf`, `lowerLoop`, `lowerMethodCall` and `inlineMethodCall` are
 * generators, and each place one used to CALL another (an `if`'s two arms, a
 * loop body, an inlined private method's body) now YIELDS the child task
 * instead. `runLowerTasks` keeps the suspended parents on an explicit heap
 * stack, so lowering depth no longer consumes host stack.
 *
 * Why: private methods are inlined at every call site, so F-213's per-method
 * nesting bound (128) and N-180's call-depth bound (128) compose
 * multiplicatively — a chain of D helpers that each call the next under K
 * nested ifs is D*K nested ifs here, and the recursive lowering overflowed
 * the JS stack at D=16 x 120 (user decision R106: lower iteratively).
 *
 * A generator resumes exactly where it yielded, so every statement runs in
 * the same order with the same state as the recursive version did — the
 * emitted ops are byte-identical. Never `yield*` a child: V8 resumes a
 * delegation chain recursively, which would put the depth back on the stack.
 */
type LowerTask = Generator<LowerTask, void, undefined>;

/** Run `root` and every task it yields, depth-first, on an explicit stack. */
function runLowerTasks(root: LowerTask): void {
  const stack: LowerTask[] = [root];
  let error: { value: unknown } | null = null;
  while (stack.length > 0) {
    const top = stack[stack.length - 1]!;
    let step: IteratorResult<LowerTask, void>;
    try {
      if (error) {
        const e = error.value;
        error = null;
        step = top.throw(e);
      } else {
        step = top.next();
      }
    } catch (e) {
      // `top` threw (or did not catch what a child threw): it is finished,
      // and its parent sees the exception at the `yield` it is suspended on.
      stack.pop();
      if (stack.length === 0) throw e;
      error = { value: e };
      continue;
    }
    if (step.done) stack.pop();
    else stack.push(step.value);
  }
}

class LoweringContext {
  private stackMap: StackMap;
  private ops: StackOp[] = [];
  private maxDepth = 0;
  private _properties: ANFProperty[];
  private privateMethods: Map<string, ANFMethod>;
  /** Binding names defined in the current lowerBindings scope.
   *  Used by @ref: handler to decide whether to consume (local) or copy (outer-scope). */
  private localBindings: Set<string> = new Set();
  /** Parent-scope refs that must not be consumed (used after the current if-branch). */
  private outerProtectedRefs: Set<string> | null = null;
  /**
   * F-0130: also set on the arms of an `if` without results that is nested
   * in such an arm (its own, empty, results apply).
   *
   * F-0130: set on the arm of an `if` that declares results. How often the
   * parent holds each name, and the declared results. `null` everywhere else,
   * and while an inlined helper's body is lowered. See `dropRebindPredecessors`.
   */
  private declaredArm: { parentCounts: Map<string, number>; results: readonly string[] } | null = null;
  /**
   * F-0130: true while an inlined helper's body is lowered, and in every arm
   * context created under it. An `if` there never sets `declaredArm`: the
   * helper's bindings are numbered from `t0` again, so a name its loop body
   * binds can also name a slot of the CALLER that is live across the call.
   */
  private inInlinedHelper = false;
  /**
   * True when the public method being lowered reaches an `asm()` span that pops
   * slots (`raw_script` with `in_arity` above 0), in every arm context too. Such
   * a span finds its operands by position, so an inlined helper may leave only
   * its result. See `dropHelperLeftovers`.
   */
  slotsReadByPosition = false;
  /**
   * Names of slots that hold an output of an `asm()` span, in the method being
   * lowered. A call or an `if` whose result is such a slot adds its own name,
   * so the output is still known after it was renamed.
   */
  private spanOutputs = new Set<string>();
  /**
   * Names of the slots that `asm()` spans popped in this context, without the
   * own slots of inlined helpers. `lowerIf` keeps those the arm inherited.
   */
  private spanPops: (string | null)[] = [];
  /**
   * While helpers are inlined in this context: the name a slot had in the body
   * the context lowers, or null for a slot that one of the helpers owns. A name
   * that is not in the map stands for itself.
   */
  private slotOrigins: ReadonlyMap<string, string | null> = new Map();
  /** How many outputs of `asm()` spans helpers left; numbers the next one. */
  private helperOutputs = 0;
  /**
   * F-0032: enclosing-loop locals whose value at the end of the sequence being
   * lowered is read again, by the next lap or after the loop. `lastUses` does
   * not say so for a name the sequence does not read last, so `lowerIf` checks
   * this map before it lets a stale copy of such a name win. The value is the
   * index of the last binding that rebinds the name (`lastRebinds`). Emits
   * nothing.
   */
  private liveAtEnd: ReadonlyMap<string, number> = new Map();
  /** In an `if` arm: how often the parent held each name when the arm began. */
  private parentCounts: ReadonlyMap<string, number> = new Map();
  /** True when executing inside an if-branch. update_prop skips old-value
   *  removal so that the same-property detection in lowerIf can handle it. */
  private _insideBranch = false;
  /** Debug: source location to attach to next emitted StackOps. */
  private currentSourceLoc: { file: string; line: number; column: number } | undefined;
  /** Tracks the number of elements in array literal bindings for checkMultiSig. */
  private arrayLengths: Map<string, number> = new Map();
  /** Tracks the element refs of array literal bindings for checkMultiSig. */
  private arrayElements: Map<string, string[]> = new Map();
  /** Tracks constant values by binding name (for compile-time constant extraction). */
  /** The binding list being lowered; `lowerBindingTask`'s index points into it. */
  private currentBody: ANFBinding[] = [];

  /**
   * Method params whose names collide with a mutable property. Maps the param
   * name to the reserved stack-slot name its witness value lives under, so
   * `lowerLoadParam` reads the param and not the same-named deserialized
   * property slot (issue #130). Empty for the common no-collision case.
   */
  private readonly renamedParams: Map<string, string> = new Map();

  /** R-010: true when the emitter supplies the script-level
   *  OP_CODESEPARATOR, so `lowerCheckPreimage` must not emit its own. */
  private scriptLevelCodeSeparator = false;

  constructor(
    params: string[],
    properties: ANFProperty[],
    privateMethods: Map<string, ANFMethod> = new Map(),
  ) {
    // Parameters are pushed onto the stack by the Bitcoin VM in order.
    // The first parameter is at the bottom, last parameter at the top.
    this.stackMap = new StackMap(params);
    this._properties = properties;
    this.privateMethods = privateMethods;

    // Issue #130 (stack layer): a method param whose name collides with a
    // MUTABLE property gets a duplicate stackMap slot once `deserialize_state`
    // pushes that property under the same name. Name lookups resolve to the
    // shallowest match (the deserialized property), so `load_param` would read
    // the stale on-chain state instead of the witness value. Rename the
    // colliding param's slot to a reserved, collision-proof name up front and
    // remember the mapping so `lowerLoadParam` targets the real param slot.
    // Only mutable properties are deserialized onto the stack, so readonly
    // shadows (handled purely by ANF resolution) never enter this map, and
    // non-colliding contracts get an empty map — byte-identical output.
    const mutablePropNames = new Set(
      properties.filter(p => !p.readonly).map(p => p.name),
    );
    for (const name of params) {
      if (mutablePropNames.has(name)) {
        const renamed = `__param_${name}`;
        this.stackMap.renameAtDepth(this.stackMap.findDepth(name), renamed);
        this.renamedParams.set(name, renamed);
      }
    }

    this.trackDepth();
  }

  get result(): { ops: StackOp[]; maxStackDepth: number } {
    return { ops: this.ops, maxStackDepth: this.maxDepth };
  }

  /**
   * W3 / BoolBamboozle — enforce the `boolean` ABI domain on-chain.
   *
   * The source type `boolean` denotes `{true, false}`, but a witness item is
   * arbitrary bytes. Nothing used to check the domain, and comparisons lower to
   * `OP_NUMEQUAL`, so a raw spender pushing `OP_2` matched neither `=== true`
   * nor `=== false`: an exhaustive-looking two-arm split took NEITHER arm and
   * every guard inside both arms was skipped.
   *
   * Emitted once per `boolean` parameter of a PUBLIC method, at the unlocking
   * boundary, before any of the method body runs. Private helpers inherit the
   * guarantee because their arguments come from an already-gated caller.
   *
   *     <copy of param>  OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL
   *                      OP_BOOLOR OP_VERIFY
   *
   * `OP_EQUAL` (bytewise), not `OP_NUMEQUAL`: the ABI encoding is exactly the
   * empty item or `{0x01}`, so non-minimal spellings of 0/1 are rejected too,
   * and an over-long witness item fails cleanly instead of overflowing the
   * script-number decoder.
   *
   * Deliberately NOT `OP_0NOTEQUAL`: canonicalising to truthiness would map `2`
   * onto `true` and silently run an arm the author never authorised for it.
   *
   * Net stack effect is zero — the parameter itself is left exactly where the
   * body expects to find it.
   */
  emitBooleanParamGate(name: string): void {
    const slot = this.renamedParams.get(name) ?? name;

    // Copy of the witness value on top; the original stays in its slot.
    this.bringToTop(slot, false);

    this.emitOp({ op: 'dup' });
    this.stackMap.dup();

    this.emitOp({ op: 'push', value: 0n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_EQUAL' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null); // isFalse

    this.emitOp({ op: 'swap' });
    this.stackMap.swap();

    this.emitOp({ op: 'push', value: 1n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_EQUAL' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null); // isTrue

    this.emitOp({ op: 'opcode', code: 'OP_BOOLOR' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_VERIFY' });
    this.stackMap.pop();

    this.trackDepth();
  }

  /**
   * #180 / #213 — enforce a fixed-width parameter's declared width on-chain.
   *
   * A public method's witness items are arbitrary bytes. A `Point` /
   * `Sha256` / `Ripemd160` / ... parameter that the body splices into a
   * script (`cat` into `addRawOutput`, a state write, the change output)
   * could otherwise carry extra bytes, opcodes included. The compiler-injected
   * `_changePKH` (Ripemd160) is such a parameter: without the gate a spender
   * extended it so the covenant's change output serialised as the change
   * output followed by an extra output of the spender's choosing (#213).
   *
   * Emitted at the unlocking boundary for each parameter
   * `paramNeedsWidthGate` selects, in declaration order together with the
   * boolean gate:
   *
   *     <copy of param>  OP_SIZE <width> OP_NUMEQUALVERIFY  OP_DROP
   *
   * Net stack effect is zero.
   */
  emitFixedWidthParamGate(name: string, type: string): void {
    const slot = this.renamedParams.get(name) ?? name;
    this.bringToTop(slot, false);
    this.emitFixedWidthCheck(type);
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    this.trackDepth();
  }

  /**
   * Clean up excess stack items below the top-of-stack result.
   * Used after method body lowering to ensure a clean stack for Bitcoin Script.
   */
  cleanupExcessStack(): void {
    if (this.stackMap.depth > 1) {
      const excess = this.stackMap.depth - 1;
      for (let i = 0; i < excess; i++) {
        this.emitOp({ op: 'nip' });
        this.stackMap.removeAtDepth(1);
      }
    }
  }

  private trackDepth(): void {
    if (this.stackMap.depth > this.maxDepth) {
      this.maxDepth = this.stackMap.depth;
    }
  }

  private emitOp(stackOp: StackOp): void {
    if (this.currentSourceLoc && !stackOp.sourceLoc) {
      stackOp.sourceLoc = this.currentSourceLoc;
    }
    this.ops.push(stackOp);
    this.trackDepth();
  }

  /**
   * Emit a Bitcoin varint encoding of the length on top of the stack.
   *
   * Expects stack: [..., script, len]
   * Leaves stack:  [..., script, varint_bytes]
   *
   * Bitcoin varint format:
   *   - len < 0xfd:        1 byte (len itself)
   *   - len <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
   *   - len <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
   *   - otherwise:         0xff + 8 bytes LE                (9 bytes)
   *
   * We must support all four shapes; emitting a 3-byte varint for a script
   * whose length exceeds 0xffff produces a truncated value that no longer
   * matches what the BSV node uses for hashOutputs, breaking the
   * state-continuation hash equality assertion downstream.
   *
   * OP_NUM2BIN uses sign-magnitude encoding so the high-bit values need an
   * extra sign byte; we generate one extra byte and then SPLIT off the
   * unsigned low bytes.
   */
  private emitVarintEncoding(): void {
    // Stack: [..., script, len]

    // [..., len] -> [..., low_n_bytes]: NUM2BIN(n+1) then SPLIT(n) DROP.
    const emitNumToLowBytes = (nBytes: bigint): void => {
      this.emitOp({ op: 'push', value: nBytes + 1n });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
      this.stackMap.pop();
      this.stackMap.pop();
      this.stackMap.push(null);
      this.emitOp({ op: 'push', value: nBytes });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
      this.stackMap.pop();
      this.stackMap.pop();
      this.stackMap.push(null);
      this.stackMap.push(null);
      this.emitOp({ op: 'drop' });
      this.stackMap.pop();
    };

    // [..., script, low_bytes] -> [..., script, prefix||low_bytes].
    const emitPrefix = (prefixByte: number): void => {
      this.emitOp({ op: 'push', value: new Uint8Array([prefixByte]) });
      this.stackMap.push(null);
      this.emitOp({ op: 'swap' });
      this.stackMap.swap();
      this.stackMap.pop();
      this.stackMap.pop();
      this.emitOp({ op: 'opcode', code: 'OP_CAT' });
      this.stackMap.push(null);
    };

    // IF len < 253: 1-byte varint.
    this.emitOp({ op: 'dup' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 253n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop();
    const smAt1Byte = this.stackMap.clone();
    emitNumToLowBytes(1n);
    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAt1Byte.clone();

    // ELSE-IF len <= 0xffff: 0xfd + 2-byte LE.
    this.emitOp({ op: 'dup' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 0x10000n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop();
    const smAt3Byte = this.stackMap.clone();
    emitNumToLowBytes(2n);
    emitPrefix(0xfd);
    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAt3Byte.clone();

    // ELSE-IF len <= 0xffffffff: 0xfe + 4-byte LE.
    this.emitOp({ op: 'dup' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 0x100000000n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop();
    const smAt5Byte = this.stackMap.clone();
    emitNumToLowBytes(4n);
    emitPrefix(0xfe);
    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAt5Byte.clone();

    // ELSE: 0xff + 8-byte LE. (Practically unreachable on BSV but kept for
    // spec completeness so we never silently truncate.)
    emitNumToLowBytes(8n);
    emitPrefix(0xff);

    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    // --- Stack: [..., script, varint] ---
  }

  /**
   * Emit push-data encoding for a ByteString value on top of the stack.
   *
   * Expects stack: [..., bs_value]
   * Leaves stack:  [..., pushdata_encoded_value]
   *
   * Push-data format:
   *   - len <= 75:     1-byte length prefix
   *   - len 76-255:    0x4c + 1-byte length
   *   - len 256-65535: 0x4d + 2-byte LE length
   *   - len >= 65536:  0x4e + 4-byte LE length (N-044 / F-083: this arm was
   *                    missing, so a >= 64 KiB value was framed as 0x4d with
   *                    its length silently truncated mod 65536)
   *
   * Every length is UNSIGNED — `emitPushDataDecode` reads it back that way.
   *
   * Uses save/restore of the stack map at each OP_ELSE to correctly
   * track all branches.
   */
  private emitPushDataEncode(): void {
    // Stack: [..., bs_value]
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' }); // [..., bs_value, size]
    this.stackMap.push(null);
    this.emitOp({ op: 'dup' }); // [..., bs_value, size, size]
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 76n }); // [..., bs_value, size, size, 76]
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' }); // [..., bs_value, size, size<76]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop(); // pop condition
    // Save stack map state at branch point: [..., bs_value, size]
    const smAfterOuterIf = this.stackMap.clone();

    // --- THEN: len <= 75 → 1-byte length prefix ---
    // Stack: [..., bs_value, size]
    // Use NUM2BIN 2 + SPLIT to get a clean unsigned byte (handles 128+ correctly)
    this.emitOp({ op: 'push', value: 2n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' }); // [..., bs_value, size_2bytes]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 1n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., bs_value, lowByte, highByte]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null); // lowByte
    this.stackMap.push(null); // highByte
    this.emitOp({ op: 'drop' }); // [..., bs_value, lowByte]
    this.stackMap.pop();
    this.emitOp({ op: 'swap' }); // [..., lowByte, bs_value]
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // [..., len_1byte || bs_value]
    this.stackMap.push(null);
    // Save THEN end state — this is the target depth all branches must reach
    const smEndTarget = this.stackMap.clone();

    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    // Restore stack map to branch point for ELSE
    this.stackMap = smAfterOuterIf.clone();
    // --- ELSE: len >= 76 ---
    // Stack: [..., bs_value, size]
    this.emitOp({ op: 'dup' }); // [..., bs_value, size, size]
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 256n }); // [..., bs_value, size, size, 256]
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' }); // [..., bs_value, size, size<256]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop(); // pop condition
    // Save stack map state at inner branch point: [..., bs_value, size]
    const smAfterInnerIf = this.stackMap.clone();

    // --- THEN: 76 <= len <= 255 → OP_PUSHDATA1: 0x4c + 1-byte length ---
    // Stack: [..., bs_value, size]
    this.emitOp({ op: 'push', value: 2n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' }); // [..., bs_value, size_2bytes]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 1n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., bs_value, lowByte, highByte]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.stackMap.push(null);
    this.emitOp({ op: 'drop' }); // [..., bs_value, lowByte]
    this.stackMap.pop();
    this.emitOp({ op: 'push', value: new Uint8Array([0x4c]) }); // [..., bs_value, lowByte, 0x4c]
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' }); // [..., bs_value, 0x4c, lowByte]
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // [..., bs_value, 0x4c || len_1byte]
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' }); // [..., 0x4c || len_1byte, bs_value]
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // [..., prefix || bs_value]
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    // Restore stack map to inner branch point for inner ELSE
    this.stackMap = smAfterInnerIf.clone();
    // --- ELSE: len >= 256 ---
    // Stack: [..., bs_value, size]
    this.emitOp({ op: 'dup' }); // [..., bs_value, size, size]
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 65536n }); // [..., bs_value, size, size, 65536]
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' }); // [..., bs_value, size, size<65536]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop(); // pop condition
    // Save stack map state at the PUSHDATA2/4 branch point: [..., bs_value, size]
    const smAfterPd4If = this.stackMap.clone();

    // --- THEN: 256 <= len <= 65535 → OP_PUSHDATA2: 0x4d + 2-byte LE length ---
    // Stack: [..., bs_value, size]
    // Use NUM2BIN 4 + SPLIT to get unsigned 2-byte LE
    this.emitOp({ op: 'push', value: 4n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' }); // [..., bs_value, size_4bytes]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 2n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., bs_value, low2bytes, high2bytes]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.stackMap.push(null);
    this.emitOp({ op: 'drop' }); // [..., bs_value, low2bytes]
    this.stackMap.pop();
    this.emitOp({ op: 'push', value: new Uint8Array([0x4d]) }); // [..., bs_value, low2bytes, 0x4d]
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' }); // [..., bs_value, 0x4d, low2bytes]
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // [..., bs_value, 0x4d || len_2LE]
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' }); // [..., 0x4d || len_2LE, bs_value]
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // [..., prefix || bs_value]
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAfterPd4If.clone();
    // --- ELSE: len >= 65536 → OP_PUSHDATA4: 0x4e + 4-byte LE length ---
    // Stack: [..., bs_value, size]
    // NUM2BIN 5 + SPLIT 4 gives the unsigned 4-byte LE length (a script
    // number below 2^32 needs at most 5 sign-magnitude bytes).
    this.emitOp({ op: 'push', value: 5n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' }); // [..., bs_value, size_5bytes]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 4n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., bs_value, low4bytes, highByte]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.stackMap.push(null);
    this.emitOp({ op: 'drop' }); // [..., bs_value, low4bytes]
    this.stackMap.pop();
    this.emitOp({ op: 'push', value: new Uint8Array([0x4e]) }); // [..., bs_value, low4bytes, 0x4e]
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' }); // [..., bs_value, 0x4e, low4bytes]
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // [..., bs_value, 0x4e || len_4LE]
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' }); // [..., 0x4e || len_4LE, bs_value]
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // [..., prefix || bs_value]
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    // Restore to the target end state (same for all branches)
    this.stackMap = smEndTarget;
    // --- Stack: [..., pushdata_encoded_value] ---
  }

  /**
   * Emit push-data decoding for a ByteString state field.
   *
   * Expects stack: [..., state_bytes]
   * Leaves stack:  [..., data, remaining_state]
   *
   * Push-data format (the exact set `emitPushDataEncode` writes):
   *   - header < 76 (0x4c): the header IS the length
   *   - header == 0x4c:     1 more byte of length
   *   - header == 0x4d:     2 more bytes of LE length
   *   - header == 0x4e:     4 more bytes of LE length
   *   - any other header:   the script fails (OP_NUMEQUALVERIFY)
   * The header and every length are read UNSIGNED (`emitUnsignedBin2Num`):
   * bare OP_BIN2NUM treats the top bit as a sign bit, so a length framed as
   * `80` (128) or `00 80` (32768) read back as 0, and `81`..`ff` negative
   * (N-044).
   *
   * Uses save/restore of the stack map at each OP_ELSE to correctly
   * track all branches.
   */
  private emitPushDataDecode(): void {
    // Stack: [..., state_bytes]
    this.emitOp({ op: 'push', value: 1n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., header, rest]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null); // header
    this.stackMap.push(null); // rest
    this.emitOp({ op: 'swap' }); // [..., rest, header]
    this.stackMap.swap();
    this.emitUnsignedBin2Num(); // [..., rest, hb]  (0..255)
    this.emitOp({ op: 'dup' }); // [..., rest, hb, hb]
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 76n }); // [..., rest, hb, hb, 76]
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' }); // [..., rest, hb, hb<76]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop(); // pop condition
    // Save stack map at branch point: [..., rest, hb]
    const smAfterOuterIf = this.stackMap.clone();

    // --- THEN: hb < 76 → hb IS the length ---
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., data, remaining]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null); // data
    this.stackMap.push(null); // remaining
    // Save THEN end state as target
    const smEndTarget = this.stackMap.clone();

    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAfterOuterIf.clone();
    // --- ELSE: hb >= 76 → map the header to its length width (1, 2 or 4) ---
    // Stack: [..., rest, hb]
    this.emitOp({ op: 'dup' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 76n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUMEQUAL' }); // [..., rest, hb, hb==0x4c]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop();
    const smAfterPd1If = this.stackMap.clone();
    // --- 0x4c → width 1 ---
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    this.emitOp({ op: 'push', value: 1n }); // [..., rest, 1]
    this.stackMap.push(null);
    const smWidth = this.stackMap.clone();

    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAfterPd1If.clone();
    this.emitOp({ op: 'dup' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 77n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUMEQUAL' }); // [..., rest, hb, hb==0x4d]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop();
    const smAfterPd2If = this.stackMap.clone();
    // --- 0x4d → width 2 ---
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    this.emitOp({ op: 'push', value: 2n }); // [..., rest, 2]
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAfterPd2If.clone();
    // --- 0x4e → width 4; any other header fails the script ---
    this.emitOp({ op: 'push', value: 78n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUMEQUALVERIFY' }); // [..., rest]
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'push', value: 4n }); // [..., rest, 4]
    this.stackMap.push(null);

    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    this.stackMap = smWidth;
    // Stack: [..., rest, width]
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., len_bytes, rest2]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' }); // [..., rest2, len_bytes]
    this.stackMap.swap();
    this.emitUnsignedBin2Num(); // [..., rest2, len]
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., data, remaining]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null); // data
    this.stackMap.push(null); // remaining

    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    // Restore to the target end state (same for all branches)
    this.stackMap = smEndTarget;
    // --- Stack: [..., data, remaining] ---
  }

  /**
   * `[..., rest]` → `[...]`, failing the script unless `rest` is empty: the
   * last state field must consume the state section exactly (N-044).
   */
  private emitAssertStateConsumed(): void {
    this.emitOp({ op: 'push', value: 0n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_EQUALVERIFY' });
    this.stackMap.pop();
    this.stackMap.pop();
  }

  /**
   * Assert that the value on top of the stack has exactly the declared width
   * of its fixed-width type (Sha256, PubKey, Addr, Ripemd160, Point,
   * P256Point, P384Point):
   *
   *   [..., value]  OP_SIZE <width> OP_NUMEQUALVERIFY  -> [..., value]
   *
   * No-op for every other type. Two callers:
   *
   * - N-045, state writes: before a fixed-width state value is committed to a
   *   continuation. The writer copies these values as they are, and the next
   *   spend's reader slices each one at its declared width, so a wrong-width
   *   value shifts every later field: a 66-byte Sha256 `R || pubkey || 0x22`
   *   is read as root = R and owner = pubkey.
   * - #180 / #213, public-method parameters: `emitFixedWidthParamGate`, at
   *   method entry (this includes the compiler-injected `_changePKH`).
   */
  private emitFixedWidthCheck(type: string): void {
    const width = fixedWidthStateBytes(type);
    if (width === undefined) return;
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: BigInt(width) });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUMEQUALVERIFY' });
    this.stackMap.pop();
    this.stackMap.pop();
  }

  /**
   * Bring a named value to the top of the stack.
   * If `consume` is true, use ROLL (removes from original position).
   * If `consume` is false, use PICK (copies, leaving original in place).
   */
  bringToTop(name: string, consume: boolean): void {
    const depth = this.stackMap.findDepth(name);

    if (depth === 0) {
      // Already on top.
      if (!consume) {
        this.emitOp({ op: 'dup' });
        this.stackMap.dup();
      }
      return;
    }

    if (depth === 1 && consume) {
      this.emitOp({ op: 'swap' });
      this.stackMap.swap();
      return;
    }

    if (consume) {
      if (depth === 2) {
        // ROT is ROLL 2
        this.emitOp({ op: 'rot' });
        const name2 = this.stackMap.removeAtDepth(2);
        this.stackMap.push(name2);
      } else {
        this.emitOp({ op: 'push', value: BigInt(depth) });
        this.stackMap.push(null); // temporary push count on stack map
        this.emitOp({ op: 'roll', depth });
        // ROLL removes the depth-number from stack and brings the value up
        this.stackMap.pop(); // remove the depth literal
        const rolled = this.stackMap.removeAtDepth(depth);
        this.stackMap.push(rolled);
      }
    } else {
      if (depth === 1) {
        this.emitOp({ op: 'over' });
        const name2 = this.stackMap.peekAtDepth(1);
        this.stackMap.push(name2);
      } else {
        this.emitOp({ op: 'push', value: BigInt(depth) });
        this.stackMap.push(null);
        this.emitOp({ op: 'pick', depth });
        // PICK copies the value; remove the depth literal and push the copy
        this.stackMap.pop(); // remove depth literal
        const picked = this.stackMap.peekAtDepth(depth);
        this.stackMap.push(picked);
      }
    }

    this.trackDepth();
  }

  /**
   * Drain branch-private residue from below TOS at the end of a branch body,
   * so that both branches converge to a layout the parent stack model can
   * faithfully describe before OP_ENDIF (issue #36).
   *
   * A slot is residue when its name is NOT in `preIfNames` (the snapshot of
   * the parent's named slots taken before the branch ran). This catches both:
   *   1. Anonymous slots (`null`-named) — pushed by intrinsics like `substr`,
   *      which use OP_SPLIT and leave a residue half on the stack.
   *   2. Named branch-local slots — bindings introduced inside the branch
   *      that lingered past their last-use (e.g. dead-code load_const
   *      intermediates the constant-folder didn't eliminate).
   *
   * Slots whose name was already in `preIfNames` are kept — including
   * duplicates created by reassigning an outer-scope local from inside the
   * branch (those stale duplicates are cleaned up by the post-ENDIF logic in
   * `lowerIf`, not here). The TOS slot is also kept regardless: it's the
   * branch's result value or the latest reassignment.
   *
   * Process deepest-first so removing a deeper slot doesn't shift a shallower
   * slot's depth-from-top.
   */
  drainBranchPrivateResidue(preIfNames: Set<string>): void {
    const drainDepths: number[] = [];
    for (let d = 1; d < this.stackMap.depth; d++) {
      const name = this.stackMap.peekAtDepth(d);
      if (name === null) {
        drainDepths.push(d);
      } else if (!preIfNames.has(name)) {
        drainDepths.push(d);
      }
    }
    if (drainDepths.length === 0) return;
    if (this.slotsReadByPosition && drainDepths.some((d) => this.isSpanOutput(this.stackMap.peekAtDepth(d)))) {
      throw new Error(ARM_OUTPUT_MESSAGE);
    }
    drainDepths.sort((a, b) => b - a);
    for (const depth of drainDepths) {
      if (depth === 1) {
        this.emitOp({ op: 'nip' });
        this.stackMap.removeAtDepth(1);
      } else {
        this.emitOp({ op: 'push', value: BigInt(depth) });
        this.stackMap.push(null);
        this.emitOp({ op: 'roll', depth });
        this.stackMap.pop();
        const rolled = this.stackMap.removeAtDepth(depth);
        this.stackMap.push(rolled);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
      }
    }
  }

  /**
   * F-0130: a loop body in the arm of an `if` that declares results has just
   * bound `name`. When `name` is an enclosing name that is not one of those
   * results, drop the slots it supersedes, so the arm goes on holding the name
   * exactly as often as the parent does, the new value on top.
   *
   * An arm rebinds such a name in place when the rebinding consumes the old
   * slot. A loop body often cannot: a local it rebinds and reads back
   * (`acc += 1n; b = acc;`) is loop-carried, so the old slot is COPIED, and a
   * plain assignment (`x = i;`) never reads the old slot at all. The arm then
   * held the name once more than the parent, the live value on top of the
   * stale one. `inheritedSlots` matches a name's DEEPEST occurrences to the
   * parent, so the trim to the declared results kept the stale slot and
   * dropped the live one, and everything after the `if` read the pre-`if`
   * value: a script that accepts what the source rejects, byte-identical in
   * all seven tiers.
   *
   * Done here, at the rebinding, because this is the one place the new slot is
   * known to BE that name's new value: a block-scoped shadow has its own ANF
   * name (`x@1`), and an inlined helper's parameters and locals, which can
   * share a caller's name, are lowered with `declaredArm` cleared (and an `if`
   * inside the helper never sets it, see `inInlinedHelper`). Dropping
   * the extra same-named slots at the end of the arm instead cannot tell a
   * rebinding from such a helper leftover.
   *
   * Emits nothing outside such an arm, for a result, or for a name the arm
   * still holds no more often than the parent.
   */
  private dropRebindPredecessors(name: string): void {
    const arm = this.declaredArm;
    if (arm === null || arm.results.includes(name)) return;
    const held = arm.parentCounts.get(name) ?? 0;
    if (held === 0) return;
    this.dropSupersededSlots(name, held);
  }

  /**
   * `name` has just been bound, on top of the stack: drop the slots under it
   * that carry the same name, shallowest first, until `held` are left. Emits
   * nothing when `held` is undefined or `name` is not on top.
   */
  private dropSupersededSlots(name: string, held: number | undefined): void {
    if (held === undefined) return;
    if (this.stackMap.depth === 0 || this.stackMap.peekAtDepth(0) !== name) return;
    for (;;) {
      let count = 0;
      let predecessor = -1;
      for (let d = 0; d < this.stackMap.depth; d++) {
        if (this.stackMap.peekAtDepth(d) !== name) continue;
        count++;
        if (count === 2) predecessor = d;
      }
      if (count <= held) return;
      this.dropSlotAtDepth(predecessor);
    }
  }

  /**
   * The slots this arm inherited from the parent, as arm stack indices (bottom
   * = 0) in the arm's current order. A slot is matched to the parent by name
   * and multiplicity: for each name, the deepest `min(parent count, arm count)`
   * occurrences. Everything else the arm holds (its results, a rebound
   * local's new value) is not inherited.
   */
  private inheritedSlots(parent: StackMap): number[] {
    const parentCounts = new Map<string, number>();
    for (let d = 0; d < parent.depth; d++) {
      const n = parent.peekAtDepth(d);
      if (n !== null) parentCounts.set(n, (parentCounts.get(n) ?? 0) + 1);
    }
    const seen = new Map<string, number>();
    const inherited: number[] = [];
    for (let i = 0; i < this.stackMap.depth; i++) {
      const n = this.stackMap.peekAtDepth(this.stackMap.depth - 1 - i);
      if (n === null) continue;
      const k = seen.get(n) ?? 0;
      seen.set(n, k + 1);
      if (k < (parentCounts.get(n) ?? 0)) inherited.push(i);
    }
    return inherited;
  }

  /**
   * The parent's order for the slots this arm inherited: the parent's named
   * slots, bottom first, keeping for each name only its deepest occurrences,
   * as many as the arm inherited. Phase 2 drops the SHALLOWEST occurrence of a
   * name a sibling consumed, and the post-ENDIF reconcile removes the parent's
   * shallowest occurrence, so this is exactly the order the parent goes on
   * modelling after OP_ENDIF.
   */
  parentOrder(parent: StackMap): string[] {
    const want = new Map<string, number>();
    for (const i of this.inheritedSlots(parent)) {
      const n = this.stackMap.peekAtDepth(this.stackMap.depth - 1 - i)!;
      want.set(n, (want.get(n) ?? 0) + 1);
    }
    const order: string[] = [];
    for (let d = parent.depth - 1; d >= 0; d--) {
      const n = parent.peekAtDepth(d);
      if (n === null) continue;
      const left = want.get(n) ?? 0;
      if (left > 0) {
        order.push(n);
        want.set(n, left - 1);
      }
    }
    return order;
  }

  /**
   * The arm slots to roll to the top, in turn, so that the inherited slots
   * stand in `order` (names, bottom first) with everything else above them in
   * its current order. The longest run at the bottom already in place stays.
   * Same-named slots keep their relative order, so a name held twice keeps
   * its dead-below-live layout.
   */
  private alignmentRolls(parent: StackMap, order: string[]): number[] {
    const inherited = this.inheritedSlots(parent);
    const byName = new Map<string, number[]>();
    for (const i of inherited) {
      const n = this.stackMap.peekAtDepth(this.stackMap.depth - 1 - i)!;
      byName.set(n, [...(byName.get(n) ?? []), i]);
    }
    const target: number[] = [];
    const taken = new Map<string, number>();
    for (const n of order) {
      const k = taken.get(n) ?? 0;
      taken.set(n, k + 1);
      target.push(byName.get(n)![k]!);
    }
    const inSet = new Set(inherited);
    for (let i = 0; i < this.stackMap.depth; i++) if (!inSet.has(i)) target.push(i);
    // Slots never rolled keep their relative order and sink to the bottom, so
    // the longest increasing prefix of `target` stays and the rest is rolled.
    let keep = 0;
    while (keep < target.length && (keep === 0 || target[keep]! > target[keep - 1]!)) keep++;
    return target.slice(keep);
  }

  /**
   * Put this arm's inherited slots in `order` (issue #178): see
   * `alignmentRolls`. Emits nothing when they already are.
   */
  alignInheritedLayout(parent: StackMap, order: string[]): void {
    const rolls = this.alignmentRolls(parent, order);
    const current = Array.from({ length: this.stackMap.depth }, (_u, i) => i);
    for (const index of rolls) {
      const pos = current.indexOf(index);
      const depth = current.length - 1 - pos;
      current.splice(pos, 1);
      current.push(index);
      if (depth === 0) continue;
      if (depth === 1) {
        this.emitOp({ op: 'swap' });
        this.stackMap.swap();
      } else if (depth === 2) {
        this.emitOp({ op: 'rot' });
        this.stackMap.push(this.stackMap.removeAtDepth(2));
      } else {
        this.emitOp({ op: 'push', value: BigInt(depth) });
        this.stackMap.push(null);
        this.emitOp({ op: 'roll', depth });
        this.stackMap.pop();
        this.stackMap.push(this.stackMap.removeAtDepth(depth));
      }
    }
  }

  /**
   * Lower a sequence of ANF bindings.
   *
   * When `terminalAssert` is true, the final assert in the sequence omits
   * OP_VERIFY so its result stays on the stack — required by Bitcoin Script
   * which checks the top-of-stack for truthiness after execution.
   */
  lowerBindings(
    bindings: ANFBinding[],
    terminalAssert = false,
    inheritedArrays?: ReadonlyMap<string, string[]>,
  ): void {
    runLowerTasks(this.lowerBindingsTask(bindings, terminalAssert, inheritedArrays));
  }

  private *lowerBindingsTask(
    bindings: ANFBinding[],
    terminalAssert = false,
    inheritedArrays?: ReadonlyMap<string, string[]>,
  ): LowerTask {
    this.localBindings = new Set(bindings.map(b => b.name));
    const lastUses = computeLastUses(bindings, inheritedArrays);
    this.extendLastUsesForHelpers(bindings, lastUses);

    // Protect parent-scope refs that are still needed after this scope
    // (e.g., txPreimage used both inside an if-branch and after the if).
    if (this.outerProtectedRefs) {
      for (const ref of this.outerProtectedRefs) {
        lastUses.set(ref, bindings.length);
      }
    }

    // Find the terminal binding index (if terminalAssert is set).
    // If the last binding is an 'if' whose branches end in asserts,
    // that 'if' is the terminal point (not an earlier standalone assert).
    // Only an assert that IS the last binding may leave its value as the
    // result (N-005): any later binding (e.g. a terminal asm() raw_script with
    // out_arity 1) pushes its own result, the cleanup NIPs the assert's value
    // away, and the check is never enforced. Such an assert gets OP_VERIFY.
    let lastAssertIdx = -1;
    let terminalIfIdx = -1;
    if (terminalAssert) {
      const lastBinding = bindings[bindings.length - 1];
      if (lastBinding && lastBinding.value.kind === 'if') {
        terminalIfIdx = bindings.length - 1;
      } else if (lastBinding && lastBinding.value.kind === 'assert') {
        lastAssertIdx = bindings.length - 1;
      }
    }

    for (let i = 0; i < bindings.length; i++) {
      const binding = bindings[i]!;
      // Propagate source location from ANF binding to StackOps
      this.currentSourceLoc = binding.sourceLoc;
      if (binding.value.kind === 'assert' && i === lastAssertIdx) {
        // Terminal assert: leave value on stack instead of OP_VERIFY
        this.lowerAssert(binding.value.value, i, lastUses, true);
      } else if (binding.value.kind === 'if' && i === terminalIfIdx) {
        // Terminal if: propagate terminalAssert into both branches
        yield this.lowerIfTask(binding.name, binding.value.cond, binding.value.then, binding.value.else, binding.value.results ?? [], i, lastUses, true);
      } else {
        this.currentBody = bindings;
        yield this.lowerBindingTask(binding, i, lastUses);
        if (i < bindings.length - 1) this.refuseUnreadResult(binding, lastUses);
      }
      this.currentSourceLoc = undefined;
    }

  }

  private *lowerBindingTask(
    binding: ANFBinding,
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): LowerTask {
    const { name, value } = binding;
    const bindsArray = value.kind === 'array_literal' || (value.kind === 'load_const'
      && typeof value.value === 'string' && value.value.startsWith('@ref:')
      && this.arrayElements.has(value.value.slice(5)));
    this.forgetArrays(name, bindsArray);

    switch (value.kind) {
      case 'load_param':
        this.lowerLoadParam(name, value.name, bindingIndex, lastUses);
        break;
      case 'load_prop':
        this.lowerLoadProp(name, value.name);
        break;
      case 'load_const':
        this.lowerLoadConst(name, value.value, bindingIndex, lastUses);
        break;
      case 'bin_op':
        this.lowerBinOp(name, value.op, value.left, value.right, bindingIndex, lastUses, value.result_type);
        break;
      case 'unary_op':
        this.lowerUnaryOp(name, value.op, value.operand, bindingIndex, lastUses);
        break;
      case 'call':
        this.lowerCall(name, value.func, value.args, bindingIndex, lastUses);
        break;
      case 'method_call':
        yield this.lowerMethodCallTask(name, value.object, value.method, value.args, bindingIndex, lastUses, value);
        break;
      case 'if':
        yield this.lowerIfTask(name, value.cond, value.then, value.else, value.results ?? [], bindingIndex, lastUses);
        for (const n of collectDeepBindingNames([...value.then, ...value.else])) this.forgetArrays(n, false);
        break;
      case 'loop':
        yield this.lowerLoopTask(name, value.count, value.body, value.iterVar, value.start, value.step, bindingIndex, lastUses);
        break;
      case 'assert':
        this.lowerAssert(value.value, bindingIndex, lastUses);
        break;
      case 'update_prop':
        this.lowerUpdateProp(value.name, value.value, bindingIndex, lastUses);
        break;
      case 'get_state_script':
        this.lowerGetStateScript(name, value);
        break;
      case 'check_preimage':
        this.lowerCheckPreimage(name, value.preimage, value.sighashFlag, value.bindingVariant, bindingIndex, lastUses);
        break;
      case 'deserialize_state':
        this.lowerDeserializeState(value.preimage, bindingIndex, lastUses);
        break;
      case 'add_output':
        this.lowerAddOutput(name, value.satoshis, value.stateValues, value.preimage, bindingIndex, lastUses);
        break;
      case 'add_raw_output':
        this.lowerAddRawOutput(name, value.satoshis, value.scriptBytes, bindingIndex, lastUses);
        break;
      case 'add_data_output':
        // Wire shape matches add_raw_output: amount(8LE) + varint(scriptLen) + scriptBytes.
        // The distinction lives in the continuation-hash composition (ANF lowering).
        this.lowerAddRawOutput(name, value.satoshis, value.scriptBytes, bindingIndex, lastUses);
        break;
      case 'array_literal':
        this.lowerArrayLiteral(name, value.elements);
        break;
      case 'raw_script':
        this.lowerRawScript(name, value.bytes, value.in_arity, value.out_arity);
        break;
      default: {
        const unknown = value as { kind: string };
        throw new UnknownANFKindError(unknown.kind, 'stack-lower.lowerBinding');
      }
    }
  }

  /**
   * Lower a raw_script ANF node to a single opaque raw_bytes StackOp.
   *
   * The bytes pass through verbatim — the emit pass writes them as-is,
   * and the peephole optimizer must not bridge across them. Stack-tracker
   * bookkeeping consumes `in_arity` items and pushes `out_arity` items
   * named after the binding so downstream PICK/ROLL/DROP refer to the
   * correct logical slot.
   */
  private lowerRawScript(
    bindingName: string,
    bytesHex: string,
    inArity: number,
    outArity: number,
  ): void {
    if (this.stackMap.depth < inArity) {
      throw new Error(
        `raw_script binding '${bindingName}' requires ${inArity} stack items but only ${this.stackMap.depth} are present`,
      );
    }
    const bytes = decodeHexBytes(bytesHex);
    this.emitOp({ op: 'raw_bytes', bytes, in_arity: inArity, out_arity: outArity });
    for (let i = 0; i < inArity; i++) {
      this.noteSpanPop(this.stackMap.pop());
    }
    for (let i = 0; i < outArity; i++) {
      const slotName = outArity === 1 ? bindingName : `${bindingName}#${i}`;
      this.stackMap.push(slotName);
      this.spanOutputs.add(slotName);
    }
    this.trackDepth();
  }

  /** An `asm()` span popped the slot `name`. */
  private noteSpanPop(name: string | null): void {
    const origin = name === null ? null : this.slotOrigins.get(name);
    if (name === null || origin !== null) this.spanPops.push(origin ?? name);
  }

  /**
   * An arm of an `if` in a method whose slots are read by position: the slots of
   * the enclosing scope (`parent`) that its `asm()` spans popped, sorted, and how
   * many span outputs it leaves.
   */
  private armSpanEffect(parent: StackMap): { pops: string[]; outputs: number } {
    const pops = this.spanPops
      .filter((n) => (n === null ? parent.hasUnnamed() : parent.has(n)))
      .map((n) => n ?? '');
    let outputs = 0;
    for (const n of new Set(this.slotNames())) {
      if (this.isSpanOutput(n)) outputs += Math.max(0, this.stackMap.count(n!) - parent.count(n!));
    }
    return { pops: pops.sort(), outputs };
  }

  /**
   * OP_ENDIF needs the same slots from both arms. Where only one arm has an
   * `asm()` span that pops a slot of the enclosing scope or leaves an output, the
   * other would have to drop that slot or push a made-up output, and the next
   * span would pop a value the source never put there. Refuse instead.
   */
  private refuseUnequalSpanEffects(thenCtx: LoweringContext, elseCtx: LoweringContext): void {
    const a = thenCtx.armSpanEffect(this.stackMap);
    const b = elseCtx.armSpanEffect(this.stackMap);
    if (a.outputs > 1 || b.outputs > 1) throw new Error(ARM_OUTPUT_MESSAGE);
    if (a.outputs !== b.outputs || a.pops.join('\u0000') !== b.pops.join('\u0000')) {
      throw new Error(
        'the arms of an `if` have asm() spans with different effects on the stack: only one arm ' +
        'leaves an output, or the arms pop different slots of the enclosing scope (a missing `else` ' +
        'counts as an arm that does neither). The other path would get an operand the source does ' +
        'not have. Give both arms spans with the same effect, or move the span out of the `if`.',
      );
    }
    for (const n of thenCtx.spanPops) this.noteSpanPop(n);
    this.helperOutputs = Math.max(thenCtx.helperOutputs, elseCtx.helperOutputs);
  }

  /** Whether `ref` is used after `currentIndex`. */
  private isLastUse(ref: string, currentIndex: number, lastUses: Map<string, number>): boolean {
    const last = lastUses.get(ref);
    return last === undefined || last <= currentIndex;
  }

  /** The caller-scope slots `method` reads (see {@link helperOuterReads}). */
  private helperReads(method: ANFMethod): ReadonlySet<string> {
    let memo = helperReadsMemos.get(this.privateMethods);
    if (!memo) {
      memo = new Map();
      helperReadsMemos.set(this.privateMethods, memo);
    }
    return helperOuterReads(method, this.privateMethods, new Set(this._properties.map((p) => p.name)), memo);
  }

  /**
   * A `method_call` to a private method at binding `i` (anywhere inside it,
   * if arms and loop bodies included) is a use, at `i`, of every caller-scope
   * slot the helper reads, so the caller keeps that slot on the stack through
   * the call. Only ever moves a last use LATER, and only for a slot a helper
   * reads, which used to fail to compile when it was consumed first.
   */
  private extendLastUsesForHelpers(bindings: ANFBinding[], lastUses: Map<string, number>): void {
    // N-264: an explicit work list over the nesting, not recursion.
    for (let i = 0; i < bindings.length; i++) {
      const work: ANFValue[] = [bindings[i]!.value];
      while (work.length > 0) {
        const v = work.pop()!;
        if (v.kind === 'method_call') {
          const callee = this.privateMethods.get(v.method);
          if (!callee) continue;
          for (const n of this.helperReads(callee)) {
            if ((lastUses.get(n) ?? -1) < i) lastUses.set(n, i);
          }
        } else if (v.kind === 'if') {
          for (const b of v.then) work.push(b.value);
          for (const b of v.else) work.push(b.value);
        } else if (v.kind === 'loop') {
          for (const b of v.body) work.push(b.value);
        }
      }
    }
  }

  /**
   * Consume-vs-copy decision for one operand of a multi-operand ANF value.
   *
   * `operands` is the FULL operand-ref list of the value (including `ref`
   * itself). The load may consume (ROLL / move) the ref only when this
   * binding is the ref's last use AND the ref occurs exactly once in the
   * operand list. A ref that is read at more than one operand position of
   * the same value must be copied (PICK / DUP) at EVERY position: each
   * operand position needs its own stack slot, and a consume-mode load of a
   * ref that is already on top of the stack is a no-op (see `bringToTop`),
   * so two consume-mode loads of the same ref would leave a single slot for
   * an opcode that pops one item per operand (e.g. `t := x + x` underflowing
   * OP_ADD), or — when the ref sits below other live slots — silently pair
   * the opcode with the wrong slot. The original value then simply stays on
   * the stack, exactly like any ref whose last use is a later binding.
   *
   * Unreachable from the frontend (pass 04 gives every operand a fresh
   * temp); reachable via `compileFromANF` / CLI `--ir` hand-written ANF.
   */
  private operandConsume(
    ref: string,
    operands: readonly string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): boolean {
    if (!this.isLastUse(ref, bindingIndex, lastUses)) return false;
    let occurrences = 0;
    for (const o of operands) {
      if (o === ref) occurrences++;
    }
    return occurrences <= 1;
  }

  // -----------------------------------------------------------------------
  // Individual lowering methods
  // -----------------------------------------------------------------------

  private lowerLoadParam(
    bindingName: string,
    paramName: string,
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    // The parameter is already on the stack under its original name — or, for
    // a param that shadows a mutable property, under a reserved renamed slot
    // (issue #130) so it is not confused with the deserialized property slot.
    const slotName = this.renamedParams.get(paramName) ?? paramName;
    if (this.stackMap.has(slotName)) {
      const isLast = this.isLastUse(paramName, bindingIndex, lastUses);
      this.bringToTop(slotName, isLast);
      // Rename the top-of-stack entry to the binding name
      this.stackMap.pop();
      this.stackMap.push(bindingName);
    } else {
      // Parameter no longer on the stack — a compiler invariant violation
      // (historically caused by unrolled loops consuming outer refs; see
      // lowerLoop). Silently emitting OP_0 here produced scripts that
      // compiled, passed the env-based interpreter, and then failed on
      // chain — fail loudly instead.
      throw new Error(
        `Stack lowering: method parameter '${paramName}' is not on the stack ` +
          `at a post-consumption reference (stack: [${this.stackMap.debugSlots()}]). ` +
          `Refusing to emit a silent OP_0 placeholder.`,
      );
    }
  }

  private lowerLoadProp(bindingName: string, propName: string): void {
    // Properties are embedded as constants in the script.
    // Look up the property value from the contract properties.
    const prop = this._properties.find(p => p.name === propName);
    // N-016: only a MUTABLE property ever lives on the stack (deserialize_state
    // / update_prop). A readonly property is a deploy-time constant, so a slot
    // that merely shares its name is a param, local or temp — reading it made
    // `this.target` return whatever that slot held.
    if (prop?.readonly !== true && this.stackMap.has(propName)) {
      // If the property has been updated (via update_prop), it lives on the stack.
      // Must check this BEFORE initialValue — after update_prop, we need the
      // updated value, not the original constant.
      this.bringToTop(propName, false);
      this.stackMap.pop();
    } else if (prop && prop.initialValue !== undefined) {
      this.pushValue(prop.initialValue);
      // F-111: remember which push carries a baked property value so the
      // requireBaked check can confirm it survived peephole optimization.
      bakedPropPushOrigin.set(this.ops[this.ops.length - 1]!, propName);
    } else {
      // Property value will be provided at deployment time; emit a placeholder.
      // The emitter records byte offsets so the SDK can splice in real values.
      // Find the constructor param index: count only properties without initializers,
      // since initialized properties are excluded from the constructor.
      const ctorProps = this._properties.filter(p => p.initialValue === undefined);
      const paramIndex = ctorProps.findIndex(p => p.name === propName);
      // #119 tail (H1): a property that reaches the placeholder fallback with
      // no matching constructor slot (paramIndex === -1) has no deploy-time
      // bytes of its own. The previous behaviour coerced it onto slot 0,
      // silently splicing an UNRELATED constructor argument's placeholder into
      // the locking script — a silent-wrong-code path. Fail loudly instead.
      // (A real constructor-param property — readonly or a mutable state field
      // whose initial value is spliced at deploy — has paramIndex >= 0 and is
      // unaffected.)
      if (paramIndex < 0) {
        const loc = this.currentSourceLoc
          ? ` at ${this.currentSourceLoc.file}:${this.currentSourceLoc.line}:${this.currentSourceLoc.column}`
          : '';
        throw new Error(
          `Stack lowering: property '${propName}'${loc} is neither on the stack, ` +
            `initialized, nor a constructor parameter, so it has no deploy-time ` +
            `slot. Refusing to emit a placeholder for an unrelated constructor ` +
            `argument (slot 0). Known constructor-param properties: ` +
            `[${ctorProps.map(p => p.name).join(', ')}].`,
        );
      }
      this.emitOp({
        op: 'placeholder',
        paramIndex,
        paramName: propName,
      });
    }
    this.stackMap.push(bindingName);
  }

  private lowerLoadConst(
    bindingName: string,
    value: string | bigint | boolean,
    bindingIndex: number = 0,
    lastUses: Map<string, number> = new Map(),
  ): void {
    // Handle @ref: aliases (ANF variable aliasing)
    if (typeof value === 'string' && value.startsWith('@ref:')) {
      const refName = value.slice(5);
      // Special case: aliasing an array_literal (metadata-only binding,
      // not present in the stack-map). Copy the array metadata under the
      // new binding name and emit no stack moves.
      const refElems = this.arrayElements.get(refName);
      if (refElems !== undefined) {
        this.arrayElements.set(bindingName, [...refElems]);
        const refLen = this.arrayLengths.get(refName);
        if (refLen !== undefined) {
          this.arrayLengths.set(bindingName, refLen);
        }
        return;
      }
      if (this.stackMap.has(refName)) {
        // Only consume (ROLL) if the ref target is a local binding in the
        // current scope. Outer-scope refs must be copied (PICK) so that the
        // parent stackMap stays in sync (critical for IfElse branches and
        // BoundedLoop iterations).
        const consume = this.localBindings.has(refName)
          && this.isLastUse(refName, bindingIndex, lastUses);
        this.bringToTop(refName, consume);
        this.stackMap.pop();
        this.stackMap.push(bindingName);
      } else {
        // Referenced value no longer on the stack — a compiler invariant
        // violation (see lowerLoadParam for the loop-consumption history).
        // Fail loudly instead of silently emitting OP_0.
        throw new Error(
          `Stack lowering: value '${refName}' referenced by '${bindingName}' is not ` +
            `on the stack (stack: [${this.stackMap.debugSlots()}]). ` +
            `Refusing to emit a silent OP_0 placeholder.`,
        );
      }
      return;
    }
    // Handle @this marker
    if (typeof value === 'string' && value === '@this') {
      // 'this' is a compile-time concept, not a runtime value.
      // Push a placeholder that can be consumed.
      this.emitOp({ op: 'push', value: 0n });
      this.stackMap.push(bindingName);
      return;
    }
    this.pushValue(value);
    this.stackMap.push(bindingName);
  }

  /**
   * F-0404: the integer literal `ref` holds at `bindingIndex` of the body being
   * lowered, or null. The last binding of the name before that index must be
   * that literal, and nothing nested in between may bind the name. A name bound
   * only outside the body (a parameter, an enclosing scope, the caller of an
   * inlined helper) has no literal here.
   */
  private literalIntAt(ref: string, bindingIndex: number): bigint | null {
    for (let i = bindingIndex - 1; i >= 0; i--) {
      const { name, value } = this.currentBody[i]!;
      if (name === ref) return value.kind === 'load_const' && typeof value.value === 'bigint' ? value.value : null;
      if (bindsNested(value, ref)) return null;
    }
    return null;
  }

  private pushValue(value: string | bigint | boolean): void {
    if (typeof value === 'boolean') {
      this.emitOp({ op: 'push', value });
    } else if (typeof value === 'bigint') {
      this.emitOp({ op: 'push', value });
    } else {
      // String value - hex-encoded byte string
      this.emitOp({ op: 'push', value: hexToBytes(value) });
    }
  }

  private lowerBinOp(
    bindingName: string,
    op: string,
    left: string,
    right: string,
    bindingIndex: number,
    lastUses: Map<string, number>,
    resultType?: string,
  ): void {
    // Get left operand to stack first
    const leftConsume = this.operandConsume(left, [left, right], bindingIndex, lastUses);
    this.bringToTop(left, leftConsume);

    // Get right operand to stack
    const rightConsume = this.operandConsume(right, [left, right], bindingIndex, lastUses);
    this.bringToTop(right, rightConsume);

    // Pop both operands (the opcode consumes them)
    this.stackMap.pop();
    this.stackMap.pop();

    // For byte-typed operands, override certain operators.
    if (resultType === 'bytes' && (op === '===' || op === '!==')) {
      this.emitOp({ op: 'opcode', code: 'OP_EQUAL' });
      if (op === '!==') {
        this.emitOp({ op: 'opcode', code: 'OP_NOT' });
      }
    } else if (resultType === 'bytes' && op === '+') {
      // ByteString concatenation: + on byte types emits OP_CAT, not OP_ADD.
      this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    } else {
      // Emit the opcode(s) from the standard table
      const opcodes = BINOP_OPCODES[op];
      if (!opcodes) {
        throw new Error(`Unknown binary operator: ${op}`);
      }
      for (const code of opcodes) {
        this.emitOp({ op: 'opcode', code });
      }
    }

    // Push the result
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private lowerUnaryOp(
    bindingName: string,
    op: string,
    operand: string,
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    const isLast = this.isLastUse(operand, bindingIndex, lastUses);
    this.bringToTop(operand, isLast);

    this.stackMap.pop();

    const opcodes = UNARYOP_OPCODES[op];
    if (!opcodes) {
      throw new Error(`Unknown unary operator: ${op}`);
    }
    for (const code of opcodes) {
      this.emitOp({ op: 'opcode', code });
    }

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private lowerCall(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    // Special handling for certain builtins
    if (func === 'assert') {
      // assert(value) => value OP_VERIFY
      // A zero-argument call would emit no OP_VERIFY at all — silently deleting
      // the check the contract relies on. Rejected here rather than
      // defended against with extra opcodes (which would move bytes for every
      // valid contract). Checking in the lowerer as well as the typechecker
      // covers the `--ir` input path, which never runs a typecheck.
      if (args.length < 1) {
        throw new Error(`assert requires 1 argument, got ${args.length}`);
      }
      if (args.length >= 1) {
        const arg = args[0]!;
        const isLast = this.isLastUse(arg, bindingIndex, lastUses);
        this.bringToTop(arg, isLast);
        this.stackMap.pop();
        this.emitOp({ op: 'opcode', code: 'OP_VERIFY' });
        // OP_VERIFY leaves nothing behind, so no stack slot is recorded for
        // the (void) result — a model-only slot would put every later
        // PICK/ROLL one item too deep (F-072). Same model as lowerAssert.
      }
      return;
    }

    if (func === 'exit') {
      // exit(condition) => condition OP_VERIFY — same as assert, and the same
      // zero-argument hazard: no OP_VERIFY emitted.
      if (args.length < 1) {
        throw new Error(`exit requires 1 argument, got ${args.length}`);
      }
      if (args.length >= 1) {
        const arg = args[0]!;
        const isLast = this.isLastUse(arg, bindingIndex, lastUses);
        this.bringToTop(arg, isLast);
        this.stackMap.pop();
        this.emitOp({ op: 'opcode', code: 'OP_VERIFY' });
        // No result slot: OP_VERIFY produces nothing (F-072).
      }
      return;
    }

    // pack(n) is the MINIMAL script-number encoding of n (#320). It is not a
    // cast: an unlocking argument is spender-chosen and may be padded, so
    // OP_BIN2NUM normalises it first; OP_SIZE OP_NUM2BIN then yields those bytes.
    if (func === 'pack') {
      if (args.length < 1) {
        throw new Error(`${func} requires 1 argument, got ${args.length}`);
      }
      const arg = args[0]!;
      this.bringToTop(arg, this.isLastUse(arg, bindingIndex, lastUses));
      this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
      this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
      this.stackMap.push(null);
      this.trackDepth();
      this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
      this.stackMap.pop();
      this.stackMap.pop();
      this.stackMap.push(bindingName);
      return;
    }

    // toByteString() is a type-level cast — a no-op at the script level
    if (func === 'toByteString') {
      // With no argument there is nothing to rename: the binding never reaches
      // the stack map, so any later reference to it resolves against the wrong
      // slot. Reject instead of emitting a placeholder push.
      if (args.length < 1) {
        throw new Error(`${func} requires 1 argument, got ${args.length}`);
      }
      if (args.length >= 1) {
        const arg = args[0]!;
        const isLast = this.isLastUse(arg, bindingIndex, lastUses);
        this.bringToTop(arg, isLast);
        // Replace the arg's stack entry with the binding name
        this.stackMap.pop();
        this.stackMap.push(bindingName);
      }
      return;
    }

    if (func === 'super') {
      // super() in constructor — no opcode emission needed, it's a
      // no-op at the script level. Constructor args are already on the stack.
      // No opcode, so no stack slot either (F-072).
      return;
    }

    if (func === '__array_access') {
      this.lowerArrayAccess(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'verifyRabinSig') {
      this.lowerVerifyRabinSig(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'verifyWOTS') {
      this.lowerVerifyWOTS(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'verifyWOTSPlus') {
      this.lowerVerifyWOTSPlus(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func.startsWith('verifySLHDSA_SHA2_')) {
      const paramKey = func.replace('verifySLHDSA_', '');
      this.lowerVerifySLHDSA(bindingName, paramKey, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'sha256Compress') {
      this.lowerSha256Compress(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'sha256Finalize') {
      this.lowerSha256Finalize(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'blake3Compress') {
      this.lowerBlake3Compress(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'blake3Hash') {
      this.lowerBlake3Hash(bindingName, args, bindingIndex, lastUses);
      return;
    }

    // EC builtins
    if (func === 'ecAdd' || func === 'ecMul' || func === 'ecMulGen' ||
        func === 'ecNegate' || func === 'ecOnCurve' || func === 'ecModReduce' ||
        func === 'ecEncodeCompressed' || func === 'ecMakePoint' ||
        func === 'ecPointX' || func === 'ecPointY') {
      this.lowerEcBuiltin(bindingName, func, args, bindingIndex, lastUses);
      return;
    }

    // P-256 and P-384 EC builtins
    if (func === 'p256Add' || func === 'p256Mul' || func === 'p256MulGen' ||
        func === 'p256Negate' || func === 'p256OnCurve' || func === 'p256EncodeCompressed' ||
        func === 'p384Add' || func === 'p384Mul' || func === 'p384MulGen' ||
        func === 'p384Negate' || func === 'p384OnCurve' || func === 'p384EncodeCompressed') {
      this.lowerNistEcBuiltin(bindingName, func, args, bindingIndex, lastUses);
      return;
    }
    if (func === 'verifyECDSA_P256' || func === 'verifyECDSA_P384') {
      this.lowerVerifyECDSA(bindingName, func, args, bindingIndex, lastUses);
      return;
    }

    // BN254 builtins
    if (func === 'bn254FieldAdd' || func === 'bn254FieldSub' ||
        func === 'bn254FieldMul' || func === 'bn254FieldInv' ||
        func === 'bn254FieldNeg' || func === 'bn254G1Add' ||
        func === 'bn254G1ScalarMul' || func === 'bn254G1Negate' ||
        func === 'bn254G1OnCurve') {
      this.lowerBN254Builtin(bindingName, func, args, bindingIndex, lastUses);
      return;
    }

    // Baby Bear field arithmetic builtins
    if (func === 'bbFieldAdd' || func === 'bbFieldSub' ||
        func === 'bbFieldMul' || func === 'bbFieldInv' ||
        func === 'bbExt4Mul0' || func === 'bbExt4Mul1' ||
        func === 'bbExt4Mul2' || func === 'bbExt4Mul3' ||
        func === 'bbExt4Inv0' || func === 'bbExt4Inv1' ||
        func === 'bbExt4Inv2' || func === 'bbExt4Inv3') {
      this.lowerBBFieldBuiltin(bindingName, func, args, bindingIndex, lastUses);
      return;
    }

    // KoalaBear field arithmetic builtins
    if (func === 'kbFieldAdd' || func === 'kbFieldSub' ||
        func === 'kbFieldMul' || func === 'kbFieldInv' ||
        func === 'kbExt4Mul0' || func === 'kbExt4Mul1' ||
        func === 'kbExt4Mul2' || func === 'kbExt4Mul3' ||
        func === 'kbExt4Inv0' || func === 'kbExt4Inv1' ||
        func === 'kbExt4Inv2' || func === 'kbExt4Inv3') {
      this.lowerKBFieldBuiltin(bindingName, func, args, bindingIndex, lastUses);
      return;
    }

    // F-0054: Poseidon2 KoalaBear names no Rúnar surface spells and no other
    // tier accepts. Refused, never lowered (see refuseGoOnlyPoseidon2Call).
    if (func === 'poseidon2KBPermute' || func === 'poseidon2KBCompress' ||
        func === 'poseidon2MerkleRoot') {
      this.refuseGoOnlyPoseidon2Call(bindingName, func, args);
    }

    // Merkle proof verification builtins
    if (func === 'merkleRootSha256' || func === 'merkleRootHash256') {
      this.lowerMerkleRoot(bindingName, func, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'reverseBytes') {
      this.lowerReverseBytes(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'substr') {
      this.lowerSubstr(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'safediv' || func === 'safemod') {
      this.lowerSafeDivMod(bindingName, func, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'clamp') {
      this.lowerClamp(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'pow') {
      this.lowerPow(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'mulDiv') {
      this.lowerMulDiv(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'percentOf') {
      this.lowerPercentOf(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'sqrt') {
      this.lowerSqrt(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'gcd') {
      this.lowerGcd(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'divmod') {
      this.lowerDivmod(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'log2') {
      this.lowerLog2(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'sign') {
      this.lowerSign(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'right') {
      this.lowerRight(bindingName, args, bindingIndex, lastUses);
      return;
    }

    if (func === 'checkMultiSig') {
      this.lowerCheckMultiSig(bindingName, args, bindingIndex, lastUses);
      return;
    }

    // computeStateOutputHash(preimage, stateBytes) — builds the full BIP-143
    // output serialization for a single-output stateful continuation, then hashes it.
    // Extracts codePart and amount from the preimage's scriptCode field, builds:
    //   amount(8LE) + varint(scriptLen) + codePart + OP_RETURN + stateBytes
    // and returns hash256 of the result.
    if (func === 'computeStateOutputHash') {
      this.lowerComputeStateOutputHash(bindingName, args, bindingIndex, lastUses);
      return;
    }

    // computeStateOutput(preimage, stateBytes) — same as computeStateOutputHash
    // but returns raw output bytes WITHOUT hashing. Used when the output bytes
    // need to be concatenated with a change output before hashing.
    if (func === 'computeStateOutput') {
      this.lowerComputeStateOutput(bindingName, args, bindingIndex, lastUses);
      return;
    }

    // buildChangeOutput(pkh, amount) — builds a P2PKH output serialization:
    //   amount(8LE) + varint(25) + OP_DUP OP_HASH160 OP_PUSHBYTES_20 <pkh> OP_EQUALVERIFY OP_CHECKSIG
    //   = amount(8LE) + 0x19 + 76a914 <pkh:20> 88ac
    if (func === 'buildChangeOutput') {
      this.lowerBuildChangeOutput(bindingName, args, bindingIndex, lastUses);
      return;
    }

    // Preimage field extractors — each needs a custom OP_SPLIT sequence
    // because OP_SPLIT produces two stack values and the intermediate stack
    // management cannot be expressed in the simple BUILTIN_OPCODES table.
    if (func.startsWith('extract')) {
      this.lowerExtractor(bindingName, func, args, bindingIndex, lastUses);
      return;
    }

    // General builtin call: push args in order, then emit opcode(s)
    for (const arg of args) {
      const consume = this.operandConsume(arg, args, bindingIndex, lastUses);
      this.bringToTop(arg, consume);
    }

    // Pop all args
    for (let j = 0; j < args.length; j++) {
      this.stackMap.pop();
    }

    const opcodes = BUILTIN_OPCODES[func];
    if (!opcodes) {
      throw new Error(`Unknown builtin function: ${func}`);
    }
    for (const code of opcodes) {
      this.emitOp({ op: 'opcode', code });
    }

    // Some builtins leave more on the runtime stack than the binding names.
    if (func === 'split') {
      // OP_SPLIT leaves [left, right]. `split(data, index)` is single-valued —
      // it binds the RIGHT half (spec/grammar.md, spec/type-system.md, and all
      // seven typecheckers) — so the left half is dropped here, exactly as
      // `substr`, `right` and `__array_access` already drop the halves they do
      // not bind.
      //
      // It used to be recorded as an anonymous `push(null)` slot instead. The
      // model was faithful at that instant, but nothing ever consumed the slot:
      // it is unnameable, because no surface parser accepts array destructuring.
      // Every later `bringToTop` then had to step over it, and a branch's
      // residue drain could not tell it from its own residue, so any read after
      // a split resolved to the wrong slot or aborted the compile outright.
      // conformance/split_residue_execution_test.go spends the result.
      this.emitOp({ op: 'nip' });
      this.stackMap.push(bindingName);
    } else if (func === 'len') {
      // OP_SIZE leaves original on stack and pushes length on top.
      // Emit OP_NIP to remove the original value, keeping only the size.
      this.emitOp({ op: 'nip' });
      this.stackMap.push(bindingName);
    } else {
      this.stackMap.push(bindingName);
    }

    this.trackDepth();
  }

  /**
   * Lower an array literal — a metadata-only operation.
   *
   * Array literals in Rúnar today only feed into `checkMultiSig`. Pre-laying
   * the elements onto the runtime stack here would desync the stack-map from
   * the runtime stack (the map can only model one slot per binding, but an
   * array binding spans N runtime slots). Instead we record the element refs
   * and the length and emit nothing — `lowerCheckMultiSig` will pull each
   * element to the top at the use site, producing a layout the stack-map can
   * faithfully describe.
   *
   * NOTE: this means `bindingName` never appears in the stack-map. Last-use
   * analysis for the array's element refs is patched in `computeLastUses` so
   * the elements stay live past this binding through to `checkMultiSig`.
   */
  /** F-081: copy the enclosing context's array_literal metadata into this
   *  (branch) context. Copies, so an arm-local array does not leak out. */
  inheritArrays(parent: LoweringContext): void {
    for (const [name, elems] of parent.arrayElements) this.arrayElements.set(name, [...elems]);
    for (const [name, len] of parent.arrayLengths) this.arrayLengths.set(name, len);
  }

  /**
   * `name` is bound again, here or in an arm of a conditional that just ended:
   * an array holding it as an element now names the wrong value, and an array
   * called `name` is gone unless this binding replaces it (`bindsArray`). Pass 4
   * never leaves such an array to be read; if one is, the read is refused.
   */
  private forgetArrays(name: string, bindsArray: boolean): void {
    for (const [array, elems] of this.arrayElements) {
      if (elems.includes(name) || (array === name && !bindsArray)) {
        this.arrayElements.delete(array);
        this.arrayLengths.delete(array);
      }
    }
  }

  private lowerArrayLiteral(
    bindingName: string,
    elements: string[],
  ): void {
    this.arrayLengths.set(bindingName, elements.length);
    this.arrayElements.set(bindingName, [...elements]);
  }

  /**
   * Lower checkMultiSig([sig1, ..., sigN], [pk1, ..., pkM]) to Bitcoin Script.
   *
   * OP_CHECKMULTISIG expects the stack (bottom -> top):
   *   <dummy=OP_0> <sig1> <sig2> ... <sigN> <N> <pk1> <pk2> ... <pkM> <M>
   *
   * OP_CHECKMULTISIG then pops M, then M pubkeys (top first => pkM..pk1),
   * then N, then N sigs (top first => sigN..sig1), then the dummy, then
   * pushes the result.
   *
   * `args[0]` and `args[1]` are bindings produced by `array_literal`. Those
   * bindings are NOT physical stack slots (see `lowerArrayLiteral`); their
   * element refs live on the stack-map as individual named bindings. We pull
   * each element to TOS via `bringToTop` in the order required by the layout
   * above. Last-use for each element is determined relative to THIS binding
   * (the checkMultiSig site) — `computeLastUses` patches lastUses for array
   * elements so they survive past their owning `array_literal` binding.
   */
  private lowerCheckMultiSig(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length !== 2) {
      throw new Error(`checkMultiSig expects 2 arguments, got ${args.length}`);
    }

    const sigsRef = args[0]!;
    const pksRef = args[1]!;
    const sigElems = this.arrayElements.get(sigsRef);
    const pkElems = this.arrayElements.get(pksRef);
    if (!sigElems || !pkElems) {
      throw new Error(
        `checkMultiSig: array_literal metadata missing (sigs='${sigsRef}', pks='${pksRef}')`,
      );
    }

    // Degenerate thresholds are rejected here, not defended against with extra
    // opcodes — emitting a runtime guard would move bytes for every existing
    // valid contract. Checking in the lowerer (rather than the typechecker)
    // also covers the `--ir` input path, which never runs a typecheck.
    if (sigElems.length === 0) {
      throw new Error(
        'checkMultiSig requires at least one signature: the signature array is ' +
        'empty, which lowers to a 0-of-N check that OP_CHECKMULTISIG accepts ' +
        'unconditionally (anyone-can-spend)',
      );
    }
    if (pkElems.length === 0) {
      throw new Error(
        'checkMultiSig requires at least one public key: the public key array is empty',
      );
    }
    if (sigElems.length > pkElems.length) {
      throw new Error(
        `checkMultiSig signature count (${sigElems.length}) cannot exceed public ` +
        `key count (${pkElems.length}): the resulting script is unspendable`,
      );
    }

    // Dummy OP_0 — required by the historical OP_CHECKMULTISIG off-by-one
    // (consumed from below the sigs).
    this.emitOp({ op: 'push', value: 0n });
    this.stackMap.push(null);

    // A ref repeated across the combined element list (e.g. the same pubkey
    // twice) must be copied at every position — see operandConsume.
    const msigOperands = [...sigElems, ...pkElems];

    // Bring each sig element to TOS in declaration order (sig1, sig2, ...).
    for (const sig of sigElems) {
      const consume = this.operandConsume(sig, msigOperands, bindingIndex, lastUses);
      this.bringToTop(sig, consume);
    }

    // Push nSigs.
    this.emitOp({ op: 'push', value: BigInt(sigElems.length) });
    this.stackMap.push(null);

    // Bring each pubkey element to TOS in declaration order (pk1, pk2, ...).
    for (const pk of pkElems) {
      const consume = this.operandConsume(pk, msigOperands, bindingIndex, lastUses);
      this.bringToTop(pk, consume);
    }

    // Push nPKs.
    this.emitOp({ op: 'push', value: BigInt(pkElems.length) });
    this.stackMap.push(null);

    // OP_CHECKMULTISIG consumes: dummy + N sigs + nSigs + M pks + nPKs.
    const consumed = 1 + sigElems.length + 1 + pkElems.length + 1;
    for (let i = 0; i < consumed; i++) {
      this.stackMap.pop();
    }

    this.emitOp({ op: 'opcode', code: 'OP_CHECKMULTISIG' });
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private *lowerMethodCallTask(
    bindingName: string,
    object: string,
    method: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
    value?: ANFValue,
  ): LowerTask {
    const privateMethod = this.privateMethods.get(method);
    if (privateMethod) {
      // Consume the @this object reference — it's a compile-time concept,
      // not a runtime value. Without this, 0n stays on the stack.
      if (this.stackMap.has(object)) {
        this.bringToTop(object, true);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
      }
      yield this.inlineMethodCallTask(bindingName, privateMethod, args, bindingIndex, lastUses);
      return;
    }

    // F-0173: a method_call that names no private method used to fall
    // through to the builtin of that name, as if it were a `call`, skipping
    // every IR rule keyed on kind `call` (Rabin key provenance, D14, D26,
    // arity, super). The source path reaches it too (`this.<publicName>(..)`
    // lowers to a method_call), so it is an error here, not only in the IR
    // gates. `getStateScript` is not exempt: the frontend lowers
    // `this.getStateScript()` to the `get_state_script` kind.
    void value;
    throw new Error(methodCallTargetMessage(method));
  }

  private *inlineMethodCallTask(
    bindingName: string,
    method: ANFMethod,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): LowerTask {
    if (containsOutputIntrinsic(method.body)) throw new Error(IR_OUTPUT_DELEGATION_ERROR);

    // N-111: arity is checked HERE, for the same reason `lowerCheckMultiSig`
    // checks its own — "checking in the lowerer rather than the typechecker
    // also covers the `--ir` input path, which never runs a typecheck".
    //
    // The binding loop below is `if (i < method.params.length)` with no `else`,
    // so every argument past the last parameter was silently dropped. Dropped
    // is not the same as ignored: a surplus argument is never passed to
    // `operandConsume`/`bringToTop`, so a ref that would otherwise have been
    // CONSUMED at this call site stays live on the stack and every later depth
    // shifts under it. The emitted script changes, with no diagnostic.
    //
    // Measured on the checked-in `multi-method` golden, whose `computeThreshold`
    // takes two parameters. Appending one surplus copy of an existing ref:
    //
    //   args ["t0","t1"]        76009c637552958b5aa06900ac67519d00ac68
    //   args ["t0","t1","t0"]   76009c637552787c958b5aa0697c00ac7767519d00ac68
    //
    // All seven tiers agreed on BOTH of those, which is why no parity gate saw
    // it: the tiers were identical and identically wrong. A surplus ref naming
    // a binding that does not exist at all (`tZZZ`) was likewise accepted
    // without complaint.
    //
    // Only the surplus side is checked. Too FEW arguments already fails, with a
    // diagnostic that names the unbound parameter ("method parameter 'b' is not
    // on the stack at a post-consumption reference") — that path works and is
    // pinned by existing tests, so widening this to an equality check would
    // replace a more informative message with a less informative one.
    if (args.length > method.params.length) {
      throw new Error(
        `method_call to '${method.name}' passes ${args.length} arguments but ` +
        `'${method.name}' declares ${method.params.length} parameter` +
        `${method.params.length === 1 ? '' : 's'}: surplus arguments are not ` +
        `bound to any parameter, and leaving them unconsumed on the stack ` +
        `silently changes the emitted script`,
      );
    }

    // Bind call arguments to private method params. X-0004: each bound
    // argument waits under a placeholder until every argument is on top, so
    // a later argument that names a caller slot (`h(a, i)` with the caller's
    // `i`) can never resolve to an earlier parameter of the same name.
    for (let i = 0; i < args.length; i++) {
      if (i < method.params.length) {
        const arg = args[i]!;
        const consume = this.operandConsume(arg, args, bindingIndex, lastUses);
        this.bringToTop(arg, consume);
        this.stackMap.pop();
        this.stackMap.push(`${method.params[i]!.name}#@arg`);
      }
    }
    for (let i = 0; i < args.length; i++) {
      this.stackMap.renameAtDepth(args.length - 1 - i, method.params[i]!.name);
    }

    // X-0004 / X-0005: the caller's slots that carry one of the helper's own
    // names are out of the helper's sight while its body is lowered.
    const hidden = this.hideCallerSlots(method, args.length);

    // A caller-scope slot the helper reads and the caller reads again after
    // this call must survive the helper's body: protect it exactly as lowerIf
    // protects a parent-scope ref still needed after the `if`. One whose last
    // caller use IS this call may be consumed by the helper's own last read.
    const callerSlots = this.slotsReadByPosition ? this.slotNames().slice(0, this.stackMap.depth - args.length) : [];
    const prevProtected = this.outerProtectedRefs;
    const protectedRefs = new Set(prevProtected ?? []);
    for (const n of this.helperReads(method)) {
      if ((lastUses.get(n) ?? -1) > bindingIndex && this.stackMap.has(n)) protectedRefs.add(n);
    }
    // An enclosing `if` protects names of its own scope. A parameter or local of
    // the helper that shares one gives up its slot at its last read as always;
    // kept, it would be an operand of the next `asm()` span.
    if (this.slotsReadByPosition) for (const n of hidden.own) protectedRefs.delete(n);
    this.outerProtectedRefs = protectedRefs.size > 0 || this.slotsReadByPosition ? protectedRefs : prevProtected;
    // F-0130: the helper's own bindings are not rebindings of the caller's
    // names, even where they share one. See `dropRebindPredecessors`.
    const prevDeclaredArm = this.declaredArm;
    const prevInInlinedHelper = this.inInlinedHelper;
    this.declaredArm = null;
    this.inInlinedHelper = true;
    const prevLiveAtEnd = this.liveAtEnd;
    this.liveAtEnd = new Map(); // F-0032: caller names
    // The helper's arrays and the caller's share no names either way.
    const callerArrays = [this.arrayElements, this.arrayLengths] as const;
    this.arrayElements = new Map();
    this.arrayLengths = new Map();
    // The caller's own bindings, for its `@ref:` aliases after the call: with
    // the helper's names left here, each of them was copied and the original
    // stayed on the stack.
    const prevLocalBindings = this.localBindings;
    const prevSpanOutputs = this.spanOutputs;
    this.spanOutputs = new Set();
    const prevOrigins = this.slotOrigins;
    const origins = new Map(prevOrigins);
    for (const n of hidden.names) origins.set(n + hidden.suffix, prevOrigins.has(n) ? prevOrigins.get(n)! : n);
    for (const n of hidden.own) origins.set(n, null);
    this.slotOrigins = origins;
    yield this.lowerBindingsTask(method.body);
    this.localBindings = prevLocalBindings;
    const topIsSpanOutput = this.leavesSpanOutput();
    [this.arrayElements, this.arrayLengths] = callerArrays;
    this.liveAtEnd = prevLiveAtEnd;
    this.inInlinedHelper = prevInInlinedHelper;
    this.declaredArm = prevDeclaredArm;
    this.outerProtectedRefs = prevProtected;

    // Method return value is the last binding result, on top. It is
    // identified here, by position, before any renaming below.
    const resultOnTop = method.body.length > 0 && this.stackMap.depth > 0 &&
      this.stackMap.peekAtDepth(0) === method.body[method.body.length - 1]!.name;
    if (this.slotsReadByPosition) this.dropHelperLeftovers(callerSlots, resultOnTop);
    this.spanOutputs = prevSpanOutputs;
    this.slotOrigins = prevOrigins;
    if (resultOnTop && topIsSpanOutput) this.spanOutputs.add(bindingName);

    // X-0004 / X-0005: what the helper left below its result under a name it
    // hid from the caller (an unread parameter, an unread local) must not
    // answer the caller's later read of that name once the caller's slots
    // are back under their names. It is renamed to a name no source
    // identifier can spell; the epilogue still removes it as before.
    for (let d = resultOnTop ? 1 : 0; d < this.stackMap.depth; d++) {
      const n = this.stackMap.peekAtDepth(d);
      if (n !== null && hidden.names.has(n)) this.stackMap.renameAtDepth(d, `${n}#${method.name}`);
    }

    if (resultOnTop) {
      this.stackMap.pop();
      this.stackMap.push(bindingName);
    }

    // The caller's hidden slots get their names back.
    for (let d = 0; d < this.stackMap.depth; d++) {
      const n = this.stackMap.peekAtDepth(d);
      if (n !== null && n.endsWith(hidden.suffix)) {
        this.stackMap.renameAtDepth(d, n.slice(0, n.length - hidden.suffix.length));
      }
    }
  }

  /**
   * X-0004 / X-0005: rename, for the duration of an inlined helper's body,
   * every CALLER slot whose name is also one of the helper's own names (its
   * parameters, its bindings including temporaries and arm-local ones, its
   * loops' iteration variables; see {@link inlinedHelperNames}).
   *
   * Private helpers are inlined into the caller's stack, and slots are found
   * by name, shallowest first. While the two methods shared one namespace, a
   * name of the helper could resolve to, consume, or "rebind" a caller slot:
   * an arm-local `let i` of the helper was merged as a rebind of the caller's
   * `i` and consumed it (X-0005), and after the call a helper slot left under
   * its name (an unread parameter or local) answered the caller's later read
   * (X-0004). Hiding the caller's slot removes the collision before the body
   * is lowered instead of repairing it afterwards. This replaces the old
   * `__shadowed_` renaming, which only covered the topmost caller slot named
   * like a parameter.
   *
   * Exempt (still visible) unless the name is one of the helper's parameters:
   * a name the helper reads from its caller's scope (`helperReads`, e.g.
   * `txPreimage`) and a contract property name, both of which the body has
   * to find on the caller's side. The `argCount` parameter slots on top are
   * the helper's own and are never hidden.
   *
   * The hidden name is the original plus `#@<level>`, where level is one
   * more than the deepest level already on the stack, so a helper inlined
   * inside another helper (or inside one of its arms, whose stack is a copy)
   * can never confuse its hidden slots with the outer call's. Only names
   * change: no opcode is emitted. With no shared name nothing is renamed.
   */
  private hideCallerSlots(method: ANFMethod, argCount: number): { names: Set<string>; own: Set<string>; suffix: string } {
    const helperNames = new Set(inlinedHelperNames(method));
    const params = new Set(method.params.map((p) => p.name));
    const exempt = new Set([...this.helperReads(method), ...this._properties.map((p) => p.name)]);
    let level = 0;
    for (let d = 0; d < this.stackMap.depth; d++) {
      const m = /#@(\d+)$/.exec(this.stackMap.peekAtDepth(d) ?? '');
      if (m) level = Math.max(level, Number(m[1]));
    }
    const suffix = `#@${level + 1}`;
    const names = new Set<string>();
    for (let d = argCount; d < this.stackMap.depth; d++) {
      const n = this.stackMap.peekAtDepth(d);
      if (n === null || !helperNames.has(n)) continue;
      if (!params.has(n) && exempt.has(n)) continue;
      this.stackMap.renameAtDepth(d, n + suffix);
      names.add(n);
    }
    const own = new Set([...helperNames].filter((n) => params.has(n) || !exempt.has(n)));
    return { names, own, suffix };
  }

  /** Whether the slot `name` holds an output of an `asm()` span. */
  private isSpanOutput(name: string | null): boolean {
    return name !== null && (name.endsWith(SPAN_OUTPUT_SUFFIX) || this.spanOutputs.has(name));
  }

  /** Whether the top slot, the result an `if` arm or a helper leaves, is a span output. */
  private leavesSpanOutput(): boolean {
    return this.stackMap.depth > 0 && this.isSpanOutput(this.stackMap.peekAtDepth(0));
  }

  /** The slot names, bottom first. */
  private slotNames(): (string | null)[] {
    return Array.from({ length: this.stackMap.depth }, (_u, i) => this.stackMap.peekAtDepth(this.stackMap.depth - 1 - i));
  }

  /**
   * Drop what an inlined helper leaves on the stack besides its result: an
   * unread parameter or local. Everywhere else the method epilogue removes it,
   * but an `asm()` span in the caller would pop it as if it were a value the
   * caller computed. The outputs of a span in the helper stay: leaving them
   * there is what the span declares. Each gets a name no other slot has: the same
   * helper called again must not look like the output of the first call.
   *
   * `callerSlots` are the slots below the helper's arguments when its body
   * started. The body can consume some of them; what is left of them is still
   * at the bottom, in the same order.
   */
  private dropHelperLeftovers(callerSlots: (string | null)[], resultOnTop: boolean): void {
    const slots = this.slotNames();
    let own = 0;
    for (let c = 0; own < slots.length; own++) {
      while (c < callerSlots.length && callerSlots[c] !== slots[own]) c++;
      if (c++ >= callerSlots.length) break;
    }
    const end = slots.length - (resultOnTop ? 1 : 0);
    for (let i = own; i < end; i++) {
      const depth = slots.length - 1 - i;
      const n = slots[i] ?? '';
      if (n.endsWith(SPAN_OUTPUT_SUFFIX)) continue;
      if (this.isSpanOutput(n)) this.stackMap.renameAtDepth(depth, `${n}#${++this.helperOutputs}${SPAN_OUTPUT_SUFFIX}`);
      else this.dropSlotAtDepth(depth);
    }
  }

  /**
   * The call or `if` `b` has just been lowered as a statement: refuse it when it
   * left a value on top that nothing reads (a returned value that is not used, or
   * the last local of a helper or an arm; ANF cannot tell the two apart). An `asm()`
   * span would pop it as an operand. An output of a span is meant to stay.
   */
  private refuseUnreadResult(b: ANFBinding, lastUses: Map<string, number>): void {
    if (!this.slotsReadByPosition || (b.value.kind !== 'method_call' && b.value.kind !== 'if')) return;
    if (lastUses.has(b.name) || this.stackMap.depth === 0 || this.stackMap.peekAtDepth(0) !== b.name) return;
    if (this.leavesSpanOutput()) return;
    throw new Error(
      'nothing reads the value that a call or an `if` leaves here, and an asm() span in this method ' +
      'pops its operands by position, so it could pop that value. To pass it to the span, assign it: ' +
      '`const v = this.f(x);`. If not, remove the local that the called method or the arm ends with.',
    );
  }

  /** Physically remove the stack slot `depth` places below the top. */
  private dropSlotAtDepth(depth: number): void {
    if (depth === 0) {
      this.emitOp({ op: 'drop' });
      this.stackMap.pop();
      return;
    }
    if (depth === 1) {
      this.emitOp({ op: 'nip' });
      this.stackMap.removeAtDepth(1);
      return;
    }
    this.emitOp({ op: 'push', value: BigInt(depth) });
    this.stackMap.push(null);
    this.emitOp({ op: 'roll', depth });
    this.stackMap.pop();
    const rolled = this.stackMap.removeAtDepth(depth);
    this.stackMap.push(rolled);
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
  }

  private *lowerIfTask(
    bindingName: string,
    cond: string,
    thenBindings: ANFBinding[],
    elseBindings: ANFBinding[],
    /**
     * The `if` node's declared result slots, deepest first (see `If.results`
     * in ir/anf-ir.ts). Empty for an `if` that carries at most one result, and
     * then every path below behaves exactly as it did before the multi-result
     * contract existed.
     */
    results: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
    terminalAssert = false,
  ): LowerTask {
    // The ANF wire format has no version field, and `--ir` / `--ir-parity` are
    // documented surfaces that feed a checked-in ANF JSON straight into this
    // pass. An ANF produced BEFORE the multi-result node carries the trailing
    // `__merge$` block WITHOUT `results` — back then the block was a naming
    // CONVENTION this pass recognised, and no tier recognises it any more. It
    // deserialises cleanly, `nDeclared` is 0, and the result count falls back
    // to `thenDepth - parentDepth`, which counts the arm's untrimmed block
    // residue as results. Refuse it: the block can only be emitted by
    // `appendBranchResults`, which only runs for an `if` that declares
    // `results`, so block-without-results is by construction an ANF no current
    // compiler could have produced. Emits no opcodes.
    if (results.length === 0) {
      const stale = [...thenBindings, ...elseBindings]
        .find((b) => b.name.startsWith(MERGED_LOCAL_TEMP_PREFIX));
      if (stale) {
        throw new Error(
          `ANF produced by a pre-multi-result compiler: the conditional's arm ` +
          `carries a '${MERGED_LOCAL_TEMP_PREFIX}' block but the node declares ` +
          `no results (binding '${stale.name}'). That block used to be a naming ` +
          `convention this pass inferred results from; it is now a declared ` +
          `contract, and no tier reads the convention any more. Recompile the ` +
          `source with the current compiler instead of reusing the stored ANF. ` +
          `binding='${bindingName}'.`,
        );
      }
    }

    // Result slots are identified BY NAME — the layout assertion below compares
    // the arm's top-N slot names against this list, so two identically-named
    // results are indistinguishable and the assertion would be satisfied by
    // coincidence while one value silently replaced the other. 04-anf-lower
    // refuses the source shape that produces it (a local shadowing a written
    // property); this guards the `--ir` path, where the list arrives as data.
    if (results.length > 1 && new Set(results).size !== results.length) {
      throw new Error(
        `Internal codegen error: the conditional declares duplicate result ` +
        `names [${results.join(', ')}]. Result slots are matched by name, so ` +
        `duplicates cannot be told apart and one value would silently replace ` +
        `the other. binding='${bindingName}'.`,
      );
    }

    // NEW-015: does an ARM read the condition again?
    //
    // `lastUses` is keyed by the index of the ENCLOSING binding, and
    // `collectRefs` deliberately recurses into `then` / `else` so an arm-only
    // ref is not dropped early. Both facts together mean an arm's read of the
    // condition lands on THIS binding's index — indistinguishable from a ref
    // used only as the condition. `isLastUse` then said "yes, consume it",
    // `bringToTop` ROLLed the slot away, and the arm looked for a value that
    // was no longer there:
    //
    //     let f: boolean = c > 0n;
    //     assert(f ? c > 10n : !f);
    //     //  Value 'f' not found on stack (stack has 1 items: [c])
    //
    // Legal source, accepted by 02-validate and 03-typecheck, rejected here —
    // so there was no diagnostic a developer could act on. It only ever bit
    // when the condition local was DEAD after the `if`; one that stayed live
    // was already covered by the `lastIdx > bindingIndex` rule below, which is
    // why the shape looked like it worked. `&&` / `||` desugar to this node,
    // so `f || !f` routes through the same path.
    const condReadInArms =
      thenBindings.some(b => collectRefs(b.value).includes(cond)) ||
      elseBindings.some(b => collectRefs(b.value).includes(cond));

    // Get condition to top of stack
    const isLast = !condReadInArms && this.isLastUse(cond, bindingIndex, lastUses);
    this.bringToTop(cond, isLast);
    this.stackMap.pop(); // OP_IF consumes the condition

    // Identify parent-scope items still needed after this if-expression.
    // These must NOT be consumed (ROLLed) inside the branches — only PICKed.
    const protectedRefs = new Set<string>();
    for (const [ref, lastIdx] of lastUses.entries()) {
      if (lastIdx > bindingIndex && this.stackMap.has(ref)) {
        protectedRefs.add(ref);
      }
    }

    // A condition the arms re-read was PICKed just above, so the slot survived
    // OP_IF. Protect it for the same reason the merged-local block below is
    // protected: only ONE arm may hold the read, so letting that arm consume
    // the slot would leave the two arms at different depths over a name the
    // parent still models.
    if (condReadInArms && this.stackMap.has(cond)) protectedRefs.add(cond);

    // The K>=2 merged-local block reads every merged local in BOTH arms, and
    // that read is RECONCILIATION, not a use: it is what makes each arm leave
    // exactly K equally-named result slots for the N>=2 reconcile below to
    // adopt. So the merged locals must be copied, never consumed — regardless
    // of whether the ENCLOSING scope reads them again.
    //
    // `appendMergedLocalResults` (04-anf-lower) states that as its premise:
    // "pass 1 always COPIES ... because a local live after the `if` is in
    // `outerProtectedRefs`". Enclosing-scope liveness is the wrong question,
    // and the premise silently failed for every merged local whose last
    // enclosing use IS this `if` — which is EVERY merged local of an `if` in a
    // loop body, since the body's last-use map ends at the `if` itself.
    //
    // What happened then: pass 1 ROLLED instead of picking, the arm's stack
    // effect stopped being +K, the arms ended at different depths, phase 3
    // padded the shortfall with EMPTY pushes, `elseMatchesThenNResultLayout`
    // saw `null` where it needed the merged name, and control fell through to
    // the single-slot fallback `this.stackMap.push(bindingName)` — ONE stackMap
    // name registered for K physical results, with `acc`/`wacc` still naming
    // the dead pre-`if` slots. `for (i<2) { if (i<5) { acc = acc + step;
    // wacc = wacc + acc; } }` with step = 3 produced wacc = 3 where the source
    // says 9: silently in a stateless contract, and as a permanently
    // unspendable UTXO in a stateful one. See
    // packages/runar-testing/src/__tests__/branch-merged-locals-dead-after-vm.test.ts.
    //
    // Byte-neutral for every program whose merged locals were already live
    // after the `if`: those names are already in `protectedRefs` above, which
    // is precisely why those programs compiled correctly.
    //
    // Now driven by the node's DECLARED results instead of by recognising a
    // trailing `__merge$` block, so an arm-written property is protected on the
    // same footing as a rebound local.
    for (const name of results) {
      if (this.stackMap.has(name)) protectedRefs.add(name);
    }

    // F-0032: names an enclosing loop reads again although nothing after this
    // `if` in its body does, unless the rest of the body rebinds them.
    const liveAfter = new Set<string>();
    for (const [n, last] of this.liveAtEnd) if (last <= bindingIndex) liveAfter.add(n);
    const readLater = (n: string): boolean => protectedRefs.has(n) || liveAfter.has(n);

    // Snapshot parent stackMap names before branches run
    const preIfNames = this.stackMap.namedSlots();

    // Lower then-branch
    const thenCtx = new LoweringContext([], this._properties, this.privateMethods);
    thenCtx.stackMap = this.stackMap.clone();
    thenCtx.outerProtectedRefs = protectedRefs;
    // R-010: branch arms lower in a FRESH context, so the contract-level
    // OP_CODESEPARATOR decision has to be carried in explicitly. Without this a
    // `checkPreimage` inside an if-branch emits a stray per-method separator,
    // which executes AFTER the script-level one and re-narrows `scriptCode`.
    thenCtx.scriptLevelCodeSeparator = this.scriptLevelCodeSeparator;
    // N-007 / issue #130: the arm's cloned stack carries the parent's reserved
    // `__param_<name>` slot for a param that shadows a mutable property, so the
    // arm must resolve `load_param` through the same map. A fresh context
    // starts with it EMPTY, and the arm then read the same-named deserialized
    // PROPERTY slot — the stale on-chain state — in place of the caller's
    // witness argument.
    for (const [param, slot] of this.renamedParams) thenCtx.renamedParams.set(param, slot);
    // F-081: the same holds for array_literal metadata. An array declared
    // before the `if` is visible in the arm, and `checkMultiSig(sigs, pks)`
    // there needs its element refs; a fresh context has none and threw
    // "array_literal metadata missing".
    thenCtx.inheritArrays(this);
    thenCtx._insideBranch = true;
    // F-0130: see `dropRebindPredecessors`. An `if` that declares results
    // trims its arms down to them, so its arms get the rule. An `if` WITHOUT
    // results nested in such an arm gets it too, against its own parent's
    // counts: whatever its arms leave behind flows straight into the enclosing
    // arm's trim, results of the enclosing `if` included. So does an `if` with
    // an else-arm (issue #280): its arms must leave the same slots, and only
    // the arm with the loop holds the extra copy. Every other `if` keeps its
    // existing paths.
    let declaredArm: { parentCounts: Map<string, number>; results: readonly string[] } | null = null;
    const parentCounts = new Map<string, number>();
    for (let d = 0; d < this.stackMap.depth; d++) {
      const n = this.stackMap.peekAtDepth(d);
      if (n !== null) parentCounts.set(n, (parentCounts.get(n) ?? 0) + 1);
    }
    if ((results.length > 0 || elseBindings.length > 0 || this.declaredArm !== null) && !terminalAssert && !this.inInlinedHelper) {
      declaredArm = { parentCounts, results };
    }
    thenCtx.declaredArm = declaredArm;
    thenCtx.inInlinedHelper = this.inInlinedHelper;
    thenCtx.slotsReadByPosition = this.slotsReadByPosition;
    thenCtx.helperOutputs = this.helperOutputs;
    thenCtx.liveAtEnd = lastRebinds(liveAfter, thenBindings); // F-0032
    thenCtx.parentCounts = parentCounts;
    yield thenCtx.lowerBindingsTask(thenBindings, terminalAssert, this.arrayElements);

    thenCtx.drainBranchPrivateResidue(preIfNames);

    // COVERAGE (measured 2026-08-17, v1 audit remediation — finding CC-016):
    // this guard did not fire ONCE across all 71 conformance fixtures, nine
    // hand-designed terminal-`if` shapes (stateless and stateful, multi-local
    // arms, property writes, multiple asserts per arm), 1200 `--tri-modal`
    // property runs, and 400 `--spend-oracle` cases. Instrumented with a
    // `console.error` in the body and counted; every count was 0.
    //
    // So a mechanical mutant here (`- 1` -> `+ 1`, which would emit two extra
    // OP_NIPs) survives the entire net — but as an EQUIVALENT mutant over dead
    // code, NOT as a coverage hole in a reachable path. Those are different
    // findings and the distinction matters for the mutation score.
    //
    // Deliberately NOT deleted. "I could not reach it" is not "it is provably
    // unreachable", and removing a defensive cleanup from `lowerIf` — the
    // function that carried issue #149 — on that evidence is not a trade worth
    // making before v1. If someone can show the arm can exit at depth > 1 under
    // a terminal assert, this needs a fixture; if it is provably unreachable,
    // it should go, and the mutation corpus should stop counting it.
    if (terminalAssert && thenCtx.stackMap.depth > 1) {
      const excess = thenCtx.stackMap.depth - 1;
      for (let i = 0; i < excess; i++) {
        thenCtx.emitOp({ op: 'nip' });
        thenCtx.stackMap.removeAtDepth(1);
      }
    }
    // N-072: under a terminal assert the arm's one remaining slot is its
    // VERDICT, which nothing reads by name. It must not keep the name of the
    // parent local it asserted (`const x = a; if (c) { assert(x); } else
    // { assert(b); }`): phase 1 below would then see "the else-arm consumed
    // `x`, the then-arm did not", DROP the verdict to match, and phase 3 pad
    // the depth back with OP_0 — an arm that always fails.
    if (terminalAssert && thenCtx.stackMap.depth >= 1) {
      thenCtx.stackMap.pop();
      thenCtx.stackMap.push(null);
    }

    // Lower else-branch
    const elseCtx = new LoweringContext([], this._properties, this.privateMethods);
    elseCtx.stackMap = this.stackMap.clone();
    elseCtx.outerProtectedRefs = protectedRefs;
    elseCtx.scriptLevelCodeSeparator = this.scriptLevelCodeSeparator;
    for (const [param, slot] of this.renamedParams) elseCtx.renamedParams.set(param, slot); // N-007, see thenCtx
    elseCtx.inheritArrays(this); // F-081, see thenCtx
    elseCtx._insideBranch = true;
    elseCtx.declaredArm = declaredArm; // F-0130, see thenCtx
    elseCtx.inInlinedHelper = this.inInlinedHelper;
    elseCtx.slotsReadByPosition = this.slotsReadByPosition;
    elseCtx.helperOutputs = this.helperOutputs;
    elseCtx.liveAtEnd = lastRebinds(liveAfter, elseBindings); // F-0032
    elseCtx.parentCounts = parentCounts;
    yield elseCtx.lowerBindingsTask(elseBindings, terminalAssert, this.arrayElements);

    elseCtx.drainBranchPrivateResidue(preIfNames);

    if (terminalAssert && elseCtx.stackMap.depth > 1) {
      const excess = elseCtx.stackMap.depth - 1;
      for (let i = 0; i < excess; i++) {
        elseCtx.emitOp({ op: 'nip' });
        elseCtx.stackMap.removeAtDepth(1);
      }
    }
    if (terminalAssert && elseCtx.stackMap.depth >= 1) { // N-072, see thenCtx
      elseCtx.stackMap.pop();
      elseCtx.stackMap.push(null);
    }

    if (this.slotsReadByPosition && !terminalAssert) this.refuseUnequalSpanEffects(thenCtx, elseCtx);

    // Balance stack between branches so both end at the same depth.
    // When addOutput is inside an if-then with no else, the then-branch
    // consumes stack items and pushes a serialized output, while the
    // else-branch leaves the stack unchanged. Both must end at the same
    // depth for correct execution after OP_ENDIF.
    //
    // Fix: identify items consumed by the then-branch (present in parent
    // but gone after then). Emit targeted ROLL+DROP in the else-branch
    // to remove those same items, then push empty bytes as placeholder.
    // OP_CAT with empty bytes is identity (no-op for output hashing).
    // Identify items consumed asymmetrically between branches.
    // Phase 1: collect consumed names from both directions.
    //
    // NEW-018: counted by MULTIPLICITY, not by name-set membership.
    //
    // A parent stack legitimately holds the same name in more than one slot —
    // a loop rebinding a local leaves one slot per unrolled iteration, all
    // named `acc`, of which only the shallowest is ever read (the model
    // resolves a name to its shallowest slot). When an arm ROLLs that live
    // slot away, the name is STILL in the arm's name SET because the dead
    // residue slot beneath it carries the same name — so the set-difference
    // this phase used to compute saw nothing consumed, emitted no matching
    // drop in the sibling, and left the two arms one slot apart.
    //
    // Phase 3 then "fixed" the depth with an anonymous pad. A pad restores the
    // COUNT but not the POSITION: the arm that lost a slot from the middle of
    // the region gets a placeholder next to its result, while the sibling
    // still holds the real value in the original slot. The two arms leave
    // positionally different stacks, the parent adopts one of them, and every
    // slot the other arm holds below the result is off by one:
    //
    //     let acc = p; let wacc = 0n;
    //     for (…) for (…) { acc = acc + p; wacc = wacc + acc; }
    //     let br0 = 0n; const sib0 = p;
    //     if (p === 0n) { br0 = p; }
    //     assert((p >= 0n ? acc >= 0n : false) ? (br0 < sib0) : false);
    //
    // The inner conditional is the CONDITION of the outer one. Its then-arm
    // consumes the live `acc`; the parent holds `acc` twice, so phase 1 missed
    // it and the arms came back as `[t · br0 sib0 …]` against
    // `[t br0 sib0 acc …]`. With p = 1 the source ACCEPTS and `TestContract`
    // accepts; `ScriptVM` and `@bsv/sdk`'s `Spend` reject the spend with "The
    // top stack element must be truthy after script evaluation" — an ordinary
    // contract deployed to a permanently unspendable UTXO.
    //
    // Counting occurrences instead makes the sibling drop its matching slot,
    // both arms end at the same depth with the same layout, and no pad is
    // needed at all. Byte-neutral for every parent stack with no duplicated
    // name: for a name held once, "parent has 1, arm has 0" is exactly the
    // old `!postThenNames.has(name)`, and the drop depths are the same list.
    const countNames = (m: StackMap): Map<string, number> => {
      const counts = new Map<string, number>();
      for (let d = 0; d < m.depth; d++) {
        const n = m.peekAtDepth(d);
        if (n !== null) counts.set(n, (counts.get(n) ?? 0) + 1);
      }
      return counts;
    };
    const preIfCounts = countNames(this.stackMap);
    const thenCounts = countNames(thenCtx.stackMap);
    const elseCounts = countNames(elseCtx.stackMap);
    const consumedNames: string[] = [];
    const elseConsumedNames: string[] = [];
    // An arm can also hold MORE copies of a name than the parent: two
    // conditionals in a row that rebind it leave a slot each. The sibling
    // then drops every copy beyond the ones the other arm still has, not one
    // per slot the other arm lost. The same number unless the arm has extras.
    for (const [name, held] of preIfCounts) {
      const inThen = thenCounts.get(name) ?? 0;
      const inElse = elseCounts.get(name) ?? 0;
      if (inThen < Math.min(held, inElse)) {
        for (let i = inThen; i < inElse; i++) consumedNames.push(name);
      } else if (inElse < Math.min(held, inThen)) {
        for (let i = inElse; i < inThen; i++) elseConsumedNames.push(name);
      }
    }

    // F-0032: matching the arms drops the SHALLOWEST slot of the name in the
    // sibling, its live value. That is only right for a name nothing reads
    // again. Checked rather than assumed. Emits no opcodes.
    for (const name of [...consumedNames, ...elseConsumedNames]) {
      if (readLater(name)) {
        throw new Error(
          `Internal codegen error: one arm of the conditional gives up a slot of ` +
          `'${name}', which is read after it, so the other arm would lose the live ` +
          `value and keep an earlier copy. binding='${bindingName}'.`,
        );
      }
    }

    // The depths to drop, shallowest occurrences first for a name listed more
    // than once — the shallowest slot is the live one, and it is the one the
    // sibling arm consumed. Returned deepest-first so removing a deeper slot
    // does not shift a shallower one. For a name listed once this is exactly
    // `findDepth`, which also resolves to the shallowest slot.
    const dropDepthsFor = (m: StackMap, names: string[]): number[] => {
      const need = new Map<string, number>();
      for (const n of names) need.set(n, (need.get(n) ?? 0) + 1);
      const depths: number[] = [];
      for (let d = 0; d < m.depth; d++) {
        const n = m.peekAtDepth(d);
        if (n === null) continue;
        const want = need.get(n) ?? 0;
        if (want > 0) {
          depths.push(d);
          need.set(n, want - 1);
        }
      }
      return depths.sort((a, b) => b - a);
    };

    // Phase 2: perform ALL drops before any placeholder pushes.
    // This prevents double-placeholder when bilateral drops balance each other.
    if (consumedNames.length > 0) {
      const depths = dropDepthsFor(elseCtx.stackMap, consumedNames);
      for (const depth of depths) {
        if (depth === 0) {
          elseCtx.emitOp({ op: 'drop' });
          elseCtx.stackMap.pop();
        } else if (depth === 1) {
          elseCtx.emitOp({ op: 'nip' });
          elseCtx.stackMap.removeAtDepth(1);
        } else {
          elseCtx.emitOp({ op: 'push', value: BigInt(depth) });
          elseCtx.stackMap.push(null);
          elseCtx.emitOp({ op: 'roll', depth });
          elseCtx.stackMap.pop();
          const rolled = elseCtx.stackMap.removeAtDepth(depth);
          elseCtx.stackMap.push(rolled);
          elseCtx.emitOp({ op: 'drop' });
          elseCtx.stackMap.pop();
        }
      }
    }
    if (elseConsumedNames.length > 0) {
      const depths = dropDepthsFor(thenCtx.stackMap, elseConsumedNames);
      for (const depth of depths) {
        if (depth === 0) {
          thenCtx.emitOp({ op: 'drop' });
          thenCtx.stackMap.pop();
        } else if (depth === 1) {
          thenCtx.emitOp({ op: 'nip' });
          thenCtx.stackMap.removeAtDepth(1);
        } else {
          thenCtx.emitOp({ op: 'push', value: BigInt(depth) });
          thenCtx.stackMap.push(null);
          thenCtx.emitOp({ op: 'roll', depth });
          thenCtx.stackMap.pop();
          const rolled = thenCtx.stackMap.removeAtDepth(depth);
          thenCtx.stackMap.push(rolled);
          thenCtx.emitOp({ op: 'drop' });
          thenCtx.stackMap.pop();
        }
      }
    }

    // Issue #178: both arms now hold the same inherited slots, but not
    // necessarily in the parent's ORDER. Rebinding a local that is dead after
    // the `if` consumes its slot and pushes the new value on top (`w = w - 1n`
    // turns `[w k]` into `[k w]`); a nested `if` without `else` that rebinds a
    // live local leaves the new value on top of its neighbours. Everything
    // below reads the arms by position and the parent goes on modelling its
    // own order, so a read of a moved slot on that path took its neighbour's
    // value.
    //
    // Roll each arm's inherited slots back into the parent's pre-`if` order:
    // the same contract the #149 `sinkBelow` repair keeps for declared
    // results, one layer earlier, so the parent's model of every slot it does
    // not adopt stays "the depth it recorded before the branch" on every path.
    // Emits nothing for an arm already in that order. Before the result trim,
    // which removes the slots just beneath the results and so needs every
    // inherited slot below them.
    const inheritedOrder = thenCtx.parentOrder(this.stackMap);
    const elseInheritedOrder = elseCtx.parentOrder(this.stackMap);
    if (inheritedOrder.join('\u0000') !== elseInheritedOrder.join('\u0000')) {
      throw new Error(
        `Internal codegen error: the conditional's arms inherit different parent ` +
        `slots ([${inheritedOrder.join(', ')}] after the then-arm, ` +
        `[${elseInheritedOrder.join(', ')}] after the else-arm). ` +
        `binding='${bindingName}'.`,
      );
    }
    thenCtx.alignInheritedLayout(this.stackMap, inheritedOrder);
    elseCtx.alignInheritedLayout(this.stackMap, inheritedOrder);

    // Branch-merged locals: trim each arm down to exactly its K result slots.
    //
    // 04-anf-lower ends both arms with an identical K-binding block that
    // rebinds every merged local from a `__merge$<i>` temp (see
    // `appendMergedLocalResults`). That block leaves the K live values on top
    // in the same canonical order in both arms — but BENEATH them each arm
    // still holds whatever its own body produced, and those differ per arm
    // (the then-arm's rebind of `a`, the else-arm's rebind of `b`), which is
    // exactly what the N>=2 reconcile further down compares. Everything
    // beneath the K results is dead: the block copied each merged local before
    // rebinding it, and a branch-local binding is not visible after the `if`.
    //
    // Runs AFTER the phase-2 consumption drops, so both arms have given up the
    // same parent slots and share one base depth. Measuring the base from the
    // parent's raw depth instead would be wrong for any arm that consumed a
    // parent value (`na = bidAmount` rolls `bidAmount` away when the parent has
    // no later use for it), which is the shape the filed reproducer hits.
    const nDeclared = results.length;
    if (nDeclared >= 1) {
      // NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. Phase 1
      // now makes both arms give up the same slot of a name the parent holds
      // twice, so the base depth has to count that slot as given up too —
      // otherwise `targetDepth` is one too high, the trim below does nothing, and
      // the layout assertion fires on a program that is actually well-formed.
      // Byte-neutral for a name the parent holds once, where "held 1, arm holds
      // 0" is exactly the old `!stillHeld.has(name)`.
      const stillHeldCounts = countNames(thenCtx.stackMap);
      let consumedFromParent = 0;
      for (const [name, held] of preIfCounts) {
        consumedFromParent += Math.max(0, held - (stillHeldCounts.get(name) ?? 0));
      }
      const targetDepth = this.stackMap.depth - consumedFromParent + nDeclared;
      for (const ctx of [thenCtx, elseCtx]) {
        while (ctx.stackMap.depth > targetDepth) {
          // X-0032: the trim assumes every slot beneath the results is dead.
          // That fails for a local the arm reassigns only inside a NESTED
          // conditional: 04-anf-lower collects merged locals from the arm's
          // own bindings, so the name is not among `results`, its new value
          // sits here, and an earlier copy of it stays deeper. Dropping the
          // new value leaves every later read on the earlier copy: the script
          // checks a value the source never computed. Refuse when the slot
          // about to go carries a name read after the conditional that is
          // not a result, while a deeper copy of it remains. Emits no
          // opcodes, so it moves no bytes.
          const doomed = ctx.stackMap.peekAtDepth(nDeclared);
          if (
            doomed !== null &&
            readLater(doomed) &&
            !results.includes(doomed) &&
            ctx.stackMap.count(doomed) > 1
          ) {
            throw new Error(
              `conditional reassigns local '${doomed}' only inside a nested conditional ` +
              `of one arm, so '${doomed}' is not among the values the conditional merges ` +
              `and its new value would be discarded in favour of an earlier copy. ` +
              `Refusing rather than emit a script that checks the wrong value: ` +
              `also assign '${doomed}' directly in that arm, after the nested conditional.`,
            );
          }
          ctx.dropSlotAtDepth(nDeclared);
        }
      }

      // The declared contract, checked rather than assumed: after the trim,
      // each arm's top N slots must BE the declared results, in the declared
      // order (`results[0]` deepest). `appendBranchResults` in 04-anf-lower is
      // what makes this true; if it ever stops being true the arms disagree on
      // layout, which is precisely the failure that produced the 2026-08
      // miscompile family. Emits no opcodes.
      for (const [label, ctx] of [['then', thenCtx], ['else', elseCtx]] as const) {
        if (ctx.stackMap.depth !== targetDepth) {
          throw new Error(
            `Internal codegen error: branch result layout mismatch — the ${label}-arm ` +
            `of the conditional ends at depth ${ctx.stackMap.depth}, but its ` +
            `${nDeclared} declared result(s) require depth ${targetDepth}. ` +
            `binding='${bindingName}'.`,
          );
        }
        for (let i = 0; i < nDeclared; i++) {
          const want = results[nDeclared - 1 - i]!;
          const got = ctx.stackMap.peekAtDepth(i);
          if (got !== want) {
            throw new Error(
              `Internal codegen error: branch result layout mismatch — the ${label}-arm ` +
              `of the conditional holds '${got}' where the node declares ` +
              `'${want}' (slot ${nDeclared - 1 - i} of [${results.join(', ')}]). ` +
              `Every later operand would resolve to the wrong slot. ` +
              `binding='${bindingName}'.`,
            );
          }
        }
      }
    }

    // Besides its value, an arm can leave unread locals of a private method
    // called there: the last one is on top when the method returns nothing, and
    // one named like a leftover of an earlier call is not drained. When the arms
    // leave different ones, phase 3 or the depth check after OP_ENDIF refuses, so
    // drop them. The value is the slot named like the arm's last binding. When
    // only one arm has one, the conditional has no value: drop that slot too. A
    // slot of a property is state, which no use list names: leave it to the checks.
    if (nDeclared === 0 && !terminalAssert && !this.slotsReadByPosition &&
        thenBindings.length > 0 && elseBindings.length > 0) {
      const armCounts = countNames(thenCtx.stackMap);
      let base = this.stackMap.depth;
      for (const [name, held] of preIfCounts) base -= Math.max(0, held - (armCounts.get(name) ?? 0));
      const extras = ({ stackMap: m }: LoweringContext): (string | null)[] =>
        Array.from({ length: Math.max(0, m.depth - base) }, (_u, d) => m.peekAtDepth(d));
      const a = extras(thenCtx);
      const b = extras(elseCtx);
      const differ = a.length !== b.length || (a.length >= 2 && a.some((n, d) => n === null || n !== b[d]));
      const keep = a[0] === thenBindings[thenBindings.length - 1]!.name
        && b[0] === elseBindings[elseBindings.length - 1]!.name ? 1 : 0;
      if (differ && (keep === 1 || !lastUses.has(bindingName))
        && ![...a.slice(keep), ...b.slice(keep)]
          .some((n) => n !== null && (readLater(n) || this._properties.some((p) => p.name === n)))) {
        for (const ctx of [thenCtx, elseCtx]) {
          while (ctx.stackMap.depth > base + keep) ctx.dropSlotAtDepth(keep);
        }
      }
    }

    // Phase 3: depth-balance reconciliation after ALL drops.
    //
    // Compensate the FULL depth difference between the branches — NOT just a
    // single item. A conditional write of N state fields leaves N result
    // values on the then-branch, so the (empty) else-branch must preserve N
    // old values. Issue #99 Bug 1: the previous single-shot check only
    // balanced a 1-item difference, leaving N>=2 conditional writes
    // imbalanced by (N-1) and the update branch unspendable.
    //
    // For each missing slot, when the then-branch reassigned a variable
    // (if-without-else), push a COPY of that same-named (old) value in the
    // else-branch so the preserved value is correct; otherwise push a generic
    // placeholder. Process the then-branch's result slots from deepest to
    // top so the preserved copies land in the same order.
    while (thenCtx.stackMap.depth > elseCtx.stackMap.depth) {
      const resultDepth = thenCtx.stackMap.depth - elseCtx.stackMap.depth - 1;
      const thenName = thenCtx.stackMap.peekAtDepth(resultDepth);
      if (elseBindings.length === 0 && thenName && elseCtx.stackMap.has(thenName)) {
        const varDepth = elseCtx.stackMap.findDepth(thenName);
        if (varDepth === 0) {
          elseCtx.emitOp({ op: 'dup' });
        } else {
          elseCtx.emitOp({ op: 'push', value: BigInt(varDepth) });
          elseCtx.stackMap.push(null);
          elseCtx.emitOp({ op: 'pick', depth: varDepth });
          elseCtx.stackMap.pop();
        }
        elseCtx.stackMap.push(thenName);
      } else {
        // N-262: padding an EMPTY else arm is the legitimate #99 fallback;
        // padding a NON-EMPTY one writes a placeholder the post-ENDIF code
        // reads as a value. Same sentence as Go's R-161 guard.
        if (elseBindings.length !== 0) {
          throw new Error(
            `internal codegen error: conditional needs ${thenCtx.stackMap.depth - elseCtx.stackMap.depth} placeholder push(es) to balance a NON-EMPTY else arm (then depth ${thenCtx.stackMap.depth} != else depth ${elseCtx.stackMap.depth}); an empty push there becomes a value the post-ENDIF code reads (see GitHub issue #99 and the OP_0-in-the-taken-arm shape); binding="${bindingName}"`,
          );
        }
        elseCtx.emitOp({ op: 'push', value: new Uint8Array(0) });
        elseCtx.stackMap.push(null);
      }
    }
    while (elseCtx.stackMap.depth > thenCtx.stackMap.depth) {
      if (thenBindings.length !== 0) {
        throw new Error(
          `internal codegen error: conditional needs ${elseCtx.stackMap.depth - thenCtx.stackMap.depth} placeholder push(es) to balance a NON-EMPTY then arm (else depth ${elseCtx.stackMap.depth} != then depth ${thenCtx.stackMap.depth}); binding="${bindingName}"`,
        );
      }
      thenCtx.emitOp({ op: 'push', value: new Uint8Array(0) });
      thenCtx.stackMap.push(null);
    }

    // Layer B — branch-balance invariant (#99 Bug 1 guard).
    // After reconciliation the two arms of an OP_IF/OP_ELSE MUST leave the
    // stack at identical depth; otherwise the code after OP_ENDIF (which is
    // generated against a single assumed depth) is only correct for whichever
    // branch the spender does not take, producing a silently-unspendable
    // script. The Bitcoin Script VM does not enforce branch balance, so this
    // check is the compiler's responsibility. A failure here is a codegen bug,
    // never a user error — fail loudly at compile time instead of on-chain.
    if (thenCtx.stackMap.depth !== elseCtx.stackMap.depth) {
      throw new Error(
        `Internal codegen error: conditional in method emitted stack-imbalanced ` +
        `branches (then depth ${thenCtx.stackMap.depth} != else depth ${elseCtx.stackMap.depth}). ` +
        `This would produce an unspendable script (see GitHub issue #99). ` +
        `binding='${bindingName}'.`,
      );
    }

    // Layer D: equal depth is not enough, the arms must agree slot by slot on
    // every name the parent can read after OP_ENDIF. A slot only one arm names
    // is skipped: a phase-3 placeholder, or the `if`'s own value, which each
    // arm binds under its own temporary. Two different parent names at the same
    // depth mean one path reads its neighbour's value (#178). Emits no opcodes.
    for (let d = 0; d < thenCtx.stackMap.depth; d++) {
      const tn = thenCtx.stackMap.peekAtDepth(d);
      const en = elseCtx.stackMap.peekAtDepth(d);
      if (tn !== null && en !== null && tn !== en && preIfNames.has(tn) && preIfNames.has(en)) {
        throw new Error(
          `Internal codegen error: conditional arms leave different stack layouts ` +
          `(depth ${d} holds '${tn}' after the then-arm and '${en}' after the ` +
          `else-arm), so every later read of either slot would take the wrong ` +
          `value on one path (see GitHub issue #178). binding='${bindingName}'.`,
        );
      }
    }

    const thenOps = thenCtx.result.ops;
    const elseOps = elseCtx.result.ops;

    this.emitOp({
      op: 'if',
      then: thenOps,
      else: elseOps.length > 0 ? elseOps : undefined,
    });

    // Physical slots this method drops AFTER OP_ENDIF, while reconciling the
    // parent stackMap against the arms' results. Counted because the invariant
    // at the end of `lowerIf` cannot compare the two depths directly: the
    // post-ENDIF reconcile legitimately ROLL/DROPs stale slots out from under
    // the results, so those drops have to be added back before comparing.
    let postEndifDrops = 0;

    // Reconcile parent stackMap: remove items consumed by the branches.
    // Use thenCtx as the reference (both branches must consume the same items).
    //
    // NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. When
    // the arms consume the live slot of a name the parent holds twice, the
    // parent must give up one slot too — the set test kept both, so the parent
    // modelled one more slot than the arms physically left and the adopt below
    // saw `armDepth === parentDepth` and pushed nothing at all. Byte-neutral
    // for a name the parent holds once: "held 1, arm holds 0" is exactly the
    // old `!postBranchNames.has(name)`, and it removes the same single slot.
    const postBranchCounts = countNames(thenCtx.stackMap);
    for (const [name, held] of preIfCounts) {
      let excess = held - (postBranchCounts.get(name) ?? 0);
      while (excess > 0 && this.stackMap.has(name)) {
        this.stackMap.removeAtDepth(this.stackMap.findDepth(name));
        excess--;
      }
    }

    // #178: what the parent still models is exactly the slots both arms
    // inherited, and the arms were rolled into the parent's order above. Checked
    // rather than assumed. Emits no opcodes.
    {
      const modelled: string[] = [];
      for (let d = this.stackMap.depth - 1; d >= 0; d--) {
        const n = this.stackMap.peekAtDepth(d);
        if (n !== null) modelled.push(n);
      }
      if (modelled.join('\u0000') !== inheritedOrder.join('\u0000')) {
        throw new Error(
          `Internal codegen error: after OP_ENDIF the parent models ` +
          `[${modelled.join(', ')}] but both arms leave their inherited slots as ` +
          `[${inheritedOrder.join(', ')}]. binding='${bindingName}'.`,
        );
      }
    }

    // C27: the N>=2 result reconcile below also applies when the else-branch is
    // PRESENT and BOTH arms wrote the same N names (e.g. each branch runs
    // `this.a = ...; this.b = ...`, or each rebinds the same N locals). This is
    // the else-present twin of the empty-else fix (#99 Bug 1). Without it,
    // lowerIf falls through to `push(bindingName)` further down — registering
    // ONE stackMap name for N physical results — so the state serialization
    // emits against the wrong slot (OP_NUM2BIN on a byte string) and the
    // continuation is unspendable (a funds-safety bug). Only fire when both
    // arms leave the identical top-N names in the identical order, so a single
    // post-ENDIF reconcile is valid regardless of which branch the spender
    // takes. The single-field same-property case (N==1, "turn flip") is
    // unaffected — it still takes the dedicated path below.
    //
    // The names do NOT have to be contract properties. Branch-merged LOCALS
    // reach here in exactly the same shape: 04-anf-lower appends an explicit
    // rebind of every merged local to both arms precisely so that this
    // reconcile can adopt them by name. Requiring `_properties` membership was
    // what dropped merged locals into the broken single-slot fallback (see
    // packages/runar-testing/src/__tests__/branch-merged-locals-vm.test.ts).
    const nResults = thenCtx.stackMap.depth - this.stackMap.depth;
    const elseMatchesThenNResultLayout =
      elseBindings.length > 0 &&
      nResults >= 2 &&
      elseCtx.stackMap.depth - this.stackMap.depth === nResults &&
      Array.from({ length: nResults }).every((_unused, i) => {
        const tn = thenCtx.stackMap.peekAtDepth(i);
        return tn !== null && tn === elseCtx.stackMap.peekAtDepth(i);
      });

    // X-0032, zero-result route: an `if` that declares no results and ends in
    // the fallback below registers the slot the arms left on top under the
    // `if`'s own name. When an arm's top slot is a local the arm reassigned
    // only inside a nested conditional (so 04-anf-lower did not list it as a
    // result), that slot IS the new value, the parent keeps the earlier copy
    // under the local's name, and every later read takes the earlier copy.
    // Refuse when an arm's top slot names a local that is read after the
    // conditional and that the parent still holds. Emits no opcodes.
    const refuseStaleFallbackAdopt = (): void => {
      for (const ctx of [thenCtx, elseCtx]) {
        const top = ctx.stackMap.depth > 0 ? ctx.stackMap.peekAtDepth(0) : null;
        if (top !== null && top !== bindingName && readLater(top) && this.stackMap.has(top)) {
          throw new Error(
            `conditional reassigns local '${top}' only inside a nested conditional ` +
            `of one arm, so '${top}' is not among the values the conditional merges ` +
            `and its new value would be discarded in favour of an earlier copy. ` +
            `Refusing rather than emit a script that checks the wrong value: ` +
            `also assign '${top}' directly in that arm, after the nested conditional.`,
          );
        }
      }
    };

    // The if expression may produce a result value on top.
    if (nDeclared >= 1) {
      // DECLARED RESULTS. Both arms were normalised by `appendBranchResults`
      // and the layout check above proved they hold exactly `results`, so the
      // parent adopts them BY THE DECLARED ORDER — no counting of trailing
      // `__merge$` bindings, no comparison of arm depths, no inference of which
      // names are still live. `results[0]` is the deepest slot, matching the
      // order pass 2 of the normalisation rebound them in.
      //
      // Then each parent slot that the block shadows (the pre-`if` binding of a
      // merged local, the stale value of a written property) is physically
      // rolled out from under the results, exactly as the pre-existing N>=2
      // reconcile did — which is why the four `__merge$` goldens keep their
      // bytes.
      for (const name of results) {
        this.stackMap.push(name);
      }
      // How far below the result block the deepest stale slot sat. Adopting a
      // result puts it ON TOP, but its pre-`if` binding lived at depth `d`,
      // i.e. BENEATH the `d - nDeclared` slots in between. Removing the stale
      // copy does not reorder those in-between slots, so after the loop the
      // adopted result has crossed them: the layout is rotated even though the
      // NAME SET and the DEPTH are both unchanged. That is invisible to the
      // reconcile's name-set check and to Layer C's depth check, and it is the
      // whole of issue #149 — see `sinkBelow` below.
      let sinkBelow = 0;
      for (let i = nDeclared - 1; i >= 0; i--) {
        const name = results[i]!;
        for (let d = nDeclared; d < this.stackMap.depth; d++) {
          if (this.stackMap.peekAtDepth(d) === name) {
            this.emitOp({ op: 'push', value: BigInt(d) });
            this.stackMap.push(null);
            this.emitOp({ op: 'roll', depth: d });
            this.stackMap.pop();
            const rolled = this.stackMap.removeAtDepth(d);
            this.stackMap.push(rolled);
            this.emitOp({ op: 'drop' });
            this.stackMap.pop();
            postEndifDrops++;
            const crossed = d - nDeclared;
            if (crossed < sinkBelow) {
              sinkBelow--;
            } else {
              sinkBelow = crossed;
            }
            break;
          }
        }
      }

      // Restore the inherited layout: sink the whole result block back under
      // the `sinkBelow` slots it just crossed, so BOTH paths of the enclosing
      // `if` leave the same slot order and every post-OP_ENDIF read resolves
      // against the layout it was generated for. Rolling the deepest item of
      // the (nDeclared + sinkBelow) window to the top, `sinkBelow` times,
      // lifts those slots back above the results while preserving their own
      // relative order.
      // Applied unconditionally, NOT gated on this `if`'s own else. The
      // asymmetry that makes #149 unspendable belongs to the ENCLOSING `if`
      // (whose fall-through path keeps the pre-`if` layout), and `lowerIf` has
      // no view of its parent here. Gating on `elseBindings.length === 0` was
      // measured and is WRONG: the #149 inner `if` has a real else, so the gate
      // disables the repair exactly where it is needed. Restoring the pre-`if`
      // order unconditionally keeps the parent's own model — names at the
      // depths it recorded before the branch — true on every path.
      if (sinkBelow > 0) {
        const windowSize = nDeclared + sinkBelow;
        // F-0031: the lift is only sound for slots the results do not shadow.
        // `x = x + 1n` copies `x` when the name is read again later, so the
        // previous value stays behind as a dead slot still NAMED `x`. Lifted
        // above the adopted result `x` it would win every later read. Leave the
        // results on top then: `this.stackMap` already describes that layout,
        // and an enclosing arm rolls its inherited slots back into its parent's
        // order itself (`alignInheritedLayout`, #178).
        let resultShadowed = false;
        for (let d = nDeclared; d < windowSize; d++) {
          const dead = this.stackMap.peekAtDepth(d);
          if (dead !== null && results.includes(dead)) resultShadowed = true;
        }
        const lifts = resultShadowed ? 0 : sinkBelow;
        for (let j = 0; j < lifts; j++) {
          this.emitOp({ op: 'push', value: BigInt(windowSize - 1) });
          this.stackMap.push(null);
          this.emitOp({ op: 'roll', depth: windowSize - 1 });
          this.stackMap.pop();
          const lifted = this.stackMap.removeAtDepth(windowSize - 1);
          this.stackMap.push(lifted);
        }
      }
    } else if (thenCtx.stackMap.depth > this.stackMap.depth &&
        nResults >= 2 &&
        (elseBindings.length === 0 || elseMatchesThenNResultLayout)) {
      // #99 Bug 1: a conditional write of N>=2 state fields leaves N result
      // values on top (new values if taken, preserved old values if skipped).
      // Record the N results in their on-stack order, then physically remove
      // the N stale old property values that now sit beneath the result block.
      const resultCount = thenCtx.stackMap.depth - this.stackMap.depth;
      for (let i = resultCount - 1; i >= 0; i--) {
        const slot = thenCtx.stackMap.peekAtDepth(i);
        // R-188: this used to read `?? bindingName`. An anonymous slot would
        // then be adopted under the `if`'s own binding name, and with TWO of
        // them the stack map holds that name twice — `findDepth` resolves every
        // later reference to the shallower one and the deeper value is
        // unreachable. That is exactly the shape of silent fallback that hid
        // the 2026-08 miscompile family, so it refuses instead.
        //
        // It is unreachable today, and the reason is ordering:
        // `drainBranchPrivateResidue` runs on each arm BEFORE this reconcile
        // and removes every unnamed slot, so by the time we read
        // `peekAtDepth` every result is named. Measured, not assumed — all 176
        // in-repo `.runar.ts` contracts compiled in both fold modes (352
        // compilations) with this site instrumented, and it never fired; nor
        // did two hand-built contracts that put `substr` residue and two state
        // writes in the same arm. If that ordering ever changes, this says so.
        if (slot === null) {
          throw new Error(
            `branch reconcile for '${bindingName}': result slot ${i} of ${resultCount} is ` +
              `anonymous. Adopting it under the binding name would put that name on the ` +
              `stack map twice and make the deeper value unreachable. ` +
              `drainBranchPrivateResidue is supposed to have removed every unnamed slot ` +
              `before this point.`,
          );
        }
        this.stackMap.push(slot);
      }
      const resultNames: (string | null)[] = [];
      for (let i = 0; i < resultCount; i++) {
        resultNames.push(this.stackMap.peekAtDepth(i));
      }
      for (const name of resultNames) {
        if (name === null) continue;
        for (let d = resultCount; d < this.stackMap.depth; d++) {
          if (this.stackMap.peekAtDepth(d) === name) {
            this.emitOp({ op: 'push', value: BigInt(d) });
            this.stackMap.push(null);
            this.emitOp({ op: 'roll', depth: d });
            this.stackMap.pop();
            const rolled = this.stackMap.removeAtDepth(d);
            this.stackMap.push(rolled);
            this.emitOp({ op: 'drop' });
            this.stackMap.pop();
            postEndifDrops++;
            break;
          }
        }
      }
    } else if (thenCtx.stackMap.depth > this.stackMap.depth) {
      // Branches increased depth — check if both updated the same property.
      const thenTop = thenCtx.stackMap.peekAtDepth(0);
      const elseTop = elseCtx.stackMap.depth > 0 ? elseCtx.stackMap.peekAtDepth(0) : null;
      const isProperty = thenTop ? this._properties.some(p => p.name === thenTop) : false;
      if (isProperty && thenTop && thenTop === elseTop && thenTop !== bindingName && this.stackMap.has(thenTop)) {
        // Both branches did update_prop for the same property (e.g., turn flip).
        // The new value is on top of the actual stack. The old entry is stale.
        // Push the property name and physically remove the old entry.
        this.stackMap.push(thenTop);
        for (let d = 1; d < this.stackMap.depth; d++) {
          if (this.stackMap.peekAtDepth(d) === thenTop) {
            if (d === 1) {
              this.emitOp({ op: 'nip' });
              this.stackMap.removeAtDepth(1);
            } else {
              this.emitOp({ op: 'push', value: BigInt(d) });
              this.stackMap.push(null);
              this.emitOp({ op: 'roll', depth: d });
              this.stackMap.pop();
              const rolled = this.stackMap.removeAtDepth(d);
              this.stackMap.push(rolled);
              this.emitOp({ op: 'drop' });
              this.stackMap.pop();
            }
            postEndifDrops++;
            break;
          }
        }
      } else if (thenTop && !isProperty && elseBindings.length === 0 &&
                 thenTop !== bindingName && this.stackMap.has(thenTop)) {
        // If-without-else: the then-branch reassigned a local variable that
        // was PICKed (outer-protected), leaving a stale copy on the stack.
        // The new value is at TOS; the old copy is deeper. Push the local
        // name and remove the stale entry so subsequent references find the
        // correct (new) value.
        this.stackMap.push(thenTop);
        for (let d = 1; d < this.stackMap.depth; d++) {
          if (this.stackMap.peekAtDepth(d) === thenTop) {
            if (d === 1) {
              this.emitOp({ op: 'nip' });
              this.stackMap.removeAtDepth(1);
            } else {
              this.emitOp({ op: 'push', value: BigInt(d) });
              this.stackMap.push(null);
              this.emitOp({ op: 'roll', depth: d });
              this.stackMap.pop();
              const rolled = this.stackMap.removeAtDepth(d);
              this.stackMap.push(rolled);
              this.emitOp({ op: 'drop' });
              this.stackMap.pop();
            }
            postEndifDrops++;
            break;
          }
        }
      } else {
        refuseStaleFallbackAdopt();
        this.stackMap.push(bindingName);
      }
    } else if (elseCtx.stackMap.depth > this.stackMap.depth) {
      // The else-branch produced a value even though the then-branch didn't.
      refuseStaleFallbackAdopt();
      this.stackMap.push(bindingName);
    } else {
      // Neither branch increased depth beyond the (post-reconciliation) parent
      // depth. This is a void if (e.g., both branches end with assert or both
      // are empty). Don't push a phantom — there is no extra value on the
      // actual stack.
    }

    // Layer C — branch result-depth invariant.
    //
    // The stackMap is the compiler's ONLY model of the stack, so a stackMap
    // that names FEWER slots than the arms physically left is not detectable
    // anywhere downstream: every later operand silently resolves N slots off.
    // That single failure mode produced the whole 2026-08 branch/loop
    // miscompile family — wrong-but-accepted state continuations at best, and
    // scripts `Spend` rejects outright (locked funds) at worst.
    //
    // What must hold when `lowerIf` returns: the parent stackMap describes
    // exactly the physical stack. Both arms ended at `armDepth` (Layer B above
    // proves they agree), OP_ENDIF changes nothing, and the only physical
    // effect after it is the `postEndifDrops` stale-slot drops the reconcile
    // emitted. So:
    //
    //     this.stackMap.depth + postEndifDrops === armDepth
    //
    // The naive `this.stackMap.depth === armDepth` is WRONG — the reconcile
    // legitimately ROLL/DROPs stale slots out from under the results, which is
    // exactly what `postEndifDrops` counts.
    //
    // A failure here is always a codegen bug, never a user error, and is
    // reported as such. Emits no opcodes: byte-neutral by construction. Same
    // genre as Layer B (#99), added for the same reason.
    const armDepth = thenCtx.stackMap.depth;
    if (this.stackMap.depth + postEndifDrops !== armDepth) {
      throw new Error(
        `Internal codegen error: branch result depth mismatch — the parent ` +
        `stack model does not describe the physical stack after OP_ENDIF ` +
        `(stackMap depth ${this.stackMap.depth} + ${postEndifDrops} post-ENDIF ` +
        `drop(s) != arm depth ${armDepth}). The arms leave ` +
        `${armDepth - this.stackMap.depth - postEndifDrops} more physical slot(s) ` +
        `than the compiler recorded, so every later operand would resolve to the ` +
        `wrong slot and the script would be wrong or unspendable. ` +
        `binding='${bindingName}'.`,
      );
    }

    if (this.stackMap.depth > 0 && this.stackMap.peekAtDepth(0) === bindingName
      && (thenCtx.leavesSpanOutput() || elseCtx.leavesSpanOutput())) {
      this.spanOutputs.add(bindingName);
    }

    this.trackDepth();

    // Track max depth from sub-contexts
    if (thenCtx.maxDepth > this.maxDepth) {
      this.maxDepth = thenCtx.maxDepth;
    }
    if (elseCtx.maxDepth > this.maxDepth) {
      this.maxDepth = elseCtx.maxDepth;
    }
  }

  private *lowerLoopTask(
    _bindingName: string,
    count: number,
    body: ANFBinding[],
    _iterVar: string,
    start: bigint,
    step: 1 | -1,
    loopBindingIndex?: number,
    enclosingLastUses?: Map<string, number>,
  ): LowerTask {
    // Names (re)defined anywhere inside the loop body, nested branches
    // included. A name the body itself binds is NOT an outer ref —
    // reassigned locals (e.g. `off = off + ...` inside an if) flow through
    // lowerIf's branch-reassignment reconciliation, not through protection
    // here.
    const deepBodyBindingNames = collectDeepBindingNames(body);
    const bodyBindingNames = new Set(body.map(b => b.name));

    // Collect ALL outer-scope refs used anywhere in the body — including
    // refs that only occur inside nested if-branches (collectRefs recurses).
    // The previous top-level-only scan missed nested references: a const
    // defined before the loop and referenced only inside an if-branch was
    // consumed by the first iteration, making iteration 2 fail with
    // "Value 'X' not found on stack".
    const outerRefs = new Set<string>();
    for (const b of body) {
      for (const ref of collectRefs(b.value)) {
        if (ref !== _iterVar && !deepBodyBindingNames.has(ref)) {
          outerRefs.add(ref);
        }
      }
    }
    // An inlined helper's caller-scope reads are outer refs of the body too
    // (see extendLastUsesForHelpers): the next iteration reads them again.
    const helperUses = new Map<string, number>();
    this.extendLastUsesForHelpers(body, helperUses);
    for (const ref of helperUses.keys()) {
      if (ref !== _iterVar && !deepBodyBindingNames.has(ref)) outerRefs.add(ref);
    }

    // A local the body REBINDS and then READS again in the same iteration is
    // carried across iterations through the rebound slot, so it must survive
    // the body exactly like an outer ref. `deepBodyBindingNames` above
    // excludes it precisely because the body binds it — which is what made
    // the updated value consumable. See `collectLoopCarriedRebinds`.
    for (const name of collectLoopCarriedRebinds(body)) {
      if (name !== _iterVar) outerRefs.add(name);
    }

    // F-0032: the body's rebound locals whose value is still read once a lap
    // ends, by the next lap (`liveMid`) or after the last one (`liveFinal`).
    // What the enclosing scope reads is asked precisely: a read that comes
    // after a rebinding there does not see this loop's value.
    const flow = nameFlow(body);
    const enclosing = loopBindingIndex === undefined ? [] : this.currentBody;
    const after = nameFlow(enclosing.slice((loopBindingIndex ?? 0) + 1));
    const liveMid = new Set<string>();
    const liveFinal = new Set<string>();
    for (const n of deepBodyBindingNames) {
      if (n === _iterVar) continue;
      const readAfterLoop = after.readFirst.has(n) || (!after.alwaysBound.has(n) &&
        (this.liveAtEnd.has(n) || (enclosingLastUses?.get(n) ?? -1) >= enclosing.length));
      if (readAfterLoop) liveFinal.add(n);
      if (readAfterLoop || flow.readFirst.has(n)) liveMid.add(n);
    }
    const endOfMidLap = lastRebinds(liveMid, body);
    const endOfFinalLap = lastRebinds(liveFinal, body);
    const reaching = lastReadsReachingEnd(body);
    // A name `collectLoopCarriedRebinds` already protects keeps the slot each
    // rebinding shadows, as it always did. For the others the superseded slot
    // is dropped at the rebinding, so that a later `if` cannot pick a stale
    // copy. An arm goes on holding the name as often as its parent does: the
    // reconcile in `lowerIf` counts same-named slots.
    const dropSuperseded = new Map<string, number>();
    for (const n of reaching) {
      if (!outerRefs.has(n) && (liveFinal.has(n) || (count > 1 && liveMid.has(n)))) {
        dropSuperseded.set(n, Math.max(1, this.parentCounts.get(n) ?? 0));
      }
    }

    // F-081: an outer array_literal binding is metadata only — its ELEMENTS
    // are the stack slots. Protecting the array name protects nothing, so
    // the first iteration consumed the elements and the second failed with
    // "Value 't0' not found on stack". Protect the elements themselves.
    const outerArrays = new Map(this.arrayElements);
    for (const ref of [...outerRefs]) {
      const elems = outerArrays.get(ref);
      if (elems) for (const e of elems) outerRefs.add(e);
    }

    // Temporarily extend localBindings with body binding names so
    // @ref: to body-internal values can consume on last use.
    const prevLocalBindings = this.localBindings;
    this.localBindings = new Set([...this.localBindings, ...bodyBindingNames]);

    // Loops are unrolled at compile time. Repeat the body `count` times.
    for (let i = 0; i < count; i++) {
      // Push the iteration variable value (in case the loop body uses it).
      // Iteration `i` binds `start + i*step` (issue #121); zero-start
      // counting-up loops (start=0, step=1) reduce to `BigInt(i)`, preserving
      // the historical byte-for-byte lowering.
      // F-0165: slots already carrying the iterator's name belong to an
      // enclosing scope (an inlined helper's loop named like a caller local).
      const shadowed = this.stackMap.count(_iterVar);
      this.emitOp({ op: 'push', value: start + BigInt(i) * BigInt(step) });
      this.stackMap.push(_iterVar);

      const lastUses = computeLastUses(body, outerArrays);
      this.extendLastUsesForHelpers(body, lastUses);

      // Prevent outer-scope refs from being consumed by setting their
      // last-use beyond any body binding index:
      //  - in non-final iterations: always (the next iteration re-reads them);
      //  - in the FINAL iteration: when the enclosing scope still references
      //    them AFTER the loop. Previously the final iteration consumed
      //    every outer ref at its last body use, so a method param (or
      //    const) referenced after the loop was gone from the stack and was
      //    silently lowered to an OP_0/empty push — compilation succeeded,
      //    the env-based interpreter passed, but the emitted Script failed
      //    at runtime (silent interpreter <-> Script divergence).
      const isFinalIteration = i === count - 1;
      for (const refName of outerRefs) {
        const usedAfterLoop =
          enclosingLastUses !== undefined &&
          loopBindingIndex !== undefined &&
          (enclosingLastUses.get(refName) ?? -1) > loopBindingIndex;
        if (!isFinalIteration || usedAfterLoop) {
          lastUses.set(refName, body.length);
        }
      }
      const live = isFinalIteration ? liveFinal : liveMid;
      for (const n of reaching) if (live.has(n)) lastUses.set(n, body.length);
      const prevLiveAtEnd = this.liveAtEnd;
      this.liveAtEnd = isFinalIteration ? endOfFinalLap : endOfMidLap;

      // F-259: each body binding's ops carry that binding's own location (a
      // binding without one keeps the loop's). The iteration-variable push
      // above and the cleanup below stay on the loop's location.
      const loopLoc = this.currentSourceLoc;
      for (let j = 0; j < body.length; j++) {
        this.currentSourceLoc = body[j]!.sourceLoc ?? loopLoc;
        this.currentBody = body;
        yield this.lowerBindingTask(body[j]!, j, lastUses);
        this.refuseUnreadResult(body[j]!, lastUses);
        this.dropRebindPredecessors(body[j]!.name); // F-0130
        this.dropSupersededSlots(body[j]!.name, dropSuperseded.get(body[j]!.name)); // F-0032
        this.currentSourceLoc = loopLoc;
      }

      this.liveAtEnd = prevLiveAtEnd;

      // Clean up the iteration variable if it was not consumed by the body.
      // The body may not reference _iterVar at all, leaving it on the stack.
      //
      // R-186 / R-292: it is not always on TOP when that happens. A body whose
      // last binding LEAVES a value — the accumulator `sum = sum + x`, which
      // rebinds `sum` in place and ends holding it — buries the iteration
      // variable one slot down. Dropping only at depth 0 left one slot behind
      // per iteration: correct output (the model tracks the residue, and the
      // public-method epilogue nips it) at a cost of one stack item and one
      // OP_NIP per iteration, until the leak alone crossed MAX_STACK_DEPTH and
      // the compiler refused a contract with a working set of three.
      //
      // Removing it wherever it sits is the same operation
      // `drainBranchPrivateResidue` performs, spelled the same way, so the two
      // stay comparable: OP_NIP at depth 1, ROLL-to-top then OP_DROP below that.
      //
      // F-0165: inside an inlined helper, only when the body left the
      // iterator's OWN slot. A name lookup alone also finds an enclosing slot
      // of the same name — the caller's local — and dropped it once the body
      // had consumed the iterator: the caller's live value was gone and a dead
      // residue answered its later reads (script accepts what the source
      // rejects), or a later read was refused. The iterator is pushed above
      // every such slot and every lookup of the name resolves to it while it
      // lives, so when the count exceeds `shadowed` the shallowest match is the
      // iterator. With no collision `shadowed` is 0: the old condition.
      // Outside a helper the name test is kept as it was: the frontend
      // alpha-renames a same-method collision (N-046), so only hand-built
      // `--ir` reaches one, and its pinned bytes (F-0092) stay put.
      const ownSlotLeft = this.inInlinedHelper
        ? this.stackMap.count(_iterVar) > shadowed
        : this.stackMap.has(_iterVar);
      if (ownSlotLeft) {
        const depth = this.stackMap.findDepth(_iterVar);
        if (depth === 0) {
          this.emitOp({ op: 'drop' });
          this.stackMap.pop();
        } else if (depth === 1) {
          this.emitOp({ op: 'nip' });
          this.stackMap.removeAtDepth(1);
        } else {
          this.emitOp({ op: 'push', value: BigInt(depth) });
          this.stackMap.push(null);
          this.emitOp({ op: 'roll', depth });
          this.stackMap.pop();
          const rolled = this.stackMap.removeAtDepth(depth);
          this.stackMap.push(rolled);
          this.emitOp({ op: 'drop' });
          this.stackMap.pop();
        }
      }
    }
    // Restore localBindings
    this.localBindings = prevLocalBindings;
    // Note: loops are statements, not expressions — they don't produce a
    // physical stack value. Do NOT push a dummy stackMap entry, as it would
    // desync the stackMap depth from the physical stack.
  }

  private lowerAssert(
    value: string,
    bindingIndex: number,
    lastUses: Map<string, number>,
    terminal = false,
  ): void {
    const isLast = this.isLastUse(value, bindingIndex, lastUses);
    this.bringToTop(value, isLast);
    if (terminal) {
      // Terminal assert: leave value on stack for Bitcoin Script's
      // final truthiness check (no OP_VERIFY).
    } else {
      this.stackMap.pop();
      this.emitOp({ op: 'opcode', code: 'OP_VERIFY' });
    }
    this.trackDepth();
  }

  private lowerUpdateProp(
    propName: string,
    value: string,
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    const isLast = this.isLastUse(value, bindingIndex, lastUses);
    this.bringToTop(value, isLast);

    // The value is now on top; rename it to the property name so that
    // subsequent load_prop can find the updated value.
    this.stackMap.pop();
    this.stackMap.push(propName);

    // When NOT inside an if-branch, remove the old property entry from
    // the stack. After liftBranchUpdateProps transforms conditional
    // property updates into flat if-expressions + top-level update_prop,
    // the old value is dead and must be removed to keep stack depth correct.
    // Inside branches, the old value is kept for lowerIf's same-property
    // detection to handle correctly.
    if (!this._insideBranch) {
      for (let d = 1; d < this.stackMap.depth; d++) {
        if (this.stackMap.peekAtDepth(d) === propName) {
          if (d === 1) {
            this.emitOp({ op: 'nip' });
            this.stackMap.removeAtDepth(1);
          } else {
            this.emitOp({ op: 'push', value: BigInt(d) });
            this.stackMap.push(null);
            this.emitOp({ op: 'roll', depth: d });
            this.stackMap.pop();
            const rolled = this.stackMap.removeAtDepth(d);
            this.stackMap.push(rolled);
            this.emitOp({ op: 'drop' });
            this.stackMap.pop();
          }
          break;
        }
      }
    }

    this.trackDepth();
  }

  private lowerGetStateScript(bindingName: string, value?: ANFValue): void {
    // Emit state serialization: concatenate all non-readonly properties.
    // For bigint properties, use OP_NUM2BIN with 8-byte width to convert
    // to fixed-width byte representation before concatenation.
    // For boolean properties, use OP_NUM2BIN with 1-byte width.
    // Byte-typed properties (ByteString, PubKey, Sig, Sha256, etc.) are
    // already byte sequences and used as-is.
    const stateProps = this._properties.filter(p => !p.readonly);

    if (stateProps.length === 0) {
      // No state — push empty byte string
      this.emitOp({ op: 'push', value: new Uint8Array(0) });
      this.stackMap.push(bindingName);
      return;
    }

    // Bring each state property to the top and concatenate.
    // F-0048: a slot is consumed only when nothing after this call reads the
    // property (see `consumableStateProps`). That is always the case for the
    // auto-injected continuation, the last reader, so its bytes are
    // unchanged. A user call followed by a read copies instead: consuming it
    // made every later `this.<field>` read fall back to the deploy-time
    // placeholder and the continuation to a literal 0.
    const consumable = value !== undefined ? getStateScriptConsumable.get(value) : undefined;
    let first = true;
    for (const prop of stateProps) {
      if (this.stackMap.has(prop.name)) {
        this.bringToTop(prop.name, consumable?.has(prop.name) ?? false);
      } else if (prop.initialValue !== undefined) {
        this.pushValue(prop.initialValue);
        this.stackMap.push(null);
      } else {
        this.emitOp({ op: 'push', value: 0n });
        this.stackMap.push(null);
      }

      // N-045: a fixed-width byte value must have its declared width.
      this.emitFixedWidthCheck(prop.type);

      // Convert numeric/boolean values to fixed-width bytes via OP_NUM2BIN.
      // RabinSig / RabinPubKey are bigint aliases and share the 8-byte layout.
      if (prop.type === 'bigint' || prop.type === 'RabinSig' || prop.type === 'RabinPubKey') {
        this.emitOp({ op: 'push', value: 8n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
        this.stackMap.pop(); // pop the width
        // The value on top is now the 8-byte representation
      } else if (prop.type === 'boolean') {
        this.emitOp({ op: 'push', value: 1n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
        this.stackMap.pop(); // pop the width
      } else if (isVariableLengthStateType(prop.type)) {
        // Prepend push-data length prefix (matching SDK format).
        // MUST be the same set `lowerDeserializeState` decodes, or the
        // continuation this method builds cannot be read by the next spend.
        this.emitPushDataEncode();
      }
      // For the fixed-width byte types (PubKey, Sha256, Ripemd160, Addr,
      // Point, P256Point, P384Point), no conversion needed — they are already
      // fixed-width byte strings.

      if (!first) {
        // Concatenate with previous
        this.stackMap.pop();
        this.stackMap.pop();
        this.emitOp({ op: 'opcode', code: 'OP_CAT' });
        this.stackMap.push(null);
      }
      first = false;
    }

    // Rename top to binding name
    this.stackMap.pop();
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * computeStateOutputHash(preimage, stateBytes) — builds the full BIP-143
   * output serialization for a single-output stateful continuation:
   *   amount(8LE) + varint(scriptLen) + codePart + OP_RETURN + stateBytes
   * then returns hash256 of the result.
   *
   * Uses _codePart implicit parameter for the code portion and extracts
   * the amount from the preimage's scriptCode field.
   */
  private lowerComputeStateOutputHash(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    const preimageRef = args[0]!;
    const stateBytesRef = args[1]!;

    // Bring stateBytes to stack first.
    const stateConsume = this.operandConsume(
      stateBytesRef, [preimageRef, stateBytesRef], bindingIndex, lastUses);
    this.bringToTop(stateBytesRef, stateConsume);

    // Extract amount from preimage for the continuation output.
    // We still need the amount from the current UTXO. Extract from preimage:
    // BIP-143 preimage has amount at offset (104 + varint + scriptLen).
    // Since the varint+scriptCode length varies, use end-relative:
    // Last 44 bytes = nSeq(4) + hashOutputs(32) + nLocktime(4) + sighashType(4).
    // Amount(8) is right before that.
    const preConsume = this.operandConsume(
      preimageRef, [preimageRef, stateBytesRef], bindingIndex, lastUses);
    this.bringToTop(preimageRef, preConsume);

    // Extract amount: last 52 bytes, take 8 bytes at offset 0.
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: BigInt(BIP143_TAIL_WITH_AMOUNT_BYTES) }); // 8 (amount) + 44 (tail)
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SUB' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [prefix, amountAndTail]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null); // prefix
    this.stackMap.push(null); // amountAndTail
    this.emitOp({ op: 'nip' }); // drop prefix
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 8n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [amount(8), tail(44)]
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null); // amount
    this.stackMap.push(null); // tail
    this.emitOp({ op: 'drop' }); // drop tail
    this.stackMap.pop();
    // --- Stack: [..., stateBytes, amount(8LE)] ---

    // Save amount to altstack
    this.emitOp({ op: 'opcode', code: 'OP_TOALTSTACK' });
    this.stackMap.pop();

    // Bring _codePart to top (PICK — never consume, reused across outputs)
    this.bringToTop('_codePart', false);
    // --- Stack: [..., stateBytes, codePart] ---

    // Append OP_RETURN + stateBytes. F-0052: the separator only when there
    // is a state section (as lowerAddOutput, R-010): with zero mutable
    // properties the deployed script is the bare code part.
    if (this.hasStateSection()) {
      this.emitOp({ op: 'push', value: new Uint8Array([0x6a]) });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_CAT' });
      this.stackMap.pop();
      this.stackMap.pop();
      this.stackMap.push(null);
    }
    // --- Stack: [..., stateBytes, codePart(+OP_RETURN when stateful)] ---

    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    // --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

    // Compute varint prefix for script length
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    this.stackMap.push(null);
    this.emitVarintEncoding();

    // Prepend varint to script
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.push(null);
    // --- Stack: [..., varint+script] ---

    // Prepend amount from altstack
    this.emitOp({ op: 'opcode', code: 'OP_FROMALTSTACK' });
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    // --- Stack: [..., amount+varint+script] ---

    // Hash with SHA256d
    this.emitOp({ op: 'opcode', code: 'OP_HASH256' });

    this.stackMap.pop();
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * computeStateOutput(preimage, stateBytes) — same as computeStateOutputHash
   * but returns raw output bytes WITHOUT the final hash. This allows the caller
   * to concatenate additional outputs (e.g., change output) before hashing.
   */
  private lowerComputeStateOutput(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    // computeStateOutput(preimage, stateBytes, newAmount)
    // Builds the continuation output using _newAmount instead of sourceSatoshis.
    // Uses _codePart implicit parameter instead of extracting from preimage.

    const preimageRef = args[0]!;
    const stateBytesRef = args[1]!;
    const newAmountRef = args[2]!;

    const csoOperands = [preimageRef, stateBytesRef, newAmountRef];

    // Consume preimage ref (no longer needed — we use _codePart and _newAmount).
    const preConsume = this.operandConsume(preimageRef, csoOperands, bindingIndex, lastUses);
    this.bringToTop(preimageRef, preConsume);
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();

    // Step 1: Convert _newAmount to 8-byte LE and save to altstack.
    const amountConsume = this.operandConsume(newAmountRef, csoOperands, bindingIndex, lastUses);
    this.bringToTop(newAmountRef, amountConsume);
    this.emitOp({ op: 'push', value: 8n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_TOALTSTACK' });
    this.stackMap.pop();

    // Step 2: Bring stateBytes to stack.
    const stateConsume = this.operandConsume(stateBytesRef, csoOperands, bindingIndex, lastUses);
    this.bringToTop(stateBytesRef, stateConsume);

    // Step 3: Bring _codePart to top (PICK — never consume, reused across outputs)
    this.bringToTop('_codePart', false);
    // --- Stack: [..., stateBytes, codePart] ---

    // Step 4: Append OP_RETURN + stateBytes. F-0052: the separator only
    // when there is a state section (as lowerAddOutput, R-010).
    if (this.hasStateSection()) {
      this.emitOp({ op: 'push', value: new Uint8Array([0x6a]) });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_CAT' });
      this.stackMap.pop();
      this.stackMap.pop();
      this.stackMap.push(null);
    }
    // --- Stack: [..., stateBytes, codePart(+OP_RETURN when stateful)] ---

    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);
    // --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

    // Step 5: Compute varint prefix for script length
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    this.stackMap.push(null);
    this.emitVarintEncoding();

    // Prepend varint to script
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.push(null);
    // --- Stack: [..., varint+script] ---

    // Step 6: Prepend _newAmount (8-byte LE) from altstack.
    this.emitOp({ op: 'opcode', code: 'OP_FROMALTSTACK' });
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    // --- Stack: [..., amount(8LE)+varint+script] --- (NO hash)

    this.stackMap.pop();
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * buildChangeOutput(pkh, amount) — builds a P2PKH output serialization:
   *   amount(8LE) + 0x19 + 76a914 <pkh:20bytes> 88ac
   * Total: 34 bytes (8 + 1 + 25).
   */
  private lowerBuildChangeOutput(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    const pkhRef = args[0]!;
    const amountRef = args[1]!;

    // Step 1: Build the P2PKH locking script with length prefix.
    // Push prefix: varint(25) + OP_DUP + OP_HASH160 + OP_PUSHBYTES_20 = 0x1976a914
    this.emitOp({ op: 'push', value: new Uint8Array([0x19, 0x76, 0xa9, 0x14]) });
    this.stackMap.push(null);

    // Push the 20-byte PKH
    const pkhConsume = this.operandConsume(pkhRef, [pkhRef, amountRef], bindingIndex, lastUses);
    this.bringToTop(pkhRef, pkhConsume);
    // CAT: prefix || pkh
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);

    // Push suffix: OP_EQUALVERIFY + OP_CHECKSIG = 0x88ac
    this.emitOp({ op: 'push', value: new Uint8Array([0x88, 0xac]) });
    this.stackMap.push(null);
    // CAT: (prefix || pkh) || suffix
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    // --- Stack: [..., 0x1976a914{pkh}88ac] ---

    // Step 2: Prepend amount as 8-byte LE.
    const amountConsume = this.operandConsume(amountRef, [pkhRef, amountRef], bindingIndex, lastUses);
    this.bringToTop(amountRef, amountConsume);
    this.emitOp({ op: 'push', value: 8n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
    this.stackMap.pop(); // pop width
    // Stack: [..., script, amount(8LE)]
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    // Stack: [..., amount(8LE), script]
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    // --- Stack: [..., amount(8LE)+0x1976a914{pkh}88ac] ---

    this.stackMap.pop();
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private lowerAddOutput(
    bindingName: string,
    satoshis: string,
    stateValues: string[],
    _preimage: string,
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    // Build a full BIP-143 output serialization:
    //   amount(8LE) + varint(scriptLen) + codePart + OP_RETURN + stateBytes
    // Uses _codePart implicit parameter (passed by SDK) instead of extracting
    // codePart from the preimage. This is simpler and works with OP_CODESEPARATOR.

    const stateProps = this._properties.filter(p => !p.readonly);
    const outputOperands = [satoshis, ...stateValues];

    // Step 1: Bring _codePart to top (PICK — never consume, reused across outputs)
    this.bringToTop('_codePart', false);
    // --- Stack: [..., codePart] ---

    // Step 2: Append OP_RETURN byte (0x6a) — but ONLY when there is a state
    // section for it to separate. R-010: a StatefulSmartContract with zero
    // mutable properties has no state fields at all, so the SDK's
    // `getLockingScript()` emits the bare code and stops. Appending a
    // separator here would make the continuation output one byte longer than
    // the script the SDK deploys, and clause 8a of the next spend's code-part
    // authentication would then pin a state section that does not exist.
    if (stateProps.length > 0) {
      this.emitOp({ op: 'push', value: new Uint8Array([0x6a]) });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_CAT' });
      this.stackMap.pop();
      this.stackMap.pop();
      this.stackMap.push(null);
    }
    // --- Stack: [..., codePart(+OP_RETURN when stateful)] ---

    // Step 3: Serialize each state value and concatenate.
    for (let i = 0; i < stateValues.length && i < stateProps.length; i++) {
      const valueRef = stateValues[i]!;
      const prop = stateProps[i]!;

      const consume = this.operandConsume(valueRef, outputOperands, bindingIndex, lastUses);
      this.bringToTop(valueRef, consume);

      // N-045: a fixed-width byte value must have its declared width.
      this.emitFixedWidthCheck(prop.type);

      // Convert numeric/boolean values to fixed-width bytes.
      // RabinSig / RabinPubKey are bigint aliases and share the 8-byte layout.
      if (prop.type === 'bigint' || prop.type === 'RabinSig' || prop.type === 'RabinPubKey') {
        this.emitOp({ op: 'push', value: 8n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
        this.stackMap.pop();
      } else if (prop.type === 'boolean') {
        this.emitOp({ op: 'push', value: 1n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
        this.stackMap.pop();
      } else if (isVariableLengthStateType(prop.type)) {
        // Prepend push-data length prefix (matching SDK format).
        // MUST be the same set `lowerDeserializeState` decodes.
        this.emitPushDataEncode();
      }
      // The fixed-width byte types (PubKey, Sha256, Ripemd160, Addr, Point,
      // P256Point, P384Point) are used as-is.

      // Concatenate with accumulator
      this.stackMap.pop();
      this.stackMap.pop();
      this.emitOp({ op: 'opcode', code: 'OP_CAT' });
      this.stackMap.push(null);
    }
    // --- Stack: [..., codePart+OP_RETURN+stateBytes] ---

    // Step 4: Compute varint prefix for the full script length.
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' }); // [script, len]
    this.stackMap.push(null);
    this.emitVarintEncoding();
    // --- Stack: [..., script, varint] ---

    // Step 5: Prepend varint to script: SWAP CAT
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.push(null);
    // --- Stack: [..., varint+script] ---

    // Step 6: Prepend satoshis as 8-byte LE.
    const satoshisConsume = this.operandConsume(satoshis, outputOperands, bindingIndex, lastUses);
    this.bringToTop(satoshis, satoshisConsume);
    this.emitOp({ op: 'push', value: 8n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
    this.stackMap.pop(); // pop the width
    // Stack: [..., varint+script, satoshis(8LE)]
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // satoshis || varint+script
    this.stackMap.push(null);
    // --- Stack: [..., amount(8LE)+varint+scriptPubKey] ---

    // Rename top to binding name
    this.stackMap.pop();
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * add_raw_output(satoshis, scriptBytes) — builds a raw output serialization:
   *   amount(8LE) + varint(scriptLen) + scriptBytes
   * The scriptBytes are used as-is (no codePart/state insertion).
   */
  private lowerAddRawOutput(
    bindingName: string,
    satoshis: string,
    scriptBytes: string,
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    // Step 1: Bring scriptBytes to top
    const scriptConsume = this.operandConsume(
      scriptBytes, [satoshis, scriptBytes], bindingIndex, lastUses);
    this.bringToTop(scriptBytes, scriptConsume);

    // Step 2: Compute varint prefix for script length
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' }); // [script, len]
    this.stackMap.push(null);
    this.emitVarintEncoding();
    // --- Stack: [..., script, varint] ---

    // Step 3: Prepend varint to script: SWAP CAT
    this.emitOp({ op: 'swap' }); // [varint, script]
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // [varint+script]
    this.stackMap.push(null);

    // Step 4: Prepend satoshis as 8-byte LE
    const satConsume = this.operandConsume(
      satoshis, [satoshis, scriptBytes], bindingIndex, lastUses);
    this.bringToTop(satoshis, satConsume);
    this.emitOp({ op: 'push', value: 8n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUM2BIN' });
    this.stackMap.pop(); // pop width
    // Stack: [..., varint+script, satoshis(8LE)]
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' }); // satoshis || varint+script
    this.stackMap.push(null);

    // Rename top to binding name
    this.stackMap.pop();
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * deserialize_state(preimage) — extracts mutable property values from the
   * BIP-143 preimage's scriptCode field. The state is stored as the last
   * `stateLen` bytes of the scriptCode (after OP_RETURN).
   *
   * For each mutable property, the value is extracted, converted to the
   * correct type (BIN2NUM for bigint/boolean), and pushed onto the stack
   * with the property name in the stackMap. This allows `load_prop` to
   * find the deserialized values instead of using hardcoded initial values.
   */
  private lowerDeserializeState(
    preimageRef: string,
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    const stateProps = this._properties.filter(p => !p.readonly);
    if (stateProps.length === 0) return;

    // Compute state layout — use -1 as sentinel for variable-length (ByteString)
    const propSizes: number[] = [];
    let hasVariableLength = false;
    for (const prop of stateProps) {
      switch (prop.type) {
        case 'bigint': propSizes.push(8); break;
        // RabinSig / RabinPubKey are bigint aliases — same 8-byte layout.
        case 'RabinSig':
        case 'RabinPubKey': propSizes.push(8); break;
        case 'boolean': propSizes.push(1); break;
        case 'PubKey': propSizes.push(33); break;
        case 'Addr': propSizes.push(20); break;
        // Ripemd160 is 20 bytes (same underlying shape as Addr).
        case 'Ripemd160': propSizes.push(20); break;
        case 'Sha256': propSizes.push(32); break;
        case 'Point': propSizes.push(64); break;
        // P-256 point: x[32] || y[32] = 64 bytes (same shape as Point).
        case 'P256Point': propSizes.push(64); break;
        // P-384 point: x[48] || y[48] = 96 bytes.
        case 'P384Point': propSizes.push(96); break;
        // Push-data framed — the length is not known until runtime. Sig and
        // SigHashPreimage share ByteString's framing (see
        // `isVariableLengthStateType`); `02-validate.ts` permits both as state
        // property types, and omitting them here made the TS tier the only one
        // of seven that could not compile such a contract at all.
        case 'ByteString':
        case 'Sig':
        case 'SigHashPreimage': propSizes.push(-1); hasVariableLength = true; break;
        default:
          throw new Error(`deserialize_state: unsupported type '${prop.type}' for '${prop.name}'`);
      }
    }

    // Bring preimage to top (copy — don't consume, it's needed later)
    const isLast = this.isLastUse(preimageRef, bindingIndex, lastUses);
    this.bringToTop(preimageRef, isLast);

    // Extract state bytes from preimage's scriptCode:
    // 1. Skip first 104 bytes (header), drop prefix
    this.emitOp({ op: 'push', value: 104n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null); this.stackMap.push(null);
    this.emitOp({ op: 'nip' }); // drop header
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);

    // 2. Drop tail 44 bytes (nSequence + hashOutputs + nLocktime + sighashType)
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 44n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SUB' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null); this.stackMap.push(null);
    this.emitOp({ op: 'drop' }); // drop tail
    this.stackMap.pop();

    // 3. Drop amount (last 8 bytes)
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: 8n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SUB' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null); this.stackMap.push(null);
    this.emitOp({ op: 'drop' }); // drop amount
    this.stackMap.pop();

    if (!hasVariableLength) {
      // All fields fixed-size — existing code path (backward compatible)
      const stateLen = propSizes.reduce((a, b) => a + b, 0);

      // Now we have varint + scriptCode on the stack.
      // 4. Extract last stateLen bytes (the state section, including OP_RETURN prefix byte)
      this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
      this.stackMap.push(null);
      this.emitOp({ op: 'push', value: BigInt(stateLen) });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_SUB' });
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null); this.stackMap.push(null);
      this.emitOp({ op: 'nip' }); // drop codePart+varint+OP_RETURN, keep state
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null); // state bytes on top

      // 5. Split state bytes into individual property values
      this.splitFixedStateFields(stateProps, propSizes);
    } else if (!this.stackMap.has('_codePart')) {
      // Variable-length state but _codePart is not available (terminal method).
      // Skip deserialization entirely — the method body doesn't use mutable state.
      // Drop the varint+scriptCode from the stack.
      this.emitOp({ op: 'drop' });
      this.stackMap.pop();
    } else {
      // Variable-length path: ByteString fields present. We need _codePart
      // to compute the state offset at runtime.
      //
      // After steps 1-3 we have [varint || scriptCode] on the stack and
      // need to strip the BIP-143 scriptCode varint prefix:
      //   length < 0xfd:        1 byte
      //   length <= 0xffff:     0xfd + 2 bytes LE  (3 bytes)
      //   length <= 0xffffffff: 0xfe + 4 bytes LE  (5 bytes)
      //   otherwise:            0xff + 8 bytes LE  (9 bytes)
      //
      // We must support all four shapes; stripping only 1- and 3-byte
      // varints corrupts state extraction for scripts whose scriptCode
      // exceeds 65,535 bytes (e.g. embedded BN254 verifiers) and
      // surfaces as `Invalid OP_SPLIT range` on regtest.
      this.emitStripScriptCodeVarint();

      // Compute skip to state in scriptCode.
      // scriptCode = postSepCode + 0x6a + state
      // skip = len(postSepCode) + 1 = SIZE(_codePart) - codeSepIdx
      // We use push_codesep_index (filled in by the emitter) to get codeSepIdx.

      // 4a. Compute skip = SIZE(_codePart) - codeSepIdx
      this.bringToTop('_codePart', false); // PICK _codePart
      this.emitOp({ op: 'opcode', code: 'OP_SIZE' }); // [scriptCode, _codePart, SIZE(_codePart)]
      this.stackMap.push(null);
      this.emitOp({ op: 'nip' }); // [scriptCode, SIZE(_codePart)]  — drop _codePart copy, keep size
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null);
      // Push codeSepIndex — the emitter fills in the actual value
      this.emitOp({ op: 'push_codesep_index' });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_SUB' }); // skip = SIZE(_codePart) - codeSepIdx
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null);
      // Stack: [..., scriptCode, skip]

      // 4b. Split scriptCode at skip to get state
      this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [prefix, state]
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null); // prefix (postSepCode + 0x6a)
      this.stackMap.push(null); // state
      this.emitOp({ op: 'nip' }); // drop prefix, keep state
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null); // state bytes on top

      // 5. Parse state fields left-to-right
      // Fixed-size: push(SIZE) OP_SPLIT OP_SWAP [OP_BIN2NUM] OP_SWAP
      // ByteString: push-data decode (variable-length prefix)
      if (stateProps.length === 1) {
        const prop = stateProps[0]!;
        if (isVariableLengthStateType(prop.type)) {
          // Single variable-length field: decode push-data prefix; the
          // remainder MUST be empty (exact consumption, N-044).
          this.emitPushDataDecode(); // [..., data, remaining]
          this.emitAssertStateConsumed(); // [..., data]
        } else if (prop.type === 'bigint' || prop.type === 'boolean' || prop.type === 'RabinSig' || prop.type === 'RabinPubKey') {
          this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
        }
        // Other byte types need no conversion
        this.stackMap.pop();
        this.stackMap.push(prop.name);
      } else {
        // Multiple properties — parse left-to-right
        for (let i = 0; i < stateProps.length; i++) {
          const prop = stateProps[i]!;

          if (i < stateProps.length - 1) {
            if (isVariableLengthStateType(prop.type)) {
              // Variable-length: decode push-data prefix, extract data
              // Stack: [..., remaining_state]
              this.emitPushDataDecode(); // [..., data, rest]
              // data is the property value, rest continues
              // Name the property (at depth 1)
              this.stackMap.pop(); this.stackMap.pop();
              this.stackMap.push(prop.name);
              this.stackMap.push(null); // rest on top
            } else {
              // Fixed-size field: split at known size
              const size = propSizes[i]!;
              this.emitOp({ op: 'push', value: BigInt(size) });
              this.stackMap.push(null);
              this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
              this.stackMap.pop(); this.stackMap.pop();
              this.stackMap.push(null); this.stackMap.push(null);
              // Swap to bring property bytes on top
              this.emitOp({ op: 'swap' });
              this.stackMap.swap();
              if (prop.type === 'bigint' || prop.type === 'boolean' || prop.type === 'RabinSig' || prop.type === 'RabinPubKey') {
                this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
              }
              // Swap back so rest is on top for next iteration
              this.emitOp({ op: 'swap' });
              this.stackMap.swap();
              this.stackMap.pop(); this.stackMap.pop();
              this.stackMap.push(prop.name);
              this.stackMap.push(null);
            }
          } else {
            // Last property — it must consume the state section exactly
            // (N-044): a trailing byte fails the script instead of being
            // folded into (or silently dropped after) the last field.
            if (isVariableLengthStateType(prop.type)) {
              this.emitPushDataDecode(); // [..., data, remaining]
              this.emitAssertStateConsumed(); // [..., data]
            } else {
              this.emitOp({ op: 'push', value: BigInt(propSizes[i]!) });
              this.stackMap.push(null);
              this.emitOp({ op: 'opcode', code: 'OP_SPLIT' }); // [..., field, rest]
              this.stackMap.pop(); this.stackMap.pop();
              this.stackMap.push(null); this.stackMap.push(null);
              this.emitAssertStateConsumed(); // [..., field]
              if (prop.type === 'bigint' || prop.type === 'boolean' || prop.type === 'RabinSig' || prop.type === 'RabinPubKey') {
                this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
              }
            }
            this.stackMap.pop();
            this.stackMap.push(prop.name);
          }
        }
      }
    }

    this.trackDepth();
  }

  /**
   * Split fixed-size state fields from the state bytes already on top of stack.
   * Used by lowerDeserializeState for the all-fixed-size case.
   */
  private splitFixedStateFields(stateProps: ANFProperty[], propSizes: number[]): void {
    if (stateProps.length === 1) {
      const prop = stateProps[0]!;
      if (prop.type === 'bigint' || prop.type === 'boolean' || prop.type === 'RabinSig' || prop.type === 'RabinPubKey') {
        this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
      }
      this.stackMap.pop();
      this.stackMap.push(prop.name);
    } else {
      for (let i = 0; i < stateProps.length; i++) {
        const prop = stateProps[i]!;
        const size = propSizes[i]!;

        if (i < stateProps.length - 1) {
          this.emitOp({ op: 'push', value: BigInt(size) });
          this.stackMap.push(null);
          this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
          this.stackMap.pop();
          this.stackMap.pop();
          this.stackMap.push(null);
          this.stackMap.push(null);
          this.emitOp({ op: 'swap' });
          this.stackMap.swap();
          if (prop.type === 'bigint' || prop.type === 'boolean' || prop.type === 'RabinSig' || prop.type === 'RabinPubKey') {
            this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
          }
          this.emitOp({ op: 'swap' });
          this.stackMap.swap();
          this.stackMap.pop();
          this.stackMap.pop();
          this.stackMap.push(prop.name);
          this.stackMap.push(null);
        } else {
          if (prop.type === 'bigint' || prop.type === 'boolean' || prop.type === 'RabinSig' || prop.type === 'RabinPubKey') {
            this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
          }
          this.stackMap.pop();
          this.stackMap.push(prop.name);
        }
      }
    }
  }

  /**
   * Strip the BIP-143 scriptCode varint length prefix.
   *
   *   [..., varint || scriptCode]  ->  [..., scriptCode]
   *
   * All four varint shapes must be handled; stripping only the 1- and 3-byte
   * forms corrupts extraction for scripts whose scriptCode exceeds 65,535
   * bytes (e.g. embedded BN254 verifiers) and surfaces as
   * `Invalid OP_SPLIT range` on regtest.
   */
  /**
   * Convert the 4-byte little-endian field on top of the stack to an UNSIGNED
   * script number.
   *
   * `nVersion`, `nSequence`, `nLockTime` and the trailing sighash type are all
   * unsigned 32-bit wire fields, but a Bitcoin script number is sign-magnitude:
   * the high bit of the LAST byte is the sign. A bare `OP_BIN2NUM` therefore
   * reads `feffffff` (`0xfffffffe`, the SDK's non-final default) as
   * -2147483646 and `ffffffff` (the finality sentinel) as -2147483647, which
   * makes `extractSequence(p) < 0xffffffffn` true for the exact value it exists
   * to exclude (W1 / FinalCountdown).
   *
   * Appending a zero byte before `OP_BIN2NUM` makes the value a five-byte
   * non-negative number, so the whole 0..2^32-1 range reads as itself. Same
   * trick `emitStripScriptCodeVarint` already uses for `0xfd`/`0xfe`/`0xff`.
   *
   * Consumes the 4-byte string, leaves one number. Caller keeps the stack-map
   * slot count unchanged.
   */
  private emitUnsignedBin2Num(): void {
    this.emitOp({ op: 'push', value: new Uint8Array([0]) });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
  }

  private emitStripScriptCodeVarint(): void {
    this.emitOp({ op: 'push', value: 1n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null); // firstByte
    this.stackMap.push(null); // rest
    this.emitOp({ op: 'swap' }); // [rest, firstByte]
    this.stackMap.swap();
    // Zero-pad firstByte before BIN2NUM so 0xfd/0xfe/0xff aren't read
    // as negative script numbers.
    this.emitOp({ op: 'push', value: new Uint8Array([0]) });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
    // Stack: [..., rest, fb_num]

    // emitDropMoreVarintBytes drops `n` more varint bytes from the top
    // of stack `rest`. [..., rest] -> [..., rest_minus_n].
    const emitDropMoreVarintBytes = (n: bigint): void => {
      this.emitOp({ op: 'push', value: n });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null); this.stackMap.push(null);
      this.emitOp({ op: 'nip' });
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null);
    };

    // IF fb_num < 253: 1-byte varint, drop fb_num.
    this.emitOp({ op: 'dup' });
    this.stackMap.dup();
    this.emitOp({ op: 'push', value: 253n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop();
    const smAt1ByteIf = this.stackMap.clone();
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAt1ByteIf.clone();
    // ELSE: fb_num >= 253. Check 0xfe (5-byte varint) next.
    this.emitOp({ op: 'dup' });
    this.stackMap.dup();
    this.emitOp({ op: 'push', value: 254n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUMEQUAL' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop();
    const smAtFEIf = this.stackMap.clone();
    // THEN: 5-byte varint (0xfe + 4 bytes LE).
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    emitDropMoreVarintBytes(4n);
    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAtFEIf.clone();
    // ELSE: fb_num != 254. Check 0xff (9-byte varint) next.
    this.emitOp({ op: 'dup' });
    this.stackMap.dup();
    this.emitOp({ op: 'push', value: 255n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_NUMEQUAL' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_IF' });
    this.stackMap.pop();
    const smAtFFIf = this.stackMap.clone();
    // THEN: 9-byte varint (0xff + 8 bytes LE).
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    emitDropMoreVarintBytes(8n);
    this.emitOp({ op: 'opcode', code: 'OP_ELSE' });
    this.stackMap = smAtFFIf.clone();
    // ELSE: fb_num must be 253 (0xfd) — 3-byte varint.
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    emitDropMoreVarintBytes(2n);
    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    this.emitOp({ op: 'opcode', code: 'OP_ENDIF' });
    // --- Stack: [..., scriptCode] ---
  }

  /**
   * Whether the deployed locking script carries a trailing
   * `OP_RETURN || state` section at all.
   *
   * R-010: this is NOT the same question as "is the state section empty".
   * A `StatefulSmartContract` with zero mutable properties compiles to an
   * artifact whose `stateFields` is absent, and the SDK's
   * `getLockingScript()` therefore appends neither the separator nor any
   * payload — the deployed script IS the code part. `fixedStateSectionLength`
   * answers 0 for that shape, which reads as "a fixed section of length zero"
   * and made clause 8a pin `SIZE(rest) == 1` for a remainder that is always
   * empty. Every honest spend aborted at OP_NUMEQUALVERIFY.
   */
  private hasStateSection(): boolean {
    return this._properties.some((p) => !p.readonly);
  }

  /**
   * Byte length of the serialized state section (excluding the OP_RETURN
   * separator) when every mutable property is fixed-size, else `null`.
   *
   * Mirrors the size table in `lowerDeserializeState`; a ByteString property
   * makes the section variable-length and the exact length un-pinnable at
   * compile time.
   *
   * Only meaningful when `hasStateSection()` is true: with no mutable
   * properties the sum is vacuously 0, which means "no section", not "an
   * empty section". Gate on `hasStateSection()` before reading this.
   */
  private fixedStateSectionLength(): number | null {
    let total = 0;
    for (const prop of this._properties) {
      if (prop.readonly) continue;
      switch (prop.type) {
        case 'bigint':
        case 'RabinSig':
        case 'RabinPubKey': total += 8; break;
        case 'boolean': total += 1; break;
        case 'PubKey': total += 33; break;
        case 'Addr':
        case 'Ripemd160': total += 20; break;
        case 'Sha256': total += 32; break;
        case 'Point':
        case 'P256Point': total += 64; break;
        case 'P384Point': total += 96; break;
        default: return null;
      }
    }
    return total;
  }

  /**
   * R-010 / CL-BUG-091 — bind the spender-supplied `_codePart` witness to the
   * script that is actually executing.
   *
   * `_codePart` is the locking script minus the trailing `OP_RETURN || state`
   * section. It is pushed by the spender and OP_CAT'd verbatim as the script
   * prefix of every reconstructed state-continuation output, so an
   * unauthenticated `_codePart` is a complete break: the spender picks the
   * script the contract's own funds move to.
   *
   * With the OP_CODESEPARATOR hoisted to offset 1 of the locking script, the
   * BIP-143 `scriptCode` carried in the (already tx-bound) preimage is
   *
   *     scriptCode = lockingScript[2:] = codePart[2:] || 0x6a || state
   *
   * so the whole of `_codePart` is recoverable from it:
   *
   *     codePart == 0x61ab || scriptCode[0 : SIZE(codePart) - 2]
   *
   * The leading `0x61ab` (OP_NOP, OP_CODESEPARATOR) matters as much as the
   * tail — without pinning it a spender could set the first byte to `0x6a`,
   * turning the continuation output into a bare OP_RETURN that anyone can
   * spend.
   *
   * Consumes nothing: `[..., preimage]` in, `[..., preimage]` out, aborting
   * the script via OP_EQUALVERIFY when the witness does not match.
   */
  private emitCodePartAuthentication(): void {
    // Stack: [..., preimage]

    // 1. Work on a copy — the caller still needs the preimage.
    this.emitOp({ op: 'dup' });
    this.stackMap.dup();

    // 2. Drop the fixed 104-byte BIP-143 header (nVersion, hashPrevouts,
    //    hashSequence, outpoint), leaving varint || scriptCode || tail.
    this.emitOp({ op: 'push', value: 104n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null); this.stackMap.push(null);
    this.emitOp({ op: 'nip' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);

    // 3. Drop the fixed 52-byte tail (amount 8 + nSequence 4 + hashOutputs 32
    //    + nLocktime 4 + sighashType 4).
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    this.stackMap.push(null);
    this.emitOp({ op: 'push', value: BigInt(BIP143_TAIL_WITH_AMOUNT_BYTES) });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SUB' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null); this.stackMap.push(null);
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    // --- Stack: [..., preimage, varint || scriptCode] ---

    // 4. Strip the length varint.
    this.emitStripScriptCodeVarint();
    // --- Stack: [..., preimage, scriptCode] ---

    // 5. Copy the witness code part up.
    this.bringToTop('_codePart', false);
    this.stackMap.renameAtDepth(0, null);
    // --- Stack: [..., preimage, scriptCode, codePart] ---

    // 6. n = SIZE(codePart) - 2 — the length of the code part minus the
    //    two prologue bytes (OP_NOP, OP_CODESEPARATOR) that the preimage's
    //    scriptCode excludes.
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    this.stackMap.push(null);
    // --- Stack: [..., preimage, scriptCode, codePart, SIZE(codePart)] ---

    // 6a. R-095 — pin SIZE(codePart) itself on the VARIABLE-length-state path.
    //
    //     Clause 8a below pins the split point through the REMAINDER's length,
    //     which only works while the state section is a compile-time constant.
    //     With a ByteString state field it is not, 8a is skipped, and the only
    //     surviving constraint on where the code part ENDS is 8b's
    //     `rest[0] == 0x6a`. That is satisfiable by a genuine prefix: for any
    //     offset k at which the executing script's own bytes hold 0x6a,
    //     `_codePart = trueCodePart[:k]` reproduces itself through step 10 (it
    //     IS a prefix) and hands 8b the script's own 0x6a. Executed against
    //     the go-sdk interpreter this redirected 9,900 of 10,000 sat out of
    //     `stateful-bytestring` at k = 715.
    //
    //     The state's length is unknown at compile time; the CODE's is not.
    //     The emitted template's byte length is fixed once emit finishes, and
    //     the only thing deployment adds is the growth of the OP_0
    //     placeholders — which is type-determined for every fixed-width
    //     readonly argument, and never negative for the rest. So the emitter
    //     back-patches `emittedLength + delta` and pins SIZE(codePart) against
    //     it directly, which no truncation can satisfy: a truncated claim is
    //     strictly shorter than the script it was truncated from.
    //
    //     Cost: 9 bytes per authenticating method, and only on this path —
    //     fixed-size-state contracts keep clause 8a untouched.
    if (this.hasStateSection() && this.fixedStateSectionLength() === null) {
      // delta / exact are refined by `pinCodePartLength` once every method has
      // been lowered and the full placeholder set is known. The defaults here
      // are the SAFE ones: `exact: false` makes the length a deploy-time slot
      // (N-051) that the SDK fills with the real deployed code-part length, so
      // a caller that lowers a method in isolation still gets a script that
      // honest spends satisfy and no truncated `_codePart` can.
      this.emitOp({ op: 'verify_code_part_len', delta: 0, exact: false });
    }

    this.emitOp({ op: 'push', value: 2n });
    this.stackMap.push(null);
    this.emitOp({ op: 'opcode', code: 'OP_SUB' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    // --- Stack: [..., preimage, scriptCode, codePart, n] ---

    // 7. Reorder to [..., codePart, scriptCode, n].
    this.emitOp({ op: 'rot' });
    const rotated = this.stackMap.removeAtDepth(2);
    this.stackMap.push(rotated);
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();

    // 8. Split scriptCode at n into the claimed code tail and the remainder.
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null); this.stackMap.push(null);
    // --- Stack: [..., preimage, codePart, scriptCode[0:n], rest] ---

    // 8a. Pin the split point. A prefix match alone is NOT enough: a spender
    //     can claim a SHORTER code part whose bytes are a genuine prefix, and
    //     the degenerate claim (just the two prologue bytes) turns the
    //     continuation output into `OP_NOP OP_CODESEPARATOR OP_RETURN ...` —
    //     a bare OP_RETURN that anyone can spend. `rest` is everything the
    //     locking script carries after the code part, i.e. the OP_RETURN
    //     separator plus the serialized state.
    //     Variable-length state layouts are pinned by clause 6a instead, from
    //     the CODE side.
    //
    //     R-010: with no mutable properties there is no state section and no
    //     separator — the deployed script is exactly the code part, so the
    //     remainder must be EMPTY. Pinning `SIZE(rest) == 0` is the same
    //     exact-split guarantee for that shape, and clause 8b below must not
    //     run: there is no `0x6a` byte to find.
    const hasState = this.hasStateSection();
    const fixedStateLen = hasState ? this.fixedStateSectionLength() : 0;
    if (fixedStateLen !== null) {
      // Fixed-size state layout: the remainder's length is a compile-time
      // constant, so the split point — and therefore SIZE(codePart) — is
      // pinned exactly.
      this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
      this.stackMap.push(null);
      this.emitOp({ op: 'push', value: BigInt(hasState ? 1 + fixedStateLen : 0) });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_NUMEQUALVERIFY' });
      this.stackMap.pop(); this.stackMap.pop();
    }
    // 8b. When a state section exists, the byte immediately after the code
    //     part must be the OP_RETURN separator. With no state section clause
    //     8a has already pinned the remainder to zero bytes, which is a
    //     strictly stronger constraint than any byte test could be.
    if (hasState) {
      this.emitOp({ op: 'push', value: 1n });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
      this.stackMap.pop(); this.stackMap.pop();
      this.stackMap.push(null); this.stackMap.push(null);
      this.emitOp({ op: 'drop' });
      this.stackMap.pop();
      this.emitOp({ op: 'push', value: new Uint8Array([0x6a]) });
      this.stackMap.push(null);
      this.emitOp({ op: 'opcode', code: 'OP_EQUALVERIFY' });
      this.stackMap.pop(); this.stackMap.pop();
    } else {
      // Clause 8a consumed `rest`'s size but not `rest` itself; with 8b
      // skipped the value is dead and must still be dropped so the stack
      // shape matches the state-bearing path.
      this.emitOp({ op: 'drop' });
      this.stackMap.pop();
    }
    // --- Stack: [..., preimage, codePart, scriptCode[0:n]] ---

    // 9. Prepend the two prologue bytes (OP_NOP, OP_CODESEPARATOR) that the
    //    emitter guarantees at offsets 0 and 1 of every preimage-verifying
    //    locking script.
    this.emitOp({ op: 'push', value: new Uint8Array([0x61, 0xab]) });
    this.stackMap.push(null);
    this.emitOp({ op: 'swap' });
    this.stackMap.swap();
    this.emitOp({ op: 'opcode', code: 'OP_CAT' });
    this.stackMap.pop(); this.stackMap.pop();
    this.stackMap.push(null);
    // --- Stack: [..., preimage, codePart, 0xab || scriptCode[0:n]] ---

    // 10. Byte-for-byte or the script dies here.
    this.emitOp({ op: 'opcode', code: 'OP_EQUALVERIFY' });
    this.stackMap.pop(); this.stackMap.pop();
    // --- Stack: [..., preimage] ---
  }

  setScriptLevelCodeSeparator(v: boolean): void {
    this.scriptLevelCodeSeparator = v;
  }

  private lowerCheckPreimage(
    bindingName: string,
    preimage: string,
    sighashFlag: number | undefined,
    bindingVariant: BindingVariant | undefined,
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    // OP_PUSH_TX: verify the pushed BIP-143 sighash preimage is bound to the
    // current spending transaction. See https://wiki.bitcoinsv.io/index.php/OP_PUSH_TX
    //
    // The signature is DERIVED FROM THE PREIMAGE ON CHAIN (Optimal OP_PUSH_TX):
    //   z    = hash256(preimage)
    //   s    = (z + r)·k⁻¹ mod n      (fixed nonce k, privkey d=1 ⇒ pubkey = G)
    // OP_CHECKSIG(sig, G) then passes iff hash256(preimage) equals the node's
    // real tx sighash — i.e. iff the pushed preimage IS the spending tx's
    // preimage. This closes BUG-100: a spender can no longer present a preimage
    // decoupled from the transaction they actually broadcast. The unlocking
    // script therefore pushes ONLY <preimage> (no witness signature).
    //
    // See emitCheckPreimageBinding (oppushtx-codegen.ts) for the construction,
    // validated end-to-end against the BSV Script interpreter.

    // R-010 / CL-BUG-091: OP_CODESEPARATOR placement.
    //
    // R-010 / CL-BUG-091: the separator used to sit at each method's entry, so
    // the BIP-143 `scriptCode` covered only the code AFTER it. Everything
    // before it — the dispatch preamble and every preceding method body — was
    // therefore invisible to the running script, and `_codePart` (which the
    // SPENDER pushes, and which is OP_CAT'd verbatim as the script prefix of
    // the reconstructed state-continuation output) could not be checked
    // against it. A spender could substitute an arbitrary script — e.g. a
    // P2PKH to their own key, or a bare OP_RETURN — and redirect the whole
    // contract balance while the script still verified.
    //
    // The separator is now emitted ONCE, at offset 1 behind a single OP_NOP
    // (see `emit()` in 06-emit.ts for why not offset 0). `scriptCode` is then
    // `lockingScript[2:]`, the whole script after that prologue, which makes
    // every byte of `_codePart` observable on-chain and lets
    // `emitCodePartAuthentication` below pin it exactly. The cost is a larger preimage for methods that
    // are not the first in the dispatch table; the benefit is that the
    // continuation output can no longer be forged.

    if (!this.scriptLevelCodeSeparator) {
      // No `_codePart` anywhere in this contract, so nothing needs
      // authenticating: keep the pre-R-010 layout — a separator right here, at
      // the method's entry, which keeps `scriptCode` (and the preimage) small.
      this.emitOp({ op: 'opcode', code: 'OP_CODESEPARATOR' });
    }

    // Bring the preimage to the top (kept for field extractors below).
    const isLast = this.isLastUse(preimage, bindingIndex, lastUses);
    this.bringToTop(preimage, isLast);

    // Derive + verify the signature on-chain (single opaque raw_bytes blob).
    // For the default ALL|FORKID (sighashFlag undefined) the blob is
    // byte-identical to the pinned cross-tier constant; issue #123 lets a
    // method declare a different mode, which only changes the appended sighash
    // flag byte. R-256: this used to add "(TS-reference tier only until the
    // 6-tier port lands)". The port landed — measured on a stateful method
    // declaring `@sighash ALL|ANYONECANPAY|FORKID`, all seven tiers accept it
    // and emit the same 1372 hexchars, against 1370 for the same contract at
    // the default, and `conformance/closed-findings` already pins a
    // SINGLE|FORKID probe as 7-tier identical. What IS still TS-only is the
    // SURFACE: the eight non-.runar.ts frontends reject the directive outright
    // rather than ignoring it. Net stack
    // effect is zero: the preimage is consumed internally as a copy and left on
    // top; OP_CHECKSIGVERIFY aborts the script unless the binding holds.
    emitCheckPreimageBindingRaw((op) => this.emitOp(op), sighashFlag, bindingVariant ?? 'lowS');

    // R-010: the preimage is now proven to be THIS transaction's preimage, so
    // its `scriptCode` field is authentic. Pin the spender-supplied
    // `_codePart` to it before any continuation output is built from it.
    if (this.stackMap.has('_codePart')) {
      this.emitCodePartAuthentication();
    }

    // The preimage remains on top. Rename to the binding name so field
    // extractors can reference it.
    this.stackMap.pop();
    this.stackMap.push(bindingName);

    this.trackDepth();
  }

  /**
   * Lower a preimage field extractor call.
   *
   * The SigHashPreimage follows BIP-143 format:
   *   Offset  Bytes  Field
   *   0       4      nVersion (LE uint32)
   *   4       32     hashPrevouts
   *   36      32     hashSequence
   *   68      36     outpoint (txid 32 + vout 4)
   *   104     var    scriptCode (varint-prefixed)
   *   var     8      amount (satoshis, LE int64)
   *   var     4      nSequence
   *   var     32     hashOutputs
   *   var     4      nLocktime
   *   var     4      sighashType
   *
   * Fixed-offset fields use absolute OP_SPLIT positions.
   * Variable-offset fields use end-relative positions via OP_SIZE.
   */
  private lowerExtractor(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 1) {
      throw new Error(`${func} requires 1 argument`);
    }
    const arg = args[0]!;
    const isLast = this.isLastUse(arg, bindingIndex, lastUses);
    this.bringToTop(arg, isLast);

    // The preimage is now on top of the stack.
    // Each extractor emits a split sequence and manages the stack map.
    this.stackMap.pop(); // consume the preimage from stack map

    switch (func) {
      case 'extractVersion':
        // <preimage> 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
        // Split at 4, keep left (version bytes), convert to number.
        this.emitOp({ op: 'push', value: 4n });
        this.stackMap.push(null); // push offset
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop offset
        // stack: [left(4), right(rest)] — but stackMap sees one consumed, two produced
        this.stackMap.push(null); // left: version bytes
        this.stackMap.push(null); // right: rest
        this.emitOp({ op: 'drop' }); // drop the rest
        this.stackMap.pop();
        this.emitUnsignedBin2Num(); // convert to an UNSIGNED number (W1)
        break;

      case 'extractHashPrevouts':
        // <preimage> 4 OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
        // Skip first 4 bytes, take next 32.
        this.emitOp({ op: 'push', value: 4n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.push(null); // left
        this.stackMap.push(null); // right
        this.emitOp({ op: 'nip' }); // drop left (first 4 bytes)
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null); // right now on top
        this.emitOp({ op: 'push', value: 32n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (32)
        this.stackMap.pop(); // pop data being split
        this.stackMap.push(null); // hashPrevouts (32 bytes)
        this.stackMap.push(null); // rest
        this.emitOp({ op: 'drop' }); // drop rest
        this.stackMap.pop();
        break;

      case 'extractHashSequence':
        // <preimage> 36 OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
        // Skip first 36 bytes (4 + 32), take next 32.
        this.emitOp({ op: 'push', value: 36n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 32n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (32)
        this.stackMap.pop(); // pop data being split
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
        break;

      case 'extractOutpoint':
        // <preimage> 68 OP_SPLIT OP_NIP 36 OP_SPLIT OP_DROP
        // Skip first 68 bytes (4+32+32), take next 36 (txid 32 + vout 4).
        this.emitOp({ op: 'push', value: 68n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 36n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (36)
        this.stackMap.pop(); // pop data being split
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
        break;

      case 'extractSigHashType':
        // End-relative: last 4 bytes, converted to number.
        // <preimage> OP_SIZE 4 OP_SUB OP_SPLIT OP_NIP <0x00> OP_CAT OP_BIN2NUM
        this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
        this.stackMap.push(null); // preimage still there
        this.stackMap.push(null); // size on top
        this.emitOp({ op: 'push', value: 4n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SUB' });
        this.stackMap.pop(); // 4
        this.stackMap.pop(); // size
        this.stackMap.push(null); // (size-4)
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // offset
        this.stackMap.pop(); // preimage
        this.stackMap.push(null); // left
        this.stackMap.push(null); // right (sighashType bytes)
        this.emitOp({ op: 'nip' }); // drop left
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitUnsignedBin2Num(); // convert to an UNSIGNED number (W1)
        break;

      case 'extractLocktime':
        // End-relative: 4 bytes before the last 4 (sighashType).
        // <preimage> OP_SIZE 8 OP_SUB OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
        this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 8n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SUB' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 4n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (4)
        this.stackMap.pop(); // pop value being split
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
        this.emitUnsignedBin2Num(); // convert to an UNSIGNED number (W1)
        break;

      case 'extractOutputHash':
        // End-relative: 32 bytes before the last 8 (nLocktime 4 + sighashType 4).
        // <preimage> OP_SIZE 40 OP_SUB OP_SPLIT OP_NIP 32 OP_SPLIT OP_DROP
        this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 40n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SUB' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 32n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (32)
        this.stackMap.pop(); // pop value being split (last40)
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
        break;

      case 'extractOutputs':
        // Alias for extractOutputHash — same 32-byte hashOutputs field.
        this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 40n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SUB' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 32n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (32)
        this.stackMap.pop(); // pop value being split (last40)
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
        break;

      case 'extractAmount':
        // End-relative: 8 bytes (LE int64) before nSequence(4) + hashOutputs(32) + nLocktime(4) + sighashType(4) = 44 bytes from end.
        // Total end offset: 44 + 8 = 52. Amount starts 52 bytes from end, is 8 bytes.
        // <preimage> OP_SIZE 52 OP_SUB OP_SPLIT OP_NIP 8 OP_SPLIT OP_DROP OP_BIN2NUM
        // NOT zero-padded, unlike the four 32-bit extractors: satoshis is 8 bytes
        // and a value large enough to set the sign bit would be 2^63 satoshis,
        // which exceeds the 21e14 ever minted. The pad would be dead weight.
        this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: BigInt(BIP143_TAIL_WITH_AMOUNT_BYTES) });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SUB' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 8n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (8)
        this.stackMap.pop(); // pop value being split
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
        this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
        break;

      case 'extractSequence':
        // End-relative: 4 bytes (nSequence) before hashOutputs(32) + nLocktime(4) + sighashType(4) = 40 bytes from end.
        // Total end offset: 40 + 4 = 44. nSequence starts 44 bytes from end, is 4 bytes.
        // <preimage> OP_SIZE 44 OP_SUB OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP <0x00> OP_CAT OP_BIN2NUM
        this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 44n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SUB' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 4n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (4)
        this.stackMap.pop(); // pop value being split
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
        this.emitUnsignedBin2Num(); // convert to an UNSIGNED number (W1)
        break;

      case 'extractScriptCode':
        // Variable-length field at offset 104. End offset is: amount(8) + nSequence(4) + hashOutputs(32) + nLocktime(4) + sighashType(4) = 52 bytes from end.
        // scriptCode = preimage[104 .. len-52]
        // <preimage> 104 OP_SPLIT OP_NIP — skip fixed prefix
        // then: OP_SIZE 52 OP_SUB OP_SPLIT OP_DROP — take up to len-52 relative to remaining
        // But we need to recalculate: after splitting off first 104, the remaining has length = total - 104.
        // We want to take (total - 104 - 52) = (total - 156) bytes from that.
        // Simpler: OP_SIZE gives length of remaining. We want remaining_len - 52 bytes.
        this.emitOp({ op: 'push', value: 104n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' }); // drop prefix
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        // Now have the tail from offset 104. Get its size - 52 = scriptCode length.
        this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: BigInt(BIP143_TAIL_WITH_AMOUNT_BYTES) });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SUB' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' }); // drop tail
        this.stackMap.pop();
        break;

      case 'extractInputIndex':
        // NOTE: This extracts the prevout index (vout) from the outpoint field of the
        // BIP-143 sighash preimage. This is the output index in the *previous* transaction
        // that created the UTXO being spent -- NOT the spending input's position in the
        // current transaction's input list.
        // The outpoint's vout field is at bytes 100-103 (4 bytes at offset 100).
        // Outpoint is at offset 68, 36 bytes. vout is the last 4 bytes of outpoint = offset 100.
        // <preimage> 100 OP_SPLIT OP_NIP 4 OP_SPLIT OP_DROP OP_BIN2NUM
        // NOT zero-padded: this is an input index, bounded far below 2^31, so
        // the sign bit is unreachable. See emitUnsignedBin2Num for the four
        // fields that DO need it.
        this.emitOp({ op: 'push', value: 100n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop();
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'nip' });
        this.stackMap.pop();
        this.stackMap.pop();
        this.stackMap.push(null);
        this.emitOp({ op: 'push', value: 4n });
        this.stackMap.push(null);
        this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
        this.stackMap.pop(); // pop position (4)
        this.stackMap.pop(); // pop value being split
        this.stackMap.push(null);
        this.stackMap.push(null);
        this.emitOp({ op: 'drop' });
        this.stackMap.pop();
        this.emitOp({ op: 'opcode', code: 'OP_BIN2NUM' });
        break;

      default:
        throw new Error(`Unknown extractor: ${func}`);
    }

    // Rename top of stack to the binding name
    this.stackMap.pop();
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower safediv(a, b) or safemod(a, b) — assert b != 0, then divide/mod.
   * Opcodes: <a> <b> OP_DUP OP_0NOTEQUAL OP_VERIFY OP_DIV (or OP_MOD)
   */
  private lowerSafeDivMod(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) throw new Error(`${func} requires 2 arguments`);
    const [a, b] = args as [string, string];

    const aConsume = this.operandConsume(a, args, bindingIndex, lastUses);
    this.bringToTop(a, aConsume);

    const bConsume = this.operandConsume(b, args, bindingIndex, lastUses);
    this.bringToTop(b, bConsume);

    // Stack: ... a b
    // DUP b, check non-zero, then divide/mod
    this.emitOp({ op: 'opcode', code: 'OP_DUP' });   // ... a b b
    this.stackMap.push(null); // extra b copy
    this.emitOp({ op: 'opcode', code: 'OP_0NOTEQUAL' }); // ... a b (b!=0)
    this.emitOp({ op: 'opcode', code: 'OP_VERIFY' });     // ... a b (aborts if zero)
    this.stackMap.pop(); // remove the check result

    // Pop both operands, emit div or mod
    this.stackMap.pop(); // b
    this.stackMap.pop(); // a
    const opcode = func === 'safediv' ? 'OP_DIV' : 'OP_MOD';
    this.emitOp({ op: 'opcode', code: opcode });

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower clamp(val, lo, hi) — clamp value to [lo, hi].
   * Opcodes: <val> <lo> OP_MAX <hi> OP_MIN
   */
  private lowerClamp(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 3) throw new Error('clamp requires 3 arguments');
    const [val, lo, hi] = args as [string, string, string];

    const valConsume = this.operandConsume(val, args, bindingIndex, lastUses);
    this.bringToTop(val, valConsume);

    const loConsume = this.operandConsume(lo, args, bindingIndex, lastUses);
    this.bringToTop(lo, loConsume);

    // Stack: ... val lo → OP_MAX → max(val, lo)
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_MAX' });
    this.stackMap.push(null); // intermediate

    const hiConsume = this.operandConsume(hi, args, bindingIndex, lastUses);
    this.bringToTop(hi, hiConsume);

    // Stack: ... max(val,lo) hi → OP_MIN → min(max(val,lo), hi)
    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_MIN' });

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower pow(base, exp) — exponentiation by 32 unrolled conditional multiplies.
   *
   * THE DOMAIN IS ENFORCED, NOT DOCUMENTED (R-169, the `pow` half).
   * 32 rounds compute base^min(exp, 32). Before the guard below, an exponent
   * outside 0..32 returned that CLAMPED value with no error: `pow(2, 40)` ran
   * to completion on the real VM and produced 2^32. The constant folder
   * (`optimizer/constant-fold.ts`) computed the TRUE power for exp <= 256 and
   * the reference interpreter is exact for every exp >= 0, so one expression
   * meant two different things depending on whether the folder had run — for
   * 33 <= exp <= 256 the fold-ON and fold-OFF scripts accept MUTUALLY
   * EXCLUSIVE inputs. A negative exponent was a third disagreement: the script
   * returned 1, the interpreter threw, the folder declined.
   *
   * `sqrt` twenty lines down is the model: refuse outside the domain the
   * unrolled body actually computes, and make the folder decline on exactly
   * that same bound. Six bytes per callsite:
   *
   *     OP_DUP <0> <33> OP_WITHIN OP_VERIFY      ; 0 <= exp < 33
   *
   * The bound stays 32 rather than rising to the folder's old 256: each extra
   * round costs 8-9 script bytes at every callsite (~2 KB to reach 256) and a
   * raised bound would still need this guard at the new limit, so it buys a
   * larger domain, not a safer one. Widening it later means moving 33 here,
   * the folder's bound, and the interpreter's bound together — they are one
   * number in three places, and R-169 is what happens when they drift.
   */
  private lowerPow(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) throw new Error('pow requires 2 arguments');
    const [base, exp] = args as [string, string];

    const baseConsume = this.operandConsume(base, args, bindingIndex, lastUses);
    this.bringToTop(base, baseConsume);

    const expConsume = this.operandConsume(exp, args, bindingIndex, lastUses);
    this.bringToTop(exp, expConsume);

    this.stackMap.pop(); // exp
    this.stackMap.pop(); // base

    // NOTE: The stack map is intentionally abandoned during the pow computation.
    // The pow loop uses raw opcode-level stack manipulation (PICK, SWAP, OVER)
    // that bypasses the stack map tracking. This is safe because:
    //   1. Both operands have been popped from the stack map above.
    //   2. The entire pow sequence is self-contained -- it consumes exactly 2 values
    //      (base, exp) and produces exactly 1 value (result) on the real stack.
    //   3. No other named variables are accessed during the computation.
    //   4. After completion, the result is registered in the stack map as bindingName.
    // This pattern is also used by gcd, sqrt, and other bounded-iteration builtins.

    // Emit the pow computation as a flat opcode sequence:
    // Input stack:  <base> <exp>  (already consumed from stackMap above)
    // Output stack: <result>
    //
    // Algorithm: iterative multiply with bounded loop (max 32 iterations)
    // <base> <exp>
    // OP_SWAP      → <exp> <base>
    // OP_1         → <exp> <base> <1>  (accumulator)
    // Then 32x: <exp> <base> <acc>
    //   2 OP_PICK  → <exp> <base> <acc> <exp>
    //   <i>        → <exp> <base> <acc> <exp> <i>
    //   OP_GREATERTHAN → <exp> <base> <acc> <exp > i>
    //   OP_IF
    //     OP_OVER   → <exp> <base> <acc> <base>
    //     OP_MUL    → <exp> <base> <acc*base>
    //   OP_ENDIF
    //
    // After all iterations: <exp> <base> <result>
    // OP_NIP OP_NIP → <result>
    //
    // The loop multiplies once for each i < exp, so it computes
    // base^min(exp, 32) — NOT base^exp. The guard below is what makes those
    // two the same function: outside 0 <= exp < 33 the script aborts instead
    // of returning the clamped value. See the header note.

    // Stack: base exp
    this.emitOp({ op: 'opcode', code: 'OP_DUP' });            // base exp exp
    this.emitOp({ op: 'push', value: 0n });                   // base exp exp 0
    this.emitOp({ op: 'push', value: BigInt(POW_EXPONENT_LIMIT + 1) }); // ... 33
    this.emitOp({ op: 'opcode', code: 'OP_WITHIN' });         // base exp (0<=exp<33)
    this.emitOp({ op: 'opcode', code: 'OP_VERIFY' });         // base exp

    this.emitOp({ op: 'swap' });     // exp base
    this.emitOp({ op: 'push', value: 1n }); // exp base 1

    for (let i = 0; i < POW_EXPONENT_LIMIT; i++) {
      // Stack: exp base acc
      this.emitOp({ op: 'push', value: 2n });
      this.emitOp({ op: 'opcode', code: 'OP_PICK' }); // exp base acc exp
      this.emitOp({ op: 'push', value: BigInt(i) });
      this.emitOp({ op: 'opcode', code: 'OP_GREATERTHAN' }); // exp base acc (exp > i)
      this.emitOp({
        op: 'if',
        then: [
          { op: 'over' },  // exp base acc base
          { op: 'opcode', code: 'OP_MUL' },  // exp base (acc*base)
        ],
        else: undefined,
      });
    }
    // Stack: exp base result
    this.emitOp({ op: 'nip' }); // exp result
    this.emitOp({ op: 'nip' }); // result

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower mulDiv(a, b, c) — (a * b) / c without intermediate overflow concern.
   * Opcodes: <a> <b> OP_MUL <c> OP_DIV
   * (Bitcoin Script numbers can be large, so no overflow issue.)
   */
  private lowerMulDiv(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 3) throw new Error('mulDiv requires 3 arguments');
    const [a, b, c] = args as [string, string, string];

    const aConsume = this.operandConsume(a, args, bindingIndex, lastUses);
    this.bringToTop(a, aConsume);
    const bConsume = this.operandConsume(b, args, bindingIndex, lastUses);
    this.bringToTop(b, bConsume);

    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_MUL' });
    this.stackMap.push(null);

    const cConsume = this.operandConsume(c, args, bindingIndex, lastUses);
    this.bringToTop(c, cConsume);

    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_DIV' });

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower percentOf(amount, bps) — (amount * bps) / 10000.
   * Opcodes: <amount> <bps> OP_MUL <10000> OP_DIV
   */
  private lowerPercentOf(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) throw new Error('percentOf requires 2 arguments');
    const [amount, bps] = args as [string, string];

    const amountConsume = this.operandConsume(amount, args, bindingIndex, lastUses);
    this.bringToTop(amount, amountConsume);
    const bpsConsume = this.operandConsume(bps, args, bindingIndex, lastUses);
    this.bringToTop(bps, bpsConsume);

    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_MUL' });
    this.stackMap.push(null);

    this.emitOp({ op: 'push', value: 10000n });
    this.stackMap.push(null);

    this.stackMap.pop();
    this.stackMap.pop();
    this.emitOp({ op: 'opcode', code: 'OP_DIV' });

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower sqrt(n) — integer square root via Newton's method.
   *
   * Algorithm, identical to `optimizer/constant-fold.ts` and to the reference
   * interpreter so that all three agree at every input:
   *
   *     guess = n
   *     repeat SQRT_ITERATIONS times:
   *       next  = (guess + n / guess) / 2
   *       guess = min(guess, next)        // the convergence break
   *
   * `OP_MIN` IS the break. Bitcoin Script has no loops, so the rounds are
   * unrolled and unconditional; what stops them changing the answer is that
   * the Newton sequence seeded at `guess = n` is strictly DECREASING while
   * `guess > isqrt(n)` and non-decreasing once `guess == isqrt(n)`. Clamping
   * each round to the running minimum therefore makes `isqrt(n)` a fixed
   * point, and every round after convergence a no-op. Without the clamp the
   * iteration reaches `isqrt(n)` and then OSCILLATES between it and
   * `isqrt(n)+1`, so a fixed round count returns whichever side the parity
   * lands on — `sqrt(8)` = 3, `sqrt(63)` = 8 (R-169).
   *
   * SQRT_ITERATIONS is 256, matching the folder's bound, because seeded at
   * `guess = n` the iterate only halves per round until it nears sqrt(n):
   * a correct answer needs ~log2(n)/2 rounds (20 for 32-bit, 37 for 64-bit,
   * 135 for 256-bit). The previous 16 was not merely short, it was short by
   * an unbounded margin — `sqrt(10^12)` came out as 15280627.
   *
   * DOMAIN: exact for every 0 <= n < 2^497 (measured against `s*s <= n <
   * (s+1)*(s+1)`, not against a peer implementation; the narrowest input the
   * 256 rounds get wrong is 498 bits). Both ends of that range are ENFORCED,
   * because outside it the iteration returns a wrong number rather than
   * failing, and a silently wrong number is the whole defect:
   *
   *   OP_DUP <0> OP_GREATERTHANOREQUAL OP_VERIFY    ; n >= 0
   *   OP_SIZE <63> OP_LESSTHAN OP_VERIFY            ; n encodes in <= 62 bytes
   *
   * Nine bytes, and the second guard is a size test rather than a comparison
   * against a 63-byte constant so that no tier has to agree on the encoding of
   * a bignum push. A minimally-encoded script number of at most 62 bytes is at
   * most 2^495 - 1 (the top bit of the top byte is the sign), so the enforced
   * domain is 0 <= n < 2^495, comfortably inside the proven-exact 2^497.
   *
   * The upper guard is not theoretical. A 500-byte n executes to completion on
   * the real ScriptVM and returns a wrong root with no error — reachability
   * confirmed by execution, not assumed away.
   *
   * n = 0 skips the iteration via OP_DUP OP_IF ... OP_ENDIF (guess would be 0
   * and OP_DIV would fault); 0 is already on the stack as the result.
   *
   * n < 0 in particular is a fixed point of the min-clamped recurrence, so
   * without the first guard the iteration would return n itself. Before this
   * change the three implementations of one builtin disagreed three ways on a
   * negative input: the script returned n, the interpreter threw, the folder
   * declined to fold. Refusing is the only one of the three that is not a
   * wrong answer, so all three now refuse.
   */
  private lowerSqrt(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 1) throw new Error('sqrt requires 1 argument');
    const n = args[0]!;

    const nIsLast = this.isLastUse(n, bindingIndex, lastUses);
    this.bringToTop(n, nIsLast);
    this.stackMap.pop();

    // Stack: <n>
    // Guard: refuse anything outside the exact domain (see the header note).
    // Both leave n on the stack.
    this.emitOp({ op: 'opcode', code: 'OP_DUP' });                    // n n
    this.emitOp({ op: 'push', value: 0n });                           // n n 0
    this.emitOp({ op: 'opcode', code: 'OP_GREATERTHANOREQUAL' });     // n (n>=0)
    this.emitOp({ op: 'opcode', code: 'OP_VERIFY' });                 // n
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });                   // n size(n)
    this.emitOp({ op: 'push', value: 63n });                          // n size(n) 63
    this.emitOp({ op: 'opcode', code: 'OP_LESSTHAN' });               // n (size<63)
    this.emitOp({ op: 'opcode', code: 'OP_VERIFY' });                 // n

    // Guard: if n == 0, skip Newton iteration (avoid div-by-zero)
    this.emitOp({ op: 'opcode', code: 'OP_DUP' }); // n n

    // Build the Newton iteration ops for the if-then branch
    const newtonOps: StackOp[] = [];
    // At entry of if-branch, OP_IF consumed the top copy, stack: <n>
    // DUP to get initial guess = n
    newtonOps.push({ op: 'opcode', code: 'OP_DUP' }); // n guess(=n)

    // guess = min(guess, (guess + n/guess) / 2), SQRT_ITERATIONS times.
    const SQRT_ITERATIONS = 256;
    for (let i = 0; i < SQRT_ITERATIONS; i++) {
      // Stack: n guess
      newtonOps.push({ op: 'over' });                      // n guess n
      newtonOps.push({ op: 'over' });                      // n guess n guess
      newtonOps.push({ op: 'opcode', code: 'OP_DIV' });    // n guess (n/guess)
      newtonOps.push({ op: 'over' });                      // n guess (n/guess) guess
      newtonOps.push({ op: 'opcode', code: 'OP_ADD' });    // n guess (guess + n/guess)
      newtonOps.push({ op: 'push', value: 2n });            // n guess (guess + n/guess) 2
      newtonOps.push({ op: 'opcode', code: 'OP_DIV' });    // n guess next
      newtonOps.push({ op: 'opcode', code: 'OP_MIN' });    // n min(guess, next)
    }
    // Stack: n result
    newtonOps.push({ op: 'nip' }); // result (drop n)

    this.emitOp({
      op: 'if',
      then: newtonOps,
      else: undefined,
    });
    // After OP_ENDIF: stack has the result (either 0 from skipped branch, or sqrt(n))

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower gcd(a, b) — Euclidean algorithm.
   * Bounded to 256 iterations; aborts when they do not reach b == 0 (F-0049).
   * Algorithm: while (b != 0) { temp = b; b = a % b; a = temp; } return a;
   */
  private lowerGcd(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) throw new Error('gcd requires 2 arguments');
    const [a, b] = args as [string, string];

    const aConsume = this.operandConsume(a, args, bindingIndex, lastUses);
    this.bringToTop(a, aConsume);
    const bConsume = this.operandConsume(b, args, bindingIndex, lastUses);
    this.bringToTop(b, bConsume);

    this.stackMap.pop();
    this.stackMap.pop();

    // Stack: a b
    // Both should be absolute values
    this.emitOp({ op: 'opcode', code: 'OP_ABS' });
    this.emitOp({ op: 'swap' });
    this.emitOp({ op: 'opcode', code: 'OP_ABS' });
    this.emitOp({ op: 'swap' });
    // Stack: |a| |b|

    const GCD_ITERATIONS = 256;
    for (let i = 0; i < GCD_ITERATIONS; i++) {
      // Stack: a b
      // if b != 0: a b → b (a%b)
      this.emitOp({ op: 'opcode', code: 'OP_DUP' });     // a b b
      this.emitOp({ op: 'opcode', code: 'OP_0NOTEQUAL' }); // a b (b!=0)
      this.emitOp({
        op: 'if',
        then: [
          // a b → b (a%b)
          { op: 'opcode', code: 'OP_TUCK' }, // b a b
          { op: 'opcode', code: 'OP_MOD' },  // b (a%b)
        ],
        else: undefined,
      });
    }
    // Stack: a b. b != 0 means 256 rounds were not enough, and a is a partial
    // remainder, not the gcd: abort (F-0049).
    this.emitOp({ op: 'opcode', code: 'OP_NOT' });    // a (b==0)
    this.emitOp({ op: 'opcode', code: 'OP_VERIFY' }); // a

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower divmod(a, b) — returns quotient (division result).
   * Note: divmod in Rúnar returns the quotient. The modulo can be obtained
   * separately. This emits: <a> <b> OP_2DUP OP_MOD OP_TOALTSTACK OP_DIV
   * But since we can only return one value, we return the quotient.
   * The remainder is left on the alt stack for potential future use.
   *
   * Actually, since our type system returns bigint (not a tuple), divmod
   * just computes a / b. For the tuple return, contracts should use
   * separate div and mod calls. We emit both and drop the remainder.
   */
  private lowerDivmod(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) throw new Error('divmod requires 2 arguments');
    const [a, b] = args as [string, string];

    const aConsume = this.operandConsume(a, args, bindingIndex, lastUses);
    this.bringToTop(a, aConsume);
    const bConsume = this.operandConsume(b, args, bindingIndex, lastUses);
    this.bringToTop(b, bConsume);

    this.stackMap.pop();
    this.stackMap.pop();

    // Stack: a b
    // OP_2DUP: a b a b
    this.emitOp({ op: 'opcode', code: 'OP_2DUP' });
    // OP_DIV: a b (a/b)
    this.emitOp({ op: 'opcode', code: 'OP_DIV' });
    // OP_ROT OP_ROT: (a/b) a b
    this.emitOp({ op: 'opcode', code: 'OP_ROT' });
    this.emitOp({ op: 'opcode', code: 'OP_ROT' });
    // OP_MOD: (a/b) (a%b)
    this.emitOp({ op: 'opcode', code: 'OP_MOD' });
    // Drop the remainder, keep quotient
    this.emitOp({ op: 'drop' });

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower log2(n) — exact floor(log2(n)) for every n > 0; n <= 0 aborts (N-103,
   * user decision R86). No iteration cap: the bit length is read off the
   * minimal Script-number encoding.
   *
   *   OP_BIN2NUM                              n        (minimal re-encoding)
   *   OP_DUP OP_0 OP_GREATERTHAN OP_VERIFY    n        (n <= 0 aborts)
   *   OP_SIZE OP_1SUB OP_TUCK                 s-1 n s-1
   *   OP_SPLIT OP_NIP OP_BIN2NUM              s-1 t    (t = top byte, 0..127)
   *   OP_SWAP OP_8 OP_MUL OP_1SUB             t b      (b = 8(s-1) - 1)
   *   7 x [OP_OVER <c> OP_GREATERTHANOREQUAL OP_ADD], c = 1,2,4,..,64
   *   OP_NIP                                  b + #{c : t >= c}
   *
   * t = 0 only as the sign-padding byte, where n's bit length is exactly
   * 8(s-1), i.e. b with no comparison set. The leading OP_BIN2NUM keeps a
   * non-minimally encoded operand from inflating OP_SIZE; the second one makes
   * t a minimal number (0x00 is a non-minimal zero).
   */
  private lowerLog2(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 1) throw new Error('log2 requires 1 argument');
    const n = args[0]!;

    const nIsLast = this.isLastUse(n, bindingIndex, lastUses);
    this.bringToTop(n, nIsLast);
    this.stackMap.pop();

    const op = (code: string): void => this.emitOp({ op: 'opcode', code });
    op('OP_BIN2NUM');
    op('OP_DUP');
    this.emitOp({ op: 'push', value: 0n });
    op('OP_GREATERTHAN');
    op('OP_VERIFY');
    op('OP_SIZE');
    op('OP_1SUB');
    op('OP_TUCK');
    op('OP_SPLIT');
    op('OP_NIP');
    op('OP_BIN2NUM');
    op('OP_SWAP');
    this.emitOp({ op: 'push', value: 8n });
    op('OP_MUL');
    op('OP_1SUB');
    for (const c of [1n, 2n, 4n, 8n, 16n, 32n, 64n]) {
      op('OP_OVER');
      this.emitOp({ op: 'push', value: c });
      op('OP_GREATERTHANOREQUAL');
      op('OP_ADD');
    }
    op('OP_NIP');

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower sign(x) — returns -1, 0, or 1.
   *
   * Guards against division by zero when x=0 by using an OP_IF:
   *   OP_DUP OP_IF OP_DUP OP_ABS OP_SWAP OP_DIV OP_ENDIF
   *
   * When x=0: OP_DUP pushes 0, OP_IF is false so we skip the division,
   * and the original 0 remains on the stack.
   * When x!=0: we compute x / abs(x) which gives -1 or 1.
   */
  private lowerSign(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 1) throw new Error('sign requires 1 argument');
    const x = args[0]!;

    const xIsLast = this.isLastUse(x, bindingIndex, lastUses);
    this.bringToTop(x, xIsLast);
    this.stackMap.pop();

    // Stack: <x>
    // OP_DUP: <x> <x>
    // OP_IF (x != 0):
    //   OP_DUP OP_ABS OP_SWAP OP_DIV => x / abs(x)
    // OP_ENDIF
    // If x == 0, the duplicated 0 is consumed by OP_IF (falsy) and original 0 stays.
    this.emitOp({ op: 'opcode', code: 'OP_DUP' });
    this.emitOp({
      op: 'if',
      then: [
        { op: 'opcode', code: 'OP_DUP' },
        { op: 'opcode', code: 'OP_ABS' },
        { op: 'swap' },
        { op: 'opcode', code: 'OP_DIV' },
      ],
      else: undefined,
    });

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower right(data, n) — returns the rightmost n bytes of data.
   *
   * Splits at (size - n) and keeps the right part:
   *   <data> <n> OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP
   *
   * Stack trace:
   *   <data> <n>
   *   OP_SWAP → <n> <data>
   *   OP_SIZE → <n> <data> <size>
   *   OP_ROT  → <data> <size> <n>
   *   OP_SUB  → <data> <size-n>
   *   OP_SPLIT → <left> <right>
   *   OP_NIP   → <right>  (rightmost n bytes)
   */
  private lowerRight(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) throw new Error('right requires 2 arguments');
    const [data, len] = args as [string, string];

    // Push data onto the stack
    const dataConsume = this.operandConsume(data, args, bindingIndex, lastUses);
    this.bringToTop(data, dataConsume);

    // Push len onto the stack
    const lenConsume = this.operandConsume(len, args, bindingIndex, lastUses);
    this.bringToTop(len, lenConsume);

    // Stack: <data> <len>
    this.stackMap.pop(); // len
    this.stackMap.pop(); // data

    // OP_SWAP → <len> <data>
    this.emitOp({ op: 'swap' });
    // OP_SIZE → <len> <data> <size>
    this.emitOp({ op: 'opcode', code: 'OP_SIZE' });
    // OP_ROT → <data> <size> <len>
    this.emitOp({ op: 'rot' });
    // OP_SUB → <data> <size-len>
    this.emitOp({ op: 'opcode', code: 'OP_SUB' });
    // OP_SPLIT → <left> <right>
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    // OP_NIP → <right>
    this.emitOp({ op: 'nip' });

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower verifyRabinSig(msg, sig, padding, pubKey) to Script.
   *
   * Rabin signature verification checks: (sig^2 + padding) mod pubKey == SHA256(msg)
   * The 10-opcode emission delegates to rabin-codegen.ts.
   *
   * Stack before (bottom→top): msg sig padding pubKey
   * Stack after: <boolean>
   */
  private lowerVerifyRabinSig(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 4) {
      throw new Error('verifyRabinSig requires 4 arguments: msg, sig, padding, pubKey');
    }

    // Bring all 4 args to the top: msg, sig, padding, pubKey
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }

    // Pop all 4 args from stack map
    for (let i = 0; i < 4; i++) this.stackMap.pop();

    emitVerifyRabinSig((op) => this.emitOp(op));

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // WOTS+ verification — delegates to wots-codegen.ts
  // =========================================================================

  private lowerVerifyWOTS(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 3) {
      throw new Error('verifyWOTS requires 3 arguments: msg, sig, pubkey');
    }
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < 3; i++) this.stackMap.pop();

    emitVerifyWOTS((op) => this.emitOp(op));

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /** RFC 8391 WOTS+ with XMSS L-tree — delegates to wots-plus-codegen.ts. */
  private lowerVerifyWOTSPlus(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 3) {
      throw new Error('verifyWOTSPlus requires 3 arguments: msg, sig, pubkey');
    }
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < 3; i++) this.stackMap.pop();

    emitVerifyWOTSPlus((op) => this.emitOp(op));

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // SHA-256 compression — delegates to sha256-codegen.ts
  // =========================================================================

  private lowerSha256Compress(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) {
      throw new Error('sha256Compress requires 2 arguments: state, block');
    }
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < 2; i++) this.stackMap.pop();

    emitSha256Compress((op) => this.emitOp(op));

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private lowerSha256Finalize(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 3) {
      throw new Error('sha256Finalize requires 3 arguments: state, remaining, msgBitLen');
    }
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < 3; i++) this.stackMap.pop();

    emitSha256Finalize((op) => this.emitOp(op));

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // BLAKE3 compression — delegates to blake3-codegen.ts
  // =========================================================================

  private lowerBlake3Compress(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) {
      throw new Error('blake3Compress requires 2 arguments: chainingValue, block');
    }
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < 2; i++) this.stackMap.pop();

    emitBlake3Compress((op) => this.emitOp(op));

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private lowerBlake3Hash(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 1) {
      throw new Error('blake3Hash requires 1 argument: message');
    }
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    this.stackMap.pop();

    emitBlake3Hash((op) => this.emitOp(op));

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // SLH-DSA verification — delegates to slh-dsa-codegen.ts
  // =========================================================================

  private lowerVerifySLHDSA(
    bindingName: string,
    paramKey: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 3) {
      throw new Error('verifySLHDSA requires 3 arguments: msg, sig, pubkey');
    }
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < 3; i++) this.stackMap.pop();

    emitVerifySLHDSA((op) => this.emitOp(op), paramKey);

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // EC builtins — delegates to ec-codegen.ts
  // =========================================================================

  private lowerEcBuiltin(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    checkFixedArity(EC_BUILTIN_ARITY, func, args);

    // Bring all args to stack top
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < args.length; i++) this.stackMap.pop();

    const emitFn = (op: StackOp) => this.emitOp(op);

    switch (func) {
      case 'ecAdd':              emitEcAdd(emitFn); break;
      case 'ecMul':              emitEcMul(emitFn); break;
      case 'ecMulGen':           emitEcMulGen(emitFn); break;
      case 'ecNegate':           emitEcNegate(emitFn); break;
      case 'ecOnCurve':          emitEcOnCurve(emitFn); break;
      case 'ecModReduce':        emitEcModReduce(emitFn); break;
      case 'ecEncodeCompressed': emitEcEncodeCompressed(emitFn); break;
      case 'ecMakePoint':        emitEcMakePoint(emitFn); break;
      case 'ecPointX':           emitEcPointX(emitFn); break;
      case 'ecPointY':           emitEcPointY(emitFn); break;
      default: throw new Error(`Unknown EC builtin: ${func}`);
    }

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // P-256 and P-384 EC builtins — delegates to p256-p384-codegen.ts
  // =========================================================================

  private lowerNistEcBuiltin(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    checkFixedArity(NIST_EC_BUILTIN_ARITY, func, args);

    // Bring all args to stack top
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < args.length; i++) this.stackMap.pop();

    const emitFn = (op: StackOp) => this.emitOp(op);

    switch (func) {
      case 'p256Add':              emitP256Add(emitFn); break;
      case 'p256Mul':              emitP256Mul(emitFn); break;
      case 'p256MulGen':           emitP256MulGen(emitFn); break;
      case 'p256Negate':           emitP256Negate(emitFn); break;
      case 'p256OnCurve':          emitP256OnCurve(emitFn); break;
      case 'p256EncodeCompressed': emitP256EncodeCompressed(emitFn); break;
      case 'p384Add':              emitP384Add(emitFn); break;
      case 'p384Mul':              emitP384Mul(emitFn); break;
      case 'p384MulGen':           emitP384MulGen(emitFn); break;
      case 'p384Negate':           emitP384Negate(emitFn); break;
      case 'p384OnCurve':          emitP384OnCurve(emitFn); break;
      case 'p384EncodeCompressed': emitP384EncodeCompressed(emitFn); break;
      default: throw new Error(`Unknown NIST EC builtin: ${func}`);
    }

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private lowerVerifyECDSA(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 3) throw new Error(`${func} requires 3 arguments: msg, sig, pubkey`);
    const [msg, sig, pubkey] = args as [string, string, string];
    this.bringToTop(msg, this.operandConsume(msg, args, bindingIndex, lastUses));
    this.bringToTop(sig, this.operandConsume(sig, args, bindingIndex, lastUses));
    this.bringToTop(pubkey, this.operandConsume(pubkey, args, bindingIndex, lastUses));
    this.stackMap.pop(); // pubkey
    this.stackMap.pop(); // sig
    this.stackMap.pop(); // msg
    const emitFn = (op: StackOp) => this.emitOp(op);
    if (func === 'verifyECDSA_P256') emitVerifyECDSA_P256(emitFn);
    else emitVerifyECDSA_P384(emitFn);
    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // BN254 field + G1 — delegates to bn254-codegen.ts
  // =========================================================================

  private lowerBN254Builtin(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    checkFixedArity(BN254_BUILTIN_ARITY, func, args);

    // Bring all args to stack top
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < args.length; i++) this.stackMap.pop();

    const emitFn = (op: StackOp) => this.emitOp(op);

    switch (func) {
      case 'bn254FieldAdd':    emitBn254FieldAdd(emitFn); break;
      case 'bn254FieldSub':    emitBn254FieldSub(emitFn); break;
      case 'bn254FieldMul':    emitBn254FieldMul(emitFn); break;
      case 'bn254FieldInv':    emitBn254FieldInv(emitFn); break;
      case 'bn254FieldNeg':    emitBn254FieldNeg(emitFn); break;
      case 'bn254G1Add':       emitBn254G1Add(emitFn); break;
      case 'bn254G1ScalarMul': emitBn254G1ScalarMul(emitFn); break;
      case 'bn254G1Negate':    emitBn254G1Negate(emitFn); break;
      case 'bn254G1OnCurve':   emitBn254G1OnCurve(emitFn); break;
      default: throw new Error(`Unknown BN254 builtin: ${func}`);
    }

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // Baby Bear field arithmetic — delegates to babybear-codegen.ts
  // =========================================================================

  private lowerBBFieldBuiltin(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    checkFixedArity(BB_FIELD_BUILTIN_ARITY, func, args);

    // Bring all args to stack top
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < args.length; i++) this.stackMap.pop();

    const emitFn = (op: StackOp) => this.emitOp(op);

    switch (func) {
      case 'bbFieldAdd': emitBBFieldAdd(emitFn); break;
      case 'bbFieldSub': emitBBFieldSub(emitFn); break;
      case 'bbFieldMul': emitBBFieldMul(emitFn); break;
      case 'bbFieldInv': emitBBFieldInv(emitFn); break;
      case 'bbExt4Mul0': emitBBExt4Mul0(emitFn); break;
      case 'bbExt4Mul1': emitBBExt4Mul1(emitFn); break;
      case 'bbExt4Mul2': emitBBExt4Mul2(emitFn); break;
      case 'bbExt4Mul3': emitBBExt4Mul3(emitFn); break;
      case 'bbExt4Inv0': emitBBExt4Inv0(emitFn); break;
      case 'bbExt4Inv1': emitBBExt4Inv1(emitFn); break;
      case 'bbExt4Inv2': emitBBExt4Inv2(emitFn); break;
      case 'bbExt4Inv3': emitBBExt4Inv3(emitFn); break;
      default: throw new Error(`Unknown Baby Bear builtin: ${func}`);
    }

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // KoalaBear field arithmetic — delegates to koalabear-codegen.ts
  // =========================================================================

  private lowerKBFieldBuiltin(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    checkFixedArity(KB_FIELD_BUILTIN_ARITY, func, args);

    // Bring all args to stack top
    for (const arg of args) {
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    for (let i = 0; i < args.length; i++) this.stackMap.pop();

    const emitFn = (op: StackOp) => this.emitOp(op);

    switch (func) {
      case 'kbFieldAdd': emitKBFieldAdd(emitFn); break;
      case 'kbFieldSub': emitKBFieldSub(emitFn); break;
      case 'kbFieldMul': emitKBFieldMul(emitFn); break;
      case 'kbFieldInv': emitKBFieldInv(emitFn); break;
      case 'kbExt4Mul0': emitKBExt4Mul0(emitFn); break;
      case 'kbExt4Mul1': emitKBExt4Mul1(emitFn); break;
      case 'kbExt4Mul2': emitKBExt4Mul2(emitFn); break;
      case 'kbExt4Mul3': emitKBExt4Mul3(emitFn); break;
      case 'kbExt4Inv0': emitKBExt4Inv0(emitFn); break;
      case 'kbExt4Inv1': emitKBExt4Inv1(emitFn); break;
      case 'kbExt4Inv2': emitKBExt4Inv2(emitFn); break;
      case 'kbExt4Inv3': emitKBExt4Inv3(emitFn); break;
      default: throw new Error(`Unknown KoalaBear builtin: ${func}`);
    }

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  // =========================================================================
  // F-0054: Go-only Poseidon2 KoalaBear call names, refused on every path
  // =========================================================================

  /**
   * `poseidon2KBPermute`, `poseidon2KBCompress` and `poseidon2MerkleRoot` are
   * not Rúnar builtins: no surface spells them (the typechecker answers
   * "Unknown function"), and Go, Rust, Python, Zig, Ruby and Java all refuse
   * them on `--ir`. Go's Poseidon2 KoalaBear builtin is `merkleRootPoseidon2KB`
   * (Go refuses `verifySP1FRI` at its frontend, R-147), and the family is scoped to the Go tier by project
   * policy, whose rule for the other tiers is "refuse it, or match Go byte for
   * byte". There is no Go call of these names to match, so this refuses.
   *
   * It used to lower them, reachable only through `--from-ir` /
   * `compileFromANF` (no frontend runs there): the arms popped the arguments
   * and recorded ONE stack-map slot while the permute emitter leaves 16 items
   * and compress 8, so every later PICK/ROLL in the method was 15 (or 7) slots
   * off; and the Merkle arm used a 4-argument ABI matching no tier's
   * `merkleRootPoseidon2KB`, without its canonical-limb gates or root pack.
   *
   * The 16-argument guard comes first and keeps its words (R-063 pins it).
   * The emitter modules are left in place: `fiat-shamir-kb-codegen.ts` still
   * imports the KoalaBear one; `poseidon2-merkle-codegen.ts` has no importer
   * left (whether to delete it is the open R-037 policy question).
   */
  private refuseGoOnlyPoseidon2Call(bindingName: string, func: string, args: string[]): never {
    if (func !== 'poseidon2MerkleRoot' && args.length !== 16) {
      throw new Error(`${func} requires exactly 16 arguments, got ${args.length}`);
    }
    throw new Error(
      `stack lowering: call to unknown function "${func}" (binding "${bindingName}"). ` +
        `It is not a Rúnar builtin: Poseidon2 KoalaBear is scoped to the Go tier by project policy ` +
        `(CLAUDE.md, "EVM/STARK proof-system primitives"); the Go tier's Poseidon2 surface is ` +
        `merkleRootPoseidon2KB, and no tier compiles this name.`,
    );
  }

  // =========================================================================
  // Merkle proof verification — delegates to merkle-codegen.ts
  // =========================================================================

  private lowerMerkleRoot(
    bindingName: string,
    func: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    // args: [leaf, proof, index, depth]
    // depth must be a compile-time constant
    if (args.length !== 4) {
      throw new Error(`${func} requires exactly 4 arguments (leaf, proof, index, depth)`);
    }

    // Extract depth constant from ANF binding
    const depthArg = args[3]!;
    const depthValue = this.literalIntAt(depthArg, bindingIndex);
    if (depthValue === null) {
      throw new Error(
        `${func}: depth (4th argument) must be a compile-time constant integer literal. ` +
        `Got a runtime value for '${depthArg}'.`,
      );
    }
    const depth = Number(depthValue);
    if (depth < 1 || depth > 64) {
      throw new Error(`${func}: depth must be between 1 and 64, got ${depth}`);
    }

    // Remove depth value from the real stack FIRST (it's consumed at compile time).
    // Must happen before bringing the 3 runtime args to top, otherwise the stackMap
    // and real stack get out of sync. A depth binding that is read again stays.
    if (this.stackMap.has(depthArg) && this.operandConsume(depthArg, args, bindingIndex, lastUses)) {
      this.bringToTop(depthArg, true);
      this.emitOp({ op: 'drop' });
      this.stackMap.pop();
    }

    // Now bring leaf, proof, index to stack top for the codegen
    for (let i = 0; i < 3; i++) {
      const arg = args[i]!;
      this.bringToTop(arg, this.operandConsume(arg, args, bindingIndex, lastUses));
    }
    // Pop the 3 args — the codegen consumes them and produces 1 result
    for (let i = 0; i < 3; i++) this.stackMap.pop();

    const emitFn = (op: StackOp) => this.emitOp(op);

    if (func === 'merkleRootSha256') {
      emitMerkleRootSha256(emitFn, depth);
    } else {
      emitMerkleRootHash256(emitFn, depth);
    }

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private lowerReverseBytes(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 1) {
      throw new Error('reverseBytes requires 1 argument');
    }
    const arg = args[0]!;
    const isLast = this.isLastUse(arg, bindingIndex, lastUses);
    this.bringToTop(arg, isLast);

    // Variable-length byte reversal using bounded unrolled loop.
    // Algorithm: split off first byte repeatedly, prepend each to accumulator.
    // Stack: [data]
    this.stackMap.pop();

    // Push empty result, swap so data is on top: ["", data]
    this.emitOp({ op: 'push', value: 0n });  // OP_0 pushes empty byte array
    this.emitOp({ op: 'swap' });

    // 520 iterations (max BSV element size)
    const REVERSE_MAX_BYTES = 520;
    for (let i = 0; i < REVERSE_MAX_BYTES; i++) {
      // Stack: [result, data]
      this.emitOp({ op: 'dup' });                              // result data data
      this.emitOp({ op: 'opcode', code: 'OP_SIZE' });          // result data data len
      this.emitOp({ op: 'nip' });                              // result data len
      this.emitOp({
        op: 'if',
        then: [
          { op: 'push', value: 1n },                           // result data 1
          { op: 'opcode', code: 'OP_SPLIT' },                  // result first remaining
          { op: 'swap' },                                      // result remaining first
          { op: 'rot' },                                       // remaining first result
          { op: 'opcode', code: 'OP_CAT' },                    // remaining (first||result)
          { op: 'swap' },                                      // (first||result) remaining
        ],
        else: undefined,
      });
    }

    // Stack: [reversed_result, remainder]. D12 BM-F3: the remainder is empty
    // only when the input fit in the 520 unrolled iterations. It used to be
    // dropped unchecked, so a longer input "reversed" to the reverse of its
    // first 520 bytes and the rest was silently discarded (two different
    // inputs could satisfy the same claim). Fail closed instead: the script
    // aborts unless the remainder is empty (OP_0 OP_EQUALVERIFY consumes it).
    this.emitOp({ op: 'push', value: 0n });
    this.emitOp({ op: 'opcode', code: 'OP_EQUALVERIFY' });

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  private lowerSubstr(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    // substr(data, start, length)
    // Compiled to: <data> <start> OP_SPLIT OP_NIP <length> OP_SPLIT OP_DROP
    if (args.length < 3) {
      throw new Error('substr requires 3 arguments');
    }

    const [data, start, length] = args as [string, string, string];

    // Push data
    const dataConsume = this.operandConsume(data, args, bindingIndex, lastUses);
    this.bringToTop(data, dataConsume);

    // Push start offset
    const startConsume = this.operandConsume(start, args, bindingIndex, lastUses);
    this.bringToTop(start, startConsume);

    // Split at start: [left, right]
    this.stackMap.pop(); // start consumed
    this.stackMap.pop(); // data consumed
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.push(null); // left part (discard)
    this.stackMap.push(null); // right part (keep)

    // Drop the left part (NIP removes second-from-top)
    this.emitOp({ op: 'nip' });
    this.stackMap.pop();
    const rightPart = this.stackMap.pop();
    this.stackMap.push(rightPart);

    // Push length
    const lenConsume = this.operandConsume(length, args, bindingIndex, lastUses);
    this.bringToTop(length, lenConsume);

    // Split at length: [result, remainder]
    this.stackMap.pop(); // length consumed
    this.stackMap.pop(); // right part consumed
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.push(null); // result (keep)
    this.stackMap.push(null); // remainder (discard)

    // Drop the remainder
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    this.stackMap.pop();

    this.stackMap.push(bindingName);
    this.trackDepth();
  }

  /**
   * Lower `__array_access(data, index)` — ByteString byte-level indexing.
   *
   * Compiled to:
   *   <data> <index> OP_SPLIT OP_NIP 1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM
   *
   * Stack trace:
   *   [..., data, index]
   *   OP_SPLIT  → [..., left, right]       (split at index)
   *   OP_NIP    → [..., right]             (discard left)
   *   push 1    → [..., right, 1]
   *   OP_SPLIT  → [..., firstByte, rest]   (split off first byte)
   *   OP_DROP   → [..., firstByte]         (discard rest)
   *   <00> OP_CAT OP_BIN2NUM → [..., numericValue]  (byte read UNSIGNED, 0..255)
   *
   * F-0166: a bare OP_BIN2NUM reads the byte sign-magnitude (0x80 = -0,
   * 0x81..0xff = -1..-127) while the interpreter and the source read 0..255,
   * so `assert(data[0n] < 100n)` accepted 0xff on chain. Appending a zero byte
   * (emitUnsignedBin2Num) makes every byte read as itself.
   */
  private lowerArrayAccess(
    bindingName: string,
    args: string[],
    bindingIndex: number,
    lastUses: Map<string, number>,
  ): void {
    if (args.length < 2) {
      throw new Error('__array_access requires 2 arguments (object, index)');
    }

    const [obj, index] = args as [string, string];

    // Push the data (ByteString) onto the stack
    const objConsume = this.operandConsume(obj, args, bindingIndex, lastUses);
    this.bringToTop(obj, objConsume);

    // Push the index onto the stack
    const indexConsume = this.operandConsume(index, args, bindingIndex, lastUses);
    this.bringToTop(index, indexConsume);

    // OP_SPLIT at index: stack = [..., left, right]
    this.stackMap.pop();  // index consumed
    this.stackMap.pop();  // data consumed
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.push(null);  // left part (discard)
    this.stackMap.push(null);  // right part (keep)

    // OP_NIP: discard left, keep right: stack = [..., right]
    this.emitOp({ op: 'nip' });
    this.stackMap.pop();
    const rightPart = this.stackMap.pop();
    this.stackMap.push(rightPart);

    // Push 1 for the next split (extract 1 byte)
    this.emitOp({ op: 'push', value: 1n });
    this.stackMap.push(null);

    // OP_SPLIT: split off first byte: stack = [..., firstByte, rest]
    this.stackMap.pop();  // 1 consumed
    this.stackMap.pop();  // right consumed
    this.emitOp({ op: 'opcode', code: 'OP_SPLIT' });
    this.stackMap.push(null);  // first byte (keep)
    this.stackMap.push(null);  // rest (discard)

    // OP_DROP: discard rest: stack = [..., firstByte]
    this.emitOp({ op: 'drop' });
    this.stackMap.pop();
    this.stackMap.pop();
    this.stackMap.push(null);

    // <00> OP_CAT OP_BIN2NUM: convert the byte to an UNSIGNED number (F-0166)
    this.emitUnsignedBin2Num();
    this.stackMap.pop();

    this.stackMap.push(bindingName);
    this.trackDepth();
  }
}

// ---------------------------------------------------------------------------
// Hex utility
// ---------------------------------------------------------------------------

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error(`Invalid hex string length: ${hex.length}`);
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    // R-087: see `hexNibble`. This path had NO validation at all — a
    // `load_const` string arriving from `--ir` was decoded with `parseInt`,
    // which turned 'gg' into NaN (stored as 0x00) and '0g' into 0x00, so a
    // malformed constant became a valid-looking push of the wrong bytes.
    const hi = hexNibble(hex.charCodeAt(i));
    const lo = hexNibble(hex.charCodeAt(i + 1));
    if (hi < 0 || lo < 0) {
      throw new Error(
        `Invalid hex string: non-hex character at offset ${i} in '${hex.slice(0, 32)}'`,
      );
    }
    bytes[i / 2] = (hi << 4) | lo;
  }
  return bytes;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * F-111 (requireBaked): identity side-table mapping each `push` op that
 * materialises a compile-time-baked property value (`load_prop` of a property
 * with `initialValue`) to that property's name. Kept off the op object itself
 * so Stack IR serialization and emitted bytes are unchanged. A peephole rule
 * that folds or drops the push yields new/no op objects, so absence of a
 * tagged op after optimization means the baked value has no commitment left.
 */
export const bakedPropPushOrigin = new WeakMap<StackOp, string>();

/**
 * Refuse a method that uses the array a private method returned.
 *
 * An array has no stack slot: only the body that builds it knows the names of its
 * elements. Such a call used to reach checkMultiSig when a temporary of the caller
 * happened to have the name of an array in the helper, which could be another array
 * than the returned one: the wrong keys could sign. A call whose result is ignored
 * is legal.
 */
function refuseReturnedArrays(program: ANFProgram, privateMethods: ReadonlyMap<string, ANFMethod>): void {
  // The private methods whose last binding is an array. Repeated until it stops
  // growing, for a method that returns the result of another one.
  const returning = new Set<string>();
  for (let size = -1; size !== returning.size;) {
    size = returning.size;
    for (const [name, method] of privateMethods) {
      if (!returning.has(name) && endsInArray(method.body, returning)) returning.add(name);
    }
  }
  if (returning.size === 0) return;

  // N-264: explicit work lists, here and in endsInArray, not recursion.
  type Work = { method: string; body: readonly ANFBinding[]; outer: ReadonlyMap<string, string> };
  const work: Work[] = program.methods
    .filter((m) => m.isPublic && m.name !== 'constructor')
    .reverse()
    .map((m) => ({ method: m.name, body: m.body, outer: new Map() }));
  const seen = new Set<string>();
  for (let next = work.pop(); next; next = work.pop()) {
    const { method, body, outer } = next;
    const results = new Map(outer); // binding -> the private method whose array it is
    for (const { name, value } of body) {
      const helper = results.size === 0 ? undefined
        : collectRefs(value).map((r) => results.get(r)).find((h) => h !== undefined);
      if (helper !== undefined) {
        throw new Error(
          `method '${method}' uses the array that private method '${helper}' returns, but the elements of a ` +
          `returned array are not known at compile time: build the array in the method that uses it`,
        );
      }
      results.delete(name);
      if (value.kind === 'if') {
        work.push({ method, body: value.then, outer: new Map(results) }, { method, body: value.else, outer: new Map(results) });
        const helper = helperArrayAtEnd(value, returning);
        if (helper !== undefined) results.set(name, helper);
      } else if (value.kind === 'loop') {
        work.push({ method, body: value.body, outer: new Map(results) });
      } else if (value.kind === 'method_call') {
        if (returning.has(value.method)) results.set(name, value.method);
        const callee = privateMethods.get(value.method);
        if (callee && !seen.has(value.method)) {
          seen.add(value.method);
          work.push({ method: value.method, body: callee.body, outer: new Map() });
        }
      }
    }
  }
}

/** The private method whose array is the value of an arm of `value`, as in `c ? this.mk() : [a, b]`. */
function helperArrayAtEnd(value: ANFValue, returning: ReadonlySet<string>): string | undefined {
  const work = [value];
  for (let next = work.pop(); next; next = work.pop()) {
    if (next.kind === 'method_call' && returning.has(next.method)) return next.method;
    if (next.kind !== 'if') continue;
    for (const arm of [next.else, next.then]) {
      if (arm.length > 0) work.push(arm[arm.length - 1]!.value);
    }
  }
  return undefined;
}

/** Whether the last binding of `body` can be an array; `returning` are the methods that return one. */
function endsInArray(body: readonly ANFBinding[], returning: ReadonlySet<string>): boolean {
  /** Binding `i` of `body`, which is an arm of the binding at `up`. */
  type At = { body: readonly ANFBinding[]; i: number; up: At | null };
  const work: At[] = [{ body, i: body.length - 1, up: null }];
  const seen = new Set<ANFBinding>();
  for (let at = work.pop(); at; at = work.pop()) {
    const binding = at.body[at.i];
    if (!binding || seen.has(binding)) continue;
    seen.add(binding);
    const { value } = binding;
    if (value.kind === 'array_literal') return true;
    if (value.kind === 'method_call' && returning.has(value.method)) return true;
    if (value.kind === 'if') {
      work.push({ body: value.then, i: value.then.length - 1, up: at }, { body: value.else, i: value.else.length - 1, up: at });
    } else if (value.kind === 'load_const' && typeof value.value === 'string' && value.value.startsWith('@ref:')) {
      const target = value.value.slice(5);
      for (let scope: At | null = at; scope; scope = scope.up) {
        let i = scope.i - 1;
        while (i >= 0 && scope.body[i]!.name !== target) i--;
        if (i < 0) continue;
        work.push({ body: scope.body, i, up: scope.up });
        break;
      }
    }
  }
  return false;
}

/**
 * Lower an ANF program to Stack IR.
 *
 * For each method, parameters are assumed to already be on the stack
 * (pushed by the Bitcoin VM from the scriptSig). The lowering tracks
 * named temporaries via a stack map and emits PICK/ROLL to materialise
 * values as needed.
 */
export function lowerToStack(program: ANFProgram): StackProgram {
  const methods: StackMethod[] = [];
  const privateMethods = new Map<string, ANFMethod>();

  for (const method of program.methods) {
    if (method.name !== 'constructor' && !method.isPublic) {
      privateMethods.set(method.name, method);
    }
  }
  refuseReturnedArrays(program, privateMethods);

  // R-010 / CL-BUG-091: OP_CODESEPARATOR placement is a CONTRACT-level
  // decision, taken before any method is lowered.
  //
  //  * If any method authenticates a `_codePart` witness, the contract gets a
  //    single separator at offset 1 of the locking script (emitted by `emit`)
  //    and NO per-method ones, so `scriptCode` spans the whole script and
  //    every byte of `_codePart` is recoverable from it.
  //  * Otherwise nothing needs authenticating, and each `checkPreimage` keeps
  //    its own separator at the method's entry — the pre-R-010 layout, which
  //    keeps the preimage small and, for a stateless contract, keeps a user
  //    `checkSig` on the near side of the separator where the SDK's signing
  //    path expects it.
  //
  // The two schemes are never mixed: a per-method separator emitted after the
  // script-level one would win and re-narrow `scriptCode`.
  const scriptLevelCodeSeparator = program.methods.some(
    m => (m.name === 'constructor' || m.isPublic)
      && computeUsesCodePart(m, program.properties, privateMethods),
  );

  for (const method of program.methods) {
    if (method.name !== 'constructor' && !method.isPublic) {
      continue;
    }
    const stackMethod = lowerMethod(
      method, program.properties, privateMethods, scriptLevelCodeSeparator,
    );
    methods.push(stackMethod);
  }

  pinCodePartLength(methods, program.properties);

  return {
    contractName: program.contractName,
    methods,
  };
}

/**
 * Baked value width, in bytes, of every fixed-size constructor-arg type.
 * Mirrors `STATE_FIELD_WIDTHS`' `raw`-encoded entries.
 */
const CONSTRUCTOR_SLOT_VALUE_BYTES: Readonly<Record<string, number>> = {
  PubKey: 33,
  Sha256: 32,
  Addr: 20,
  Ripemd160: 20,
  Point: 64,
  P256Point: 64,
  P384Point: 96,
};

/**
 * Byte length of the push header `encodePushData` puts in front of an N-byte
 * payload: the length byte itself up to 75, then OP_PUSHDATA1 / 2 / 4.
 */
function pushHeaderLen(valueBytes: number): number {
  if (valueBytes <= 75) return 1;
  if (valueBytes <= 0xff) return 2;
  if (valueBytes <= 0xffff) return 3;
  return 5;
}

/**
 * Deploy-time byte GROWTH of the single OP_0 placeholder a constructor slot of
 * this type occupies in the template, or `null` when the type has no
 * compile-time width.
 *
 * Mirrors the SDK's `encodeArg` (packages/runar-sdk/src/contract.ts): a
 * fixed-size data type bakes as `<push header><N value bytes>` over a 1-byte
 * placeholder, so it grows the script by `pushHeaderLen(N) + N - 1`.
 *
 * The header is NOT always one byte, and this function used to assume it was.
 * `P384Point` is 96 bytes — past the 75-byte direct-push ceiling — so the SDK
 * bakes it through OP_PUSHDATA1 as `4c 60 || <96>` and it grows the script by
 * 97, not 96. Under-counting by one emits an `exact` pin one byte short, and
 * every honest spend of such a contract fails OP_VERIFY with the funds already
 * locked. Deriving the header from the width keeps the next type above 75
 * bytes from repeating that silently.
 *
 * A boolean bakes as a single OP_TRUE/OP_0 opcode, the same width as the
 * placeholder, so it grows the script by nothing. `bigint` (minimally-encoded
 * Script number) and `ByteString` (arbitrary-length data push) depend on the
 * VALUE, which the compiler never sees — those return `null` and turn the pin
 * into a deploy-time slot (N-051) that the SDK fills in.
 */
function constructorSlotGrowth(type: string | undefined): number | null {
  if (type === undefined) return null;
  if (type === 'boolean') return 0;
  const valueBytes = CONSTRUCTOR_SLOT_VALUE_BYTES[type];
  if (valueBytes === undefined) return null;
  return pushHeaderLen(valueBytes) + valueBytes - 1;
}

/**
 * R-095 — resolve `delta` / `exact` on every `verify_code_part_len` op.
 *
 * A constructor slot exists only where a property is actually LOADED, and a
 * method is lowered before the methods after it, so no single method knows the
 * contract's full placeholder set. This runs once the whole program is lowered
 * and counts the placeholders that were really emitted, so an unused readonly
 * property contributes nothing — over-counting would inflate the pin and make
 * every honest spend unspendable.
 */
function pinCodePartLength(methods: StackMethod[], properties: ANFProperty[]): void {
  const pins: StackOp[] = [];
  const placeholders: number[] = [];

  // N-264: pre-order over nested if arms on an explicit stack — inlined
  // private methods nest D*K if-ops here, too deep to recurse on.
  const walk = (root: StackOp[]): void => {
    const stack: StackOp[][] = [root];
    const at: number[] = [0];
    while (stack.length > 0) {
      const top = stack.length - 1;
      const ops = stack[top]!;
      if (at[top]! >= ops.length) {
        stack.pop();
        at.pop();
        continue;
      }
      const op = ops[at[top]!++]!;
      if (op.op === 'if') {
        if (op.else) {
          stack.push(op.else);
          at.push(0);
        }
        stack.push(op.then);
        at.push(0);
      } else if (op.op === 'placeholder') {
        placeholders.push(op.paramIndex);
      } else if (op.op === 'verify_code_part_len') {
        pins.push(op);
      }
    }
  };
  // Mirror `emit`'s own filter exactly: the constructor StackMethod is never
  // emitted, so the placeholders it carries never become deploy-time slots and
  // must not be counted. (MessageBoard's constructor holds two `message`
  // placeholders; counting them demoted an otherwise-exact pin to a bound.)
  for (const m of methods) {
    if (m.name === 'constructor') continue;
    walk(m.ops);
  }
  if (pins.length === 0) return;

  // Matches the paramIndex space `lowerLoadProp` assigns.
  const ctorProps = properties.filter(p => p.initialValue === undefined);

  let delta = 0;
  let exact = true;
  for (const paramIndex of placeholders) {
    const growth = constructorSlotGrowth(ctorProps[paramIndex]?.type);
    if (growth === null) {
      // No compile-time width: the emitter records the length field as a
      // deploy-time `codePartLenSlots` entry (N-051) and the SDK patches it.
      exact = false;
    } else {
      delta += growth;
    }
  }

  for (const pin of pins) {
    if (pin.op !== 'verify_code_part_len') continue;
    pin.delta = delta;
    pin.exact = exact;
  }
}

/**
 * Check whether a method's body contains a check_preimage binding.
 * If so, the unlocking script will push an implicit <sig> parameter
 * before all declared parameters and we must account for it in the
 * stack map.
 */
function methodUsesCheckPreimage(
  bindings: ANFBinding[],
  privateMethods?: Map<string, ANFMethod>,
): boolean {
  return someReachableBinding(bindings, privateMethods, (b) => b.value.kind === 'check_preimage');
}

/**
 * True when `pred` holds for some binding reachable from `bindings` through
 * if arms, loop bodies and (when `privateMethods` is given) the bodies of
 * called private methods. N-264: an explicit work list, not recursion — a
 * chain of D helpers each calling the next under K nested ifs is D*K levels
 * deep through those edges and overflowed the JS stack. The answer is plain
 * reachability, exactly what the recursive walk (which pruned a method only
 * when it was already on the current call path) computed.
 */
function someReachableBinding(
  bindings: ANFBinding[],
  privateMethods: Map<string, ANFMethod> | undefined,
  pred: (b: ANFBinding) => boolean,
): boolean {
  const work: ANFBinding[][] = [bindings];
  const seen = new Set<string>();
  while (work.length > 0) {
    for (const b of work.pop()!) {
      if (pred(b)) return true;
      if (b.value.kind === 'if') {
        work.push(b.value.else, b.value.then);
      } else if (b.value.kind === 'loop') {
        work.push(b.value.body);
      } else if (b.value.kind === 'method_call' && privateMethods) {
        const target = privateMethods.get(b.value.method);
        if (target && !seen.has(target.name)) {
          seen.add(target.name);
          work.push(target.body);
        }
      }
    }
  }
  return false;
}

/**
 * State-field types stored with a push-data length prefix, so the on-chain
 * reader must `emitPushDataDecode` them and the on-chain writer must
 * `emitPushDataEncode` them.
 *
 * Single source of truth for that classification. Every site that used to test
 * the literal string `'ByteString'` must go through here: the SDKs'
 * deploy-time `encodeStateValue` (packages/runar-sdk/src/state.ts) enumerates
 * the FIXED-SIZE types — PubKey, Addr, Ripemd160, Sha256, Point, P256Point,
 * P384Point — and push-data-frames everything else, `Sig` and
 * `SigHashPreimage` included. A writer and a reader that disagree about this
 * set build a continuation output the next spend cannot decode.
 *
 * `RabinSig` / `RabinPubKey` are deliberately absent: they are bigint aliases
 * stored as a bare 8-byte NUM2BIN word (see `isNumericStateType` peers in the
 * other tiers).
 */
function isVariableLengthStateType(type: string): boolean {
  return type === 'ByteString' || type === 'Sig' || type === 'SigHashPreimage';
}

/**
 * N-045: the declared byte width of a fixed-width byte type, or `undefined`
 * for every other type. MUST match the reader's size table in
 * `lowerDeserializeState` (and runar-ir-schema's STATE_FIELD_WIDTHS). Also
 * the width table of the #180 / #213 parameter entry gate.
 */
function fixedWidthStateBytes(type: string): number | undefined {
  switch (type) {
    case 'PubKey': return 33;
    case 'Addr': return 20;
    case 'Ripemd160': return 20;
    case 'Sha256': return 32;
    case 'Point': return 64;
    case 'P256Point': return 64;
    case 'P384Point': return 96;
    default: return undefined;
  }
}

// ---------------------------------------------------------------------------
// #180 / #213 / D13: which public-method parameters get a width gate
// ---------------------------------------------------------------------------

/**
 * Built-ins that consume a PubKey's bytes without copying them anywhere: a
 * signature check, or a fixed-width digest.
 */
const PUBKEY_VERIFY_FUNCS: ReadonlySet<string> = new Set(['checkSig', 'checkMultiSig', 'hash160']);

/** Every binding reachable from `bs`, nested `if` arms and loop bodies included. */
function flattenBindings(bs: ANFBinding[], out: ANFBinding[] = []): ANFBinding[] {
  for (const b of bs) {
    out.push(b);
    const v = b.value;
    if (v.kind === 'if') {
      flattenBindings(v.then, out);
      flattenBindings(v.else, out);
    } else if (v.kind === 'loop') {
      flattenBindings(v.body, out);
    }
  }
  return out;
}

/**
 * The names of the bindings whose value flows OUT of a body without being
 * referenced: the last binding of the method body (a private helper's return
 * value) and of every nested `if` arm and loop body (an arm's value, e.g. a
 * ternary). Such a temp has no direct reference to inspect, so it counts as an
 * "other use" (fail closed): `pick ? a : b` or `return k` must not launder a
 * PubKey past the D13 exemption.
 */
function collectValueTails(bs: ANFBinding[], out: Set<string> = new Set()): Set<string> {
  if (bs.length > 0) out.add(bs[bs.length - 1]!.name);
  for (const b of bs) {
    const v = b.value;
    if (v.kind === 'if') {
      collectValueTails(v.then, out);
      collectValueTails(v.else, out);
    } else if (v.kind === 'loop') {
      collectValueTails(v.body, out);
    }
  }
  return out;
}

/**
 * The temps a value reads DIRECTLY (nested arms are visited as their own
 * bindings by `flattenBindings`). Every kind is listed: a new ANF kind must
 * be added here, in all seven tiers and in the Lean model (`directRefs`).
 */
function directRefs(v: ANFValue): string[] {
  switch (v.kind) {
    case 'load_const':
      return typeof v.value === 'string' && v.value.startsWith('@ref:') ? [v.value.slice(5)] : [];
    case 'bin_op': return [v.left, v.right];
    case 'unary_op': return [v.operand];
    case 'call': return v.args;
    case 'method_call': return [v.object, ...v.args];
    case 'if': return [v.cond];
    case 'assert': return [v.value];
    case 'update_prop': return [v.value];
    case 'check_preimage': return [v.preimage];
    case 'deserialize_state': return [v.preimage];
    case 'add_output': return [v.satoshis, ...v.stateValues, v.preimage];
    case 'add_raw_output': return [v.satoshis, v.scriptBytes];
    case 'add_data_output': return [v.satoshis, v.scriptBytes];
    case 'array_literal': return v.elements;
    case 'load_param':
    case 'load_prop':
    case 'get_state_script':
    case 'loop':
    case 'raw_script':
      return [];
  }
}

/**
 * D13: does the temp `name` (defined in a method whose flattened body is
 * `body`) only ever reach `PUBKEY_VERIFY_FUNCS` — directly, through an
 * `@ref:` alias, an array literal, or a private helper's parameter? Any
 * other use (cat, comparison, output, state write, another built-in, ...)
 * answers false, and so does a temp in `tails` (it leaves its body as an
 * arm's or a helper's value; see `collectValueTails`).
 */
function onlyVerifiedTemp(
  name: string,
  body: ANFBinding[],
  tails: Set<string>,
  privateMethods: Map<string, ANFMethod>,
  onPath: Set<string> = new Set(),
): boolean {
  if (tails.has(name)) return false;
  // Locals are re-bound by name (branch merges), so an alias chain can cycle
  // (`nk` read by a binding named `nk`). A cycle is answered "other use"
  // (gate), as the Lean model's fuel-bounded walk answers it.
  if (onPath.has(name)) return false;
  onPath.add(name);
  try {
  for (const b of body) {
    const v = b.value;
    if (!directRefs(v).includes(name)) continue;
    if (v.kind === 'call') {
      if (PUBKEY_VERIFY_FUNCS.has(v.func)) continue;
      return false;
    }
    if ((v.kind === 'load_const' || v.kind === 'array_literal')) {
      if (onlyVerifiedTemp(b.name, body, tails, privateMethods, onPath)) continue;
      return false;
    }
    if (v.kind === 'method_call' && v.object !== name) {
      const pm = privateMethods.get(v.method);
      if (!pm) return false;
      for (let i = 0; i < v.args.length; i++) {
        if (v.args[i] !== name) continue;
        const p = pm.params[i];
        if (!p || !onlyVerifiedParam(p.name, pm, privateMethods)) return false;
      }
      continue;
    }
    return false;
  }
  return true;
  } finally {
    onPath.delete(name);
  }
}

/** Every `load_param pname` in `m`'s body satisfies `onlyVerifiedTemp`. */
function onlyVerifiedParam(
  pname: string,
  m: ANFMethod,
  privateMethods: Map<string, ANFMethod>,
): boolean {
  const body = flattenBindings(m.body);
  const tails = collectValueTails(m.body);
  for (const b of body) {
    if (b.value.kind === 'load_param' && b.value.name === pname
        && !onlyVerifiedTemp(b.name, body, tails, privateMethods)) {
      return false;
    }
  }
  return true;
}

/**
 * #180 / #213 / D13 — THE rule (spec/type-system.md, "Fixed-width
 * parameters"): a public method's parameter is width-gated at entry iff its
 * type is fixed-width (`fixedWidthStateBytes`), except a `PubKey` whose value
 * only ever reaches checkSig / checkMultiSig / hash160. That exemption keeps
 * a plain P2PKH on its standard template; OP_CHECKSIG and the 20-byte digest
 * consume such a key without copying its bytes anywhere. A raw_script (asm)
 * takes its operands by stack position, so one with inputs that the method
 * reaches ends the exemption for all its keys (F-0408). `Sig` is never
 * gated (variable-width DER). Mirrored by `paramWidthGate?` in
 * runar-verification/RunarVerification/Pipeline.lean.
 */
function paramNeedsWidthGate(
  name: string,
  type: string,
  method: ANFMethod,
  privateMethods: Map<string, ANFMethod>,
): boolean {
  if (fixedWidthStateBytes(type) === undefined) return false;
  if (type === 'PubKey') {
    return !onlyVerifiedParam(name, method, privateMethods)
      || popsSlots(method, privateMethods);
  }
  return true;
}

/** Whether `method` reaches an `asm()` span that pops stack slots. */
function popsSlots(method: ANFMethod, privateMethods: Map<string, ANFMethod>): boolean {
  return someReachableBinding(method.body, privateMethods, (b) => b.value.kind === 'raw_script' && b.value.in_arity > 0);
}

/**
 * F-0408: the first use of a PubKey parameter that `paramNeedsWidthGate` does
 * not see, or null.
 *
 * The gate follows `load_param` bindings, which is how every frontend reads a
 * parameter. `--ir` input can also name the parameter's slot directly, or read
 * it through a name some method on the way gave it (an inlined helper's
 * undeclared `load_param` finds whatever slot carries that name). This walk
 * follows the key by name through every method it reaches and ignores order
 * and rebinding, so it can see too many uses, never too few.
 *
 * A key named like a mutable property waits under `__param_<name>` (issue
 * #130), so there the name itself means the state slot, not the key.
 */
function hiddenKeyUse(
  method: ANFMethod,
  key: string,
  privateMethods: ReadonlyMap<string, ANFMethod>,
  properties: ANFProperty[],
): { method: string; binding: string } | null {
  /** The methods the key may be live in, each with the names that may hold it. */
  const own = properties.some((p) => p.name === key && !p.readonly) ? [] : [key];
  const reached: Array<{ m: ANFMethod; names: Set<string> }> = [{ m: method, names: new Set(own) }];
  /** Those names over all methods: what an undeclared read may find. */
  const anywhere = new Set(own);
  const returning = new Set<string>();
  let changed = true;
  const add = (set: Set<string>, name: string): void => {
    if (!set.has(name)) {
      set.add(name);
      changed = true;
    }
  };
  const reach = (m: ANFMethod): Set<string> => {
    let entry = reached.find((r) => r.m === m);
    if (!entry) {
      entry = { m, names: new Set() };
      reached.push(entry);
      changed = true;
    }
    return entry.names;
  };
  /** May a slot some other method named `name`, or a hidden one (`__param_k`, `k#@1`), hold the key? */
  const outerHolds = (name: string): boolean => {
    const slot = name.split('#')[0]!.replace(/^__param_/, '');
    return slot === key || anywhere.has(slot) || anywhere.has(name);
  };
  /** Does a `load_param` / `load_prop` of `name` in `m` yield the key? */
  const readHolds = (v: ANFValue & { name: string }, m: ANFMethod, names: Set<string>): boolean => {
    const prop = v.kind === 'load_prop' ? properties.find((p) => p.name === v.name) : undefined;
    if (prop) return !prop.readonly && anywhere.has(v.name);
    if (m.params.some((p) => p.name === v.name)) return names.has(v.name) || (m === method && v.name === key);
    if (outerHolds(v.name)) add(names, v.name);
    return names.has(v.name);
  };
  /** Does the operand `ref` in `m` yield the key? */
  const refHolds = (ref: string, m: ANFMethod, names: Set<string>): boolean =>
    names.has(ref) || (outerHolds(ref) && (ref.includes('#') || !leavesSlot(ref, m, privateMethods, new Set())));
  const refsHold = (v: ANFValue, m: ANFMethod, names: Set<string>): boolean =>
    directRefs(v).some((r) => refHolds(r, m, names));
  /** Does the last binding of `bs`, its value, hold the key? */
  const tailHolds = (bs: ANFBinding[], m: ANFMethod, names: Set<string>): boolean =>
    bs.length > 0 && refHolds(bs[bs.length - 1]!.name, m, names);

  /** One pass over a block; the name of the first binding that uses the key. */
  const walk = (bs: ANFBinding[], m: ANFMethod, names: Set<string>): string | null => {
    for (const b of bs) {
      const v = b.value;
      let holds = false;
      if (v.kind === 'load_param' || v.kind === 'load_prop') {
        holds = readHolds(v, m, names);
      } else if (v.kind === 'load_const' || v.kind === 'array_literal') {
        holds = refsHold(v, m, names);
      } else if (v.kind === 'method_call' && !names.has(v.object) && privateMethods.has(v.method)) {
        const callee = privateMethods.get(v.method)!;
        const calleeNames = reach(callee);
        for (let i = 0; i < v.args.length && i < callee.params.length; i++) {
          if (!refHolds(v.args[i]!, m, names)) continue;
          add(calleeNames, callee.params[i]!.name);
          add(anywhere, callee.params[i]!.name);
        }
        holds = returning.has(callee.name);
      } else if (v.kind === 'get_state_script') {
        if (properties.some((p) => !p.readonly && anywhere.has(p.name))) return b.name;
      } else if (!(v.kind === 'call' && PUBKEY_VERIFY_FUNCS.has(v.func)) && refsHold(v, m, names)) {
        return b.name;
      }
      if (v.kind === 'if') {
        const use = walk(v.then, m, names) ?? walk(v.else, m, names);
        if (use !== null) return use;
        holds = tailHolds(v.then, m, names) || tailHolds(v.else, m, names);
      } else if (v.kind === 'loop') {
        const use = walk(v.body, m, names);
        if (use !== null) return use;
        holds = tailHolds(v.body, m, names);
      }
      if (holds) {
        add(names, b.name);
        add(anywhere, b.name);
      }
    }
    return null;
  };

  while (changed) {
    changed = false;
    for (let i = 0; i < reached.length; i++) {
      const { m, names } = reached[i]!;
      const use = walk(m.body, m, names);
      if (use !== null) return { method: m.name, binding: use };
      if (tailHolds(m.body, m, names)) add(returning, m.name);
    }
  }
  return null;
}

/**
 * Does every binding of `name` in `m` leave a stack slot of that name? One that
 * leaves none (an assert, an array literal, a call of a helper without a result)
 * still satisfies the IR scope rule, and an operand naming it then finds an
 * outer slot. A name no binding of `m` has is a parameter or a loop iterator,
 * which has a slot. `seen` holds the names already being checked.
 */
function leavesSlot(
  name: string,
  m: ANFMethod,
  privateMethods: ReadonlyMap<string, ANFMethod>,
  seen: Set<string>,
): boolean {
  const id = `${m.name}\n${name}`;
  if (seen.has(id)) return true;
  seen.add(id);
  const tail = (bs: ANFBinding[], of: ANFMethod): boolean =>
    bs.length > 0 && leavesSlot(bs[bs.length - 1]!.name, of, privateMethods, seen);
  return flattenBindings(m.body).every((b) => {
    if (b.name !== name) return true;
    const v = b.value;
    switch (v.kind) {
      case 'load_const': return directRefs(v).every((r) => leavesSlot(r, m, privateMethods, seen));
      case 'call': return !['assert', 'exit', 'super'].includes(v.func);
      case 'if': return (v.results ?? []).length === 0 && tail(v.then, m) && tail(v.else, m);
      case 'method_call': {
        const callee = privateMethods.get(v.method);
        return callee !== undefined && tail(callee.body, callee);
      }
      case 'raw_script': return v.out_arity === 1;
      case 'assert':
      case 'update_prop':
      case 'deserialize_state':
      case 'array_literal':
      case 'loop':
        return false;
      default: return true;
    }
  });
}

/**
 * F-0408: refuse an `--ir` program whose script leaves out the width gate of a
 * PubKey parameter and still copies the parameter somewhere. Run on the ANF
 * that was lowered, where the gate was decided. The source path does not run
 * it: the frontends read a parameter's value through `load_param`.
 * Shared diagnostic, 7 tiers.
 */
export function assertIrPubKeyWidthGates(program: ANFProgram): void {
  const privateMethods = new Map(
    program.methods.filter((m) => !m.isPublic && m.name !== 'constructor').map((m) => [m.name, m]),
  );
  for (const m of program.methods) {
    if (!m.isPublic || m.name === 'constructor') continue;
    for (const p of m.params) {
      if (p.type !== 'PubKey' || paramNeedsWidthGate(p.name, p.type, m, privateMethods)) continue;
      const use = hiddenKeyUse(m, p.name, privateMethods, program.properties);
      if (use !== null) {
        throw new Error(
          `IR validation: method '${m.name}': PubKey parameter '${p.name}' is used by binding '${use.binding}' of method '${use.method}' ` +
          'outside checkSig / checkMultiSig / hash160, and is reached there by name, not through load_param of the parameter; ' +
          'its width gate (#180/#213) would be left out',
        );
      }
    }
  }
}

/**
 * Whether a method READS (via load_prop) any property in `varLenProps`.
 *
 * Issue #100: such a terminal method needs `_codePart` for the preimage-relative
 * state offset. The caller decides which properties qualify — see
 * `computeUsesCodePart`, which passes EVERY mutable property once the contract
 * carries variable-length state (R-074), and the empty set otherwise so that
 * contracts with only fixed-size state, and methods that read only readonly
 * fields baked into the locking script, keep their original terminal codegen.
 *
 * C18: the read may happen entirely inside a private helper reached via
 * `method_call` (private methods are inlined by `inlineMethodCall`, so the
 * load_prop executes in the caller's stack context at runtime). Recurse
 * through private method bodies exactly like `methodUsesCheckPreimage` does,
 * with the same cycle guard, or a public method whose only var-len state read
 * is behind a helper silently skips `_codePart` and falls back to the
 * deploy-time constant instead of the live on-chain state.
 */
function methodReadsVarLenState(
  bindings: ANFBinding[],
  varLenProps: Set<string>,
  privateMethods?: Map<string, ANFMethod>,
): boolean {
  return someReachableBinding(
    bindings,
    privateMethods,
    // F-0048: `getStateScript()` reads every mutable property.
    (b) => (b.value.kind === 'load_prop' && varLenProps.has(b.value.name))
      || (varLenProps.size > 0 && isGetStateScript(b.value)),
  );
}

/** True for a `this.getStateScript()` binding, in either ANF spelling. */
function isGetStateScript(v: ANFValue): boolean {
  return v.kind === 'get_state_script' || (v.kind === 'method_call' && v.method === 'getStateScript');
}

/**
 * The mutable properties `bindings` READ, at any `if` / `loop` depth and
 * through private helpers: a `load_prop` reads its property, a
 * `getStateScript()` reads every mutable property.
 */
function stateReadsIn(
  bindings: ANFBinding[],
  properties: ANFProperty[],
  privateMethods: Map<string, ANFMethod>,
): Set<string> {
  const mutable = properties.filter(p => !p.readonly).map(p => p.name);
  const reads = new Set<string>();
  someReachableBinding(bindings, privateMethods, (b) => {
    if (isGetStateScript(b.value)) for (const n of mutable) reads.add(n);
    else if (b.value.kind === 'load_prop' && mutable.includes(b.value.name)) reads.add(b.value.name);
    return false;
  });
  return reads;
}

/**
 * F-0048: which mutable-property slots each `getStateScript()` may CONSUME.
 *
 * Recorded only for a call in the method's own body or an `if` arm of it
 * (any depth): there "later" is well defined, and a property no later binding
 * reads (`readAfter` carries what the enclosing scopes read after the arm) is
 * consumed exactly as before. A call in a loop body runs again on the next
 * iteration and a call in a private helper can be inlined at several sites,
 * so those are not recorded and copy every slot; the leftover slots are
 * removed by the method's final cleanup.
 */
const getStateScriptConsumable = new WeakMap<ANFValue, Set<string>>();

function recordConsumableStateProps(
  bindings: ANFBinding[],
  readAfter: ReadonlySet<string>,
  properties: ANFProperty[],
  privateMethods: Map<string, ANFMethod>,
): void {
  const mutable = properties.filter(p => !p.readonly).map(p => p.name);
  let after = new Set(readAfter);
  for (let i = bindings.length - 1; i >= 0; i--) {
    const v = bindings[i]!.value;
    if (isGetStateScript(v)) {
      getStateScriptConsumable.set(v, new Set(mutable.filter(n => !after.has(n))));
    } else if (v.kind === 'if') {
      recordConsumableStateProps(v.then, after, properties, privateMethods);
      recordConsumableStateProps(v.else, after, properties, privateMethods);
    }
    after = new Set([...after, ...stateReadsIn([bindings[i]!], properties, privateMethods)]);
  }
}

/**
 * F-0173: the one sentence every tier gives a `method_call` whose method is
 * not a private method of the contract (stack lowering here; the IR gates
 * prefix it with "IR validation: method '<m>': ").
 */
export function methodCallTargetMessage(target: string): string {
  return `method_call '${target}' does not name a private method of this contract; ` +
    `a builtin is a 'call', where the IR rules that guard it apply`;
}

/**
 * N-055: the one diagnostic all seven tiers give an `--ir` program whose
 * `method_call` reaches a private method that holds an output intrinsic. The
 * source frontend inlines such helpers before ANF, so the intrinsic always sits
 * in the public method; `--ir` has no delegation support, and the scaffolding
 * check (N-101) and `methodUsesCodePart` only look at the public method's own
 * bindings, so the delegated output would be built and then silently left out
 * of the committed continuation.
 */
const IR_OUTPUT_DELEGATION_ERROR =
  'output intrinsics must be called from the public method or an inlined helper; ' +
  '--ir method_call delegation is not supported';

/** True if `bindings`, at any `if` / `loop` depth, hold an output intrinsic. */
function containsOutputIntrinsic(bindings: ANFBinding[]): boolean {
  return bindings.some((b) => {
    const v = b.value;
    if (v.kind === 'add_output' || v.kind === 'add_raw_output' || v.kind === 'add_data_output') return true;
    if (v.kind === 'if') return containsOutputIntrinsic(v.then) || containsOutputIntrinsic(v.else);
    if (v.kind === 'loop') return containsOutputIntrinsic(v.body);
    return false;
  });
}

/** True if an `if` arm or loop body inside `value`, at any depth, binds `name`, or a loop iterates it. */
function bindsNested(value: ANFValue, name: string): boolean {
  const binds = (body: ANFBinding[]): boolean => body.some((b) => b.name === name || bindsNested(b.value, name));
  if (value.kind === 'if') return binds(value.then) || binds(value.else);
  if (value.kind === 'loop') return value.iterVar === name || binds(value.body);
  return false;
}

function methodUsesCodePart(bindings: ANFBinding[]): boolean {
  for (const b of bindings) {
    // R-287: `add_data_output` belongs here too. The five non-TS/Rust tiers
    // already listed it; from source the omission was invisible because
    // `continuationShape` makes `hasDataOutput` imply a continuation, so the
    // `computeStateOutput` clause below always fired first. The `--ir` front
    // door carries no such coupling, and an ANF program whose only trigger is
    // a data output compiled to a different script here than in Go / Python /
    // Ruby / Java / Zig. `tests/r287-code-part-predicate-parity.test.ts` pins
    // all seven lists together.
    if (b.value.kind === 'add_output'
        || b.value.kind === 'add_raw_output'
        || b.value.kind === 'add_data_output') return true;
    // Single-output stateful continuation uses computeStateOutput/computeStateOutputHash
    if (b.value.kind === 'call' && (b.value.func === 'computeStateOutput' || b.value.func === 'computeStateOutputHash')) return true;
    // Recurse into if-else branches and loops
    if (b.value.kind === 'if') {
      if (methodUsesCodePart(b.value.then) || methodUsesCodePart(b.value.else)) return true;
    }
    if (b.value.kind === 'loop' && methodUsesCodePart(b.value.body)) return true;
  }
  return false;
}

/**
 * Whether a method's unlocking script carries the `_codePart` implicit
 * parameter: it verifies a preimage AND either builds a continuation output or
 * reads variable-length state (issue #100).
 *
 * Hoisted out of `lowerMethod` because R-010 needs the answer for EVERY method
 * before lowering ANY of them — the OP_CODESEPARATOR placement is a
 * contract-level decision (see `lowerToStack`).
 */
function computeUsesCodePart(
  method: ANFMethod,
  properties: ANFProperty[],
  privateMethods: Map<string, ANFMethod>,
): boolean {
  if (!methodUsesCheckPreimage(method.body, privateMethods)) return false;
  // This predicate MUST agree with the branch `lowerDeserializeState` actually
  // takes, and that branch keys off a CONTRACT-level fact: `hasVariableLength`
  // — does ANY mutable property carry a push-data length prefix. When one
  // does, the state section can only be located via the `_codePart`-relative
  // offset, so the WHOLE deserialization is gated on `_codePart`; without it
  // the pass hits its `!stackMap.has('_codePart')` shortcut, pushes NO mutable
  // property, and every `load_prop` falls through to the DEPLOY-TIME
  // constructor placeholder instead of the live on-chain value.
  //
  // Two narrower versions of this question have already been wrong here:
  //   R-015 (CL-BUG-138) asked the wrong TYPE question — "is it literally
  //   ByteString" rather than what `isVariableLengthStateType` says.
  //   R-074 asked the wrong SCOPE question — "does this method read a
  //   var-length property", when reading the fixed-size SIBLING of one is just
  //   as gated. A terminal read of a `bigint` next to a `ByteString`
  //   authorised against the deploy-time value forever.
  // So ask the deserializer's own question: if the contract has var-length
  // state, EVERY mutable-property read needs `_codePart`.
  const mutableProps = properties.filter(p => !p.readonly);
  const readsNeedCodePart = mutableProps.some(p => isVariableLengthStateType(p.type))
    ? new Set(mutableProps.map(p => p.name))
    : new Set<string>();
  return methodUsesCodePart(method.body)
    || methodReadsVarLenState(method.body, readsNeedCodePart, privateMethods);
}

function lowerMethod(
  method: ANFMethod,
  properties: ANFProperty[],
  privateMethods: Map<string, ANFMethod>,
  scriptLevelCodeSeparator: boolean,
): StackMethod {
  const paramNames = method.params.map(p => p.name);

  // If the method uses checkPreimage, the unlocking script pushes implicit
  // params before all declared parameters (OP_PUSH_TX pattern).
  // _codePart: full code script (locking script minus state) as ByteString.
  // (BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
  // preimage — see lowerCheckPreimage — so NO _opPushTxSig witness item is
  // pushed. The unlocking script provides only the preimage.)
  // _codePart is needed for continuation builders (add_output/add_raw_output)
  // OR when the method reads variable-length (ByteString) mutable state — the
  // deserialization needs it for the preimage-relative offset (issue #100).
  const usesCodePart = computeUsesCodePart(method, properties, privateMethods);
  if (usesCodePart) {
    paramNames.unshift('_codePart');
  }

  const ctx = new LoweringContext(paramNames, properties, privateMethods);
  ctx.slotsReadByPosition = popsSlots(method, privateMethods);
  // R-010: when the emitter places the script-level separator, `checkPreimage`
  // must NOT emit a per-method one — a later separator would win and re-narrow
  // `scriptCode`, undoing the `_codePart` authentication.
  ctx.setScriptLevelCodeSeparator(scriptLevelCodeSeparator);

  // W3 / BoolBamboozle: a public method's `boolean` parameters arrive from the
  // unlocking script as arbitrary bytes. Pin each of them to the ABI domain
  // {empty, 0x01} before a single body opcode runs — see emitBooleanParamGate.
  // Constructor args are baked into the locking script by the assembler, never
  // pushed by a spender, so only public methods need the gate.
  //
  // #180 / #213: likewise pin each fixed-width parameter to its declared
  // width (see emitFixedWidthParamGate / paramNeedsWidthGate). One loop, in
  // declaration order, so every tier and the Lean model agree on the order.
  if (method.isPublic) {
    for (const param of method.params) {
      if (param.type === 'boolean') {
        ctx.emitBooleanParamGate(param.name);
      } else if (paramNeedsWidthGate(param.name, param.type, method, privateMethods)) {
        ctx.emitFixedWidthParamGate(param.name, param.type);
      }
    }
  }

  // Only a method holding a recordable call pays for the walk (helpers are
  // not searched: a call there is never recorded).
  if (someReachableBinding(method.body, undefined, (b) => isGetStateScript(b.value))) {
    recordConsumableStateProps(method.body, new Set(), properties, privateMethods);
  }

  // Pass terminalAssert=true for public methods so the last assert leaves
  // its value on the stack (Bitcoin Script requires a truthy top-of-stack).
  ctx.lowerBindings(method.body, method.isPublic);

  // Clean up excess stack items below the top-of-stack boolean.
  //
  // Bitcoin Script's CLEANSTACK rule requires exactly one item on the stack
  // at end-of-script. Excess items can come from `deserialize_state` (stateful
  // methods reading mutable fields), from readonly-field-binding patterns in
  // the method body (force-embedding readonly fields by referencing them),
  // or from any other mid-method binding whose value isn't consumed by an
  // assert. The previous gate of `hasDeserializeState` missed the readonly-
  // only path, causing all-readonly terminal methods to emit a script that
  // failed CLEANSTACK on mainnet — "Script did not clean its stack".
  //
  // `cleanupExcessStack()` is idempotent (no-op when `stackMap.depth === 1`),
  // so running it unconditionally for public methods is safe — it adds
  // appropriate `OP_NIP` opcodes only when the stack genuinely needs cleanup.
  if (method.isPublic) {
    ctx.cleanupExcessStack();
  }

  const { ops, maxStackDepth } = ctx.result;

  if (maxStackDepth > MAX_STACK_DEPTH) {
    throw new Error(
      `Method '${method.name}' exceeds maximum stack depth of ${MAX_STACK_DEPTH} ` +
      `(actual: ${maxStackDepth}). Simplify the contract logic.`,
    );
  }

  return {
    name: method.name,
    ops,
    maxStackDepth,
    usesCodePart,
    needsCodeSeparator: scriptLevelCodeSeparator,
  };
}
