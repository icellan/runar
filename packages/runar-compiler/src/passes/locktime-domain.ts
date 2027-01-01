/**
 * D26: a block-height locktime gate must pin the locktime domain.
 *
 * Consensus reads an nLockTime below 500,000,000 as a block height and one at
 * or above it as a Unix timestamp. A script that asserts
 * `extractLocktime(p) >= H` for a height H is therefore passed by any
 * locktime >= 500,000,000: the transaction is final at once (the time is far
 * below the chain's median time) and the gate never held. The sequence guard
 * (#131, `extractSequence !== 0xffffffff`) does not help.
 *
 * A GATE is a lower-bound compare on a locktime read: `lt >= X`, `lt > X`,
 * `X <= lt`, `X < lt`, where `lt` is `extractLocktime(...)`, a local bound to
 * it, or a private helper's parameter that a call passes it (a DIRECT read).
 * `currentBlockHeight()` is NOT a read here: it asserts its own value
 * `< 500000000` at the call (04-anf-lower.ts), so it is a height by
 * construction. A local bound to both is still read fail-closed (DERIVED). It is not a gate
 * when X is a literal in the timestamp domain (`>= N` with N >= 500000000,
 * `> N` with N >= 499999999): a height-domain locktime can never pass that, so
 * it pins the domain itself, nor for the vacuous `>= 0n` that every locktime
 * passes. A value DERIVED from a read is read fail-closed:
 * any lower-bound compare on it is a gate, whatever X is, and no compare on it
 * is a pin. A value is derived when it comes out of an arithmetic, bitwise or
 * shift operator (`+ - * / % & | ^ << >>`, unary `-` `~`), a ternary arm or a
 * builtin call that takes a read, or out of a local (or helper parameter) of
 * which some binding is not a direct read (`let lt = extractLocktime(p); ...;
 * lt = 0n` makes every use of `lt` derived). Upper-bound and equality compares are not gates
 * (an upper bound fails on its own for a timestamp-domain locktime, and a
 * "not after" bound is the spender's choice anyway).
 *
 * A PIN is an asserted domain bound on a locktime read, in the shape of the
 * #131 sequence guard: the asserted condition itself or a conjunct of its
 * top-level `&&` chain (never under `!` or `||`), against a bigint literal:
 *   height:    `lt < N` (0 < N <= 500000000), `lt <= N` (0 <= N < 500000000)
 *   timestamp: `lt >= N` (N >= 500000000),    `lt > N` (N >= 499999999)
 * and the reversed spellings.
 *
 * The rule is PER PATH, with D18's path walk (continuation-rules.ts) and two
 * bits, gate seen / pin seen: every path through a public method (if arms
 * unioned, a loop body unioned with skipping it, a private helper composed with
 * its exit states) that carries a gate must also carry a pin, before or after
 * it. The --ir path re-derives the same rule from the ANF.
 *
 * F-0459: a lower bound has many spellings that are no lower-bound COMPARE:
 * `!(lt < H)`, `within(lt, H, x)`, `max(lt, H) === lt`, `-lt <= -H`, and
 * `if (lt < H) { assert(false); }` all let only `lt >= H` through. So each value
 * also carries a level (see "Levels" below) that says whether a boolean's true
 * or false outcome relies on a large locktime, and a second, stricter-only gate
 * (G2) is charged where such a boolean is CONSUMED with that outcome:
 *   - `assert(e)` when e being true relies on it;
 *   - an `if` / ternary arm the condition enters on it (a boolean ternary with
 *     a literal arm, `&&` and `||` are values instead, whose outcome carries it,
 *     unless the other arm may fail the script: see branchStates);
 *   - a boolean passed to a builtin;
 *   - a locktime read, a number derived from one or such a boolean that leaves
 *     the analysis: stored in a property or committed in an output;
 *   - an operation that FAILS for a small locktime (a divisor, a shift amount, any
 *     operand of a bitwise operator, or a derived argument of any builtin not
 *     known never to fail).
 * An `===` with a number computed from the locktime ties the other side to it:
 * the names and properties that side is computed from are derived too, in the
 * whole method and the helpers it calls (`assert(lt === w); assert(w >= H)`).
 * G2 is satisfied by a pin as above, by the same pin in a negated or local
 * spelling (`!(lt >= 500000000n)`), and on a path that cannot complete
 * (`assert(false)`). It only ever adds refusals: the first rule's gates and pins
 * are untouched.
 *
 * Not seen (no gate, so no error):
 *   - a locktime read by slicing the raw preimage instead of extractLocktime,
 *     or inside `asm` bytes;
 *   - from source only: `assert(lt === continuationAmount())` with a gate on
 *     `continuationAmount()`. The source rule has no name to tie for that
 *     builtin. TS, Rust, Python, Ruby, Java and Zig accept such a source. Every
 *     `--ir` path refuses it, because there the amount is the parameter
 *     `_newAmount`, and so does Go from source, because Go also runs the `--ir`
 *     rule on its source path. Both refuse the equality alone too;
 *   - the plain read as a size argument: `num2bin(x, lt)` aborts when lt is
 *     below the byte length of x. Only numbers computed from the read are
 *     charged there. A lock at height H would need an H-byte x.
 */
import type { ANFBinding, ANFMethod, ANFProgram, ANFValue } from '../ir/index.js';
import type { ContractNode, Expression, MethodNode, Statement } from '../ir/index.js';

/** D26: the shared error text. */
export function locktimeDomainMessage(method: string): string {
  return (
    `method '${method}' compares extractLocktime against a lower bound without pinning the locktime domain: ` +
    `consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime ` +
    `passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < ` +
    `500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate`
  );
}

/** The first nLockTime value consensus reads as a Unix timestamp. */
export const LOCKTIME_THRESHOLD = 500000000n;

/** Path-state bits: gate seen / pin seen. */
const G = 1;
const P = 2;
/** F-0459: gate by polarity seen / pin in any spelling seen / path cannot complete. */
const G2 = 4;
const P2 = 8;
const DEAD = 16;
/** Tags a returned state while the two arms of an `if` are walked. */
const RET = 32;
const unpinned = (states: Iterable<number>): boolean =>
  [...states].some((x) => ((x & G) !== 0 && (x & P) === 0) || ((x & G2) !== 0 && (x & (P | P2 | DEAD)) === 0));
const orAll = (states: Set<number>, bits: number): Set<number> => new Set([...states].map((x) => x | bits));
const compose = (a: Set<number>, b: Set<number>): Set<number> => {
  const out = new Set<number>();
  for (const x of a) for (const y of b) out.add(x | y);
  return out;
};

type Cmp = '<' | '<=' | '>' | '>=';
const FLIP: Record<Cmp, Cmp> = { '<': '>', '<=': '>=', '>': '<', '>=': '<=' };
const isCmp = (op: string): op is Cmp => op === '<' || op === '<=' || op === '>' || op === '>=';

/**
 * Classify `lt <op> other` (the locktime read on the left). `other` is the
 * literal's value, or null when it is not a bigint literal.
 */
function classify(op: Cmp, other: bigint | null): 'gate' | 'pin' | 'none' {
  if (op === '>=' || op === '>') {
    // `>= 0n` is vacuous (every locktime passes it): no gate. Only literal 0:
    // a negative bound is a negation in source but may be a literal in IR.
    if (op === '>=' && other === 0n) return 'none';
    const ts = other !== null && (op === '>=' ? other >= LOCKTIME_THRESHOLD : other >= LOCKTIME_THRESHOLD - 1n);
    return ts ? 'pin' : 'gate';
  }
  if (other === null) return 'none';
  const height = op === '<' ? other > 0n && other <= LOCKTIME_THRESHOLD : other >= 0n && other < LOCKTIME_THRESHOLD;
  return height ? 'pin' : 'none';
}

// ---------------------------------------------------------------------------
// Levels (F-0459): what a value says about the locktime, as a bit set
// ---------------------------------------------------------------------------
/** No locktime read. */
const NONE = 0;
/** The read itself. */
const DIRECT = 1;
/** Derived from it: can grow / can shrink as the locktime grows. */
const INC = 2;
const DEC = 4;
/** Derived so that even an EQUALITY on it can encode an order test (`lt / H === 1n`, `max(lt, H) === lt`). */
const OPQ = 8;
/** A boolean whose TRUE / FALSE outcome relies on a large locktime. */
const BT = 16;
const BF = 32;
/** A boolean whose TRUE / FALSE outcome pins the locktime domain. */
const PT = 64;
const PF = 128;
const ANY = INC | DEC | OPQ;
const BOOL = BT | BF | PT | PF;
/** A name whose bindings are not solved yet (solveLevels only). */
const BOT = -1;

/** The value as a number operand: a direct read grows with itself; a boolean is opaque. */
const num = (lv: number): number =>
  (lv & BOOL) !== 0 ? ANY : ((lv & DIRECT) !== 0 ? INC : 0) | (lv & ANY);
const flipDir = (lv: number): number =>
  (lv & OPQ) | ((lv & INC) !== 0 ? DEC : 0) | ((lv & DEC) !== 0 ? INC : 0);
/** The value as a boolean: an opaque one may be an order test either way round. */
const asBool = (lv: number): number => (lv & BOOL) | ((lv & OPQ) !== 0 ? BT | BF : 0);
const notBits = (lv: number): number => {
  const b = asBool(lv);
  return ((b & BT) !== 0 ? BF : 0) | ((b & BF) !== 0 ? BT : 0) | ((b & PT) !== 0 ? PF : 0) | ((b & PF) !== 0 ? PT : 0);
};
/** A derived number (not the read itself): the operand of a failing operation. */
const derived = (lv: number): boolean => lv > 0 && lv !== DIRECT;
/** A number or byte string that carries the locktime (a boolean carries only BOOL bits). */
const carries = (lv: number): boolean => lv > 0 && (lv & (DIRECT | ANY)) !== 0;
/** A value the analysis may not lose sight of: it carries the locktime, or a boolean hazard. */
const escapes = (lv: number): boolean => lv > 0 && (lv & (DIRECT | ANY | BT | BF)) !== 0;

/** Level of a name with several bindings (or a helper with several returns). */
function joinLevels(levels: number[]): number {
  if (levels.length === 1) return levels[0]!;
  const seen = levels.filter((l) => l !== BOT);
  if (seen.length === 0) return levels.length === 0 ? NONE : BOT;
  if (seen.every((l) => l === DIRECT)) return DIRECT;
  // Pins do not survive a join: two bindings may pin different domains.
  return seen.reduce((a, l) => a | ((l & DIRECT) !== 0 ? INC : 0) | (l & (ANY | BT | BF)), 0);
}

/** Least solution of the names' levels from their bindings, order-blind. */
function solveLevels<B>(binds: Array<[string, B]>, level: (b: B, env: Map<string, number>) => number): Map<string, number> {
  const of = new Map<string, B[]>();
  for (const [n, b] of binds) {
    const list = of.get(n);
    if (list) list.push(b);
    else of.set(n, [b]);
  }
  const env = new Map<string, number>([...of.keys()].map((n) => [n, BOT]));
  for (let changed = true; changed; ) {
    changed = false;
    for (const [n, bs] of of) {
      const lv = joinLevels(bs.map((b) => level(b, env)));
      if (lv !== env.get(n)) {
        env.set(n, lv);
        changed = true;
      }
    }
  }
  // A name bound only to itself has no value: fail closed.
  for (const [n, lv] of env) if (lv === BOT) env.set(n, ANY);
  return env;
}

type Lit = bigint | boolean | null;
const NEGATE: Record<Cmp, Cmp> = { '<': '>=', '<=': '>', '>': '<=', '>=': '<' };

/** Boolean bits of `l <op> r`; lowerIsGate: count what the G rule already charges at the compare. */
function orderBits(op: Cmp, l: number, r: number, ll: Lit, rl: Lit, lowerIsGate: boolean): number {
  const side = (lv: number, o: Cmp, other: Lit): number => {
    const lower = o === '>=' || o === '>';
    if (lv === NONE) return 0;
    if (lv === DIRECT) {
      const lit = typeof other === 'bigint' ? other : null;
      const t = classify(o, lit);
      const f = classify(NEGATE[o], lit);
      return (
        (t === 'gate' && lowerIsGate ? BT : 0) | (t === 'pin' ? PT : 0) | (f === 'gate' ? BF : 0) | (f === 'pin' ? PF : 0)
      );
    }
    const n = num(lv);
    if (lower) return (lowerIsGate ? BT : 0) | ((n & DEC) !== 0 ? BF : 0);
    return ((n & DEC) !== 0 ? BT : 0) | ((n & INC) !== 0 ? BF : 0);
  };
  return side(l, op, rl) | side(r, FLIP[op], ll);
}

/** Binary / unary operators whose result derives from their operands (compares and logic do not). */
const PROPAGATE = new Set(['+', '-', '*', '/', '%', '&', '|', '^', '<<', '>>']);
const PROPAGATE_UNARY = new Set(['-', '~']);

/** Level of `c ? t : e`; a literal arm makes it a boolean value of c (`&&` / `||` are two such shapes). */
function ternaryLevel(c: number, t: number, e: number, tl: Lit, el: Lit): number {
  if (c === BOT || t === BOT || e === BOT) return BOT;
  const arms = ((t | e) & BOOL) !== 0 ? ((t | e) & (INC | DEC | OPQ)) : num(t) | num(e);
  const b = asBool(c);
  let out = arms | ((t | e) & (BT | BF));
  if (typeof tl !== 'boolean' && typeof el !== 'boolean') return out;
  const on = (bit: number): boolean => (b & bit) !== 0;
  if (tl !== false && el !== true && on(BT)) out |= BT;
  if (el !== false && tl !== true && on(BF)) out |= BT;
  if (tl !== true && el !== false && on(BT)) out |= BF;
  if (el !== true && tl !== false && on(BF)) out |= BF;
  // A pin needs the outcome to have ONE way: two ways may pin two domains.
  if (el === false && tl !== false && (on(PT) || (t & PT) !== 0)) out = (out | PT) & ~BT;
  if (tl === false && el !== false && (on(PF) || (e & PT) !== 0)) out = (out | PT) & ~BT;
  if (el === true && tl !== true && (on(PT) || (t & PF) !== 0)) out = (out | PF) & ~BF;
  if (tl === true && el !== true && (on(PF) || (e & PF) !== 0)) out = (out | PF) & ~BF;
  return out;
}

/** Level of a binary operation from its operands' levels and literal values. */
function binaryLevel(op: string, l: number, r: number, ll: Lit, rl: Lit): number {
  if (l === BOT || r === BOT) return BOT;
  if (op === '&&') return ternaryLevel(l, r, NONE, rl, false);
  if (op === '||') return ternaryLevel(l, NONE, r, true, rl);
  if (l === NONE && r === NONE) return NONE;
  if (isCmp(op)) return orderBits(op, l, r, ll, rl, false);
  if (op === '===' || op === '!==') {
    const same = op === '===';
    if (typeof rl === 'boolean') return rl === same ? asBool(l) : notBits(l);
    if (typeof ll === 'boolean') return ll === same ? asBool(r) : notBits(r);
    return ((l | r) & (OPQ | BT | BF)) !== 0 ? BT | BF : 0;
  }
  const positive = (x: Lit): boolean => typeof x === 'bigint' && x > 0n;
  switch (op) {
    case '+':
      return num(l) | num(r);
    case '-':
      return num(l) | flipDir(num(r));
    case '*':
      return positive(rl) ? num(l) : positive(ll) ? num(r) : ANY;
    case '/':
      return positive(rl) ? num(l) | OPQ : ANY;
    default:
      return PROPAGATE.has(op) ? ANY : NONE;
  }
}

function unaryLevel(op: string, lv: number): number {
  if (lv === BOT || lv === NONE) return lv;
  return op === '!' ? notBits(lv) : op === '-' ? flipDir(num(lv)) : PROPAGATE_UNARY.has(op) ? ANY : NONE;
}

/** Hashes and signature checks: an equality on the result is an equality on the argument, whatever it encodes. */
const HASH_BUILTINS = new Set([
  'sha256', 'ripemd160', 'hash160', 'hash256', 'sha256Compress', 'sha256Finalize', 'blake3Compress', 'blake3Hash',
  'checkSig', 'checkMultiSig',
]);
/** Builtins whose result is a boolean. */
function returnsBoolean(name: string): boolean {
  return /^(within|bool|checkSig|checkMultiSig|checkPreimage|verify.*|.*OnCurve)$/.test(name);
}
/**
 * Encodings: exact for the read itself. An encoding of a DERIVED number is
 * opaque: `bin2num(cat(num2bin(x, 4n), toByteString('00'))) === x` is `x >= 0`.
 */
const ENCODE_BUILTINS = new Set([
  'num2bin', 'bin2num', 'int2str', 'pack', 'unpack', 'cat', 'reverseBytes', 'toByteString',
]);

/** Level of a builtin call. */
function builtinLevel(name: string, args: number[], lits: Lit[]): number {
  if (args.includes(BOT)) return BOT;
  if (args.every((a) => a === NONE)) return NONE;
  if (name === 'within' && args.length === 3) {
    // within(x, lo, hi) is x >= lo && x < hi.
    const bits = orderBits('>=', args[0]!, args[1]!, lits[0]!, lits[1]!, true) |
      orderBits('<', args[0]!, args[2]!, lits[0]!, lits[2]!, true);
    return INC | DEC | (bits & (BF | PT)) | ((bits & PT) === 0 ? bits & BT : 0);
  }
  const opaque = args.some((a) => (a & (OPQ | BOOL)) !== 0);
  if (name === 'bool') return INC | DEC | (opaque ? BT | BF : 0);
  if (name === 'min' || name === 'max') return args.reduce((a, l) => a | num(l), OPQ);
  if (HASH_BUILTINS.has(name) || name.startsWith('verify')) return INC | DEC | (opaque ? OPQ : 0);
  return ENCODE_BUILTINS.has(name) ? INC | DEC | (args.some(derived) ? OPQ : 0) : ANY;
}

/** Builtins that cannot fail the script, whatever their arguments (audited; every other one may). */
const SAFE_BUILTINS = new Set([
  'sha256', 'ripemd160', 'hash160', 'hash256', 'len', 'cat', 'pack', 'unpack', 'bin2num', 'toByteString',
  'abs', 'min', 'max', 'within', 'sign', 'bool',
]);
const neverFails = (name: string): boolean => SAFE_BUILTINS.has(name);
/** Builtins that fail only when this argument is zero. */
const FAILS_ZERO: Record<string, number> = { safediv: 1, safemod: 1, divmod: 1, mulDiv: 2, ecModReduce: 1 };

/** Does this builtin call consume a boolean hazard, or may it fail for a small locktime? */
function callConsumes(name: string, args: number[]): boolean {
  if (args.some((a) => (a & (BT | BF)) !== 0)) return true;
  if (Object.hasOwn(FAILS_ZERO, name)) return ((args[FAILS_ZERO[name]!] ?? NONE) & OPQ) !== 0;
  return !neverFails(name) && args.some(derived);
}
/**
 * Operators on the BYTES of a value. OP_AND / OP_OR / OP_XOR abort when their
 * operands differ in length, and the length of a number is its magnitude.
 * OP_LSHIFT / OP_RSHIFT / OP_INVERT abort by themselves only on a negative
 * count, but all of them can leave a number that is not minimally encoded,
 * which aborts the next numeric opcode where minimal encoding is enforced.
 */
const BYTE_OPS = new Set(['&', '|', '^', '<<', '>>', '~']);
/** Operators that take booleans and answer with their truth value. */
const LOGIC_OPS = new Set(['===', '!==', '&&', '||', '!']);
/** A boolean with an outcome that relies on a large locktime. */
const hazard = (lv: number): boolean => lv > 0 && (lv & (BT | BF)) !== 0;
/**
 * Does this operator fail for a small locktime (zero divisor, or a BYTE_OPS
 * operand)? One that computes with a boolean hazard (only --ir can: `b & 0`,
 * `1 / !b`) is read as one that does.
 */
const opFails = (op: string, l: number, r: number): boolean =>
  (!LOGIC_OPS.has(op) && (hazard(l) || hazard(r))) ||
  (op === '/' || op === '%' ? (r & OPQ) !== 0 : BYTE_OPS.has(op) && (carries(l) || (op === '<<' || op === '>>' ? derived(r) : carries(r))));
/**
 * May this operator fail at all, given its right operand's literal?
 * A byte operator anywhere in the contract can leave a number that is not
 * minimally encoded, in a local, a property, a helper's parameter or return
 * value, and the next numeric opcode aborts on it. Where it flows is not
 * followed: in such a contract every operator and builtin counts as able to fail.
 */
const opMayFail = (op: string, rl: Lit, byteOps: boolean): boolean =>
  byteOps || (op === '/' || op === '%' ? typeof rl !== 'bigint' || rl <= 0n : BYTE_OPS.has(op));
/** Output intrinsics: what they are given leaves the analysis. */
const OUTPUTS = new Set(['addOutput', 'addRawOutput', 'addDataOutput']);

/** States after `assert(v)`. */
function assertStates(s: Set<number>, lv: number, lit: Lit): Set<number> {
  if (lit === false) return orAll(s, DEAD);
  const b = asBool(lv);
  return orAll(s, ((b & BT) !== 0 ? G2 : 0) | ((b & PT) !== 0 ? P2 : 0));
}

/** What the walk needs to know about one arm of an `if` / ternary / `&&` / `||`. */
interface Arm {
  /** The boolean literal the arm is, or null. */
  lit: Lit;
  /** It may fail the script, or has an effect. */
  active: boolean;
  /** It has an effect (or calls a private helper, which may). */
  effect: boolean;
}

/**
 * States through `if (c) then else alt`. An arm is charged when the condition
 * enters it on a large locktime, unless the whole is a boolean VALUE of the
 * condition (one arm a literal), which carries the outcome itself. Such an arm
 * is charged all the same when it has an effect, or when the OTHER arm may fail
 * the script: completing through this one then says something the value does not
 * (`x = lt < H && 1n / t === 1n; assert(x || y)`, t = 0). Not when it is the
 * literal `false` of a value an assert requires (`must`): that path fails too.
 * An arm that cannot complete asserts the other outcome.
 */
function branchStates(
  s: Set<number>,
  cond: number,
  must: boolean,
  arms: [Arm, Arm],
  then: (s: Set<number>) => Set<number>,
  alt: (s: Set<number>) => Set<number>,
): [Set<number>, Set<number>] {
  const c = asBool(cond);
  const value = typeof arms[0].lit === 'boolean' || typeof arms[1].lit === 'boolean';
  const charged = (arm: Arm, other: Arm): boolean =>
    !value || arm.effect || (other.active && !(must && arm.lit === false));
  const dead = (x: Set<number>): boolean => [...x].every((y) => (y & DEAD) !== 0);
  let t = then((c & BT) !== 0 && charged(arms[0], arms[1]) ? orAll(s, G2) : s);
  let e = alt((c & BF) !== 0 && charged(arms[1], arms[0]) ? orAll(s, G2) : s);
  if (dead(t) && (c & PF) !== 0) e = orAll(e, P2);
  else if (dead(e) && (c & PT) !== 0) t = orAll(t, P2);
  return [t, e];
}

/**
 * Classify a compare given its operands' taint levels: each tainted side is
 * read as the left one. A direct read classifies against the other side's
 * literal; a derived value is a gate under any lower bound and never a pin.
 * A gate on either side wins over a pin.
 */
function classifyCompare<T>(
  op: string,
  left: T,
  right: T,
  level: (x: T) => number,
  literal: (x: T) => bigint | null,
): 'gate' | 'pin' | 'none' {
  if (!isCmp(op)) return 'none';
  const side = (lv: number, o: Cmp, other: T): 'gate' | 'pin' | 'none' => {
    if (lv === DIRECT) return classify(o, literal(other));
    if (lv !== NONE) return o === '>=' || o === '>' ? 'gate' : 'none';
    return 'none';
  };
  const a = side(level(left), op, right);
  const b = side(level(right), FLIP[op], left);
  if (a === 'gate' || b === 'gate') return 'gate';
  return a === 'pin' || b === 'pin' ? 'pin' : 'none';
}

// ---------------------------------------------------------------------------
// Source path
// ---------------------------------------------------------------------------

/**
 * currentBlockHeight() asserts its own value is below 500000000, so a
 * lower-bound compare of it against a timestamp-domain literal
 * (`currentBlockHeight() >= N` with N >= 500000000, `> N` with
 * N >= 499999999, and the reversed spellings) can never be true: inside an
 * assert the output could never be spent. True iff `method` contains one,
 * anywhere (any statement, any branch). The compared operand is a direct
 * call, or a local every binding of which (declaration or assignment) is a
 * direct call; the bound must be a bigint literal.
 */
export function comparesCurrentBlockHeightToTimestamp(method: MethodNode): boolean {
  const lit = (x: Expression): bigint | null => (x.kind === 'bigint_literal' ? x.value : null);
  const isNode = (v: unknown): v is Expression =>
    typeof v === 'object' && v !== null && typeof (v as { kind?: unknown }).kind === 'string';
  // Locals bound only to currentBlockHeight().
  const binds = new Map<string, boolean>();
  const bind = (name: string, value: Expression): void => {
    binds.set(name, (binds.get(name) ?? true) && isCallTo(value, 'currentBlockHeight'));
  };
  const collect = (stmts: Statement[]): void => {
    for (const st of stmts) {
      if (st.kind === 'variable_decl') bind(st.name, st.init);
      else if (st.kind === 'assignment' && st.target.kind === 'identifier') bind(st.target.name, st.value);
      else if (st.kind === 'if_statement') {
        collect(st.then);
        if (st.else) collect(st.else);
      } else if (st.kind === 'for_statement') {
        collect([st.init]);
        collect(st.body);
      }
    }
  };
  collect(method.body);
  const isCbh = (e: Expression): boolean =>
    isCallTo(e, 'currentBlockHeight') || (e.kind === 'identifier' && binds.get(e.name) === true);
  const hit = (e: Expression): boolean => {
    if (e.kind === 'binary_expr' && isCmp(e.op)) {
      if (isCbh(e.left) && classify(e.op, lit(e.right)) === 'pin' && (e.op === '>=' || e.op === '>')) return true;
      const f = FLIP[e.op];
      if (isCbh(e.right) && classify(f, lit(e.left)) === 'pin' && (f === '>=' || f === '>')) return true;
    }
    return Object.values(e).some((v) => (Array.isArray(v) ? v.some((x) => isNode(x) && hit(x)) : isNode(v) && hit(v)));
  };
  return method.body.some((st) => hit(st as unknown as Expression));
}

/** The shared error text for {@link comparesCurrentBlockHeightToTimestamp}. */
export function currentBlockHeightTimestampMessage(method: string): string {
  return (
    `method '${method}' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts ` +
    `its value is below 500000000 (a block height), so this compare can never pass and an output gated on it ` +
    `could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate`
  );
}

const isCallTo = (e: Expression, name: string): boolean =>
  e.kind === 'call_expr' && e.callee.kind === 'identifier' && e.callee.name === name;

/**
 * Prefilter (no result of its own): true iff some method of the contract calls
 * extractLocktime (currentBlockHeight pins itself, see above). Without one there is no gate, and the
 * path walk, which recurses once per nested if and helper call, is skipped
 * (N-264 compiles call chains nested far past what that walk can recurse).
 */
export function contractReadsLocktime(contract: ContractNode): boolean {
  const seen = (e: Expression): boolean => {
    if (isCallTo(e, 'extractLocktime')) return true;
    return Object.values(e).some((v) =>
      Array.isArray(v) ? v.some((x) => isNode(x) && seen(x)) : isNode(v) && seen(v),
    );
  };
  const isNode = (v: unknown): v is Expression =>
    typeof v === 'object' && v !== null && typeof (v as { kind?: unknown }).kind === 'string';
  return contract.methods.some((m) => m.body.some((st) => seen(st as unknown as Expression)));
}

/** D26 (source path): true iff some path through public `method` carries an unpinned gate. */
export function hasUnpinnedLocktimeGate(contract: ContractNode, method: MethodNode): boolean {
  return new SourceGates(contract).unpinned(method);
}

/** One method walked with given parameter levels (F-0459: and the names an equality ties to the locktime). */
interface SourceAnalysis {
  body: Statement[];
  /** Levels of its locals and parameters. */
  locals: Map<string, number>;
  /** Parameters (by position) an equality in it ties to a locktime-derived value. */
  tied: Set<number>;
}

/** Is there a BYTE_OPS operator anywhere in this source AST? */
function hasByteOp(root: unknown): boolean {
  const work: unknown[] = [root];
  while (work.length > 0) {
    const x = work.pop();
    if (typeof x !== 'object' || x === null) continue;
    const e = x as Expression;
    if ((e.kind === 'binary_expr' || e.kind === 'unary_expr') && BYTE_OPS.has(e.op)) return true;
    work.push(...Object.values(x));
  }
  return false;
}

class SourceGates {
  private readonly privates = new Map<string, MethodNode>();
  /** Helper exits, by helper name and the taint level of each argument. */
  private readonly helperExits = new Map<string, Set<number>>();
  private readonly inProgress = new Set<string>();
  /** Taint level of the locals and parameters of the method being walked. */
  private locals = new Map<string, number>();

  /** F-0178 round 2: the contract's property names (see `scopedBody`). */
  private readonly props: ReadonlySet<string>;

  /** F-0459: does the contract use a byte operator (see `opMayFail`)? */
  private readonly byteOps: boolean;

  constructor(contract: ContractNode) {
    for (const m of contract.methods) if (m.visibility === 'private') this.privates.set(m.name, m);
    this.byteOps = contract.methods.some((m) => hasByteOp(m.body));
    this.props = new Set(contract.properties.map((p) => p.name));
  }

  /**
   * F-0459: properties an equality ties to a locktime-derived value, in the
   * public method being checked or a helper it calls. Grows while that method
   * is walked; the walk repeats until it does not.
   */
  private readonly tiedProps = new Set<string>();

  /** True iff some path through public `method` carries an unpinned gate. */
  unpinned(method: MethodNode): boolean {
    this.tiedProps.clear();
    for (;;) {
      this.analyses.clear();
      this.helperExits.clear();
      this.returnsReached.clear();
      const before = this.tiedProps.size;
      const ex = this.exits(method, new Map());
      if (this.tiedProps.size === before) return unpinned(ex);
    }
  }

  /** Analyses, by method name and argument levels; undefined while in progress. */
  private readonly analyses = new Map<string, SourceAnalysis | undefined>();

  private static helperParams(m: MethodNode, argLevels: number[]): { params: Map<string, number>; key: string } {
    const params = new Map<string, number>();
    m.params.forEach((p, i) => {
      const lv = argLevels[i] ?? NONE;
      if (lv !== NONE) params.set(p.name, lv);
    });
    return { params, key: `${m.name}|${m.params.map((p) => params.get(p.name) ?? NONE).join(',')}` };
  }

  /** The analysis of `m`; undefined inside a call cycle (the validator refuses those). */
  private analyse(m: MethodNode, params: Map<string, number>, key: string): SourceAnalysis | undefined {
    if (this.analyses.has(key)) return this.analyses.get(key);
    this.analyses.set(key, undefined);
    const body = scopedBody(m, this.props);
    const binds = localBindings(body);
    const names = new Map<string, Expression[]>(m.params.map((p) => [p.name, []]));
    for (const [n, e] of binds) names.set(n, [...(names.get(n) ?? []), e]);
    const ties = new Set<string>();
    for (;;) {
      const locals = solveLevels<Expression | number>(
        [...seedParams(m, params), ...[...ties].map((n): [string, number] => [n, INC | DEC]), ...binds],
        (b, env) => (typeof b === 'number' ? b : this.levelIn(b, env)),
      );
      const before = this.tiedProps.size;
      const reached = this.reach(names, this.equated(body, locals));
      const fresh = m.params.filter((p) => reached.has(p.name) && locals.get(p.name) === NONE);
      for (const p of fresh) ties.add(p.name);
      if (fresh.length === 0 && this.tiedProps.size === before) {
        const tied = new Set(m.params.flatMap((p, i) => (reached.has(p.name) ? [i] : [])));
        const out = { body, locals, tied };
        this.analyses.set(key, out);
        return out;
      }
    }
  }

  /**
   * F-0459: what the body equates with a locktime-derived value: both sides of
   * an `===` / `!==`, the argument of `bool()` (a compare with zero), what it
   * passes to a helper that does so, and what it stores in a property so tied.
   */
  private equated(body: Statement[], locals: Map<string, number>): Expression[] {
    const level = (e: Expression): number => this.levelIn(e, locals);
    const out: Expression[] = [];
    const work: unknown[] = [body];
    while (work.length > 0) {
      const x = work.pop();
      if (typeof x !== 'object' || x === null) continue;
      if (Array.isArray(x)) {
        work.push(...x);
        continue;
      }
      const e = x as Expression | Statement;
      if (e.kind === 'binary_expr' && (e.op === '===' || e.op === '!==')) {
        const literal = e.left.kind === 'bool_literal' || e.right.kind === 'bool_literal';
        if (!literal && (carries(level(e.left)) || carries(level(e.right)))) out.push(e.left, e.right);
      } else if (e.kind === 'call_expr') {
        const helper = this.privates.get(helperCallName(e) ?? '');
        if (helper) {
          const { params, key } = SourceGates.helperParams(helper, e.args.map(level));
          for (const i of this.analyse(helper, params, key)?.tied ?? []) if (e.args[i]) out.push(e.args[i]!);
        } else if (isCallTo(e, 'bool') && e.args[0] && carries(level(e.args[0]))) out.push(e.args[0]);
      } else if (e.kind === 'assignment' && e.target.kind === 'property_access' && this.tiedProps.has(e.target.property)) {
        out.push(e.value);
      }
      work.push(...Object.values(e));
    }
    return out;
  }

  /** Every parameter the expressions are computed from, through locals; adds the properties to `tiedProps`. */
  private reach(names: Map<string, Expression[]>, roots: Expression[]): Set<string> {
    const seen = new Set<string>();
    const work: unknown[] = [...roots];
    while (work.length > 0) {
      const x = work.pop();
      if (typeof x !== 'object' || x === null) continue;
      if (Array.isArray(x)) {
        work.push(...x);
        continue;
      }
      const e = x as Expression;
      if (e.kind === 'identifier') {
        if (seen.has(e.name)) continue;
        seen.add(e.name);
        const binds = names.get(e.name);
        if (binds) work.push(...binds);
        else if (this.props.has(e.name)) this.tiedProps.add(e.name);
      } else if (e.kind === 'property_access') this.tiedProps.add(e.property);
      else if (e.kind === 'call_expr') {
        // The read itself is no name.
        if (isCallTo(e, 'extractLocktime')) continue;
        const helper = this.privates.get(helperCallName(e) ?? '');
        if (helper) this.reachReturn(helper);
        work.push(...e.args);
      } else work.push(...Object.values(e));
    }
    return seen;
  }

  /** Ties the properties a helper's return value is computed from. */
  private reachReturn(m: MethodNode): void {
    const key = `return ${m.name}`;
    if (this.returnsReached.has(key)) return;
    this.returnsReached.add(key);
    const body = scopedBody(m, this.props);
    const names = new Map<string, Expression[]>(m.params.map((p) => [p.name, []]));
    for (const [n, e] of localBindings(body)) names.set(n, [...(names.get(n) ?? []), e]);
    this.reach(names, returnExpressions(body));
  }
  private readonly returnsReached = new Set<string>();

  /**
   * Level of a private helper's return value: its `return` expressions joined
   * (the rule a local with several bindings follows). A call cycle
   * contributes NONE.
   */
  private helperReturn: HelperReturnLevel = (name, argLevels) => {
    const m = this.privates.get(name);
    if (!m) return undefined;
    const { params, key } = SourceGates.helperParams(m, argLevels);
    const a = this.analyse(m, params, key);
    return a ? joinLevels(returnExpressions(a.body).map((r) => this.levelIn(r, a.locals))) : NONE;
  };

  exits(method: MethodNode, params: Map<string, number>, key = `public ${method.name}`): Set<number> {
    const a = this.analyse(method, params, key);
    if (!a) return new Set([0]);
    const saved = this.locals;
    this.locals = a.locals;
    const { live, returned } = this.stmts(a.body, new Set([0]));
    this.locals = saved;
    return new Set([...live, ...returned]);
  }

  private levelIn = (e: Expression, names: Map<string, number>): number =>
    exprLevel(e, names, this.helperReturn, this.tiedProps);

  private level = (e: Expression): number => this.levelIn(e, this.locals);

  private compare(e: Expression): 'gate' | 'pin' | 'none' {
    if (e.kind !== 'binary_expr') return 'none';
    return classifyCompare(e.op, e.left, e.right, this.level, (x) => (x.kind === 'bigint_literal' ? x.value : null));
  }

  private assertedPin(e: Expression): boolean {
    if (this.compare(e) === 'pin') return true;
    if (e.kind === 'binary_expr' && e.op === '&&') return this.assertedPin(e.left) || this.assertedPin(e.right);
    return false;
  }

  private stmts(stmts: Statement[], states: Set<number>): { live: Set<number>; returned: Set<number> } {
    let live = states;
    const returned = new Set<number>();
    for (const st of stmts) {
      if (live.size === 0) break;
      const r = this.stmt(st, live);
      for (const x of r.returned) returned.add(x);
      live = r.live;
    }
    return { live, returned };
  }

  private stmt(st: Statement, states: Set<number>): { live: Set<number>; returned: Set<number> } {
    const none = new Set<number>();
    switch (st.kind) {
      case 'assignment': {
        const s = this.expr(st.value, this.expr(st.target, states));
        // F-0459: a value stored in a property leaves the analysis.
        const out = st.target.kind !== 'identifier' && escapes(this.level(st.value));
        return { live: out ? orAll(s, G2) : s, returned: none };
      }
      case 'expression_statement':
        return { live: this.expr(st.expression, states), returned: none };
      case 'variable_decl':
        return { live: this.expr(st.init, states), returned: none };
      case 'return_statement':
        return { live: none, returned: st.value ? this.expr(st.value, states) : states };
      case 'if_statement': {
        const c = this.expr(st.condition, states);
        // One set per arm for the walk: a returned state is tagged RET.
        const arm = (body: Statement[]) => (s: Set<number>): Set<number> => {
          const r = this.stmts(body, s);
          return new Set([...r.live, ...[...r.returned].map((x) => x | RET)]);
        };
        const branch: Arm = { lit: null, active: true, effect: true };
        const out = new Set(
          branchStates(c, this.level(st.condition), false, [branch, branch], arm(st.then), arm(st.else ?? [])).flatMap((x) => [...x]),
        );
        return {
          live: new Set([...out].filter((x) => (x & RET) === 0)),
          returned: new Set([...out].filter((x) => (x & RET) !== 0).map((x) => x & ~RET)),
        };
      }
      case 'for_statement': {
        const init = this.stmt(st.init, states);
        const c0 = this.expr(st.condition, init.live);
        const c = (asBool(this.level(st.condition)) & (BT | BF)) !== 0 ? orAll(c0, G2) : c0;
        const body = this.stmts(st.body, c);
        const upd = this.stmt(st.update, body.live);
        return {
          live: new Set([...c, ...upd.live]),
          returned: new Set([...init.returned, ...body.returned, ...upd.returned]),
        };
      }
      default:
        return { live: states, returned: none };
    }
  }

  /** `must`: an assert requires `e` to be true (F-0459). */
  private expr(e: Expression, states: Set<number>, must = false): Set<number> {
    switch (e.kind) {
      case 'call_expr': {
        let s = states;
        if (e.callee.kind !== 'identifier') s = this.expr(e.callee, s);
        for (const a of e.args) s = this.expr(a, s, isCallTo(e, 'assert'));
        if ((isCallTo(e, 'assert') || isCallTo(e, 'exit')) && e.args[0] !== undefined) {
          s = assertStates(s, this.level(e.args[0]), sourceLiteral(e.args[0]));
          return isCallTo(e, 'assert') && this.assertedPin(e.args[0]) ? orAll(s, P) : s;
        }
        // A bare `h(...)` resolves to the private method first, as the ANF
        // lowerer resolves it (F-0175): it is how the Solidity, Move, Java, Go,
        // Rust, Python and Zig surfaces spell a helper call.
        const helper = this.privates.get(helperCallName(e) ?? '');
        const levels = e.args.map(this.level);
        // F-0459: a value committed in an output leaves the analysis.
        if (e.callee.kind !== 'identifier' && OUTPUTS.has(helperCallName(e) ?? '')) {
          return levels.some(escapes) ? orAll(s, G2) : s;
        }
        if (helper) return compose(s, this.helper(helper, levels));
        return callConsumes(e.callee.kind === 'identifier' ? e.callee.name : '', levels) ? orAll(s, G2) : s;
      }
      case 'binary_expr': {
        // The right operand of && / || runs on some paths only: union the
        // paths that skip it with the paths through it, as the ternary case
        // does (F-0175 review B2). Otherwise a pin helper there pinned every path.
        // F-0459: `a && b` is `a ? b : false`, `a || b` is `a ? true : b`.
        if (e.op === '&&' || e.op === '||') {
          const and = e.op === '&&';
          const l = this.expr(e.left, states, must && and);
          const skip: Arm = { lit: !and, active: false, effect: false };
          const right = (s: Set<number>): Set<number> => this.expr(e.right, s, must);
          const same = (s: Set<number>): Set<number> => s;
          const [t, a] = branchStates(
            l, this.level(e.left), must, and ? [this.arm(e.right), skip] : [skip, this.arm(e.right)], and ? right : same, and ? same : right,
          );
          return new Set([...t, ...a]);
        }
        const s = this.expr(e.right, this.expr(e.left, states));
        if (opFails(e.op, this.level(e.left), this.level(e.right))) return orAll(s, G2);
        return this.compare(e) === 'gate' ? orAll(s, G) : s;
      }
      case 'unary_expr': {
        const s = this.expr(e.operand, states);
        return opFails(e.op, this.level(e.operand), NONE) ? orAll(s, G2) : s;
      }
      case 'ternary_expr': {
        const c = this.expr(e.condition, states, must && sourceLiteral(e.alternate) === false);
        const [t, a] = branchStates(
          c, this.level(e.condition), must, [this.arm(e.consequent), this.arm(e.alternate)],
          (s) => this.expr(e.consequent, s, must), (s) => this.expr(e.alternate, s, must),
        );
        return new Set([...t, ...a]);
      }
      case 'index_access': {
        const s = this.expr(e.index, this.expr(e.object, states));
        return derived(this.level(e.index)) ? orAll(s, G2) : s;
      }
      case 'member_expr':
        return this.expr(e.object, states);
      case 'increment_expr':
      case 'decrement_expr': {
        const s = this.expr(e.operand, states);
        return e.operand.kind !== 'identifier' && escapes(this.level(e.operand)) ? orAll(s, G2) : s;
      }
      case 'array_literal': {
        let s = states;
        for (const el of e.elements) s = this.expr(el, s);
        return s;
      }
      default:
        return states;
    }
  }

  /** F-0459: what `e` is as one arm of a boolean value (see branchStates). */
  private arm(e: Expression): Arm {
    const arm: Arm = { lit: sourceLiteral(e), active: false, effect: false };
    const work: unknown[] = [e];
    while (work.length > 0) {
      const v = work.pop();
      if (typeof v !== 'object' || v === null) continue;
      if (Array.isArray(v)) {
        work.push(...v);
        continue;
      }
      const x = v as Expression;
      if (x.kind === 'call_expr') {
        if (this.privates.has(helperCallName(x) ?? '')) arm.active = arm.effect = true;
        else if (x.callee.kind !== 'identifier' || this.byteOps || !neverFails(x.callee.name)) arm.active = true;
      } else if (x.kind === 'binary_expr') {
        if (opMayFail(x.op, sourceLiteral(x.right), this.byteOps && x.op !== '&&' && x.op !== '||')) arm.active = true;
      } else if (x.kind === 'unary_expr') {
        if (opMayFail(x.op, null, this.byteOps)) arm.active = true;
      } else if (x.kind === 'index_access') {
        if (x.index.kind !== 'bigint_literal') arm.active = true;
      } else if (x.kind === 'increment_expr' || x.kind === 'decrement_expr') arm.active = arm.effect = true;
      work.push(...Object.values(x));
    }
    return arm;
  }

  private helper(m: MethodNode, argLevels: number[]): Set<number> {
    const { params, key } = SourceGates.helperParams(m, argLevels);
    const cached = this.helperExits.get(key);
    if (cached) return cached;
    // Recursion is refused by the validator; a cycle contributes nothing.
    if (this.inProgress.has(m.name)) return new Set([0]);
    this.inProgress.add(m.name);
    const ex = this.exits(m, params, key);
    this.inProgress.delete(m.name);
    this.helperExits.set(key, ex);
    return ex;
  }
}

/**
 * Taint level of a private helper's RETURN value, given the level of each
 * argument; undefined when `name` is no private helper.
 */
type HelperReturnLevel = (name: string, argLevels: number[]) => number | undefined;

const sourceLiteral = (e: Expression): Lit =>
  e.kind === 'bigint_literal' || e.kind === 'bool_literal' ? e.value : null;

/** Level of a source expression, given the levels of the names in scope. Each operand is read once (#326). */
function exprLevel(
  e: Expression,
  names: Map<string, number>,
  helperReturn: HelperReturnLevel,
  tiedProps: ReadonlySet<string>,
): number {
  if (isCallTo(e, 'extractLocktime')) return DIRECT;
  const of = (x: Expression): number => exprLevel(x, names, helperReturn, tiedProps);
  const lit = sourceLiteral;
  switch (e.kind) {
    case 'identifier':
      return names.get(e.name) ?? (tiedProps.has(e.name) ? INC | DEC : NONE);
    case 'property_access':
      return tiedProps.has(e.property) ? INC | DEC : NONE;
    case 'binary_expr':
      return binaryLevel(e.op, of(e.left), of(e.right), lit(e.left), lit(e.right));
    case 'unary_expr':
      return unaryLevel(e.op, of(e.operand));
    // F-0177: a `++`/`--` value carries its operand's taint, as `t + 1n` does.
    case 'increment_expr':
    case 'decrement_expr':
      return binaryLevel('+', of(e.operand), NONE, null, null);
    case 'ternary_expr':
      return ternaryLevel(of(e.condition), of(e.consequent), of(e.alternate), lit(e.consequent), lit(e.alternate));
    case 'index_access':
      return builtinLevel('', [of(e.object), of(e.index)], []);
    case 'array_literal':
      return builtinLevel('', e.elements.map(of), []);
    case 'call_expr': {
      // A private helper's return carries the locktime taint into the caller
      // (inlined, `this.height()` IS its returned expression): without this a
      // helper returning extractLocktime(...) let the caller gate on it with
      // no pin, and any timestamp-domain nLockTime passed a height gate. A
      // bare `h(...)` naming a private method is that helper too (F-0175),
      // as the ANF lowerer resolves it.
      const levels = e.args.map(of);
      if (levels.includes(BOT)) return BOT;
      const name = helperCallName(e);
      const lv = name !== undefined ? helperReturn(name, levels) : undefined;
      if (lv !== undefined) return lv;
      // A builtin (identifier callee) derives from its arguments.
      return e.callee.kind === 'identifier' ? builtinLevel(e.callee.name, levels, e.args.map(lit)) : NONE;
    }
    default:
      return NONE;
  }
}

/**
 * Bare callees 04-anf-lower.ts's lowerCallExpr takes as an intrinsic BEFORE it
 * looks the name up among the private methods: a private helper of that name
 * called bare is never emitted, the intrinsic is (F-0175). Kept equal to the
 * lowerer by conformance/negatives/f0175-bare-helper-locktime-domain-parity.test.ts.
 */
// F-0175 lowerer-first: begin
const LOWERER_FIRST = new Set([
  'toByteString', // only with one byte-string literal argument (see below)
  'super',
  'assert',
  'checkPreimage', // only with at least one argument
  'extractPrevOutputScript',
  'requireOutputP2PKH',
  'currentBlockHeight',
  'continuationAmount',
  'asm',
]);
// F-0175 lowerer-first: end

/** True when the lowerer emits the intrinsic for this bare call, not a private helper. */
export function lowersAsIntrinsic(name: string, args: Expression[]): boolean {
  if (!LOWERER_FIRST.has(name)) return false;
  if (name === 'toByteString') return args.length === 1 && args[0]!.kind === 'bytestring_literal';
  if (name === 'checkPreimage') return args.length >= 1;
  return true;
}

/**
 * The private helper a call names, as the ANF lowerer resolves it: `this.h` /
 * member `h`, or a bare `h` (F-0175) unless the lowerer takes that bare call
 * as an intrinsic first; undefined for any other callee.
 */
function helperCallName(e: Extract<Expression, { kind: 'call_expr' }>): string | undefined {
  const callee = e.callee;
  if (callee.kind === 'property_access' || callee.kind === 'member_expr') return callee.property;
  if (callee.kind === 'identifier' && !lowersAsIntrinsic(callee.name, e.args)) return callee.name;
  return undefined;
}

/** Every `return` expression of a method body (if arms and loop bodies included). */
function returnExpressions(body: Statement[]): Expression[] {
  const out: Expression[] = [];
  const work: Statement[][] = [body];
  while (work.length > 0) {
    for (const st of work.pop()!) {
      if (st.kind === 'return_statement' && st.value) out.push(st.value);
      else if (st.kind === 'if_statement') {
        work.push(st.then);
        if (st.else) work.push(st.else);
      } else if (st.kind === 'for_statement') work.push(st.body);
    }
  }
  return out;
}

/**
 * F-0178: every parameter of `m`, at the level its call passes it (NONE for a
 * public method's, or an untainted argument). Each is one binding of its
 * name, so a parameter that is also assigned a locktime read is DERIVED
 * (bound to both), never DIRECT: its own value is no read.
 */
function seedParams(m: MethodNode, params: Map<string, number>): Map<string, number> {
  return new Map(m.params.map((p) => [p.name, params.get(p.name) ?? NONE]));
}

/**
 * F-0178: the method body with every shadowing declaration alpha-renamed, as
 * the ANF lowerer renames it (04-anf-lower.ts `declareLocal`, N-046): a
 * declaration (a local or a loop variable) whose name is already in scope (a
 * parameter, a local of an enclosing block or declared earlier in this one, a
 * loop variable) is bound under the fresh `<name>@<n>` for the rest of its
 * block, and every use it binds is renamed with it. A declaration that
 * collides with nothing keeps its name, exactly as the lowerer keeps it (two
 * sibling arms that each declare `t` share one name there too). Without
 * this a block-scoped `const y = extractLocktime(p)` lent its taint to the
 * parameter `y` it shadows, and an assert on the spender's `y` counted as the
 * domain pin. `@` appears in no surface's identifiers. A call's identifier
 * callee is a function name, never renamed. Memoized per method node.
 *
 * Round 2 (N-016 `localName`): a declaration that collides with nothing in
 * scope but shares a contract PROPERTY's name is bound as `<name>@local`, as
 * the lowerer binds it. A bare read of that name outside the declaration's
 * block is the property (`load_prop`), which has no binding here and is no
 * locktime read. Before this, `assert(h < 500000000n); if (c) { const h =
 * extractLocktime(p); assert(h >= H); }` on a property `h` counted the
 * property compare as the pin of the local's gate.
 */
const scopedBodies = new WeakMap<MethodNode, Statement[]>();
function scopedBody(m: MethodNode, props: ReadonlySet<string>): Statement[] {
  const cached = scopedBodies.get(m);
  if (cached) return cached;
  let seq = 0;
  // Innermost scope last: source name -> binding name.
  const scopes: Array<Map<string, string>> = [new Map(m.params.map((p) => [p.name, p.name]))];
  const lookup = (name: string): string => {
    for (let i = scopes.length - 1; i >= 0; i--) {
      const b = scopes[i]!.get(name);
      if (b !== undefined) return b;
    }
    return name;
  };
  const declare = (name: string): string => {
    const binding = scopes.some((s) => s.has(name))
      ? `${name}@${++seq}`
      : props.has(name)
        ? `${name}@local`
        : name;
    scopes[scopes.length - 1]!.set(name, binding);
    return binding;
  };
  const isNode = (v: unknown): v is { kind: string } =>
    typeof v === 'object' && v !== null && typeof (v as { kind?: unknown }).kind === 'string';
  const expr = (e: Expression): Expression => {
    if (e.kind === 'identifier') return { ...e, name: lookup(e.name) };
    if (e.kind === 'call_expr' && e.callee.kind === 'identifier') return { ...e, args: e.args.map(expr) };
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(e)) {
      out[k] = Array.isArray(v) ? v.map((x) => (isNode(x) ? expr(x as Expression) : x)) : isNode(v) ? expr(v as Expression) : v;
    }
    return out as unknown as Expression;
  };
  const block = (stmts: Statement[]): Statement[] => {
    scopes.push(new Map());
    const out = stmts.map(stmt);
    scopes.pop();
    return out;
  };
  const stmt = (st: Statement): Statement => {
    switch (st.kind) {
      case 'variable_decl': {
        // The initializer is read before the new name is bound.
        const init = expr(st.init);
        return { ...st, init, name: declare(st.name) };
      }
      case 'assignment':
        return { ...st, target: expr(st.target), value: expr(st.value) };
      case 'expression_statement':
        return { ...st, expression: expr(st.expression) };
      case 'return_statement':
        return st.value ? { ...st, value: expr(st.value) } : st;
      case 'if_statement': {
        const condition = expr(st.condition);
        const then = block(st.then);
        return st.else ? { ...st, condition, then, else: block(st.else) } : { ...st, condition, then };
      }
      case 'for_statement': {
        // The loop variable is scoped to the loop (header and body).
        scopes.push(new Map());
        const init = stmt(st.init) as typeof st.init;
        const condition = expr(st.condition);
        const body = block(st.body);
        const update = stmt(st.update);
        scopes.pop();
        return { ...st, init, condition, body, update };
      }
      default:
        return st;
    }
  };
  const body = m.body.map(stmt);
  scopedBodies.set(m, body);
  return body;
}

/**
 * Every binding of the method's locals (declaration or assignment, anywhere in
 * the body). Run on the alpha-renamed body (`scopedBody`), so a name is one
 * binding of the lowered program. Order-blind on purpose within a name: the ANF
 * the --ir path sees names a local's every binding the same.
 */
function localBindings(body: Statement[]): Array<[string, Expression]> {
  const binds: Array<[string, Expression]> = [];
  const visit = (stmts: Statement[]): void => {
    for (const st of stmts) {
      if (st.kind === 'variable_decl') binds.push([st.name, st.init]);
      else if (st.kind === 'assignment' && st.target.kind === 'identifier') binds.push([st.target.name, st.value]);
      else if (st.kind === 'if_statement') {
        visit(st.then);
        if (st.else) visit(st.else);
      } else if (st.kind === 'for_statement') {
        visit([st.init]);
        visit(st.body);
        visit([st.update]);
      }
    }
  };
  visit(body);
  // F-0177: `t++` / `--t` (anywhere, at any depth) is one more binding of the
  // local `t`, derived from it, exactly as `t = t + 1n` is.
  const incs = (e: unknown): void => {
    if (typeof e !== 'object' || e === null) return;
    if (Array.isArray(e)) {
      for (const x of e) incs(x);
      return;
    }
    const x = e as Expression;
    if ((x.kind === 'increment_expr' || x.kind === 'decrement_expr') && x.operand.kind === 'identifier') {
      binds.push([x.operand.name, x]);
    }
    for (const v of Object.values(x)) if (typeof v === 'object' && v !== null) incs(v);
  };
  incs(body);
  return binds;
}

// ---------------------------------------------------------------------------
// --ir path
// ---------------------------------------------------------------------------

/**
 * D26 on the --ir path: compileFromANF skips validate, so the rule is
 * re-derived from the ANF of every public method (stateless and stateful): a
 * `bin_op` gate whose operand resolves (through `load_const "@ref:"` aliases)
 * to a `call extractLocktime`, and an `assert` whose value resolves to a pin
 * compare, or to the `&&` lowering (a value `if` whose `else` arm is the
 * constant `false`) of a chain with a pin conjunct.
 */
/**
 * The ANF image of `currentBlockHeight()` (04-anf-lower.ts): `bs[i]` is a
 * `call extractLocktime` and the next three bindings of the same block are
 * `load_const 500000000; bin_op < (bs[i], that const); assert (that compare)`.
 * The assert runs on every path through the block and before any later use of
 * the read, so the read is a height by construction: the --ir path does not
 * count it as a locktime read (nothing derived from it is a gate), as the
 * source path does not count currentBlockHeight(), so a ternary arm holding
 * one no longer taints the other arm's path. Its assert still counts as a pin.
 * Matches only that exact four-binding shape.
 */
export function isSelfPinnedLocktimeRead(bs: ANFBinding[], i: number): boolean {
  const [read, lit, cmp, pin] = [bs[i], bs[i + 1], bs[i + 2], bs[i + 3]];
  if (!read || !lit || !cmp || !pin) return false;
  const r = read.value;
  const l = lit.value;
  const c = cmp.value;
  const a = pin.value;
  return (
    r.kind === 'call' && r.func === 'extractLocktime' &&
    l.kind === 'load_const' && typeof l.value === 'bigint' && l.value === LOCKTIME_THRESHOLD &&
    c.kind === 'bin_op' && c.op === '<' && c.left === read.name && c.right === lit.name &&
    a.kind === 'assert' && a.value === cmp.name
  );
}

export function assertIrLocktimeDomain(program: ANFProgram): void {
  // Prefilter (as contractReadsLocktime): no extractLocktime call that is not
  // currentBlockHeight()'s self-pinned one, no gate.
  const reads = (bs: ANFBinding[]): boolean =>
    bs.some((b, i) => {
      const v = b.value;
      if (v.kind === 'call') return v.func === 'extractLocktime' && !isSelfPinnedLocktimeRead(bs, i);
      if (v.kind === 'if') return reads(v.then) || reads(v.else);
      if (v.kind === 'loop') return reads(v.body);
      return false;
    });
  if (!program.methods.some((m) => reads(m.body))) return;
  const privates = new Map(
    program.methods.filter((m) => !m.isPublic && m.name !== 'constructor').map((m) => [m.name, m]),
  );
  // F-0459: as SourceGates.tiedProps: properties tied to the locktime by an equality.
  const tiedProps = new Set<string>();
  const exitsOf = new Map<string, Set<number>>();
  const gatesOf = new Map<string, IrGates | undefined>();
  const returnsReached = new Set<string>();
  const numbers = new Map<string, boolean>();
  const inProgress = new Set<string>();
  /** The analysis of `m` for these argument levels; undefined inside a call cycle. */
  const gates = (m: ANFMethod, argLevels: number[]): { key: string; g: IrGates | undefined } => {
    const params = new Map<string, number>();
    m.params.forEach((p, i) => {
      const lv = argLevels[i] ?? NONE;
      if (lv !== NONE) params.set(p.name, lv);
    });
    const key = `${m.name}|${m.params.map((p) => params.get(p.name) ?? NONE).join(',')}`;
    if (!gatesOf.has(key)) {
      gatesOf.set(key, undefined);
      gatesOf.set(key, new IrGates(m, params, helpers, tiedProps));
    }
    return { key, g: gatesOf.get(key) };
  };
  const byteOp = (bs: ANFBinding[]): boolean =>
    bs.some(({ value: v }) => {
      if (v.kind === 'bin_op' || v.kind === 'unary_op') return BYTE_OPS.has(v.op);
      if (v.kind === 'if') return byteOp(v.then) || byteOp(v.else);
      return v.kind === 'loop' && byteOp(v.body);
    });
  const helpers: IrHelpers = {
    byteOps: program.methods.some((m) => byteOp(m.body)),
    exits: (name, levels) => {
      const t = privates.get(name);
      return t ? exits(t, levels) : undefined;
    },
    // A helper's RETURN level: the level of its last binding (the value the
    // inlined call yields), given its argument levels. A cycle contributes NONE.
    returns: (name, levels) => {
      const m = privates.get(name);
      if (!m) return undefined;
      const last = m.body[m.body.length - 1]?.name;
      return last === undefined ? NONE : gates(m, levels).g?.levelOf(last) ?? NONE;
    },
    tied: (name, levels) => {
      const m = privates.get(name);
      return m ? gates(m, levels).g?.tied ?? new Set() : new Set();
    },
    reachReturn: (name) => {
      const m = privates.get(name);
      if (!m || returnsReached.has(name)) return;
      returnsReached.add(name);
      gates(m, []).g?.reachLast();
    },
    returnsNumber: (name) => {
      const m = privates.get(name);
      if (!m) return false;
      if (!numbers.has(name)) {
        numbers.set(name, false); // a call cycle
        numbers.set(name, gates(m, []).g?.isNumber(m.body[m.body.length - 1]?.name) ?? false);
      }
      return numbers.get(name)!;
    },
  };
  const exits = (m: ANFMethod, argLevels: number[]): Set<number> => {
    const { key, g } = gates(m, argLevels);
    const cached = exitsOf.get(key);
    if (cached) return cached;
    if (!g || inProgress.has(m.name)) return new Set([0]);
    inProgress.add(m.name);
    const ex = g.run(m.body, new Set([0]));
    inProgress.delete(m.name);
    exitsOf.set(key, ex);
    return ex;
  };
  for (const method of program.methods) {
    if (!method.isPublic || method.name === 'constructor') continue;
    tiedProps.clear();
    for (;;) {
      exitsOf.clear();
      gatesOf.clear();
      returnsReached.clear();
      numbers.clear();
      const before = tiedProps.size;
      const ex = exits(method, []);
      if (tiedProps.size !== before) continue;
      if (unpinned(ex)) throw new Error(locktimeDomainMessage(method.name));
      break;
    }
  }
}

/** What an IrGates asks about the private helpers its method calls (by name and argument levels). */
interface IrHelpers {
  /** F-0459: does the program use a byte operator (see `opMayFail`)? */
  byteOps: boolean;
  exits(name: string, levels: number[]): Set<number> | undefined;
  returns(name: string, levels: number[]): number | undefined;
  /** F-0459: as SourceAnalysis.tied. */
  tied(name: string, levels: number[]): Set<number>;
  /** F-0459: as SourceGates.reachReturn. */
  reachReturn(name: string): void;
  /** F-0459: IrGates.isNumber of the helper's return value. */
  returnsNumber(name: string): boolean;
}

class IrGates {
  /** Every binding of the method, by name (a name bound more than once keeps all its values). */
  private readonly defs = new Map<string, ANFValue[]>();
  /** The block each name is (last) bound in. */
  private readonly home = new Map<string, ANFBinding[]>();
  /** F-0459: values an assert requires to be true (SourceGates.expr's `must`). */
  private readonly must = new Set<ANFValue>();
  /** F-0459: as SourceAnalysis.tied. */
  readonly tied = new Set<number>();

  constructor(
    private readonly method: ANFMethod,
    /** Taint level of the method's parameters (a helper's, from its call). */
    params: Map<string, number>,
    private readonly helpers: IrHelpers,
    private readonly tiedProps: Set<string>,
  ) {
    const index = (bs: ANFBinding[]): void => {
      for (const [i, b] of bs.entries()) {
        if (isSelfPinnedLocktimeRead(bs, i)) {
          selfPinned.add(b.value);
          this.selfPinCompares.add(bs[i + 2]!.value);
        }
        const v = b.value;
        // Nested bindings first: an `if` value is read from its arms' last ones.
        if (v.kind === 'if') {
          index(v.then);
          index(v.else);
        } else if (v.kind === 'loop') index(v.body);
        const list = this.defs.get(b.name) ?? [];
        list.push(v);
        this.defs.set(b.name, list);
        this.home.set(b.name, bs);
      }
    };
    // currentBlockHeight()'s reads: not locktime reads (isSelfPinnedLocktimeRead).
    const selfPinned = new Set<ANFValue>();
    index(method.body);
    this.requireAsserted(method.body);
    const binds: Array<[string, ANFValue]> = [];
    for (const [n, vs] of this.defs) for (const v of vs) binds.push([n, v]);
    this.paramNames = new Set(method.params.map((p) => p.name));
    const ties = new Set<string>();
    const last = (arm: ANFBinding[]): string | undefined => arm[arm.length - 1]?.name;
    const level = (v: ANFValue, env: Map<string, number>): number => {
      const of = (n: string | undefined): number => (n === undefined ? NONE : env.get(n) ?? NONE);
      const r = irRef(v);
      if (r !== undefined) return of(r);
      switch (v.kind) {
        case 'call':
          if (v.func === 'extractLocktime') return selfPinned.has(v) ? NONE : DIRECT;
          return builtinLevel(v.func, v.args.map(of), v.args.map(this.lit));
        case 'load_param': {
          // A reassigned parameter is bound under its own name, and read back
          // with load_param all the same (F-0459, X-0024).
          const own = joinLevels([params.get(v.name) ?? NONE, ...(ties.has(v.name) ? [INC | DEC] : [])]);
          return env.has(v.name) ? joinLevels([own, of(v.name)]) : own;
        }
        case 'load_prop':
          return tiedProps.has(v.name) ? INC | DEC : NONE;
        case 'bin_op':
          return binaryLevel(v.op, of(v.left), of(v.right), this.lit(v.left), this.lit(v.right));
        case 'unary_op':
          return unaryLevel(v.op, of(v.operand));
        case 'if': {
          const [tl, el] = this.valueArms(v);
          return ternaryLevel(of(v.cond), of(last(v.then)), of(last(v.else)), tl, el);
        }
        case 'array_literal':
          return builtinLevel('', v.elements.map(of), []);
        case 'method_call': {
          // The inlined call yields the helper's return value: it carries
          // the helper's locktime taint into the caller.
          const levels = v.args.map(of);
          return levels.includes(BOT) ? BOT : helpers.returns(v.method, levels) ?? NONE;
        }
        default:
          return NONE;
      }
    };
    for (;;) {
      this.taint = solveLevels<ANFValue>(binds, level);
      const before = tiedProps.size;
      const reached = this.reach(this.equated());
      // A parameter's own level, its reassignments aside, as the source path solves it.
      const fresh = method.params.filter(
        (p) => reached.has(p.name) && !ties.has(p.name) && joinLevels([params.get(p.name) ?? NONE, this.level(p.name)]) === NONE,
      );
      for (const p of fresh) ties.add(p.name);
      if (fresh.length > 0 || tiedProps.size !== before) continue;
      method.params.forEach((p, i) => reached.has(p.name) && this.tied.add(i));
      break;
    }
  }

  /**
   * F-0459: marks the `if`s an assert of the same block requires to be true:
   * the asserted one, and through it what each arm yields and (when the else
   * arm is the literal `false`, the `&&` lowering) the condition.
   */
  private requireAsserted(bs: ANFBinding[]): void {
    const mark = (name: string | undefined, block: ANFBinding[]): void => {
      const vs = name === undefined ? [] : this.defs.get(name) ?? [];
      const v = vs[0];
      if (vs.length !== 1 || v === undefined || v.kind !== 'if' || this.home.get(name!) !== block) return;
      this.must.add(v);
      if (isConstFalseArm(v.else)) mark(v.cond, block);
      mark(v.then[v.then.length - 1]?.name, v.then);
      mark(v.else[v.else.length - 1]?.name, v.else);
    };
    for (const { value: v } of bs) {
      if (v.kind === 'assert') mark(v.value, bs);
      else if (v.kind === 'if') {
        this.requireAsserted(v.then);
        this.requireAsserted(v.else);
      } else if (v.kind === 'loop') this.requireAsserted(v.body);
    }
  }

  /** F-0459: as SourceGates.equated: the names the method equates with a locktime-derived value. */
  private equated(): string[] {
    const out: string[] = [];
    for (const vs of this.defs.values()) {
      for (const v of vs) {
        const tests: string[] = [];
        if (v.kind === 'bin_op' && (v.op === '===' || v.op === '!==')) {
          const literal = [v.left, v.right].some((n) => typeof this.lit(n) === 'boolean');
          if (literal) tests.push(v.left, v.right);
          else if (carries(this.level(v.left)) || carries(this.level(v.right))) out.push(v.left, v.right);
        } else if (v.kind === 'method_call') {
          for (const i of this.helpers.tied(v.method, v.args.map(this.level))) if (v.args[i] !== undefined) out.push(v.args[i]!);
        } else if (v.kind === 'call' && v.func === 'bool' && v.args[0] !== undefined) {
          if (carries(this.level(v.args[0]))) out.push(v.args[0]);
        } else if (v.kind === 'update_prop' && this.tiedProps.has(v.name)) out.push(v.value);
        // A number used as a boolean (hand-written IR only) is a compare with zero.
        if (v.kind === 'if') tests.push(v.cond);
        if (v.kind === 'unary_op' && v.op === '!') tests.push(v.operand);
        out.push(...tests.filter((n) => this.isNumber(n) && carries(this.level(n))));
      }
    }
    return out;
  }

  /** May this value be a number (or byte string), not a boolean? */
  isNumber(name: string | undefined, seen = new Set<string>()): boolean {
    if (name === undefined || seen.has(name)) return false;
    seen.add(name);
    return (this.defs.get(name) ?? []).some((v) => {
      const r = irRef(v);
      if (r !== undefined) return this.isNumber(r, seen);
      if (v.kind === 'bin_op') return PROPAGATE.has(v.op);
      if (v.kind === 'unary_op') return PROPAGATE_UNARY.has(v.op);
      if (v.kind === 'call') return !returnsBoolean(v.func);
      if (v.kind === 'method_call') return this.helpers.returnsNumber(v.method);
      if (v.kind === 'if') return [v.then, v.else].some((arm) => this.isNumber(arm[arm.length - 1]?.name, seen));
      return v.kind === 'load_param' && this.method.params.some((p) => p.name === v.name && p.type !== 'boolean');
    });
  }

  /** F-0459: as SourceGates.reach, over temps. */
  private reach(roots: string[]): Set<string> {
    const seen = new Set<string>();
    const params = new Set<string>();
    const work = [...roots];
    while (work.length > 0) {
      const n = work.pop()!;
      if (seen.has(n)) continue;
      seen.add(n);
      for (const v of this.defs.get(n) ?? []) {
        const r = irRef(v);
        if (r !== undefined) work.push(r);
        else if (v.kind === 'load_param') {
          if (this.paramNames.has(v.name)) params.add(v.name);
          work.push(v.name);
        } else if (v.kind === 'load_prop') this.tiedProps.add(v.name);
        else if (v.kind === 'bin_op') work.push(v.left, v.right);
        else if (v.kind === 'unary_op') work.push(v.operand);
        else if (v.kind === 'call') {
          // The read itself is no name.
          if (v.func !== 'extractLocktime') work.push(...v.args);
        } else if (v.kind === 'method_call') {
          this.helpers.reachReturn(v.method);
          work.push(...v.args);
        } else if (v.kind === 'array_literal') work.push(...v.elements);
        else if (v.kind === 'if') {
          work.push(v.cond);
          for (const arm of [v.then, v.else]) if (arm.length > 0) work.push(arm[arm.length - 1]!.name);
        }
      }
    }
    return params;
  }

  /** F-0459: ties the properties the method's return value is computed from. */
  reachLast(): void {
    const last = this.method.body[this.method.body.length - 1]?.name;
    if (last !== undefined) this.reach([last]);
  }

  private readonly paramNames: Set<string>;

  /**
   * The boolean literal each arm of a VALUE `if` is (`&&`, `||`, a ternary with
   * a literal arm), or null. An arm that assigns a name the method binds
   * elsewhere (or a parameter) is a statement, not a value.
   */
  private valueArms(v: Extract<ANFValue, { kind: 'if' }>): [Lit, Lit] {
    const arm = (bs: ANFBinding[]): Lit => {
      const b = bs[0];
      if (bs.length !== 1 || b === undefined || b.value.kind !== 'load_const' || typeof b.value.value !== 'boolean') return null;
      return (this.defs.get(b.name) ?? []).length === 1 && !this.paramNames.has(b.name) ? b.value.value : null;
    };
    return v.then.length === 0 || v.else.length === 0 ? [null, null] : [arm(v.then), arm(v.else)];
  }

  /** The bigint or boolean constant a temp is bound to, or null. */
  private lit = (name: string): Lit => {
    const vs = this.defs.get(name) ?? [];
    const v = vs[0];
    if (vs.length !== 1 || v === undefined || v.kind !== 'load_const') return null;
    if (typeof v.value === 'bigint' || typeof v.value === 'boolean') return v.value;
    return typeof v.value === 'string' && v.value.startsWith('@ref:') ? this.lit(v.value.slice(5)) : null;
  };

  /**
   * The `bin_op <` of each currentBlockHeight() image. Its read is no
   * locktime read (no gate can derive from it), but its assert still PINS the
   * domain on its path, exactly as the same compare written by hand did
   * before: the pin bounds the transaction's nLockTime, whichever read it is
   * spelled on.
   */
  private readonly selfPinCompares = new Set<ANFValue>();

  /** Taint level of every temp (solveLevels over the method's bindings). */
  private taint = new Map<string, number>();
  private level = (name: string): number => this.taint.get(name) ?? NONE;

  /** Taint level of one binding name (a helper's return: its last binding). */
  levelOf(name: string): number {
    return this.level(name);
  }

  private literal = (name: string): bigint | null => {
    const v = this.lit(name);
    return typeof v === 'bigint' ? v : null;
  };

  private compare(v: ANFValue): 'gate' | 'pin' | 'none' {
    if (v.kind !== 'bin_op') return 'none';
    return classifyCompare(v.op, v.left, v.right, (x) => this.level(x), this.literal);
  }

  /** Does `assert(name)` imply a pin? */
  private assertedPin(name: string, seen = new Set<string>()): boolean {
    if (seen.has(name)) return false;
    seen.add(name);
    const vs = this.defs.get(name) ?? [];
    if (vs.length !== 1) return false;
    const v = vs[0]!;
    if (this.compare(v) === 'pin' || this.selfPinCompares.has(v)) return true;
    if (v.kind === 'load_const' && typeof v.value === 'string' && v.value.startsWith('@ref:')) {
      return this.assertedPin(v.value.slice(5), seen);
    }
    // `a && b` lowers to `if a then [..., b] else [false]`.
    if (v.kind === 'if' && isConstFalseArm(v.else) && v.then.length > 0) {
      return this.assertedPin(v.cond, seen) || this.assertedPin(v.then[v.then.length - 1]!.name, seen);
    }
    return false;
  }

  /** F-0459: as SourceGates.arm. */
  private arm(bs: ANFBinding[], lit: Lit): Arm {
    const arm: Arm = { lit, active: false, effect: false };
    const work = [...bs];
    while (work.length > 0) {
      const { name, value: v } = work.pop()!;
      if ((this.defs.get(name) ?? []).length !== 1 || this.paramNames.has(name)) arm.active = arm.effect = true;
      switch (v.kind) {
        case 'load_param':
        case 'load_prop':
        case 'load_const':
        case 'array_literal':
          break;
        case 'unary_op':
          if (opMayFail(v.op, null, this.helpers.byteOps)) arm.active = true;
          break;
        case 'bin_op':
          if (opMayFail(v.op, this.directLit(v.right), this.helpers.byteOps)) arm.active = true;
          break;
        case 'call':
          if (this.helpers.byteOps || !neverFails(v.func)) arm.active = true;
          break;
        case 'if':
          work.push(...v.then, ...v.else);
          break;
        case 'assert':
        case 'check_preimage':
        case 'get_state_script':
        case 'deserialize_state':
          arm.active = true;
          break;
        default:
          arm.active = arm.effect = true;
      }
    }
    return arm;
  }

  /** The constant a temp is bound to itself (not through a local, as the source path reads a literal). */
  private directLit(name: string): Lit {
    const v = this.defs.get(name)?.[0];
    return v !== undefined && irRef(v) === undefined ? this.lit(name) : null;
  }

  /**
   * F-0459: does storing `value` in property `prop` lose sight of the locktime?
   * An arm that stores the property's own value back stores nothing: a store in
   * one arm of a statement `if` is lowered to `prop = if c then value else prop`.
   */
  private storeEscapes(prop: string, value: string): boolean {
    const vs = this.defs.get(value) ?? [];
    const v = vs[0];
    if (vs.length > 0 && vs.every((d) => d.kind === 'load_prop' && d.name === prop)) return false;
    if (vs.length === 1 && v !== undefined) {
      if (v.kind === 'if' && v.then.length > 0 && v.else.length > 0 && this.valueArms(v).every((l) => l === null)) {
        return [v.then, v.else].some((arm) => this.storeEscapes(prop, arm[arm.length - 1]!.name));
      }
    }
    return escapes(this.level(value));
  }

  run(bs: ANFBinding[], states: Set<number>): Set<number> {
    let s = states;
    for (const b of bs) {
      const v = b.value;
      if (v.kind === 'bin_op') {
        if (this.compare(v) === 'gate') s = orAll(s, G);
        if (opFails(v.op, this.level(v.left), this.level(v.right))) s = orAll(s, G2);
      } else if (v.kind === 'unary_op') {
        if (opFails(v.op, this.level(v.operand), NONE)) s = orAll(s, G2);
      } else if (v.kind === 'call') {
        if (v.func === 'exit' && v.args[0] !== undefined) s = assertStates(s, this.level(v.args[0]), this.lit(v.args[0]));
        else if (callConsumes(v.func, v.args.map((a) => this.level(a)))) s = orAll(s, G2);
      } else if (v.kind === 'update_prop') {
        if (this.storeEscapes(v.name, v.value)) s = orAll(s, G2);
      } else if (v.kind === 'add_output') {
        if ([v.satoshis, ...v.stateValues].some((a) => escapes(this.level(a)))) s = orAll(s, G2);
      } else if (v.kind === 'add_raw_output' || v.kind === 'add_data_output') {
        if ([v.satoshis, v.scriptBytes].some((a) => escapes(this.level(a)))) s = orAll(s, G2);
      } else if (v.kind === 'assert') {
        s = assertStates(s, this.level(v.value), this.lit(v.value));
        if (this.assertedPin(v.value)) s = orAll(s, P);
      } else if (v.kind === 'method_call') {
        const ex = this.helpers.exits(v.method, v.args.map((a) => this.level(a)));
        if (ex) s = compose(s, ex);
      } else if (v.kind === 'if') {
        const [tl, el] = this.valueArms(v);
        const [t, e] = branchStates(
          s, this.level(v.cond), this.must.has(v), [this.arm(v.then, tl), this.arm(v.else, el)],
          (x) => this.run(v.then, x), (x) => this.run(v.else, x),
        );
        s = new Set([...t, ...e]);
      } else if (v.kind === 'loop') {
        s = new Set([...s, ...this.run(v.body, s)]);
      }
    }
    return s;
  }
}

/** The name a `load_const "@ref:x"` aliases, or undefined. */
const irRef = (v: ANFValue): string | undefined =>
  v.kind === 'load_const' && typeof v.value === 'string' && v.value.startsWith('@ref:') ? v.value.slice(5) : undefined;

function isConstFalseArm(arm: ANFBinding[]): boolean {
  if (arm.length !== 1) return false;
  const v = arm[0]!.value;
  return v.kind === 'load_const' && v.value === false;
}
