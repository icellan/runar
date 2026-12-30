import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { buildSourceTiers, compileHex, type Tier } from './tier-harness.js';

/**
 * X-0004 / X-0005 — an inlined private helper's names shared with live slots
 * of its caller.
 *
 * Private methods are inlined into the caller's stack, and stack slots are
 * looked up by name, shallowest first. Before the fix the helper's names and
 * the caller's shared one namespace while the body was lowered, and every
 * tier emitted the same wrong bytes:
 *
 *   - P1a (X-0004): `h(i, n)` never reads `i`; the caller's `let i = a + 1n`
 *     was answered after the call by the helper's `i` (= a). Accepted
 *     (0, 1, 0), which the source rejects (i = 1).
 *   - X5 (X-0005): a dead helper local `let i` answered the caller loop's
 *     `+ i`: accepted (0, 1), which the source rejects.
 *   - ArmLocal (X-0005, review B2): a helper local `let i` declared inside an
 *     `if` arm was merged as a REBIND of the caller's `i`, which consumed the
 *     caller's slot during the body: accepted (0, 1, 3) where the source
 *     needs ex = 2.
 *
 * The fix (stack lowering, names only, no opcodes): when an inlined body is
 * entered, every caller slot whose name is also one of the helper's own names
 * (parameters, bindings including temporaries and arm-local ones, loop
 * iterators) is renamed out of the helper's sight, and gets its name back
 * after the body; whatever the helper left below its result under such a
 * name is renamed to a name no identifier can spell. The result is identified
 * by position, so it is never renamed away (review B1: an earlier version of
 * this fix did that, and broke contracts with no source-name collision at all,
 * through a shared compiler temporary `tN`). Arguments are bound under
 * placeholders and renamed to the parameters only once all are on top, so
 * `h(a, i)` with a parameter named `i` reads the caller's `i` (ArgAfterParam:
 * it read the first parameter before, found by a differential fuzz).
 *
 * What this proves, per tier, fold ON and fold OFF:
 *   - COLLIDING: each contract executes exactly as a hand-written evaluator
 *     of its source on `@bsv/sdk` Spend under consensus rules, over every
 *     tuple of a 4^n grid, and compiles to the same bytes as its copy with the
 *     helper's name changed to a fresh identifier (`zq`).
 *   - CONTROLS: contracts with NO source-name collision whose helper
 *     temporaries are live across a second call (review B1) compile to the
 *     pinned bytes, and those execute as the source. The bytes were the ones
 *     every tier emitted before the fix (6768b0319). Three of the four are two
 *     bytes shorter since a private call leaves no extra slots.
 *   - The pinned pre-fix scripts of P1a, P1b, X5, X5L and ArmLocal contradict
 *     the source on a named tuple.
 *
 * What it does NOT prove: formats other than `.runar.ts` (the change is in
 * stack lowering, after every parser has produced the same ANF); executed
 * stateful contracts; `--ir` hand-built collisions (F-0165 same-method,
 * F-0164 FU-2); the separate loop-reassignment defect filed as X-0016.
 */

const contract = (helper: string, method: string) =>
  `import { SmartContract, assert } from 'runar-lang';

class C extends SmartContract {
  constructor() { super(); }

${helper}

${method}
}
`;

interface Case {
  name: string;
  /** Helper text; `v` is the helper-side name: `i` collides, `zq` does not. */
  helper: (v: string) => string;
  method: string;
  /** Hand-written evaluator of the source over the public method's arguments. */
  ok: (args: bigint[]) => boolean;
  arity: number;
  /** What every tier emitted for the colliding form before the fix, and one
   *  tuple on which that script contradicts the source. */
  preFix?: { hex: string; tuple: bigint[] };
}

const UNREAD_PARAM = (v: string) => `  private h(${v}: bigint, n: bigint): boolean { return n == 1n; }`;
const UNREAD_PARAM_INC = (v: string) => `  private h(${v}: bigint, n: bigint): bigint { return n + 1n; }`;
const DEAD_LOCAL = (v: string) => `  private h(n: bigint): bigint {
    let ${v} = n + 1n;
    return n;
  }`;
const ARM_LOCAL = (v: string) =>
  `  private f(n: bigint): bigint { if (n > 0n) { let ${v}: bigint = n + 1n; } return n; }`;

const COLLIDING: Case[] = [
  {
    name: 'P1a: unread helper parameter vs a caller local',
    helper: UNREAD_PARAM,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    assert(this.h(a, b));
    assert(i == ex);
  }`,
    ok: ([a, b, ex]) => b === 1n && a! + 1n === ex,
    arity: 3,
    preFix: { hex: '52798b537a537a519d7b9c77', tuple: [0n, 1n, 0n] },
  },
  {
    name: 'P1b: unread helper parameter vs a caller parameter',
    helper: UNREAD_PARAM,
    method: `  public m(i: bigint, b: bigint, ex: bigint) {
    assert(this.h(b, b));
    assert(i == ex);
  }`,
    ok: ([i, b, ex]) => b === 1n && i === ex,
    arity: 3,
    preFix: { hex: '787b519d7c9c77', tuple: [0n, 1n, 1n] },
  },
  {
    name: 'X5: unread helper local vs a caller loop variable',
    helper: DEAD_LOCAL,
    method: `  public m(x: bigint, ex: bigint) {
    let acc = x;
    for (let i = 0n; i < 2n; i++) { acc = acc + this.h(x) + i; }
    assert(acc == ex + 1n);
  }`,
    // acc = x + (x + 0) + (x + 1) = 3x + 1
    ok: ([x, ex]) => 3n * x! + 1n === ex! + 1n,
    arity: 2,
    preFix: {
      hex: '78005379768b7c537a7c937c93767b7551547a768b7c537a7c937c93767b75537a8b9c7777',
      tuple: [0n, 1n],
    },
  },
  {
    name: 'X5L: unread helper local vs a caller local',
    helper: DEAD_LOCAL,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    assert(this.h(b) == b);
    assert(i == ex);
  }`,
    ok: ([a, , ex]) => a! + 1n === ex,
    arity: 3,
    preFix: { hex: '7b8b5279768b7c547a9d7b9c77', tuple: [0n, 1n, 1n] },
  },
  {
    name: 'ArmLocal (review B2): helper local declared in an if arm vs a caller local',
    helper: ARM_LOCAL,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i: bigint = a + 1n;
    let r: bigint = this.f(b);
    assert(i + r == ex);
  }`,
    ok: ([a, b, ex]) => a! + 1n + b! === ex,
    arity: 3,
    preFix: { hex: '7b8b7b7600a063768b6778687b757c767b7c937b9c77', tuple: [0n, 1n, 3n] },
  },
  {
    name: 'ArmLocalParam (review B2): helper local declared in an if arm vs a caller parameter',
    helper: ARM_LOCAL,
    method: `  public m(i: bigint, b: bigint, ex: bigint) {
    let r: bigint = this.f(b);
    assert(i + r == ex);
  }`,
    ok: ([i, b, ex]) => i! + b! === ex,
    arity: 3,
  },
  {
    name: 'Twice: the helper called twice',
    helper: UNREAD_PARAM,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    assert(this.h(a, b));
    assert(this.h(ex, b));
    assert(i == ex);
  }`,
    ok: ([a, b, ex]) => b === 1n && a! + 1n === ex,
    arity: 3,
  },
  {
    name: 'IfArms: the helper called in both arms of a caller if',
    helper: UNREAD_PARAM_INC,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    let r = 0n;
    if (b > 1n) { r = this.h(a, b); } else { r = this.h(b, a); }
    assert(i + r == ex);
  }`,
    ok: ([a, b, ex]) => a! + 1n + (b! > 1n ? b! + 1n : a! + 1n) === ex,
    arity: 3,
  },
  {
    name: 'OneArm (review answer 1): the helper called in one arm only, i read after the if',
    helper: UNREAD_PARAM_INC,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    let r = 0n;
    if (b > 1n) { r = this.h(a, b); }
    assert(i + r == ex);
  }`,
    ok: ([a, b, ex]) => a! + 1n + (b! > 1n ? b! + 1n : 0n) === ex,
    arity: 3,
  },
  {
    name: 'OwnArg (review answer 1): the helper called as its own argument',
    helper: UNREAD_PARAM_INC,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    assert(this.h(a, this.h(b, a)) + i == ex);
  }`,
    // h(b, a) = a + 1; h(a, a + 1) = a + 2; + i = 2a + 3
    ok: ([a, , ex]) => 2n * a! + 3n === ex,
    arity: 3,
  },
  {
    name: 'LoopArg (review answer 1): the caller loop iterator passed as the unread argument',
    helper: UNREAD_PARAM_INC,
    method: `  public m(x: bigint, ex: bigint) {
    let acc = x;
    for (let i = 0n; i < 2n; i++) { acc = acc + this.h(i, x) + i; }
    assert(acc == ex);
  }`,
    // acc = x + (x + 1 + 0) + (x + 1 + 1) = 3x + 3
    ok: ([x, ex]) => 3n * x! + 3n === ex,
    arity: 2,
  },
  {
    name: 'Reassign (review answer 1): the helper reassigns and returns its parameter',
    helper: (v) => `  private h(${v}: bigint): bigint { ${v} = ${v} + 1n; return ${v}; }`,
    method: `  public m(i: bigint, b: bigint, ex: bigint) {
    assert(this.h(b) + i == ex);
  }`,
    ok: ([i, b, ex]) => b! + 1n + i! === ex,
    arity: 3,
  },
  {
    name: 'ArgAfterParam: a later argument names the caller slot an earlier parameter is named like',
    helper: (v) => `  private h(${v}: bigint, n: bigint): bigint { return n; }`,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i: bigint = b + 1n;
    let r: bigint = this.h(a, i);
    assert(r + i == ex);
  }`,
    // r = i = b + 1
    ok: ([, b, ex]) => 2n * b! + 2n === ex,
    arity: 3,
    // the second argument `i` resolved to the first parameter (= a): the
    // pre-fix script checks ex == 2a
    preFix: { hex: '7c8b7b76767b93537a9c7777', tuple: [0n, 0n, 0n] },
  },
  {
    name: 'Nested: an unread parameter of a helper called from a helper loop',
    helper: (v) => `  private g(${v}: bigint, n: bigint): bigint { return n; }
  private h(n: bigint): bigint { let s = 0n; for (let k = 0n; k < 2n; k++) { s = s + this.g(k, n); } return s; }`,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    assert(this.h(b) + i == ex);
  }`,
    ok: ([a, b, ex]) => 2n * b! + a! + 1n === ex,
    arity: 3,
  },
  {
    name: 'Disc: an unread parameter next to a discarded helper call',
    helper: (v) => `  private g(n: bigint): bigint { return n + 1n; }
  private h(${v}: bigint, n: bigint): bigint {
    this.g(n);
    return n;
  }`,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    assert(this.h(a, b) + i == ex);
  }`,
    ok: ([a, b, ex]) => b! + a! + 1n === ex,
    arity: 3,
  },
  {
    name: 'After: the caller declares its i after the call',
    helper: UNREAD_PARAM,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    assert(this.h(a, b));
    let i = a + 1n;
    assert(i == ex);
  }`,
    ok: ([a, b, ex]) => b === 1n && a! + 1n === ex,
    arity: 3,
  },
  {
    name: 'LocalRet: the helper returns its local',
    helper: (v) => `  private h(n: bigint): bigint {
    let ${v} = n + 1n;
    return ${v};
  }`,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    assert(this.h(b) + i == ex);
  }`,
    ok: ([a, b, ex]) => b! + 1n + a! + 1n === ex,
    arity: 3,
  },
];

interface Control {
  name: string;
  src: string;
  ok: (args: bigint[]) => boolean;
  arity: number;
  /** Pinned bytes; see the header for where they come from. */
  head: { on: string; off: string };
}

/** No source-name collision; helper temporaries `tN` are live across a second
 *  call. An earlier version of this fix hid the second call's result here. */
const CONTROLS: Control[] = [
  {
    name: 'B1: helper called as its own argument, result named like a helper temporary',
    src: contract(
      `  private f(p: bigint, q: bigint): bigint {
    if (0n == 0n) {
    } else {
      let w: bigint = ((0n + 0n) + 1n);
    }
    return (1n + 1n);
  }`,
      `  public m(k: bigint, ex: bigint) {
    k = this.f(this.f(0n, 0n), (0n + 0n));
    let r: bigint = k;
    assert(r == ex);
  }`,
    ),
    ok: ([, ex]) => ex === 2n,
    arity: 2,
    head: {
      on: '0000516300675168520051630067516852577a9c77777777777777',
      off: '00000091630067008b6852000091630067008b6852577a9c77777777777777',
    },
  },
  {
    name: 'B1 refusal shape: a helper calling a helper with its own result',
    src: contract(
      `  private f(p: bigint): bigint { return (0n - (1n + 0n)); }
  private g(q: bigint): bigint { return this.f(this.f(0n)); }
  private h(w: bigint): bigint { return 0n; }`,
      `  public m(a: bigint, x: bigint, ex: bigint) {
    this.h((0n + 0n));
    let r: bigint = this.g(1n);
    assert(0n == ex);
  }`,
    ),
    ok: ([, , ex]) => ex === 0n,
    arity: 3,
    head: {
      on: '000051004f4f00577a9c7777777777777777',
      off: '000051004f4f00577a9c7777777777777777',
    },
  },
];

function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n <= 16n) return (0x50 + Number(n)).toString(16);
  throw new Error('pushNum only handles 0..16');
}

function accepts(lockingHex: string, args: bigint[]): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(args.map(pushNum).join('')),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false; // a thrown validation error is a failed spend
  }
}

function grid(arity: number): bigint[][] {
  let out: bigint[][] = [[]];
  for (let k = 0; k < arity; k++) {
    out = out.flatMap((p) => [0n, 1n, 2n, 3n].map((v) => [...p, v]));
  }
  return out;
}

/** The argument tuples on which the script and the source disagree. */
function disagreements(hex: string, c: { ok: (a: bigint[]) => boolean; arity: number }): string[] {
  const out: string[] = [];
  for (const args of grid(c.arity)) {
    const got = accepts(hex, args);
    if (got !== c.ok(args)) out.push(`(${args.join(',')}) script ${got ? 'accepts' : 'rejects'}`);
  }
  return out;
}

const BASE_TIERS = buildSourceTiers();
/** Each tier twice: its CLI default (fold ON) and `--disable-constant-folding`. */
const TIERS: Array<{ label: string; fold: 'on' | 'off'; tier: Tier }> = BASE_TIERS.flatMap((t) => [
  { label: `${t.id} fold-on`, fold: 'on' as const, tier: t },
  {
    label: `${t.id} fold-off`,
    fold: 'off' as const,
    tier: { ...t, argsFor: (s: string) => [...t.argsFor(s), '--disable-constant-folding'] },
  },
]);

let dir = '';
let seq = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'x0004-helper-slot-shadow-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function put(text: string): string {
  const d = mkdtempSync(join(dir, `c${seq++}-`));
  const p = join(d, 'C.runar.ts');
  writeFileSync(p, text);
  return p;
}

describe('X-0004/X-0005: an inlined helper name shared with a caller slot — seven tiers, executed on @bsv/sdk', () => {
  it('has all seven tiers', () => {
    expect(BASE_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('every grid holds both a source-accepted and a source-rejected tuple', () => {
    for (const c of [...COLLIDING, ...CONTROLS]) {
      const verdicts = new Set(grid(c.arity).map((a) => c.ok(a)));
      expect([...verdicts].sort(), c.name).toEqual([false, true]);
    }
  });

  it('the scripts every tier emitted before the fix contradict the source', () => {
    for (const c of COLLIDING) {
      if (!c.preFix) continue;
      const { hex, tuple } = c.preFix;
      expect(accepts(hex, tuple), c.name).toBe(!c.ok(tuple));
    }
  });

  it('the pinned control scripts execute as the source (validates the harness)', () => {
    for (const c of CONTROLS) {
      expect(disagreements(c.head.on, c), c.name).toEqual([]);
      expect(disagreements(c.head.off, c), c.name).toEqual([]);
    }
  });

  for (const { label, fold, tier } of TIERS) {
    for (const c of COLLIDING) {
      it(`${label}: ${c.name} executes as the source and compiles to its renamed form's bytes`, () => {
        const shadowed = compileHex(tier, put(contract(c.helper('i'), c.method)));
        expect(disagreements(shadowed, c)).toEqual([]);
        const renamed = compileHex(tier, put(contract(c.helper('zq'), c.method)));
        expect(shadowed).toBe(renamed);
      }, tier.timeoutMs * 2);
    }
    for (const c of CONTROLS) {
      it(`${label}: control ${c.name} keeps its pinned bytes`, () => {
        const hex = compileHex(tier, put(c.src));
        expect(hex).toBe(c.head[fold]);
        expect(disagreements(hex, c)).toEqual([]);
      }, tier.timeoutMs);
    }
  }
});
