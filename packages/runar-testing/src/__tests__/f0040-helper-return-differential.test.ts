/**
 * F-0040 — a `return` in a private helper is either in a position the
 * compiler lowers as a real exit, or the program is refused.
 *
 * The defect: every tier's ANF lowerer gives a helper the value of its LAST
 * lowered binding. Only one early-exit shape is rewritten: an `if` with no
 * else whose then-arm ends in a `return`, followed by more statements (the
 * rest becomes the else-arm). Any other `return` that is not the last thing
 * executed on its path is not an exit. The statements after it still run and
 * the last `return` wins:
 *
 *   private ok(a: bigint, b: bigint): boolean {
 *     if (a > 0n) { if (b !== this.secret) { return false; } }
 *     return true;                       // compiled: always true
 *   }
 *
 * TestContract (the AST interpreter) exits at the first `return`, so the
 * interpreter refused the bad input while the script accepted it.
 *
 * This file is a differential over generated helper bodies:
 *   - `expectRefused` below is an independent statement of the rule (a
 *     `return` must be in tail position, defined in `tailOk`);
 *   - a small evaluator with real early exit gives the ground truth;
 *   - the compiled script runs on @bsv/sdk `Spend` (ScriptExecutionContract);
 *   - TestContract runs the same call.
 *
 * What it proves, for the TS tier, over 5 audit shapes plus the generated
 * bodies below (400 tail and 300 non-tail value helpers, the same for void
 * helpers; nesting depth <= 3; inputs a,b in {0,1}):
 *   - a body with a non-tail `return` is refused with the F-0040 sentence, and
 *     a body with only tail returns never gets that sentence;
 *   - every body that still compiles gives, on the real interpreter, exactly
 *     the early-exit answer (right `e` accepted, wrong `e` rejected), and
 *     TestContract gives the same answer;
 *   - TestContract.fromSource refuses the audit shape.
 *
 * What it does NOT prove:
 *   - the other six tiers and the other eight surfaces: see
 *     conformance/negatives/f0040-non-tail-return.test.ts;
 *   - that a refused body could not have been compiled correctly: the rule is
 *     refuse-only, no early exit was implemented. Some refused bodies happened
 *     to compile to the right answer before (a non-tail return whose value
 *     equals the fall-through value);
 *   - helpers with state writes, outputs, or byte-string results.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { TestContract } from '../test-contract.js';
import { ScriptExecutionContract } from '../script-execution.js';

const F0040 = /is not the last statement executed on its path/;

// ---------------------------------------------------------------------------
// Generated helper bodies
// ---------------------------------------------------------------------------

type Stmt =
  | { k: 'ret'; v: number } //  value helper: `return r + <v>n;`   void helper: `return;`
  | { k: 'eff'; v: number } //  value helper: `r = r + <v>n;`      void helper: `assert(<cond v>);`
  | { k: 'if'; c: number; t: Stmt[]; e?: Stmt[] }
  | { k: 'for'; body: Stmt[] };

const CONDS = ['a === 1n', 'b === 1n', 'a === b', 'a !== b'];
const condValue = (c: number, a: bigint, b: bigint): boolean =>
  [a === 1n, b === 1n, a === b, a !== b][c]!;

function mulberry32(seed: number): () => number {
  let t = seed >>> 0;
  return () => {
    t = (t + 0x6d2b79f5) >>> 0;
    let x = Math.imul(t ^ (t >>> 15), 1 | t);
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}

function genBlock(rnd: () => number, depth: number, inLoop: boolean, next: { n: number }): Stmt[] {
  const len = 1 + Math.floor(rnd() * (depth === 0 ? 3 : 2));
  const out: Stmt[] = [];
  for (let i = 0; i < len; i++) {
    const x = rnd();
    const leaf = depth >= 3;
    if (leaf || x < 0.3) out.push({ k: 'ret', v: next.n++ });
    else if (x < 0.5) out.push({ k: 'eff', v: next.n++ });
    else if (x < 0.7) out.push({ k: 'if', c: Math.floor(rnd() * 4), t: genBlock(rnd, depth + 1, inLoop, next) });
    else if (x < 0.9 || inLoop)
      out.push({
        k: 'if',
        c: Math.floor(rnd() * 4),
        t: genBlock(rnd, depth + 1, inLoop, next),
        e: genBlock(rnd, depth + 1, inLoop, next),
      });
    else out.push({ k: 'for', body: genBlock(rnd, depth + 1, true, next) });
  }
  return out;
}

// ---------------------------------------------------------------------------
// The rule, stated independently of the compiler
// ---------------------------------------------------------------------------

function hasReturn(stmts: Stmt[]): boolean {
  return stmts.some(
    (s) =>
      s.k === 'ret' ||
      (s.k === 'if' && (hasReturn(s.t) || (s.e !== undefined && hasReturn(s.e)))) ||
      (s.k === 'for' && hasReturn(s.body)),
  );
}

function endsWithReturn(stmts: Stmt[]): boolean {
  const last = stmts[stmts.length - 1];
  if (!last) return false;
  if (last.k === 'ret') return true;
  return last.k === 'if' && last.e !== undefined && endsWithReturn(last.t) && endsWithReturn(last.e);
}

/** True when every `return` in `stmts` is the last statement executed on its path. */
function tailOk(stmts: Stmt[]): boolean {
  for (let i = 0; i < stmts.length; i++) {
    const s = stmts[i]!;
    const last = i === stmts.length - 1;
    if (s.k === 'if' && s.e === undefined && !last && endsWithReturn(s.t)) {
      return tailOk(s.t) && tailOk(stmts.slice(i + 1));
    }
    if (!last) {
      if (hasReturn([s])) return false;
      continue;
    }
    if (s.k === 'if') return tailOk(s.t) && (s.e === undefined || tailOk(s.e));
    if (s.k === 'for') return !hasReturn(s.body);
  }
  return true;
}

// ---------------------------------------------------------------------------
// Ground truth: real early exit
// ---------------------------------------------------------------------------

class Ret {
  constructor(readonly v: bigint) {}
}
class AssertFailed {}

function run(stmts: Stmt[], env: { r: bigint; a: bigint; b: bigint }, isVoid: boolean): void {
  for (const s of stmts) {
    if (s.k === 'ret') throw new Ret(env.r + BigInt(s.v));
    else if (s.k === 'eff') {
      if (isVoid) {
        if (!condValue(s.v % 4, env.a, env.b)) throw new AssertFailed();
      } else env.r += BigInt(s.v);
    } else if (s.k === 'if') {
      if (condValue(s.c, env.a, env.b)) run(s.t, env, isVoid);
      else if (s.e) run(s.e, env, isVoid);
    } else {
      for (let i = 0; i < 2; i++) run(s.body, env, isVoid);
    }
  }
}

/** bigint: the helper's value. true/false: a void helper ran to the end / an assert failed. null: no value. */
function truth(body: Stmt[], a: bigint, b: bigint, isVoid: boolean): bigint | boolean | null {
  try {
    run(body, { r: 0n, a, b }, isVoid);
  } catch (e) {
    if (e instanceof Ret) return isVoid ? true : e.v;
    if (e instanceof AssertFailed) return false;
    throw e;
  }
  return isVoid ? true : null;
}

// ---------------------------------------------------------------------------
// Source
// ---------------------------------------------------------------------------

function render(stmts: Stmt[], isVoid: boolean, ind: string): string {
  return stmts
    .map((s) => {
      if (s.k === 'ret') return isVoid ? `${ind}return;` : `${ind}return r + ${s.v}n;`;
      if (s.k === 'eff') return isVoid ? `${ind}assert(${CONDS[s.v % 4]});` : `${ind}r = r + ${s.v}n;`;
      if (s.k === 'if') {
        const t = `${ind}if (${CONDS[s.c]}) {\n${render(s.t, isVoid, ind + '  ')}\n${ind}}`;
        return s.e ? `${t} else {\n${render(s.e, isVoid, ind + '  ')}\n${ind}}` : t;
      }
      return `${ind}for (let i: bigint = 0n; i < 2n; i++) {\n${render(s.body, isVoid, ind + '  ')}\n${ind}}`;
    })
    .join('\n');
}

function source(body: Stmt[], isVoid: boolean): string {
  const helper = isVoid
    ? `  private h(a: bigint, b: bigint): void {\n${render(body, true, '    ')}\n  }`
    : `  private h(a: bigint, b: bigint): bigint {\n    let r: bigint = this.k;\n${render(body, false, '    ')}\n  }`;
  const entry = isVoid
    ? `  public f(a: bigint, b: bigint, e: bigint) { this.h(a, b); assert(e === this.k); }`
    : `  public f(a: bigint, b: bigint, e: bigint) { assert(this.h(a, b) === e); }`;
  return `import { SmartContract, assert } from 'runar-lang';

export class P extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
${helper}
${entry}
}
`;
}

const INPUTS: [bigint, bigint][] = [
  [0n, 0n],
  [0n, 1n],
  [1n, 0n],
  [1n, 1n],
];

type Outcome = 'refused-f0040' | 'refused-other' | 'agrees' | string;

function outcome(body: Stmt[], isVoid: boolean): Outcome {
  const src = source(body, isVoid);
  const res = compile(src, { fileName: 'P.runar.ts', constructorArgs: { k: 0n } });
  const errors = res.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message);
  if (errors.some((m) => F0040.test(m))) return 'refused-f0040';
  if (!res.success) return 'refused-other';

  const script = ScriptExecutionContract.fromSource(src, { k: 0n }, 'P.runar.ts');
  const tc = TestContract.fromSource(src, { k: 0n }, 'P.runar.ts');
  for (const [a, b] of INPUTS) {
    const want = truth(body, a, b, isVoid);
    if (want === null) return `MISCOMPILED: compiles, but the helper has no value at a=${a} b=${b}`;
    // Value helper: `e` must equal the helper's value. Void helper: `e` must be 0, and the helper's asserts must hold.
    const good = isVoid ? 0n : (want as bigint);
    const expectGood = isVoid ? (want as boolean) : true;
    for (const [e, expected] of [
      [good, expectGood],
      [good + 1000n, false],
    ] as const) {
      const onChain = script.execute('f', [a, b, e]).success;
      if (onChain !== expected) {
        return `MISCOMPILED: a=${a} b=${b} e=${e}: script ${onChain ? 'accepts' : 'rejects'}, early-exit semantics ${expected ? 'accept' : 'reject'}`;
      }
      const interp = tc.call('f', { a, b, e }).success;
      if (interp !== expected) {
        return `TESTCONTRACT DISAGREES: a=${a} b=${b} e=${e}: interpreter ${interp ? 'accepts' : 'rejects'}`;
      }
    }
  }
  return 'agrees';
}

const ret = (v: number): Stmt => ({ k: 'ret', v });
const eff = (v: number): Stmt => ({ k: 'eff', v });

/** The shapes the audit reported, as value helpers. */
const AUDIT: { name: string; body: Stmt[] }[] = [
  { name: 'Guard: return nested two ifs deep, then a trailing return', body: [{ k: 'if', c: 0, t: [{ k: 'if', c: 1, t: [ret(1)] }] }, ret(2)] },
  { name: 'Fo1: return in the then-arm of an if/else, then a trailing return', body: [{ k: 'if', c: 0, t: [ret(1)], e: [eff(5)] }, ret(2)] },
  { name: 'return in a loop body, then a trailing return', body: [{ k: 'for', body: [{ k: 'if', c: 0, t: [ret(1)] }] }, ret(2)] },
  { name: 'if/else returning in both arms, then a trailing return', body: [{ k: 'if', c: 0, t: [ret(1)], e: [ret(2)] }, ret(3)] },
  // The guard rewrite keys on "no else". This tier's lowerer does not treat an
  // explicit empty `else {}` as "no else", so the same return is not an exit.
  { name: 'guard with an explicit empty else, then a trailing return', body: [{ k: 'if', c: 0, t: [ret(1)], e: [] }, ret(2)] },
];

/** `tail` distinct bodies whose returns are all in tail position, and `nonTail` that have one that is not. */
function generated(seed: number, tail: number, nonTail: number): Stmt[][] {
  const rnd = mulberry32(seed);
  const out: Stmt[][] = [];
  const seen = new Set<string>();
  const left = { tail, nonTail };
  while (left.tail > 0 || left.nonTail > 0) {
    const body = genBlock(rnd, 0, false, { n: 1 });
    // Most bodies end in a return, as real helpers do.
    if (rnd() < 0.7 && body[body.length - 1]!.k !== 'ret') body.push(ret(99));
    const key = JSON.stringify(body);
    if (seen.has(key)) continue;
    seen.add(key);
    const kind = tailOk(body) ? 'tail' : 'nonTail';
    if (left[kind] <= 0) continue;
    left[kind]--;
    out.push(body);
  }
  return out;
}

describe('F-0040: a non-tail `return` in a private helper', () => {
  for (const s of AUDIT) {
    it(`is refused: ${s.name}`, () => {
      expect(tailOk(s.body)).toBe(false);
      expect(outcome(s.body, false)).toBe('refused-f0040');
    });
  }

  it('TestContract.fromSource refuses the audit shape too', () => {
    expect(() => TestContract.fromSource(source(AUDIT[0]!.body, false), { k: 0n }, 'P.runar.ts')).toThrow(F0040);
  });

  for (const [label, isVoid, seed] of [
    ['value helpers', false, 40],
    ['void helpers', true, 4040],
  ] as const) {
    it(`generated ${label}: refused exactly when a return is not in tail position, otherwise the script exits early`, () => {
      const wrong: string[] = [];
      const tally: Record<string, number> = {};
      for (const body of generated(seed, 400, 300)) {
        const got = outcome(body, isVoid);
        const shouldRefuse = !tailOk(body);
        const bucket = got.startsWith('MISCOMPILED') ? 'MISCOMPILED' : got.startsWith('TESTCONTRACT') ? 'TESTCONTRACT' : got;
        tally[`${shouldRefuse ? 'non-tail' : 'tail'}/${bucket}`] = (tally[`${shouldRefuse ? 'non-tail' : 'tail'}/${bucket}`] ?? 0) + 1;
        const ok = shouldRefuse ? got === 'refused-f0040' : got === 'agrees' || got === 'refused-other';
        if (!ok) wrong.push(`${shouldRefuse ? 'non-tail' : 'tail'} -> ${got}\n${render(body, isVoid, '    ')}`);
      }
      if (process.env.F0040_TALLY) console.log(label, JSON.stringify(tally, null, 1));
      expect(wrong.slice(0, 5)).toEqual([]);
      expect(wrong.length).toBe(0);
      // Both sides of the rule are exercised, and accepted bodies do run.
      expect(Object.keys(tally).some((k) => k === 'non-tail/refused-f0040')).toBe(true);
      expect(tally['tail/agrees'] ?? 0).toBeGreaterThan(20);
    }, 600_000);
  }
});
