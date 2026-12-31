/**
 * F-0032 (CL-BUG-077): differential fuzz of loop programs.
 *
 * A local assigned in a loop could resolve to an older value, and two rounds of
 * hand-written shapes missed cases of it. This generates programs over up to
 * four locals from assignments, compound assignments, ternaries, asserts,
 * block-scoped locals, `if` / `if-else` and nested loops of zero to three laps,
 * compiles each with the TypeScript compiler, folding off and on, and runs the
 * script on `@bsv/sdk`'s `Spend` under consensus rules.
 *
 * What this proves: for each generated program, with four values of `step`, the
 * compiler either refuses it, or its script accepts the values the same body
 * computes as JavaScript and rejects each of them raised by one. The number of
 * programs that compile is bounded below, so a compiler that refuses its way
 * out of the problem fails too.
 *
 * What it does NOT prove: anything outside the grammar (stateful contracts,
 * arrays, byte strings), or the other six tiers; the seven-tier shapes are in
 * conformance/negatives/f0032-loop-local-value-execution-parity.test.ts.
 *
 * Seeds are fixed. To reproduce a failure, use the seed in its message.
 */

import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../consensus-spend.js';

/** mulberry32. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface Profile {
  /** Statement budget, and how deep conditionals nest. */
  budget: number;
  ifDepth: number;
  /** Expressions may call a private method that has a loop and shared names. */
  calls: boolean;
}

interface Program {
  body: string;
  locals: string[];
}

function generate(seed: number, profile: Profile): Program {
  const r = rng(seed * 7919 + 13);
  const below = (n: number) => Math.floor(r() * n);
  const pick = <T>(xs: readonly T[]): T => xs[below(xs.length)]!;
  const locals = ['acc', 'w', 'z', 'p'].slice(0, 2 + below(3));
  let budget = 0;
  let loops = 0;
  let consts = 0;

  const atom = (scope: string[], iters: string[]): string => {
    const x = r();
    if (x < 0.6) return pick(scope);
    if (x < 0.72 && iters.length > 0) return pick(iters);
    return x < 0.85 ? 'step' : `${below(4)}n`;
  };
  const cond = (scope: string[], iters: string[]): string => {
    const x = r();
    if (x < 0.45) return `step > ${below(3)}n`;
    if (x < 0.65 && iters.length > 0) return `${pick(iters)} ${pick(['<', '>', '==='])} ${below(2)}n`;
    if (x < 0.9) return `${pick(scope)} ${pick(['>', '<', '<='])} ${pick([...scope, '6n', '10n'])}`;
    return `(${cond(scope, iters)}) ${pick(['&&', '||'])} (${cond(scope, iters)})`;
  };
  const expr = (scope: string[], iters: string[]): string => {
    const a = () => atom(scope, iters);
    if (profile.calls && r() < 0.2) return `this.${pick(['k', 'm'])}(${a()}, ${a()})`;
    const x = r();
    if (x < 0.12) return a();
    if (x < 0.75) return `${a()} + ${a()}`;
    if (x < 0.82) return `${a()} * ${below(3) + 1}n + ${a()}`;
    if (x < 0.9) return `(${cond(scope, iters)} ? ${a()} : ${a()} + 1n)`;
    return `${a()} + ${a()} + ${a()}`;
  };
  const block = (outer: string[], iters: string[], loopDepth: number, ifDepth: number): string => {
    const scope = [...outer];
    const out: string[] = [];
    for (let n = 1 + below(3); n > 0; n--) {
      budget--;
      const x = r();
      if (loopDepth < 3 && budget > 0 && x < (loopDepth === 0 ? 0.35 : 0.18)) {
        const v = `i${loops++}`;
        const start = below(4) === 0 ? 1 : 0;
        const laps = pick([0, 1, 2, 2, 2, 3]);
        out.push(
          `for (let ${v} = ${start}n; ${v} < ${start + laps}n; ${v}++) `
          + `{ ${block(scope, [...iters, v], loopDepth + 1, ifDepth)} }`,
        );
      } else if (ifDepth < profile.ifDepth && budget > 0 && x < 0.55) {
        const then = r() < 0.1 ? '' : block(scope, iters, loopDepth, ifDepth + 1);
        const otherwise = r() < 0.5 ? ` else { ${block(scope, iters, loopDepth, ifDepth + 1)} }` : '';
        out.push(`if (${cond(scope, iters)}) { ${then} }${otherwise}`);
      } else if (x < 0.6) {
        const v = `c${consts++}`;
        out.push(`const ${v} = ${expr(scope, iters)};`);
        scope.push(v);
      } else if (x < 0.65) {
        out.push(`assert(${pick(scope)} >= 0n);`);
      } else if (r() < 0.2) {
        out.push(`${pick(locals)} += ${atom(scope, iters)};`);
      } else {
        out.push(`${pick(locals)} = ${expr(scope, iters)};`);
      }
    }
    return out.join(' ');
  };

  let body: string;
  do {
    budget = 3 + below(profile.budget);
    loops = 0;
    body = block(locals, [], 0, 0);
  } while (loops === 0 || body.length > 1500);
  return { body, locals };
}

const INIT = 'let acc = 3n; let w = 5n; let z = 11n;';

/** The private methods bind `acc`, `w` and `z`, the caller's names, on purpose. */
const HELPERS = `
  private k(acc: bigint, b: bigint): bigint {
    let w = b + 1n;
    for (let i = 0n; i < 2n; i++) { acc = b + i; w = w + acc; }
    return w + acc * 3n;
  }
  private m(a: bigint, z: bigint): bigint {
    let w = 2n; let acc = 1n;
    for (let i = 0n; i < 2n; i++) {
      if (a > 1n) { for (let j = 0n; j < 2n; j++) { acc = a + j; } }
      w = w + acc;
    }
    return w + acc + z;
  }`;
/** The same two methods as JavaScript. */
const HELPERS_JS = {
  k: (_: bigint, b: bigint) => b + 1n + b + (b + 1n) + (b + 1n) * 3n,
  m: (a: bigint, z: bigint) => { const acc = a > 1n ? a + 1n : 1n; return 2n + acc * 3n + z; },
};

function source({ body, locals }: Program, calls: boolean): string {
  return `import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  constructor() { super(); }
  public unlock(step: bigint, p: bigint, ${locals.map((n) => `e_${n}: bigint`).join(', ')}) {
    ${INIT}
    ${body}
    ${locals.map((n) => `assert(${n} === e_${n});`).join(' ')}
  }${calls ? HELPERS : ''}
}
`;
}

function evaluate({ body, locals }: Program, step: bigint, p: bigint): bigint[] {
  const run = new Function('step', 'p', 'assert', `${INIT} ${body}\nreturn [${locals.join(', ')}];`);
  return run.call(HELPERS_JS, step, p, (ok: boolean) => {
    if (!ok) throw new Error('assert failed');
  }) as bigint[];
}

/** Minimal push of a non-negative script number. */
function push(n: bigint): string {
  if (n === 0n) return '00';
  if (n <= 16n) return (0x50 + Number(n)).toString(16);
  let hex = n.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  if (parseInt(hex.slice(0, 2), 16) >= 0x80) hex = `00${hex}`;
  const bytes = hex.match(/../g)!.reverse();
  if (bytes.length > 75) throw new Error('push only handles up to 75 bytes');
  return bytes.length.toString(16).padStart(2, '0') + bytes.join('');
}

function accepts(hex: string, args: bigint[]): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(hex),
      unlockingScript: UnlockingScript.fromHex(args.map(push).join('')),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false; // a thrown validation error is a failed spend
  }
}

/** Why the script disagrees with the source, or null when it agrees. */
function disagreement(hex: string, program: Program): string | null {
  const p = 13n;
  for (const step of [0n, 1n, 2n, 7n]) {
    const want = evaluate(program, step, p);
    if (!accepts(hex, [step, p, ...want])) return `step=${step}: rejects the source's values`;
    for (let i = 0; i < want.length; i++) {
      const wrong = want.map((v, j) => (j === i ? v + 1n : v));
      if (accepts(hex, [step, p, ...wrong])) return `step=${step}: accepts a wrong ${program.locals[i]}`;
    }
  }
  return null;
}

const PROGRAMS = 500;
/** Per profile and folding mode. The compiler takes 419 to 460 of them today. */
const MIN_COMPILED = 400;
const PROFILES: Record<string, { profile: Profile; firstSeed: number }> = {
  small: { profile: { budget: 7, ifDepth: 2, calls: false }, firstSeed: 1 },
  deep: { profile: { budget: 18, ifDepth: 4, calls: false }, firstSeed: 100_001 },
  calls: { profile: { budget: 7, ifDepth: 2, calls: true }, firstSeed: 200_001 },
};

describe('F-0032: a compiled loop program computes what its source does', () => {
  for (const [name, { profile, firstSeed }] of Object.entries(PROFILES)) {
    for (const disableConstantFolding of [true, false]) {
      it(`${name}, folding ${disableConstantFolding ? 'off' : 'on'}: ${PROGRAMS} programs`, () => {
        const wrong: string[] = [];
        let compiled = 0;
        for (let seed = firstSeed; seed < firstSeed + PROGRAMS; seed++) {
          const program = generate(seed, profile);
          const r = compile(source(program, profile.calls), { fileName: 'C.runar.ts', disableConstantFolding });
          if (!r.success || r.scriptHex === undefined) continue;
          compiled++;
          const why = disagreement(r.scriptHex, program);
          if (why !== null) wrong.push(`seed ${seed}: ${why}: ${program.body}`);
        }
        expect(wrong).toEqual([]);
        expect(compiled).toBeGreaterThanOrEqual(MIN_COMPILED);
      }, 240_000);
    }
  }
});
