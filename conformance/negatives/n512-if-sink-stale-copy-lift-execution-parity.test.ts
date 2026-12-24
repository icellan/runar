import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { Tier, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * N-512 (F-0031) — the post-OP_ENDIF "#149 sink" must not lift a dead copy of a
 * local above the result that shadows it.
 *
 * `x = x + 1n` copies `x` when the name is read again later, so the previous
 * value stays on the stack as a dead slot still named `x`. When a conditional
 * that declares two or more results then adopts `x`, the sink that restores
 * the inherited slot order rolled that dead slot back ABOVE the adopted result.
 * Names resolve to their shallowest slot, so every later read of `x` took the
 * stale value. All seven tiers emitted the same bytes, so byte parity could not
 * see it: for `M12` below with (a=0, b=1, e=true) the script accepted
 * (ex, ey) = (3, 4) and rejected the (8, 4) the source computes.
 *
 * The fix refuses at the lift: it emits no opcodes, so it moves no bytes. It is
 * NOT free: some correctly compiling programs are now refused, because the
 * check fires on any lifted slot that carries a result's name, whether or not
 * that name is read again before it is rebound. The measured ones are pinned
 * below as KNOWN over-refusals.
 *
 * Oracle: `@bsv/sdk` Spend under consensus rules, minimal pushes.
 *
 * What this proves: for each trigger shape, every available tier's CLI, fold
 * OFF and ON, either refuses with the shared diagnostic or emits bytes that, on
 * the real interpreter, accept exactly the (ex, ey) the source computes and
 * nothing else in 0..20 x 0..20, for both branch directions. A tier that
 * compiles the shape to the old bytes fails. For each near-miss control, every
 * tier still emits the bytes the TS reference emitted before the fix (pinned by
 * digest), and those bytes execute correctly.
 * It also proves, on bytes pinned from the compiler before the fix: that the
 * two ordinary 6b shapes (one if/else, one nested if) were miscompiled, and
 * that the three KNOWN over-refusals were compiled correctly, so refusing them
 * is a cost of this fix and not a repair. And it pins one KNOWN-OPEN
 * miscompile that this refusal does not reach (see the last describe).
 * What it does NOT prove: that the trigger shapes compile (they are refused,
 * not lowered correctly, so the brief's "accepts (8, 4)" half holds only
 * vacuously); anything about a dead copy the sink does not lift; stateful
 * contracts; or any shape not listed below. The refusal boundary is wider
 * than the listed shapes and has not been characterised: the lists are the
 * measured set, not the whole set.
 */

/** Minimal push of a small non-negative script number. */
function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n <= 16n) return (0x50 + Number(n)).toString(16);
  if (n < 0x80n) return '01' + n.toString(16).padStart(2, '0');
  throw new Error('pushNum only handles 0..127');
}

const contract = (name: string, body: string, x = 'x') =>
  `import { SmartContract, assert } from 'runar-lang';
class ${name} extends SmartContract {
  constructor() { super(); }
  public unlock(a: bigint, b: bigint, e: boolean, ex: bigint, ey: bigint) {
    ${body}
    assert(${x} === ex);
    assert(y === ey);
  }
}
`;

/** Same, for the shapes that need a second condition `f`. */
const contractF = (name: string, body: string, asserts = 'assert(x === ex);\n    assert(y === ey);') =>
  `import { SmartContract, assert } from 'runar-lang';
class ${name} extends SmartContract {
  constructor() { super(); }
  public unlock(a: bigint, b: bigint, e: boolean, f: boolean, ex: bigint, ey: bigint) {
    ${body}
    ${asserts}
  }
}
`;

/**
 * What the source computes for (a, b, e[, f]): the (ex, ey) it must accept.
 * A `null` ex means the source never checks `x`, so every ex is accepted.
 */
type Ref = (a: bigint, b: bigint, e: boolean, f?: boolean) => [bigint | null, bigint];
/** `withF`: the contract was built with `contractF` and takes `f`. */
interface Shape { name: string; src: string; ref: Ref; withF?: boolean }

/** Shapes whose second/only conditional lifts a dead copy of a result name. */
const TRIGGERS: Shape[] = [
  {
    // The reviewer's M12: (0, 1, true) must give (8, 4), (0, 1, false) (2, 1).
    name: 'M12: two ifs each rebinding x and y, x reassigned before each',
    src: contract('M12', `let x = a; let y = b;
    x = x + 1n; if (e) { y = y * 2n; x = x + y; }
    x = x + 1n; if (e) { y = y * 2n; x = x + y; }`),
    ref: (a, b, e) => { let x = a, y = b; x++; if (e) { y *= 2n; x += y; } x++; if (e) { y *= 2n; x += y; } return [x, y]; },
  },
  {
    name: 'M12 with else arms',
    src: contract('M12Else', `let x = a; let y = b;
    x = x + 1n; if (e) { y = y * 2n; x = x + y; } else { y = y + 3n; x = x + 2n; }
    x = x + 1n; if (e) { y = y * 2n; x = x + y; } else { y = y + 3n; x = x + 2n; }`),
    ref: (a, b, e) => {
      let x = a, y = b;
      x++; if (e) { y *= 2n; x += y; } else { y += 3n; x += 2n; }
      x++; if (e) { y *= 2n; x += y; } else { y += 3n; x += 2n; }
      return [x, y];
    },
  },
  {
    name: 'a single if after x is reassigned twice',
    src: contract('OneIf', `let x = a; let y = b;
    x = x + 1n; x = x + 1n; if (e) { y = y * 2n; x = x + y; }`),
    ref: (a, b, e) => { let x = a + 2n, y = b; if (e) { y *= 2n; x += y; } return [x, y]; },
  },
  {
    name: 'M12 with the arms writing x before y',
    src: contract('Swapped', `let x = a; let y = b;
    x = x + 1n; if (e) { x = x + y; y = y * 2n; }
    x = x + 1n; if (e) { x = x + y; y = y * 2n; }`),
    ref: (a, b, e) => { let x = a, y = b; x++; if (e) { x += y; y *= 2n; } x++; if (e) { x += y; y *= 2n; } return [x, y]; },
  },
  {
    name: 'y, not x, reassigned before each if',
    src: contract('YBetween', `let x = a; let y = b;
    y = y + 1n; if (e) { y = y * 2n; x = x + y; }
    y = y + 1n; if (e) { y = y * 2n; x = x + y; }`),
    ref: (a, b, e) => { let x = a, y = b; y++; if (e) { y *= 2n; x += y; } y++; if (e) { y *= 2n; x += y; } return [x, y]; },
  },
  {
    name: 'the M12 body as two loop iterations',
    src: contract('Looped', `let x = a; let y = b;
    for (let i = 0n; i < 2n; i++) { x = x + 1n; if (e) { y = y * 2n; x = x + y; } }`),
    ref: (a, b, e) => { let x = a, y = b; for (let i = 0; i < 2; i++) { x++; if (e) { y *= 2n; x += y; } } return [x, y]; },
  },
];

/**
 * Near misses that compiled correctly before the fix and must not move.
 * `sha` pins the TS bytes each compiled to at the commit before the fix
 * (identical fold OFF and ON).
 */
const CONTROLS: (Shape & { sha: string })[] = [
  {
    name: 'a single if after one reassignment',
    src: contract('Single', `let x = a; let y = b;
    x = x + 1n; if (e) { y = y * 2n; x = x + y; }`),
    ref: (a, b, e) => { let x = a + 1n, y = b; if (e) { y *= 2n; x += y; } return [x, y]; },
    sha: 'f5841de564c8d2f9',
  },
  {
    name: 'two ifs each rebinding one local',
    src: contract('OneLocal', `let x = a; let y = b;
    x = x + 1n; if (e) { x = x + y; }
    x = x + 1n; if (e) { x = x + y; }`),
    ref: (a, b, e) => { let x = a; const y = b; x++; if (e) { x += y; } x++; if (e) { x += y; } return [x, y]; },
    sha: '19d2336598429654',
  },
  {
    name: 'M12 without the reassignment between the ifs',
    src: contract('NoMiddle', `let x = a; let y = b;
    x = x + 1n; if (e) { y = y * 2n; x = x + y; }
    if (e) { y = y * 2n; x = x + y; }`),
    ref: (a, b, e) => { let x = a + 1n, y = b; if (e) { y *= 2n; x += y; } if (e) { y *= 2n; x += y; } return [x, y]; },
    sha: '531c275fcbee8483',
  },
  {
    // The rewrite the diagnostic recommends: the value computed before each
    // conditional goes to a new local instead of back into `x`.
    name: 'M12 rewritten with a new local before each if',
    src: contract('Renamed', `let x = a; let y = b;
    let x1 = x + 1n; if (e) { y = y * 2n; x1 = x1 + y; }
    let x2 = x1 + 1n; if (e) { y = y * 2n; x2 = x2 + y; }`, 'x2'),
    ref: (a, b, e) => { let x = a, y = b; x++; if (e) { y *= 2n; x += y; } x++; if (e) { y *= 2n; x += y; } return [x, y]; },
    sha: 'dfc43aebd7c95c22',
  },
];

/**
 * `pre`: the bytes the compiler emitted for this source BEFORE the fix. Taken
 * from the Python tier with `codegen/stack.py` at the commit before the fix
 * (fold OFF and ON identical); the tiers were byte-identical on these shapes.
 */
type Pinned = Shape & { pre: string };

/**
 * Ordinary shapes from the review (6b) that miscompiled before the fix and are
 * refused now. Neither needs two sequential ifs; the nested one has no
 * reassignment before the outer conditional at all.
 */
const ORDINARY_TRIGGERS: (Pinned & { wrong: string })[] = [
  {
    name: 'one reassignment, then a single if/else rebinding x in one arm and y in the other',
    withF: true,
    src: contractF('IfElse', `let x = a; let y = b;
    x = x + y; if (e) { x = x + 1n; } else { y = y + y; }`),
    ref: (a, b, e) => { let x = a, y = b; x += y; if (e) { x++; } else { y += y; } return [x, y]; },
    pre: '53797600877c51879b6952797600877c51879b69557a557a6e93567a6351787c937653797b75677876936e7b7568537a757b757b547a9d7b9c7777',
    wrong: '(0,1)', // source computes (2,1)
  },
  {
    name: 'a nested if, with y reassigned earlier in the enclosing branch',
    withF: true,
    src: contractF('Nested', `let x = a; let y = b;
    if (e) { y = y * 2n; if (f) { x = x + y; y = y + 1n; } x = x + 1n; }`),
    ref: (a, b, e, f) => { let x = a, y = b; if (e) { y *= 2n; if (f) { x += y; y++; } x++; } return [x, y]; },
    pre: '53797600877c51879b6952797600877c51879b69557a557a557a6352787c95557a63527978935152797c936e7b757b7567527978687b75537a757b5153797c936e7b757b7567765279567a7568537a757b757b537a7b7c9d9c',
    wrong: '(3,1)', // source computes (3,3)
  },
];

/**
 * KNOWN over-refusals (review 6a). These compiled CORRECTLY before the fix
 * (their pre-fix bytes are executed below) and every tier refuses them now:
 * the lifted dead copy carries a result's name, but that name is overwritten,
 * or never read, before the stale copy could be observed. Written "refuse OR
 * execute correctly" so that a correct lowering can take them back.
 */
const OVER_REFUSALS: Pinned[] = [
  {
    name: 'XOverwritten: x is overwritten after the conditional before any read',
    withF: true,
    src: contractF('XOverwritten', `let x = a; let y = b;
    x = x + 1n; x = x + 1n; if (e) { y = y * 2n; x = x + y; } x = y + 5n;`),
    ref: (_a, b, e) => { let y = b; if (e) { y *= 2n; } return [y + 5n, y]; },
    pre: '53797600877c51879b6952797600877c51879b69557a557a5152797c9351787c93577a635253797c956e936e7b757b7567527978687b75537a757b5553797c93567a9d547a537a7c9c77777777',
  },
  {
    name: 'NestedDead: y is overwritten after the nested conditional before any read',
    withF: true,
    src: contractF('NestedDead', `let x = a; let y = b;
    if (f) { y = y + 1n; if (e) { y = y + x; x = x + 1n; } } y = x + 2n;`),
    ref: (a, _b, e, f) => { let x = a; if (f && e) { x++; } return [x, x + 2n]; },
    pre: '53797600877c51879b6952797600877c51879b69557a557a547a6351787c93557a63765379935154797c936e7b757b756776537968547a757b75537a537a7b537a7b67547a757668775252797c93547a537a7c9d7b9c77',
  },
  {
    name: 'XUnused: x is never read after the conditional',
    withF: true,
    src: contractF('XUnused', `let x = a; let y = b;
    x = x + 1n; x = x + 1n; if (e) { y = y * 2n; x = x + y; }`, 'assert(y === ey);'),
    ref: (_a, b, e) => [null, e ? b * 2n : b],
    pre: '53797600877c51879b6952797600877c51879b69557a557a5152797c9351787c93577a635253797c956e936e7b757b7567527978687b75537a757b547a537a7c9c7777777777',
  },
];

/**
 * The rewrites the diagnostic recommends for the two ordinary shapes: the
 * reassignment that precedes the conditional (for the nested shape, the one
 * earlier in the enclosing branch) goes to a new local. Both compile, and
 * every tier must emit `pre` and it must execute as the source. `pre` is the
 * Python tier's output before the fix, so these also show the rewrite was
 * never touched by the refusal. Exception: the if/else shape's bytes moved
 * later, with main's #315 (f816c56e0), which sinks its results one slot less.
 */
const REWRITES: Pinned[] = [
  {
    name: 'the if/else shape with the earlier value in a new local',
    withF: true,
    src: contractF('IfElseRewritten', `let x0 = a; let y = b;
    let x = x0 + y; if (e) { x = x + 1n; } else { y = y + y; }`),
    ref: (a, b, e) => { let x = a, y = b; x += y; if (e) { x++; } else { y += y; } return [x, y]; },
    pre: '53797600877c51879b6952797600877c51879b69557a557a7c7893557a6351787c937653797b75677876936e7b7568537a757b75537a7b7c9d7c9c77',
  },
  {
    name: 'the nested shape with the enclosing branch\'s value of y in a new local',
    withF: true,
    src: contractF('NestedRewritten', `let x = a; let y = b;
    if (e) { const y1 = y * 2n; if (f) { x = x + y1; y = y1 + 1n; } else { y = y1; } x = x + 1n; }`),
    ref: (a, b, e, f) => { let x = a, y = b; if (e) { y *= 2n; if (f) { x += y; y++; } x++; } return [x, y]; },
    pre: '53797600877c51879b6952797600877c51879b69557a557a557a6352787c95557a6352797893517b7c936e7b757b756776537978537a757b75687b757b755152797c9367547a7578687b75537a9d7c9c',
  },
];

/**
 * Formerly KNOWN-OPEN, NOT closed by F-0031 (review answer 3); closed by X-0032.
 * Same root cause, a dead slot that keeps the local's name, reached by another
 * route: the outer conditional declares only `x`, the lifted slot is `y`, so
 * the refusal above cannot see it. For (a=0, b=1, e=false, f=true) the source
 * computes (0, 4); the pre-X-0032 script accepts (0, 2), the value of the
 * FIRST assignment to y in the nested arm. X-0032 refuses it with its own
 * diagnostic (see `expectX0032Refusal`).
 */
const KNOWN_OPEN: Pinned = {
  name: 'if/else whose else arm nests an if that reassigns y twice',
  withF: true,
  src: contractF('Residual', `let x = a; let y = b;
    if (e) { x = x + 1n; } else { if (f) { y = y + y; y = y + 2n; } }`),
  ref: (a, b, e, f) => { let x = a, y = b; if (e) { x++; } else if (f) { y += y; y += 2n; } return [x, y]; },
  pre: '53797600877c51879b6952797600877c51879b69557a557a557a635152797c9376567a757767547a6376769352787c93677676687b75527977687b757c537a7b7c9d7c9c',
};

const INPUTS: [bigint, bigint][] = [[0n, 1n], [1n, 2n]];
const DIAG =
  /conditional reassigns local '[xy]' while an earlier copy of it is still on the stack|ConditionalReassignsLocalOverStaleCopy/;
/** The whole sentence every tier but Zig prints, for the local it names. */
const sentence = (v: string) =>
  `conditional reassigns local '${v}' while an earlier copy of it is still on the stack, ` +
  `and restoring the stack order after the conditional would make every later read of '${v}' ` +
  `take that stale copy. Refusing rather than emit a script that checks the wrong value: ` +
  `assign the value computed before the conditional to a new local instead of reassigning '${v}'; ` +
  `when the conditional is nested, that reassignment of '${v}' may be earlier in the enclosing branch.`;

/**
 * A refusal is the shared diagnostic and nothing else. Every tier but Zig
 * prints the identical sentence (Zig's lowerer is an error enum; the name is
 * its diagnostic), so a tier whose wording drifts, or a stale binary, fails.
 */
function expectSharedRefusal(tierId: string, diag: string): void {
  expect(diag).toMatch(DIAG);
  expect(diag).not.toMatch(/internal|depth mismatch/i);
  if (tierId === 'zig') return;
  const named = /conditional reassigns local '([xy])'/.exec(diag)![1]!;
  expect(diag.replace(/\s+/g, ' ')).toContain(sentence(named));
}

function accepts(lockingHex: string, unlockingHex: string): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false; // a thrown validation error is a failed spend
  }
}

/** Every (ex, ey) in 0..20 x 0..20 the script accepts for (a, b, e[, f]). */
function accepted(hex: string, a: bigint, b: bigint, e: boolean, f?: boolean): string[] {
  const out: string[] = [];
  const fPush = f === undefined ? '' : f ? '51' : '00';
  for (let x = 0n; x <= 20n; x++) {
    for (let y = 0n; y <= 20n; y++) {
      const unlocking = pushNum(a) + pushNum(b) + (e ? '51' : '00') + fPush + pushNum(x) + pushNum(y);
      if (accepts(hex, unlocking)) out.push(`(${x},${y})`);
    }
  }
  return out;
}

/** The script accepts exactly what the source computes, for every input. */
function expectExecutesAsSource(hex: string, s: Shape): void {
  for (const c of cases(s)) {
    expect(accepted(hex, c.a, c.b, c.e, c.f), c.label).toEqual(c.want);
  }
}

/** Every (a, b, e[, f]) tried for a shape, with the accept set the source implies. */
function cases(s: Shape): { a: bigint; b: bigint; e: boolean; f?: boolean; label: string; want: string[] }[] {
  const out: ReturnType<typeof cases> = [];
  for (const [a, b] of INPUTS) {
    for (const e of [true, false]) {
      for (const f of s.withF ? [true, false] : [undefined]) {
        const [x, y] = s.ref(a, b, e, f);
        const xs = x === null ? Array.from({ length: 21 }, (_, i) => BigInt(i)) : [x];
        out.push({
          a, b, e, f,
          label: `a=${a} b=${b} e=${e}` + (f === undefined ? '' : ` f=${f}`),
          want: xs.map((v) => `(${v},${y})`),
        });
      }
    }
  }
  return out;
}

/** True when the script accepts exactly what the source computes, everywhere tried. */
function executesAsSource(hex: string, s: Shape): boolean {
  return cases(s).every((c) => JSON.stringify(accepted(hex, c.a, c.b, c.e, c.f)) === JSON.stringify(c.want));
}

const sha16 = (hex: string) => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex').slice(0, 16);
const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');
const MODES: { label: string; tier: (t: Tier) => Tier }[] = [
  { label: 'fold OFF', tier: foldOff },
  { label: 'fold ON', tier: (t) => t },
];

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'n512-if-sink-'));
});
function write(name: string, src: string): string {
  const p = join(dir, name);
  writeFileSync(p, src);
  return p;
}

describe('N-512 the post-ENDIF sink never lifts a dead copy above its result — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  it('the reference model gives the values the finding quotes for M12', () => {
    expect(TRIGGERS[0]!.ref(0n, 1n, true)).toEqual([8n, 4n]);
    expect(TRIGGERS[0]!.ref(0n, 1n, false)).toEqual([2n, 1n]);
  });

  for (const [i, s] of TRIGGERS.entries()) {
    for (const mode of MODES) {
      describe(`trigger: ${s.name} (${mode.label})`, () => {
        for (const tier of TIERS) {
          it(`${tier.id} refuses with the shared diagnostic, or emits bytes that execute as the source`, () => {
            const file = write(`T${i}.runar.ts`, s.src);
            const { verdict, diag } = judge(mode.tier(tier), file);
            if (verdict === 'accepted') {
              expectExecutesAsSource(compileHex(mode.tier(tier), file), s);
              return;
            }
            expectSharedRefusal(tier.id, diag);
          }, 240_000);
        }
      });
    }
  }

  for (const [i, s] of CONTROLS.entries()) {
    for (const mode of MODES) {
      describe(`control: ${s.name} (${mode.label})`, () => {
        let tsHex = '';
        beforeAll(() => {
          tsHex = compileHex(mode.tier(TS_TIER!), write(`C${i}.runar.ts`, s.src));
        }, 240_000);

        it('the TS reference still emits its pre-fix bytes, which execute as the source', () => {
          expect(sha16(tsHex)).toBe(s.sha);
          expectExecutesAsSource(tsHex, s);
        });

        for (const tier of TIERS.filter((t) => t.id !== 'ts')) {
          it(`${tier.id} emits the TS reference bytes`, () => {
            expect(compileHex(mode.tier(tier), write(`C${i}.runar.ts`, s.src))).toBe(tsHex);
          }, 240_000);
        }
      });
    }
  }
});

/** Refuse with the shared diagnostic, or emit bytes that execute as the source. */
function refuseOrExecute(
  group: string,
  shapes: Pinned[],
  expectRefusal: (tierId: string, diag: string) => void = expectSharedRefusal,
): void {
  for (const [i, s] of shapes.entries()) {
    for (const mode of MODES) {
      describe(`${group}: ${s.name} (${mode.label})`, () => {
        for (const tier of TIERS) {
          it(`${tier.id} refuses with the shared diagnostic, or emits bytes that execute as the source`, () => {
            const file = write(`${group.replace(/\W+/g, '')}${i}.runar.ts`, s.src);
            const { verdict, diag } = judge(mode.tier(tier), file);
            if (verdict === 'accepted') {
              expectExecutesAsSource(compileHex(mode.tier(tier), file), s);
              return;
            }
            expectRefusal(tier.id, diag);
          }, 240_000);
        }
      });
    }
  }
}

describe('N-512 ordinary shapes the same lift miscompiled (review 6b) — refused, seven tiers', () => {
  for (const s of ORDINARY_TRIGGERS) {
    it(`${s.name}: the bytes emitted before the fix do NOT execute as the source`, () => {
      expect(executesAsSource(s.pre, s)).toBe(false);
      // Fail-open, not merely unspendable: for a=0 b=1 e=true f=true the old
      // bytes accept a pair the source rejects.
      expect(accepted(s.pre, 0n, 1n, true, true)).toEqual([s.wrong]);
      expect(s.ref(0n, 1n, true, true).join(',')).not.toBe(s.wrong.slice(1, -1));
    });
  }
  refuseOrExecute('ordinary trigger', ORDINARY_TRIGGERS);
});

describe('N-512 KNOWN over-refusals: correct before the fix, refused now (review 6a)', () => {
  for (const s of OVER_REFUSALS) {
    it(`${s.name}: the bytes emitted before the fix execute as the source`, () => {
      expectExecutesAsSource(s.pre, s);
    });
  }
  refuseOrExecute('known over-refusal', OVER_REFUSALS);
});

describe('N-512 the rewrite the diagnostic recommends compiles and executes as the source', () => {
  for (const [i, s] of REWRITES.entries()) {
    it(`${s.name}: the pinned bytes execute as the source`, () => {
      expectExecutesAsSource(s.pre, s);
    });
    for (const mode of MODES) {
      for (const tier of TIERS) {
        it(`${s.name}: ${tier.id} emits the pinned bytes (${mode.label})`, () => {
          expect(compileHex(mode.tier(tier), write(`R${i}.runar.ts`, s.src))).toBe(s.pre);
        }, 240_000);
      }
    }
  }
});

/**
 * X-0032 refusal, and nothing else. This shape is refused by X-0032's check
 * (a local reassigned only in a nested conditional), not by F-0031's, so it is
 * matched against X-0032's own sentence here. The file-level `DIAG` /
 * `expectSharedRefusal` stay F-0031-only, so no F-0031 trigger or known
 * over-refusal above can pass on an X-0032 refusal. Zig's lowerer is an error
 * enum; its name is the diagnostic.
 */
const X0032_DIAG =
  /conditional reassigns local '[xy]' only inside a nested conditional|ConditionalReassignsLocalOnlyInNestedConditional/;
const x0032Sentence = (v: string) =>
  `conditional reassigns local '${v}' only inside a nested conditional of one arm, so '${v}' ` +
  `is not among the values the conditional merges and its new value would be discarded in ` +
  `favour of an earlier copy. Refusing rather than emit a script that checks the wrong value: ` +
  `also assign '${v}' directly in that arm, after the nested conditional.`;
function expectX0032Refusal(tierId: string, diag: string): void {
  expect(diag).toMatch(X0032_DIAG);
  expect(diag).not.toMatch(/internal|depth mismatch/i);
  if (tierId === 'zig') return;
  const named = /conditional reassigns local '([xy])'/.exec(diag)![1]!;
  expect(diag.replace(/\s+/g, ' ')).toContain(x0032Sentence(named));
}

/**
 * Formerly KNOWN-OPEN; closed by X-0032. The two rows that compile nothing are
 * the proof that the refusal is a repair and not an over-refusal: the
 * reference model, and the pre-X-0032 bytes (identical in every tier) that
 * accept (0, 2) and reject the (0, 4) the source computes. Every tier must now
 * refuse with X-0032's sentence, or emit bytes that execute as the source.
 */
describe('N-512 former residual (closed by X-0032): a dead slot named y shadowed the live y by another route', () => {
  it('the reference model gives (0, 4) for a=0 b=1 e=false f=true', () => {
    expect(KNOWN_OPEN.ref(0n, 1n, false, true)).toEqual([0n, 4n]);
  });

  it('the pre-X-0032 bytes accept (0, 2) and reject the (0, 4) the source computes', () => {
    expect(accepted(KNOWN_OPEN.pre, 0n, 1n, false, true)).toEqual(['(0,2)']);
    expect(executesAsSource(KNOWN_OPEN.pre, KNOWN_OPEN)).toBe(false);
  });

  refuseOrExecute('former residual', [KNOWN_OPEN], expectX0032Refusal);
});
