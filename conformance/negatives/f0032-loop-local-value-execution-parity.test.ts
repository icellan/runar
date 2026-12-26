import { describe, it, expect, beforeAll } from 'vitest';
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
 * F-0032 (CL-BUG-077) — a local assigned in a loop body keeps the value it was
 * assigned, for the next lap and for the code after the loop.
 *
 * The defect: the last-use map of a loop body ends with the body, so the last
 * read of a local in a lap CONSUMED the slot holding its live value. The next
 * read, one lap later or after the loop, found an older slot of the same name:
 * `for (...) { acc = step + i; w = w + acc; } assert(acc === ex)` compared `ex`
 * with the value `acc` had before the loop. All seven tiers emitted the same
 * bytes, so byte parity could not see it.
 *
 * Oracle: `@bsv/sdk` Spend under consensus rules, against the same loop body
 * evaluated as JavaScript.
 *
 * What this proves, per available tier CLI, fold OFF and ON:
 *  - WRONG_BEFORE and REFUSED_BEFORE shapes compile, to the bytes the TS
 *    reference emits, and those bytes accept exactly the (ex, ew) the source
 *    computes and nothing else in 0..20 x 0..20;
 *  - SAME_BYTES shapes, correct before the fix, still compile to the bytes
 *    pinned from the compiler before it, and those execute as the source;
 *  - REFUSED shapes, whose merge cannot carry the new value, are refused with
 *    the X-0032 diagnostic instead of compiled wrong.
 * It also shows that the old bytes of two shapes were wrong as reported.
 *
 * What it does NOT prove: anything about shapes not listed. The differential
 * fuzz in packages/runar-testing/src/__tests__/f0032-loop-differential-fuzz.test.ts
 * covers generated loop programs, for the TS tier only. Stateful contracts are
 * executed in f0032-loop-local-value-stateful-vm.test.ts next to it.
 */

interface Shape {
  body: string;
  /** Compare `acc` with `ex`. Without it every `ex` is accepted. */
  acc: boolean;
  steps?: bigint[];
}

const s = (body: string, o: { acc?: boolean; steps?: bigint[] } = {}): Shape =>
  ({ body, acc: o.acc ?? true, steps: o.steps });

/** Assigns `acc` in a loop and never reads it there. */
const AL = 'for (let j = 0n; j < 2n; j++) { acc = step + j; }';
const lap = (body: string, n = 2, v = 'i') => `for (let ${v} = 0n; ${v} < ${n}n; ${v}++) { ${body} }`;

/** Shapes every tier compiled to a script that checks a stale value. */
const WRONG_BEFORE: Record<string, Shape> = {
  // Read after the loop.
  LcA: s(lap('acc = step + i; w = w + acc;')),
  LcA3: s(lap('acc = step + i; w = w + acc;', 3)),
  Count1: s(lap('acc = step + i; w = w + acc;', 1)),
  AssertOnly: s(lap('acc = step + i; assert(acc >= 0n);', 1)),
  ConstAssign: s(lap('acc = 7n; w = w + acc;')),
  AliasCopy: s(lap('acc = step; w = w + acc;')),
  ReadTwice: s(lap('acc = step + i; w = w + acc; w = w + acc;')),
  TwoRebindsRead: s(lap('acc = step + i; acc = acc + 1n; w = w + acc;')),
  SwapLike: s(lap('acc = w + step; w = acc + i;')),
  ReadInIf: s(lap('acc = step + i; if (step > 0n) { w = w + acc; }')),
  TwoLoops: s(`${lap('acc = step + i; w = w + acc;')} ${lap('acc = step + i + 1n; w = w + acc;')}`),
  TernaryAssign: s(lap('acc = step > 0n ? step + i : 7n; w = w + acc;')),
  IfAssignThenRebind: s(lap('if (step > 0n) { acc = step + i; } acc = acc + 1n; w = w + acc;')),
  IfAfterBind: s(lap('acc = step + i; if (step > 1n) { acc = acc + 1n; } w = w + acc;')),
  // Nested loops.
  NestedLoop: s(lap(lap('acc = step + j; w = w + acc;', 2, 'j'))),
  NestedOuterBind: s(lap(`acc = step + i; ${lap('w = w + acc;', 2, 'j')}`)),
  OuterCarries: s(lap(`w = w + acc; ${lap('acc = step + j; w = w + acc;', 2, 'j')}`)),
  OuterCarriesUnread: s(lap(`w = w + acc; ${lap('acc = step + j; w = w + acc;', 2, 'j')}`), { acc: false }),
  // The inner loop's last read is not the lap's last: the assignment after it
  // only covers the last lap.
  RebindAfterNestedLoop: s(`${lap(lap('w = step; w = acc; assert(w >= 0n);', 2, 'j'))} acc = w;`),
  // Loops in and around conditionals.
  LoopInIf: s(`if (step > 0n) { ${lap('acc = step + i; w = w + acc;')} }`),
  LoopInIfInLoop: s(lap(`if (step > 0n) { ${lap('acc = step + j; w = w + acc;', 2, 'j')} }`)),
  IfLoopThenRead: s(lap(`if (step > 0n) { ${AL} } w = w + acc;`)),
  IfLoopThenRead3: s(lap(`if (step > 0n) { ${AL} } w = w + acc;`, 3)),
  BothArmsLoopThenRead: s(lap(`if (step > 1n) { ${AL} } else { ${lap('acc = step + j + 1n;', 2, 'j')} } w = w + acc;`)),
  IfLoopThenReadInLoop: s(lap(`if (step > 0n) { ${AL} } ${lap('w = w + acc;', 2, 'k')}`)),
  IfLoopThenRebind: s(lap(`if (step > 0n) { ${AL} } acc = acc + 1n; w = w + acc;`)),
  ArmLoopThenRead: s(lap(`if (step > 0n) { ${AL} w = w + acc; }`)),
  ArmIfLoopThenRead: s(lap(`if (step > 0n) { if (step > 1n) { ${AL} } w = w + acc; }`)),
  // Lost between laps, whether or not anything reads `acc` after the loop.
  LostBetweenLaps: s(lap('if (step > 0n) { acc = step + i; } acc = acc + 1n; w = w + acc;'), { acc: false }),
  FirstLapLoopThenRead: s(lap(`if (i < 1n) { ${AL} } w = w + acc;`), { acc: false }),
  FirstLapLoopThenRebind: s(lap(`if (i < 1n) { ${AL} } acc = acc + 1n; w = w + acc;`), { acc: false }),
  ArmFirstLapLoopThenRead: s(lap(`if (step >= 0n) { if (i < 1n) { ${AL} } w = w + acc; }`), { acc: false }),
  ReadFirstThenIf: s(lap('acc += 1n; w += acc; if (i > 0n) { acc = step + i; }')),
  ReadFirstThenIfUnread: s(lap('acc += 1n; w += acc; if (i > 0n) { acc = step + i; }'), { acc: false }),
};

/** Shapes refused before the fix with an internal "not found on stack" error. */
const REFUSED_BEFORE: Record<string, Shape> = {
  ElseLoopThenRead: s(lap(`if (step > 5n) { w = w + 1n; } else { ${AL} } w = w + acc;`)),
  IfIfLoopThenRead: s(lap(`if (step > 0n) { if (step > 1n) { ${AL} } } w = w + acc;`)),
  ElseArmIfLoopThenRead: s(lap(`if (step > 5n) { w = w + 1n; } else { if (step > 1n) { ${AL} } w = w + acc; }`)),
};

/**
 * Shapes whose bytes must not move: correct before the fix, except the last
 * nine, which F-0130 repaired on its own (the r2 review of F-0032 found them).
 */
const SAME_BYTES: Record<string, Shape> = {
  NoReadInBody: s(lap('acc = step + i; w = w + step;')),
  NotReadAfter: s(lap('acc = step + i; w = w + acc;'), { acc: false }),
  Carried: s(lap('acc = acc + step; w = w + acc;')),
  Accum: s(lap('acc = acc + i; w = w + step;')),
  TwoRebinds: s(lap('acc = step + i; w = w + acc; acc = acc + 1n;')),
  WReadAfterAssign: s(lap('w = w + step; acc = w + i;')),
  BindAndReadInIf: s(lap('if (step > 0n) { acc = step + i; w = w + acc; }')),
  ReadBeforeInIf: s(lap('if (step > 0n) { w = w + acc; } acc = step + i; w = w + acc;')),
  BodyLocalIf: s(
    `${lap('let t = step + i; if (step > 1n) { t = t + 1n; } w = w + t;')} `
    + lap('let t = step + i; if (step > 1n) { t = t + 1n; } acc = acc + t;')),
  LoopInIfUnread: s(`if (step > 0n) { ${lap('acc = step + i; w = w + acc;')} }`, { acc: false }),
  IfLoopNoBodyRead: s(lap(`if (step > 0n) { ${AL} } w = w + 1n;`)),
  IfLoopNoOuterLoop: s(`if (step > 0n) { ${AL} } w = w + acc; w = w + acc;`),
  ReadIfLoopThenRead: s(lap(`w = w + acc; if (step > 0n) { ${AL} } w = w + acc;`)),
  ArmLoopReadNoOuterLoop: s(`if (step > 0n) { ${AL} w = w + acc; }`),
  ArmAssignIfRead: s(lap('if (step >= 0n) { acc = step + i; if (step > 1n) { acc = acc + 1n; } w = w + acc; }')),
  RebindAfterLoop: s(`${lap('acc = step + i; w = w + acc;')} acc = w + 1n;`),
  // `acc` is copied for both operands, so its slot survived by itself.
  SelfMul: s(lap('acc = step + i; w = w + acc * acc;'), { steps: [0n, 1n, 2n] }),
  SelfAdd: s(lap('acc = step + i; w = w + (acc + acc);')),
  C5d: s(`if (step > 0n) { ${AL} } else { w = w + 1n; }`),
  C5c: s(`if (step > 0n) { ${AL} } else { w = w + acc; }`),
  C4b: s(`if (step > 5n) { } else { ${AL} w += acc; }`),
  Z4n: s(`if (acc > 0n) { } else { ${AL} w += acc; }`),
  Z5n: s(`if (step > 0n) { w += acc; ${AL} } else { w = w + acc; }`),
  Z6n: s(`if (step < 1n) { } else { w = w + acc; ${AL} } w = w + acc;`),
  Z7n: s(`if (step > 0n) { ${lap('acc = acc + 1n; acc += 1n;', 2, 'j')} } else { w += acc; }`),
  C5dL: s(lap(`if (step > 0n) { ${AL} } else { w = w + 1n; }`)),
  Z2: s(lap(`if (i < 1n) { } else { w += acc; ${lap('acc += 1n; w = w + acc;', 2, 'j')} }`)),
};

/**
 * Bytes of the SAME_BYTES shapes and of two WRONG_BEFORE shapes, from the
 * compiler before the fix, fold OFF. PRE_FOLDED holds the ones fold ON changes.
 */
const PRE: Record<string, string> = {
  LcA:
    '00000055797c939351557a7c9393537a7b7c9d7c9c',
  IfLoopThenRead:
    '000000557900a0630056797c935157797c936752797668547a75537a7c937b7551557900a0630056797c9351577a7c9367557a7552797668547a75537a7c937b75537a7b7c9d7c9c',
  NoReadInBody:
    '00000055797c9355797b7c935156797c93567a7b7c93557a7b7c9d537a9c7777',
  NotReadAfter:
    '00000055797c939351557a7c93937b9c7777',
  Carried:
    '000000557953797c937b78937b7551567a53797c937b78937b75557a7b7c9d537a9c7777',
  Accum:
    '0000007b7c9354797b7c93517b7c93547a7b7c93537a7b7c9d7c9c',
  TwoRebinds:
    '00000055797c937c7893517b7c9351567a7c937b7893517b7c93557a9d537a9c7777',
  WReadAfterAssign:
    '000000557952797c937c787c9351577a53797c937c787c93577a9d557a9c77777777',
  BindAndReadInIf:
    '000000557900a06355797c936e936e7b757b7567527952797b75687b757b7551557900a063557a7c936e936e7b757b756752795279577a757b75687b757b75537a7b7c9d7c9c',
  ReadBeforeInIf:
    '000000557900a063785379936778687b7555797b937c789351567900a063785379936778687b75567a7b937c7893557a7b7c9d537a9c7777',
  BodyLocalIf:
    '00000055797c93557951a06351787c9367766877935155797c93557951a06351787c9367766877930055797c93557951a06351787c93677668777b7c935155797c93557a51a06351787c936776687793537a9d7c9c',
  LoopInIfUnread:
    '0000547900a0630055797c939351557a7c939367547a75687b9c7777',
  IfLoopNoBodyRead:
    '000000557900a0630056797c935157797c936752797668547a7551547a7c93537a7551567900a0630057797c9351587a7c9367567a7552797668547a75547a7551547a7c93537a75547a7b7c9d7b9c77',
  IfLoopNoOuterLoop:
    '0000547900a0630055797c9351567a7c9367547a75787668537a755279789376527993567a537a7c9d547a9c777777',
  ReadIfLoopThenRead:
    '00000078537993567900a0630057797c935158797c936753797668557a757b7893537a755178537993587900a0630059797c93515a7a7c9367587a7553797668557a75557a757b7893537a75567a7b7c9d547a9c777777',
  ArmLoopReadNoOuterLoop:
    '0000547900a0630055797c9351567a7c935279789367547a757876527968537a75537a75547a7b7c9d7b9c77',
  ArmAssignIfRead:
    '000000557900a26355797c93557951a06351787c93677668776e936e7b757b7567527952797b75687b757b7551557900a26355797c93557a51a06351787c93677668776e936e7b757b756752795279577a757b75687b757b75537a7b7c9d7c9c',
  RebindAfterLoop:
    '00000055797c939351557a7c939351787c93547a9d7b9c77',
  SelfMul:
    '00000055797c937676957b7c9351567a7c937676957b7c93557a7b7c9d537a9c7777',
  SelfAdd:
    '00000055797c937676937b7c9351567a7c937676937b7c93557a7b7c9d537a9c7777',
  C5d:
    '0000547900a0630055797c937b7551557a7c9377787b7c6751787c9376567a7577687c75537a7b7c9d7c9c',
  C5c:
    '0000547900a0630055797c937b7551557a7c9377787b7c677652799376567a7577687c75537a7b7c9d7c9c',
  C4b:
    '0000547955a06376557a75670055797c937b7551557a7c93776e9376537a7b7b77687c75537a7b7c9d7c9c',
  Z4n:
    '00000052797ca06376557a75670055797c937b7551557a7c93776e9376537a7b7b77687c75537a7b7c9d7c9c',
  Z5n:
    '0000547900a063765279930056797c93537a7551567a7c937778537a537a7b77677652799376567a7577687c75537a7b7c9d7c9c',
  Z6n:
    '00005479519f6376557a7567765279930056797c93537a7551567a7c937778537a537a7b77687c7576527993547a537a7c9d7b9c77',
  Z7n:
    '0000547a00a063005153797c93537a758b77515152797c937b758b77787b7c67765279937677687c75537a7b7c9d7c9c',
  C5dL:
    '000000557900a0630056797c93537a755156797c93775279537a537a7b675152797c937677687b757c7551557900a0630056797c93537a7551567a7c93775279537a537a7b675152797c9376577a7577687b757c75537a7b7c9d7c9c',
  Z2:
    '000000519f63766776527993005154797c93547a757b78937b75515153797c93537a757b78937b7576537a7b7b77687c7551519f63766776527993005154797c93547a757b78937b75515153797c93537a757b78937b7576537a7b7b77687c75537a7b7c9d7c9c77',
};
const PRE_FOLDED: Record<string, string> = {
  C5d:
    '0000547900a0630055797c937b7551557a7c9377787b7c675176567a7577687c75537a7b7c9d7c9c',
  C5c:
    '0000547900a0630055797c937b7551557a7c9377787b7c670076567a7577687c75537a7b7c9d7c9c',
  Z4n:
    '0000006376557a75670055797c937b7551557a7c93776e9376537a7b7b77687c75537a7b7c9d7c9c',
  Z5n:
    '0000547900a063000056797c93537a7551567a7c937778537a537a7b77670076567a7577687c75537a7b7c9d7c9c',
  Z6n:
    '00005479519f6376557a7567000056797c93537a7551567a7c937778537a537a7b77687c7576527993547a537a7c9d7b9c77',
  Z7n:
    '0000547a00a063005153797c93537a758b77515152797c937b758b77787b7c67007677687c75537a7b7c9d7c9c',
};

/**
 * A conditional that assigns the local twice inside a nested conditional, in a
 * loop whose next lap reads the local. The merge cannot carry the new value
 * (X-0032), which the check only knew when the read came after the `if`.
 */
const REFUSED: Record<string, string> = {
  NestedDoubleAssign: lap('if (i < 1n) { if (step >= 0n) { acc = step + 1n; acc = step; } } else { w = acc; }'),
};
const REFUSAL = /conditional reassigns local 'acc' only inside a nested conditional|ConditionalReassignsLocalOnlyInNestedConditional/;

const contract = (id: string, body: string, acc: boolean) =>
  `import { SmartContract, assert } from 'runar-lang';
class ${id} extends SmartContract {
  constructor() { super(); }
  public unlock(step: bigint, ex: bigint, ew: bigint) {
    let acc = 0n; let w = 0n;
    ${body}
    ${acc ? 'assert(acc === ex);' : ''}
    assert(w === ew);
  }
}
`;

/** The (acc, w) the source computes: the body is also valid JavaScript. */
function evaluate(body: string, step: bigint): [bigint, bigint] {
  return new Function(
    'step', 'assert', `let acc = 0n; let w = 0n; ${body} return [acc, w];`,
  )(step, (ok: boolean) => { if (!ok) throw new Error('assert failed'); });
}

/** Minimal push of a script number in 0..16 or 17..127. */
function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n <= 16n) return (0x50 + Number(n)).toString(16);
  if (n < 0x80n) return '01' + n.toString(16).padStart(2, '0');
  throw new Error('pushNum only handles 0..127');
}

function accepts(hex: string, step: bigint, ex: bigint, ew: bigint): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(hex),
      unlockingScript: UnlockingScript.fromHex([step, ex, ew].map(pushNum).join('')),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false; // a thrown validation error is a failed spend
  }
}

const GRID = Array.from({ length: 21 }, (_, n) => BigInt(n));
function accepted(hex: string, step: bigint): string[] {
  return GRID.flatMap((x) => GRID.filter((y) => accepts(hex, step, x, y)).map((y) => `(${x},${y})`));
}

/** Bytes already shown to accept exactly what the source computes. */
const executed = new Set<string>();
function expectExecutesAsSource(hex: string, sh: Shape): void {
  const key = `${sh.body}|${sh.acc}|${hex}`;
  if (executed.has(key)) return;
  for (const step of sh.steps ?? [0n, 1n, 3n]) {
    const [x, w] = evaluate(sh.body, step);
    expect(x <= 20n && w <= 20n, 'the expected values lie in the probed grid').toBe(true);
    expect(accepted(hex, step), `step=${step}`).toEqual((sh.acc ? [x] : GRID).map((v) => `(${v},${w})`));
  }
  executed.add(key);
}

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS = TIERS.find((t) => t.id === 'ts');
const MODES: { label: string; of: (t: Tier) => Tier }[] = [
  { label: 'fold OFF', of: (t) => ({ ...t, argsFor: (f) => [...t.argsFor(f), '--disable-constant-folding'] }) },
  { label: 'fold ON', of: (t) => t },
];

let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0032-')); });
function write(id: string, src: string, ext = 'ts'): string {
  const p = join(dir, `${id}.runar.${ext}`);
  writeFileSync(p, src);
  return p;
}

const reference = new Map<string, string>();
/** The TS reference's bytes for `file` in `mode`. */
function tsHex(file: string, mode: (typeof MODES)[number]): string {
  const key = `${file}|${mode.label}`;
  if (!reference.has(key)) reference.set(key, compileHex(mode.of(TS!), file));
  return reference.get(key)!;
}

function compilesAsSource(group: string, shapes: Record<string, Shape>): void {
  for (const [id, sh] of Object.entries(shapes)) {
    for (const mode of MODES) {
      describe(`${group}: ${id} (${mode.label})`, () => {
        for (const tier of TIERS) {
          it(`${tier.id} emits the reference bytes, which execute as the source`, () => {
            const file = write(id, contract(id, sh.body, sh.acc));
            const hex = compileHex(mode.of(tier), file);
            expectExecutesAsSource(hex, sh);
            expect(hex).toBe(tsHex(file, mode));
          }, 240_000);
        }
      });
    }
  }
}

describe('F-0032 a local assigned in a loop keeps its value — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  it('the bytes emitted before the fix accepted the stale value and rejected the right one', () => {
    expect(evaluate(WRONG_BEFORE.LcA!.body, 1n)).toEqual([2n, 3n]);
    expect(accepted(PRE.LcA!, 1n)).toEqual(['(0,3)']);
    expect(evaluate(WRONG_BEFORE.IfLoopThenRead!.body, 1n)).toEqual([2n, 4n]);
    expect(accepted(PRE.IfLoopThenRead!, 1n)).toEqual(['(1,4)']);
  });

  compilesAsSource('was wrong', WRONG_BEFORE);
  compilesAsSource('was refused', REFUSED_BEFORE);

  // The F-0887 spelling: the loop variable's scope, `.runar.py`.
  for (const mode of MODES) {
    for (const tier of TIERS) {
      it(`${tier.id} (${mode.label}): .runar.py, assigned and asserted in a one-lap loop, read after it`, () => {
        const file = write('PyLoop', `from runar import SmartContract, Bigint, public, assert_

class PyLoop(SmartContract):
    def __init__(self):
        super().__init__()

    @public
    def unlock(self, step: Bigint, e: Bigint):
        b: Bigint = 0
        for i in range(1):
            b = step + i
            assert_(b > 0)
        assert_(b == e)
`, 'py');
        const hex = compileHex(mode.of(tier), file);
        const spends = (step: bigint, e: bigint) => {
          try {
            return newConsensusSpend({
              ...CONSENSUS_SPEND_CONTEXT,
              lockingScript: LockingScript.fromHex(hex),
              unlockingScript: UnlockingScript.fromHex(pushNum(step) + pushNum(e)),
              otherInputs: [],
              outputs: [],
            }).validate();
          } catch {
            return false;
          }
        };
        expect(GRID.filter((e) => spends(5n, e))).toEqual([5n]);
        expect(GRID.filter((e) => spends(0n, e))).toEqual([]);
      }, 240_000);
    }
  }
});

describe('F-0032 shapes that were correct keep their bytes — seven tiers', () => {
  for (const [id, sh] of Object.entries(SAME_BYTES)) {
    it(`${id}: the pinned bytes execute as the source`, () => {
      expect(PRE[id], `pinned bytes for ${id}`).toBeDefined();
      expectExecutesAsSource(PRE[id]!, sh);
      expectExecutesAsSource(PRE_FOLDED[id] ?? PRE[id]!, sh);
    });
    for (const mode of MODES) {
      for (const tier of TIERS) {
        it(`${tier.id} emits the pinned bytes for ${id} (${mode.label})`, () => {
          expect(compileHex(mode.of(tier), write(id, contract(id, sh.body, sh.acc)))).toBe(
            mode.label === 'fold ON' ? PRE_FOLDED[id] ?? PRE[id] : PRE[id],
          );
        }, 240_000);
      }
    }
  }
});

describe('F-0032 a merge that would lose the value for the next lap is refused — seven tiers', () => {
  for (const [id, body] of Object.entries(REFUSED)) {
    for (const mode of MODES) {
      for (const tier of TIERS) {
        it(`${tier.id} refuses ${id} (${mode.label})`, () => {
          const { verdict, diag } = judge(mode.of(tier), write(id, contract(id, body, false)));
          expect(verdict).toBe('rejected');
          expect(diag).toMatch(REFUSAL);
        }, 240_000);
      }
    }
  }
});
