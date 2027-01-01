import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';
import { ScriptVM } from 'runar-testing';

import { buildSourceTiers, compileHex, type Tier } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0130 (AG-BUG-037, item 2): a local rebound in a `for` body inside an `if`
// arm keeps its new value after the `if`
// ---------------------------------------------------------------------------
//
// The reviewer's shape, `if (c) { for (..) { acc += 1n; } }`, was already
// correct in every tier. The real defect needed three things together:
//
//   - the `if` DECLARES results (its else arm has code and something merges,
//     or two locals merge), so stack lowering trims each arm down to exactly
//     the declared slots;
//   - an arm rebinds an enclosing local or parameter ONLY inside a `for` body,
//     so it is not one of those results;
//   - that rebinding does not consume the old slot: the loop reads the local
//     back afterwards (`acc += 1n; b = acc;`), which makes it loop-carried and
//     the old slot is COPIED, or it is a plain assignment (`x = i;`) that
//     never reads the old slot. The arm then holds the name twice, the live
//     value on top of the stale one.
//
// The trim then kept the stale slot and dropped the live one. All seven tiers
// emitted the same bytes, and the script accepted the pre-`if` value:
//
//     let acc = 0n; let b = 0n;
//     if (c) { for (let i = 0n; i < 1n; i++) { acc += 1n; b = acc; } }
//     else { b = 4n; }
//     acc = acc * 10n + b; assert(acc === e);     // c = true: source says 11
//
// accepted e = 1 and rejected e = 11. A loop body in the arm of an `if` that
// declares results now drops the slot a rebinding supersedes, right at the
// rebinding (`dropRebindPredecessors` in 05-stack-lower.ts and its six ports).
// It is done there, not at the end of the arm, because an inlined private
// helper can leave a slot named like a caller's local in the arm, and that
// leftover is not a rebinding: the HelperLeftover shapes below check it. An `if`
// inside an inlined helper is left exactly as it was, because the helper's
// bindings share the caller's `t<n>` names: the HelperOwnIf shapes pin that.
//
// The same loop under an `if` WITHOUT results, nested in the arm of an `if`
// with results, was wrong in the same way and the first version of this fix
// missed it: the inner arm's leftovers flow into the enclosing arm's trim.
// The inner `if`'s arms now carry the rule too (NESTED_* tables). A one-lap
// loop hides it, because the first lap's value is also the last, so every
// NESTED shape runs two or three laps.
//
// What this proves: every available tier's real `source -> hex` CLI compiles
// each FIXED and NESTED_FIXED shape to a script that, run on ScriptVM (@bsv/sdk `Spend`),
// accepts the value the source computes and rejects that value plus one, on
// both paths; that the tiers agree byte for byte on every shape; that the
// already-correct shapes keep the exact bytes the pre-fix compiler emitted,
// except the three in NOW_HEX (stateless ones are executed too, stateful ones are compile-only); that the
// correct shapes whose bytes the fix does move still execute correctly; and
// that an `if` with an else arm and no declared results, which every tier
// refused until issue #280 was fixed, now compiles correctly (NO_RESULTS).
//
// What it does NOT prove: anything with constant folding disabled (the CLIs'
// default folding is on; the fold-off run was done by hand, see the F-0130
// report); the eight non-TS source formats (the change is in stack lowering,
// after every parser); stateful execution (a TS-only spend of the stateful
// variant is in packages/runar-testing/src/__tests__/
// f0130-loop-rebind-in-declared-if-vm.test.ts). It does not fix the
// neighbouring defects it pins or leaves alone: a private helper's
// parameter or local named like a caller's local can still shadow it; and the
// defect itself is NOT fixed when the `if` sits inside a private helper.

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0130-loop-rebind-'));
const SPAWN_TIMEOUT = 240_000;

type Case = [c: boolean, expected: bigint];
interface Shape { body: string; cases: Case[] }

/** `acc` and `b` are rebound in the loop, and `acc` is read back after its rebind. */
const RB = (n: number, inc = 1): string =>
  `for (let i = 0n; i < ${n}n; i++) { acc += ${inc}n; b = acc; }`;
/** `acc` is rebound in the loop and never read back in it. */
const L3 = `for (let i = 0n; i < 3n; i++) { acc += 1n; }`;

/**
 * Private helpers. `h`, `g` and `s` have a parameter or local named `x`, like a
 * caller's local. `f` has a declared-results `if` of its own with a loop in
 * one arm; its bindings are numbered from `t0` again, like the caller's.
 */
const HELPERS = `
  private h(x: bigint): bigint { return x + x; }
  private g(v: bigint): bigint { const x = v * 2n; return x + 1n; }
  private s(v: bigint): bigint { let x = 0n; for (let j = 0n; j < 2n; j++) { x = x + v; } return x; }
  private f(c: boolean): bigint {
    let a = 0n;
    let b = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { a = a + i * 2n + 1n; } } else { b = 4n; }
    return a * 10n + b;
  }`;

function stateless(name: string, body: string): string {
  return `import { SmartContract, assert } from 'runar-lang';

class ${name} extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(c: boolean, e: bigint${/\bp\b/.test(body) ? ', p: bigint' : ''}) {
    let acc = 0n;
${body}
    assert(acc === e);
  }${/\bthis\.[hgsf]\(/.test(body) ? HELPERS : ''}
}
`;
}

function stateful(name: string, body: string): string {
  return `import { StatefulSmartContract, assert } from 'runar-lang';

class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public step(c: boolean, e: bigint) {
    let acc = 0n;
${body}
  }
}
`;
}

/**
 * The defect. Each `if` declares results (an else arm with code, or two merged
 * locals), and one arm rebinds an enclosing local or parameter ONLY inside a
 * `for` body, without consuming its old slot. Every one accepted a stale value
 * before the fix.
 */
const FIXED: Record<string, Shape> = {
  ReadBackOneIteration: {
    body: `    let b = 0n;
    if (c) { ${RB(1)} } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 11n], [false, 4n]],
  },
  ReadBackThreeIterations: {
    body: `    let b = 0n;
    if (c) { ${RB(3)} } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 33n], [false, 4n]],
  },
  ReadBackByAssert: {
    body: `    let b = 0n;
    if (c) { for (let i = 0n; i < 3n; i++) { acc += 1n; assert(acc > b); b = acc; } } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 33n], [false, 4n]],
  },
  NestedLoops: {
    body: `    let b = 0n;
    if (c) { for (let j = 0n; j < 2n; j++) { for (let i = 0n; i < 2n; i++) { acc += 1n; b = acc; } } } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 44n], [false, 4n]],
  },
  LoopInElseArm: {
    body: `    let b = 0n;
    if (c) { b = 4n; } else { ${RB(1)} }
    acc = acc * 10n + b;`,
    cases: [[true, 4n], [false, 11n]],
  },
  LoopUnderNestedIfElse: {
    body: `    let b = 0n;
    if (c) { if (e > 0n) { ${RB(1)} } else { b = 9n; } } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 11n], [false, 4n]],
  },
  ParameterRebound: {
    body: `    if (c) { for (let i = 0n; i < 1n; i++) { p += 1n; acc = p; } } else { acc = 4n; }
    acc = p * 10n + acc;
    assert(p >= 0n);`,
    cases: [[true, 66n], [false, 54n]],
  },
  ParentAlreadyHoldsDeadCopies: {
    body: `    let b = 0n;
    ${RB(2)}
    if (c) { ${RB(1)} } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 33n], [false, 24n]],
  },
  ElseLoopParentHoldsDeadCopies: {
    body: `    let b = 0n;
    ${RB(2)}
    if (c) { b = 9n; } else { ${RB(2)} }
    acc = acc * 10n + b;`,
    cases: [[true, 29n], [false, 44n]],
  },
  InsideOuterLoop: {
    body: `    let b = 0n;
    let w = 0n;
    for (let k = 0n; k < 2n; k++) { if (c) { ${RB(1)} } else { b = 4n; } w = w + acc * 10n + b; }
    acc = w;`,
    cases: [[true, 33n], [false, 8n]],
  },
  TwoMergedLocalsNoElse: {
    body: `    let b = 0n;
    let d = 0n;
    let x = 0n;
    if (c) { b = 1n; d = 2n; for (let i = 0n; i < 2n; i++) { acc += 1n; x += 1n; assert(x <= acc); } }
    acc = acc * 1000n + x * 100n + b * 10n + d;`,
    cases: [[true, 2212n], [false, 0n]],
  },
  ResultAlsoAssignedDirectly: {
    body: `    let b = 0n;
    if (c) { b = 7n; ${RB(2)} } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 22n], [false, 4n]],
  },
  TwoLocalsReadBack: {
    body: `    let b = 0n;
    let x = 5n;
    if (c) { for (let i = 0n; i < 2n; i++) { acc += 1n; x += acc; b = acc + x; } } else { b = 4n; }
    acc = acc * 100n + x * 10n + b;`,
    cases: [[true, 290n], [false, 54n]],
  },
  OtherResultsBesideLoop: {
    body: `    let b = 0n;
    let x = 0n;
    if (c) { x = 1n; ${RB(2)} } else { b = 4n; x = 2n; }
    acc = acc * 100n + b * 10n + x;`,
    cases: [[true, 221n], [false, 42n]],
  },
  NestedDeclaredIfs: {
    body: `    let b = 0n;
    let d = 0n;
    if (c) { if (e > 0n) { ${RB(1)} } else { b = 9n; } d = acc + b; } else { d = 7n; }
    acc = acc * 100n + b * 10n + d;`,
    cases: [[true, 112n], [false, 7n]],
  },
  AssertAfterLoopInArm: {
    body: `    let b = 0n;
    if (c) { ${RB(3)} assert(acc === 3n); } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 33n], [false, 4n]],
  },
  PlainAssignmentInLoop: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 2n; i++) { x = i + 5n; } } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 6n], [false, 47n]],
  },
  AssignedFromAnotherLocalInLoop: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 3n; i++) { b += 1n; x = b; } } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 33n], [false, 47n]],
  },
  UnusedShadowInLoop: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 2n; i++) { const x = i + 1n; acc += 1n; b = acc; } } else { b = 4n; }
    acc = acc * 100n + b * 10n + x;`,
    cases: [[true, 227n], [false, 47n]],
  },
  ShadowReadTwiceInLoop: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 2n; i++) { const x = i + 1n; acc += x; b = acc + x; } } else { b = 4n; }
    acc = acc * 100n + b * 10n + x;`,
    cases: [[true, 357n], [false, 47n]],
  },
  HelperParamNamedLikeCallerLocal: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 2n; i++) { acc += 1n; b = this.h(acc); } } else { b = 4n; }
    acc = acc * 100n + b * 10n + x;`,
    cases: [[true, 247n], [false, 47n]],
  },
  HelperParamNamedLikeReboundLocal: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 2n; i++) { x += 1n; b = this.h(x); } } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 189n], [false, 47n]],
  },
  HelperWithItsOwnLoop: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 2n; i++) { acc += 1n; b = this.s(acc); } } else { b = 4n; }
    acc = acc * 100n + b * 10n + x;`,
    cases: [[true, 247n], [false, 47n]],
  },
  // The body reads the assigned local once more in the same lap. The loop
  // consumed the new slot there, so these were refused until F-0032.
  AssignedThenReadInLoop: {
    body: `    let b = 0n;
    let d = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { b = i + 5n; assert(b > 0n); } } else { d = 1n; }
    acc = b * 10n + d;`,
    cases: [[true, 60n], [false, 1n]],
  },
  CarriedAssignedThenReadInLoop: {
    body: `    let b = 0n;
    let d = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { acc += 1n; b = acc; assert(b > 0n); } } else { d = 1n; }
    acc = acc * 100n + b * 10n + d;`,
    cases: [[true, 220n], [false, 1n]],
  },
  AssignedThenReadIntoThirdLocal: {
    body: `    let b = 0n;
    let x = 0n;
    let d = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { acc += 1n; b = acc; x += b; } } else { d = 1n; }
    acc = acc * 1000n + b * 100n + x * 10n + d;`,
    cases: [[true, 2230n], [false, 1n]],
  },
};

/**
 * Shapes that were already correct. `hex` is what every tier emitted before
 * the fix (default folding); the fix must not move one byte of them.
 */
const UNCHANGED: Record<string, Shape> = {
  LoopOnlyNoElse: { body: `    if (c) { ${L3} }`, cases: [[true, 3n], [false, 0n]] },
  ElseOtherLocal: {
    body: `    let b = 0n;
    if (c) { ${L3} } else { b = 5n; }
    acc = acc * 10n + b;`,
    cases: [[true, 30n], [false, 5n]],
  },
  ThenBothElseB: {
    body: `    let b = 0n;
    if (c) { b = 1n; ${L3} } else { b = 2n; }
    acc = acc * 10n + b;`,
    cases: [[true, 31n], [false, 2n]],
  },
  LoopBothLocals: {
    body: `    let b = 0n;
    if (c) { for (let i = 0n; i < 3n; i++) { acc += 1n; b += 2n; } } else { b = 9n; }
    acc = acc * 10n + b;`,
    cases: [[true, 36n], [false, 9n]],
  },
  ElseLoopThenB: {
    body: `    let b = 0n;
    if (c) { b = 4n; } else { ${L3} }
    acc = acc * 10n + b;`,
    cases: [[true, 4n], [false, 30n]],
  },
  LoopInBothArms: {
    body: `    let b = 1n;
    if (c) { ${L3} b = b + acc; } else { b = 7n; ${L3} }
    acc = acc * 10n + b;`,
    cases: [[true, 34n], [false, 37n]],
  },
  ElseIfChainLoop: {
    body: `    let b = 0n;
    if (c) { ${L3} } else if (e > 100n) { b = 1n; } else { b = 2n; ${L3} }
    acc = acc * 10n + b;`,
    cases: [[true, 30n], [false, 32n]],
  },
  ElseIfThirdArmLoop: {
    body: `    let b = 0n;
    if (c) { b = 4n; } else if (e < 0n) { b = 1n; } else { ${L3} }
    acc = acc * 10n + b;`,
    cases: [[true, 4n], [false, 30n]],
  },
  LoopOnlyAccElseB: {
    body: `    let b = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { acc += 1n; } } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 20n], [false, 4n]],
  },
  LoopThenDirectAfterLoop: {
    body: `    let b = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { acc += 1n; } b = acc; } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 22n], [false, 4n]],
  },
  ReadBackNoElse: {
    body: `    let b = 0n;
    if (c) { for (let i = 0n; i < 3n; i++) { acc += 1n; assert(acc > b); b = acc; } }
    acc = acc * 10n + b;`,
    cases: [[true, 33n], [false, 0n]],
  },
  ReadBackUnderIfInLoop: {
    body: `    let b = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { if (i > 0n) { acc += 1n; b = acc; } } } else { b = 4n; }
    acc = acc * 10n + b;`,
    cases: [[true, 11n], [false, 4n]],
  },
  // The arm declares its own `x`, named like the caller's. It is not a
  // rebinding of the caller's `x`, which must still be 7 after the `if`.
  ShadowDirectlyInArm: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { const x = 1n; b = x + x; } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 27n], [false, 47n]],
  },
  // A helper's own `if` is lowered while a caller's temporary is live across
  // the call. The helper's loop binds names from the same `t<n>` series, so the
  // rebinding rule must not run there: it would drop the caller's slot.
  HelperOwnIfNoCallerTemp: {
    body: `    const r = this.f(c);
    acc = r;`,
    cases: [[true, 40n], [false, 4n]],
  },
  HelperOwnIfOneCallerTemp: {
    body: `    const r = (e + 1n) + this.f(c);
    acc = r - e - 1n;`,
    cases: [[true, 40n], [false, 4n]],
  },
  HelperOwnIfTwoCallerTemps: {
    body: `    const r = (e + 1n) + (e + 2n) + this.f(c);
    acc = r - e - e - 3n;`,
    cases: [[true, 40n], [false, 4n]],
  },
  HelperOwnIfThreeCallerTemps: {
    body: `    const r = (e + 1n) + (e + 2n) + (e + 3n) + this.f(c);
    acc = r - e - e - e - 6n;`,
    cases: [[true, 40n], [false, 4n]],
  },
};

/**
 * Correct before and after, but the fix moves their bytes: the local the loop
 * rebinds is dead after the `if`, and its superseded slot is now dropped at the
 * rebinding instead of by the result trim. Executed, not pinned.
 */
const MOVED_STILL_CORRECT: Record<string, Shape> = {
  ReboundLocalDeadAfterIf: {
    body: `    let b = 0n;
    let z = 0n;
    if (c) { for (let i = 0n; i < 3n; i++) { z += 1n; b = z; } } else { b = 4n; }
    acc = b;`,
    cases: [[true, 3n], [false, 4n]],
  },
  BoundAndConsumedDeadAfterIf: {
    body: `    let b = 0n;
    let d = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { b = i + 5n; assert(b > 0n); } } else { d = 1n; }
    acc = d;`,
    cases: [[true, 0n], [false, 1n]],
  },
  BoundAndConsumedReassignedAfterIf: {
    body: `    let b = 0n;
    let d = 0n;
    if (c) { for (let i = 0n; i < 2n; i++) { b = i + 5n; assert(b > 0n); } } else { d = 1n; }
    b = 3n;
    acc = b * 10n + d;`,
    cases: [[true, 30n], [false, 31n]],
  },
  CarriedDeadAfterIf: {
    body: `    let z = 0n;
    let d = 0n;
    if (c) { for (let i = 0n; i < 3n; i++) { z += 1n; assert(z > 0n); } } else { d = 1n; }
    acc = d;`,
    cases: [[true, 0n], [false, 1n]],
  },
  PlainAssignmentDeadAfterIf: {
    body: `    let z = 0n;
    let d = 0n;
    if (c) { for (let i = 0n; i < 3n; i++) { z = i; } } else { d = 1n; }
    acc = d;`,
    cases: [[true, 0n], [false, 1n]],
  },
  // X-0004/X-0005 (c23deb24d) gave inlined private helpers their own stack
  // namespace, which changed how an arm drops a helper's leftover slots: these
  // five came out 2 to 4 bytes longer, identical in all seven tiers under both
  // foldings, and every new script accepts exactly the source's value on both
  // paths with a clean stack (measured in X-0018 under both foldings; this
  // table asserts the value check and seven-tier agreement under default
  // folding). They were pinned in UNCHANGED before X-0018.
  // In each, the inlined helper has a parameter or local named `x`, like the
  // caller's. The caller's `x` must still be 7 after the `if`.
  HelperParamLeftoverInLoop: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 2n; i++) { b = this.h(i); } } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 27n], [false, 47n]],
  },
  HelperLocalLeftoverInLoop: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { for (let i = 0n; i < 2n; i++) { b = this.g(i); } } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 37n], [false, 47n]],
  },
  HelperLocalLeftoverInArm: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { b = this.g(3n); } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 77n], [false, 47n]],
  },
  HelperParamLeftoverTwiceInArm: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { b = this.h(acc) + this.h(acc + 1n); } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 27n], [false, 47n]],
  },
  HelperLoopRebindsItsOwnLocal: {
    body: `    let b = 0n;
    let x = 7n;
    if (c) { b = this.s(3n); } else { b = 4n; }
    acc = b * 10n + x;`,
    cases: [[true, 67n], [false, 47n]],
  },
  // Main's #315 (f816c56e0, merged here in ced9d18a4) stopped over-counting how
  // far the results sink back when a shallower stale slot is dropped after a
  // deeper one. These two came out 1 and 3 bytes shorter; the old and the new
  // script both accept exactly the source's value on both paths. They were
  // pinned in UNCHANGED before that.
  ThreeLocalsMix: {
    body: `    let b = 1n;
    let d = 2n;
    if (c) { d = 5n; for (let i = 0n; i < 2n; i++) { acc += 1n; b += d; } } else { b = 3n; }
    acc = acc * 100n + b * 10n + d;`,
    cases: [[true, 315n], [false, 32n]],
  },
  ReadBackElseAssignsBoth: {
    body: `    let b = 0n;
    if (c) { ${RB(3)} } else { b = 4n; acc = 0n; }
    acc = acc * 10n + b;`,
    cases: [[true, 33n], [false, 4n]],
  },
};

/**
 * Stateful shapes that widening `collectBranchMergedLocals` would newly refuse
 * (that list also feeds the output and shadow refusals). Compile-only here.
 */
const STATEFUL_UNCHANGED: Record<string, string> = {
  LoopLocalFeedsOutputAndLivesOn: `    if (c) { ${L3} this.addOutput(1000n, acc); } else { this.addOutput(1000n, 0n); }
    assert(acc === e);`,
  LoopLocalFeedsOutputNoElse: `    if (c) { ${L3} this.addOutput(1000n, acc); }
    assert(acc === e);`,
  LoopLocalShadowsWrittenProperty: `    let count = 0n;
    if (c) { for (let i = 0n; i < 3n; i++) { count += 1n; } this.count = this.count + 1n; } else { this.count = this.count + 2n; }
    assert(count + acc === e);`,
  PropertyWrittenInLoop: `    if (c) { for (let i = 0n; i < 3n; i++) { this.count += 1n; } }
    assert(this.count >= e);`,
};

/**
 * Issue #280: the same loop under an `if` that has an else arm but declares NO
 * results. Refused by every tier (stack-imbalanced arms) until its arms got the
 * rule too.
 */
const NO_RESULTS: Record<string, Shape> = {
  NoResultsElseAsserts: {
    body: `    let b = 0n;
    if (c) { ${RB(1)} } else { assert(e === 0n); }
    acc = acc * 10n + b;`,
    cases: [[true, 11n], [false, 0n]],
  },
  BothArmsReadBack: {
    body: `    let b = 0n;
    if (c) { ${RB(2)} } else { ${RB(1, 3)} }
    acc = acc * 10n + b;`,
    cases: [[true, 22n], [false, 33n]],
  },
  // Issue #280: only the else arm has code, and the loop is all of it.
  EmptyThenLoopInElse: {
    body: `    if (c) { } else { for (let i = 0n; i < 3n; i++) { acc = i + 5n; } }`,
    cases: [[true, 0n], [false, 7n]],
  },
  LoopUnderInnerIf: {
    body: `    let b = 0n;
    if (c) { if (e > 0n) { ${RB(3)} } } else { assert(e === 0n); }
    acc = acc * 10n + b;`,
    cases: [[true, 33n], [false, 0n]],
  },
};
/**
 * Second family (review of attempt 2): the loop sits under an `if` that
 * declares NO results, itself nested in the arm of an `if` that does. The
 * inner arm now inherits the enclosing declared-arm rule.
 *
 * These use four locals with distinct non-zero starting values and a weighted
 * final assert, so a stale or first-lap value cannot pass, and every loop has
 * two or three laps: with one lap the first lap's value IS the last, which is
 * how the one-lap corpus missed this family. Expected values are computed by
 * running the body as JavaScript (`expectedOf`), never by hand. `p` is 5.
 */
const WEIGHTED_DECL = `let a = 3n; let b = 7n; let x = 2n; let d = 4n;`;
const WEIGHTED_RET = `a * 1000000n + b * 10000n + x * 100n + d`;
const F = (n: number, body: string, v = 'i'): string =>
  `for (let ${v} = 0n; ${v} < ${n}n; ${v}++) { ${body} }`;

function weighted(name: string, body: string): string {
  return `import { SmartContract, assert } from 'runar-lang';

class ${name} extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(c: boolean, e: bigint, p: bigint) {
    ${WEIGHTED_DECL}
    ${body}
    assert(${WEIGHTED_RET} === e);
  }
}
`;
}

/** Wrong before the fix (the script accepted the FIRST lap's value), correct now. */
const NESTED_FIXED: Record<string, string> = {
  P1_InnerCarriedReadBack: `if (c) { if (p > 0n) { ${F(2, 'a = a + 1n; b = a;')} } } else { b = 9n; }`,
  P4_InnerPlainAssignment: `if (c) { if (p > 0n) { ${F(2, 'x = i + 10n;')} } } else { d = 1n; }`,
  PA_InnerThenDirectResult: `if (c) { if (p > 0n) { ${F(2, 'x = i + 10n;')} } d = 2n; } else { d = 1n; }`,
  PB_InnerInElseArm: `if (c) { d = 1n; } else { if (p > 0n) { ${F(2, 'x = i + 10n;')} } }`,
  PC_InnerInArmLoop: `if (c) { ${F(2, `if (p > k) { ${F(2, 'x = i + k + 10n;')} }`, 'k')} } else { d = 1n; }`,
  PE_InnerThreeLaps: `if (c) { if (p > 0n) { ${F(3, 'x = i + 10n;')} } } else { d = 1n; }`,
  PI_InnerCarriedOtherResult: `if (c) { if (p > 0n) { ${F(2, 'a = a + 1n; b = a;')} } } else { d = 1n; }`,
  PK_InnerIfInLoopInArm: `if (c) { ${F(2, `if (k > 0n) { ${F(2, 'x = i + 10n;')} }`, 'k')} } else { d = 1n; }`,
  TwoLevelsThreeLapsCarried: `if (c) { if (p > 0n) { if (p > 1n) { ${F(3, 'a = a + 1n; b = a;')} } } } else { d = 1n; }`,
  InnerIfInLoopCarried: `if (c) { ${F(2, `if (k > 0n) { ${F(2, 'a = a + 1n; b = a;')} }`, 'k')} } else { d = 1n; }`,
  InnerInElseThreeLapsCarried: `if (c) { d = 1n; } else { if (p > 0n) { ${F(3, 'a = a + 1n; b = a;')} } }`,
  InnerDirectThenLoop: `if (c) { if (p > 0n) { x = 5n; ${F(2, 'a = a + 1n; b = a;')} } } else { d = 1n; }`,
  InnerLoopThenDirect: `if (c) { if (p > 0n) { ${F(2, 'a = a + 1n; b = a;')} x = 5n; } } else { d = 1n; }`,
  InnerResultAndNonResultTwoLaps: `if (c) { if (p > 0n) { ${F(2, 'd = i + 10n; x = i + 20n;')} } } else { d = 1n; }`,
  InnerResultAndNonResultThreeLaps: `if (c) { if (p > 0n) { ${F(3, 'd = i + 10n; x = i + 20n;')} } } else { d = 1n; }`,
  DeclaredUnderUndeclaredUnderDeclared: `if (c) { if (p > 0n) { if (p > 3n) { ${F(2, 'x = i + 10n;')} } else { b = 1n; } } } else { d = 1n; }`,
  TwoInnerIfsInOneArm: `if (c) { if (p > 0n) { ${F(2, 'x = i + 10n;')} } if (p > 1n) { ${F(2, 'a = a + i;')} } } else { d = 1n; }`,
  UseAfterInnerIfInOuterArm: `if (c) { if (p > 0n) { ${F(2, 'x = i + 10n;')} } a = a + x; } else { d = 1n; }`,
  TwoMergedLocalsNoElseInnerLoop: `if (c) { b = 1n; d = 2n; if (p > 0n) { ${F(2, 'x = i + 10n;')} } }`,
  // Read again in the same lap: refused until F-0032.
  InnerAssignedThenRead: `if (c) { if (p > 0n) { ${F(2, 'x = i + 10n; a = a + x;')} } } else { d = 1n; }`,
  InnerResultAssignedThenRead: `if (c) { if (p > 0n) { ${F(3, 'd = i + 10n; x = d + 1n; a = a + x;')} } } else { d = 1n; }`,
};

/** Correct before and after, same bytes: there is no enclosing declared `if`, or no stale slot. */
const NESTED_UNCHANGED: Record<string, string> = {
  P2_NoOuterIfPlain: `if (c) { ${F(2, 'x = i + 10n;')} }`,
  P3_NoOuterIfCarried: `if (c) { ${F(2, 'a = a + 1n; b = a;')} }`,
  P5_OuterWithoutElse: `if (c) { if (p > 0n) { ${F(2, 'x = i + 10n;')} } }`,
  PD_InnerTitleShape: `if (c) { if (p > 0n) { ${F(3, 'a = a + 1n;')} } } else { d = 1n; }`,
  PL_OuterWithoutElseThenDirect: `if (c) { if (p > 0n) { ${F(2, 'x = i + 10n;')} } }\n    d = d + 1n;`,
  InnerRebindsOuterResultOnly: `if (c) { if (p > 0n) { ${F(2, 'd = i + 10n;')} } } else { d = 1n; }`,
  DeclaredInOuterLoopInnerUndeclared: `${F(2, `if (c) { if (p > k) { ${F(2, 'x = x + i + 1n;')} } } else { d = d + 1n; }`, 'k')}`,
};

/**
 * Correct before and after, but the same code shape as a NESTED_FIXED entry
 * (one lap, a false inner condition, one more result-less level), so their
 * bytes move with it. Executed, not pinned.
 */
const NESTED_MOVED_STILL_CORRECT: Record<string, string> = {
  PF_InnerOneLap: `if (c) { if (p > 0n) { ${F(1, 'x = i + 10n;')} } } else { d = 1n; }`,
  PG_TwoUndeclaredLevels: `if (c) { if (p > 0n) { if (p > 1n) { ${F(2, 'x = i + 10n;')} } } } else { d = 1n; }`,
  PH_InnerConditionFalse: `if (c) { if (p > 9n) { ${F(2, 'x = i + 10n;')} } } else { d = 1n; }`,
  // Has no loop: 7 bytes shorter since main's #315 (f816c56e0), see
  // ThreeLocalsMix above. It was pinned in NESTED_UNCHANGED before that.
  InnerDirectAssignmentsNoLoop: `if (c) { if (p > 0n) { x = 9n; a = 8n; } } else { d = 1n; }`,
};

/**
 * Bytes every tier emitted before the fix (default folding). The two stateful contracts
 * with a default continuation were re-stamped when it gained `_spentOutpointHash`.
 */
const PRE_FIX_HEX: Record<string, string> = {
  LoopOnlyNoElse:
    '787600877c51879b69007b6300517b7c937751517b7c937752517b7c9377687c9c',
  ElseOtherLocal:
    '787600877c51879b690000537a630051537a7c937751517b7c937752517b7c9377787b7c67557677687c755a52797c957c937b9c77',
  ThenBothElseB:
    '787600877c51879b690000537a63510051547a7c937751517b7c937752517b7c937778537a537a7b7767527677687c755a52797c957c937b9c77',
  LoopBothLocals:
    '787600877c51879b690000537a630051537a7c9352537a7c937b755151537a7c9352537a7c937b755251537a7c9352537a7c937b757667597677687c755a52797c957c937b9c77',
  ElseLoopThenB:
    '787600877c51879b690000537a63547677670051537a7c937751517b7c937752517b7c9377787b7c687c755a52797c957c937b9c77',
  LoopInBothArms:
    '787600877c51879b690051537a630051537a7c937751517b7c937752517b7c93776e9376537a7b7b7767570051547a7c937751517b7c937752517b7c937778537a537a7b77687c755a52797c957c937b9c77',
  ElseIfChainLoop:
    '787600877c51879b690000537a630051537a7c937751517b7c937752517b7c93777c6752790164a06351767767520051547a7c937751517b7c937752517b7c937778537a537a7b77687c75685a52797c957c937b9c77',
  ElseIfThirdArmLoop:
    '787600877c51879b690000537a63547677675279009f63517677670051537a7c937751517b7c937752517b7c9377787b7c687c7576687c755a52797c957c937b9c77',
  LoopOnlyAccElseB:
    '787600877c51879b690000537a630051537a7c937751517b7c9377787b7c67547677687c755a52797c957c937b9c77',
  LoopThenDirectAfterLoop:
    '787600877c51879b690000537a630051537a7c937751517b7c93777676537a7b7b7767547677687c755a52797c957c937b9c77',
  ReadBackNoElse:
    '787600877c51879b690000537a63005153797c9376537aa069767b75515153797c9376537aa069767b75525153797c9376537aa069767b75537a537a537a6778767668547a755a787c95547a93547a9c777777',
  ReadBackUnderIfInLoop:
    '787600877c51879b690000537a630000a0635152797c93766e7b757b75676e687b757b755100a0635152797c93766e7b757b75676e687b757b757667547677687c755a52797c957c937b9c77',
  ShadowDirectlyInArm:
    '787600877c51879b69000057547a6352767767547677687b757c5a7b7c957c937b9c77',
  HelperOwnIfNoCallerTemp:
    '787600877c51879b69007b00007b63007b7c938b52938b787b7c67547677687c755a7b7c957c937676547a9c777777',
  HelperOwnIfOneCallerTemp:
    '787600877c51879b6900788b537a00007b63007b7c938b52938b787b7c67547677687c755a7b7c957c9393765379948c537a9c7777',
  HelperOwnIfTwoCallerTemps:
    '787600877c51879b6900788b5279529393537a00007b63007b7c938b52938b787b7c67547677687c755a7b7c957c9393527994527994539476537a9c7777',
  HelperOwnIfThreeCallerTemps:
    '787600877c51879b6900788b52795293935279539393537a00007b63007b7c938b52938b787b7c67547677687c755a7b7c957c939376537994537994537994569476547a9c777777',
  LoopLocalFeedsOutputAndLivesOn:
    '61ab54797600877c51879b6952798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686857798252947b7c7f82599d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758258947f778100567a6300517b7c937751517b7c937752517b7c937702e8035779016a7e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e6702e803005879016a7e7c58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e68567a7b7c9d547a547a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa7b820128947f7701207f75877777',
  LoopLocalFeedsOutputNoElse:
    '61ab54797600877c51879b6952798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686857798252947b7c7f82599d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758258947f778100567a6300517b7c937751517b7c937752517b7c937702e8035779016a7e527958807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e670068567a7b7c9d547a547a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa7b820128947f7701207f75877777',
  LoopLocalShadowsWrittenProperty:
    '61ab53797600877c51879b697676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201299d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f75820128947f77587f7c817c0000577a6300517b7c937751517b7c937752517b7c937753798b76776753795293767768547a75537a537a537a7c93557a9d5279820134947f77587f758154797ca269527901447f7701247f75a8777c58807c8201209d7e78537a7c7558806b5279016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa7c820128947f7701207f758777',
  PropertyWrittenInLoop:
    '61ab53797600877c51879b697676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686856798252947b7c7f8201299d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f75820128947f77587f7c817c00567a630053798b7751788b7752788b77675279767668557a7576587aa2695579820134947f77587f758157797ca269557901447f7701247f75a8557a757c58807c8201209d7e5479567a7c7558806b5579016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa547a820128947f7701207f758777777777',
  P2_NoOuterIfPlain:
    '52797600877c51879b695254547a635a5b67787668537a750330d82e01647b7c95937b93537a9c7777',
  P3_NoOuterIfCarried:
    '52797600877c51879b69535754557a63005154797c93767b75515153797c93767b7567527952796e68557a75557a750340420f7b7c950210277b7c959302c80093537a93547a9c777777',
  P5_OuterWithoutElse:
    '52797600877c51879b695254547a637b00a0635a5b67787668537a757b7c677b7578687b750330d82e01647b7c95937c937c9c',
  PD_InnerTitleShape:
    '52797600877c51879b695354547a637b00a0630051537a7c937751517b7c937752517b7c93777c6876675176547a7577687c750340420f7b7c9503381201937c937c9c',
  PL_OuterWithoutElseThenDirect:
    '52797600877c51879b695254547a637b00a0635a5b67787668537a757b7c677b7578687b75550330d82e0164537a7c95937c937b9c77',
  InnerRebindsOuterResultOnly:
    '52797600877c51879b6954537a637c00a0635a5b677676687b757677675176537a7577687c7503f8d82e7c937c9c',
  DeclaredInOuterLoopInnerUndeclared:
    '52797600877c51879b6952540055796353797ca063007b7c9352938b7c6876675152797c93767b7577687c7551557a63537a7ca063007b7c9352938b7c6876675152797c9376557a757b7577687c750330d82e0164537a7c95937c937c9c',
};

/**
 * Some of those moved. Three with X-0032: the first two reassign a local inside an `if`
 * nested in an arm, which is a result of the outer `if` now, and the third drops
 * the superseded slot of a result inside the nested arm. Executed below.
 *
 * The HelperOwnIf shapes moved when the caller got its own binding set back after
 * a private call: it no longer copies `r` and leaves the original behind.
 */
const NOW_HEX: Record<string, string> = {
  ElseIfChainLoop:
    '787600877c51879b690000537a630051537a7c937751517b7c937752517b7c9377787b7c6752790164a06351767767520051547a7c937751517b7c937752517b7c937778537a537a7b77687c7576687c755a52797c957c937b9c77',
  ReadBackUnderIfInLoop:
    '787600877c51879b690000537a630000a0635152797c93766e7b757b75676e687b757b755100a0635152797c93766e7b757b75676e687b757b7576527967547653797b7568537a757b755a787c957b937b9c77',
  InnerRebindsOuterResultOnly:
    '52797600877c51879b6954537a637c00a0635a775b776876675176537a7577687c7503f8d82e7c937c9c',
  HelperOwnIfNoCallerTemp:
    '787600877c51879b69007b00007b63007b7c938b52938b787b7c67547677687c755a7b7c957c937b9c77',
  HelperOwnIfOneCallerTemp:
    '787600877c51879b6900788b537a00007b63007b7c938b52938b787b7c67547677687c755a7b7c957c93935279948c7b9c77',
  HelperOwnIfTwoCallerTemps:
    '787600877c51879b6900788b5279529393537a00007b63007b7c938b52938b787b7c67547677687c755a7b7c957c939352799452799453947b9c77',
  HelperOwnIfThreeCallerTemps:
    '787600877c51879b6900788b52795293935279539393537a00007b63007b7c938b52938b787b7c67547677687c755a7b7c957c939352799452799452799456947b9c77',
};

function write(name: string, source: string): string {
  const file = join(DIR, `${name}.runar.ts`);
  writeFileSync(file, source);
  return file;
}

const compiled = new Map<string, string>();
/** One spawn per (tier, shape); the cross-tier comparison reuses the result. */
function hexOf(tier: Tier, name: string, source: string): string {
  const key = `${tier.id}/${name}`;
  let hex = compiled.get(key);
  if (hex === undefined) {
    hex = compileHex(tier, write(name, source));
    compiled.set(key, hex);
  }
  return hex;
}

/** Minimal script-number push of a non-negative value. */
function push(n: bigint): string {
  if (n === 0n) return '00';
  if (n <= 16n) return (0x50 + Number(n)).toString(16);
  const bytes: number[] = [];
  for (let v = n; v > 0n; v >>= 8n) bytes.push(Number(v & 0xffn));
  if (bytes[bytes.length - 1]! & 0x80) bytes.push(0);
  return bytes.length.toString(16).padStart(2, '0') + bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

const bytesOf = (hex: string): Uint8Array =>
  Uint8Array.from((hex.match(/../g) ?? []).map((x) => parseInt(x, 16)));

/** Run `unlock(c, e[, p = 5])` against the locking script. */
function spends(lockingHex: string, body: string, c: boolean, e: bigint): boolean {
  const p = /\bp\b/.test(body) ? push(5n) : '';
  const unlocking = (c ? '51' : '00') + push(e) + p;
  return new ScriptVM().execute(bytesOf(unlocking), bytesOf(lockingHex)).success;
}

/**
 * What the source computes for a NESTED_* body, on each path: the body is run
 * as JavaScript (it is plain BigInt code), with `p = 5`. Null when the source
 * itself fails an assert on that path.
 */
function expectedOf(body: string): Case[] {
  const run = new Function('c', 'p', 'assert', `${WEIGHTED_DECL}\n${body}\nreturn ${WEIGHTED_RET};`) as
    (c: boolean, p: bigint, assert: (v: boolean) => void) => bigint;
  const assert = (v: boolean): void => { if (!v) throw new Error('assert'); };
  return [true, false].map((c) => [c, run(c, 5n, assert)] as Case);
}

/** A NESTED_* body as a Shape: `p` is always passed, the cases are computed. */
function weightedShape(body: string): Shape {
  return { body: `${body} /* p */`, cases: expectedOf(body) };
}

/** The script accepts exactly the value the source computes, on every path. */
function expectCorrect(lockingHex: string, shape: Shape): void {
  for (const [c, expected] of shape.cases) {
    expect(spends(lockingHex, shape.body, c, expected), `c=${c} must accept ${expected}`).toBe(true);
    expect(spends(lockingHex, shape.body, c, expected + 1n), `c=${c} must reject ${expected + 1n}`).toBe(false);
  }
}

function expectAllTiersAgree(name: string, source: string): void {
  const byTier = available.map((t) => [t.id, hexOf(t, name, source)] as const);
  const distinct = new Set(byTier.map(([, hex]) => hex));
  expect(distinct.size, `tiers disagree: ${byTier.map(([id, hex]) => `${id}=${hex}`).join(' ')}`).toBe(1);
}

describe('F-0130: a local rebound in a loop inside an if arm survives the if (all 7 tiers)', () => {
  it('every tier is built (strict in CI, ts + a peer locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.map((t) => t.id)).toContain('ts');
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const [name, shape] of Object.entries(FIXED)) {
    for (const tier of available) {
      it(`${tier.id} compiles ${name} to a script that checks the value the source computes`, () => {
        expectCorrect(hexOf(tier, name, stateless(name, shape.body)), shape);
      }, SPAWN_TIMEOUT);
    }
    it(`all tiers emit the same bytes for ${name}`, () => {
      expectAllTiersAgree(name, stateless(name, shape.body));
    }, SPAWN_TIMEOUT);
  }

  for (const [name, shape] of Object.entries(MOVED_STILL_CORRECT)) {
    for (const tier of available) {
      it(`${tier.id} still compiles ${name} correctly`, () => {
        expectCorrect(hexOf(tier, name, stateless(name, shape.body)), shape);
      }, SPAWN_TIMEOUT);
    }
    it(`all tiers emit the same bytes for ${name}`, () => {
      expectAllTiersAgree(name, stateless(name, shape.body));
    }, SPAWN_TIMEOUT);
  }

  for (const [name, shape] of Object.entries(UNCHANGED)) {
    it(`the pre-fix bytes of ${name} are correct`, () => {
      expectCorrect(PRE_FIX_HEX[name]!, shape);
      if (NOW_HEX[name]) expectCorrect(NOW_HEX[name]!, shape);
    });
    for (const tier of available) {
      it(`${tier.id} keeps the pre-fix bytes of ${name}`, () => {
        expect(hexOf(tier, name, stateless(name, shape.body))).toBe(NOW_HEX[name] ?? PRE_FIX_HEX[name]);
      }, SPAWN_TIMEOUT);
    }
  }

  for (const [name, body] of Object.entries(STATEFUL_UNCHANGED)) {
    for (const tier of available) {
      it(`${tier.id} keeps the pre-fix bytes of stateful ${name}`, () => {
        expect(hexOf(tier, name, stateful(name, body))).toBe(PRE_FIX_HEX[name]);
      }, SPAWN_TIMEOUT);
    }
  }

  // --- the loop under a result-less `if` nested in a declared-results arm ---

  for (const [name, body] of Object.entries(NESTED_FIXED)) {
    for (const tier of available) {
      it(`${tier.id} compiles nested ${name} to a script that checks the value the source computes`, () => {
        expectCorrect(hexOf(tier, name, weighted(name, body)), weightedShape(body));
      }, SPAWN_TIMEOUT);
    }
    it(`all tiers emit the same bytes for nested ${name}`, () => {
      expectAllTiersAgree(name, weighted(name, body));
    }, SPAWN_TIMEOUT);
  }

  for (const [name, body] of Object.entries(NESTED_MOVED_STILL_CORRECT)) {
    for (const tier of available) {
      it(`${tier.id} still compiles nested ${name} correctly`, () => {
        expectCorrect(hexOf(tier, name, weighted(name, body)), weightedShape(body));
      }, SPAWN_TIMEOUT);
    }
    it(`all tiers emit the same bytes for nested ${name}`, () => {
      expectAllTiersAgree(name, weighted(name, body));
    }, SPAWN_TIMEOUT);
  }

  for (const [name, body] of Object.entries(NESTED_UNCHANGED)) {
    it(`the pre-fix bytes of nested ${name} are correct`, () => {
      expectCorrect(PRE_FIX_HEX[name]!, weightedShape(body));
      if (NOW_HEX[name]) expectCorrect(NOW_HEX[name]!, weightedShape(body));
    });
    for (const tier of available) {
      it(`${tier.id} keeps the pre-fix bytes of nested ${name}`, () => {
        expect(hexOf(tier, name, weighted(name, body))).toBe(NOW_HEX[name] ?? PRE_FIX_HEX[name]);
      }, SPAWN_TIMEOUT);
    }
  }

  for (const [name, shape] of Object.entries(NO_RESULTS)) {
    for (const tier of available) {
      it(`${tier.id} compiles ${name}, an if without declared results, correctly`, () => {
        expectCorrect(hexOf(tier, name, stateless(name, shape.body)), shape);
      }, SPAWN_TIMEOUT);
    }
    it(`all tiers emit the same bytes for ${name}`, () => {
      expectAllTiersAgree(name, stateless(name, shape.body));
    }, SPAWN_TIMEOUT);
  }
});
