import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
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
 * X-0032 — a conditional whose arm reassigns a local only inside a NESTED
 * conditional, when that local is read after the outer conditional.
 *
 * 04-anf-lower used to collect an `if`'s merged locals from the arm's own
 * bindings only. So for
 *
 *     if (g) { if (e) { x = x + 5n; x = x + 2n; } } else { z = z * 2n; }
 *     assert(x === ex);
 *
 * the outer `if` declared `results: ["z"]` and not `x`. Stack lowering trims
 * each arm to its declared results, dropped the live new `x`, and the read
 * after the `if` took an earlier copy: with (a=2, e=g=true) the source computes
 * x = 9 and every tier's script accepted 7 and rejected 9. When the outer `if`
 * declared NO results the same happened at the reconcile's fallback (Z24, Z01,
 * Z22, ...).
 *
 * X-0032 first closed this by refusing at both drop sites. The tiers now lower
 * it: a local reassigned only in a nested `if` and read after the outer one is
 * one of the outer `if`'s results. The two refusals stay as a backstop (B1).
 *
 * Oracle: `@bsv/sdk` Spend under consensus rules, minimal pushes, against the
 * hand-written evaluator of each body.
 *
 * What this proves, per available tier, fold OFF and ON:
 *   - TRIGGERS: every tier compiles the shape, to bytes that accept exactly the
 *     value the source computes for each asserted local (0..40, the others
 *     held at their source values) and nothing else, for two (a, b) tuples and
 *     all eight (e, f, g). The bytes every tier emitted before X-0032 (pinned)
 *     contradict the source on that grid;
 *   - FORMER OVER-REFUSALS: shapes the refusal turned away although their old
 *     bytes were correct compile again and execute as the source;
 *   - CONTROLS: neighbouring shapes that compiled correctly before the fix.
 *     C1 and C2 keep their bytes. C3 to C6 move, because `x` (`z` in C6) is now
 *     a result of the outer `if`; old and new bytes both execute as the source.
 *     C6 also needs the loop in the inner arm to drop the slot of `z` it
 *     supersedes, or the program is refused;
 *   - BACKSTOP: a shape the lowering still cannot represent is refused with the
 *     shared sentence, or compiles to bytes that execute as the source.
 *
 * What it does NOT prove: loops (X-0016 / X-0017; f0032-*, f0130); stateful
 * contracts and property writes (x0032-nested-rebind-stateful-vm.test.ts in
 * runar-testing); formats other than `.runar.ts` (the merge-locals-shapes and
 * if-without-else-multi-temp goldens cover the nested shape in all nine).
 */

/** Minimal push of a small non-negative script number. */
function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n <= 16n) return (0x50 + Number(n)).toString(16);
  if (n < 0x80n) return '01' + n.toString(16).padStart(2, '0');
  throw new Error('pushNum only handles 0..127');
}

type State = { x: bigint; y: bigint; z: bigint; a: bigint; e: boolean; f: boolean; g: boolean };
type Var = 'x' | 'y' | 'z' | 'a';

interface Shape {
  id: string;
  name: string;
  body: string;
  asserts: Var[];
  /** Hand-written evaluator of `body` (mutates the locals). */
  ref: (s: State) => void;
  /** What every tier emitted before the fix (HEAD 21e866d81), by fold mode. */
  pre: { off: string; on: string };
  /** What every tier emits now, for a control whose bytes the fix moved. */
  now?: { off: string; on: string };
}

const contract = (s: Shape) =>
  `import { SmartContract, assert } from 'runar-lang';
class ${s.id} extends SmartContract {
  constructor() { super(); }
  private h(x: bigint, y: bigint): bigint { let z: bigint = x + y; z = z + 1n; return z; }
  private k(x: bigint, y: bigint): bigint { let r: bigint = x; if (y >= x) { r = y + 2n; } return r; }
  public m(a: bigint, b: bigint, e: boolean, f: boolean, g: boolean, ex: bigint, ey: bigint, ez: bigint, ea: bigint) {
    let x: bigint = a; let y: bigint = b; let z: bigint = 1n;
${s.body}
${s.asserts.map((v) => `    assert(${v} === e${v});`).join('\n')}
  }
}
`;

/** Wrong in every tier before the fix; compiled correctly after it. */
const TRIGGERS: Shape[] = [
  {
    id: 'T1',
    name: "T1: an arm's nested if-without-else reassigns x twice; the sibling arm writes z",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      z = z * 2n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g) { if (s.e) { s.x += 5n; s.x += 2n; } } else { s.z *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a755279547a547a537a537a776752787c95765a7a7577687c75567a537a7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a755279547a547a537a537a776752765a7a7577687c75567a537a7c9c777777777777',
    },
  },
  {
    id: 'T3',
    name: "T3: the same with a reassigned parameter (a) in place of a local",
    body: `    if (g) {
      if (e) { a = a + 5n; a = a + 2n; }
    } else {
      z = z * 2n;
    }`,
    asserts: ["a"],
    ref: (s) => { if (s.g) { if (s.e) { s.a += 5n; s.a += 2n; } } else { s.z *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b695879587a51577a63587a635879559376529367587976685a7a7552795a7a5a7a5a7a5a7a5a7a5a7a5a7a5a7a597a597a776752787c95765a7a7577687c75587a547a9c77777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b695879587a51577a63587a635879559376529367587976685a7a7552795a7a5a7a5a7a5a7a5a7a5a7a5a7a5a7a597a597a776752765a7a7577687c75587a547a9c77777777777777',
    },
  },
  {
    id: 'T4',
    name: "T4: the same with the first reassignment from an inlined helper",
    body: `    if (g) {
      if (e) { x = this.h(x, 1n); x = x + 2n; }
    } else {
      z = z * 2n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g) { if (s.e) { s.x = s.x + 1n + 1n; s.x += 2n; } } else { s.z *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635153797c787c9351787c937652787c9376557a75547a75537a75776752797668547a755279547a547a537a537a776752787c95765a7a7577687c75567a537a7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635153797c787c9351787c937652787c9376557a75547a75537a75776752797668547a755279547a547a537a537a776752765a7a7577687c75567a537a7c9c777777777777',
    },
  },
  {
    id: 'T5',
    name: "T5: no else; the outer if merges x and y directly and z only in its nested if",
    body: `    x = x + x;
    y = y + x;
    if (g) {
      if (f) { z = z + x; z = z + 2n; }
      x = x + x;
      y = y + y;
    }`,
    asserts: ["z"],
    ref: (s) => { s.x += s.x; s.y += s.x; if (s.g) { if (s.f) { s.z += s.x; s.z += 2n; } s.x += s.x; s.y += s.y; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a515279769352797893597a63597a63527952799352787c936752797668547a7553797693537976936e577a577a567a567a567a567a567a7b757b757b75676e5b7a75687b757b75567a537a7c9c7777777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a515279769352797893597a63597a63527952799352787c936752797668547a7553797693537976936e577a577a567a567a567a567a567a7b757b757b75676e5b7a75687b757b75567a537a7c9c7777777777777777',
    },
  },
  {
    id: 'T8',
    name: "T8: the nested if sits in the ELSE arm",
    body: `    if (g) {
      z = z * 2n;
    } else {
      if (e) { x = x + 5n; x = x + 2n; }
    }`,
    asserts: ["x", "z"],
    ref: (s) => { if (s.g) { s.z *= 2n; } else if (s.e) { s.x += 5n; s.x += 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a6352787c95765a7a757767587a635553797c9352787c936752797668547a755279547a547a537a537a77687c75567a537a7c9d537a9c77777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a6352765a7a757767587a635553797c9352787c936752797668547a755279547a547a537a537a77687c75567a537a7c9d537a9c77777777',
    },
  },
  {
    id: 'Z24',
    name: "Z24 (zero results): the sibling arm only declares an arm-local",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      let w: bigint = 3n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g && s.e) { s.x += 5n; s.x += 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75537a537a7b6753597a7568577a547a7c9c77777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75537a537a7b6753597a7568577a547a7c9c77777777777777',
    },
  },
  {
    id: 'Z20',
    name: "Z20 (zero results): the sibling arm's arm-local reads y",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      let w: bigint = y + 3n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g && s.e) { s.x += 5n; s.x += 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75537a757b7c67537b7c93587a7568567a537a7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75537a757b7c67537b7c93587a7568567a537a7c9c777777777777',
    },
  },
  {
    id: 'Z21',
    name: "Z21 (zero results): the sibling arm declares an arm-local in its own nested if",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      if (f) { let w: bigint = y + 3n; }
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g && s.e) { s.x += 5n; s.x += 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75587a75537a757b7c67577a63537b7c9367770068577a7568567a537a7c9c7777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75587a75537a757b7c67577a63537b7c9367770068577a7568567a537a7c9c7777777777',
    },
  },
  {
    id: 'Z22',
    name: "Z22 (zero results): the nested reassignment is in the ELSE arm",
    body: `    if (g) {
      let w: bigint = y + 3n;
    } else {
      if (e) { x = x + 5n; x = x + 2n; }
    }`,
    asserts: ["x"],
    ref: (s) => { if (!s.g && s.e) { s.x += 5n; s.x += 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63537b7c93587a7567587a635553797c9352787c936752797668547a75537a757b7c68567a537a7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63537b7c93587a7567587a635553797c9352787c936752797668547a75537a757b7c68567a537a7c9c777777777777',
    },
  },
  {
    id: 'Z01',
    name: "Z01 (zero results): both arms reassign x only in their own nested if",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      if (f) { x = x + 1n; x = x * 2n; }
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g) { if (s.e) { s.x += 5n; s.x += 2n; } } else if (s.f) { s.x += 1n; s.x *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75587a75537a537a7b67577a635153797c9352787c956752797668547a75587a75537a537a7b68577a547a7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75587a75537a537a7b67577a635153797c9352787c956752797668547a75587a75537a537a7b68577a547a7c9c777777777777',
    },
  },
  {
    id: 'Z16',
    name: "Z16 (zero results): Z01 with the parameter a in place of x",
    body: `    if (g) {
      if (e) { a = a + 5n; a = a + 2n; }
    } else {
      if (f) { a = a + 1n; a = a * 2n; }
    }`,
    asserts: ["a"],
    ref: (s) => { if (s.g) { if (s.e) { s.a += 5n; s.a += 2n; } } else if (s.f) { s.a += 1n; s.a *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b695879587a51577a63587a635879559376529367587976685a7a75597a75587a587a587a587a587a587a587a577a67577a6358798b76529567587976685a7a75597a75587a587a587a587a587a587a587a577a68587a557a9c77777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b695879587a51577a63587a635879559376529367587976685a7a75597a75587a587a587a587a587a587a587a577a67577a6358798b76529567587976685a7a75597a75587a587a587a587a587a587a587a577a68587a557a9c77777777777777',
    },
  },
  {
    id: 'Z13',
    name: "Z13: a zero-result Z01 nested in an if that does declare results",
    body: `    if (f) {
      if (g) {
        if (e) { x = x + 5n; x = x + 2n; }
      } else {
        if (e) { x = x + 1n; x = x * 2n; }
      }
      y = y + 1n;
    } else {
      z = z + 1n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.f) { if (s.g) { if (s.e) { s.x += 5n; s.x += 2n; } } else if (s.e) { s.x += 1n; s.x *= 2n; } s.y += 1n; } else { s.z += 1n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51587a63577a63577a635553797c9352787c936752797668547a75537a537a7b67577a635153797c9352787c956752797668547a75537a537a7b685153797c93765379537a757b756751787c935279785b7a755a7a757b75687b757b75567a537a7c9c7777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51587a63577a63577a635553797c9352787c936752797668547a75537a537a7b67577a635153797c9352787c956752797668547a75537a537a7b685153797c93765379537a757b7567525279785b7a755a7a757b75687b757b75567a537a7c9c7777777777',
    },
  },
  {
    id: 'Z15',
    name: "Z15 (zero results): the stale x is read only by a later condition",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      if (f) { x = x + 1n; x = x * 2n; }
    }
    if (x > 6n) { y = y + 1n; }`,
    asserts: ["y"],
    ref: (s) => { if (s.g) { if (s.e) { s.x += 5n; s.x += 2n; } } else if (s.f) { s.x += 1n; s.x *= 2n; } if (s.x > 6n) { s.y += 1n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75587a75537a537a7b67577a635153797c9352787c956752797668547a75587a75537a537a7b6856547a7ca0635153797c9367527968537a75557a9c7777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75587a75537a537a7b67577a635153797c9352787c956752797668547a75587a75537a537a7b6856547a7ca0635153797c9367527968537a75557a9c7777777777',
    },
  },
];

/** Correct in every tier before the fix; must emit `now ?? pre`. */
const CONTROLS: Shape[] = [
  {
    id: 'C1',
    name: "C1 (the rewrite the diagnostic recommends): x also assigned directly in the arm",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
      x = x + 0n;
    } else {
      z = z * 2n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g) { if (s.e) { s.x += 5n; s.x += 2n; } } else { s.z *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a7500787c93765479567a567a557a557a557a557a7b757b756752787c955379785b7a757b75687b75537a757b567a537a7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a7500787c93765479567a567a557a557a557a557a7b757b7567525379785b7a757b75687b75537a757b567a537a7c9c777777777777',
    },
  },
  {
    id: 'C2',
    name: "C2: T1 with x never read after the conditional",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      z = z * 2n;
    }`,
    asserts: ["z"],
    ref: (s) => { if (s.g) { if (s.e) { s.x += 5n; s.x += 2n; } } else { s.z *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c93529367527968537a7578537a537a7b6752787c95765a7a7577687c75547a9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c93529367527968537a7578537a537a7b6752765a7a7577687c75547a9c777777777777',
    },
  },
  {
    id: 'C3',
    name: "C3: T1 with a single reassignment in the nested if",
    body: `    if (g) {
      if (e) { x = x + 5n; }
    } else {
      z = z * 2n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g) { if (s.e) { s.x += 5n; } } else { s.z *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9367527968537a7578537a537a7b6752787c95765a7a7577687c75567a537a7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9367527968537a7578537a537a7b6752765a7a7577687c75567a537a7c9c777777777777',
    },
    now: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9367527968537a756e547a547a537a537a6752787c957654795b7a757b7568547a757b757b567a7b7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9367527968537a756e547a547a537a537a67527654795b7a757b7568547a757b757b567a7b7c9c777777777777',
    },
  },
  {
    id: 'C4',
    name: "C4: T1 nested one level deeper (depth 3)",
    body: `    if (g) {
      if (e) { if (f) { x = x + 5n; x = x + 2n; } }
    } else {
      z = z * 2n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g) { if (s.e && s.f) { s.x += 5n; s.x += 2n; } } else { s.z *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a63577a635553797c9352787c936752797668547a75537a537a7b67577a75527968537a7578537a537a7b6752787c95765a7a75597a7577687c75567a537a7c9c7777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a63577a635553797c9352787c936752797668547a75537a537a7b67577a75527968537a7578537a537a7b6752765a7a75597a7577687c75567a537a7c9c7777777777',
    },
    now: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a63577a635553797c9352787c936752797668547a75537a537a7b67577a75527968537a756e547a547a537a537a6752787c957654795b7a755a7a757b7568547a757b757b567a7b7c9c7777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a63577a635553797c9352787c936752797668547a75537a537a7b67577a75527968537a756e547a547a537a537a67527654795b7a755a7a757b7568547a757b757b567a7b7c9c7777777777',
    },
  },
  {
    id: 'C5',
    name: "C5: T1 with an else on the nested if",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; } else { x = x * 2n; x = x + 1n; }
    } else {
      z = z * 2n;
    }`,
    asserts: ["x"],
    ref: (s) => { if (s.g) { if (s.e) { s.x += 5n; s.x += 2n; } else { s.x *= 2n; s.x += 1n; } } else { s.z *= 2n; } },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c93767777675253797c9551787c9376777768537a757b7b766752787c95765a7a7577687c75567a537a7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c93767777675253797c9551787c9376777768537a757b7b766752765a7a7577687c75567a537a7c9c777777777777',
    },
    now: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c93767777675253797c9551787c9376777768537a757b7b7653796752787c957654795b7a757b7568547a757b757b567a7b7c9c777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c93767777675253797c9551787c9376777768537a757b7b76537967527654795b7a757b7568547a757b757b567a7b7c9c777777777777',
    },
  },
  {
    id: 'C6',
    name: 'C6: z reassigned by a loop in a nested arm, and by a nested if in the other arm',
    body: `    if (g) {
      if (f) { assert(y > 0n); } else { for (let i: bigint = 0n; i < 2n; i++) { z = z + z; } }
    } else {
      if (e) { z = z + x; }
      x = x + y;
    }`,
    asserts: ['x', 'z'],
    ref: (s) => { if (s.g) { if (!s.f) s.z *= 4n; } else { if (s.e) s.z += s.x; s.x += s.y; } },
    pre: { off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63577a63007b7ca06967007876937b7577517876937b7577776878577a7567587a63765379936776687752797b9376587a7577687b757c557a7b7c9d7b9c7777', on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63577a63007b7ca06967007876937b7577517876937b7577776878577a7567587a63765379936776687752797b9376587a7577687b757c557a7b7c9d7b9c7777' },
    now: { off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63577a63007b7ca06967007876937b7577517876937b757777686e587a7567587a63765379936776687752797b93765279597a757b75687b757b75557a7b7c9d7b9c7777', on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63577a63007b7ca06967007876937b7577517876937b757777686e587a7567587a63765379936776687752797b93765279597a757b75687b757b75557a7b7c9d7b9c7777' },
  },
];

/**
 * Compiled CORRECTLY before X-0032 (the pre-fix bytes are executed below) and
 * refused by it, because its check asks by name whether the local is read after
 * the conditional and so also counts one assigned afresh before that read.
 */
const OVER_REFUSALS: Shape[] = [
  {
    id: 'O1',
    name: "O1: T1 with x assigned afresh after the conditional before any read",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      z = z * 2n;
    }
    x = 4n;`,
    asserts: ["x"],
    ref: (s) => { if (s.g) { if (s.e) { s.x += 5n; s.x += 2n; } } else { s.z *= 2n; } s.x = 4n; },
    pre: {
      off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a755279547a547a537a537a776752787c95765a7a7577687c7554577a9c77777777777777',
      on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a755279547a547a537a537a776752765a7a7577687c7554577a9c77777777777777',
    },
  },
  {
    id: 'O2',
    name: "O2: Z24 (the zero-result route) with x assigned afresh after the conditional",
    body: `    if (g) {
      if (e) { x = x + 5n; x = x + 2n; }
    } else {
      let w: bigint = 3n;
    }
    x = 4n;`,
    asserts: ["x"],
    ref: (s) => { s.x = 4n; },
    pre: { off: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75537a537a7b6753597a756854587a9c7777777777777777', on: '56797600877c51879b6955797600877c51879b6954797600877c51879b69587a587a51577a63587a635553797c9352787c936752797668547a75537a537a7b6753597a756854587a9c7777777777777777' },
  },
];

/**
 * `x` is dead after the outer `if`, so it is not one of the inner `if`'s
 * results; the outer `if` still merges it (its else arm assigns it) and so
 * reads it. Refused before and after the fix.
 */
const BACKSTOP: Shape = {
  id: 'B1',
  name: 'B1: a dead x that the enclosing if still merges',
  body: `    if (g) {
      if (f) { z = z + 1n; } else { if (e) { x = x + 5n; x = x + 2n; } }
    } else {
      x = y;
    }`,
  asserts: ['z'],
  ref: (s) => { if (s.g) { if (s.f) { s.z += 1n; } else if (s.e) { s.x += 7n; } } else { s.x = s.y; } },
  pre: { off: '', on: '' },
};

const INPUTS: [bigint, bigint][] = [[2n, 3n], [5n, 11n]];
const FLAGS: [boolean, boolean, boolean][] = [];
for (const e of [true, false]) for (const f of [true, false]) for (const g of [true, false]) FLAGS.push([e, f, g]);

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

/**
 * Every disagreement between the script and the source on the grid: for each
 * input and each asserted local, the values in 0..40 the script accepts with
 * the other locals held at their source values, against the one the source
 * computes. Empty when the script executes as the source.
 */
function disagreements(hex: string, s: Shape): string[] {
  const out: string[] = [];
  for (const [a, b] of INPUTS) {
    for (const [e, f, g] of FLAGS) {
      const st: State = { x: a, y: b, z: 1n, a, e, f, g };
      s.ref(st);
      const want: Record<Var, bigint> = { x: st.x, y: st.y, z: st.z, a: st.a };
      const pre = pushNum(a) + pushNum(b) + (e ? '51' : '00') + (f ? '51' : '00') + (g ? '51' : '00');
      for (const v of s.asserts) {
        const got: bigint[] = [];
        for (let n = 0n; n <= 40n; n++) {
          const w = { ...want, [v]: n };
          if (accepts(hex, pre + pushNum(w.x) + pushNum(w.y) + pushNum(w.z) + pushNum(w.a))) got.push(n);
        }
        if (got.length !== 1 || got[0] !== want[v]) {
          out.push(`a=${a} b=${b} e=${e} f=${f} g=${g}: ${v} source ${want[v]}, script accepts [${got.join(',')}]`);
        }
      }
    }
  }
  return out;
}

const DIAG = /conditional reassigns local '[xyza]' only inside a nested conditional|ConditionalReassignsLocalOnlyInNestedConditional/;
const sentence = (v: string) =>
  `conditional reassigns local '${v}' only inside a nested conditional of one arm, so '${v}' ` +
  `is not among the values the conditional merges and its new value would be discarded in ` +
  `favour of an earlier copy. Refusing rather than emit a script that checks the wrong value: ` +
  `also assign '${v}' directly in that arm, after the nested conditional.`;

/** Every tier but Zig prints the identical sentence; Zig's lowerer is an error enum. */
function expectSharedRefusal(tierId: string, diag: string): void {
  expect(diag).toMatch(DIAG);
  expect(diag).not.toMatch(/internal|depth mismatch|Invalid stack depth/i);
  if (tierId === 'zig') return;
  const named = /conditional reassigns local '([xyza])'/.exec(diag)![1]!;
  expect(diag.replace(/\s+/g, ' ')).toContain(sentence(named));
}

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const MODES: { key: 'off' | 'on'; label: string; tier: (t: Tier) => Tier }[] = [
  { key: 'off', label: 'fold OFF', tier: foldOff },
  { key: 'on', label: 'fold ON', tier: (t) => t },
];

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'x0032-nested-if-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
const write = (s: Shape): string => {
  const p = join(dir, `${s.id}.runar.ts`);
  writeFileSync(p, contract(s));
  return p;
};

describe('X-0032 a local reassigned only in a nested conditional is never read stale — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  it('the reference model gives the value the finding quotes for T1', () => {
    const st: State = { x: 2n, y: 3n, z: 1n, a: 2n, e: true, f: false, g: true };
    TRIGGERS[0]!.ref(st);
    expect(st.x).toBe(9n);
  });

  for (const s of TRIGGERS) {
    for (const mode of MODES) {
      it(`${s.id}: the bytes every tier emitted before the fix contradict the source (${mode.label})`, () => {
        expect(disagreements(s.pre[mode.key], s)).not.toEqual([]);
      });
      describe(`trigger: ${s.name} (${mode.label})`, () => {
        for (const tier of TIERS) {
          it(`${tier.id} emits bytes that execute as the source`, () => {
            expect(disagreements(compileHex(mode.tier(tier), write(s)), s)).toEqual([]);
          }, 240_000);
        }
      });
    }
  }

  it('T1 concretely: before the fix (a=2, e=g=true) the script accepted x = 7 and rejected the 9 the source computes', () => {
    expect(disagreements(TRIGGERS[0]!.pre.off, TRIGGERS[0]!)).toContain(
      'a=2 b=3 e=true f=true g=true: x source 9, script accepts [7]',
    );
  });

  for (const s of OVER_REFUSALS) {
    for (const mode of MODES) {
      it(`${s.id}: the bytes every tier emitted before X-0032 execute as the source (${mode.label})`, () => {
        expect(disagreements(s.pre[mode.key], s)).toEqual([]);
      });
      describe(`former over-refusal: ${s.name} (${mode.label})`, () => {
        for (const tier of TIERS) {
          it(`${tier.id} emits bytes that execute as the source`, () => {
            expect(disagreements(compileHex(mode.tier(tier), write(s)), s)).toEqual([]);
          }, 240_000);
        }
      });
    }
  }

  for (const mode of MODES) {
    describe(`backstop: ${BACKSTOP.name} (${mode.label})`, () => {
      for (const tier of TIERS) {
        it(`${tier.id} refuses with the shared diagnostic, or emits bytes that execute as the source`, () => {
          const file = write(BACKSTOP);
          const { verdict, diag } = judge(mode.tier(tier), file);
          if (verdict === 'accepted') {
            expect(disagreements(compileHex(mode.tier(tier), file), BACKSTOP)).toEqual([]);
            return;
          }
          expectSharedRefusal(tier.id, diag);
        }, 240_000);
      }
    });
  }

  for (const s of CONTROLS) {
    for (const mode of MODES) {
      it(`${s.id}: the pinned bytes execute as the source (${mode.label})`, () => {
        expect(disagreements(s.pre[mode.key], s)).toEqual([]);
        if (s.now) expect(disagreements(s.now[mode.key], s)).toEqual([]);
      });
      describe(`control: ${s.name} (${mode.label})`, () => {
        for (const tier of TIERS) {
          it(`${tier.id} emits the pinned bytes`, () => {
            expect(compileHex(mode.tier(tier), write(s))).toBe((s.now ?? s.pre)[mode.key]);
          }, 240_000);
        }
      });
    }
  }
});
