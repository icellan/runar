import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

/**
 * X-0004 / X-0005 — an inlined private helper's names shared with live
 * slots of its caller.
 *
 * Slots are looked up by name, shallowest first, and the helper's body used
 * to be lowered in the caller's namespace: a helper slot left under its name
 * (an unread parameter or local) answered the caller's later read, and a
 * helper local declared in an `if` arm was merged as a rebind of the caller's
 * slot and consumed it. The fix in `05-stack-lower.ts` (`hideCallerSlots`)
 * hides the caller's slots of those names while the body is lowered.
 *
 * What this proves (TS reference, fold ON and OFF): each colliding contract
 * compiles to exactly the bytes of the same contract with the helper's name
 * changed to a fresh one, and those bytes are the ones pinned below. The
 * pre-fix bytes are pinned as `PRE_FIX` so the test shows what moved.
 * NO_COLLISION pins the bytes of a contract with no source-name
 * collision whose helper temporaries are live across a second call (an
 * earlier version of this fix renamed the second call's result away there). Three
 * pins moved when a call stopped leaving copies of the caller's later locals.
 * Execution on `@bsv/sdk` and the other six tiers are covered by
 * `conformance/negatives/x0004-inlined-helper-slot-shadow-parity.test.ts`.
 * What it does NOT prove: other source formats, stateful contracts.
 */
const contract = (name: string, helper: string, method: string) => `
import { SmartContract, assert } from 'runar-lang';

class ${name} extends SmartContract {
  constructor() { super(); }
${helper}
${method}
}
`;

const CASES = [
  {
    name: 'P1a: unread helper parameter vs a caller local',
    helper: (v: string) => `  private h(${v}: bigint, n: bigint): boolean { return n == 1n; }`,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a + 1n;
    assert(this.h(a, b));
    assert(i == ex);
  }`,
    hex: '52798b537a537a519d7b7b7c9c77',
    PRE_FIX: '52798b537a537a519d7b9c77',
  },
  {
    name: 'P1b: unread helper parameter vs a caller parameter',
    helper: (v: string) => `  private h(${v}: bigint, n: bigint): boolean { return n == 1n; }`,
    method: `  public m(i: bigint, b: bigint, ex: bigint) {
    assert(this.h(b, b));
    assert(i == ex);
  }`,
    hex: '787b519d7b7b9c77',
    PRE_FIX: '787b519d7c9c77',
  },
  {
    name: 'X5: unread helper local vs a caller loop variable',
    helper: (v: string) => `  private h(n: bigint): bigint {
    let ${v} = n + 1n;
    return n;
  }`,
    method: `  public m(x: bigint, ex: bigint) {
    let acc = x;
    for (let i = 0n; i < 2n; i++) { acc = acc + this.h(x) + i; }
    assert(acc == ex + 1n);
  }`,
    hex: '78005379768b7c537a7c937b9351547a768b7c537a7c937b93537a8b9c7777',
    PRE_FIX: '78005379768b7c537a7c937c93767b7551547a768b7c537a7c937c93767b75537a8b9c7777',
  },
  {
    name: 'ArmLocal: helper local declared in an if arm vs a caller local',
    helper: (v: string) =>
      `  private f(n: bigint): bigint { if (n > 0n) { let ${v}: bigint = n + 1n; } return n; }`,
    method: `  public m(a: bigint, b: bigint, ex: bigint) {
    let i: bigint = a + 1n;
    let r: bigint = this.f(b);
    assert(i + r == ex);
  }`,
    hex: '7b8b7b7600a063768b6700687c7b7c937b9c77',
    PRE_FIX: '7b8b7b7600a063768b6778687b757c767b7c937b9c77',
  },
];

const NO_COLLISION = {
  src: contract(
    'C',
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
  on: '0000516300675168520051630067516852577a9c77777777777777',
  off: '00000091630067008b6852000091630067008b6852577a9c77777777777777',
};

function hexOf(src: string, disableConstantFolding: boolean): string {
  const r = compile(src, { fileName: 'C.runar.ts', disableConstantFolding });
  expect(r.success, r.diagnostics.map((d) => d.message).join('\n')).toBe(true);
  return r.scriptHex!;
}

describe('X-0004/X-0005: inlined helper residue named like a caller slot', () => {
  for (const c of CASES) {
    for (const fold of [true, false]) {
      it(`${c.name} (fold ${fold ? 'ON' : 'OFF'}) compiles to its renamed form's bytes`, () => {
        const renamed = hexOf(contract('C', c.helper('zq'), c.method), !fold);
        const colliding = hexOf(contract('C', c.helper('i'), c.method), !fold);
        expect(renamed).toBe(c.hex);
        expect(colliding).not.toBe(c.PRE_FIX);
        expect(colliding).toBe(renamed);
      });
    }
  }
  for (const fold of [true, false]) {
    it(`a contract with no source-name collision compiles to its pinned bytes (fold ${fold ? 'ON' : 'OFF'})`, () => {
      expect(hexOf(NO_COLLISION.src, !fold)).toBe(fold ? NO_COLLISION.on : NO_COLLISION.off);
    });
  }
});
