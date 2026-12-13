import { describe, it, expect } from 'vitest';
import { TestContract } from '../test-contract.js';
import { ScriptExecutionContract } from '../script-execution.js';

/**
 * #260 — a branch-merged local whose OLDER binding is still on the stack read
 * that older value after the `if`.
 *
 *     let s: ByteString = '30';               // s0, dead once rebound
 *     let m: bigint = n / 10n;
 *     s = num2bin(48n + (n % 10n), 1n);        // s1
 *     if (m > 0n) { s = cat(..., s); m = m / 10n; }
 *     assert(s === expected);
 *
 * The parent holds `s` twice (s0 beneath s1); only the shallowest is ever read.
 * After OP_ENDIF the declared-results reconcile drops the stale `m` and `s1`
 * and then runs the #149 sink, which rolls the result block back under the
 * slots it "crossed". `sinkBelow` was the largest crossing measured at each
 * removal, so it counted `s1` — a slot removed a moment later — and, in the
 * `m`-first shape, the dead `s0` that genuinely sat between the stale slots.
 * Either way the sink lifted `s0` ABOVE the result, where it shadowed it by
 * name, and `assert(s === expected)` compared against the literal.
 *
 * The fix restores the parent's pre-`if` layout slot for slot — each stale
 * slot replaced in place by its result — so a same-named dead slot keeps its
 * place beneath the live one. Every assertion here runs the COMPILED script
 * and compares it against `TestContract`, the source semantics.
 */

const FILE = 'I260.runar.ts';

function contract(body: string): string {
  return `import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

class I260 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, expected: ByteString) {
${body}
    assert(s === expected);
  }
}
`;
}

const DIGIT = `num2bin(48n + (n % 10n), 1n)`;
const STEP = `s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n;`;

const SHAPES: Record<string, string> = {
  // The filed reproducer: literal init, rebind, 19-iteration loop over an `if`.
  issue: `    let s: ByteString = '30';
    let m: bigint = n / 10n;
    s = ${DIGIT};
    for (let i = 0n; i < 19n; i++) { if (m > 0n) { ${STEP} } }`,
  // Minimal: one `if`, no loop.
  oneIf: `    let s: ByteString = '30';
    let m: bigint = n / 10n;
    s = ${DIGIT};
    if (m > 0n) { ${STEP} }`,
  // The dead slot sits BETWEEN the two stale slots (m bound first).
  mFirst: `    let m: bigint = n / 10n;
    let s: ByteString = '30';
    s = ${DIGIT};
    if (m > 0n) { ${STEP} }`,
  // The same `if` nested in an outer `if` with no else.
  nested: `    let s: ByteString = '30';
    let m: bigint = n / 10n;
    s = ${DIGIT};
    if (n > 1n) { if (m > 0n) { ${STEP} } }`,
  // Nested, m-first, outer `if` WITH an else.
  nestedElse: `    let m: bigint = n / 10n;
    let s: ByteString = '30';
    s = ${DIGIT};
    if (n > 1n) { if (m > 0n) { ${STEP} } } else { m = m + 0n; }`,
  // Both arms rebind.
  ifElse: `    let s: ByteString = '30';
    let m: bigint = n / 10n;
    s = ${DIGIT};
    if (m > 0n) { ${STEP} } else { s = cat(s, ''); m = m + 0n; }`,
};

function decimal(n: bigint): string {
  return Buffer.from(n.toString()).toString('hex');
}

/**
 * #280 / #281, and the regression the first #260 fix exposed: an outer `if`
 * must declare a local that an arm rebinds only INSIDE a nested `if` or loop.
 * Before, it saw only the arm's direct bindings, so the outer reconcile kept a
 * dead copy of the local; the old #149 sink happened to mask that for `p1`.
 */
const NESTED: Record<string, string> = {
  p1: `let v0: bigint = 4n; let v1: bigint = 1n;
    if (n > 7n) {
      if (n > 8n) { v0 = 1n; v0 = 2n; }
      if (n > 9n) { } else { v1 = 1n; v0 = 1n; }
    } else { v1 = 5n; }`,
  i280: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (v0 > 4n) { } else { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }`,
  i281: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { } else { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }`,
  // Else-less mirrors: compiled correctly before, must stay so.
  m280: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }`,
  m281: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }`,
};

describe('#280/#281: an outer if declares locals rebound in nested arms and loops', () => {
  for (const [shape, body] of Object.entries(NESTED)) {
    it(`${shape}: the compiled script agrees with the source`, () => {
      const source = `import { SmartContract, assert } from 'runar-lang';

class N extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    ${body}
    assert(v0 === e0); assert(v1 === e1);
  }
}
`;
      const evaluate = new Function('n', `${body.replace(/: bigint/g, '')}; return [v0, v1];`) as
        (n: bigint) => [bigint, bigint];
      const tc = TestContract.fromSource(source, { k: 1n }, 'N.runar.ts');
      const sc = ScriptExecutionContract.fromSource(source, { k: 1n }, 'N.runar.ts');
      for (const n of [0n, 1n, 7n, 8n, 9n, 10n, 11n]) {
        const [e0, e1] = evaluate(n);
        expect(tc.call('v', { n, e0, e1 }).success, `${shape} n=${n} source`).toBe(true);
        expect(sc.execute('v', [n, e0, e1]).success, `${shape} n=${n} script`).toBe(true);
        expect(sc.execute('v', [n, e0 + 1n, e1]).success, `${shape} n=${n} wrong e0`).toBe(false);
      }
    });
  }
});

describe('#260: a branch-merged local over an older same-named slot', () => {
  for (const [shape, body] of Object.entries(SHAPES)) {
    it(`${shape}: the compiled script agrees with the source`, () => {
      const source = contract(body);
      const tc = TestContract.fromSource(source, { k: 1n }, FILE);
      const sc = ScriptExecutionContract.fromSource(source, { k: 1n }, FILE);
      // Single-digit inputs only for the shapes with one `if` step.
      const inputs = shape === 'issue' ? [0n, 7n, 42n, 995n, 1000n, 123456n] : [0n, 7n, 42n, 99n];
      for (const n of inputs) {
        const want = shape === 'issue' || n < 100n ? decimal(n) : '';
        // Correct digits are accepted by both.
        expect(tc.call('v', { n, expected: want }).success, `${shape} n=${n} source`).toBe(true);
        expect(sc.execute('v', [n, want]).success, `${shape} n=${n} script`).toBe(true);
        // The stale literal is rejected by both (n=0 legitimately IS '30').
        if (n !== 0n) {
          expect(sc.execute('v', [n, '30']).success, `${shape} n=${n} stale`).toBe(false);
        }
      }
    });
  }
});
