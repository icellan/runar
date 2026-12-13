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

/**
 * #279: a local the loop body rebinds BEFORE reading it (so it is not
 * loop-carried) but that is read AFTER the loop. The final iteration consumed
 * its rebound value at the body's last read, so the post-loop read resolved to
 * the stale pre-loop slot — accepting the wrong value. The #260/#280 shapes
 * (`r2a`, `r2b`) only exposed it: main got them right by accident.
 */
const LOOPS: Record<string, string> = {
  i279: `let v0: bigint = 0n; let v1: bigint = 4n; let v2: bigint = 0n;
    for (let i = 0n; i < 1n; i++) { v0 = 1n; v1 = v0 + v1; }`,
  i279x2: `let v0: bigint = 0n; let v1: bigint = 4n; let v2: bigint = 0n;
    for (let i = 0n; i < 2n; i++) { v0 = v1 + 1n; v2 = v0 + 3n; }`,
  r2a: `let v0: bigint = 1n; let v1: bigint = 2n; let v2: bigint = 3n;
    for (let i = 0n; i < 1n; i++) {
      v2 = 4n; if (n > 8n) { v1 = 5n; } else { v2 = v2 + 3n; } v0 = v2 + v1; v1 = v2 - v0;
    }
    v0 = v1 + 1n;`,
  r2b: `let v0: bigint = 1n; let v1: bigint = 2n; let v2: bigint = 3n;
    if (n > 0n) { for (let i = 0n; i < 1n; i++) { for (let j = 0n; j < 1n; j++) { v0 = 2n; } v1 = v0; } }`,
  condCarried: `let v0: bigint = 0n; let v1: bigint = 4n; let v2: bigint = 0n;
    for (let i = 0n; i < 2n; i++) { if (n > 4n) { v0 = v0 + 1n; } v1 = v0 + v1; }`,
  // Review r3: a loop body's else-less `if` whose arm rebinds a local
  // implicitly READS that local (the untaken path keeps it). Loop liveness
  // ignored that read, so an earlier read consumed the value and the `if`
  // preserved a dead older copy — accepting the wrong value.
  condRebindCarried: `let v0: bigint = 0n; let v1: bigint = 0n; let v2: bigint = 0n;
    v1 = n + 5n;
    for (let i = 0n; i < 2n; i++) { if (n > 4n) { v1 = n; } const w: bigint = v1; v2 = v2 + w; }`,
  condRebindAfterCond: `let v0: bigint = 1n; let v1: bigint = 0n; let v2: bigint = 0n;
    v0 = n - 2n;
    for (let i = 0n; i < 1n; i++) { if (v0 > 2n) { v0 = 7n; } }`,
  condRebindParam: `let v0: bigint = 0n; let v1: bigint = 0n; let v2: bigint = 0n;
    let p: bigint = n + 1n;
    for (let i = 0n; i < 2n; i++) { if (n > 5n) { p = n; } v0 = p + i; }
    v1 = p;`,
  // Review follow-ups: K=3 merged locals, two dead same-named copies, and a
  // reassigned parameter as a merged result (loop-free, #260 path).
  k3: `let v0: bigint = n * 2n; let v1: bigint = n * 3n; let v2: bigint = n * 4n;
    v0 = n + 1n; v1 = n + 2n; v2 = n + 3n;
    if (n > 4n) { v0 = v0 + v1; v1 = v1 + v2; v2 = v2 + v0; } else { v2 = v2 + 1n; }`,
  twoDead: `let v0: bigint = n * 2n; let v1: bigint = n + 1n; let v2: bigint = 0n;
    v0 = n * 3n; v0 = n + 5n;
    if (v1 > 3n) { v0 = v0 + 1n; v1 = v1 + v0; } else { v1 = v1 + 2n; }`,
  param: `let v0: bigint = n * 2n; let v1: bigint = 1n; let v2: bigint = 0n;
    v0 = n + 1n;
    if (n > 4n) { n = n + 10n; v0 = v0 + n; } else { v1 = n; }
    v2 = n;`,
};

describe('#279: a local rebound in a loop body and read after the loop', () => {
  for (const [shape, body] of Object.entries(LOOPS)) {
    it(`${shape}: the compiled script agrees with the source`, () => {
      const source = `import { SmartContract, assert } from 'runar-lang';

class L extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint, e2: bigint) {
    ${body}
    assert(v0 === e0); assert(v1 === e1); assert(v2 === e2);
  }
}
`;
      const evaluate = new Function('n', `${body.replace(/: bigint/g, '')}; return [v0, v1, v2];`) as
        (n: bigint) => [bigint, bigint, bigint];
      for (const disableConstantFolding of [true, false]) {
        const sc = ScriptExecutionContract.fromSource(source, { k: 1n }, 'L.runar.ts', { disableConstantFolding });
        for (const n of [0n, 1n, 5n, 9n]) {
          const [e0, e1, e2] = evaluate(n);
          const tag = `${shape} n=${n} fold=${!disableConstantFolding}`;
          expect(sc.execute('v', [n, e0, e1, e2]).success, `${tag} correct`).toBe(true);
          for (const [w0, w1, w2] of [[e0 + 1n, e1, e2], [e0 - 1n, e1, e2], [e0, e1 + 1n, e2], [e0, e1, e2 + 1n]]) {
            expect(sc.execute('v', [n, w0, w1, w2]).success, `${tag} wrong value accepted`).toBe(false);
          }
        }
      }
    });
  }
});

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
