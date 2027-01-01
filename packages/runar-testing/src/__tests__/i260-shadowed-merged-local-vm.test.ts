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
  i281: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { } else { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }`,
  // Else-less mirrors: compiled correctly before, must stay so.
  m280: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }`,
  m281: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }`,
  // #280 as filed: valid source the compiler refused.
  i280: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (v0 > 4n) { } else { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }`,
  // The same gap with a runtime condition and more laps: a one-lap loop hides
  // a first-lap value, and the other arm must keep the inherited one.
  i280else3: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 7n) { } else { for (let i = 0n; i < 3n; i++) { v0 = i + n; } }`,
  i280then3: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 7n) { for (let i = 0n; i < 3n; i++) { v0 = v0 + 1n; v1 = v0; } } else { assert(n >= 0n); }`,
  // Controls: neighbours of the gap that compiled correctly before the fix.
  i280both: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 7n) { for (let i = 0n; i < 2n; i++) { v0 = v0 + n; } } else { for (let i = 0n; i < 3n; i++) { v1 = v1 + 2n; } }`,
  i280inner: `let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 7n) { if (n > 8n) { for (let i = 0n; i < 2n; i++) { v0 = v0 + n; } } } else { assert(n >= 0n); }`,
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
  // Review r4 P0: a declared-results `if` inside a loop; both arms rebind the
  // result at top level, yet each arm's normalisation block reads it first.
  // Correct on main: this pins a regression an earlier round of THIS fix
  // introduced, not a main bug.
  declaredInLoop: `let v0: bigint = 6n; let v1: bigint = 0n; let v2: bigint = 0n;
    v1 = 5n;
    for (let i = 0n; i < 2n; i++) {
      if (n > 100n) { for (let j = 0n; j < 2n; j++) { v1 = n; } v0 = 2n; }
      v0 = v1;
    }`,
  // Review r4 P1-1: a user local spelled with a leading `__` is an ordinary
  // local, not a compiler temp.
  dunderLocal: `let v0: bigint = 0n; let v1: bigint = 0n; let v2: bigint = 0n;
    let __q: bigint = 0n; __q = n + 5n;
    for (let i = 0n; i < 2n; i++) { if (n > 4n) { __q = n; } const w: bigint = __q; v0 = w; }`,
  // Review follow-ups: K=3 merged locals, two dead same-named copies, and a
  // reassigned parameter as a merged result (loop-free, #260 path).
  k3: `let v0: bigint = n * 2n; let v1: bigint = n * 3n; let v2: bigint = n * 4n;
    v0 = n + 1n; v1 = n + 2n; v2 = n + 3n;
    if (n > 4n) { v0 = v0 + v1; v1 = v1 + v2; v2 = v2 + v0; } else { v2 = v2 + 1n; }`,
  twoDead: `let v0: bigint = n * 2n; let v1: bigint = n + 1n; let v2: bigint = 0n;
    v0 = n * 3n; v0 = n + 5n;
    if (v1 > 3n) { v0 = v0 + 1n; v1 = v1 + v0; } else { v1 = v1 + 2n; }`,
  // Review r5: a self-assignment in a loop body is the same value, not a new
  // one. Correct on main; must not be refused by the superseded-read guard.
  selfAssign: `let v0: bigint = n + 6n; let v1: bigint = 0n; let v2: bigint = 0n;
    for (let i = 0n; i < 2n; i++) { v0 = v0; const w: bigint = v0 + i; v1 = v1 + w; }`,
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
      const evaluate = new Function('n', 'assert', `${body.replace(/: bigint/g, '')}; return [v0, v1];`) as
        (n: bigint, assert: (ok: boolean) => void) => [bigint, bigint];
      const tc = TestContract.fromSource(source, { k: 1n }, 'N.runar.ts');
      for (const disableConstantFolding of [true, false]) {
        const sc = ScriptExecutionContract.fromSource(source, { k: 1n }, 'N.runar.ts', { disableConstantFolding });
        for (const n of [0n, 1n, 7n, 8n, 9n, 10n, 11n]) {
          const [e0, e1] = evaluate(n, (ok) => { if (!ok) throw new Error('assert'); });
          const tag = `${shape} n=${n} fold=${!disableConstantFolding}`;
          expect(tc.call('v', { n, e0, e1 }).success, `${tag} source`).toBe(true);
          expect(sc.execute('v', [n, e0, e1]).success, `${tag} script`).toBe(true);
          expect(sc.execute('v', [n, e0 + 1n, e1]).success, `${tag} wrong e0`).toBe(false);
          expect(sc.execute('v', [n, e0, e1 + 1n]).success, `${tag} wrong e1`).toBe(false);
        }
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

/**
 * A reassigned METHOD PARAMETER carried through a loop (review r3/r4 asked for
 * a real parameter, not a local named `p`): K1-param and B1. `k1Param` fails
 * on main. `b1` is correct on main and guards against this fix breaking it.
 */
describe('#279: a reassigned method parameter through a loop', () => {
  const PARAM: Record<string, { body: string; ev: (n: bigint, p: bigint) => bigint }> = {
    k1Param: {
      body: `p = p + 1n; for (let i = 0n; i < 2n; i++) { if (n > 5n) { p = n; } const t: bigint = p + i; }`,
      ev: (n, p) => { p = p + 1n; for (let i = 0n; i < 2n; i++) { if (n > 5n) { p = n; } } return p; },
    },
    b1: {
      body: `for (let i = 0n; i < 2n; i++) { if (n > 4n) { p = p + n; } const t: bigint = p; }`,
      ev: (n, p) => { for (let i = 0n; i < 2n; i++) { if (n > 4n) { p = p + n; } } return p; },
    },
  };
  for (const [shape, { body, ev }] of Object.entries(PARAM)) {
    it(`${shape}: the compiled script agrees with the source, and the original p is rejected`, () => {
      const source = `import { SmartContract, assert } from 'runar-lang';

class P extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, p: bigint, e: bigint) {
    ${body}
    assert(p === e);
  }
}
`;
      for (const disableConstantFolding of [true, false]) {
        const sc = ScriptExecutionContract.fromSource(source, { k: 1n }, 'P.runar.ts', { disableConstantFolding });
        for (const [n, p] of [[0n, 3n], [4n, 8n], [7n, 1n], [9n, 6n]] as const) {
          const e = ev(n, p);
          expect(sc.execute('v', [n, p, e]).success, `${shape} n=${n} p=${p} correct`).toBe(true);
          for (const w of [e + 1n, e - 1n, p, p + 1n].filter((x) => x !== e)) {
            expect(sc.execute('v', [n, p, w]).success, `${shape} n=${n} p=${p} wrong ${w}`).toBe(false);
          }
        }
      }
    });
  }
});

/**
 * #283: an else-less `if` in a nested position of a loop body implicitly reads
 * the local its arm rebinds. An earlier read in the same loop used to consume
 * the value, and the script accepted the stale one.
 */
describe('#283: a local rebound by an if in a nested position of a loop body', () => {
  const SHAPES_283: Record<string, { body: string; ev: (n: bigint) => bigint }> = {
    nestRead: {
      body: `let v0: bigint = 1n; v0 = n - 2n;
      for (let i = 0n; i < 1n; i++) { const w: bigint = v0 + 0n; for (let j = 0n; j < 1n; j++) { if (n > 100n) { v0 = 7n; } } }`,
      ev: (n) => (n > 100n ? 7n : n - 2n),
    },
    nestSib: {
      body: `let v0: bigint = 1n; v0 = n - 2n;
      for (let i = 0n; i < 1n; i++) { for (let j = 0n; j < 1n; j++) { const w: bigint = v0; } for (let k = 0n; k < 1n; k++) { if (n > 4n) { v0 = 7n; } } }`,
      ev: (n) => (n > 4n ? 7n : n - 2n),
    },
    armRead: {
      body: `let v0: bigint = 1n; v0 = n - 2n;
      for (let i = 0n; i < 1n; i++) { if (n > 2n) { const w: bigint = v0 + 1n; if (n > 4n) { v0 = 7n; } } }`,
      ev: (n) => (n > 4n ? 7n : n - 2n),
    },
    condReb: {
      body: `let v0: bigint = n - 2n;
      for (let i = 0n; i < 2n; i++) { if (n > 2n) { v0 = v0 + 1n; if (v0 > 5n) { v0 = 0n; } } }`,
      ev: (n) => {
        let v0 = n - 2n;
        for (let i = 0; i < 2; i++) { if (n > 2n) { v0 = v0 + 1n; if (v0 > 5n) { v0 = 0n; } } }
        return v0;
      },
    },
  };
  for (const [shape, { body, ev }] of Object.entries(SHAPES_283)) {
    it(`${shape}: the compiled script accepts only the source value`, () => {
      const source = `import { SmartContract, assert } from 'runar-lang';

class G extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint) {
    ${body}
    assert(v0 === e0);
  }
}
`;
      for (const disableConstantFolding of [true, false]) {
        const sc = ScriptExecutionContract.fromSource(source, { k: 1n }, 'G.runar.ts', { disableConstantFolding });
        for (const n of [0n, 2n, 3n, 4n, 5n, 6n, 7n, 101n]) {
          const want = ev(n);
          expect(sc.execute('v', [n, want]).success, `${shape} n=${n} correct`).toBe(true);
          for (let e = -3n; e <= 10n; e++) {
            if (e !== want) expect(sc.execute('v', [n, e]).success, `${shape} n=${n} wrong ${e}`).toBe(false);
          }
        }
      }
    });
  }
});

/**
 * Review r5 P1-1 (pre-existing on main): an inlined private helper whose local
 * or parameter shares a name with a caller local. The helper's dead older
 * binding stayed on the stack under that name after the call returned, so the
 * caller's next read resolved to it — accepting a wrong value, or (H5) making
 * the script unspendable for every valid input.
 */
describe('#260 family: a helper local named like a caller local does not leak past the call', () => {
  const F1 = {
    helper: `private f(a: bigint): bigint { let x: bigint = a; x = x + 1n; return x * 2n; }`,
    js: (a: bigint): bigint => { let x = a; x = x + 1n; return x * 2n; },
  };
  const F2 = {
    helper: `private f(x: bigint): bigint { x = x + 1n; if (x > 5n) { x = x * 2n; } return x; }`,
    js: (x: bigint): bigint => { x = x + 1n; if (x > 5n) { x = x * 2n; } return x; },
  };
  const F4 = {
    helper: `private f(a: bigint): bigint { let x: bigint = a; for (let j = 0n; j < 2n; j++) { if (a > 3n) { x = x + j; } } return x; }`,
    js: (a: bigint): bigint => { let x = a; for (let j = 0n; j < 2n; j++) { if (a > 3n) { x = x + j; } } return x; },
  };
  const FA = {
    helper: `private f(a: bigint): bigint { a = a + 1n; if (a > 5n) { a = a * 2n; } return a; }`,
    js: (a: bigint): bigint => { a = a + 1n; if (a > 5n) { a = a * 2n; } return a; },
  };
  type Fn = (a: bigint) => bigint;
  const CASES: Record<string, { helper: string; body: string; out: string; ev: (n: bigint, p: bigint, f: Fn) => bigint; f: Fn }> = {
    localCollide: {
      ...F1, f: F1.js, out: 'x',
      body: `let x: bigint = p + 3n; const r: bigint = this.f(n); x = x + r;`,
      ev: (n, p, f) => p + 3n + f(n),
    },
    paramShadow: {
      ...FA, f: FA.js, out: 'a',
      body: `let a: bigint = p; a = a + 1n; const r: bigint = this.f(n); a = a + r;`,
      ev: (n, p, f) => p + 1n + f(n),
    },
    inLoop: {
      ...F1, f: F1.js, out: 'x',
      body: `let x: bigint = p + 3n; for (let i = 0n; i < 2n; i++) { const r: bigint = this.f(n + i); x = x + r; }`,
      ev: (n, p, f) => p + 3n + f(n) + f(n + 1n),
    },
    inArm: {
      ...F1, f: F1.js, out: 'x',
      body: `let x: bigint = p + 3n; if (n > 2n) { const r: bigint = this.f(n); x = x + r; }`,
      ev: (n, p, f) => p + 3n + (n > 2n ? f(n) : 0n),
    },
    readAfterIf: {
      ...F1, f: F1.js, out: 'q',
      body: `let x: bigint = p + 3n; let q: bigint = 0n; if (n > 2n) { q = this.f(n); } q = q + x;`,
      ev: (n, p, f) => (n > 2n ? f(n) : 0n) + p + 3n,
    },
    helperParamNamedLikeLocal: {
      ...F2, f: F2.js, out: 'x',
      body: `let x: bigint = p; const r: bigint = this.f(n); x = x + r;`,
      ev: (n, p, f) => p + f(n),
    },
    // Nested helpers: g's inner call parks and restores the caller's `a`
    // while f's parameter `a` is live. Unspendable on main; the scope exit
    // must not mistake the parked caller slot for one of g's own.
    nestedHelpers: {
      helper: `private f(a: bigint): bigint { a = a + 1n; return a * 3n; }
  private g(b: bigint): bigint { const c: bigint = this.f(b); return c + 1n; }`,
      f: (b) => (b + 1n) * 3n + 1n, out: 'a',
      body: `let a: bigint = p + 2n; const r: bigint = this.g(n); a = a + r;`,
      ev: (n, p, f) => p + 2n + f(n),
    },
    // An argument passed to a parameter of the same name, rebound inside.
    // Correct on main; guards the two-phase parameter binding.
    sameNameArg: {
      helper: `private f(x: bigint): bigint { x = x + 1n; return x * 2n; }`,
      f: (x) => (x + 1n) * 2n, out: 'x',
      body: `let x: bigint = p + n; const r: bigint = this.f(x); x = x + r;`,
      ev: (n, p, f) => p + n + f(p + n),
    },
    // A later argument spelling an EARLIER parameter's name: binding the
    // parameters one at a time made `v1` (2nd argument) resolve to the helper's
    // own parameter `v1` (= 1n). Accept-wrong on main.
    argSpellsEarlierParam: {
      helper: `private f(v1: bigint, v0: bigint): bigint { for (let k = 0n; k < 2n; k++) { if (v0 > k) { v1 = v1 + k; } } return v1; }`,
      f: (v0) => { let v1 = 1n; for (let k = 0n; k < 2n; k++) { if (v0 > k) { v1 = v1 + k; } } return v1; }, out: 'v0',
      body: `let v0: bigint = 1n; let v1: bigint = p + 1n; v1 = this.f(1n, v1); v0 = v1 + n;`,
      ev: (n, p, f) => f(p + 1n) + n,
    },
    // Correct on main (the helper's loop consumes its leftover); a guard.
    helperLoop: {
      ...F4, f: F4.js, out: 'x',
      body: `let x: bigint = p; x = x + 1n; const r: bigint = this.f(n); x = x + r;`,
      ev: (n, p, f) => p + 1n + f(n),
    },
  };
  for (const [shape, { helper, body, out, ev, f }] of Object.entries(CASES)) {
    it(`${shape}: the compiled script agrees with the source`, () => {
      const source = `import { SmartContract, assert } from 'runar-lang';

class H extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  ${helper}
  public v(n: bigint, p: bigint, e: bigint) {
    ${body}
    assert(${out} === e);
  }
}
`;
      const tc = TestContract.fromSource(source, { k: 1n }, 'H.runar.ts');
      for (const disableConstantFolding of [true, false]) {
        const sc = ScriptExecutionContract.fromSource(source, { k: 1n }, 'H.runar.ts', { disableConstantFolding });
        for (const [n, p] of [[0n, 3n], [3n, 1n], [4n, 8n], [7n, 1n], [200n, 6n]] as const) {
          const e = ev(n, p, f);
          const tag = `${shape} n=${n} p=${p} fold=${!disableConstantFolding}`;
          expect(tc.call('v', { n, p, e }).success, `${tag} source`).toBe(true);
          expect(sc.execute('v', [n, p, e]).success, `${tag} correct`).toBe(true);
          for (const w of [e + 1n, e - 1n, 2n]) {
            if (w === e) continue;
            expect(sc.execute('v', [n, p, w]).success, `${tag} wrong ${w}`).toBe(false);
          }
        }
      }
    });
  }
});

/**
 * #284 / N-264: a chain of helpers that each reuse the caller's names `x` and
 * `r`, with a value that differs at every level (N-264's own chain passes `x`
 * through unchanged, so a read of the wrong slot is invisible there). The
 * caller's `r` survives the call and is combined with the result; the callee
 * leaves a dead `r` behind. Unspendable on main from depth 2.
 */
describe('#284: a value-distinct helper chain reusing the caller\'s names', () => {
  function chain(d: number, k: number): string {
    const body = (i: number) => `    let r: bigint = x * 2n + ${i}n; r = r + 1n;\n`
      + Array.from({ length: k }, (_, j) => `    if (x > ${j}n) {\n`).join('')
      + `    r = this.m${i + 1}(x + 1n) + r + x;\n` + '    }\n'.repeat(k) + '    return r - x;\n';
    const ms = Array.from({ length: d }, (_, i) => `  private m${i}(x: bigint): bigint {\n${body(i)}  }\n`).join('');
    return `import { SmartContract, assert } from 'runar-lang';
class P extends SmartContract {
  readonly t: bigint;
  constructor(t: bigint) { super(t); this.t = t; }
${ms}  private m${d}(x: bigint): bigint { return x * 3n; }
  public verify(a: bigint, e: bigint) { assert(this.m0(a) === e); }
}
`;
  }
  function evaluate(d: number, k: number, a: bigint): bigint {
    const rec = (i: number, x: bigint): bigint => {
      if (i === d) return x * 3n;
      let r = x * 2n + BigInt(i); r = r + 1n;
      let taken = true;
      for (let j = 0; j < k; j++) if (!(x > BigInt(j))) taken = false;
      if (taken) r = rec(i + 1, x + 1n) + r + x;
      return r - x;
    };
    return rec(0, a);
  }
  for (const [d, k] of [[2, 1], [3, 1], [4, 2]] as const) {
    it(`d=${d} k=${k}: the compiled script agrees with the source`, () => {
      const source = chain(d, k);
      for (const disableConstantFolding of [true, false]) {
        const sc = ScriptExecutionContract.fromSource(source, { t: 1n }, 'P.runar.ts', { disableConstantFolding });
        for (const a of [-3n, 0n, 1n, 2n, 7n]) {
          const e = evaluate(d, k, a);
          const tag = `d=${d} k=${k} a=${a} fold=${!disableConstantFolding}`;
          expect(sc.execute('verify', [a, e]).success, `${tag} correct`).toBe(true);
          expect(sc.execute('verify', [a, e + 1n]).success, `${tag} wrong`).toBe(false);
        }
      }
    });
  }
});
