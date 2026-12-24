import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';
import { ScriptVM } from 'runar-testing';

import { buildSourceTiers, compileHex, judge, type Tier } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0131 (AG-BUG-037, item 3): a `return` in the middle of a private helper
// ---------------------------------------------------------------------------
//
// The finding: a `return` that is not the last statement of a private helper
// does not exit; the statements after it still run and a later `return`
// replaces its value. It was measured at dbcc4269f. F-0040 (f7eb87719, later
// on this branch) made every tier's type checker refuse every `return` that
// the ANF lowerer does not turn into a real exit, and kept the one shape the
// lowerer does rewrite, the guard `if (c) { ...; return x; } rest` (rest
// becomes the else arm).
//
// The defect that was still live at 3c110f03b, in all seven tiers, byte for
// byte: an if arm whose ONLY statement is `return r`, with `r` a local
// declared before the `if`, carried no value. Each tier's ANF lowering adds a
// `load_const "@ref:r"` so the returned value is the arm's last binding, but
// skipped it when the arm had no bindings yet; `r` itself emits nothing. The
// helper then silently returned another value (0 in every measured case), so
// the script accepted a value the source never computes. It hit the guard
// form (`if (c) { return r; } rest`), nested guards, and tail if/else arms
// alike. The fix emits the load in an empty context too, in all seven tiers.
//
// This file is the executed, seven-tier check over the matrix of return
// shapes the F-0131 dispatcher asked for:
//   (a) a guard followed by trailing code and a final return
//   (b) returns in both arms of an if/else, then trailing code
//   (c) a return inside a for body
//   (d) a tail return (and returns in the arms of a final if/else)
//   (e) trailing code with a side effect the early path must not run: an
//       assert that fails on that path (value helper and void helper)
//   (f) a guard helper inlined twice
//   (g) nested helper calls, each with an early return
//   (h) else-if chains
// plus the empty-arm `return <outer local>` shapes above.

// For every ACCEPTED shape, every available tier's real `source -> hex` CLI
// must emit the same bytes, and the script, run on ScriptVM (@bsv/sdk
// `Spend`), must accept exactly the value the source computes with real
// early exit (the helper bodies are plain BigInt code, run here as JavaScript
// where `return` does exit) and reject that value plus one, for every
// (a, b) in {0,1,2}^2. Where the source fails an assert on a path, the script
// must reject every candidate value on it.
//
// Every accepted spend must also leave a clean stack (one item, empty alt
// stack).
//
// For every REFUSED shape, every tier must refuse with F-0040's sentence (the
// shape is then not silently compiled with last-return-wins semantics).
//
// What it does NOT prove: the eight non-TS source formats (F-0040's
// conformance/negatives/f0040-non-tail-return.test.ts covers its shapes on all
// nine; the F-0131 fix is in ANF lowering, after every parser, and a .runar.rs
// tail-expression and a .runar.py guard of the same shape were checked by hand
// to give the same bytes in all seven tiers); constant folding disabled (the
// CLIs fold by default; the TS stateful test below runs both modes);
// stateful helpers (executed in the TS tier only, by
// packages/runar-testing/src/__tests__/f0131-helper-early-return-vm.test.ts);
// addOutput after a guard (compiles to the same bytes in all seven tiers, by
// hand; not executed); a property returned from an empty arm (`return
// this.k`, correct before and after in TS, not in this file because the CLIs
// take no constructor arguments);
// the explicit-empty-else guard split between ts/rust and the other five
// (R-298, pinned by the F-0040 gate, a user decision).

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0131-helper-return-'));
const SPAWN_TIMEOUT = 240_000;

const F0040 =
  /this `return` is not the last statement executed on its path\. Rúnar has no early exit/;

/**
 * A shape: the private helpers (`h` is the one the method calls; others may be
 * called by `h`), and the expression the public method checks against `e`.
 * `void` helpers are called as a statement before the check.
 */
interface Shape {
  helpers: Record<string, { ret: 'bigint' | 'void'; body: string }>;
  /** Statements run before the check (void helper calls). */
  pre?: string;
  /** The checked value. */
  value: string;
}

const H = (body: string): Shape['helpers'] => ({ h: { ret: 'bigint', body } });

/** Accepted: lowered with real early exit in every tier. */
const ACCEPTED: Record<string, Shape> = {
  // (a)
  GuardThenTrailing: {
    helpers: H('if (a === 1n) { return 10n; } let y = b * 2n; return y + 1n;'),
    value: 'this.h(a, b)',
  },
  // The F-0131 defect: an arm whose only statement is `return <outer local>`
  // carried no value. Wrong in all seven tiers at 3c110f03b (see the header).
  GuardReturnsOuterLocal: {
    helpers: H('let r = a + 1n; if (b === 1n) { return r; } return r + 100n;'),
    value: 'this.h(a, b)',
  },
  GuardReturnsOuterLocalThenTrailing: {
    helpers: H('let r = a * 2n + 1n; if (b === 1n) { return r; } let y = r + b; assert(y < 9n); return y * 10n;'),
    value: 'this.h(a, b)',
  },
  NestedGuardReturnsOuterLocal: {
    helpers: H('let r = a + 1n; if (b !== 0n) { if (b === 1n) { return r; } return 60n; } return 70n;'),
    value: 'this.h(a, b)',
  },
  VoidCallerThenGuardLocal: {
    helpers: {
      h: { ret: 'bigint', body: 'let r = a + b; if (a === 2n) { return r; } this.v(a, b); return r * 7n;' },
      v: { ret: 'void', body: 'if (b === 2n) { return; } assert(a < 2n);' },
    },
    value: 'this.h(a, b)',
  },
  // (c) control: a loop before a guard is fine
  // (f) and (g) on the fixed defect: the empty-arm return inlined twice,
  // nested, and two guards returning the same outer local.
  EmptyArmLocalInlinedTwice: {
    helpers: H('let r = a * 3n + b; if (b === 1n) { return r; } return r + 40n;'),
    value: 'this.h(a, b) * 1000n + this.h(b, a)',
  },
  EmptyArmLocalHoldsNestedResult: {
    helpers: {
      h: { ret: 'bigint', body: 'let r = this.g(a, b) + 1n; if (a === 2n) { return r; } return r * 5n;' },
      g: { ret: 'bigint', body: 'let q = a + b * 2n; if (b === 0n) { return q; } return q + 30n;' },
    },
    value: 'this.h(a, b)',
  },
  TwoGuardsSameOuterLocal: {
    helpers: H('let r = a + 7n; if (b === 1n) { return r; } if (b === 2n) { return r; } return r + 100n;'),
    value: 'this.h(a, b)',
  },
  // Review F-0131 (2): the guard form of a trailing `return r`. At HEAD it
  // returned 0 on 12 of 16 inputs.
  GuardThenTrailingReturnsOuterLocal: {
    helpers: H('let r = a + 1n; if (b === 1n) { return 50n; } return r;'),
    value: 'this.h(a, b)',
  },
  // Review F-0131 (3): a branch-merged local (the ref is a local alias)
  // returned from an empty arm.
  GuardReturnsBranchMergedLocal: {
    helpers: H('let r = a; if (b === 1n) { r = r + 5n; } if (a === 2n) { return r; } return r + 100n;'),
    value: 'this.h(a, b)',
  },
  // ... and the same defect after a loop (the loop is not the cause).
  LoopThenGuard: {
    helpers: H('let r = 0n; for (let i = 0n; i < 3n; i++) { r = r + a; } if (b === 1n) { return r; } return r + 100n;'),
    value: 'this.h(a, b)',
  },
  // (d)
  TailOnly: { helpers: H('return a * 3n + b;'), value: 'this.h(a, b)' },
  TailIfElse: {
    helpers: H('if (a === 1n) { return 1n; } else { return 2n + b; }'),
    value: 'this.h(a, b)',
  },
  // ... and in a TAIL if/else: the defect is not specific to mid-block returns.
  TailIfElseReturnsOuterLocal: {
    helpers: H('let r = a + 1n; if (b === 1n) { return r; } else { return r + 100n; }'),
    value: 'this.h(a, b)',
  },
  TailElseArmReturnsOuterLocal: {
    helpers: H('let r = a + 1n; if (b === 1n) { return 50n; } else { return r; }'),
    value: 'this.h(a, b)',
  },
  // Controls: a parameter, or a local after other work in the arm, was right.
  GuardReturnsParam: {
    helpers: H('if (b === 1n) { return a; } return a + 100n;'),
    value: 'this.h(a, b)',
  },
  GuardArmWorkThenOuterLocal: {
    helpers: H('let r = a + 1n; if (b === 1n) { assert(a < 5n); return r; } return r + 100n;'),
    value: 'this.h(a, b)',
  },
  GuardInTrailingThenArm: {
    helpers: H('if (a === 0n) { if (b === 0n) { return 7n; } return 8n; } else { return 9n; }'),
    value: 'this.h(a, b)',
  },
  // (e)
  GuardSkipsFailingAssert: {
    helpers: H('if (a === 1n) { return 5n; } assert(b === 2n); return 6n;'),
    value: 'this.h(a, b)',
  },
  VoidGuardSkipsFailingAssert: {
    helpers: { v: { ret: 'void', body: 'if (a === 1n) { return; } assert(b === 1n);' } },
    pre: 'this.v(a, b);',
    value: 'a + b',
  },
  VoidGuardThenArmAssert: {
    helpers: { v: { ret: 'void', body: 'if (a === 1n) { assert(b === 0n); return; } assert(b === 2n);' } },
    pre: 'this.v(a, b);',
    value: 'a * 10n + b',
  },
  // (f)
  GuardInlinedTwice: {
    helpers: H('if (a === 1n) { return 10n + b; } let y = a + b * 3n; return y;'),
    value: 'this.h(a, b) * 100n + this.h(b, a)',
  },
  // (g)
  NestedGuardHelpers: {
    helpers: {
      h: { ret: 'bigint', body: 'if (b === 2n) { return this.g(a, a) + 50n; } return this.g(a, b) * 2n;' },
      g: { ret: 'bigint', body: 'if (a === 1n) { return 3n + b; } assert(a + b < 4n); return a + b * 5n;' },
    },
    value: 'this.h(a, b)',
  },
  // (h)
  GuardChain: {
    helpers: H('if (a === 1n) { return 1n; } if (b === 1n) { return 2n; } return 3n;'),
    value: 'this.h(a, b)',
  },
  ElseIfChainTail: {
    helpers: H('if (a === 1n) { return 1n; } else if (b === 1n) { return 2n; } else { return 3n + a; }'),
    value: 'this.h(a, b)',
  },
  GuardEndingInIfElse: {
    helpers: H('if (a === 1n) { if (b === 1n) { return 4n; } else { return 5n; } } return 6n + b;'),
    value: 'this.h(a, b)',
  },
};

/**
 * Refused or correct, never compiled wrong. An arm that assigns an outer local
 * and then returns it fails in stack lowering in all seven tiers ("value 't3'
 * not found on stack"), before and after F-0131: fail-closed, but with an
 * internal diagnostic. It is a separate branch-merge defect (left open). If a
 * tier ever compiles one, the script must have early-exit semantics.
 */
const REFUSED_OR_CORRECT: Record<string, Shape> = {
  GuardTrailingRebindsLocal: {
    helpers: H('let r = 1n + b; if (a === 1n) { return r; } r = r * 3n; return r + 1n;'),
    value: 'this.h(a, b)',
  },
  GuardThenArmHasWork: {
    helpers: H('let r = b; if (a !== 0n) { r = r + a * 10n; return r; } r = r + 100n; return r;'),
    value: 'this.h(a, b)',
  },
};

/** Refused: a `return` the lowerer would not turn into an exit. */
const REFUSED: Record<string, Shape> = {
  // (b)
  BothArmsThenTrailing: {
    helpers: H('if (a === 1n) { return 1n; } else { return 2n; } return 3n;'),
    value: 'this.h(a, b)',
  },
  ReturnInElseArmThenTrailing: {
    helpers: H('let r = 0n; if (a === 1n) { r = 4n; } else { return 2n; } return r + b;'),
    value: 'this.h(a, b)',
  },
  // (a) variants that are not the guard form
  NestedGuardNotInThenTail: {
    helpers: H('if (a > 0n) { if (b === 1n) { return 5n; } } return 0n;'),
    value: 'this.h(a, b)',
  },
  ReturnFollowedByStatement: {
    helpers: H('let r = a; if (b === 1n) { return r; r = r + 1n; } return r + 7n;'),
    value: 'this.h(a, b)',
  },
  // (c)
  ReturnInLoop: {
    helpers: H('for (let i = 0n; i < 3n; i++) { if (a === i) { return i + 10n; } } return 0n;'),
    value: 'this.h(a, b)',
  },
  // (e)
  VoidReturnInLoop: {
    helpers: { v: { ret: 'void', body: 'for (let i = 0n; i < 2n; i++) { if (a === i) { return; } } assert(b === 1n);' } },
    pre: 'this.v(a, b);',
    value: 'a + b',
  },
  VoidReturnInsideNonGuardIf: {
    helpers: { v: { ret: 'void', body: 'if (a > 0n) { if (a === 1n) { return; } } assert(b === 1n);' } },
    pre: 'this.v(a, b);',
    value: 'a + b',
  },
  // (g)
  InnerHelperNonTail: {
    helpers: {
      h: { ret: 'bigint', body: 'if (a === 2n) { return 9n; } return this.g(a, b);' },
      g: { ret: 'bigint', body: 'if (a === 1n) { return 1n; } else { return 2n; } return 3n;' },
    },
    value: 'this.h(a, b)',
  },
  // (h)
  ElseIfChainThenTrailing: {
    helpers: H('if (a === 1n) { return 1n; } else if (b === 1n) { return 2n; } return 3n;'),
    value: 'this.h(a, b)',
  },
};

/**
 * Review F-0131 (1): a helper that calls addOutput is inlined at the ANF level
 * (`inlinePrivateMethodCall`), not by stack lowering. Returning a parameter or
 * a local from an empty arm there was unspendable at HEAD. Executed in the TS
 * tier by packages/runar-testing/src/__tests__/f0131-helper-early-return-vm.test.ts
 * (same sources); here every tier must emit the same bytes.
 */
const STATEFUL_OUTPUT_HELPERS: Record<string, string> = {
  OutputHelperReturnsParam:
    'private h(a: bigint): bigint { this.addOutput(1000n, this.count + a); if (a === 1n) { return a; } return a + 100n; }',
  OutputHelperReturnsLocal:
    'private h(a: bigint): bigint { this.addOutput(1000n, this.count + a); let r = a * 2n; if (a === 1n) { return r; } return r + 100n; }',
};

function statefulOutputSource(name: string, helper: string): string {
  return `import { StatefulSmartContract, assert } from 'runar-lang';

class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public step(a: bigint, e: bigint) {
    let v = this.h(a);
    assert(v === e);
  }
  ${helper}
}
`;
}

function source(name: string, shape: Shape): string {
  const helpers = Object.entries(shape.helpers)
    .map(([n, { ret, body }]) => `  private ${n}(a: bigint, b: bigint): ${ret} { ${body} }`)
    .join('\n');
  return `import { SmartContract, assert } from 'runar-lang';

class ${name} extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(a: bigint, b: bigint, e: bigint) {
    ${shape.pre ?? ''}
    assert(${shape.value} === e);
  }
${helpers}
}
`;
}

/**
 * What the source computes for (a, b), with real early exit: the helper bodies
 * and the method are plain BigInt code, run as JavaScript. Null when the
 * source fails an assert.
 */
function expected(shape: Shape, a: bigint, b: bigint): bigint | null {
  class AssertFailed extends Error {}
  const assert = (v: boolean): void => { if (!v) throw new AssertFailed(); };
  const self: Record<string, unknown> = {};
  for (const [n, { body }] of Object.entries(shape.helpers)) {
    const fn = new Function('a', 'b', 'assert', body) as (a: bigint, b: bigint, x: typeof assert) => unknown;
    self[n] = (x: bigint, y: bigint) => fn.call(self, x, y, assert);
  }
  const method = new Function('a', 'b', 'assert', `${shape.pre ?? ''}\nreturn ${shape.value};`) as
    (a: bigint, b: bigint, x: typeof assert) => bigint;
  try {
    return method.call(self, a, b, assert);
  } catch (err) {
    if (err instanceof AssertFailed) return null;
    throw err;
  }
}

function write(name: string, src: string): string {
  const file = join(DIR, `${name}.runar.ts`);
  writeFileSync(file, src);
  return file;
}

const compiled = new Map<string, string>();
function hexOf(tier: Tier, name: string, src: string): string {
  const key = `${tier.id}/${name}`;
  let hex = compiled.get(key);
  if (hex === undefined) {
    hex = compileHex(tier, write(name, src));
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
  return bytes.length.toString(16).padStart(2, '0') + bytes.map((x) => x.toString(16).padStart(2, '0')).join('');
}

const bytesOf = (hex: string): Uint8Array =>
  Uint8Array.from((hex.match(/../g) ?? []).map((x) => parseInt(x, 16)));

function spends(lockingHex: string, a: bigint, b: bigint, e: bigint): boolean {
  return new ScriptVM().execute(bytesOf(push(a) + push(b) + push(e)), bytesOf(lockingHex)).success;
}

/** An accepted spend also leaves a clean stack: one item, empty alt stack. */
function spendsClean(lockingHex: string, a: bigint, b: bigint, e: bigint): boolean {
  const r = new ScriptVM().execute(bytesOf(push(a) + push(b) + push(e)), bytesOf(lockingHex));
  return r.success && r.stack.length === 1 && r.altStack.length === 0;
}

const INPUTS = [0n, 1n, 2n];

function expectEarlyExitSemantics(lockingHex: string, shape: Shape): void {
  for (const a of INPUTS) {
    for (const b of INPUTS) {
      const want = expected(shape, a, b);
      if (want === null) {
        for (let e = 0n; e <= 400n; e += 1n) {
          if (spends(lockingHex, a, b, e)) {
            expect.fail(`a=${a} b=${b}: the source fails an assert, but the script accepts e=${e}`);
          }
        }
      } else {
        expect(spendsClean(lockingHex, a, b, want), `a=${a} b=${b} must accept ${want} with a clean stack`).toBe(true);
        expect(spends(lockingHex, a, b, want + 1n), `a=${a} b=${b} must reject ${want + 1n}`).toBe(false);
      }
    }
  }
}

describe('F-0131: a mid-block return in a private helper exits, or is refused (all 7 tiers)', () => {
  it('every tier is built (strict in CI, ts + a peer locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.map((t) => t.id)).toContain('ts');
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  it('the matrix is not vacuous: an accepted shape has a path that skips a failing assert', () => {
    // GuardSkipsFailingAssert: a=1 exits before the assert; a=0, b=0 fails it.
    expect(expected(ACCEPTED.GuardSkipsFailingAssert!, 1n, 0n)).toBe(5n);
    expect(expected(ACCEPTED.GuardSkipsFailingAssert!, 0n, 0n)).toBeNull();
  });

  for (const [name, shape] of Object.entries(ACCEPTED)) {
    for (const tier of available) {
      it(`${tier.id} compiles ${name} with early-exit semantics`, () => {
        expectEarlyExitSemantics(hexOf(tier, name, source(name, shape)), shape);
      }, SPAWN_TIMEOUT);
    }
    it(`all tiers emit the same bytes for ${name}`, () => {
      const byTier = available.map((t) => [t.id, hexOf(t, name, source(name, shape))] as const);
      const distinct = new Set(byTier.map(([, hex]) => hex));
      expect(distinct.size, `tiers disagree: ${byTier.map(([id, hex]) => `${id}=${hex}`).join(' ')}`).toBe(1);
    }, SPAWN_TIMEOUT);
  }

  for (const [name, helper] of Object.entries(STATEFUL_OUTPUT_HELPERS)) {
    it(`all tiers emit the same bytes for the ANF-inlined ${name}`, () => {
      const src = statefulOutputSource(name, helper);
      const byTier = available.map((t) => [t.id, hexOf(t, name, src)] as const);
      const distinct = new Set(byTier.map(([, hex]) => hex));
      expect(distinct.size, `tiers disagree: ${byTier.map(([id, hex]) => `${id}=${hex.slice(0, 80)}...`).join(' ')}`).toBe(1);
    }, SPAWN_TIMEOUT);
  }

  for (const [name, shape] of Object.entries(REFUSED_OR_CORRECT)) {
    for (const tier of available) {
      it(`${tier.id} refuses ${name} or compiles it with early-exit semantics`, () => {
        const file = write(name, source(name, shape));
        const { verdict } = judge(tier, file);
        if (verdict === 'accepted') expectEarlyExitSemantics(compileHex(tier, file), shape);
      }, SPAWN_TIMEOUT);
    }
  }

  for (const [name, shape] of Object.entries(REFUSED)) {
    for (const tier of available) {
      it(`${tier.id} refuses ${name} with the F-0040 diagnostic`, () => {
        const { verdict, diag } = judge(tier, write(`${name}`, source(name, shape)));
        expect(verdict, `${tier.id} accepted ${name}`).toBe('rejected');
        expect(diag).toMatch(F0040);
      }, SPAWN_TIMEOUT);
    }
  }
});
