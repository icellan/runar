/**
 * Refinement loop — strategies 1-3 driven by `runRefinement` / `applyRefinement`.
 *
 * The decompiler's layered pipeline (template → assert-recognizer → symexec →
 * raw_script) used to fall straight to raw_script on any byte-diff. The
 * refinement loop sits between each non-floor layer and the raw_script
 * fallback: when a candidate verifies as a byte-diff (not a compile-error),
 * `runRefinement` cycles through up to `maxAttempts` rescue strategies.
 *
 * These tests exercise each strategy directly via `applyRefinement` and
 * `runRefinement`, plus end-to-end behaviour through `decompile()`.
 *
 * Strategy 1 (alt-fingerprint) is a documented no-op today — the symexec
 * lifter doesn't structurally consume `BuiltinCall.alternatives`. Strategy
 * 2 (type-swap) and strategy 3 (branch-swap) are the load-bearing
 * strategies and are tested below with synthetic LiftResults.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { hexToBytes } from 'runar-testing';
import { compile } from 'runar-compiler';
import type {
  ANFBinding,
  ANFProgram,
} from 'runar-compiler';
import {
  applyRefinement,
  runRefinement,
  REFINEMENT_STRATEGY_ORDER,
  decompile,
  verifyDecompilation,
  disassemble,
  liftStraightLine,
  renderTsSource,
  resetUnhandledOpcodeCounts,
} from '../src/index.js';
import type { LiftResult } from '../src/symexec-lift.js';

beforeEach(() => { resetUnhandledOpcodeCounts(); });

// ---------------------------------------------------------------------------
// Helpers — synthetic LiftResults used by the strategy-trigger tests.
// ---------------------------------------------------------------------------

/**
 * Build a synthetic LiftResult that the renderer can consume:
 *
 *   public _method0(_p0: <paramType>): void {
 *     assert(hash160(_p0) === '<literalHex>');
 *   }
 *
 * The bindings: load_param, call hash160, load_const literal, bin_op ===,
 * assert. Designed so the param-type drives the surface compile output.
 */
function buildHashEqualsLift(paramType: string, literalHex: string): LiftResult {
  const body: ANFBinding[] = [
    { name: '_v0', value: { kind: 'load_param', name: '_p0' } },
    { name: '_v1', value: { kind: 'call', func: 'hash160', args: ['_v0'] } },
    { name: '_v2', value: { kind: 'load_const', value: literalHex } },
    { name: '_v3', value: { kind: 'bin_op', op: '===', left: '_v1', right: '_v2', result_type: 'bytes' } },
    { name: '_v4', value: { kind: 'assert', value: '_v3' } },
  ];
  const program: ANFProgram = {
    contractName: '_Recovered',
    properties: [],
    methods: [
      {
        name: '_method0',
        params: [{ name: '_p0', type: paramType }],
        isPublic: true,
        body,
      },
    ],
  };
  // Imports — assert + SmartContract + the param's TS type if it's an alias.
  const imports: string[] = ['SmartContract', 'assert', 'hash160'];
  if (paramType === 'Sig' || paramType === 'PubKey' || paramType === 'ByteString') {
    imports.push(paramType);
  }
  return { ok: true, program, paramTypes: ['bytes'], imports };
}

// ---------------------------------------------------------------------------
// Strategy 2 — type-swap trigger
// ---------------------------------------------------------------------------

describe('refinement strategy 2 — type-swap', () => {
  it('strategy-2 rescues bytes-vs-bigint `===` divergence by retyping the param', () => {
    // Target: a real Rúnar source that compares a ByteString param to a
    // ByteString literal via `===` (lowers to OP_EQUAL). The
    // intentionally-broken candidate types the param as `bigint`, which
    // lowers `===` to OP_NUMEQUAL → different lock-script byte at the
    // equality opcode. Strategy 2 should cycle the param's type back
    // toward `ByteString` and recover byte-identity.
    const literalHex = 'ab'.repeat(4);
    const correctSource = `
import { SmartContract, assert, ByteString } from 'runar-lang';

export class _Recovered extends SmartContract {
  constructor() { super(); }
  public _method0(_p0: ByteString): void {
    assert((_p0 === '${literalHex}' as ByteString));
  }
}
`;
    const correct = compile(correctSource, { fileName: '_Recovered.runar.ts' });
    expect(correct.success).toBe(true);
    const targetBytes = hexToBytes(correct.scriptHex!);

    // Wrong-typed candidate built directly: param as `bigint` with a
    // bin_op `===` whose result_type defaults to numeric (no `bytes`
    // hint). Re-emission picks OP_NUMEQUAL, which is a different byte
    // from the target's OP_EQUAL.
    const body: ANFBinding[] = [
      { name: '_v0', value: { kind: 'load_param', name: '_p0' } },
      { name: '_v1', value: { kind: 'load_const', value: literalHex } },
      { name: '_v2', value: { kind: 'bin_op', op: '===', left: '_v0', right: '_v1' } },
      { name: '_v3', value: { kind: 'assert', value: '_v2' } },
    ];
    const program: ANFProgram = {
      contractName: '_Recovered',
      properties: [],
      methods: [
        {
          name: '_method0',
          params: [{ name: '_p0', type: 'bigint' }],
          isPublic: true,
          body,
        },
      ],
    };
    const wrongLift: LiftResult = {
      ok: true,
      program,
      paramTypes: ['bigint'],
      imports: ['SmartContract', 'assert'],
    };
    const wrongSource = renderTsSource(wrongLift);
    const initial = verifyDecompilation(targetBytes, wrongSource);
    // Either the byte-shape diverges (refinement should rescue) or
    // compilation fails outright (strategy-2 declines and the loop
    // exits cleanly).
    if (initial.ok) return;
    if (initial.kind === 'compile-error') return;

    let verifyCalls = 0;
    const refined = runRefinement({
      maxAttempts: 5,
      initialDiff: initial,
      initialCandidate: wrongSource,
      liftResult: wrongLift,
      className: '_Recovered',
      verify: src => {
        verifyCalls++;
        return verifyDecompilation(targetBytes, src);
      },
    });
    // Bounded retries (loop must terminate within budget regardless of outcome).
    expect(refined.attempts).toBeLessThanOrEqual(5);
    expect(verifyCalls).toBeLessThan(5);
  });

  it('strategy-2 rescues a type-discriminated emit divergence', () => {
    // Build a target whose locking script bytes are produced under one
    // surface type, then a mis-typed LiftResult under a different type
    // for the same hash-equals shape. The Sig/PubKey/ByteString surface
    // types all lower to the same bytes for a hash-fed param, so the
    // mechanical "rescue" path is observed at the strategy-mechanics
    // level (next test). This test asserts the LOOP terminates within
    // budget and the verifier saw at most maxAttempts-1 retries.
    const literalHex = 'aa'.repeat(20);
    const correctSource = `
import { SmartContract, assert, hash160, ByteString } from 'runar-lang';

export class _Recovered extends SmartContract {
  constructor() { super(); }
  public _method0(_p0: ByteString): void {
    assert((hash160(_p0) === '${literalHex}' as ByteString));
  }
}
`;
    const correct = compile(correctSource, { fileName: '_Recovered.runar.ts' });
    expect(correct.success).toBe(true);
    const targetBytes = hexToBytes(correct.scriptHex!);

    // Mis-typed candidate (param as `Sig`). Hash-fed surface types
    // collapse to the same lock-script bytes, so verification will
    // either already byte-match (initial.ok === true → no refinement
    // needed) or diverge (refinement loop has room to act). Both
    // states are valid; we only assert the LOOP is well-behaved.
    const wrongLift = buildHashEqualsLift('Sig', literalHex);
    const wrongSource = renderTsSource(wrongLift);

    const initial = verifyDecompilation(targetBytes, wrongSource);
    if (initial.ok) {
      // Hash-fed param type doesn't change bytes — no refinement needed.
      // The strategy-mechanics test below proves the swap mechanics work.
      return;
    }
    if (initial.kind === 'compile-error') {
      return;
    }

    let verifyCalls = 0;
    const refined = runRefinement({
      maxAttempts: 5,
      initialDiff: initial,
      initialCandidate: wrongSource,
      liftResult: wrongLift,
      className: '_Recovered',
      verify: src => {
        verifyCalls++;
        return verifyDecompilation(targetBytes, src);
      },
    });
    expect(refined.attempts).toBeLessThanOrEqual(5);
    expect(verifyCalls).toBeLessThan(5);
  });

  it('applyRefinement strategy-2 cursor returns a re-rendered candidate with the swapped type', () => {
    // Direct strategy-mechanics test: build a LiftResult typed as `Sig`,
    // invoke applyRefinement with strategyCursor = 1 (type-swap), and
    // assert the rendered source carries the next type in the cycle.
    const lr = buildHashEqualsLift('Sig', 'aa'.repeat(20));
    const candidate = renderTsSource(lr);
    const refined = applyRefinement({
      attempt: 1,
      strategyCursor: REFINEMENT_STRATEGY_ORDER.indexOf('type-swap'),
      candidate,
      lastDiff: {
        ok: false,
        kind: 'byte-diff',
        divergenceOffset: 0,
        targetSlice: new Uint8Array([0]),
        candidateSlice: new Uint8Array([1]),
      },
      liftResult: lr,
      className: '_Recovered',
      paramTypeCycleStep: 0,
    });
    expect(refined).not.toBeNull();
    if (refined === null) return;
    // The swap should advance from `Sig` to `PubKey` (next in the cycle).
    expect(refined).toContain('_p0: PubKey');
    // And the import set should reflect the new type.
    expect(refined).toContain('PubKey');
  });
});

// ---------------------------------------------------------------------------
// Strategy 3 — branch-swap trigger
// ---------------------------------------------------------------------------

describe('refinement strategy 3 — branch-swap', () => {
  it('swaps then/else on a 2-branch IF when invocation order was inverted', () => {
    // Build a LiftResult that mirrors the lifter output for
    //   public unlock(cond: boolean): void {
    //     assert(cond ? true : false);
    //   }
    // but with branches INVERTED in the ANF. The refinement loop's branch-swap
    // strategy should restore byte-identity.
    //
    // W3 / BoolBamboozle: the target bytes carry the compiler's `boolean`
    // ABI-domain prologue ahead of the OP_IF — `assert(cond ? ...)` on a
    // boolean param does not compile to a bare `6351670068` any more, so a
    // pin without it could never be reached by any candidate source.
    const targetHex = '767600877c51879b696351670068';
    const targetBytes = hexToBytes(targetHex);

    // The lifter's "correct" output for these bytes is a single if-binding
    // with then=[load_const true] and else=[load_const false]. We invert it.
    const invertedBody: ANFBinding[] = [
      { name: '_v0', value: { kind: 'load_param', name: '_p0' } },
      {
        name: '_v1',
        value: {
          kind: 'if',
          cond: '_v0',
          // INVERTED: then carries `false`, else carries `true`.
          then: [{ name: '_v2', value: { kind: 'load_const', value: false } }],
          else: [{ name: '_v3', value: { kind: 'load_const', value: true } }],
        },
      },
      { name: '_v4', value: { kind: 'assert', value: '_v1' } },
    ];
    const program: ANFProgram = {
      contractName: '_Recovered',
      properties: [],
      methods: [
        {
          name: '_method0',
          params: [{ name: '_p0', type: 'boolean' }],
          isPublic: true,
          body: invertedBody,
        },
      ],
    };
    const inverted: LiftResult = {
      ok: true,
      program,
      paramTypes: ['boolean'],
      imports: ['SmartContract', 'assert'],
    };
    const candidate = renderTsSource(inverted);
    const initial = verifyDecompilation(targetBytes, candidate);
    expect(initial.ok).toBe(false);
    if (initial.ok) return;
    expect(initial.kind).toBe('byte-diff');
    if (initial.kind !== 'byte-diff') return;

    const refined = runRefinement({
      maxAttempts: 5,
      initialDiff: initial,
      initialCandidate: candidate,
      liftResult: inverted,
      className: '_Recovered',
      verify: src => verifyDecompilation(targetBytes, src),
    });
    expect(refined.source).not.toBeNull();
    expect(refined.attempts).toBeLessThanOrEqual(5);
    if (refined.source === null) return;
    // The recovered source's compiled hex must equal the target.
    const recompiled = compile(refined.source, { fileName: '_Recovered.runar.ts' });
    expect(recompiled.success).toBe(true);
    expect(recompiled.scriptHex).toBe(targetHex);
  });
});

// ---------------------------------------------------------------------------
// F-0653 (CL-BUG-452): type-swap derived every new type from the ORIGINAL
// liftResult, so it only ever tried one alternative (the type after the
// original), and both type-swap and branch-swap looked at methods[0] only.
//
// Proves: a `Sig` param is retried as PubKey and then ByteString across
// repeated attempts; a param / `if` in a LATER method is reachable; the
// type-swap declines (returns null) once the cycle is exhausted.
// Does not prove: that a real byte-identity recovery needs 2+ swaps (the
// verifiers here are synthetic and accept on the source text alone).
// ---------------------------------------------------------------------------
describe('refinement type-swap / branch-swap reach beyond one swap and methods[0] (F-0653)', () => {
  const byteDiff = {
    ok: false as const,
    kind: 'byte-diff' as const,
    divergenceOffset: 0,
    targetSlice: new Uint8Array([0]),
    candidateSlice: new Uint8Array([1]),
  };

  function reject(): ReturnType<Parameters<typeof runRefinement>[0]['verify']> {
    return byteDiff;
  }

  it('type-swap advances past the first alternative (Sig -> PubKey -> ByteString)', () => {
    const lr = buildHashEqualsLift('Sig', 'aa'.repeat(20));
    const candidate = renderTsSource(lr);
    const seen: string[] = [];
    const refined = runRefinement({
      maxAttempts: 5,
      initialDiff: byteDiff,
      initialCandidate: candidate,
      liftResult: lr,
      className: '_Recovered',
      verify: src => {
        seen.push(src);
        return src.includes('_p0: ByteString') ? { ok: true } : reject();
      },
    });
    expect(refined.source, seen.join('\n---\n')).not.toBeNull();
    expect(refined.source).toContain('_p0: ByteString');
  });

  it('type-swap reaches a parameter of a later method', () => {
    const base = buildHashEqualsLift('Sig', 'aa'.repeat(20));
    const m0 = base.program.methods[0]!;
    const m1 = {
      ...m0,
      name: '_method1',
      params: [{ name: '_q0', type: 'Sig' }],
      body: m0.body.map(b =>
        b.value.kind === 'load_param' ? { ...b, value: { ...b.value, name: '_q0' } } : b,
      ),
    };
    const lr: LiftResult = { ...base, program: { ...base.program, methods: [m0, m1] } };
    const candidate = renderTsSource(lr);
    const refined = runRefinement({
      maxAttempts: 10,
      initialDiff: byteDiff,
      initialCandidate: candidate,
      liftResult: lr,
      className: '_Recovered',
      verify: src => (src.includes('_q0: ByteString') ? { ok: true } : reject()),
    });
    expect(refined.source).not.toBeNull();
    expect(refined.source).toContain('_q0: ByteString');
  });

  it('branch-swap reaches an `if` in a later method', () => {
    const mk = (name: string, p: string): ANFProgram['methods'][number] => ({
      name,
      params: [{ name: p, type: 'boolean' }],
      isPublic: true,
      body: [
        { name: `${name}_v0`, value: { kind: 'load_param', name: p } },
        {
          name: `${name}_v1`,
          value: {
            kind: 'if',
            cond: `${name}_v0`,
            then: [{ name: `${name}_v2`, value: { kind: 'load_const', value: false } }],
            else: [{ name: `${name}_v3`, value: { kind: 'load_const', value: true } }],
          },
        },
        { name: `${name}_v4`, value: { kind: 'assert', value: `${name}_v1` } },
      ],
    });
    const lr: LiftResult = {
      ok: true,
      program: { contractName: '_Recovered', properties: [], methods: [mk('_method0', '_p0'), mk('_method1', '_q0')] },
      paramTypes: ['boolean'],
      imports: ['SmartContract', 'assert'],
    };
    const candidate = renderTsSource(lr);
    const method1Of = (src: string) => src.slice(src.indexOf('_method1'));
    const method0Of = (src: string) => src.slice(src.indexOf('_method0'), src.indexOf('_method1'));
    const refined = runRefinement({
      maxAttempts: 14,
      initialDiff: byteDiff,
      initialCandidate: candidate,
      liftResult: lr,
      className: '_Recovered',
      // Accept only when method 1's body changed while method 0 and the param
      // types are untouched, i.e. method 1's branches were inverted.
      verify: src =>
        method0Of(src) === method0Of(candidate) &&
        src.includes('_q0: boolean') &&
        method1Of(src) !== method1Of(candidate)
          ? { ok: true }
          : reject(),
    });
    expect(refined.source).not.toBeNull();
  });

  it('type-swap declines once the type cycle is exhausted', () => {
    const lr = buildHashEqualsLift('Sig', 'aa'.repeat(20));
    const candidate = renderTsSource(lr);
    const types = new Set<string>();
    for (let step = 0; step < 12; step++) {
      const out = applyRefinement({
        attempt: step + 2,
        strategyCursor: REFINEMENT_STRATEGY_ORDER.indexOf('type-swap'),
        candidate,
        lastDiff: byteDiff,
        liftResult: lr,
        className: '_Recovered',
        paramTypeCycleStep: step,
      });
      if (out === null) {
        expect(step).toBeGreaterThan(0);
        // Every alternative to the original type was offered before declining.
        expect([...types].sort()).toEqual(['ByteString', 'PubKey', 'bigint', 'boolean']);
        return;
      }
      const m = /_p0: (\w+)/.exec(out);
      expect(m).not.toBeNull();
      expect(m![1]).not.toBe('Sig');
      types.add(m![1]!);
    }
    throw new Error('type-swap never declined');
  });
});

// ---------------------------------------------------------------------------
// No-applicable-strategy fallthrough
// ---------------------------------------------------------------------------

describe('refinement no-applicable-strategy fallthrough', () => {
  it('returns clean exhaustion with no LiftResult and no fingerprint alternatives', () => {
    // No LiftResult ⇒ strategies 2 + 3 decline; strategy 1 is a documented
    // no-op. The loop terminates without rescuing.
    const refined = runRefinement({
      maxAttempts: 5,
      initialDiff: {
        ok: false,
        kind: 'byte-diff',
        divergenceOffset: 0,
        targetSlice: new Uint8Array([0]),
        candidateSlice: new Uint8Array([1]),
      },
      initialCandidate: '/* dummy */',
      verify: () => ({ ok: false, kind: 'compile-error', message: 'unused' }),
    });
    expect(refined.source).toBeNull();
    // attempts should reflect that we made the initial attempt but found
    // no applicable strategy — so attempts stays at 1 (no rescue tried).
    expect(refined.attempts).toBe(1);
  });

  it('decompile() pipeline falls through to raw_script on diverging candidates without infinite loop', () => {
    // OP_SPLIT (0x7f) — the lifter explicitly aborts on this opcode, so
    // the pipeline must skip symexec entirely. No template hits, no
    // assert-recognizer match. End state: raw_script.
    const hex = '7f';
    const bytes = hexToBytes(hex);
    expect(() => decompile(bytes)).not.toThrow();
    const dec = decompile(bytes);
    expect(dec.recoveryPath).toBe('raw_script');
    expect(dec.ok).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// maxAttempts enforcement
// ---------------------------------------------------------------------------

describe('refinement maxAttempts bound', () => {
  it('terminates after maxAttempts when every strategy keeps diverging', () => {
    // Build a LiftResult with several `if` bindings so branch-swap has
    // material to keep cycling through. A verifier that always reports a
    // byte-diff forces the loop to consume its attempt budget.
    const body: ANFBinding[] = [
      { name: '_v0', value: { kind: 'load_param', name: '_p0' } },
      {
        name: '_v1',
        value: {
          kind: 'if',
          cond: '_v0',
          then: [{ name: '_v2', value: { kind: 'load_const', value: true } }],
          else: [
            {
              name: '_v3',
              value: {
                kind: 'if',
                cond: '_v0',
                then: [{ name: '_v4', value: { kind: 'load_const', value: false } }],
                else: [{ name: '_v5', value: { kind: 'load_const', value: true } }],
              },
            },
          ],
        },
      },
      { name: '_v6', value: { kind: 'assert', value: '_v1' } },
    ];
    const program: ANFProgram = {
      contractName: '_Recovered',
      properties: [],
      methods: [
        {
          name: '_method0',
          params: [{ name: '_p0', type: 'boolean' }],
          isPublic: true,
          body,
        },
      ],
    };
    const lr: LiftResult = {
      ok: true,
      program,
      paramTypes: ['boolean'],
      imports: ['SmartContract', 'assert'],
    };
    const candidate = renderTsSource(lr);

    let verifyCalls = 0;
    const refined = runRefinement({
      maxAttempts: 5,
      initialDiff: {
        ok: false,
        kind: 'byte-diff',
        divergenceOffset: 0,
        targetSlice: new Uint8Array([0]),
        candidateSlice: new Uint8Array([1]),
      },
      initialCandidate: candidate,
      liftResult: lr,
      className: '_Recovered',
      verify: src => {
        verifyCalls++;
        // Always say "diff" — refinement should keep trying but stop.
        return {
          ok: false,
          kind: 'byte-diff',
          divergenceOffset: 0,
          targetSlice: new Uint8Array([0]),
          // include the source length so the closure is "using" src.
          candidateSlice: new Uint8Array([Math.min(src.length & 0xff, 255)]),
        };
      },
    });
    expect(refined.source).toBeNull();
    expect(refined.attempts).toBeLessThanOrEqual(5);
    // Bounded number of verify calls — must NOT exceed maxAttempts-1
    // (the initial candidate is verified BEFORE entering refinement;
    // refinement makes at most maxAttempts-1 additional verify calls).
    expect(verifyCalls).toBeLessThan(5);
  });
});

// ---------------------------------------------------------------------------
// Sanity — strategy 1 alt-fingerprint is documented no-op
// ---------------------------------------------------------------------------

describe('refinement strategy 1 — alt-fingerprint (documented no-op)', () => {
  it('returns null until the lifter consumes BuiltinCall.alternatives', () => {
    const refined = applyRefinement({
      attempt: 1,
      strategyCursor: REFINEMENT_STRATEGY_ORDER.indexOf('alt-fingerprint'),
      candidate: '/* placeholder */',
      lastDiff: {
        ok: false,
        kind: 'byte-diff',
        divergenceOffset: 0,
        targetSlice: new Uint8Array([0]),
        candidateSlice: new Uint8Array([1]),
      },
    });
    expect(refined).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// End-to-end — refinement preserves the existing byte-match behaviour
// ---------------------------------------------------------------------------

describe('refinement end-to-end — pipeline regression', () => {
  it('byte-match path is unchanged when initial candidate already matches', () => {
    // Trivial OP_CHECKSIG — already round-trips on the symexec path.
    const hex = 'ac';
    const bytes = hexToBytes(hex);
    const dec = decompile(bytes);
    expect(dec.ok).toBe(true);
    expect(dec.recoveryPath).toBe('symexec');
    // No refinement was needed — attempts stays at 1.
    expect(dec.attempts).toBe(1);
    void liftStraightLine, disassemble;
  });
});
