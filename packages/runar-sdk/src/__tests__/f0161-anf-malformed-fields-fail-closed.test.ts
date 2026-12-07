/**
 * F-0161 (CL-BUG-007, TS half): after F-145 the TS SDK ANF interpreter refuses
 * unmodelled kinds, builtins, operators and method calls, but it still
 * DEFAULTED malformed ANF fields into plausible values:
 *
 * - a binding whose operand / name / ref field is missing or not a string read
 *   `env[undefined]` and carried on (a bin_op over it computed with 0n);
 * - `call` / `method_call` without an `args` array, `if` without `then`/`else`
 *   arrays, `loop` without a `body` array threw a raw TypeError or iterated
 *   nothing;
 * - `add_data_output` / `add_raw_output` whose script resolved to a non-string
 *   recorded the output with script `''`.
 *
 * `RunarContract.call` derives the continuation state and outputs with this
 * interpreter, so a defaulted value is a state or an output the deployed
 * script never produces.
 *
 * WHAT THIS PROVES: each malformed shape above now throws a diagnostic naming
 * the binding, kind and field, and a well-formed body (the control) still
 * evaluates.
 *
 * A non-numeric string read as a number (`toBigInt`) also throws now; it was
 * 0n.
 *
 * WHAT THIS DOES NOT PROVE: `toBigInt(undefined)` is still 0n: the auto-injected
 * prologue feeds `extractSigHashType`'s `undefined` through it on every
 * stateful call, so that coercion is left open (see the F-0161 report). Loop `start`/`step`/`count` decoding is F-0079's, not re-tested here.
 */
import { describe, it, expect } from 'vitest';
import type { ANFProgram } from 'runar-ir-schema';
import { computeNewStateAndDataOutputs } from '../anf-interpreter.js';

function anfWith(body: unknown[]): ANFProgram {
  return {
    contractName: 'Probe',
    properties: [{ name: 'p', type: 'bigint', readonly: false }],
    methods: [{ name: 'm', isPublic: true, params: [], body }],
  } as unknown as ANFProgram;
}

function run(body: unknown[]) {
  return computeNewStateAndDataOutputs(anfWith(body), 'm', { p: 7n }, {});
}

const one = { name: 'one', value: { kind: 'load_const', value: 1n } };
const upd = (ref: string) => ({ name: 'u', value: { kind: 'update_prop', name: 'p', value: ref } });

describe('F-0161: malformed ANF fields fail closed (TS reference)', () => {
  it('CONTROL: a well-formed body still evaluates', () => {
    const r = run([one, { name: 'r', value: { kind: 'bin_op', op: '+', left: 'one', right: 'one' } }, upd('r')]);
    expect(r.state.p).toBe(2n);
  });

  it('RED: bin_op with a missing operand ref throws (was: computed with 0n)', () => {
    expect(() => run([one, { name: 'r', value: { kind: 'bin_op', op: '+', left: 'one' } }, upd('r')])).toThrow(
      /binding 'r'.*'bin_op'.*'right'/,
    );
  });

  it('RED: bin_op with a non-string op throws', () => {
    expect(() =>
      run([one, { name: 'r', value: { kind: 'bin_op', op: 5, left: 'one', right: 'one' } }, upd('r')]),
    ).toThrow(/binding 'r'.*'bin_op'.*'op'/);
  });

  it('RED: unary_op with a missing operand throws', () => {
    expect(() => run([{ name: 'r', value: { kind: 'unary_op', op: '-' } }, upd('r')])).toThrow(
      /binding 'r'.*'unary_op'.*'operand'/,
    );
  });

  it('RED: update_prop with a missing value ref throws (was: state set to undefined)', () => {
    expect(() => run([{ name: 'u', value: { kind: 'update_prop', name: 'p' } }])).toThrow(
      /binding 'u'.*'update_prop'.*'value'/,
    );
  });

  it('RED: call without an args array throws', () => {
    expect(() => run([{ name: 'r', value: { kind: 'call', func: 'sha256' } }, upd('r')])).toThrow(
      /binding 'r'.*'call'.*'args'/,
    );
  });

  it('RED: method_call without an args array throws', () => {
    expect(() => run([{ name: 'r', value: { kind: 'method_call', object: 'this', method: 'h' } }, upd('r')])).toThrow(
      /binding 'r'.*'method_call'.*'args'/,
    );
  });

  it('RED: if without a then/else array throws', () => {
    expect(() => run([one, { name: 'r', value: { kind: 'if', cond: 'one', else: [] } }, upd('r')])).toThrow(
      /binding 'r'.*'if'.*'then'/,
    );
  });

  it('RED: loop without a body array throws (was: iterated nothing)', () => {
    expect(() => run([{ name: 'r', value: { kind: 'loop', count: 2, iterVar: 'i' } }])).toThrow(
      /binding 'r'.*'loop'.*'body'/,
    );
  });

  it('RED: add_data_output whose script is not a ByteString throws (was: script \'\')', () => {
    expect(() =>
      run([one, { name: 'o', value: { kind: 'add_data_output', satoshis: 'one', scriptBytes: 'one' } }]),
    ).toThrow(/add_data_output.*script/);
  });

  it('RED: add_raw_output whose script is not a ByteString throws (was: script \'\')', () => {
    expect(() =>
      run([one, { name: 'o', value: { kind: 'add_raw_output', satoshis: 'one', scriptBytes: 'one' } }]),
    ).toThrow(/add_raw_output.*script/);
  });

  it('RED: a non-numeric string read as a number throws (was: 0n)', () => {
    expect(() =>
      run([
        one,
        { name: 's', value: { kind: 'load_const', value: 'zz' } },
        { name: 'r', value: { kind: 'bin_op', op: '+', left: 's', right: 'one' } },
        upd('r'),
      ]),
    ).toThrow(/not a number/);
  });

  it('CONTROL: add_data_output with a ByteString script is recorded', () => {
    const r = run([
      one,
      { name: 's', value: { kind: 'load_const', value: '6a01ff' } },
      { name: 'o', value: { kind: 'add_data_output', satoshis: 'one', scriptBytes: 's' } },
    ]);
    expect(r.dataOutputs).toEqual([{ satoshis: 1n, script: '6a01ff' }]);
  });
});
