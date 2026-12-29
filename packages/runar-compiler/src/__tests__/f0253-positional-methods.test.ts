/**
 * F-0253: which methods the optimizers must leave as written because an `asm()`
 * span reads their stack slots by position.
 *
 * The rule itself, on hand-written ANF. What the emitted scripts accept is
 * proved in conformance/negatives/f0253-asm-positional-operand-execution-parity.test.ts.
 */

import { describe, it, expect } from 'vitest';
import { positionalMethods } from '../optimizer/dce.js';
import type { ANFBinding, ANFMethod, ANFProgram, ANFValue } from '../ir/index.js';

const b = (name: string, value: ANFValue): ANFBinding => ({ name, value });
const span = (inArity: number): ANFBinding =>
  b('s', { kind: 'raw_script', bytes: '61', in_arity: inArity, out_arity: inArity });
const call = (method: string): ANFBinding =>
  b(`c_${method}`, { kind: 'method_call', object: 'self', method, args: [] });
const inArm = (x: ANFBinding): ANFBinding => b('i', { kind: 'if', cond: 'c', then: [], else: [x] });
const inLoop = (x: ANFBinding): ANFBinding =>
  b('l', { kind: 'loop', count: 2, body: [x], iterVar: 'i' } as ANFValue);

function positional(methods: Record<string, ANFBinding[]>): string[] {
  const program: ANFProgram = {
    contractName: 'T',
    properties: [],
    methods: Object.entries(methods).map(
      ([name, body]): ANFMethod => ({ name, params: [], body, isPublic: false }),
    ),
  };
  return [...positionalMethods(program)].sort();
}

describe('F-0253 positionalMethods', () => {
  it('is empty without a span, or with one that pops nothing', () => {
    expect(positional({ m: [call('k')], k: [] })).toEqual([]);
    expect(positional({ m: [span(0), call('k')], k: [] })).toEqual([]);
  });

  it('finds the span at any depth', () => {
    expect(positional({ m: [inArm(inLoop(span(1)))], n: [] })).toEqual(['m']);
  });

  it('holds every caller, however far, and in whatever order the methods stand', () => {
    expect(positional({ h2: [span(1)], h1: [call('h2')], m: [inArm(call('h1'))], n: [] })).toEqual(['h1', 'h2', 'm']);
    expect(positional({ m: [inLoop(call('h1'))], h1: [call('h2')], h2: [span(1)], n: [] })).toEqual(['h1', 'h2', 'm']);
  });

  it('holds everything the span method calls, however far', () => {
    expect(positional({ k2: [], k1: [call('k2')], m: [call('k1'), span(2)], n: [] })).toEqual(['k1', 'k2', 'm']);
  });

  it('does not hold another caller of such a helper', () => {
    expect(positional({ m: [call('k'), span(1)], k: [], n: [call('k')] })).toEqual(['k', 'm']);
  });
});
