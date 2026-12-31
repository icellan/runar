/**
 * F-1683: a bigint state field is stored as an 8-byte sign-magnitude word, so a
 * call that would commit a magnitude of 2^63 or more cannot be spent. The
 * interpreter used to accept it and hand back the new state.
 */
import { describe, expect, it } from 'vitest';
import { TestContract } from '../test-contract.js';

const SRC = `import { StatefulSmartContract } from 'runar-lang';
class Counter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public increment() { this.count++; }
  public emit(next: bigint) { this.addOutput(1000n, next); }
}
`;
const MAX = 2n ** 63n - 1n;
const only = { interpreterOnly: 'the interpreter rule is what is tested' };

describe('TestContract refuses a state value the 8-byte word cannot hold', () => {
  it('a property written past the limit', () => {
    const c = TestContract.fromSource(SRC, { count: MAX });
    const r = c.call('increment', {}, only);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/8-byte sign-magnitude state word/);
    expect(c.state.count).toBe(MAX);
  });

  it('an addOutput value past the limit, either sign', () => {
    const c = TestContract.fromSource(SRC, { count: 0n });
    for (const next of [MAX + 1n, -(MAX + 1n)]) {
      const r = c.call('emit', { next }, only);
      expect(r.success).toBe(false);
      expect(r.outputs).toEqual([]);
    }
  });

  it('the largest magnitude still fits', () => {
    expect(TestContract.fromSource(SRC, { count: MAX - 1n }).call('increment').success).toBe(true);
    expect(TestContract.fromSource(SRC, { count: -MAX }).call('increment').success).toBe(true);
  });

  // Only what is committed reaches OP_NUM2BIN. A method that emits its own
  // state outputs commits their values, not the properties it left behind.
  const scaled = (tail: string, helper = '') => `import { StatefulSmartContract } from 'runar-lang';
class Counter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  ${helper}
  public go(v: bigint) { this.count = this.count * v; const q = this.count / v; ${tail} }
}
`;
  const big = 2n ** 40n;

  it.each([
    ['addOutput in the method', scaled('this.addOutput(1000n, q);')],
    ['addOutput in a private helper', scaled('this.send(q);', 'private send(n: bigint) { this.addOutput(1000n, n); }')],
  ])('an oversized property that is never committed is accepted: %s', (_label, source) => {
    const c = TestContract.fromSource(source, { count: big });
    expect(c.call('go', { v: big })).toMatchObject({ success: true, script: { accepted: true } });
    expect(TestContract.fromSource(source, { count: big }).call('go', { v: big }, only).success).toBe(true);
  });

  it('a data output keeps the default continuation, so the property is committed', () => {
    const c = TestContract.fromSource(scaled("this.addDataOutput(0n, '006a');"), { count: big });
    expect(c.call('go', { v: big })).toMatchObject({ success: false, script: { accepted: false } });
  });
});
