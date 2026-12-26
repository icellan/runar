/**
 * F-0482: a failed call must leave no trace. On chain a failed assert means the
 * spend never happened, so the contract keeps its old state and emits nothing.
 * The interpreter wrote each property as it ran and returned `success: false`
 * without putting the old values back, so `state` and every later call saw a
 * state no transaction ever committed.
 */
import { describe, expect, it } from 'vitest';
import { TestContract } from '../test-contract.js';

const SOURCE = `import { StatefulSmartContract, assert } from 'runar-lang';

export class Rollback extends StatefulSmartContract {
  count: bigint;
  total: bigint;

  constructor(count: bigint, total: bigint) {
    super(count, total);
    this.count = count;
    this.total = total;
  }

  private bump(): void {
    this.total = this.total + 10n;
  }

  public step(x: bigint): void {
    this.count = this.count + 1n;
    this.bump();
    assert(x === 0n);
  }

  public fanOut(x: bigint): void {
    this.addOutput(1000n, this.count + 1n, this.total);
    assert(x === 0n);
  }

  public divide(x: bigint): void {
    this.count = 99n;
    this.total = this.total / x;
  }
}`;

const make = () => TestContract.fromSource(SOURCE, { count: 0n, total: 5n }, 'Rollback.runar.ts');

describe('F-0482: a failed TestContract call is rolled back', () => {
  it('restores properties written directly and through a helper', () => {
    const c = make();
    expect(c.call('step', { x: 1n }).success).toBe(false);
    expect(c.state).toEqual({ count: 0n, total: 5n });
  });

  it('restores properties when the method aborts for another reason', () => {
    const c = make();
    expect(c.call('divide', { x: 0n }).success).toBe(false);
    expect(c.state).toEqual({ count: 0n, total: 5n });
  });

  it('reports no outputs', () => {
    const r = make().call('fanOut', { x: 1n });
    expect(r.success).toBe(false);
    expect(r.outputs).toEqual([]);
  });

  it('starts the next call from the state before the failure', () => {
    const c = make();
    expect(c.call('step', { x: 0n }).success).toBe(true);
    expect(c.call('step', { x: 1n }).success).toBe(false);
    expect(c.call('step', { x: 0n }).success).toBe(true);
    expect(c.state).toEqual({ count: 2n, total: 25n });
  });
});
