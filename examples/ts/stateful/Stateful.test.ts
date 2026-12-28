// INTERPRETER-ONLY: spendability covered by conformance/witnesses/real-crypto/stateful.json
// (real deploy->call->@bsv/sdk Spend on THIS source, with a pinned expectedState).
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'Stateful.runar.ts'), 'utf8');

describe('Stateful', () => {
  it('initialises count and maxCount', () => {
    const c = TestContract.fromSource(source, { count: 0n, maxCount: 10n });
    expect(c.state.count).toBe(0n);
    expect(c.state.maxCount).toBe(10n);
  });

  it('increments up to the maximum', () => {
    const c = TestContract.fromSource(source, { count: 0n, maxCount: 10n });
    expect(c.call('increment', { amount: 3n }).success).toBe(true);
    expect(c.state.count).toBe(3n);
    expect(c.call('increment', { amount: 7n }).success).toBe(true);
    expect(c.state.count).toBe(10n);
  });

  it('rejects increments that exceed maxCount', () => {
    const c = TestContract.fromSource(source, { count: 0n, maxCount: 10n });
    const result = c.call('increment', { amount: 11n });
    expect(result.success).toBe(false);
  });

  it('a refused increment leaves the count unchanged', () => {
    // `increment` writes `count` before its assert. On chain a refused spend
    // changes nothing, so the state and the next call must not see the write.
    const c = TestContract.fromSource(source, { count: 3n, maxCount: 10n });
    expect(c.call('increment', { amount: 8n }).success).toBe(false);
    expect(c.state.count).toBe(3n);
    expect(c.call('increment', { amount: 7n }).success).toBe(true);
    expect(c.state.count).toBe(10n);
  });

  it('reset clears the count back to zero', () => {
    const c = TestContract.fromSource(source, { count: 5n, maxCount: 10n });
    expect(c.call('reset').success).toBe(true);
    expect(c.state.count).toBe(0n);
  });
});
