// INTERPRETER-ONLY: spendability covered by conformance/witnesses/real-crypto/add-data-output.json
// (real deploy->call->@bsv/sdk Spend on THIS source, with a pinned expectedState).
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'DataOutputTest.runar.ts'), 'utf8');

describe('DataOutputTest', () => {
  it('compiles via TestContract.fromSource', () => {
    const c = TestContract.fromSource(source, { count: 0n });
    expect(c.state.count).toBe(0n);
  });

  it('publish increments count and emits a data output', () => {
    const c = TestContract.fromSource(source, { count: 0n });
    const r = c.call('publish', { payload: '6a0568656c6c6f' });
    expect(r.success).toBe(true);
    expect(c.state.count).toBe(1n);
    // The interpreter records the addDataOutput as a tagged output entry.
    // F-1022: pin the whole output list, not just the presence of a tag: exactly one
    // entry, zero satoshis, and the byte-exact supplied payload (no extra/duplicate entries).
    expect(r.outputs).toEqual([{ satoshis: 0n, _dataScript: '6a0568656c6c6f' }]);
  });

  it('publish twice tracks state across calls', () => {
    const c = TestContract.fromSource(source, { count: 0n });
    const r1 = c.call('publish', { payload: '6a01' });
    const r2 = c.call('publish', { payload: '6a02' });
    expect(r1.success).toBe(true);
    expect(r2.success).toBe(true);
    expect(c.state.count).toBe(2n);
    // Each call emits only its own payload (no carry-over from the first call).
    expect(r1.outputs).toEqual([{ satoshis: 0n, _dataScript: '6a01' }]);
    expect(r2.outputs).toEqual([{ satoshis: 0n, _dataScript: '6a02' }]);
  });
});
