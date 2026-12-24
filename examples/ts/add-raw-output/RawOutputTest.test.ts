// INTERPRETER-ONLY: spendability covered by conformance/script_execution_test.go
// (TestRawOutput_ScriptExecution_Accept / _Reject_RawOutputAbsent hand-build the exact
//  3-output tx [rawOutput, continuation, change] this method requires and run the compiled
//  bytes on the go-sdk engine). There is deliberately NO real-crypto witness: the SDK
//  deploy->call path funds a single continuation output and cannot compose the separate
//  1000-sat raw output, so it would reject a valid spend. See
//  conformance/witnesses/coverage-ledger.json entry "add-raw-output".
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'RawOutputTest.runar.ts'), 'utf8');

describe('RawOutputTest', () => {
  it('compiles via TestContract.fromSource', () => {
    const c = TestContract.fromSource(source, { count: 0n });
    expect(c.state.count).toBe(0n);
  });

  it('sendToScript emits a raw output and bumps count', () => {
    const c = TestContract.fromSource(source, { count: 0n });
    const r = c.call('sendToScript', {
      // P2PKH-shaped raw script: 76a914 <20 bytes> 88ac
      scriptBytes: '76a914' + '00'.repeat(20) + '88ac',
    });
    expect(r.success).toBe(true);
    expect(c.state.count).toBe(1n);
    // F-1026: pin the whole ordered output list (not just the presence of a
    // _rawScript tag): the 1000-sat raw output with the exact bytes, then a
    // zero-satoshi continuation carrying the incremented count, checked from the
    // emitted record itself rather than from c.state.
    expect(r.outputs).toEqual([
      { satoshis: 1000n, _rawScript: '76a914' + '00'.repeat(20) + '88ac' },
      { satoshis: 0n, count: 1n },
    ]);
  });

  // F-1026: from a non-zero start the continuation must carry start+1, so a stale
  // or constant continuation value cannot satisfy the exact-record check above.
  it('sendToScript from count 4 emits [raw 1000 sat, continuation 0 sat carrying 5]', () => {
    const c = TestContract.fromSource(source, { count: 4n });
    const script = '76a914' + 'ab'.repeat(20) + '88ac';
    const r = c.call('sendToScript', { scriptBytes: script });
    expect(r.success).toBe(true);
    expect(c.state.count).toBe(5n);
    expect(r.outputs).toEqual([
      { satoshis: 1000n, _rawScript: script },
      { satoshis: 0n, count: 5n },
    ]);
  });
});
