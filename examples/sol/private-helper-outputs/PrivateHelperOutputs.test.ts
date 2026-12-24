import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'PrivateHelperOutputs.runar.sol'), 'utf8');
const FILE_NAME = 'PrivateHelperOutputs.runar.sol';

// F-0695: the shared `log` input is an OP_RETURN data script. It once declared a
// 7-byte push after 0x6a and supplied 6 bytes, so `_dataScript` was present but
// malformed, and the presence check below could not tell. This decoder consumes
// the WHOLE script: 0x6a, one direct push of 1..75 bytes, and nothing after it.
function decodeOpReturnData(hex: string): string {
  const b = Buffer.from(hex, 'hex');
  if (b.length * 2 !== hex.length) throw new Error(`not hex: ${hex}`);
  if (b[0] !== 0x6a) throw new Error(`not an OP_RETURN script: ${hex}`);
  const len = b[1];
  if (len === undefined || len < 1 || len > 75) throw new Error(`not a direct push: ${hex}`);
  const payload = b.subarray(2);
  if (payload.length !== len) {
    throw new Error(`push declares ${len} bytes but the script carries ${payload.length}: ${hex}`);
  }
  return payload.toString('utf8');
}

const LOG_SCRIPT = '6a0668656c6c6f21';

describe('PrivateHelperOutputs (Solidity)', () => {
  it('compiles via TestContract.fromSource', () => {
    const c = TestContract.fromSource(source, { counter: 0n }, FILE_NAME);
    expect(c.state.counter).toBe(0n);
  });

  it('commit invokes private state mutation and persists the change', () => {
    const c = TestContract.fromSource(source, { counter: 5n }, FILE_NAME);
    const r = c.call('commit', {});
    expect(r.success).toBe(true);
    expect(c.state.counter).toBe(6n);
  });

  it('log routes a data output through a private helper', () => {
    const c = TestContract.fromSource(source, { counter: 0n }, FILE_NAME);
    const r = c.call('log', { payload: LOG_SCRIPT });
    expect(r.success).toBe(true);
    expect(r.outputs!.some((o) => '_dataScript' in (o as object))).toBe(true);
    // F-0695: ...and it must be the WELL-FORMED script, decoding to the payload.
    const data = r.outputs!.find((o) => '_dataScript' in (o as object)) as { _dataScript: string };
    expect(data._dataScript.toLowerCase()).toBe(LOG_SCRIPT);
    expect(decodeOpReturnData(data._dataScript)).toBe('hello!');
  });

  it('partition routes a state output through a private helper', () => {
    const c = TestContract.fromSource(source, { counter: 100n }, FILE_NAME);
    const r = c.call('partition', { amount: 30n, leftover: 70n });
    expect(r.success).toBe(true);
    expect((r.outputs ?? []).length).toBeGreaterThanOrEqual(1);
  });
});
