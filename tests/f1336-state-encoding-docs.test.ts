/**
 * F-1336: the documented state-section encoding must be the one the SDK writes,
 * and the OP_PUSH_TX helper must not be documented as what call() uses.
 *
 * Proves: the hex examples in the integration guide's state table are exactly
 * what serializeState produces. Does not prove: that the on-chain reader agrees
 * (the SDK and compiler suites cover that).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { serializeState } from '../packages/runar-sdk/src/state.js';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');

const CASES: [type: string, value: unknown][] = [
  ['bigint', 42n],
  ['boolean', true],
  ['ByteString', 'beef'],
  ['PubKey', '02' + '11'.repeat(32)],
];

describe('F-1336: state-section and OP_PUSH_TX docs', () => {
  it.each(CASES)('integration guide shows the bytes the SDK writes for %s', (type, value) => {
    const hex = serializeState([{ name: 'f', type, index: 0 }], { f: value });
    const shown = hex.length > 20 ? `${hex.slice(0, 6)}...` : hex;
    const row = read('docs/integration-guide.md')
      .split('\n')
      .find((l) => l.startsWith(`| \`${type}\` |`));
    expect(row, `table row for ${type}`).toContain(`\`${shown}\``);
  });

  it('api reference does not say call() uses the k=1 signing helper', () => {
    const all = read('docs/api-reference.md');
    const from = all.indexOf('## OP_PUSH_TX Helper');
    const doc = all.slice(from, all.indexOf('## State Management API', from));
    expect(doc).not.toContain('called internally by `RunarContract.call()`');
    expect(doc).toContain('computeOpPushTxPreimage');
  });
});
