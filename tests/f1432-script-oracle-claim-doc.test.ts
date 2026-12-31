/**
 * F-1432: conformance/README.md said every family in the script execution
 * oracle ships near-miss witnesses, including an off-curve point.
 *
 * Proves: the universal claim is gone and the accept-only families are named.
 * Does not prove: the missing rejects exist; they are still not written.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const doc = readFileSync(resolve(__dirname, '../conformance/README.md'), 'utf8').replace(/\s+/g, ' ');

describe('F-1432: script execution oracle claim', () => {
  it('does not claim every family has near-miss rejects', () => {
    expect(doc).not.toMatch(/Every contract family also ships adversarial/);
    expect(doc).toContain('no off-curve point case');
    expect(doc).toContain('accept-only');
  });
});
