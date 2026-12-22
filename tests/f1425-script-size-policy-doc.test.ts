/**
 * F-1425: docs called scripts over the 500,000-byte default policy "well within
 * BSV's limits" and the relay-policy table had no SLH-DSA or SchnorrZKP rows.
 *
 * Proves: every conformance golden of those contracts above 500,000 bytes is
 * listed with its exact size in the relay-policy section, and the claim is gone.
 * Does not prove: that the list covers contracts outside the listed goldens.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const ref = read('docs/language-reference.md');
const section = ref.slice(ref.indexOf('#### Script size and relay policy')).split('\n---')[0]!;

describe('F-1425: relay-policy claims', () => {
  for (const name of ['schnorr-zkp', 'post-quantum-slhdsa-128f', 'post-quantum-slhdsa-192f', 'post-quantum-slhdsa-256f', 'ec-demo']) {
    it(`lists ${name}`, () => {
      const bytes = read(`conformance/tests/${name}/expected-script.hex`).trim().length / 2;
      expect(bytes).toBeGreaterThan(500_000);
      expect(section).toContain(bytes.toLocaleString('en-US'));
    });
  }

  it('contract-patterns does not call SchnorrZKP well within limits', () => {
    const doc = read('docs/contract-patterns.md');
    expect(doc).not.toMatch(/well within BSV's limits/);
    expect(doc).toContain('language-reference.md#script-size-and-relay-policy');
  });
});
