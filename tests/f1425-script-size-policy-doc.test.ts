/**
 * F-1425: docs called scripts over the 500,000-byte default policy "well within
 * BSV's limits" and the relay-policy table had no SLH-DSA or SchnorrZKP rows.
 *
 * Proves: every conformance golden above 500,000 bytes has its exact size in
 * the relay-policy section, and the claim is gone.
 * Does not prove: that the list covers contracts that have no conformance golden.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const ref = read('docs/language-reference.md');
const section = ref.slice(ref.indexOf('#### Script size and relay policy')).split('\n---')[0]!;

describe('F-1425: relay-policy claims', () => {
  const over = readdirSync(resolve(__dirname, '../conformance/tests'))
    .filter((n) => existsSync(resolve(__dirname, `../conformance/tests/${n}/expected-script.hex`)))
    .map((n) => [n, read(`conformance/tests/${n}/expected-script.hex`).trim().length / 2] as const)
    .filter(([, bytes]) => bytes > 500_000);

  it('lists the size of every conformance golden over 500,000 bytes', () => {
    expect(over.map(([n]) => n)).toEqual(expect.arrayContaining(['r1-k1-wallet', 'p256-wallet', 'p384-wallet', 'bn254-pairing']));
    expect(over.filter(([, bytes]) => !section.includes(bytes.toLocaleString('en-US')))).toEqual([]);
  });

  it('names the hybrid wallets and says how the sizes were taken', () => {
    expect(section).toContain('R1K1Wallet');
    expect(section).toContain('constant folding off');
    expect(section).toContain('before constructor arguments');
  });

  it('contract-patterns does not call SchnorrZKP well within limits', () => {
    const doc = read('docs/contract-patterns.md');
    expect(doc).not.toMatch(/well within BSV's limits/);
    expect(doc).toContain('language-reference.md#script-size-and-relay-policy');
  });
});
