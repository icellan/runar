/**
 * F-0315: docs/api-reference.md and docs/integration-guide.md described the
 * TypeScript SDK fee rate as "satoshis per byte" with a default of 1 (and
 * RPCProvider.getFeeRate() as "always returns 1"). The SDK's unit is satoshis
 * per KILOBYTE and the default is 100 (0.1 sat/byte, the BSV relay fee):
 * `fee = ceil(txSize * feeRate / 1000)`. A reader who passes feeRate 1 meaning
 * "1 sat/byte" pays 10x too little (it is 1 sat/KB); a reader who reads
 * "default 1 sat/byte" and sets 1 to mean the default pays 100x too little.
 *
 * Proves: the SDK's own getFeeRate() defaults and estimateDeployFee agree with
 * the sat/KB unit (rate 1000 = size in bytes, rate 100 = a tenth of it), and
 * the two docs no longer say per byte / default 1 for those parameters.
 * Does not prove: the unit or default of the other six SDKs' fee parameters
 * (the Go README already says sat/KB), or that estimateFeeForArtifact, whose
 * feeRate really is sat/byte (default 0.1), is documented.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MockProvider, RPCProvider, estimateDeployFee } from '../packages/runar-sdk/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-0315: the SDK fee rate is satoshis per KB, default 100', () => {
  it('providers default to 100 and estimateDeployFee scales as ceil(size * rate / 1000)', async () => {
    expect(await new MockProvider().getFeeRate()).toBe(100);
    expect(await new RPCProvider('http://localhost:1', 'u', 'p').getFeeRate()).toBe(100);
    const size = estimateDeployFee(1, 25, 1000); // 1000 sat/KB = 1 sat/byte
    expect(size).toBeGreaterThan(150);
    expect(estimateDeployFee(1, 25, 100)).toBe(Math.ceil(size / 10));
    expect(estimateDeployFee(1, 25, 1)).toBe(Math.ceil(size / 1000));
  });

  for (const doc of ['docs/api-reference.md', 'docs/integration-guide.md']) {
    it(`${doc}: no fee-rate line says per byte or "default: 1"`, () => {
      const bad = read(doc)
        .split('\n')
        .map((l, i) => ({ l, n: i + 1 }))
        .filter(({ l }) => /feeRate|getFeeRate|setFeeRate|fee rate/i.test(l))
        .filter(
          ({ l }) =>
            /satoshis per byte/i.test(l) ||
            /default: 1 sat\/byte/.test(l) ||
            /Defaults to 1\b/.test(l) ||
            /always returns 1\b/.test(l) ||
            /\/\/ 5 sat\/byte/.test(l),
        );
      expect(bad.map(({ l, n }) => `${doc}:${n}: ${l.trim()}`)).toEqual([]);
    });
  }

  it('docs/api-reference.md states satoshis per KB with default 100', () => {
    const t = read('docs/api-reference.md');
    expect(t).toMatch(/Fee rate in satoshis per KB \(default: 100\)/);
    expect(t).toMatch(/getFeeRate\(\)` always returns 100/);
    expect(t).toMatch(/provider\.setFeeRate\(500\); \/\/ 500 sat\/KB/);
  });

  it('docs/integration-guide.md Provider interface says satoshis per KB', () => {
    expect(read('docs/integration-guide.md')).toMatch(/getFeeRate\(\): Promise<number>;\s+\/\/ satoshis per KB \(default: 100[,)]/);
  });
});
