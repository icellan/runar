/**
 * F-1404: both PriceBet regtest demos send transactions with no fee, but their
 * prerequisites did not say the node has to accept that.
 *
 * Proves: each demo header's Prerequisites block names the zero-fee requirement
 * and the bitcoin-sv setting. Does not prove: which setting values a given node
 * version accepts zero-fee transactions with (no node is run).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

describe('F-1404: zero-fee prerequisite', () => {
  for (const file of ['regtest-demo.ts', 'regtest-demo-settle.ts']) {
    it(`${file} states it`, () => {
      const src = readFileSync(resolve(__dirname, '../examples/end2end-example/ts', file), 'utf8');
      const block = src.slice(src.indexOf(' * Prerequisites:'), src.indexOf(' * Run:'));
      expect(block).toMatch(/zero-fee/);
      expect(block).toContain('minminingtxfee');
    });
  }
});
