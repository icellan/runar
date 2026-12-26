/**
 * F-1428: the post-quantum analysis gave the WOTS+ public key as 32 bytes. It
 * is 64 (pubSeed || pkRoot); committing hash160 of a 32-byte key locks funds
 * with no accepting spend.
 *
 * Proves: the WOTS+ table and whitepaper text state the widths the codegen and
 * golden use. Does not prove: that any SDK refuses a 32-byte commitment (none
 * can for the hybrid wallet, which only sees the 20-byte hash).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const doc = read('docs/post-quantum-analysis.md');
const section = doc.slice(doc.indexOf('### WOTS+ (Winternitz')).split('\n### ')[0]!;

describe('F-1428: WOTS+ public key size', () => {
  it('table states 64 bytes', () => {
    expect(read('packages/runar-compiler/src/passes/wots-codegen.ts')).toContain('pubSeed||pkRoot, 64B');
    expect(section).toMatch(/\| Public key size \| 64 bytes/);
    expect(section).toContain('hash160 of the full 64-byte key');
  });

  it('script size matches the golden', () => {
    const bytes = read('conformance/tests/post-quantum-wots/expected-script.hex').trim().length / 2;
    expect(doc).toContain(bytes.toLocaleString('en-US'));
    expect(doc).not.toContain('10,530');
    // The `Script size limit` comparison row is about historical limits, not WOTS+.
    expect(doc.replace(/^\| Script size limit .*$/m, '')).not.toMatch(/~1[02] KB/);
  });

  it('whitepaper describes 32-byte elements and a tweaked chain hash', () => {
    const tex = read('docs/runar-whitepaper.tex');
    expect(tex).not.toContain('extract 15 bytes');
    expect(tex).not.toContain('which uses plain SHA-256');
  });

  it('whitepaper discussion agrees with its own size table', () => {
    const tex = read('docs/runar-whitepaper.tex');
    expect(tex).not.toContain('10.5~KB');
    expect(tex).not.toContain('(MathDemo, PostQuantumWallet) have ratios');
  });
});
