/**
 * F-1172 (CL-DOC-069): the developer-facing JSDoc of `verifyRabinSig`
 * (oracle/rabin.ts) described
 * `sig^2 mod pubkey == SHA-256(msg || padding)` with padding appended to the
 * message and an OP_EQUAL lowering. The compiled script checks
 * `(sig^2 + padding) mod pubkey == SHA-256(msg) mod pubkey` with OP_NUMEQUAL,
 * padding in [0, 65536) and sig < pubkey (rabin-codegen.ts), reading every
 * operand as an unsigned little-endian integer.
 *
 * Proves: (1) on a signed vector the reference `rabinVerify` accepts exactly the
 * additive equation and the old documented equation does not hold; (2) the
 * JSDoc and file header state the additive equation, both range gates and the operand
 * encoding, and no longer state the old equation, "appended" padding, OP_EQUAL
 *.
 * Does not prove: that the compiled script agrees with rabinVerify (that is
 * rabin-codegen's own conformance/on-chain coverage), or that prose beyond
 * these phrases is accurate.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
// @ts-expect-error vitest resolves this via alias (runar-testing is not a tsc dep of runar-lang)
import { rabinSign, rabinVerify, RABIN_TEST_KEY } from 'runar-testing';

const here = dirname(fileURLToPath(import.meta.url));
const rabinTs = readFileSync(join(here, '../oracle/rabin.ts'), 'utf8');

/** The JSDoc block that precedes `export function verifyRabinSig`. */
function verifyRabinSigDoc(src: string): string {
  const fn = src.indexOf('export function verifyRabinSig');
  expect(fn).toBeGreaterThan(0);
  const start = src.lastIndexOf('/**', fn);
  return src.slice(start, fn);
}

const leBigint = (b: Uint8Array): bigint => b.reduce((a, x, i) => a + (BigInt(x) << BigInt(8 * i)), 0n);

describe('verifyRabinSig documentation matches the implemented equation', () => {
  const msg = new TextEncoder().encode('oracle price: 42');
  const { sig, padding } = rabinSign(msg, RABIN_TEST_KEY);
  const n = RABIN_TEST_KEY.n;
  const digest = leBigint(createHash('sha256').update(msg).digest());
  const padBytes = new Uint8Array([Number(padding & 0xffn), Number(padding >> 8n)]);

  it('control: the additive equation holds on a signed vector and rabinVerify accepts it', () => {
    expect((sig * sig + padding) % n).toBe(digest % n);
    expect(sig < n).toBe(true);
    expect(padding < 65536n).toBe(true);
    expect(rabinVerify(msg, sig, padBytes, n)).toBe(true);
  });

  it('the previously documented equation does not describe that vector', () => {
    const msgWithPadding = new Uint8Array([...msg, ...padBytes]);
    const oldRhs = leBigint(createHash('sha256').update(msgWithPadding).digest());
    expect((sig * sig) % n).not.toBe(oldRhs);
  });

  for (const [name, doc] of [
    ['oracle/rabin.ts', verifyRabinSigDoc(rabinTs)],
  ] as const) {
    it(`${name} JSDoc states the additive equation, both gates and the operand encoding`, () => {
      expect(doc).toMatch(/\(sig\^2 \+ padding\) mod pubkey == SHA-256\(msg\) mod pubkey/);
      expect(doc).toMatch(/0 <= padding < 65536/);
      expect(doc).toMatch(/sig < pubkey/);
      expect(doc).toMatch(/unsigned little-endian/);
    });

    it(`${name} JSDoc no longer states the old scheme`, () => {
      expect(doc).not.toMatch(/SHA-256\(msg \|\| padding\)/);
      expect(doc).not.toMatch(/appended to `?msg`? before hashing/);
      expect(doc).not.toMatch(/modular exponentiation/);
    });
  }

  it('oracle/rabin.ts file header names OP_NUMEQUAL, not OP_EQUAL', () => {
    const header = rabinTs.slice(0, rabinTs.indexOf('import type'));
    expect(header).toMatch(/OP_NUMEQUAL/);
    expect(header).not.toMatch(/\bOP_EQUAL\b/);
  });
});
