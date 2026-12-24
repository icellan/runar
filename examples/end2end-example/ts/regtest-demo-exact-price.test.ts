/**
 * F-0337 — the settle demos attest EXACTLY the price the user entered.
 *
 * The demos used to treat the entered price as a search target. They skipped
 * every price whose SHA-256 digest ended in 0x00 or a byte >= 0x80 ("must be
 * 0x01-0x7f"), signed a nearby price instead, and printed the rule as if the
 * contract required it. The compiled verifier does not: it normalises the
 * digest to an unsigned number (rabin-codegen.ts, F-144 / BUG-011), so an
 * honest signature over any price settles, whatever the digest's last byte.
 *
 * Proves:
 *   - the compiled PriceBet settles on a real @bsv/sdk Spend for an honest
 *     Rabin signature over a price whose digest last byte is >= 0x80 (60002)
 *     and over one whose last byte is 0x00 (60125): the filter was never
 *     needed;
 *   - signExactPrice signs the entered price and only that price, and a
 *     signing failure surfaces as an error instead of a different price;
 *   - the TS settle demo and the Ruby demo no longer carry the digest filter,
 *     the nearest-price search or the "must be 0x01-0x7f" label.
 * Does not prove: that the demo scripts call the helper correctly end to end
 * (they need a live regtest node and are not run in CI; the wiring is checked
 * by the static assertions here and by tsc).
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runStatelessSigned, ALICE, BOB, rabinSign, RABIN_TEST_KEY } from 'runar-testing';
import * as helpers from './regtest-demo-helpers.js';

const here = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(here, 'PriceBet.runar.ts'), 'utf8');
const STRIKE = 50000n;

function num2binLE(v: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let x = v;
  for (let i = 0; i < len && x > 0n; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** Non-negative value as a minimal Script number. */
function scriptNum(v: bigint): Uint8Array {
  if (v === 0n) return new Uint8Array([]);
  const out: number[] = [];
  let x = v;
  while (x > 0n) {
    out.push(Number(x & 0xffn));
    x >>= 8n;
  }
  if (out[out.length - 1]! & 0x80) out.push(0);
  return new Uint8Array(out);
}

function digestLastByte(price: bigint): number {
  const h = createHash('sha256').update(num2binLE(price, 8)).digest();
  return h[h.length - 1]!;
}

function settle(price: bigint) {
  const { sig, padding } = rabinSign(num2binLE(price, 8), RABIN_TEST_KEY);
  return runStatelessSigned({
    source,
    fileName: 'PriceBet.runar.ts',
    method: 'settle',
    args: [price, scriptNum(sig), scriptNum(padding), { signWith: 'alice' }, { signWith: 'bob' }],
    constructorArgs: {
      alicePubKey: ALICE.pubKey,
      bobPubKey: BOB.pubKey,
      oraclePubKey: RABIN_TEST_KEY.n,
      strikePrice: STRIKE,
    },
  });
}

describe('F-0337: the compiled verifier accepts both digest classes the demo filter excluded', () => {
  it('precondition: 60002 has digest last byte >= 0x80 and 60125 has last byte 0x00', () => {
    expect(digestLastByte(60002n)).toBeGreaterThanOrEqual(0x80);
    expect(digestLastByte(60125n)).toBe(0x00);
  });

  for (const price of [60002n, 60125n]) {
    it(`an honest signature over price ${price} settles the compiled PriceBet on a real Spend`, () => {
      const r = settle(price);
      expect(r.reachedEngine).toBe(true);
      expect(r.vmAccepted, `Spend refused: ${r.vmError}`).toBe(true);
    });
  }
});

describe('F-0337: signExactPrice', () => {
  it('signs the entered price and returns it unchanged', () => {
    const seen: bigint[] = [];
    const out = helpers.signExactPrice(60002n, (p) => {
      seen.push(p);
      return `sig:${p}`;
    });
    expect(seen).toEqual([60002n]);
    expect(out).toEqual({ price: 60002n, signature: 'sig:60002' });
  });

  it('a signing failure is an error naming the price, never a nearby price', () => {
    const seen: bigint[] = [];
    expect(() =>
      helpers.signExactPrice(50000n, (p) => {
        seen.push(p);
        throw new Error('no QR within 1000 padding values');
      }),
    ).toThrow(/50000.*no QR within 1000 padding values/s);
    expect(seen).toEqual([50000n]);
  });
});

describe('F-0337: the demos no longer filter or substitute prices', () => {
  const demos = [
    ['ts/regtest-demo-settle.ts', join(here, 'regtest-demo-settle.ts')],
    ['ruby/regtest_demo.rb', join(here, '..', 'ruby', 'regtest_demo.rb')],
  ] as const;
  for (const [name, path] of demos) {
    it(`${name} has no digest filter, nearest-price search or "must be" label`, () => {
      const src = readFileSync(path, 'utf8');
      expect(src).not.toMatch(/findValidPriceNear|find_valid_price_near/);
      expect(src).not.toMatch(/(lastByte|last_byte)\s*>=\s*0x80/);
      expect(src).not.toContain('must be 0x01');
    });
  }
});
