/**
 * F-1009 (CX-DOC-053): the nine OraclePriceFeed sources listed market-data
 * settlement uses without saying what the oracle actually signs.
 *
 * What the code does: every port feeds `num2bin(price, 8)` (the 8-byte price and
 * nothing else) to the Rabin verifier, then checks `price > 50000` and the
 * receiver's signature separately. No timestamp, expiry, asset or market
 * identity, denomination or settlement context is part of the signed message,
 * and nothing in the contract enforces freshness. A signature the oracle once
 * produced for a price is therefore valid for that price at any later time and
 * in any contract instance that trusts the same Rabin key.
 *
 * Proves: (1) the compiled TypeScript settle hands exactly num2bin(price, 8) to
 * verifyRabinSig and reads no timestamp or locktime field; (2) all nine sources
 * (Ruby and Zig, which have no header, carry the note after the code) state the
 * signed schema as the price only and say freshness, market identity and
 * denomination are application responsibilities.
 * Does not prove: that any application supplies those guarantees.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const FORMATS = [
  ['ts', 'ts'], ['sol', 'sol'], ['move', 'move'], ['go', 'go'], ['rust', 'rs'],
  ['python', 'py'], ['zig', 'zig'], ['ruby', 'rb'],
] as const;
const SOURCES = [
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/oracle-price/OraclePriceFeed.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/oracle-price/OraclePriceFeed.runar.java',
];

describe('F-1009: OraclePriceFeed documents its price-only attestation', () => {
  it('compiled settle verifies exactly num2bin(price, 8) and reads no time field', () => {
    const r = compile(read('examples/ts/oracle-price/OraclePriceFeed.runar.ts'), {
      fileName: 'OraclePriceFeed.runar.ts',
    });
    expect(r.success).toBe(true);
    const settle = r.anf!.methods.find((m) => m.name === 'settle')!;
    const byName = new Map(settle.body.map((b) => [b.name, b.value as Record<string, any>]));
    const resolve = (n: string): Record<string, any> => {
      let v = byName.get(n)!;
      while (v.kind === 'load_const' && typeof v.value === 'string' && v.value.startsWith('@ref:')) {
        v = byName.get(v.value.slice(5))!;
      }
      return v;
    };
    const verify = settle.body.map((b) => b.value as Record<string, any>).find(
      (v) => v.kind === 'call' && v.func === 'verifyRabinSig',
    )!;
    const msg = resolve(verify.args[0]);
    expect(msg.kind).toBe('call');
    expect(msg.func).toBe('num2bin');
    expect(resolve(msg.args[0])).toMatchObject({ kind: 'load_param', name: 'price' });
    expect(String(resolve(msg.args[1]).value)).toBe('8');
    const calls = settle.body
      .map((b) => b.value as Record<string, any>)
      .filter((v) => v.kind === 'call')
      .map((v) => v.func);
    expect(calls.filter((f) => /locktime|sequence|timestamp|preimage/i.test(f))).toEqual([]);
  });

  it('covers all nine surface formats', () => {
    expect(SOURCES).toHaveLength(9);
  });

  for (const path of SOURCES) {
    it(`${path}: states the signed schema and what the application must supply`, () => {
      const text = normalize(read(path));
      expect(text).toMatch(
        /Signed message schema: the 8-byte price ONLY; no timestamp, expiry, asset\/market id, denomination or settlement context/,
      );
      expect(text).toMatch(
        /Freshness, market identity and denomination are NOT signed: the application must supply them/,
      );
    });
  }
});
