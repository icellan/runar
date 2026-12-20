/**
 * F-1011 (CX-DOC-065): all nine PostQuantumWallet ports expand WOTS+ as
 * "Winternitz One-Time Signature", but only the Java port said what that means
 * for a wallet: a WOTS+ keypair may authorize only one distinct message.
 *
 * What the code does: `spend` checks hash160(wotsPubKey) against the
 * constructor's wotsPubKeyHash and runs verifyWOTS over the ECDSA signature
 * bytes. Nothing stops a second UTXO from being locked to the same
 * wotsPubKeyHash, and each spend reveals a fresh WOTS+ signature over a
 * different message (the ECDSA signature differs per transaction). Two
 * signatures under one key over different messages reveal enough chain
 * values to forge further signatures.
 *
 * Proves: (1) the compiled TypeScript contract places no restriction on reuse
 * of a wotsPubKeyHash (the commitment is a readonly constructor property and
 * `spend` neither consumes nor rotates it), so the warning is the only guard;
 * (2) all nine sources carry the same one-time-key statement.
 * Does not prove: that the WOTS+ verifier itself is correct (covered by the
 * conformance witnesses) or that wallets follow the guidance.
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
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/post-quantum-wallet/PostQuantumWallet.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/post-quantum-wallet/PostQuantumWallet.runar.java',
];

describe('F-1011: PostQuantumWallet states the WOTS+ one-time-key rule in every port', () => {
  it('the contract itself has no state or check that rotates or burns the WOTS+ key', () => {
    const r = compile(read('examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts'), {
      fileName: 'PostQuantumWallet.runar.ts',
    });
    expect(r.success).toBe(true);
    expect(r.artifact!.stateFields ?? []).toEqual([]);
    const spend = r.anf!.methods.find((m) => m.name === 'spend')!;
    const kinds = new Set(spend.body.map((b) => b.value.kind));
    expect(kinds.has('add_output')).toBe(false);
    expect(kinds.has('add_raw_output')).toBe(false);
  });

  it('covers all nine surface formats', () => {
    expect(SOURCES).toHaveLength(9);
  });

  for (const path of SOURCES) {
    it(`${path}: a WOTS+ keypair may authorize only one distinct message`, () => {
      const text = normalize(read(path));
      expect(text).toMatch(/a WOTS\+ keypair may authorize only ONE distinct message/);
      expect(text).toMatch(/leaks enough of the secret to forge further signatures/);
      expect(text).toMatch(/use a fresh WOTS\+ key \(new wotsPubKeyHash\) for every UTXO/);
    });
  }
});
