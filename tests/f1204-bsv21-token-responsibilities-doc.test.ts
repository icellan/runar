/**
 * F-1204 (CX-DOC-021): the BSV21Token lifecycle comments named the SDK payload
 * builders and stopped there. Nothing said that the contract's `unlock` takes
 * only a signature and a public key (so it sees no token ID, amount or
 * inscription), that the SDK helpers only serialize an inscription payload, or
 * that a BSV-21 indexer, off-chain, decides which inscriptions are valid token
 * operations and keeps the balances. The Zig port also pointed at the short
 * TypeScript header as the "full protocol description".
 *
 * What the code does: `unlock(sig, pubKey)` asserts `hash160(pubKey) ==
 * pubKeyHash` and `checkSig(sig, pubKey)`, nothing else
 * (examples/ts/bsv21-token/BSV21Token.runar.ts). `BSV21.deployMint()` and
 * `BSV21.transfer()` (packages/runar-sdk/src/ordinals/bsv20.ts) return an
 * `Inscription` holding a JSON body; they check no balance and no token ID.
 *
 * Proves: in all nine formats the comments name the three layers as distinct
 * responsibilities (spend authorization, inscription building, token validity
 * and balances), name the indexer, say the SDK helpers only serialize, and call
 * the TypeScript header an overview (Zig).
 * Does not prove: that the prose matches any particular indexer
 * implementation, or that no emitted byte moved (the comment edits keep every
 * code line where it was and are checked outside this test: IR, hex and source
 * map before and after).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\/\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const f = (dir: string, ext: string) => `examples/${dir}/bsv21-token/BSV21Token.runar.${ext}`;
const JAVA = 'examples/java/src/main/java/runar/examples/bsv21-token/BSV21Token.runar.java';
const ALL = [
  f('ts', 'ts'), f('sol', 'sol'), f('move', 'move'), f('go', 'go'), f('rust', 'rs'),
  f('python', 'py'), f('ruby', 'rb'), f('zig', 'zig'), JAVA,
];

describe('F-1204: BSV21Token separates authorization, payload building and token validity', () => {
  for (const p of ALL) {
    describe(p, () => {
      const text = normalize(read(p));

      it('names the three responsibilities as distinct layers', () => {
        expect(text).toMatch(/Spend authorization/);
        expect(text).toMatch(/Inscription building/);
        expect(text).toMatch(/Token validity and balances/);
      });

      it('says unlock sees no token data and the SDK helpers only serialize', () => {
        expect(text).toMatch(/no token ID, amount, inscription or output data/);
        expect(text).toMatch(/only serialize the inscription payloads?/);
      });

      it('gives token recognition and balance accounting to the indexer', () => {
        expect(text).toMatch(/indexer/i);
        expect(text).toMatch(/the indexer, not the script, decides/i);
      });

      it('no longer calls the SDK builders "the correct inscription payloads"', () => {
        expect(text).not.toMatch(/build the correct inscription payloads/);
      });
    });
  }

  it('Zig calls the TypeScript header an overview, not the full protocol description', () => {
    const text = normalize(read(f('zig', 'zig')));
    expect(text).not.toMatch(/full protocol description/);
    expect(text).toMatch(/for an overview/);
  });

  // Review round 2: the Java port named bsv21DeployMint()/bsv21Transfer(), which do not exist.
  // The real calls are Bsv21.deployMint() and Bsv21.transfer() (runar.lang.sdk.ordinals.Bsv21).
  it('Java names the SDK helpers that exist in the Java SDK', () => {
    const sdk = read('packages/runar-java/src/main/java/runar/lang/sdk/ordinals/Bsv21.java');
    expect(sdk).toMatch(/public static Inscription deployMint\(/);
    expect(sdk).toMatch(/public static Inscription transfer\(/);
    const text = normalize(read(JAVA));
    expect(text).not.toMatch(/bsv21DeployMint|bsv21Transfer/);
    expect(text).toMatch(/\{@code Bsv21\.deployMint\(\)\} and \{@code Bsv21\.transfer\(\)\}/);
    expect(text).toMatch(/`Bsv21\.deployMint\(\)` and `Bsv21\.transfer\(\)`/);
  });
});
