/**
 * F-0117 (CL-DOC-005, docs-examples-032): `verifyECDSA_P256` and
 * `verifyECDSA_P384` check only 0 < r < n and 0 < s < n
 * (`p256-p384-codegen.ts#cEmitSigRangeGate`, same in all seven compilers).
 * There is no low-S bound, so (r, s) and (r, n - s) both verify.
 *
 * In P256Wallet / P384Wallet the NIST signature sits in the unlocking script
 * and nothing commits to it: the secp256k1 sighash never covers unlocking
 * scripts. Anyone relaying the spend can replace s with n - s and broadcast an
 * equally valid transaction with a different txid. The spend authorization is
 * unaffected; txid-based tracking of an unconfirmed spend is not.
 *
 * docs/language-reference.md contradicted itself: the length-gate bullet said
 * the gate makes signature bytes "safe to use as a nullifier or dedup key",
 * and the note below it said (r, s) and (r, n - s) both verify. The wallet
 * headers said nothing about malleability, and the P384Wallet headers (plus
 * the Java P256Wallet layout comment) carried stale "~500 KB" / "~200 KB"
 * script sizes.
 *
 * Proves: all eighteen P256Wallet / P384Wallet sources carry the malleability
 * caveat, none carries the stale size figures, the P384Wallet headers carry
 * the measured wallet sizes, the language reference no longer calls signature
 * bytes a safe nullifier and states the txid consequence, and the R1K1 README
 * carries the same note for its P-256 spend path.
 * Does not prove: anything about the codegen, which is unchanged on purpose.
 * The executed behaviour (a high-S twin is ACCEPTED on both curves) is pinned
 * as a characterization in
 * packages/runar-testing/src/__tests__/p256-p384-ecdsa-verify.test.ts.
 * Whether to add a low-S gate is a user decision (AG-BUG-031).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Same normalisation as the F-0116 lint: strip comment leaders, collapse whitespace. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const FORMATS = [
  ['ts', 'ts'],
  ['sol', 'sol'],
  ['move', 'move'],
  ['go', 'go'],
  ['rust', 'rs'],
  ['python', 'py'],
  ['zig', 'zig'],
  ['ruby', 'rb'],
] as const;

const wallets = (curve: '256' | '384') => [
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/p${curve}-wallet/P${curve}Wallet.runar.${ext}`),
  `examples/java/src/main/java/runar/examples/p${curve}-wallet/P${curve}Wallet.runar.java`,
];

describe('F-0117: NIST wallet headers disclose high-S malleability', () => {
  for (const curve of ['256', '384'] as const) {
    const paths = wallets(curve);

    it(`P${curve}Wallet covers all nine surface formats`, () => {
      expect(paths).toHaveLength(9);
    });

    for (const path of paths) {
      it(`${path}: header carries the malleability caveat`, () => {
        const text = normalize(read(path));
        expect(text).toMatch(
          new RegExp(`verifyECDSA_P${curve} accepts both \\(r, s\\) and \\(r, n - s\\)`),
        );
        expect(text).toMatch(/it does not enforce low-S/);
        expect(text).toMatch(/the secp256k1 sighash does not cover it/);
        expect(text).toMatch(/replace s with n - s/);
        expect(text).toMatch(/with a different txid/);
        expect(text).toMatch(/do not track or deduplicate an unconfirmed spend by txid/);
        expect(text).toMatch(
          new RegExp(`never use the P-${curve} signature bytes as a unique id or nullifier`),
        );
      });

      it(`${path}: no stale ~500 KB / ~200 KB script size`, () => {
        const text = read(path);
        expect(text).not.toMatch(/~500 KB/);
        expect(text).not.toMatch(/~200 KB/);
      });
    }
  }

  for (const path of wallets('384')) {
    it(`${path}: states the measured wallet script sizes`, () => {
      const text = normalize(read(path));
      expect(text).toMatch(/1,958,727 bytes/);
      expect(text).toMatch(/955,755 bytes/);
      expect(text).toMatch(/constant folding off/);
    });
  }
});

describe('F-0117: docs/language-reference.md is consistent about signature malleability', () => {
  const doc = read('docs/language-reference.md');

  it('no longer calls signature bytes a safe nullifier or dedup key', () => {
    expect(doc).not.toMatch(/safe to use as a nullifier/);
    expect(doc).toMatch(/signature bytes are \*\*not\*\* a safe nullifier or dedup key/);
  });

  it('keeps the no-low-S note and states the txid consequence', () => {
    expect(doc).toMatch(/`\(r, s\)` and `\(r, n - s\)` both verify/);
    expect(doc).toMatch(/equally valid transaction with a different txid/);
  });
});

describe('F-0117: the R1K1 README discloses the same malleability', () => {
  it('examples/ts/r1-k1-wallet/README.md carries the txid note', () => {
    const text = normalize(read('examples/ts/r1-k1-wallet/README.md'));
    expect(text).toMatch(/replace s with n - s/);
    expect(text).toMatch(/different txid/);
  });
});
