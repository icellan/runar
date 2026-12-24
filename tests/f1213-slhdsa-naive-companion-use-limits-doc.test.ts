/**
 * F-1213 (CX-DOC-059): every PostQuantumSLHDSANaiveInsecure port forbids using
 * the naive fixture in production, then ends the header with "Use those for any
 * real PQ-secured wallet", pointing at the post-quantum-wallet (WOTS+) and
 * sphincs-wallet (SLH-DSA) companions with no use limitation at all. The project
 * itself says the post-quantum surface is experimental and not production-ready
 * (README "Post-quantum (experimental)"; docs/language-reference.md
 * "Post-Quantum Signature Verification (Experimental)"), WOTS+ keys are
 * one-time, and the SLH-DSA 192/256 sets are not FIPS 205.
 *
 * Proves: (1) the two project statements the new wording relies on exist where
 * it says they do; (2) in all nine ports the unqualified recommendation is gone,
 * the companions are called transaction-binding REFERENCE examples and not a
 * production recommendation, and the note after the code states the use limits:
 * experimental with no production-readiness claim, one-time WOTS+ keys, FIPS 205
 * scope of the parameter sets, script size, and review plus a spend test before
 * real funds.
 * Does not prove: the readiness of the companions (it is outside this item; the
 * wording makes no such claim), or that no emitted byte moved (the header edit
 * replaces two comment lines in place and the note is appended after the last
 * code line; IR, hex and source map are compared before and after outside this
 * test).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';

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

const f = (dir: string, ext: string) =>
  `examples/${dir}/post-quantum-slhdsa-naive-INSECURE/PostQuantumSLHDSANaiveInsecure.runar.${ext}`;
const ALL = [
  f('ts', 'ts'), f('sol', 'sol'), f('move', 'move'), f('go', 'go'), f('rust', 'rs'),
  f('python', 'py'), f('ruby', 'rb'), f('zig', 'zig'),
  'examples/java/src/main/java/runar/examples/post-quantum-slhdsa-naive-INSECURE/PostQuantumSLHDSANaiveInsecure.runar.java',
];

describe('F-1213: the statements the use limits cite exist', () => {
  it('README says the post-quantum surface is experimental, not production-ready', () => {
    const text = normalize(read('README.md'));
    expect(text).toMatch(/Post-quantum \(experimental\)/);
    expect(text).toMatch(/treat the PQ surface as experimental, not production-ready/);
  });

  it('language-reference marks the post-quantum verifiers experimental', () => {
    expect(read('docs/language-reference.md')).toMatch(/### Post-Quantum Signature Verification \(Experimental\)/);
  });

  it('the WOTS+ companion documents its one-time key', () => {
    expect(normalize(read('examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts'))).toMatch(/ONE-TIME KEY/);
  });

  // Review round 2: the sizes are checked against compiled artifacts and the committed baseline, not
  // against the companions' own (stale) "~10 KB" header text.
  it('the script sizes in the note match the compiled companions and the size baseline', () => {
    const sizes = JSON.parse(read('conformance/script-size-baseline.json')).fixtures as Record<string, number>;
    const compiled = (file: string, name: string, off: boolean) =>
      compile(read(file), { fileName: name, disableConstantFolding: off } as never).artifact!.script.length / 2;
    for (const off of [false, true]) {
      const wots = compiled('examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts', 'PostQuantumWallet.runar.ts', off);
      const slh = compiled('examples/ts/sphincs-wallet/SPHINCSWallet.runar.ts', 'SPHINCSWallet.runar.ts', off);
      expect(wots).toBe(sizes['post-quantum-wallet']);
      expect(slh).toBe(sizes['sphincs-wallet']);
      expect(Math.round(wots / 1000), 'WOTS+ wallet, KB').toBe(20);
      expect(Math.round(slh / 100000) * 100, 'SLH-DSA wallet, KB').toBe(200);
    }
  });
});

describe('F-1213: every port qualifies the companion recommendation', () => {
  for (const file of ALL) {
    describe(file, () => {
      const text = normalize(read(file));

      it('no longer recommends the companions for any real PQ-secured wallet', () => {
        expect(text).not.toMatch(/Use those for any real PQ-secured wallet/);
      });

      it('calls them transaction-binding reference examples, not a production recommendation', () => {
        expect(text).toMatch(/transaction-binding REFERENCE examples, not a production recommendation/);
        expect(text).toMatch(/use limits are in the note at the end of this file/);
      });

      it('states the use limits in the note after the code', () => {
        expect(text).toMatch(/verifiers are experimental/);
        expect(text).toMatch(/no production-readiness claim/);
        expect(text).toMatch(/WOTS\+ keys are one-time/);
        expect(text).toMatch(/192\/256 sets are a SHA-256-only variant, not FIPS 205/);
        expect(text).toMatch(/about 20 KB \(WOTS\+\) and about 200 KB \(SLH-DSA-128s\)/);
        expect(text).toMatch(/review the construction yourself and test a spend of the exact contract you deploy/);
      });
    });
  }
});
