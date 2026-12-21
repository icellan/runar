/**
 * F-1331: both hybrid post-quantum wallet examples, in every format, must warn
 * about the sighash flag they do not pin and about the 160-bit hash160
 * commitment; the one-time WOTS+ wallet must also warn about address reuse and
 * re-signing a pending spend.
 *
 * Proves: the warnings are present in all 18 sources. Does not prove: that the
 * contract enforces any of them. It does not; they are advice to the signer.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const FORMATS = [
  ['ts', 'ts'], ['sol', 'sol'], ['move', 'move'], ['go', 'go'], ['rust', 'rs'],
  ['python', 'py'], ['zig', 'zig'], ['ruby', 'rb'],
] as const;

function sources(dir: string, name: string): string[] {
  return [
    ...FORMATS.map(([d, ext]) => `examples/${d}/${dir}/${name}.runar.${ext}`),
    `examples/java/src/main/java/runar/examples/${dir}/${name}.runar.java`,
  ];
}

/** Comment markers and line breaks removed, so wrapped sentences match. */
function prose(path: string): string {
  return readFileSync(resolve(ROOT, path), 'utf8')
    .replace(/^\s*(\/\/[\/!]?|#|\*)\s?/gm, '')
    .replace(/\s+/g, ' ');
}

const BOTH = [
  ...sources('post-quantum-wallet', 'PostQuantumWallet'),
  ...sources('sphincs-wallet', 'SPHINCSWallet'),
];

describe('F-1331: hybrid post-quantum wallet warnings', () => {
  it.each(BOTH)('%s warns about the unpinned sighash flag and the hash160 bound', (path) => {
    const text = prose(path);
    expect(text).toContain('SIGHASH FLAG IS NOT PINNED');
    expect(text).toContain('about 80 bits against a Grover search');
  });

  it.each(sources('post-quantum-wallet', 'PostQuantumWallet'))(
    '%s warns about address reuse and re-signing',
    (path) => {
      const text = prose(path);
      expect(text).toContain('NEVER REUSE THE ADDRESS');
      expect(text).toContain('NEVER RE-SIGN A PENDING SPEND');
    },
  );
});
