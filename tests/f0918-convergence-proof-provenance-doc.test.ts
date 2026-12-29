/**
 * F-0918 (CX-GAP-088): the nine ConvergenceProof sources presented a spend as a
 * proof that two submissions share a token, and as a "formal on-chain subpoena
 * trigger", without saying what that conclusion rests on.
 *
 * What the code does: proveConvergence asserts that both committed points are on
 * the curve and that rA - rB = deltaO*G. It takes no signature and no input
 * about authority identity, offset derivation or the submissions.
 *
 * Proves: (1) the compiled TypeScript method calls no signature builtin and
 * contains no OP_CHECKSIG; (2) all nine sources state those limits and the
 * provenance assumption.
 * Does not prove: anything about a surrounding protocol that supplies the
 * provenance.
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
    .map((l) => l.replace(/^\s*(\/\/[\/!]?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const SOURCES = [
  ...(
    [
      ['ts', 'ts'], ['sol', 'sol'], ['move', 'move'], ['go', 'go'], ['rust', 'rs'],
      ['python', 'py'], ['zig', 'zig'], ['ruby', 'rb'],
    ] as const
  ).map(([dir, ext]) => `examples/${dir}/convergence-proof/ConvergenceProof.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/convergence-proof/ConvergenceProof.runar.java',
];

describe('F-0918: ConvergenceProof states what its point check does not bind', () => {
  it('compiled TypeScript method checks no signature', () => {
    const r = compile(read(SOURCES[0]!), { fileName: 'ConvergenceProof.runar.ts' });
    expect(r.success).toBe(true);
    expect(r.artifact!.asm).not.toMatch(/CHECK(MULTI)?SIG/);
  });

  it('covers all nine surface formats', () => {
    expect(SOURCES).toHaveLength(9);
  });

  for (const path of SOURCES) {
    it(`${path}: states the provenance assumption`, () => {
      const text = normalize(read(path));
      expect(text).not.toMatch(/subpoena trigger/);
      expect(text).not.toMatch(/Verifies that two OPRF-randomized tokens share/);
      expect(text).toMatch(/This is a point-relation check/);
      expect(text).toMatch(/no signature is checked, so anyone who has delta can spend/);
      expect(text).toMatch(/does not check who made either submission, how o_A and o_B were derived, or that delta equals o_A - o_B/);
      expect(text).toMatch(/Trusted provenance assumption/);
    });
  }
});
