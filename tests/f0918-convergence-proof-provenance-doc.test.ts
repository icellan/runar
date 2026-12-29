/**
 * F-0918 (CX-GAP-088): the nine ConvergenceProof sources presented a spend as a
 * proof that two submissions share a token, and as a "formal on-chain subpoena
 * trigger", without saying what that conclusion rests on.
 *
 * What the code does: proveConvergence asserts that both committed points are on
 * the curve and that rA - rB = deltaO*G, and since F-0201 that the owner signed
 * the spend. It takes no input about authority identity, offset derivation or
 * the submissions.
 *
 * Proves: (1) the only signature check of the compiled TypeScript method is the
 * owner's, checkSig(sig, owner); (2) all nine sources state those limits, the
 * provenance assumption and what the owner's signature does and does not show.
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
  it('compiled TypeScript method checks the signature of the owner and no other', () => {
    const r = compile(read(SOURCES[0]!), { fileName: 'ConvergenceProof.runar.ts' });
    expect(r.success).toBe(true);
    expect(r.artifact!.asm.match(/CHECK(MULTI)?SIG/g)).toHaveLength(1);
    const method = r.anf!.methods.find((m) => m.name === 'proveConvergence')!;
    expect(method.params.map((p) => p.name)).toEqual(['sig', 'deltaO']);
    const byName = new Map(method.body.map((b) => [b.name, b.value]));
    const sigCalls = method.body
      .map((b) => b.value)
      .filter((v) => v.kind === 'call' && /^(check|verify)/.test(v.func));
    expect(sigCalls).toHaveLength(1);
    const call = sigCalls[0] as { func: string; args: string[] };
    expect(call.func).toBe('checkSig');
    expect(call.args.map((a) => byName.get(a))).toMatchObject([
      { kind: 'load_param', name: 'sig' },
      { kind: 'load_prop', name: 'owner' },
    ]);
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
      expect(text).not.toMatch(/no signature|anyone who has delta/i);
      expect(text).toMatch(/Only the owner can spend: every method needs a signature by the owner key/);
      expect(text).toMatch(/The owner's signature decides who can spend; it does not show where the points or delta come from/);
      expect(text).toMatch(/Delta is public once a spend is broadcast/);
      expect(text).toMatch(/THE SIGHASH FLAG IS NOT PINNED/);
      expect(text).toMatch(/does not check who made either submission, how o_A and o_B were derived, or that delta equals o_A - o_B/);
      expect(text).toMatch(/Trusted provenance assumption/);
      expect(text).toMatch(/spend is not by itself evidence that an authority acted/);
    });
  }
});
