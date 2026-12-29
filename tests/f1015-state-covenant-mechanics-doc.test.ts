/**
 * F-1015 (CX-DOC-081): the nine StateCovenantMechanics ports described a
 * validity-proof covenant ("The covenant verifies the proof", "exercises the
 * key primitives needed for STARK/FRI verification: Baby Bear field arithmetic,
 * SHA-256 Merkle proof verification") and kept numbered steps 3 and 4 for Baby
 * Bear multiplication and Merkle verification, as comments with no code.
 *
 * What the method does: advanceState asserts exactly five things: the owner's
 * signature verifies (F-0200), the new block number is strictly greater than the current one, the
 * claimed pre-state root equals the current state root, the readonly
 * verifyingKeyHash is 32 bytes long (R-192: this keeps the readonly property
 * live; it is the key's only use), and batchDataHash equals
 * hash256(preStateRoot || newStateRoot). The Baby Bear and Merkle calls were
 * removed when the fixture was split out of the Go-only state-covenant fixture,
 * so no proof is verified. State continuation is compiler-injected.
 *
 * Proves: (1) the compiled TypeScript advanceState carries exactly five assert
 * nodes and calls no Baby Bear, Merkle or FRI function; (2) in all nine sources
 * the proof-verification wording is gone, the five checks are listed, the
 * verifying key is described as a length-checked commitment, and steps 3 and 4
 * are marked "Not checked here".
 * Does not prove: anything about the Go-only state-covenant fixture, which does
 * run those checks.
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
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/state-covenant-mechanics/StateCovenantMechanics.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/state-covenant-mechanics/StateCovenantMechanics.runar.java',
];

describe('F-1015: StateCovenantMechanics describes the checks its method executes', () => {
  it('compiled advanceState asserts exactly five things and calls no proof primitive', () => {
    const r = compile(read(SOURCES[0]!), { fileName: 'StateCovenantMechanics.runar.ts' });
    expect(r.success).toBe(true);
    const m = r.anf!.methods.find((x) => x.name === 'advanceState')!;
    // Source-level nodes carry a sourceLoc line; the compiler-injected preimage,
    // state-continuation and output-hash nodes do not.
    const own = m.body.filter((b) => (b as { sourceLoc?: { line?: number } }).sourceLoc?.line);
    const values = own.map((b) => b.value as Record<string, any>);
    expect(values.filter((v) => v.kind === 'assert')).toHaveLength(5);
    const calls = values.filter((v) => v.kind === 'call').map((v) => String(v.func));
    expect(calls.sort()).toEqual(['cat', 'checkSig', 'hash256', 'len']);
  });

  it('covers all nine surface formats', () => {
    expect(SOURCES).toHaveLength(9);
  });

  for (const path of SOURCES) {
    it(`${path}: documents the five real checks, not a proof verifier`, () => {
      const text = normalize(read(path));
      expect(text).not.toMatch(/The covenant verifies the proof/);
      expect(text).not.toMatch(/exercises the key primitives needed for STARK/);
      expect(text).not.toMatch(/Verifies proof data/);
      expect(text).not.toMatch(/also used as the expected Merkle root/);
      expect(text).not.toMatch(/hundreds of field operations/);
      expect(text).toMatch(/does NOT verify a proof/);
      expect(text).toMatch(/(advanceState|advance_state|AdvanceState) checks exactly five things/);
      expect(text).toMatch(/Not checked here: Baby Bear field multiplication/);
      expect(text).toMatch(/Not checked here: Merkle commitment verification/);
    });
  }
});
