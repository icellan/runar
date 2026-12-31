import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildIrTiers, buildSourceTiers, compileHex, judge, missingTierIds, type Tier } from './tier-harness.js';
import { isCiEnv } from '../env.js';

// F-1167 (GK-GAP-005) — every tier refuses a checkMultiSig that no signature
// set can satisfy, or that every spender can.
//
//   - no signatures: OP_CHECKMULTISIG of 0-of-N is true for anyone;
//   - no public keys, or more signatures than keys: never true, so the funds
//     are lost.
//
// The guards were in all seven stack lowerers before this file. Nothing under
// conformance/ would have failed if one tier had dropped its guard.
//
// What this proves: each tier refuses the three shapes, from source and from
// `--ir`, with the sentence that names the reason. What it does NOT prove:
// anything about a signature array the caller gives as bytes at spend time.
//
// A tier whose binary is not built is left out locally; in CI that is an error.

const ALL_SOURCE = buildSourceTiers();
const ALL_IR = buildIrTiers();
const built = (tiers: Tier[]) => tiers.filter((t) => t.cmd !== null);

const DIR = mkdtempSync(join(tmpdir(), 'f1167-'));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));
const write = (name: string, text: string) => {
  const path = join(DIR, name);
  writeFileSync(path, text);
  return path;
};

const source = (sigs: string, keys: string) => `import { SmartContract, assert, checkMultiSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
class Multi extends SmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
  public unlock(s1: Sig, s2: Sig, s3: Sig) {
    assert(checkMultiSig([${sigs}], [${keys}]));
  }
}
`;

/** The same contract as ANF: the elements of the two arrays are binding names. */
const ir = (sigs: string[], keys: string[]) => JSON.stringify({
  contractName: 'Multi',
  parentClass: 'SmartContract',
  properties: ['a', 'b'].map((name) => ({ name, type: 'PubKey', readonly: true })),
  methods: [
    {
      name: 'unlock',
      isPublic: true,
      params: ['s1', 's2', 's3'].map((name) => ({ name, type: 'Sig' })),
      body: [
        ...sigs.map((s) => ({ name: `t_${s}`, value: { kind: 'load_param', name: s } })),
        { name: 'sigs', value: { kind: 'array_literal', elements: sigs.map((s) => `t_${s}`) } },
        ...keys.map((k) => ({ name: `t_${k}`, value: { kind: 'load_prop', name: k } })),
        { name: 'keys', value: { kind: 'array_literal', elements: keys.map((k) => `t_${k}`) } },
        { name: 'ok', value: { kind: 'call', func: 'checkMultiSig', args: ['sigs', 'keys'] } },
        { name: 'end', value: { kind: 'assert', value: 'ok' } },
      ],
    },
  ],
});

const SHAPES: { name: string; sigs: string[]; keys: string[]; want: RegExp }[] = [
  { name: 'no signatures', sigs: [], keys: ['a', 'b'], want: /at least one signature/ },
  { name: 'no public keys', sigs: ['s1'], keys: [], want: /at least one public key/ },
  { name: 'three signatures, two keys', sigs: ['s1', 's2', 's3'], keys: ['a', 'b'], want: /signature count \(3\) cannot exceed public key count \(2\)/ },
];

const outcome = (tiers: Tier[], path: string, want: RegExp) =>
  Object.fromEntries(built(tiers).map((t) => {
    const r = judge(t, path);
    // Some tiers wrap a long diagnostic.
    const diag = r.diag.replace(/\s+/g, ' ');
    return [t.id, r.verdict !== 'rejected' ? r.verdict : want.test(diag) ? 'refused' : `other diagnostic: ${diag.slice(-300)}`];
  }));
const refused = (tiers: Tier[]) => Object.fromEntries(built(tiers).map((t) => [t.id, 'refused']));

describe('F-1167: a checkMultiSig that is always or never true is refused', () => {
  it('every tier is present in CI', () => {
    expect(built(ALL_SOURCE).length).toBeGreaterThan(0);
    expect(built(ALL_IR).length).toBeGreaterThan(0);
    if (isCiEnv(process.env)) expect([missingTierIds(ALL_SOURCE), missingTierIds(ALL_IR)]).toEqual([[], []]);
  });

  SHAPES.forEach(({ name, sigs, keys, want }, i) => {
    it(`source: ${name}`, () => {
      const path = write(`S${i}.runar.ts`, source(sigs.join(', '), keys.map((k) => `this.${k}`).join(', ')));
      expect(outcome(ALL_SOURCE, path, want)).toEqual(refused(ALL_SOURCE));
    }, 900_000);

    it(`--ir: ${name}`, () => {
      const path = write(`S${i}.json`, ir(sigs, keys));
      expect(outcome(ALL_IR, path, want)).toEqual(refused(ALL_IR));
    }, 900_000);
  });

  it('control: two signatures of two keys compile to one script by both routes', () => {
    const src = write('Ok.runar.ts', source('s1, s2', 'this.a, this.b'));
    const anf = write('Ok.json', ir(['s1', 's2'], ['a', 'b']));
    const hexes = [
      ...built(ALL_SOURCE).map((t) => compileHex(t, src)),
      ...built(ALL_IR).map((t) => compileHex(t, anf)),
    ];
    expect(new Set(hexes).size).toBe(1);
    expect(hexes[0]!.length).toBeGreaterThan(0);
  }, 900_000);
});
