import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, missingTierIds, type Tier } from './tier-harness.js';
import { isCiEnv } from '../env.js';

// F-0935 — a key listed twice in checkMultiSig counts twice.
//
// A 2-of-3 list with one key twice lets the holder of that key spend alone.
// This can be meant (a weighted signer), so every tier warns and still compiles.
//
// What this proves: every tier prints the pinned text for the WARN shapes, prints
// it for none of the QUIET shapes, and gives one script per shape.
// What it does NOT prove: that the compiler sees every repeat. Two parameters or
// properties can hold one key at run time, and a list passed to a private method
// is not followed.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const ALL = buildSourceTiers();
const TIERS = ALL.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0935-'));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));

const text = (key: string): string =>
  `checkMultiSig() in method 'spend' lists the key '${key}' more than once; each listing counts as a ` +
  `separate key, so the holder of that key can supply more than one of the required signatures`;
const ANY = 'more than once; each listing counts';
const K1 = `02${'11'.repeat(32)}`;

const contract = (body: string): string => `
import { SmartContract, assert, checkMultiSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
class Shares extends SmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
  public spend(s1: Sig, s2: Sig, k: PubKey, c: PubKey, x: bigint) {
    ${body}
  }
}
`;

const WARN: { name: string; body: string; keys: string[] }[] = [
  { name: 'a property twice', keys: ['a'], body: 'assert(checkMultiSig([s1, s2], [this.a, this.b, this.a]));' },
  { name: 'a parameter twice', keys: ['k'], body: 'assert(checkMultiSig([s1, s2], [k, k, this.a]));' },
  {
    name: 'a key literal twice',
    keys: [K1],
    body: `assert(checkMultiSig([s1, s2], ['${K1}', this.a, '${K1}']));`,
  },
  { name: 'two keys, each twice', keys: ['a', 'b'], body: 'assert(checkMultiSig([s1, s2], [this.a, this.b, this.b, this.a]));' },
  {
    name: 'a list in a local',
    keys: ['a'],
    body: 'const keys = [this.a, this.a, this.b]; assert(checkMultiSig([s1, s2], keys));',
  },
  {
    name: 'one branch of a list',
    keys: ['b'],
    body: 'let keys = [this.a, this.b]; if (x > 0n) { keys = [this.b, this.b]; } assert(checkMultiSig([s1, s2], keys));',
  },
  // The walk must not double its list at each of these (2^64 entries).
  {
    name: '64 assignments of a list to itself',
    keys: ['a'],
    body: `let keys = [this.a, this.b, this.a]; ${'keys = keys; '.repeat(64)} assert(checkMultiSig([s1, s2], keys));`,
  },
  {
    name: '64 ternaries of a list with itself',
    keys: ['a'],
    body: `let keys = [this.a, this.b, this.a]; ${'keys = x > 0n ? keys : keys; '.repeat(64)} assert(checkMultiSig([s1, s2], keys));`,
  },
];

const QUIET: { name: string; body: string }[] = [
  { name: 'different keys', body: 'assert(checkMultiSig([s1, s2], [this.a, this.b, k]));' },
  { name: 'a parameter and a property', body: 'assert(checkMultiSig([s1, s2], [k, c, this.a]));' },
  {
    name: 'one key in two calls',
    body: 'if (x > 0n) { assert(checkMultiSig([s1, s2], [this.a, this.b])); } else { assert(checkMultiSig([s1, s2], [this.a, k])); }',
  },
];

let seq = 0;
const cache = new Map<string, { status: number | null; hex: string; err: string }>();
function run(tier: Tier, src: string, name = 'Shares.runar.ts') {
  const id = `${tier.id}\n${src}`;
  const hit = cache.get(id);
  if (hit) return hit;
  const d = join(DIR, String(seq++));
  mkdirSync(d);
  const file = join(d, name);
  writeFileSync(file, src);
  const r = spawnSync(tier.cmd!, [...tier.prefix, ...tier.argsFor(file)], {
    cwd: tier.cwd,
    encoding: 'utf8',
    timeout: tier.timeoutMs,
  });
  const out = { status: r.status, hex: r.stdout.trim().split('\n').pop()!.trim(), err: r.stderr };
  cache.set(id, out);
  return out;
}

/** The .runar.zig spelling: its AST differs from the other surfaces the most. */
const ZIG_SURFACE = `const runar = @import("runar");
pub const Shares = struct {
    pub const Contract = runar.SmartContract;
    a: runar.PubKey,
    b: runar.PubKey,
    pub fn init(a: runar.PubKey, b: runar.PubKey) Shares {
        return .{ .a = a, .b = b };
    }
    pub fn spend(self: *const Shares, s1: runar.Sig, s2: runar.Sig) void {
        runar.assert(runar.checkMultiSig(.{ s1, s2 }, .{ self.a, self.b, self.a }));
    }
};
`;

describe('F-0935: a repeated key in checkMultiSig warns and still compiles', () => {
  it('CI covers every tier', () => {
    if (isCiEnv(process.env)) expect(missingTierIds(ALL)).toEqual([]);
    expect(TIERS.length).toBeGreaterThan(0);
  });

  for (const tier of TIERS) {
    for (const c of WARN) {
      it(`${tier.id} warns: ${c.name}`, () => {
        const r = run(tier, contract(c.body));
        expect(r.status, r.err).toBe(0);
        expect(r.hex).toMatch(/^[0-9a-f]+$/);
        for (const key of c.keys) expect(r.err).toContain(text(key));
        expect(r.err.split(ANY).length - 1).toBe(c.keys.length);
      });
    }
    for (const c of QUIET) {
      it(`${tier.id} is quiet: ${c.name}`, () => {
        const r = run(tier, contract(c.body));
        expect(r.status, r.err).toBe(0);
        expect(r.err).not.toContain(ANY);
      });
    }
    it(`${tier.id} warns on the .runar.zig surface`, () => {
      const r = run(tier, ZIG_SURFACE, 'Shares.runar.zig');
      expect(r.status, r.err).toBe(0);
      expect(r.err).toContain(text('a'));
    });
  }

  for (const c of [...WARN, ...QUIET]) {
    it(`one script in every tier: ${c.name}`, () => {
      expect(new Set(TIERS.map((t) => run(t, contract(c.body)).hex)).size).toBe(1);
    });
  }
});
