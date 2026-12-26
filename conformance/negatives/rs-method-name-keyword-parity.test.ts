import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// The name after `fn` on .runar.rs is an identifier, in every tier.
//
// `fn self(...)` compiled in the Rust, Python, Java and Zig tiers and was refused
// by TS, Go and Ruby. Rust, Python and Java skipped any token after `fn` and
// named the method `unknown`, so `fn let(...)` could be called as
// `self.unknown(x)`; Go did so for `fn ((...`. Zig read every keyword as a name,
// here and for a parameter, a local, a loop variable and a property (F-0466 had
// closed `self` alone for the last three).
//
// What this proves, per tier: the refused rows are refused, and a contract whose
// method, helper, local and property have ordinary names compiles to one script.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'rs-method-name-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

interface Names {
  method?: string;
  helper?: string;
  call?: string;
  param?: string;
  local?: string;
  loop?: string;
  field?: string;
}

function write(x: Names): string {
  const { method = 'go', helper = 'h', call = helper, param = 'b', local = 'c', loop = 'i', field = 'u' } = x;
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'P.runar.rs');
  writeFileSync(
    path,
    `use runar::prelude::*;

#[runar::contract]
pub struct P {
    #[readonly]
    pub t: Bigint,
    #[readonly]
    pub ${field}: Bigint,
}

impl P {
    pub fn ${method}(&self, a: Bigint, ${param}: Bigint) {
        let ${local} = self.${call}(a);
        for ${loop} in 0..2 { assert!(a > 0); }
        assert!(a + 1 == self.t);
    }
    fn ${helper}(&self, a: Bigint) -> Bigint { a + 1 }
}
`,
  );
  return path;
}

const KEYWORDS = [
  'self', 'let', 'mut', 'fn', 'pub', 'use', 'struct', 'impl', 'if', 'else', 'for', 'in', 'return', 'true', 'false',
];

const REFUSED: [string, Names][] = [
  ...KEYWORDS.map((k): [string, Names] => [`pub fn ${k}`, { method: k }]),
  ['pub fn 5', { method: '5' }],
  ['pub fn "a"', { method: '"a"' }],
  ['pub fn (', { method: '(' }],
  ['pub fn without a name', { method: '' }],
  ['fn self, called as self.self', { helper: 'self' }],
  ['fn self, called as self.unknown', { helper: 'self', call: 'unknown' }],
  ['fn let, called as self.unknown', { helper: 'let', call: 'unknown' }],
  ['a parameter named if', { param: 'if' }],
  ['a local named if', { local: 'if' }],
  ['a loop variable named if', { loop: 'if' }],
  ['a property named if', { field: 'if' }],
];

const all = (v: string) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

describe('.runar.rs: the name after fn is an identifier, in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, x] of REFUSED) {
    it(`refused: ${name}`, () => {
      const path = write(x);
      expect(Object.fromEntries(TIERS.map((t) => [t.id, judge(t, path).verdict]))).toEqual(all('rejected'));
    }, 900_000);
  }

  it('compiles ordinary names to one script', () => {
    const scripts = new Set<string>();
    for (const x of [{}, { method: 'selfish', helper: 'unknown' }, { method: 'Self', helper: 'letter', param: 'iff' }]) {
      const path = write(x);
      for (const tier of TIERS) scripts.add(compileHex(tier, path));
    }
    expect(scripts.size).toBe(1);
    expect([...scripts][0]).toMatch(/^[0-9a-f]+$/);
  }, 900_000);
});
