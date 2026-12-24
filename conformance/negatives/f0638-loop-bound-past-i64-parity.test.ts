import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0638 (CL-BUG-409, gaphunt-041) — a counted loop whose literal bound does
 * not fit in an i64.
 *
 * The audit probe LU (`for (let i = 9223372036854775806n; i <
 * 9223372036854775809n; i++)`, three iterations) compiles in ts, go, rust,
 * python, ruby and java to one hex. Measured at HEAD e97a9684b (stale local
 * Zig binary): Zig refused it, on the .ts, .sol and .go surfaces, with "For
 * loop bound must be a compile-time constant (literal or const variable)",
 * which is false of a literal bound.
 *
 * The Zig tier's loop model counts in an i64, so carrying the bound through
 * is not a local change; the item's second option is taken instead: Zig still
 * refuses LU, now with its range sentence "For loop endpoint
 * 9223372036854775809 does not fit in a 64-bit signed integer; the unrolled
 * loop cannot represent it". This test therefore pins a KNOWN split, not
 * parity: the six tiers compile LU to one hex, and Zig refuses it for its
 * range and never with the constant rule.
 *
 * The second row (start 0, so 2^63 + 1 iterations) is refused by all seven
 * tiers with a diagnostic naming 9223372036854775809, and by none with the
 * constant rule.
 * What this does NOT prove: Zig compiling LU (it does not).
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const CONSTANT = 'compile-time constant';
const ZIG_RANGE = 'For loop endpoint 9223372036854775809 does not fit in a 64-bit signed integer';
const LU_HEX = '0008feffffffffffff7f517b7c937708ffffffffffffff7f517b7c937709000000000000008000517b7c93777c93009c';

const ts = (start: string) => `import { SmartContract, assert } from 'runar-lang';

class LU extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(a: bigint) {
    let s: bigint = 0n;
    for (let i = ${start}n; i < 9223372036854775809n; i++) {
      s = s + 1n;
    }
    assert(s + a === this.k);
  }
}
`;

const SOL = `pragma runar ^0.1.0;
contract LU is SmartContract {
    int immutable k;
    constructor(int _k) { k = _k; }
    function unlock(int a) public {
        int s = 0;
        for (int i = 9223372036854775806; i < 9223372036854775809; i++) {
            s = s + 1;
        }
        require(s + a == k);
    }
}
`;

const GO = `package contracts

import runar "github.com/icellan/runar/packages/runar-go"

type LU struct {
\trunar.SmartContract
\tK runar.Int \`runar:"readonly"\`
}

func (c *LU) Unlock(a runar.Int) {
\ts := runar.Int(0)
\tfor i := 9223372036854775806; i < 9223372036854775809; i++ {
\t\ts = s + 1
\t}
\trunar.Assert(s+a == c.K)
}
`;

const SPLIT: { name: string; file: string; text: string }[] = [
  { name: 'audit probe LU (.runar.ts)', file: 'LU.runar.ts', text: ts('9223372036854775806') },
  { name: 'LU (.runar.sol)', file: 'LU.runar.sol', text: SOL },
  { name: 'LU (.runar.go)', file: 'LU.runar.go', text: GO },
];

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0638-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(file: string, text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, file);
  writeFileSync(path, text);
  return path;
}

describe('F-0638: a literal loop bound past i64 is never called "not a compile-time constant"', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of SPLIT) {
    it(`six tiers compile, Zig refuses for the range: ${c.name}`, () => {
      const path = write(c.file, c.text);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          const t = off ? foldOff(tier) : tier;
          if (tier.id === 'zig') {
            expected[key] = 'rejected for the range';
            const r = judge(t, path);
            got[key] =
              r.verdict === 'rejected'
                ? r.diag.includes(ZIG_RANGE) && !r.diag.includes(CONSTANT)
                  ? 'rejected for the range'
                  : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
                : `ACCEPTED: ${compileHex(t, path)}`;
          } else {
            expected[key] = LU_HEX;
            got[key] = compileHex(t, path);
          }
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('refused by every tier, naming the count, never the constant rule: start 0 (2^63 + 1 iterations)', () => {
    const path = write('LU.runar.ts', ts('0'));
    const got: Record<string, string> = {};
    const expected: Record<string, string> = {};
    for (const tier of TIERS) {
      for (const off of [false, true]) {
        const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
        expected[key] = 'rejected';
        const t = off ? foldOff(tier) : tier;
        const r = judge(t, path);
        got[key] =
          r.verdict === 'rejected'
            ? r.diag.includes('9223372036854775809') && !r.diag.includes(CONSTANT)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
            : `ACCEPTED: ${compileHex(t, path)}`;
      }
    }
    expect(got).toEqual(expected);
  }, 900_000);
});
