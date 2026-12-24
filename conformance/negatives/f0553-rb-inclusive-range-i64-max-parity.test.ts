import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0553 (CL-BUG-187) — a `.runar.rb` inclusive range ending at i64 max.
 *
 * The defect was Zig-only: parse_ruby.zig turned `a..b` into an exclusive
 * bound with an unchecked `b + 1`, so the audit probe RbOver (`for i in
 * 0..9223372036854775807`) aborted the Zig compiler ("panic: integer
 * overflow", exit 134). Measured at HEAD e97a9684b (stale local Zig binary).
 * ts, go, rust, python, ruby and java refuse RbOver for its iteration count
 * (go words it "value 9223372036854775808 does not fit in a 64-bit signed
 * integer").
 *
 * What this proves: every tier refuses RbOver with a diagnostic naming
 * 9223372036854775808, and none crashes (a signalled child is a harness
 * failure, see tier-harness `judge`). For the two-iteration range
 * `9223372036854775806..9223372036854775807` the six other tiers compile one
 * hex and Zig refuses it for the range of the exclusive endpoint: a KNOWN
 * split (this tier's loop model counts in an i64), pinned here so it stays a
 * diagnostic and never becomes a crash again.
 *
 * Locally the Zig rows fail (the stale Zig binary still aborts) until
 * compilers/zig/zig-out/bin/runar-zig is rebuilt from this source (CI pins
 * Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const ZIG_RANGE = 'For loop endpoint 9223372036854775808 does not fit in a 64-bit signed integer';
const SHORT_HEX = '0008feffffffffffff7f517b7c937708ffffffffffffff7f517b7c93777c93009c';

const src = (range: string) => `require 'runar'

class RbOver < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public a: Bigint
  def unlock(a)
    s = 0
    for i in ${range}
      s = s + 1
    end
    assert s + a == @k
  end
end
`;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0553-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'RbOver.runar.rb');
  writeFileSync(path, text);
  return path;
}

function verdictOf(t: Tier, path: string): { verdict: string; diag: string } {
  try {
    return judge(t, path);
  } catch (e) {
    return { verdict: 'crashed', diag: String(e).slice(0, 240) };
  }
}

describe('F-0553: a Ruby inclusive range ending at i64 max is a diagnostic, never a crash', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('refused by every tier: audit probe RbOver (0..9223372036854775807)', () => {
    const path = write(src('0..9223372036854775807'));
    const got: Record<string, string> = {};
    const expected: Record<string, string> = {};
    for (const tier of TIERS) {
      for (const off of [false, true]) {
        const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
        expected[key] = 'rejected';
        const t = off ? foldOff(tier) : tier;
        const r = verdictOf(t, path);
        got[key] =
          r.verdict === 'rejected'
            ? r.diag.includes('9223372036854775808')
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
            : r.verdict === 'crashed'
              ? `CRASHED: ${r.diag}`
              : `ACCEPTED: ${compileHex(t, path)}`;
      }
    }
    expect(got).toEqual(expected);
  }, 900_000);

  it('six tiers compile, Zig refuses for the range: 9223372036854775806..9223372036854775807', () => {
    const path = write(src('9223372036854775806..9223372036854775807'));
    const got: Record<string, string> = {};
    const expected: Record<string, string> = {};
    for (const tier of TIERS) {
      for (const off of [false, true]) {
        const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
        const t = off ? foldOff(tier) : tier;
        if (tier.id === 'zig') {
          expected[key] = 'rejected for the range';
          const r = verdictOf(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(ZIG_RANGE)
                ? 'rejected for the range'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `${r.verdict.toUpperCase()}: ${r.diag}`;
        } else {
          expected[key] = SHORT_HEX;
          got[key] = compileHex(t, path);
        }
      }
    }
    expect(got).toEqual(expected);
  }, 900_000);
});
