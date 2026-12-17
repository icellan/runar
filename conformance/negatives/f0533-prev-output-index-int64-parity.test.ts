import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge, type Tier } from './tier-harness.js';

/**
 * F-0533 (CL-BUG-087): the index literal of extractPrevOutputScript /
 * requireOutputP2PKH must fit in int64, in every tier, with the shared
 * "must fit in int64" sentence.
 *
 * The defect: Rust narrowed the literal with `to_i128()` and only bounded it
 * below (and above only for requireOutputP2PKH), Python and Ruby did not bound
 * it at all, so `extractPrevOutputScript(18446744073709551616n, h)` compiled
 * there to an ABI witness parameter named with a 20-digit index, while TS, Go
 * and Java refused it. A literal above i128 got Rust's misleading "must be an
 * integer literal".
 *
 * What this proves: both just-out-of-int64 literals (2^64, -2^64), and one
 * above i128, are refused by every available tier, and every tier but Zig
 * names the int64 rule (Zig prints only "TypeCheckFailed" from its CLI). The
 * in-range control (5n) compiles to the same bytes in every tier.
 * What it does NOT prove: anything about indices inside int64 beyond the
 * control, or the --ir path.
 */

const TIERS: Tier[] = buildSourceTiers().filter((t) => t.cmd !== null);
const TMP = mkdtempSync(join(tmpdir(), 'f0533-'));
let n = 0;
const write = (text: string): string => {
  const d = mkdtempSync(join(TMP, `c${n++}-`));
  const p = join(d, 'PrevIdx.runar.ts');
  writeFileSync(p, text);
  return p;
};

const src = (idx: string) => `import { SmartContract, ByteString, assert, len, extractPrevOutputScript } from 'runar-lang';

class PrevIdx extends SmartContract {
  readonly h: ByteString;

  constructor(h: ByteString) {
    super(h);
    this.h = h;
  }

  public peek(x: bigint) {
    const s = extractPrevOutputScript(${idx}, this.h);
    assert(len(s) > x);
  }
}
`;

const WANT = 'extractPrevOutputScript() argument 1 (index) must fit in int64';
const REFUSED: [string, string][] = [
  ['2^64', '18446744073709551616n'],
  ['-2^64', '-18446744073709551616n'],
  ['2^128', '340282366920938463463374607431768211456n'],
];

describe('F-0533: an out-of-int64 prev-output index literal is refused by every tier', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
  });

  for (const [label, idx] of REFUSED) {
    const p = write(src(idx));
    it(`index ${label}: refused by every tier with the shared text`, () => {
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, p);
        if (r.verdict !== 'rejected') got[tier.id] = 'ACCEPTED';
        else if (tier.id !== 'zig' && !r.diag.includes(WANT)) {
          got[tier.id] = `refused without the shared text: ${r.diag.trim().slice(0, 160)}`;
        } else got[tier.id] = 'refused';
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused'])));
    }, 300_000);
  }

  it('control index 5: accepted with the same bytes by every tier', () => {
    const p = write(src('5n'));
    const hex: Record<string, string> = {};
    for (const tier of TIERS) hex[tier.id] = compileHex(tier, p);
    const ref = hex[TIERS[0]!.id]!;
    expect(hex).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, ref])));
  }, 300_000);
});
