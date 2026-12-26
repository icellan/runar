import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// F-0458 (CL-BUG-374) — the string of a .runar.java `new BigInteger(str)` or
// `new BigInteger(str, radix)` is one optional sign and one or more ASCII
// digits of the radix. Nothing else folds, in any tier.
//
// The defect: the hand-written tiers handed the string to their own integer
// library. Measured before the fix with `assertThat(r == new BigInteger(<args>))`:
//   "0x10", "0b11", "0o17": TS and Zig folded 16, 3 and 15; the others refused;
//   "": TS folded 0; "12L": Zig folded 12;
//   " 16 ": TS, Python and Ruby folded 16;
//   ("0x1f", 16), ("0b101", 2), ("0o17", 8): Python and Ruby folded 31, 5, 15;
//   "1_6", "_5", "5_", ("f_f", 16): every tier but Java stripped the `_`;
//   Arabic-Indic and full-width digits: Python and Java folded them.
// TS also refused a signed string with a radix ("-ff", 16), and Zig a signed
// decimal past 64 bits, which java.math.BigInteger accepts.
//
// java.math.BigInteger refuses every refused row except the two with non-ASCII
// digits. It accepts those; Rúnar refuses them in all seven tiers.
//
// What this proves, per tier: the refused rows are refused with `cannot parse
// ... new BigInteger(...`, and the accepted rows compile to the pinned hex.
// What it does NOT prove: the radix rules (F-0757, F-0764); Unicode escapes
// inside the string.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0458-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'Probe.runar.java');
  writeFileSync(path, text);
  return path;
}

const java = (args: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
    @Public
    void unlock(BigInteger r) { assertThat(r == new BigInteger(${args})); }
}
`;

const REFUSED = [
  '"0x10"',
  '"0b11"',
  '"0o17"',
  '"12L"',
  '""',
  '" 16 "',
  '"5\\t"',
  '"5\\n"',
  '"1_6"',
  '"_5"',
  '"5_"',
  '"_"',
  '"-"',
  '"+-5"',
  '"--5"',
  '"0x1f", 16',
  '"0b101", 2',
  '"0o17", 8',
  '"f_f", 16',
  '"f f", 16',
  '" ff", 16',
  '"\u0661\u0662"', // Arabic-Indic 12
  '"\uff11\uff12", 16', // full-width 12
];

const ACCEPTED: [string, string][] = [
  ['"16"', '609c'],
  ['"012"', '5c9c'],
  ['"+5"', '559c'],
  ['"-5"', '01859c'],
  ['"-0"', '91'],
  ['"FF", 16', '02ff009c'],
  ['"0b1", 16', '02b1009c'],
  ['"-ff", 16', '02ff809c'],
  ['"+ff", 16', '02ff009c'],
  ['"-101", 2', '01859c'],
  ['"-z", 36', '01a39c'],
  ['"-123456789012345678901234567890"', '0dd20a3f4eeee073c3f60fe98e819c'],
];

const all = (v: string) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

describe('F-0458: new BigInteger(str) takes a sign and digits only, in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const args of REFUSED) {
    it(`refused: new BigInteger(${args})`, () => {
      const path = write(java(args));
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict !== 'rejected'
            ? `ACCEPTED: ${compileHex(tier, path)}`
            : r.diag.includes('cannot parse') && r.diag.includes('new BigInteger(')
              ? 'refused'
              : `refused with wrong diagnostic: ${r.diag.slice(-240)}`;
      }
      expect(got).toEqual(all('refused'));
    }, 900_000);
  }

  for (const [args, hex] of ACCEPTED) {
    it(`compiles to ${hex}: new BigInteger(${args})`, () => {
      const path = write(java(args));
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'rejected' ? `REFUSED: ${r.diag.slice(-200)}` : compileHex(tier, path);
      }
      expect(got).toEqual(all(hex));
    }, 900_000);
  }
});
