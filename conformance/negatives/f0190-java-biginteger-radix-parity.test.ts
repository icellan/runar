import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0190 (CL-BUG-178) — `new BigInteger(str, radix)` in a .runar.java source
// folds to the value java.math.BigInteger gives it in every tier.
//
// The defect, Zig-only, in compilers/zig/src/passes/parse_java.zig
// `parseNewExpr`: the radix argument was consumed and ignored and the string
// decoded as decimal. The audit probe JavaRadix, `a.equals(new
// BigInteger("10", 16))`, compiled in Zig to `5a9c` (a == 10; the audit spent
// it with a = 10 and saw a = 16 refused on bitcoin-sv 1.2.3) where the other
// six tiers emit `609c` (a == 16). `("101", 2)` compiled as 101, `("102", 2)`
// compiled although Java throws, and a hex digit (`"ff", 16`, JavaRadix2)
// was refused. A decimal string was also cut at a 128-byte buffer, so a
// 200-digit string compiled as its first 128 digits.
//
// What this proves, per tier, fold ON and fold OFF:
//   - JavaRadix, JavaRadix2, ("101", 2), secp256k1's order in hex and a
//     200-digit decimal string compile to one hex in all seven tiers, and to
//     the value Java gives (pinned for the small ones);
//   - ("g", 16), ("", 16) and ("102", 2), which java.math.BigInteger rejects,
//     are refused by all seven, Zig with `cannot parse 'new BigInteger("<s>",
//     <radix>)'` (Go and Rust use the same words).
// What it does NOT prove:
//   - ("-z", 36): Zig now folds it to -35 as Go, Rust, Python, Ruby and Java
//     do; the TS tier refuses a signed string with a non-10 radix (open TS
//     gap, see conformance/runner/__tests__/f0135-java-biginteger-signed-string.test.ts);
//   - radix-10 strings Java rejects but some tiers accept ("0x10", "12L",
//     "1_0"): the Zig radix-10 path is unchanged and those stay open;
//   - spend behaviour beyond the pinned bytes.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0190-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'JavaRadix.runar.java');
  writeFileSync(path, text);
  return path;
}

/** The audit probe JavaRadix with its constructor arguments replaced. */
const probe = (args: string) => `package x;
import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;
class JavaRadix extends SmartContract {
    @Public
    void unlock(BigInteger a) {
        assertThat(a.equals(new BigInteger(${args})));
    }
}
`;

const DIGITS_200 = '1' + '2'.repeat(199);

const SAME: { name: string; args: string; hex?: string }[] = [
  { name: 'JavaRadix ("10", 16) is 16', args: '"10", 16', hex: '609c' },
  { name: 'JavaRadix2 ("ff", 16) is 255', args: '"ff", 16', hex: '02ff009c' },
  { name: '("101", 2) is 5', args: '"101", 2', hex: '559c' },
  {
    name: 'secp256k1 n in hex',
    args: '"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16',
    hex: '21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff009c',
  },
  { name: 'a 200-digit decimal string keeps every digit', args: `"${DIGITS_200}"` },
];

const BAD: { name: string; args: string; zig: string }[] = [
  { name: '("g", 16)', args: '"g", 16', zig: `cannot parse 'new BigInteger("g", 16)'` },
  { name: '("", 16)', args: '"", 16', zig: `cannot parse 'new BigInteger("", 16)'` },
  { name: '("102", 2)', args: '"102", 2', zig: `cannot parse 'new BigInteger("102", 2)'` },
];

describe('F-0190: new BigInteger(str, radix) keeps its value in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of SAME) {
    it(`compiles to one hex in all seven tiers: ${c.name}`, () => {
      const path = write(probe(c.args));
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          if (r.verdict === 'rejected') {
            got[tier.id] = `REFUSED: ${r.diag.slice(-200)}`;
            continue;
          }
          const hex = compileHex(t, path);
          if (want === '') want = hex;
          got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
        }
        if (c.hex) expect(want, `fold ${off ? 'off' : 'on'}`).toBe(c.hex);
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }

  for (const c of BAD) {
    it(`refused by all seven tiers: ${c.name}`, () => {
      const path = write(probe(c.args));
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
              ? tier.id !== 'zig' || r.diag.includes(c.zig)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
