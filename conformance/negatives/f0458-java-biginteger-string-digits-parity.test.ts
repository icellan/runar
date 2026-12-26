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
// Second round (review): a backslash escape in the string. The TS, Go and Ruby
// lexers dropped the backslash of an escape they do not decode, so ("\u0031",
// 36) was 50388589 there (`u0031` in base 36), 1 in Java and refused by the
// other three; ("\b1", 16) was 177. Those lexers now keep the backslash. The
// Java tier sees the string after javac has decoded it, so it compares the value
// with the source text and refuses an escape, a text block and a folded
// `"1" + "6"`, which the other six cannot read. `fromHex` takes the same rule:
// `ByteString.fromHex("\b1")` was the byte b1 in TS, Go and Ruby. So does the
// body of `asm`, where only Java took `"" + "51"`.
//
// What this proves, per tier: the refused rows are refused with `cannot parse
// ... new BigInteger(...`, and the accepted rows compile to the pinned hex.
// What it does NOT prove: the radix rules (F-0757, F-0764).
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
  // Escapes, as they stand in the source file.
  '"\\061"',
  '"\\101", 16',
  '"\\b1", 16',
  '"\\f", 16',
  '"\\s1", 36',
];

/** Refused by every tier, each with its own diagnostic: not one plain literal. */
const REFUSED_FORMS = [
  '"\\x41", 36',
  '"1" + "6"',
  '"16" + ""',
  '"16" /* c */ + ""',
  '"""\n        16"""',
  '("16")',
  // Refused by the source guard (java-unicode-escape-parity.test.ts).
  '"\\u0031", 36',
  '"\\u0031\\u0036", 36',
  '"\\u0031\\u0036"',
  '"\\u005a", 36',
  '"\\u0031", 31',
];

const REFUSED_HEX = ['"\\b1"', '"\\fa"', '"\\u0061b"', '"\\101a"', '"a" + "b"', '"ab" + ""', '"""\n        ab"""'];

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

  const verdicts = (path: string) => Object.fromEntries(TIERS.map((t) => [t.id, judge(t, path).verdict]));

  for (const args of REFUSED_FORMS) {
    it(`refused, any diagnostic: new BigInteger(${JSON.stringify(args)})`, () => {
      expect(verdicts(write(java(args)))).toEqual(all('rejected'));
    }, 900_000);
  }

  const javaHex = (arg: string) =>
    java('"1"')
      .replace('import java.math.BigInteger;', 'import runar.lang.types.ByteString;')
      .replace('BigInteger r', 'ByteString r')
      .replace('r == new BigInteger("1")', `r.equals(ByteString.fromHex(${arg}))`);

  it('compiles a plain ByteString.fromHex', () => {
    const path = write(javaHex('"ab"'));
    expect(Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, path)]))).toEqual(all('01ab87'));
  }, 900_000);

  for (const arg of REFUSED_HEX) {
    it(`refused: ByteString.fromHex(${JSON.stringify(arg)})`, () => {
      expect(verdicts(write(javaHex(arg)))).toEqual(all('rejected'));
    }, 900_000);
  }

  const javaAsm = (body: string) => `import runar.lang.UnsafeSmartContract;
import runar.lang.annotations.Public;
import static runar.lang.Builtins.asm;

class Probe extends UnsafeSmartContract {
    @Public
    void unlock() { asm(${body}, 0, 1); }
}
`;

  it('compiles a plain asm body', () => {
    const path = write(javaAsm('"51"'));
    expect(Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, path)]))).toEqual(all('51'));
  }, 900_000);

  for (const body of ['"" + "51"', '"51" + ""', '"\\u0035\\u0031"', '"\\51"']) {
    it(`refused: asm(${body})`, () => {
      expect(verdicts(write(javaAsm(body)))).toEqual(all('rejected'));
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
