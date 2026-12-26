import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

// F-0458 (CL-BUG-374): the string of a .runar.java `new BigInteger(str[, radix])` is
// one optional sign and one or more ASCII digits of the radix, as
// java.math.BigInteger reads it (which also takes non-ASCII digits; no tier does).
// This tier used BigInt(), which also takes a 0x/0o/0b prefix, white space and "",
// and it refused a sign with an explicit radix.
//
// What this proves, for this tier: the listed strings are refused with a `cannot
// parse` diagnostic, and signed, upper-case and leading-zero strings keep their
// value. What it does not prove: the other tiers and the emitted script
// (conformance/negatives/f0458-java-biginteger-string-digits-parity.test.ts).

const src = (args: string) => `import runar.lang.SmartContract;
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
  '"1_6"',
  '"_5"',
  '"5_"',
  '"0x1f", 16',
  '"0b101", 2',
  '"0o17", 8',
  '"f_f", 16',
  '"\u0661\u0662"',
  '"\uff11\uff12", 16',
  '"\\u0031", 36',
  '"\\b1", 16',
];

const ACCEPTED: [string, bigint][] = [
  ['"16"', 16n],
  ['"012"', 12n],
  ['"+5"', 5n],
  ['"-5"', -5n],
  ['"FF", 16', 255n],
  ['"0b1", 16', 177n],
  ['"-ff", 16', -255n],
  ['"-101", 2', -5n],
  ['"-z", 36', -35n],
  ['"-123456789012345678901234567890"', -123456789012345678901234567890n],
];

describe('F-0458: new BigInteger(str) takes a sign and digits only', () => {
  it.each(REFUSED)('refuses %s', (args) => {
    const errors = parse(src(args), 'Probe.runar.java').errors.map((e) => e.message);
    expect(errors).toEqual([expect.stringContaining("cannot parse 'new BigInteger(")]);
  });

  it.each(ACCEPTED)('reads %s as %s', (args, value) => {
    const r = parse(src(args), 'Probe.runar.java');
    expect(r.errors).toEqual([]);
    expect(r.contract!.methods[0]!.body[0]).toMatchObject({
      expression: { args: [{ right: { kind: 'bigint_literal', value } }] },
    });
  });
});
