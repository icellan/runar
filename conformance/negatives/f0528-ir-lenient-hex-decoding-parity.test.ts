import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildIrTiers, compileHex, verdict, type Tier } from './tier-harness.js';

/**
 * F-0528 (CL-BUG-055): `--ir` byte and number literals are decoded strictly in
 * every tier.
 *
 * The defect: three tiers accepted malformed encodings the others refuse.
 *   - Python decoded hex with `bytes.fromhex`, which skips ASCII whitespace,
 *     so a load_const `"ca fe"` or an initialValue `"de ad be ef"` compiled to
 *     the bytes with the spaces removed.
 *   - Java decoded hex with `Character.digit`, which accepts the full-width
 *     forms U+FF10..U+FF19 / U+FF21..U+FF26 / U+FF41..U+FF46, so `"ｃａｆｅ"`
 *     compiled to `cafe`; and its JSON number reader used `Character.isDigit`,
 *     so a bare `١` (ARABIC-INDIC DIGIT ONE, not JSON) compiled as 1.
 *   - Go decoded a load_const `"value": null` as an empty ByteString (OP_0).
 *
 * Round 2 (review): Java's JSON reader still accepted the non-JSON numbers
 * `+1`, `01` and `-01`, and `\u` escapes whose four digits were full-width or
 * signed (Integer.parseInt accepts both). Go compiled a bigint property
 * `initialValue` of `1.5` as 1, `1e2` as 100 and `1e-2` as 0, although it
 * refuses the same literals in load_const and the other tiers refuse them.
 *
 * The cases below are refused by every available tier; the controls (plain,
 * upper-case hex in both positions) compile to the same bytes in every tier, so
 * the refusals are about the malformed literal and not the program.
 *
 * What this does NOT prove: that the tiers refuse with the same sentence (they
 * do not; each tier keeps its own hex-decoder message), or anything about the
 * source path, whose parsers never produce such literals.
 */

const TIERS: Tier[] = buildIrTiers().filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0528-ir-hex-'));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));
let n = 0;
const writeText = (text: string): string => {
  const p = join(DIR, `c${n++}.ir.json`);
  writeFileSync(p, text);
  return p;
};

const unlock = (rhs: unknown) => ({
  body: [
    { name: 't0', value: { kind: 'load_param', name: 'x' } },
    { name: 't1', value: rhs },
    { name: 't2', value: { kind: 'bin_op', left: 't0', op: '===', result_type: 'bytes', right: 't1' } },
    { name: 't3', value: { kind: 'assert', value: 't2' } },
  ],
  isPublic: true,
  name: 'unlock',
  params: [{ name: 'x', type: 'ByteString' }],
});
const program = (rhs: unknown, initialValue: unknown) => ({
  contractName: 'HexC',
  methods: [
    {
      body: [{ name: 't0', value: { args: [], func: 'super', kind: 'call' } }],
      isPublic: false,
      name: 'constructor',
      params: [],
    },
    unlock(rhs),
  ],
  parentClass: 'SmartContract',
  properties: [{ initialValue, name: 'k', readonly: true, type: 'ByteString' }],
});
/** load_const in the method body. */
const constIr = (value: unknown) =>
  JSON.stringify(program({ kind: 'load_const', value }, 'deadbeef'));
/** Property initialValue, read by load_prop. */
const propIr = (initialValue: unknown) =>
  JSON.stringify(program({ kind: 'load_prop', name: 'k' }, initialValue));

/** A program with a bigint property `k`, compared against parameter `x`. */
const BIGINT_PROP_IR = JSON.stringify({
  contractName: 'NumP',
  methods: [
    {
      body: [{ name: 't0', value: { args: [], func: 'super', kind: 'call' } }],
      isPublic: false,
      name: 'constructor',
      params: [],
    },
    {
      body: [
        { name: 't0', value: { kind: 'load_param', name: 'x' } },
        { name: 't1', value: { kind: 'load_prop', name: 'k' } },
        { name: 't2', value: { kind: 'bin_op', left: 't0', op: '===', right: 't1' } },
        { name: 't3', value: { kind: 'assert', value: 't2' } },
      ],
      isPublic: true,
      name: 'unlock',
      params: [{ name: 'x', type: 'bigint' }],
    },
  ],
  parentClass: 'SmartContract',
  properties: [{ initialValue: 424242, name: 'k', readonly: true, type: 'bigint' }],
});
/** The bigint property's initialValue written as the raw JSON text `raw`. */
const bigintPropRaw = (raw: string) => BIGINT_PROP_IR.replace('424242', raw);
/** A load_const (in place of load_prop k) whose value is the raw JSON text `raw`. */
const bigintConstRaw = (raw: string) =>
  BIGINT_PROP_IR.replace('{"kind":"load_prop","name":"k"}', `{"kind":"load_const","value":${raw}}`);
/** The ByteString load_const's value written as the raw JSON string text `raw`. */
const constRawString = (raw: string) => constIr('cafe').replace('"cafe"', raw);

const REFUSED: [string, string][] = [
  ['load_const with a space', constIr('ca fe')],
  ['load_const with a tab and newline', constIr('ca\tfe\n')],
  ['load_const in full-width hex digits', constIr('ｃａｆｅ')],
  ['load_const value null', constIr(null)],
  // Not JSON: a bare ARABIC-INDIC DIGIT ONE where a number goes.
  ['load_const value as a non-ASCII decimal digit', constIr('cafe').replace('"cafe"', '١')],
  ['initialValue with spaces', propIr('de ad be ef')],
  ['initialValue in full-width hex digits', propIr('ｄｅａｄ')],
  // Round 2: non-JSON numbers (Java accepted them).
  ['load_const value +1', bigintConstRaw('+1')],
  ['load_const value 01', bigintConstRaw('01')],
  ['load_const value -01', bigintConstRaw('-01')],
  ['initialValue +1', bigintPropRaw('+1')],
  ['initialValue 01', bigintPropRaw('01')],
  ['initialValue -01', bigintPropRaw('-01')],
  // Round 2: \u escapes whose digits are full-width or signed (Java accepted them).
  ['load_const string with a full-width \\u escape', constRawString('"ca\\u００６６e"')],
  ['load_const string with a signed \\u escape', constRawString('"ca\\u+066e"')],
  // Round 2: a non-integer bigint initialValue (Go truncated or scaled it).
  ['bigint initialValue 1.5', bigintPropRaw('1.5')],
  ['bigint initialValue 1.0', bigintPropRaw('1.0')],
  ['bigint initialValue 1e2', bigintPropRaw('1e2')],
  ['bigint initialValue 1E2', bigintPropRaw('1E2')],
  ['bigint initialValue 1e-2', bigintPropRaw('1e-2')],
  ['bigint initialValue 100e-2', bigintPropRaw('100e-2')],
];

const CONTROLS: [string, string, string][] = [
  ['load_const', constIr('cafe'), '02cafe87'],
  ['load_const upper case', constIr('CAFE'), '02cafe87'],
  ['initialValue', propIr('deadbeef'), '04deadbeef87'],
  ['initialValue upper case', propIr('DEADBEEF'), '04deadbeef87'],
  ['bigint initialValue 1', bigintPropRaw('1'), '519c'],
  ['bigint initialValue -1', bigintPropRaw('-1'), '4f9c'],
  ['bigint initialValue 100', bigintPropRaw('100'), '01649c'],
  ['bigint initialValue 0', bigintPropRaw('0'), '91'],
  ['load_const value 1', bigintConstRaw('1'), '519c'],
  ['load_const value -1', bigintConstRaw('-1'), '4f9c'],
  ['load_const string with an ASCII \\u escape', constRawString('"ca\\u0066e"'), '02cafe87'],
];

describe('F-0528: --ir hex / number literals are decoded strictly in every tier', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
  });

  for (const [label, text] of REFUSED) {
    const p = writeText(text);
    it(`${label}: refused by every tier`, () => {
      const got: Record<string, string> = {};
      for (const tier of TIERS) got[tier.id] = verdict(tier, p);
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'rejected'])));
    }, 300_000);
  }

  for (const [label, text, want] of CONTROLS) {
    const p = writeText(text);
    it(`control ${label}: accepted with the same bytes by every tier`, () => {
      const got: Record<string, string> = {};
      for (const tier of TIERS) got[tier.id] = compileHex(tier, p).toLowerCase();
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, want])));
    }, 300_000);
  }
});
