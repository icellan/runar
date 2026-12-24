import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * X-0014 — `None` used as a VALUE in a .runar.py contract is refused by every
 * tier, with one shared text.
 *
 * Python spells "not set yet" as `None`. Every tier's Python-format parser
 * used to map the name `None` to the bigint literal 0, so
 * `fee = None; assert_(paid >= fee)` compiled to `paid >= 0` (hex `00a2`,
 * byte-identical to the `fee = 0` control) in all seven tiers, TS reference
 * included, in both fold modes. The same held for `fee: Bigint = None`, a
 * `None` argument, `return None`, a class-level `fee: Bigint = None`
 * property, and `paid == None` (compiled as `paid == 0`, hex `91`).
 *
 * The `-> None` return ANNOTATION is not a value and stays legal (pinned by
 * n409-py-pow-and-none-annotation-parity.test.ts); it is the only exemption,
 * by dispatcher decision. `None` in a type position (`x: None`) was already
 * refused by every tier's type diagnostics and is not touched here.
 *
 * What this proves:
 *   - each value-position shape below is refused by all seven tiers, fold ON
 *     and fold OFF, and every tier's diagnostic carries the shared text;
 *   - the controls (`-> None` on a public and on a private method, True and
 *     False, `fee = 0`, and `None` in comments, docstrings, a bytes literal
 *     and an identifier) are accepted by every tier with byte-identical hex,
 *     and `-> None` compiles to the same hex as the unannotated method.
 * What it does NOT prove:
 *   - the diagnostic's column (only the text is graded);
 *   - that the controls' bytes equal HEAD's (the tracked-source sweep in the
 *     X-0014 report covers that);
 *   - the other formats' null spellings (`null`, `nil`, `undefined`), which
 *     every tier already refuses and which are not changed here.
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const FOLD_OFF: Tier[] = TIERS.map((t) => ({
  ...t,
  argsFor: (s: string) => [...t.argsFor(s), '--disable-constant-folding'],
}));
const TMP = mkdtempSync(join(tmpdir(), 'x0014-'));
const WANT = 'None is not supported: Rúnar has no null value; initialise with an explicit value';
let n = 0;

function write(text: string): string {
  const d = mkdtempSync(join(TMP, `c${n++}-`));
  const p = join(d, 'NoneValue.runar.py');
  writeFileSync(p, text);
  return p;
}

const src = (body: string, opts: { props?: string; helper?: string; annot?: string } = {}) =>
  `from runar import SmartContract, Bigint, ByteString, public, assert_

class NoneValue(SmartContract):
    k: Bigint
${opts.props ?? ''}
    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k
${opts.helper ?? ''}
    @public
    def pay(self, paid: Bigint, b: ByteString)${opts.annot ?? ''}:
${body}
`;

const ID_HELPER = '\n    def f(self, x: Bigint) -> Bigint:\n        return x\n';

// [label, source]: every one used to compile with None read as 0.
const REFUSED: [string, string][] = [
  ['fee = None', src('        fee = None\n        assert_(paid >= fee)')],
  ['fee: Bigint = None', src('        fee: Bigint = None\n        assert_(paid >= fee)')],
  ['None as an argument', src('        assert_(paid >= self.f(None))', { helper: ID_HELPER })],
  ['return None from -> Bigint', src('        assert_(paid >= self.f())', { helper: '\n    def f(self) -> Bigint:\n        return None\n' })],
  ['return None from -> None', src('        self.f()\n        assert_(paid >= 0)', { helper: '\n    def f(self) -> None:\n        return None\n' })],
  ['paid == None', src('        assert_(paid == None)')],
  ['paid != None', src('        assert_(paid != None)')],
  ['class-level fee: Bigint = None', src('        assert_(paid >= self.fee)', { props: '    fee: Bigint = None\n' })],
];

const PLAIN = '        assert_(paid >= self.k)';
const PRIV_CALL = '        self.g(paid)\n        assert_(paid >= self.k)';
const PRIV = (annot: string) => `\n    def g(self, a: Bigint)${annot}:\n        assert_(a >= 0)\n`;

// [label, source, source that must give the same hex in the same tier]
const CONTROLS: [string, string, string][] = [
  ['public -> None', src(PLAIN, { annot: ' -> None' }), src(PLAIN)],
  ['private -> None', src(PRIV_CALL, { helper: PRIV(' -> None') }), src(PRIV_CALL, { helper: PRIV('') })],
  ['True / False', src('        assert_(True)\n        assert_(not False)\n        assert_(paid >= 0)'), src('        assert_(True)\n        assert_(not False)\n        assert_(paid >= 0)')],
  ['fee = 0', src('        fee = 0\n        assert_(paid >= fee)'), src('        fee = 0\n        assert_(paid >= fee)')],
  [
    'None in comments, a docstring, a bytes literal and an identifier',
    src('        """None again"""\n        none_fee = 0  # None\n        assert_(b != b"None")\n        assert_(paid >= none_fee)'),
    src('        none_fee = 0\n        assert_(b != b"None")\n        assert_(paid >= none_fee)'),
  ],
];

describe('X-0014: None as a value in .runar.py is refused by every tier', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
  });

  for (const [mode, tiers] of [['fold-on', TIERS], ['fold-off', FOLD_OFF]] as const) {
    for (const [label, text] of REFUSED) {
      const p = write(text);
      it(`${label} (${mode}): refused by every tier with the shared text`, () => {
        const got: Record<string, string> = {};
        for (const tier of tiers) {
          const r = judge(tier, p);
          if (r.verdict !== 'rejected') got[tier.id] = 'ACCEPTED';
          else if (!r.diag.includes(WANT)) got[tier.id] = `refused without the shared text: ${r.diag.trim().slice(0, 160)}`;
          else got[tier.id] = 'refused';
        }
        expect(got).toEqual(Object.fromEntries(tiers.map((t) => [t.id, 'refused'])));
      }, 300_000);
    }

    for (const [label, text, twin] of CONTROLS) {
      const p = write(text);
      const q = write(twin);
      it(`control ${label} (${mode}): accepted, byte-identical across tiers and to its twin`, () => {
        const hex: Record<string, string> = {};
        for (const tier of tiers) {
          hex[tier.id] = compileHex(tier, p);
          expect(compileHex(tier, q), `${tier.id}: twin hex`).toBe(hex[tier.id]);
        }
        const ref = hex[tiers[0]!.id]!;
        expect(hex).toEqual(Object.fromEntries(tiers.map((t) => [t.id, ref])));
      }, 300_000);
    }
  }
});
