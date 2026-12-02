import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

/**
 * F-0075 — the N-205 Rabin key-write rule must attribute each `addOutput`
 * value to the state slot it actually writes, counting a mutable FixedArray as
 * its expanded leaves (pass 03b: `arr` becomes `arr__0 .. arr__{N-1}`).
 *
 * The rule mapped `addOutput(sats, v0, v1, ...)` onto the DECLARED mutable
 * properties, one value each. With `arr: FixedArray<bigint, 3>` declared before
 * `key: RabinPubKey`, `addOutput(1000n, 0n, 0n, 0n, newKey)` was read as
 * `arr = 0n, key = 0n`, so the spender's `newKey` was never inspected and the
 * next UTXO's modulus became whatever the spender chose (n = 1 forges any
 * message one spend later). Every tier compiled it. The same off-by-width
 * mapping also refused an honest call that writes a parameter into an array
 * leaf, because it read that value as the key's.
 *
 * What this proves, per tier:
 *   - the audit's RabArr shape (flat FixedArray before the key, parameter in
 *     the key's slot) is refused with the N-205 sentence naming 'key';
 *   - the same with a nested FixedArray<FixedArray<bigint,2>,2>, so the slot
 *     count is the leaf count, not the outer length;
 *   - a parameter written into an array leaf, with the key's slot fed
 *     `this.key`, is accepted with one hex across all seven tiers;
 *   - an array declared AFTER the key does not shift the key's slot: a
 *     parameter in slot 0 is still refused.
 * What it does NOT prove:
 *   - anything about execution; this is a compile-time refusal gate;
 *   - the `--ir` path: ANF properties are already expanded scalars there, and
 *     that rule is gated by ir-rabin-key-provenance.test.ts;
 *   - the tuple form `addOutput(sats, [ ... ])`, which reaches the same mapping
 *     after unpacking and is not driven here.
 */

const TIERS = buildSourceTiers();
const TMP = mkdtempSync(join(tmpdir(), 'f0075-'));
let n = 0;

function write(text: string): string {
  const dir = mkdtempSync(join(TMP, `c${n++}-`));
  const path = join(dir, 'Probe.runar.ts');
  writeFileSync(path, text);
  return path;
}

const probe = (props: string, params: string, values: string) => `import { StatefulSmartContract, assert, ByteString, RabinSig, RabinPubKey, FixedArray, verifyRabinSig } from 'runar-lang';

export class Probe extends StatefulSmartContract {
${props}
  constructor(key: RabinPubKey) { super(key); this.key = key; }
  public settle(msg: ByteString, sig: RabinSig, padding: ByteString, ${params}) {
    assert(verifyRabinSig(msg, sig, padding, this.key));
    this.addOutput(1000n, ${values});
  }
}
`;

const ARR_FIRST = '  arr: FixedArray<bigint, 3> = [0n, 0n, 0n];\n  key: RabinPubKey;';

const BAD: { name: string; text: string }[] = [
  {
    // runar-audit probes/E-EXEC/p403/RabArr.runar.ts shape.
    name: 'RabArr: flat FixedArray before the key, parameter in the key slot',
    text: probe(ARR_FIRST, 'newKey: RabinPubKey', '0n, 0n, 0n, newKey'),
  },
  {
    name: 'nested FixedArray before the key, parameter in the key slot',
    text: probe(
      '  grid: FixedArray<FixedArray<bigint, 2>, 2> = [[0n, 0n], [0n, 0n]];\n  key: RabinPubKey;',
      'newKey: RabinPubKey',
      '0n, 0n, 0n, 0n, newKey',
    ),
  },
  {
    name: 'FixedArray after the key, parameter in the key slot',
    text: probe('  key: RabinPubKey;\n  arr: FixedArray<bigint, 3> = [0n, 0n, 0n];', 'newKey: RabinPubKey', 'newKey, 0n, 0n, 0n'),
  },
];

const GOOD: { name: string; text: string }[] = [
  {
    name: 'parameter in an array leaf, key slot fed this.key',
    text: probe(ARR_FIRST, 'x: bigint', '0n, x, 0n, this.key'),
  },
];

const SENTENCE =
  "verifyRabinSig public key property 'key' may only be assigned a contract property or a literal outside the constructor";

describe('F-0075: addOutput values map to expanded FixedArray slots in the Rabin key-write rule', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict === 'rejected'
            ? r.diag.includes(SENTENCE)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-200)}`
            : 'ACCEPTED';
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'rejected'])));
    }, 900_000);
  }

  for (const c of GOOD) {
    it(`accepted with one hex: ${c.name}`, () => {
      const path = write(c.text);
      const hexes = new Map<string, string>();
      for (const tier of TIERS) {
        const hex = compileHex(tier, path);
        expect(hex.length, `${tier.id} control produced no hex`).toBeGreaterThan(0);
        hexes.set(tier.id, hex);
      }
      expect(new Set(hexes.values()).size, 'all tiers agree on the control').toBe(1);
    }, 900_000);
  }
});
