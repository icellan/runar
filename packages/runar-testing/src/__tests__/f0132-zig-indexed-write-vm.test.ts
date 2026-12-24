/**
 * F-0132 (AG-BUG-039, item 2): a .runar.zig FixedArray written by index,
 * stateful and executed for real (TS tier). This is a CONTROL, green before
 * and after the fix.
 *
 * The defect fixed under F-0132 is in .runar.zig readonly inference: a field
 * with no default that a method writes only by index (`self.vals[1] = v`) was
 * inferred readonly. Such a field must take its value from a constructor
 * parameter, and every tier refuses a FixedArray constructor parameter, so no
 * program that hits the wrong flag ever compiled (see
 * conformance/runner/__tests__/f0132-zig-indexed-write-readonly.test.ts, which
 * holds the red checks). A FixedArray WITH a default is mutable by the default
 * rule and was never affected.
 *
 * What this proves, TS tier, fold on and off: a .runar.zig stateful contract
 * whose defaulted FixedArray is written by index deploys, spends through
 * MockProvider with broadcast validation (the real @bsv/sdk Spend runs the
 * unlocking script against the locking script, including the state
 * continuation check), and commits the written element in the next state,
 * twice in a row.
 *
 * What it does NOT prove: the six non-TS tiers (their bytes for this contract
 * are pinned equal to TS, and to the .runar.ts twin, by the conformance test
 * above); a field with no default (it cannot compile in any tier).
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';

const PRIV = PrivateKey.fromString('b2'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

const CELLS_ZIG = `const runar = @import("runar");

pub const Cells = struct {
    pub const Contract = runar.StatefulSmartContract;

    vals: [3]i64 = .{ 0, 0, 0 },

    pub fn init() Cells {
        return .{};
    }

    pub fn set(self: *Cells, i: i64, v: i64) void {
        self.vals[i] = v;
        runar.assert(v > 0);
    }
};
`;

describe('F-0132: an indexed write to a .runar.zig FixedArray is committed (real Spend)', () => {
  for (const [mode, disableConstantFolding] of [['fold-off', true], ['fold-on', false]] as const) {
    it(`${mode}: set(1, 7) then set(2, 9) commits [0, 7, 9]`, async () => {
      const r = compile(CELLS_ZIG, { fileName: 'Cells.runar.zig', disableConstantFolding });
      expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
      const vals = r.artifact!.stateFields?.find((f) => f.name === 'vals');
      expect(vals, 'vals must be a state field').toBeDefined();

      const signer = new LocalSigner(PRIV.toString());
      const provider = new MockProvider();
      provider.enableBroadcastValidation();
      provider.addUtxo(await signer.getAddress(), {
        txid: 'ef'.repeat(32),
        outputIndex: 0,
        satoshis: 1_000_000,
        script: '76a914' + PKH + '88ac',
      });
      const c = new RunarContract(r.artifact as never, []);
      c.connect(provider, signer);
      await c.deploy({ satoshis: 1000 });
      await c.call('set', [1n, 7n], { satoshis: 1000 });
      expect((c.state as Record<string, unknown>).vals).toEqual([0n, 7n, 0n]);
      await c.call('set', [2n, 9n], { satoshis: 1000 });
      expect((c.state as Record<string, unknown>).vals).toEqual([0n, 7n, 9n]);
    });
  }
});
