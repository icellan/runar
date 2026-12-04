/**
 * F-0133 (AG-BUG-039, item 3): .runar.rb `!` precedence and `x!=y` lexing,
 * compiled by the TS tier and executed for real.
 *
 * Ruby reads `!a == b` as `(!a) == b` and `x!=y` as `x != y`. Each spend goes
 * through MockProvider with broadcast validation, so the real @bsv/sdk Spend
 * runs the unlocking script against the compiled locking script; a failing
 * `assert` makes the call throw.
 *
 * What this proves, TS tier, fold on and off:
 *   - `assert !a == b` spends exactly when `(!a) == b` (i.e. a != b), for all
 *     four boolean inputs. This part is a CONTROL: for booleans `(!a) == b` and
 *     the old wrong reading `!(a == b)` have the same truth table, so it was
 *     green before the fix too. The byte-level red check (wrong bytes vs the
 *     .runar.ts twin) is in
 *     conformance/runner/__tests__/f0133-ruby-bang-precedence.test.ts.
 *   - `assert x!=y` compiles and spends exactly when x != y. Red before the
 *     fix: the source was refused ("Unsupported statement starting with '='").
 *
 * What it does NOT prove: the six non-TS tiers (their bytes for these shapes
 * are pinned to the .runar.ts twin by the conformance test above).
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';

const PRIV = PrivateKey.fromString('b3'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

function bang(body: string): string {
  return `require 'runar'

class Bang < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    @k = k
  end

  runar_public a: Boolean, b: Boolean, x: Bigint, y: Bigint
  def check(a, b, x, y)
${body}
  end
end
`;
}

async function spends(src: string, disableConstantFolding: boolean, args: unknown[]): Promise<boolean> {
  const r = compile(src, { fileName: 'Bang.runar.rb', disableConstantFolding });
  expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: '76a914' + PKH + '88ac',
  });
  const c = new RunarContract(r.artifact as never, [5n]);
  c.connect(provider, signer);
  await c.deploy({ satoshis: 1000 });
  try {
    await c.call('check', args, { satoshis: 1000 });
    return true;
  } catch {
    return false;
  }
}

describe('F-0133: .runar.rb `!a == b` and `x!=y` execute with Ruby semantics (real Spend)', () => {
  for (const [mode, fold] of [['fold-off', true], ['fold-on', false]] as const) {
    it(`${mode}: assert !a == b spends iff (!a) == b`, async () => {
      const src = bang('    assert !a == b');
      for (const a of [false, true]) {
        for (const b of [false, true]) {
          expect(await spends(src, fold, [a, b, 0n, 0n]), `a=${a} b=${b}`).toBe(!a === b);
        }
      }
    });

    it(`${mode}: assert x!=y spends iff x != y`, async () => {
      const src = bang('    assert x!=y');
      for (const [x, y] of [[1n, 2n], [3n, 3n], [-1n, 0n], [-1n, -1n]] as const) {
        expect(await spends(src, fold, [false, false, x, y]), `x=${x} y=${y}`).toBe(x !== y);
      }
    });
  }
});
