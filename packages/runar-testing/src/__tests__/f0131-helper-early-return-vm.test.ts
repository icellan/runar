/**
 * F-0131 (AG-BUG-037, item 3): a `return` in a private helper, stateful and
 * executed for real (TS tier).
 *
 * The defect fixed under F-0131: an if arm whose only statement is
 * `return r`, with `r` a local declared before the `if`, carried no value in
 * every tier's ANF lowering (the `@ref:` load that makes the returned value
 * the arm's last binding was skipped when the arm had no bindings yet). The
 * helper silently returned something else. In a stateful contract that is
 * a committed state the source never computes (or an unspendable path).
 *
 * What this proves, TS tier, fold on and off: each shape deploys, spends
 * through MockProvider with broadcast validation (the real @bsv/sdk Spend
 * runs the unlocking against the locking script), and commits the state the
 * source computes with real early exit, on both the early-exit path and the
 * fall-through path. `GuardReturnsOuterLocal` and
 * `TailIfElseReturnsOuterLocal` committed 0 before the fix. The
 * `OutputHelper*` shapes (ANF-inlined, because the helper calls addOutput)
 * could not be spent on the guard path before the fix; for them the step
 * also checks the helper's value against `e`, and `e + 1` must be rejected. `GuardSkipsWrite` is a control:
 * a guard whose skipped tail is a property write; it was already correct.
 *
 * What it does NOT prove: the six non-TS tiers (their bytes for these
 * mechanisms are pinned against TS and executed statelessly in
 * conformance/runner/__tests__/f0131-helper-early-return.test.ts, which also
 * pins the OutputHelper* bytes across all seven tiers); void helpers
 * that call addOutput after a guard (they compile, identically in all seven
 * tiers, but are not executed here); a void helper whose guard path emits no
 * output while the other path calls addOutput (its guard path cannot be spent
 * through the TS SDK; open item).
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';

const PRIV = PrivateKey.fromString('b1'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

function contract(name: string, step: string, helper: string): string {
  return `import { StatefulSmartContract } from 'runar-lang';

export class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }

  public step(a: bigint${step.includes('=== e') ? ', e: bigint' : ''}) {
    ${step}
  }

  ${helper}
}
`;
}

/**
 * `expect`: the committed count per input `a`. `returns` (shapes whose step
 * takes `e`): the helper's value per `a`; the step is called with it, and with
 * it + 1, which must be rejected.
 */
const SHAPES: Record<string, {
  step: string; helper: string; expect: Record<string, bigint>; returns?: Record<string, bigint>;
}> = {
  GuardReturnsOuterLocal: {
    step: 'this.count = this.count + this.h(a);',
    helper: 'private h(a: bigint): bigint { let r = a + 1n; if (a === 1n) { return r; } return r + 100n; }',
    expect: { '1': 2n, '2': 103n },
  },
  TailIfElseReturnsOuterLocal: {
    step: 'this.count = this.count + this.h(a);',
    helper: 'private h(a: bigint): bigint { let r = a * 3n; if (a === 1n) { return r; } else { return r + 50n; } }',
    expect: { '1': 3n, '2': 56n },
  },
  // Review F-0131 (1): a helper that calls addOutput is inlined at the ANF
  // level (`inlinePrivateMethodCall`), a different path from the stack-level
  // inlining above. There even a PARAMETER returned from an empty arm is an
  // alias that emits nothing, and the guard path was unspendable at HEAD. The
  // committed state is the addOutput value, count + a.
  OutputHelperReturnsParam: {
    step: 'let v = this.h(a); assert(v === e);',
    helper: 'private h(a: bigint): bigint { this.addOutput(1000n, this.count + a); if (a === 1n) { return a; } return a + 100n; }',
    expect: { '1': 1n, '2': 2n },
    returns: { '1': 1n, '2': 102n },
  },
  OutputHelperReturnsLocal: {
    step: 'let v = this.h(a); assert(v === e);',
    helper: 'private h(a: bigint): bigint { this.addOutput(1000n, this.count + a); let r = a * 2n; if (a === 1n) { return r; } return r + 100n; }',
    expect: { '1': 1n, '2': 2n },
    returns: { '1': 2n, '2': 104n },
  },
  GuardSkipsWrite: {
    step: 'this.bump(a);',
    helper: 'private bump(a: bigint): void { if (a === 1n) { return; } this.count = this.count + a * 10n; }',
    expect: { '1': 0n, '2': 20n },
  },
};

async function run(name: string, step: string, helper: string, disableConstantFolding: boolean, args: bigint[]): Promise<unknown> {
  const r = compile(contract(name, step, helper), { fileName: `${name}.runar.ts`, disableConstantFolding });
  if (!r.success || !r.artifact) {
    throw new Error(`compile failed: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  }
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: '76a914' + PKH + '88ac',
  });
  const deployed = new RunarContract(r.artifact as never, [0n]);
  deployed.connect(provider, signer);
  await deployed.deploy({ satoshis: 1000 });
  await deployed.call('step', args, { satoshis: 1000 });
  return (deployed.state as Record<string, unknown>).count;
}

describe('F-0131: a return in a private helper, stateful (real Spend)', () => {
  for (const [mode, disableConstantFolding] of [['fold-off', true], ['fold-on', false]] as const) {
    for (const [name, { step, helper, expect: want, returns }] of Object.entries(SHAPES)) {
      for (const [a, count] of Object.entries(want)) {
        const args = (e?: bigint): bigint[] => (e === undefined ? [BigInt(a)] : [BigInt(a), e]);
        const ret = returns?.[a];
        it(`${mode} ${name}: a=${a} spends and commits ${count}`, async () => {
          expect(await run(name, step, helper, disableConstantFolding, args(ret))).toBe(count);
        });
        if (ret !== undefined) {
          it(`${mode} ${name}: a=${a} with the wrong value ${ret + 1n} is rejected`, async () => {
            await expect(run(name, step, helper, disableConstantFolding, args(ret + 1n))).rejects.toThrow();
          });
        }
      }
    }
  }
});
