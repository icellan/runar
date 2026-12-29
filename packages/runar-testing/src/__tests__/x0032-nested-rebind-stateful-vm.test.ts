/**
 * X-0032 / F-0031, stateful half: a local reassigned in a nested conditional, or
 * between two conditionals that both reassign it, reaches the committed state.
 *
 * The defects are described in
 * conformance/negatives/x0032-nested-if-rebind-not-merged-execution-parity.test.ts
 * and n512-if-sink-stale-copy-lift-execution-parity.test.ts, which execute the
 * stateless shapes on all seven tiers. In a stateful contract the SDK computes
 * the next state from the source semantics, so a script that keeps an earlier
 * value of the local commits another state and the UTXO cannot be spent.
 *
 * What this proves: for the TypeScript compiler, in both folding modes and for
 * every branch direction, each shape below deploys, is called against
 * `@bsv/sdk`'s real `Spend` behind `MockProvider` broadcast validation, and ends
 * in the state hand-derived from the source.
 *
 * What it does NOT prove: the other six tiers' stateful output, nor any shape
 * outside the ones below.
 */

import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';

const PRIV = PrivateKey.fromString('b1'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

function contract(name: string, body: string): string {
  return `import { StatefulSmartContract } from 'runar-lang';

export class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }

  public step(s: bigint, e: boolean, f: boolean) {
    let x = s;
    let y = 1n;
    ${body}
  }
}
`;
}

type Eval = (s: bigint, e: boolean, f: boolean) => bigint;

/** `count` starts at 7. `want` is the state the source computes, by hand. */
const SHAPES: Record<string, { body: string; want: Eval }> = {
  // x changes twice on one path of a nested conditional and is read after both.
  NestedTwice: {
    body: `if (e) { if (f) { x = x + 5n; x = x + 2n; } } else { y = 4n; }
    this.count = x * 10n + y;`,
    want: (s, e, f) => (e && f ? s + 7n : s) * 10n + (e ? 1n : 4n),
  },
  // The outer arm also writes the property.
  PropertyInOuterArm: {
    body: `if (e) { this.count = this.count + 1n; if (f) { x = x + 5n; x = x + 2n; } } else { y = 4n; }
    this.count = this.count * 100n + x * 10n + y;`,
    want: (s, e, f) => (e ? 8n : 7n) * 100n + (e && f ? s + 7n : s) * 10n + (e ? 1n : 4n),
  },
  // The property is written only in the nested arm, from the new local.
  PropertyInNestedArm: {
    body: `if (e) { if (f) { x = x + 5n; this.count = x; x = x + 2n; } else { y = y + 1n; } }
    this.count = this.count * 100n + x * 10n + y;`,
    want: (s, e, f) => (e && f ? s + 5n : 7n) * 100n + (e && f ? s + 7n : s) * 10n + (e && !f ? 2n : 1n),
  },
  // Two conditionals reassign x and y, with x reassigned between them (F-0031).
  Sequential: {
    body: `x = x + 1n; if (e) { y = y * 2n; x = x + y; }
    x = x + 1n; if (f) { y = y * 2n; x = x + y; }
    this.count = x * 10n + y;`,
    want: (s, e, f) => {
      const y1 = e ? 2n : 1n;
      const x1 = s + 1n + (e ? y1 : 0n);
      const y2 = f ? y1 * 2n : y1;
      return (x1 + 1n + (f ? y2 : 0n)) * 10n + y2;
    },
  },
};

/** Compile -> deploy -> call against @bsv/sdk's real `Spend` behind broadcast. */
async function run(name: string, body: string, args: unknown[], disableConstantFolding: boolean): Promise<unknown> {
  const r = compile(contract(name, body), { fileName: `${name}.runar.ts`, disableConstantFolding });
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
  const deployed = new RunarContract(r.artifact as never, [7n]);
  deployed.connect(provider, signer);
  await deployed.deploy({ satoshis: 1000 });
  await deployed.call('step', args, { satoshis: 1000 });
  return (deployed.state as Record<string, unknown>).count;
}

describe('X-0032: a local reassigned in a nested conditional reaches the committed state (real Spend)', () => {
  for (const [mode, disableConstantFolding] of [['fold-off', true], ['fold-on', false]] as const) {
    for (const [name, { body, want }] of Object.entries(SHAPES)) {
      for (const [e, f] of [[true, true], [true, false], [false, true], [false, false]] as const) {
        it(`${mode} ${name} e=${e} f=${f}: spends and commits ${want(3n, e, f)}`, async () => {
          expect(await run(name, body, [3n, e, f], disableConstantFolding)).toBe(want(3n, e, f));
        });
      }
    }
  }
});
