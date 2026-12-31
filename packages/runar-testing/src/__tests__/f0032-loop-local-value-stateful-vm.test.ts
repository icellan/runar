/**
 * F-0032 (CL-BUG-077), stateful half: a local or property assigned in a loop
 * keeps the value it was assigned, for the next lap and after the loop.
 *
 * The defect is described in
 * conformance/negatives/f0032-loop-local-value-execution-parity.test.ts, which
 * executes the stateless shapes on all seven tiers. In a stateless contract the
 * stale value made the script accept what the source rejects. In a stateful one
 * the SDK computes the next state from the source semantics while the script
 * commits the stale value, so the continuation hash never matches and the UTXO
 * cannot be spent.
 *
 * What this proves: for the TypeScript compiler, in both folding modes, each
 * shape below deploys, is called against `@bsv/sdk`'s real `Spend` behind
 * `MockProvider` broadcast validation, and ends in the state hand-derived from
 * the source.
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

  public step(s: bigint) {
    let acc = 0n;
    let w = 0n;
    ${body}
  }
}
`;
}

/** Called with s = 3 on count = 7. */
const SHAPES: Record<string, { body: string; count: bigint }> = {
  // acc: 3, 4. w: 3, 7.
  ReadAfterLoop: {
    body: `for (let i = 0n; i < 2n; i++) { acc = s + i; w = w + acc; }
    this.count = acc * 100n + w;`,
    count: 407n,
  },
  // acc is 4 at each read. w: 4, 8.
  LoopInArm: {
    body: `for (let i = 0n; i < 2n; i++) { if (s > 0n) { for (let j = 0n; j < 2n; j++) { acc = s + j; } } w = w + acc; }
    this.count = acc * 100n + w;`,
    count: 408n,
  },
  // Lap 0: acc 1, w 1. Lap 1: acc 2, w 3, then acc = 4.
  LostBetweenLaps: {
    body: `for (let i = 0n; i < 2n; i++) { acc += 1n; w += acc; if (i > 0n) { acc = s + i; } }
    this.count = acc * 100n + w;`,
    count: 403n,
  },
  // count: 3, 4. w: 3, 7.
  Property: {
    body: `for (let i = 0n; i < 2n; i++) { this.count = s + i; w = w + this.count; }
    this.count = this.count * 100n + w;`,
    count: 407n,
  },
};

/** Compile -> deploy -> call against @bsv/sdk's real `Spend` behind broadcast. */
async function run(name: string, body: string, disableConstantFolding: boolean): Promise<unknown> {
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
  await deployed.call('step', [3n], { satoshis: 1000 });
  return (deployed.state as Record<string, unknown>).count;
}

describe('F-0032: a value assigned in a loop reaches the committed state (real Spend)', () => {
  for (const [mode, disableConstantFolding] of [['fold-off', true], ['fold-on', false]] as const) {
    for (const [name, { body, count }] of Object.entries(SHAPES)) {
      it(`${mode} ${name}: spends and commits ${count}`, async () => {
        expect(await run(name, body, disableConstantFolding)).toBe(count);
      });
    }
  }
});
