/**
 * F-0130 (AG-BUG-037, item 2), stateful half: a local rebound in a `for` body
 * inside an `if` arm keeps its new value after the `if`.
 *
 * The defect and its fix are described in
 * conformance/runner/__tests__/f0130-loop-rebind-in-declared-if.test.ts, which
 * executes the stateless shapes on all seven tiers. In a stateless contract
 * the stale value made the script accept what the source rejects. In a
 * stateful one the SDK computes the next state from the source semantics while
 * the script commits the stale value, so the continuation hash never matches:
 * the call is rejected and the UTXO cannot be spent on that path.
 *
 * What this proves: for the TypeScript compiler, in both folding modes, each
 * shape below deploys and is called against `@bsv/sdk`'s real `Spend` behind
 * `MockProvider` broadcast validation, on both arms of the `if`, and ends in
 * the state hand-derived from the source.
 *
 * What it does NOT prove: the other six tiers' stateful output (the
 * conformance test pins their stateless bytes and that all tiers agree), nor
 * any shape outside the seven below.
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

  public step(c: boolean) {
    let acc = 0n;
    let b = 0n;
${body}
  }
}
`;
}

/** `acc` is rebound and read back in the loop; `b` is the `if`'s declared result. */
const LOOP = `for (let i = 0n; i < 2n; i++) { acc += 1n; b = acc; }`;

const SHAPES: Record<string, { body: string; taken: bigint; skipped: bigint }> = {
  // Results declared because the else arm assigns a merged local.
  LocalResult: {
    body: `    if (c) { ${LOOP} } else { b = 4n; }
    this.count = this.count + acc * 10n + b;`,
    taken: 22n,
    skipped: 4n,
  },
  // Results declared because the else arm writes a property.
  PropertyResult: {
    body: `    if (c) { ${LOOP} } else { this.count = this.count + 100n; }
    this.count = this.count + acc * 10n + b;`,
    taken: 22n,
    skipped: 100n,
  },
  // The loop sits in the else arm.
  LoopInElseArm: {
    body: `    if (c) { b = 4n; } else { ${LOOP} }
    this.count = this.count + acc * 10n + b;`,
    taken: 4n,
    skipped: 22n,
  },
  // The loop sits under an inner `if` that declares no results, three laps.
  // Before the fix the script committed the FIRST lap's values.
  NestedInnerIfThreeLaps: {
    body: `    if (c) { if (this.count >= 0n) { for (let i = 0n; i < 3n; i++) { acc += 1n; b = acc; } } } else { b = 4n; }
    this.count = this.count + acc * 10n + b;`,
    taken: 33n,
    skipped: 4n,
  },
  // The same, with a plain assignment that never reads the old value.
  NestedInnerIfPlainAssignment: {
    body: `    if (c) { if (this.count >= 0n) { for (let i = 0n; i < 3n; i++) { acc = i + 5n; } } } else { b = 4n; }
    this.count = this.count + acc * 10n + b;`,
    taken: 70n,
    skipped: 4n,
  },
  // Issue #280: no results are declared, because nothing outside a loop is
  // assigned. Refused before that fix.
  NoResultsLoopInElse: {
    body: `    if (c) { } else { ${LOOP} }
    this.count = this.count + acc * 10n + b;`,
    taken: 0n,
    skipped: 22n,
  },
  NoResultsLoopInBothArms: {
    body: `    if (c) { ${LOOP} } else { for (let i = 0n; i < 3n; i++) { acc = i + 5n; } }
    this.count = this.count + acc * 10n + b;`,
    taken: 22n,
    skipped: 70n,
  },
};

/** Compile -> deploy -> call against @bsv/sdk's real `Spend` behind broadcast. */
async function run(name: string, body: string, disableConstantFolding: boolean, c: boolean): Promise<unknown> {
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
  const deployed = new RunarContract(r.artifact as never, [0n]);
  deployed.connect(provider, signer);
  await deployed.deploy({ satoshis: 1000 });
  await deployed.call('step', [c], { satoshis: 1000 });
  return (deployed.state as Record<string, unknown>).count;
}

describe('F-0130: a local rebound in a loop inside an if arm survives the if (stateful, real Spend)', () => {
  for (const [mode, disableConstantFolding] of [['fold-off', true], ['fold-on', false]] as const) {
    for (const [name, { body, taken, skipped }] of Object.entries(SHAPES)) {
      it(`${mode} ${name}: the taken arm spends and commits ${taken}`, async () => {
        expect(await run(name, body, disableConstantFolding, true)).toBe(taken);
      });
      it(`${mode} ${name}: the other arm spends and commits ${skipped}`, async () => {
        expect(await run(name, body, disableConstantFolding, false)).toBe(skipped);
      });
    }
  }
});
