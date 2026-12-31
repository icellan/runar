/**
 * F-0950. `conformance/preimage-binding` finds a proven binding blob in each
 * tier's script, and `oppushtx-binding.test.ts` proves the blob on its own.
 * Neither shows that the blob inside a compiled contract reads the preimage the
 * spender pushed, and neither would notice a sighash flag the compiler accepts
 * but nobody proved. This file executes the first and enumerates the second.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { compile } from 'runar-compiler';
import { runStatefulSpend } from '../oracle/index.js';
import { PROVEN_BINDING_FLAGS } from '../oracle/proven-binding-blobs.js';

const PROBE_DIR = join(import.meta.dirname, '../../../../conformance/preimage-binding');

// StatefulBindingAll needs nVersion 2, which this oracle refuses to judge. The
// spends of conformance/sdk-call/binding-variant-spend.test.ts run that
// construction in other contracts.
const PROBES: { file: string; args: unknown[] }[] = [
  { file: 'StatefulBinding.runar.ts', args: [] },
  { file: 'StatefulBindingExplicit.runar.ts', args: [10_000n] },
  { file: 'StatefulBindingAcpExplicit.runar.ts', args: [10_000n] },
];

describe('F-0950: the binding inside a compiled contract reads the pushed preimage', () => {
  for (const { file, args } of PROBES) {
    const spend = (tamperOutput: boolean) => runStatefulSpend({
      source: readFileSync(join(PROBE_DIR, file), 'utf8'),
      fileName: file,
      method: 'bump',
      args,
      constructorArgs: [5n],
      signerKey: 'alice',
      satoshis: 10_000,
      deploySatoshis: 10_000,
      tamperOutput,
    });

    it(`${file}: accepts the preimage of the spending transaction`, async () => {
      const r = await spend(false);
      expect(r.vmError, r.vmError).toBeUndefined();
      expect(r.vmAccepted).toBe(true);
      expect(r.continuationState).toMatchObject({ count: 6n });
    });

    it(`${file}: refuses the same preimage on a transaction with another output 0`, async () => {
      const r = await spend(true);
      expect(r.reachedEngine).toBe(true);
      expect(r.vmAccepted).toBe(false);
      // The derived signature is what fails, not a later check on the outputs.
      expect(r.vmError).toMatch(/CHECKSIG/);
    });
  }
});

describe('F-0950: every sighash flag the compiler accepts has an executed proof', () => {
  const flags = ['ALL', 'NONE', 'SINGLE'].flatMap((b) => [`${b}|FORKID`, `${b}|ANYONECANPAY|FORKID`]);
  const bodies = {
    'mutate-only': 'this.count = this.count + 1n;',
    'explicit output': 'this.addOutput(1000n, this.count + 1n);',
    terminal: 'assert(this.count >= 0n);',
  };
  const seen = new Set<number>();
  for (const flag of flags) {
    for (const [shape, body] of Object.entries(bodies)) {
      it(`${flag}, ${shape} method`, () => {
        const r = compile(`import { StatefulSmartContract, assert } from 'runar-lang';
export class F extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  /** @sighash ${flag} */
  public m() { ${body} }
}`, { fileName: 'F.runar.ts' });
        if (!r.artifact) {
          // Only a refusal of the directive itself may excuse the row.
          expect(r.diagnostics.map((d) => d.message).join('\n')).toMatch(/@sighash|SIGHASH/);
          return;
        }
        // The blob appends the flag byte to the DER signature: PUSH1 <flag> SWAP CAT.
        const baked = [...r.artifact.script.matchAll(/01([0-9a-f]{2})7e21/g)].map((m) => parseInt(m[1]!, 16));
        expect(baked).toHaveLength(1);
        seen.add(baked[0]!);
        expect(PROVEN_BINDING_FLAGS as readonly number[]).toContain(baked[0]);
      });
    }
  }
  it('the rows above reached all six flags', () => {
    expect([...seen].sort((a, b) => a - b)).toEqual([0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3]);
  });
});
