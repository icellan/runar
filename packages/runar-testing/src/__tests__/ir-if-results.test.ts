/**
 * Rule S5 of ir-ref-scope.ts: `compileFromANF` refuses an `if` whose `results` do
 * not list a property one of its arms writes. Stack lowering dropped that write.
 *
 * Proves, for the TypeScript tier: each case of
 * conformance/negatives/ir-if-results-cases.json is refused with the shared
 * diagnostic; each accepted program still compiles, and its script accepts on
 * @bsv/sdk's `Spend` the state worked out by hand from the source (`after`), through
 * both arms.
 * Does not prove: the other six tiers (conformance/negatives/ir-if-results.test.ts
 * and one unit test per tier do), or a write made by a private method an arm calls.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { compile, compileFromANF, loadANFFromJSON } from 'runar-compiler';
import { LocalSigner, MockProvider, RunarContract } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';

interface Program { name: string; ir: unknown }
const CORPUS = JSON.parse(
  readFileSync(join(__dirname, '../../../../conformance/negatives/ir-if-results-cases.json'), 'utf8'),
) as {
  accept: Array<Program & { source: string; after: Record<string, [string, string]> }>;
  cases: Array<Program & { error: string }>;
};
const lower = (c: Program) => compileFromANF(loadANFFromJSON(JSON.stringify(c.ir)));
const PRIV = PrivateKey.fromString('b1'.repeat(32), 16);

/** The [a, b] state after go(5, flag) from a=100, b=200; broadcast validation runs the IR's script on Spend. */
async function stateAfter(source: string, ir: Program, flag: bigint): Promise<string[]> {
  const r = compile(source, { fileName: 'Two.runar.ts', disableConstantFolding: true });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  const fromIr = lower(ir);
  const artifact = {
    ...r.artifact,
    script: fromIr.scriptHex!,
    constructorSlots: fromIr.constructorSlots,
    codeSeparatorIndex: fromIr.codeSeparatorIndices?.at(-1),
    codeSeparatorIndices: fromIr.codeSeparatorIndices,
  };
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: `76a914${PRIV.toPublicKey().toHash('hex') as string}88ac`,
  });
  const c = new RunarContract(artifact as never, [100n, 200n]);
  c.connect(provider, signer);
  await c.deploy({ satoshis: 1000 });
  await c.call('go', [5n, flag], { satoshis: 1000 });
  return [String(c.state.a), String(c.state.b)];
}

describe('an if on --ir lists every property its arms write', () => {
  it('has a corpus', () => {
    expect(CORPUS.cases.length).toBeGreaterThanOrEqual(10);
    expect(CORPUS.accept.length).toBeGreaterThanOrEqual(10);
  });

  it.each(CORPUS.cases)('refuses $name', (c) => {
    expect(() => lower(c)).toThrow(c.error);
  });

  it.each(CORPUS.accept)('$name spends to the state its source computes', async (a) => {
    expect(await stateAfter(a.source, a, 1n)).toEqual(a.after['flag=1']);
    expect(await stateAfter(a.source, a, 0n)).toEqual(a.after['flag=0']);
  });
});
