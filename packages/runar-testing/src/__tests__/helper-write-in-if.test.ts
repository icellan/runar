/**
 * An `if` whose arms write properties through a private method they call. The
 * compilers left those properties out of the node's `results`, so stack lowering
 * dropped the write: the honest continuation was refused and one with the old value
 * accepted.
 *
 * Proves, for the TypeScript tier, both constant folding modes and both arms of every
 * case of conformance/negatives/helper-write-in-if-cases.json: on @bsv/sdk's `Spend`
 * the script accepts the state worked out by hand from the source and refuses the
 * unchanged state, the other arm's state and each half-applied one, and the SDK
 * computes that state itself. The emitted IR gives the same script through
 * `compileFromANF`, the `--ir` route. The `results` lists are the hand-written ones.
 * Does not prove: the other six tiers (conformance/negatives/helper-write-in-if.test.ts
 * and one unit test per tier do).
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { compile, compileFromANF, loadANFFromJSON, type ANFBinding } from 'runar-compiler';
import { LocalSigner, MockProvider, RunarContract } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';

type State = [a: string, b: string];
const { cases } = JSON.parse(
  readFileSync(join(__dirname, '../../../../conformance/negatives/helper-write-in-if-cases.json'), 'utf8'),
) as { cases: Array<{ name: string; source: string; results: string[][]; after: Record<string, State> }> };
const PRIV = PrivateKey.fromString('b1'.repeat(32), 16);
const START: State = ['100', '200'];
const SCRIPT_REFUSAL = /refusing to broadcast invalid transaction[\s\S]*Script evaluation error/;

function build(source: string, disableConstantFolding: boolean) {
  const r = compile(source, { fileName: 'Two.runar.ts', disableConstantFolding });
  if (!r.artifact || !r.anf) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return { artifact: r.artifact, anf: r.anf };
}

function listsIn(bindings: ANFBinding[]): string[][] {
  return bindings.flatMap(({ value: v }) => {
    if (v.kind === 'loop') return listsIn(v.body);
    if (v.kind !== 'if') return [];
    return [...(v.results?.length ? [v.results] : []), ...listsIn(v.then), ...listsIn(v.else)];
  });
}

/** Calls go(5, flag) from START; broadcast validation runs the script on Spend. Without `state` the SDK computes it. */
async function spend(artifact: unknown, flag: bigint, state?: State): Promise<string[]> {
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: `76a914${PRIV.toPublicKey().toHash('hex') as string}88ac`,
  });
  const c = new RunarContract(artifact as never, START.map(BigInt));
  c.connect(provider, signer);
  await c.deploy({ satoshis: 1000 });
  const newState = state && { newState: { a: BigInt(state[0]), b: BigInt(state[1]) } };
  await c.call('go', [5n, flag], { satoshis: 1000, ...newState });
  return [String(c.state.a), String(c.state.b)];
}

describe('a property write in a helper called from an if arm', () => {
  it('has a corpus', () => {
    expect(cases.length).toBeGreaterThanOrEqual(33);
  });

  it.each(cases)('$name lists every written property', ({ source, results }) => {
    expect(build(source, true).anf.methods.flatMap((m) => listsIn(m.body))).toEqual(results);
  });

  describe.each([true, false])('disableConstantFolding: %s', (foldOff) => {
    it.each(cases)('$name accepts only the state its source computes', async ({ source, after }) => {
      const { artifact, anf } = build(source, foldOff);
      const ir = JSON.stringify(anf, (_k, v) => (typeof v === 'bigint' ? Number(v) : v));
      expect(compileFromANF(loadANFFromJSON(ir), { disableConstantFolding: foldOff }).scriptHex).toBe(artifact.script);
      for (const [taken, other, flag] of [['flag=1', 'flag=0', 1n], ['flag=0', 'flag=1', 0n]] as const) {
        const [a, b] = after[taken]!;
        expect(await spend(artifact, flag), `${taken} SDK state`).toEqual([a, b]);
        expect(await spend(artifact, flag, [a, b]), taken).toEqual([a, b]);
        const wrong = [START, after[other]!, [a, START[1]], [START[0], b]] as State[];
        for (const w of wrong.filter((s) => s[0] !== a || s[1] !== b)) {
          await expect(spend(artifact, flag, w), `${taken} accepted ${w.join()}`).rejects.toThrow(SCRIPT_REFUSAL);
        }
      }
    }, 60_000);
  });
});
