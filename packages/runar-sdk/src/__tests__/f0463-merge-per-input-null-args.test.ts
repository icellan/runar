/**
 * F-0463 — a `null` in `additionalContractInputArgs` follows the same rules as
 * a `null` in the primary args.
 *
 * The per-input resolution gave ANY null ByteString the outpoint stub (re-opening
 * G6), gave a null PubKey the primary's first PubKey, and left a null Sig as 72
 * zero bytes unless the primary had left the same slot null.
 *
 * Proves: a null `memo` is refused; a null Sig / PubKey / `allPrevouts` that the
 * primary set explicitly is resolved for the extra input, and that input then
 * passes the real Script interpreter, on both merge paths (with and without
 * mutable state).
 * Does not prove: the other six SDKs. (A call whose extra inputs would not be
 * rebuilt refuses `additionalContractInputs` outright.)
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { Spend, LockingScript, UnlockingScript, PrivateKey } from '@bsv/sdk';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import type { UTXO } from '../types.js';

const SIGNER_KEY = '0000000000000000000000000000000000000000000000000000000000000007';
const OTHER_PUBKEY = PrivateKey.fromHex('09'.repeat(32)).toPublicKey().toString();

const source = (body: string, params: string, stateful: boolean) => `
  import { StatefulSmartContract, ByteString, Sig, PubKey, assert, len, checkSig, hash256, extractHashPrevouts, extractAmount } from 'runar-lang';

  class Merge extends StatefulSmartContract {
    ${stateful ? '' : 'readonly '}counter: bigint;
    constructor(counter: bigint) { super(counter); this.counter = counter; }
    public go(${params}): void {
      ${body}
      ${stateful
        // An explicit addOutput is what makes a many-to-one merge legal (D25).
        ? 'this.addOutput(extractAmount(this.txPreimage), this.counter + 1n);'
        : 'assert(this.counter >= 0n);'}
    }
  }
`;

async function prepareMerge(src: string, args: unknown[], extraArgs: unknown[]) {
  const { artifact, diagnostics } = compile(src, { fileName: 'Merge.runar.ts' });
  if (!artifact) throw new Error(diagnostics.map((d) => d.message).join('; '));
  const provider = new MockProvider('testnet');
  const signer = new LocalSigner(SIGNER_KEY);
  provider.addUtxo(await signer.getAddress(), {
    txid: '22'.repeat(32),
    outputIndex: 0,
    satoshis: 500_000,
    script: buildP2PKHScript(await signer.getPublicKey()),
  });
  const contract = new RunarContract(artifact, [0n]);
  const script = contract.getLockingScript();
  const primary: UTXO = { txid: 'aa'.repeat(32), outputIndex: 0, satoshis: 10_000, script };
  const extra: UTXO = { txid: 'bb'.repeat(32), outputIndex: 0, satoshis: 10_000, script };
  const c = RunarContract.fromUtxo(artifact, primary);
  c.connect(provider, signer);
  // Without mutable state the injected preimage is a caller-visible last param.
  const preimage = artifact.stateFields?.length ? [] : [null];
  const { tx } = await c.prepareCall('go', [...args, ...preimage], {
    additionalContractInputs: [extra],
    additionalContractInputArgs: [[...extraArgs, ...preimage]],
    ...(artifact.stateFields?.length ? { newState: { counter: 1n } } : {}),
  });
  return { tx, extra };
}

/** Run the extra contract input (index 1) through the real interpreter. */
function spendExtraInput({ tx, extra }: Awaited<ReturnType<typeof prepareMerge>>): boolean {
  const input = tx.inputs[1]!;
  return new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: extra.satoshis,
    lockingScript: LockingScript.fromHex(extra.script),
    transactionVersion: tx.version,
    otherInputs: tx.inputs.filter((_, i) => i !== 1),
    outputs: tx.outputs,
    inputIndex: 1,
    unlockingScript: UnlockingScript.fromHex(input.unlockingScript!.toHex()),
    inputSequence: input.sequence!,
    lockTime: tx.lockTime,
  }).validate();
}

describe('F-0463: null per-input args in a merge', () => {
  it('refuses a null ordinary ByteString', async () => {
    const src = source('assert(len(memo) >= 0n);', 'memo: ByteString', true);
    await expect(prepareMerge(src, ['00'], [null])).rejects.toThrow(/null arg for ByteString param 'memo'/);
  });

  for (const stateful of [true, false]) {
    describe(stateful ? 'with mutable state' : 'without mutable state', () => {
      it('signs a null Sig and takes a null PubKey from the signer', async () => {
        const src = source('assert(checkSig(sig, who));', 'sig: Sig, who: PubKey', stateful);
        const merge = await prepareMerge(src, ['ab'.repeat(71), OTHER_PUBKEY], [null, null]);
        expect(spendExtraInput(merge)).toBe(true);
      });

      it('fills a null allPrevouts the primary passed explicitly', async () => {
        const src = source(
          'assert(hash256(allPrevouts) === extractHashPrevouts(this.txPreimage));', 'allPrevouts: ByteString', stateful);
        const merge = await prepareMerge(src, ['00'.repeat(36)], [null]);
        expect(spendExtraInput(merge)).toBe(true);
      });
    });
  }
});
