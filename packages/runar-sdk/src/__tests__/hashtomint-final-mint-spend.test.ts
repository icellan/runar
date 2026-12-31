/**
 * compilers/zig/examples/HashToMint.runar.zig after D18 and F-0163. The example
 * paid the reward with addRawOutput beside an `addOutput(1, rest)` that the final
 * mint skipped, so nothing in the final mint's outputs named the input it spent
 * and one reward output satisfied two final mints in one transaction. It now
 * writes `supply` and pays the reward with addDataOutput: the compiler makes the
 * continuation on every mint and binds it to the spent outpoint. It also reads
 * the outpoint txid through extractOutpoint instead of a raw substr of the
 * preimage (same bytes on chain: BIP-143 offset 68), since the SDK's off-chain
 * derivation cannot evaluate a raw preimage substr. This test drives the mints
 * under @bsv/sdk Spend (difficulty 0, so the proof-of-work gates pass for any
 * nonce):
 *  - a non-final mint (supply 2 * reward) and the final mint (supply == reward)
 *    are accepted, pay the reward, and continue the covenant with the remaining
 *    supply and its full value;
 *  - the covenant the final mint leaves (supply 0) refuses another mint, and
 *    sweep() releases its value; sweep() is refused while a mint is left;
 *  - two final mints in one transaction cannot share outputs.
 * Does not prove: the proof-of-work gates (difficulty 0 here) or other tiers'
 * bytes (the example compiles to the same hex in every tier).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { compile } from 'runar-compiler';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import { assembleMultiContractCall, dryRunMultiContractInput } from '../multi-contract.js';
import { Spend, LockingScript, Transaction } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';

const SRC = readFileSync(join(__dirname, '../../../../compilers/zig/examples/HashToMint.runar.zig'), 'utf8');
const DEPLOYER_KEY = '0000000000000000000000000000000000000000000000000000000000000003';
const MINER_KEY = '0000000000000000000000000000000000000000000000000000000000000005';
const REWARD = 100n;
const INSCRIPTION = '0063036f7264'; // any reward-inscription prefix bytes
const PKH = 'ab'.repeat(20);
const DEPLOY_SATS = 10_000;
const SWEEP = { terminalOutputs: [{ scriptHex: `76a914${PKH}88ac`, satoshis: DEPLOY_SATS - 1_000 }] };

function artifact(): RunarArtifact {
  const r = compile(SRC, { fileName: 'HashToMint.runar.zig' });
  if (!r.success || !r.artifact) {
    throw new Error(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message).join('; '));
  }
  return r.artifact as unknown as RunarArtifact;
}

async function funded(provider: MockProvider, key: string): Promise<LocalSigner> {
  const s = new LocalSigner(key);
  provider.addUtxo(await s.getAddress(), {
    txid: key.slice(0, 64),
    outputIndex: 0,
    satoshis: 500_000,
    script: buildP2PKHScript(await s.getPublicKey()),
  });
  return s;
}

function validateSpend(tx: Transaction, inputIdx: number, sourceTx: Transaction, sourceOutputIdx: number): boolean {
  const input = tx.inputs[inputIdx]!;
  const src = sourceTx.outputs[sourceOutputIdx]!;
  return new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: src.satoshis!,
    lockingScript: src.lockingScript,
    transactionVersion: tx.version,
    otherInputs: tx.inputs
      .filter((_: unknown, i: number) => i !== inputIdx)
      .map((inp, idx) => ({
        inputIndex: idx >= inputIdx ? idx + 1 : idx,
        sourceOutputIndex: inp.sourceOutputIndex,
        sourceTXID: inp.sourceTXID!,
        sequence: inp.sequence,
        unlockingScript: undefined as never,
        sourceSatoshis: 0,
        lockingScript: LockingScript.fromHex(''),
      })),
    outputs: tx.outputs.map((o) => ({ lockingScript: o.lockingScript, satoshis: o.satoshis })),
    unlockingScript: input.unlockingScript,
    inputIndex: inputIdx,
    inputSequence: input.sequence,
    lockTime: tx.lockTime,
  }).validate();
}

async function mint(supply: bigint) {
  const provider = new MockProvider('testnet');
  const deployer = await funded(provider, DEPLOYER_KEY);
  const miner = await funded(provider, MINER_KEY);
  // supply, total_supply, reward, starting_difficulty, difficulty_range, reward_inscription
  const c = new RunarContract(artifact(), [supply, 10n * REWARD, REWARD, 0n, 0n, INSCRIPTION]);
  await c.deploy(provider, deployer, { satoshis: DEPLOY_SATS });
  const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);
  await c.call('redeem', ['00'.repeat(8), PKH], provider, miner);
  const callTx = Transaction.fromHex(provider.getBroadcastedTxs()[1]!);
  const contractPrefix = deployTx.outputs[0]!.lockingScript.toHex().slice(0, 200);
  const continuations = callTx.outputs.filter((o) => o.lockingScript.toHex().startsWith(contractPrefix));
  return { c, deployTx, callTx, continuations, provider, miner };
}

describe('HashToMint: every mint continues the covenant and names the input it spends', () => {
  for (const [name, supply] of [['non-final', 2n * REWARD], ['final', REWARD]] as const) {
    it(`${name} mint: accepted, pays the reward, continues with the remaining supply`, async () => {
      const { c, deployTx, callTx, continuations } = await mint(supply);
      expect(validateSpend(callTx, 0, deployTx, 0)).toBe(true);
      expect(continuations).toHaveLength(1);
      expect(continuations[0]!.satoshis).toBe(DEPLOY_SATS);
      expect(c.state.supply).toBe(supply - REWARD);
      const reward = callTx.outputs.find((o) => o.lockingScript.toHex() === `${INSCRIPTION}76a914${PKH}88ac`);
      expect(reward?.satoshis).toBe(1);
    }, 120_000);
  }

  it('the covenant the final mint leaves refuses another mint', async () => {
    const { c, provider, miner } = await mint(REWARD);
    await expect(c.call('redeem', ['00'.repeat(8), PKH], provider, miner))
      .rejects.toThrow(/refusing to broadcast invalid transaction[\s\S]*OP_VERIFY requires the top stack value to be truthy/);
  }, 120_000);

  for (const [name, supply] of [['supply == reward', REWARD], ['supply == 2 * reward', 2n * REWARD]] as const) {
    it(`sweep() is refused before the last mint (${name})`, async () => {
      const provider = new MockProvider('testnet');
      const deployer = await funded(provider, DEPLOYER_KEY);
      const c = new RunarContract(artifact(), [supply, 10n * REWARD, REWARD, 0n, 0n, INSCRIPTION]);
      await c.deploy(provider, deployer, { satoshis: DEPLOY_SATS });
      await expect(c.call('sweep', [], provider, deployer, SWEEP))
        .rejects.toThrow(/refusing to broadcast invalid transaction[\s\S]*The top stack element must be truthy after script evaluation/);
    }, 120_000);
  }

  it('sweep() releases the value the final mint leaves', async () => {
    const { c, callTx, continuations, provider, miner } = await mint(REWARD);
    await c.call('sweep', [], provider, miner, SWEEP);
    const sweepTx = Transaction.fromHex(provider.getBroadcastedTxs()[2]!);
    const at = callTx.outputs.indexOf(continuations[0]!);
    expect(sweepTx.inputs[0]!.sourceTXID).toBe(callTx.id('hex'));
    expect(sweepTx.inputs[0]!.sourceOutputIndex).toBe(at);
    expect(validateSpend(sweepTx, 0, callTx, at)).toBe(true);
    expect(sweepTx.outputs.map((o) => [o.lockingScript.toHex(), o.satoshis])).toEqual([[`76a914${PKH}88ac`, DEPLOY_SATS - 1_000]]);
    expect(c.currentUtxo).toBeNull();
  }, 120_000);

  it('sweep() leaves no release-trap warning', () => {
    const r = compile(SRC, { fileName: 'HashToMint.runar.zig' });
    expect(r.diagnostics.map((d) => d.message)).toEqual([]);
  });

  it('two final mints in one transaction: at most one input verifies', async () => {
    const { c, callTx, continuations } = await mint(REWARD);
    const spent = { txid: callTx.inputs[0]!.sourceTXID!, outputIndex: 0 };
    const art = artifact();
    const inputs = [spent, { txid: 'c1'.repeat(32), outputIndex: 1 }].map((o) => {
      const contract = new RunarContract(art, [REWARD, 10n * REWARD, REWARD, 0n, 0n, INSCRIPTION]);
      return {
        contract, method: 'redeem', args: ['00'.repeat(8), PKH], newAmount: BigInt(DEPLOY_SATS),
        utxo: { ...o, satoshis: DEPLOY_SATS, script: contract.getLockingScript() },
        changePKH: '22'.repeat(20), changeAmount: 9_000n,
      };
    });
    expect(c.state.supply).toBe(0n);
    const { txHex } = await assembleMultiContractCall(inputs, [
      { satoshis: DEPLOY_SATS, script: continuations[0]!.lockingScript.toHex() },
      { satoshis: 1, script: `${INSCRIPTION}76a914${PKH}88ac` },
      { satoshis: 9_000, script: buildP2PKHScript('22'.repeat(20)) },
    ], { dryRun: false });
    expect(inputs.map((i, k) => dryRunMultiContractInput(txHex, k, i.utxo.script, i.utxo.satoshis).valid)).toEqual([true, false]);
  }, 120_000);
});
