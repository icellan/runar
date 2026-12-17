/**
 * F-0465: compilers/zig/examples/HashToMint.runar.zig decoded each hash byte
 * with a bare `bin2num(substr(hash, i, 1))`. OP_BIN2NUM is signed
 * (sign-magnitude), so a byte 0x80..0xFF decodes to a value <= 0 and passes
 * every `b < 2^k` upper-bound gate: at starting_difficulty = 1 a hash whose
 * leading byte has the high bit set was accepted, so the proof-of-work gate
 * was weaker than written. The example now appends a 0x00 byte before
 * decoding, which reads the byte as unsigned 0..255.
 *
 * The test deploys the example (compiled from the Zig-format source by the
 * TS compiler, the same bytes every tier produces), searches nonces so the
 * spent outpoint's hash256(txid || nonce) has a chosen leading byte, calls
 * `redeem` through the SDK (lenient mode builds the tx without evaluating
 * asserts), and executes the spend under @bsv/sdk Spend:
 *  - adversarial: leading byte >= 0x80 at difficulty 1 must be REJECTED
 *    (MockProvider executes the spend and refuses the broadcast);
 *  - control: leading byte < 0x80 at difficulty 1 must be ACCEPTED, so the
 *    rejection is the gate and not a broken spend.
 * Does not prove: the gates for bytes 1..3 or higher difficulties (same
 * decode applied to each byte), or anything about the Zig compiler binary
 * (the TS compiler compiles the Zig-format source here).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { compile } from 'runar-compiler';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import { Spend, LockingScript, Transaction, Hash, Utils } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';

const SRC = readFileSync(join(__dirname, '../../../../compilers/zig/examples/HashToMint.runar.zig'), 'utf8');
const DEPLOYER_KEY = '0000000000000000000000000000000000000000000000000000000000000003';
const MINER_KEY = '0000000000000000000000000000000000000000000000000000000000000005';
const REWARD = 100n;
const INSCRIPTION = '0063036f7264';
const PKH = 'ab'.repeat(20);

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
  try {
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
  } catch {
    return false;
  }
}

/** Find an 8-byte nonce whose hash256(txid_internal || nonce) leading byte satisfies `want`. */
function findNonce(deployTx: Transaction, want: (b0: number) => boolean): { nonce: string; b0: number } {
  const txidInternal = deployTx.hash() as number[];
  for (let i = 0; i < 10_000; i++) {
    const nonce = i.toString(16).padStart(16, '0');
    const h = Hash.hash256([...txidInternal, ...Utils.toArray(nonce, 'hex')]);
    if (want(h[0]!)) return { nonce, b0: h[0]! };
  }
  throw new Error('no nonce found');
}

async function mintAtDifficulty1(want: (b0: number) => boolean) {
  const provider = new MockProvider('testnet');
  const deployer = await funded(provider, DEPLOYER_KEY);
  const miner = await funded(provider, MINER_KEY);
  // supply, total_supply, reward, starting_difficulty, difficulty_range, reward_inscription
  const c = new RunarContract(artifact(), [2n * REWARD, 10n * REWARD, REWARD, 1n, 0n, INSCRIPTION]);
  await c.deploy(provider, deployer, { satoshis: 10_000 });
  const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);
  const { nonce, b0 } = findNonce(deployTx, want);
  await c.call('redeem', [nonce, PKH], provider, miner);
  const callTx = Transaction.fromHex(provider.getBroadcastedTxs()[1]!);
  // Sanity: the call spends the deploy output, so the hash the script computes is the one we searched.
  expect(Utils.toHex(callTx.inputs[0]!.sourceTXID ? Utils.toArray(callTx.inputs[0]!.sourceTXID!, 'hex').reverse() : []))
    .toBe(Utils.toHex(deployTx.hash() as number[]));
  return { deployTx, callTx, b0 };
}

describe('F-0465: HashToMint proof-of-work reads hash bytes unsigned', () => {
  it('difficulty 1: a hash whose leading byte is 0x80..0xFF is rejected by the script', async () => {
    // MockProvider runs the spend under @bsv/sdk Spend before accepting a
    // broadcast, so the script's rejection surfaces as a refused broadcast.
    // Before the fix this call broadcast and the spend validated.
    await expect(mintAtDifficulty1((b) => b >= 0x80)).rejects.toThrow(
      /refusing to broadcast invalid transaction[\s\S]*OP_VERIFY requires the top stack value to be truthy/,
    );
  }, 120_000);

  it('control: difficulty 1 with a leading byte < 0x80 is accepted', async () => {
    const { deployTx, callTx, b0 } = await mintAtDifficulty1((b) => b < 0x80 && b !== 0);
    expect(b0).toBeLessThan(0x80);
    expect(validateSpend(callTx, 0, deployTx, 0)).toBe(true);
  }, 120_000);
});
