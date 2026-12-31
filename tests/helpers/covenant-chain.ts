/**
 * Builds chains of real covenant transactions and runs every input on the
 * @bsv/sdk Spend engine. Used by the F-0229, F-0917 and F-0258 tests. The first
 * two need a token output made by an earlier covenant spend (a post-genesis
 * UTXO), not a fresh deploy.
 */
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, resolve } from 'node:path';
import { LockingScript, Transaction, UnlockingScript } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract, assembleMultiContractCall } from 'runar-sdk';
import type { MultiContractCallInput, MultiContractCallOutput } from 'runar-sdk';
import { newConsensusSpend } from '../../packages/runar-testing/src/consensus-spend.js';

export const ROOT = resolve(__dirname, '..', '..');

export const sha256 = (hex: string): string => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
export const hash256 = (hex: string): string => sha256(sha256(hex));

export const le = (value: bigint | number, width: number): string => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(value));
  return b.subarray(0, width).toString('hex');
};

export const compactSize = (n: number): string => {
  if (n < 0xfd) return le(n, 1);
  return n <= 0xffff ? 'fd' + le(n, 2) : 'fe' + le(n, 4);
};

export function compileSource(source: string, fileName: string): RunarArtifact {
  const r = compile(source, { fileName });
  if (!r.artifact) throw new Error(JSON.stringify(r.diagnostics));
  return r.artifact;
}

export const readSource = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8');

export interface Coin {
  tx: Transaction;
  txHex: string;
  vout: number;
}

export const coin = (tx: Transaction, vout = 0): Coin => ({ tx, txHex: tx.toHex(), vout });

export const utxoOf = ({ tx, vout }: Coin) => ({
  txid: tx.id('hex'),
  outputIndex: vout,
  satoshis: tx.outputs[vout]!.satoshis!,
  script: tx.outputs[vout]!.lockingScript.toHex(),
});

/** 36-byte outpoint as it is serialized in a transaction. */
export const outpoint = (c: Coin): string => hash256(c.txHex) + le(c.vout, 4);

/** A funding transaction with these unlocking scripts and output scripts, each holding `satoshis`. */
export function fundingTx(outputScripts: string[], scriptSigs: string[] = ['ab'.repeat(107)], satoshis = 1000): Transaction {
  let hex = le(1, 4) + compactSize(scriptSigs.length);
  scriptSigs.forEach((s, i) => {
    hex += le(i + 17, 1).repeat(32) + le(0, 4) + compactSize(s.length / 2) + s + 'ffffffff';
  });
  hex += compactSize(outputScripts.length);
  for (const s of outputScripts) hex += le(satoshis, 8) + compactSize(s.length / 2) + s;
  return Transaction.fromHex(hex + le(0, 4));
}

/** The locking script of `artifact` with this constructor and state. */
export function lockingScript(artifact: RunarArtifact, ctor: unknown[], state?: Record<string, unknown>): string {
  const c = new RunarContract(artifact, ctor);
  if (state) c.setState(state);
  return c.getLockingScript();
}

export interface Verdict {
  ok: boolean;
  error?: string;
}

/** Runs one input of a signed transaction as a node would: real signatures, strict rules. */
export function runInput(txHex: string, i: number, source: Coin): Verdict {
  const tx = Transaction.fromHex(txHex);
  const input = tx.inputs[i]!;
  const u = utxoOf(source);
  try {
    const ok = newConsensusSpend({
      sourceTXID: input.sourceTXID!,
      sourceOutputIndex: input.sourceOutputIndex,
      sourceSatoshis: u.satoshis,
      lockingScript: LockingScript.fromHex(u.script),
      transactionVersion: tx.version,
      otherInputs: tx.inputs.filter((_, j) => j !== i),
      outputs: tx.outputs,
      inputIndex: i,
      unlockingScript: input.unlockingScript!,
      inputSequence: input.sequence ?? 0xffffffff,
      lockTime: tx.lockTime,
    }).validate();
    return { ok };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Signs and runs a transaction that spends `coins` with `calls`. Nothing is
 * evaluated off-chain first, so a refusal is the script's own verdict.
 */
export async function spend(
  coins: Coin[],
  calls: (MultiContractCallInput | null)[],
  outputs: MultiContractCallOutput[],
  opts: { lockTime?: number; sequence?: number } = {},
): Promise<{ coin: (vout?: number) => Coin; verdicts: Verdict[] }> {
  // A `null` call is an input whose script needs no unlocking data.
  const free = calls.map((c) => c === null);
  // The assembler needs a contract for every input, so a free one borrows the
  // first contract; what it builds for that input is dropped below. No other
  // input commits to that script.
  const first = calls.findIndex((c) => c !== null);
  const inputs = calls.map((c, i) => ({
    ...(c ?? calls[first]!),
    utxo: { ...utxoOf(coins[i]!), script: utxoOf(coins[free[i] ? first : i]!).script },
  }));
  const assembled = await assembleMultiContractCall(inputs, outputs, { ...opts, dryRun: false });
  const tx = Transaction.fromHex(assembled.txHex);
  const signed = new Transaction(tx.version, [], [], tx.lockTime);
  tx.inputs.forEach((inp, i) =>
    signed.addInput({ ...inp, unlockingScript: free[i] ? new UnlockingScript() : inp.unlockingScript! }));
  tx.outputs.forEach((o) => signed.addOutput(o));
  const txHex = signed.toHex();
  return {
    coin: (vout = 0) => coin(Transaction.fromHex(txHex), vout),
    verdicts: coins.map((c, i) => runInput(txHex, i, c)),
  };
}
