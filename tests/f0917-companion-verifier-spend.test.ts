/**
 * F-0917 (CX-GAP-074) and F-0229: CompanionVerifier was never run as a script,
 * and it refused every companion made by an earlier token spend.
 *
 * Proves, on the compiled examples and the @bsv/sdk Spend engine with real
 * signatures and strict rules, for a transaction with the verifier at input 0
 * and an AttributedToken at input 1 running `retire`:
 *   - both inputs accept a companion from `split` (output 0 and output 1), from
 *     `transfer`, and from a deploy;
 *   - the verifier refuses the same transaction when one thing is wrong: the
 *     signature, the transaction data, the parent, the attributes, the output
 *     set, or a parent built to mislead the walk.
 *
 * Does not prove: that the attestor approved the token. The example says so
 * (NOT AUTHENTICATED ISSUANCE).
 */
import { describe, it, expect } from 'vitest';
import { Transaction } from '@bsv/sdk';
import { LocalSigner, RunarContract, computeTemplateHash, resolveSlotLayout } from 'runar-sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { testKey } from '../packages/runar-testing/src/index.js';
import {
  type Coin, coin, compactSize, compileSource, fundingTx, le, lockingScript, outpoint, readSource, runInput, spend, utxoOf,
} from './helpers/covenant-chain.js';

const DIR = 'examples/ts/companion-verifier/';
const VERIFIER_SOURCE = readSource(`${DIR}CompanionVerifier.runar.ts`);
const TOKEN = compileSource(readSource(`${DIR}AttributedToken.runar.ts`), 'AttributedToken.runar.ts');
const VERIFIER = compileSource(VERIFIER_SOURCE, 'CompanionVerifier.runar.ts');
const ALICE = testKey('alice'); // owns the verifier
const BOB = testKey('bob'); // holds the token
const ATTESTOR = testKey('charlie').pubKey;
const PKH = '00'.repeat(20);
const SATS = 1000;

const tokenCtor = (amount: bigint, status = 1n, attestor = ATTESTOR) =>
  [BOB.pubKey, amount, status, attestor, 1n, 'deadbeef'];
const tokenScript = (...args: Parameters<typeof tokenCtor>) => lockingScript(TOKEN, tokenCtor(...args));

const layout = resolveSlotLayout(TOKEN, tokenCtor(1n));
const offsetOf = (name: string) => BigInt(layout.slots.find((s) => s.name === name)!.valueByteOffset);
const verifierCtor = [
  ALICE.pubKey, 0n, offsetOf('attestor'), offsetOf('category'),
  BigInt(layout.codeByteLength) - offsetOf('category') - 1n,
  computeTemplateHash(TOKEN, tokenCtor(1n)), ATTESTOR, ATTESTOR, 5n, 1n,
];

const tokenCall = (c: Coin, method: string, args: unknown[]) => ({
  contract: RunarContract.fromUtxo(TOKEN, utxoOf(c)), method, args, signer: new LocalSigner(BOB.privKey), changePKH: PKH,
});

/** Splits a deployed token of 100 into 30 and 70. */
async function split(): Promise<[Coin, Coin]> {
  const c = coin(fundingTx([tokenScript(100n)], undefined, 2 * SATS)); // funds both outputs
  const r = await spend([c], [tokenCall(c, 'split', [null, BOB.pubKey, 30n, BigInt(SATS)])],
    [30n, 70n].map((a) => ({ satoshis: SATS, script: tokenScript(a) })));
  expect(r.verdicts).toEqual([{ ok: true }]);
  return [r.coin(0), r.coin(1)];
}

interface Options {
  artifact?: RunarArtifact;
  signer?: string;
  parent?: string;
  prevouts?: string;
  expectedOutputs?: string;
}

/** Input 0 verifies the companion at input 1, which retires `amount` tokens. */
async function verify(companion: Coin, amount: bigint, o: Options = {}) {
  const artifact = o.artifact ?? VERIFIER;
  const verifier = coin(fundingTx([lockingScript(artifact, verifierCtor)], ['cd'.repeat(107)]));
  const retired = tokenScript(amount, 3n);
  const outputs = le(SATS, 8) + compactSize(retired.length / 2) + retired;
  const r = await spend(
    [verifier, companion],
    [
      {
        contract: RunarContract.fromUtxo(artifact, utxoOf(verifier)),
        method: 'verifyCompanion',
        args: [null, o.prevouts ?? outpoint(verifier) + outpoint(companion), o.parent ?? companion.txHex, o.expectedOutputs ?? outputs],
        signer: new LocalSigner(o.signer ?? ALICE.privKey),
      },
      tokenCall(companion, 'retire', [null, BigInt(SATS)]),
    ],
    [{ satoshis: SATS, script: retired }],
  );
  return { ...r, verifier };
}

describe('CompanionVerifier and AttributedToken in one transaction', () => {
  it('both inputs accept a companion from a deploy', async () => {
    expect((await verify(coin(fundingTx([tokenScript(100n)])), 100n)).verdicts).toEqual([{ ok: true }, { ok: true }]);
  });

  it('both inputs accept either output of a split', async () => {
    const [to, change] = await split();
    expect(to.tx.inputs[0]!.unlockingScript!.toHex().length / 2).toBeGreaterThanOrEqual(253);
    expect((await verify(to, 30n)).verdicts).toEqual([{ ok: true }, { ok: true }]);
    expect((await verify(change, 70n)).verdicts).toEqual([{ ok: true }, { ok: true }]);
  });

  it('both inputs accept a companion that moved twice', async () => {
    const [, change] = await split();
    const r = await spend([change], [tokenCall(change, 'transfer', [null, BOB.pubKey, BigInt(SATS)])],
      [{ satoshis: SATS, script: tokenScript(70n) }]);
    expect(r.verdicts).toEqual([{ ok: true }]);
    expect((await verify(r.coin(), 70n)).verdicts).toEqual([{ ok: true }, { ok: true }]);
  });

  it('the verifier refuses its own witness in a transaction with another output', async () => {
    const [to] = await split();
    const r = await verify(to, 30n);
    const tx = r.coin().tx;
    tx.outputs[0]!.satoshis = SATS + 1;
    const changed = new Transaction(tx.version, tx.inputs, tx.outputs, tx.lockTime);
    expect(runInput(r.coin().txHex, 0, r.verifier).ok).toBe(true);
    expect(runInput(changed.toHex(), 0, r.verifier).ok).toBe(false);
  });

  it.each<[string, (c: Coin) => Options]>([
    ['a signature by another key', () => ({ signer: BOB.privKey })],
    ['prevouts that are not those of the transaction', (c) => ({ prevouts: 'ee'.repeat(36) + outpoint(c) })],
    ['a parent that is not the parent of the companion', () => ({ parent: fundingTx([tokenScript(30n)]).toHex() })],
    ['an output set that is not that of the transaction', () => ({ expectedOutputs: le(SATS, 8) + '00' })],
  ])('the verifier refuses %s, and the token input is unaffected', async (_name, options) => {
    const [to] = await split();
    expect((await verify(to, 30n, options(to))).verdicts.map((v) => v.ok)).toEqual([false, true]);
  });

  it('the verifier refuses a companion with another attestor or too small an amount', async () => {
    const run = async (script: string, amount: bigint) => (await verify(coin(fundingTx([script])), amount)).verdicts[0]!.ok;
    expect(await run(tokenScript(5n), 5n)).toBe(true);
    expect(await run(tokenScript(4n), 4n)).toBe(false);
    expect(await run(tokenScript(5n, 1n, testKey('dave').pubKey), 5n)).toBe(false);
  });
});

describe('CompanionVerifier: a parent built to mislead the walk', () => {
  const list = (script: string) => '01' + le(1, 8) + compactSize(script.length / 2) + script;
  const mutant = (from: string, to: string): RunarArtifact => {
    expect(VERIFIER_SOURCE).toContain(from);
    return compileSource(VERIFIER_SOURCE.replace(from, to), 'CompanionVerifier.runar.ts');
  };

  // The companion holds 1 token, below the minimum of 5. Its parent hides an
  // output list with a token of 1000000 inside the unlocking script.
  it.each([
    ['0xfd', 253, 8000, 'if (sl === 253n)', 'if (sl === 1253n)'],
    ['0xfe', 254, 70_000, 'assert(sl <= 253n);', ''],
  ])('refuses an output list behind a %s length', async (_marker, misread, length, from, to) => {
    const landing = 1 + misread + 4 - compactSize(length).length / 2;
    const head = '00'.repeat(landing) + list(tokenScript(1_000_000n));
    const c = coin(fundingTx([tokenScript(1n)], [head + '00'.repeat(length - head.length / 2)]));
    expect((await verify(c, 1n)).verdicts.map((v) => v.ok)).toEqual([false, true]);
    // Without the check the hidden list is what the verifier reads.
    expect((await verify(c, 1n, { artifact: mutant(from, to) })).verdicts.map((v) => v.ok)).toEqual([true, true]);
  });

  it('reads the output the companion spends, not the one before it', async () => {
    const tx = fundingTx([tokenScript(1_000_000n), tokenScript(1n), tokenScript(1_000_000n)]);
    expect((await verify(coin(tx, 1), 1n)).verdicts.map((v) => v.ok)).toEqual([false, true]);
    const outputZeroOnly = mutant('if (companionVout === 1n)', 'if (companionVout === 7n)');
    expect((await verify(coin(tx, 1), 1n, { artifact: outputZeroOnly })).verdicts[0]!.ok).toBe(true);
    expect((await verify(coin(tx, 2), 1_000_000n)).verdicts.map((v) => v.ok)).toEqual([false, true]);
  });
});
