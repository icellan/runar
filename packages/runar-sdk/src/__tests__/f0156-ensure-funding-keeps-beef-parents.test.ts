/**
 * F-0156 (AG-BUG-074 part 1): `WalletProvider.ensureFunding` stripped the
 * parent transactions out of the BEEF the wallet returned.
 *
 *   tx = Transaction.fromAtomicBEEF(result.tx);   // inputs linked to parents
 *   const rawHex = tx.toHex();                     // raw tx only
 *   await this.broadcastTx(Transaction.fromHex(rawHex));
 *
 * `fromAtomicBEEF` links every input of the funding tx to its parent from the
 * BEEF (`input.sourceTransaction`). Re-parsing `toHex()` drops those links, so
 * `broadcastTx` had to look each parent up again through `fetchRawTx` — the
 * local cache (which only holds txs this provider broadcast) or the optional
 * overlay. A real wallet funds from its own UTXOs, which this provider has
 * never seen, so with no overlay the funding broadcast failed with
 * "could not fetch parent tx" even though the wallet had handed over every
 * parent it needed. EF (and an injected Broadcaster) needs each input's
 * source output, which only the BEEF carried.
 *
 * The test builds a real two-tx BEEF with @bsv/sdk: a parent anchored by a
 * merkle path (BUMP) and a funding tx spending it, wrapped as AtomicBEEF the
 * way a BRC-100 `createAction` returns it.
 *
 * What it proves:
 *   - the funding tx reaches the broadcaster with its BEEF ancestry intact:
 *     an injected Broadcaster receives a tx whose AtomicBEEF serialisation is
 *     byte-identical to what the wallet returned (parent + merkle path kept);
 *   - the default EF path posts an EF body whose input carries the parent's
 *     source output, without any parent lookup (no overlay, empty cache);
 *   - the raw tx cached under the wallet's txid is unchanged (still the bare
 *     funding tx hex), so child EF builds behave as before;
 *   - a BEEF whose subject tx has no inputs still funds as before, and a
 *     malformed BEEF still fails closed (covered by the F-248 test).
 *
 * What it does not prove:
 *   - that ARC or a node accepts the tx (the network is stubbed);
 *   - txid verification of the wallet's raw tx against `result.txid`: the
 *     cache still stores it unverified (open cross-tier follow-up from F-0150);
 *   - anything about `contract.ts#deployWithWallet`, which already broadcasts
 *     the BEEF-linked tx and is not changed here.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  Transaction,
  LockingScript,
  UnlockingScript,
  MerklePath,
  type Broadcaster,
  type WalletClient,
} from '@bsv/sdk';
import { WalletProvider } from '../providers/wallet-provider.js';
import type { Signer } from '../signers/signer.js';

const stubSigner: Signer = {
  async getPublicKey() { return '02' + '11'.repeat(32); },
  async getAddress() { return '1BitcoinAddress'; },
  async sign() { return '00'.repeat(71); },
} as unknown as Signer;

function makeWallet(createAction: WalletClient['createAction']): WalletClient {
  return {
    listOutputs: async () => ({ outputs: [], totalOutputs: 0 }),
    createAction,
  } as unknown as WalletClient;
}

/** A parent tx anchored by a merkle path, and a funding tx spending it. */
function fundingBeefWithParent(): {
  beef: number[];
  txid: string;
  rawHex: string;
  parent: Transaction;
} {
  const parent = new Transaction();
  parent.version = 1;
  parent.addOutput({ satoshis: 20_000, lockingScript: LockingScript.fromHex('76a914' + '22'.repeat(20) + '88ac') });
  parent.merklePath = MerklePath.fromCoinbaseTxidAndHeight(parent.id('hex'), 800_000);

  const funding = new Transaction();
  funding.version = 1;
  funding.addInput({
    sourceTransaction: parent,
    sourceOutputIndex: 0,
    unlockingScript: UnlockingScript.fromHex('00'),
    sequence: 0xffffffff,
  });
  funding.addOutput({ satoshis: 10_000, lockingScript: LockingScript.fromHex('76a914' + '33'.repeat(20) + '88ac') });

  return { beef: funding.toAtomicBEEF(), txid: funding.id('hex'), rawHex: funding.toHex(), parent };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('F-0156: ensureFunding keeps the BEEF parents of the funding tx', () => {
  it('hands an injected broadcaster the funding tx with its BEEF ancestry intact', async () => {
    const { beef, txid, rawHex, parent } = fundingBeefWithParent();
    const wallet = makeWallet(async () => ({ txid, tx: beef }));

    let received: Transaction | undefined;
    const broadcaster: Broadcaster = {
      async broadcast(tx: Transaction) {
        received = tx;
        return { status: 'success', txid: tx.id('hex'), message: 'ok' };
      },
    } as Broadcaster;

    const p = new WalletProvider({ wallet, signer: stubSigner, basket: 'b', broadcaster });
    await expect(p.ensureFunding(1000)).resolves.toBeUndefined();

    expect(received).toBeDefined();
    expect(received!.inputs[0]!.sourceTransaction?.id('hex')).toBe(parent.id('hex'));
    // The tx the broadcaster got re-serialises to the exact BEEF the wallet returned.
    expect(received!.toAtomicBEEF()).toEqual(beef);
    // The cached raw tx is unchanged: the bare funding tx.
    expect(await p.getRawTransaction(txid)).toBe(rawHex);
  });

  it('posts EF carrying the parent output without a parent lookup (no overlay)', async () => {
    const { beef, txid, rawHex, parent } = fundingBeefWithParent();
    const wallet = makeWallet(async () => ({ txid, tx: beef }));

    const bodies: Uint8Array[] = [];
    vi.stubGlobal('fetch', vi.fn(async (_url: string, init?: RequestInit) => {
      bodies.push(new Uint8Array(init!.body as ArrayBuffer));
      return new Response(JSON.stringify({ txid }), { status: 200 });
    }));

    const p = new WalletProvider({ wallet, signer: stubSigner, basket: 'b' });
    await expect(p.ensureFunding(1000)).resolves.toBeUndefined();

    expect(bodies).toHaveLength(1);
    const ef = Transaction.fromEF(Array.from(bodies[0]!));
    expect(ef.id('hex')).toBe(txid);
    const src = ef.inputs[0]!.sourceTransaction!.outputs[0]!;
    expect(src.satoshis).toBe(parent.outputs[0]!.satoshis);
    expect(src.lockingScript.toHex()).toBe(parent.outputs[0]!.lockingScript.toHex());
    expect(await p.getRawTransaction(txid)).toBe(rawHex);
  });
});
