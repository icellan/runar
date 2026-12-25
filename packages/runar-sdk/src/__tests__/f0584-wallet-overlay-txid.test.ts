/**
 * F-0584: WalletProvider cached and returned whatever the overlay service sent
 * for /api/tx/<txid>/hex, and getTransaction labelled cached bytes with the
 * requested txid. A wrong or hostile overlay could answer with another
 * well-formed transaction.
 *
 * Proves: another transaction is refused on the overlay path (and not cached),
 * on a cache hit, in RunarContract.fromTxId and as an EF parent; the matching
 * one is still returned; malformed bodies, a dead overlay and an HTTP error
 * each produce an error that says what happened.
 * Does not prove: anything about a live overlay (fetch is stubbed), or about a
 * subclass that overrides fetchRawTx with its own source.
 * Vectors are the Go / Python F-0584 ones.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { Transaction, LockingScript, UnlockingScript, type WalletClient } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { WalletProvider } from '../providers/wallet-provider.js';
import { RunarContract } from '../contract.js';
import type { Signer } from '../signers/signer.js';

// 2-in/2-out, output 0 = 10000 sat "51".
const VICTIM_HEX =
  '0200000002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f' +
  '000000000151ffffffff404142434445464748494a4b4c4d4e4f505152535455565758595a5b' +
  '5c5d5e5f0300000000feffffff021027000000000000015122020000000000001976a914abab' +
  'abababababababababababababababababab88ace8030000';
const VICTIM_TXID = 'e2800c48c8673f5053d85747c22f4666612ab306fb91a9738b38103913f8c0f7';
// A different, well-formed tx: output 0 = 10000 sat "52".
const ATTACKER_HEX =
  '01000000011111111111111111111111111111111111111111111111111111111111111111' +
  '010000000100ffffffff011027000000000000015200000000';
const ATTACKER_TXID = '3245bc4ac6de07fcecb8ad314026e75439e4dbdbd4f8bfa4bf7c8c1ee3883d54';

const artifact = {
  version: 'runar-v0.1.0', compilerVersion: '0.1.0', contractName: 'One',
  abi: { constructor: { params: [] }, methods: [{ name: 'unlock', params: [], isPublic: true }] },
  script: '51', asm: 'OP_1', buildTimestamp: '',
} as unknown as RunarArtifact;

function provider(overlayUrl?: string): WalletProvider {
  return new WalletProvider({
    wallet: {} as unknown as WalletClient, signer: {} as unknown as Signer, basket: 'b', overlayUrl,
  });
}

function stubOverlay(status: number, body: string) {
  const f = vi.fn(async (_url: string) => new Response(body, { status }));
  vi.stubGlobal('fetch', f);
  return f;
}

const message = (p: Promise<unknown>): Promise<string> =>
  p.then(() => 'ACCEPTED', (e: unknown) => (e as Error).message);

afterEach(() => vi.unstubAllGlobals());

describe('F-0584: WalletProvider checks raw transactions against their txid', () => {
  it('refuses and does not cache an overlay answer for another transaction', async () => {
    const f = stubOverlay(200, ATTACKER_HEX);
    const p = provider('http://overlay.invalid');
    for (let i = 1; i <= 2; i++) {
      const msg = await message(p.getRawTransaction(VICTIM_TXID));
      expect(msg).toContain('txid mismatch');
      expect(msg).toContain(ATTACKER_TXID);
      expect(f).toHaveBeenCalledTimes(i); // the refused body was not cached
    }
  });

  it('refuses another transaction cached under the requested txid', async () => {
    const p = provider();
    p.cacheTx(VICTIM_TXID, ATTACKER_HEX);
    expect(await message(p.getRawTransaction(VICTIM_TXID))).toContain('txid mismatch');
    expect(await message(p.getTransaction(VICTIM_TXID))).toContain('txid mismatch');
    expect(await message(RunarContract.fromTxId(artifact, VICTIM_TXID, 0, p))).toContain('txid mismatch');
  });

  it('refuses the wrong parent before anything is broadcast', async () => {
    const f = stubOverlay(200, ATTACKER_HEX);
    const tx = new Transaction();
    tx.addInput({
      sourceTXID: VICTIM_TXID, sourceOutputIndex: 0, sequence: 0xffffffff,
      unlockingScript: new UnlockingScript(),
    });
    tx.addOutput({ satoshis: 1, lockingScript: LockingScript.fromHex('51') });
    expect(await message(provider('http://overlay.invalid').broadcast(tx))).toContain('txid mismatch');
    expect(f).toHaveBeenCalledTimes(1); // the parent lookup only
  });

  it('returns and caches the matching overlay answer', async () => {
    const f = stubOverlay(200, `${VICTIM_HEX}\n`);
    const p = provider('http://overlay.invalid');
    expect(await p.getRawTransaction(VICTIM_TXID)).toBe(VICTIM_HEX);
    expect(await p.getRawTransaction(VICTIM_TXID)).toBe(VICTIM_HEX);
    expect(f).toHaveBeenCalledTimes(1);
    expect(f.mock.calls[0]![0]).toBe(`http://overlay.invalid/api/tx/${VICTIM_TXID}/hex`);
    const tx = await p.getTransaction(VICTIM_TXID);
    expect(tx.outputs[0]).toEqual({ satoshis: 10000, script: '51' });
    expect(await p.getRawTransaction(VICTIM_TXID.toUpperCase())).toBe(VICTIM_HEX);
  });

  it.each([
    ['empty', ''], ['odd length', '0100000'], ['non-hex', 'zz'.repeat(40)], ['short', '0100'],
    ['one bad digit', `${VICTIM_HEX.slice(0, -1)}g`],
  ])('refuses a malformed overlay body: %s', async (_name, body) => {
    stubOverlay(200, body);
    const msg = await message(provider('http://overlay.invalid').getRawTransaction(VICTIM_TXID));
    expect(msg).toContain('WalletProvider');
    expect(msg).toContain(VICTIM_TXID);
  });

  it('reports an overlay failure as what it was', async () => {
    stubOverlay(503, 'down');
    expect(await message(provider('http://o.invalid').getRawTransaction(VICTIM_TXID))).toContain('HTTP 503');
    stubOverlay(404, '');
    expect(await message(provider('http://o.invalid').getRawTransaction(VICTIM_TXID))).toContain('not found');
    vi.stubGlobal('fetch', async () => { throw new TypeError('connection refused'); });
    const msg = await message(provider('http://o.invalid').getRawTransaction(VICTIM_TXID));
    expect(msg).toContain('overlay request failed');
    expect(msg).toContain('connection refused');
  });
});
