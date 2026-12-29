// F-0198: the WhatsOnChain and RPC providers returned ordinal and token outputs
// from getUtxos, and deploy() and call() spent them as fee inputs.
//
// Proves: over the shared vector (conformance/sdk-woc/funding-script-vectors.json)
// both providers return only the bare P2PKH outputs, and deploy() over the
// WhatsOnChain listing spends those and not the token output, which is larger.
// Does not prove: anything about an ordinal that sits in a bare P2PKH output;
// its script does not differ from that of a plain coin.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';
import { RPCProvider } from '../providers/rpc-provider.js';
import { WhatsOnChainProvider } from '../providers/woc.js';
import { LocalSigner } from '../signers/local.js';

const v = JSON.parse(readFileSync(
  fileURLToPath(new URL('../../../../conformance/sdk-woc/funding-script-vectors.json', import.meta.url)), 'utf8',
)) as {
  address: string;
  unspentBody: string;
  rawTxHex: Record<string, string>;
  listunspent: unknown[];
  outputs: { kept: boolean }[];
  expected: { txid: string; outputIndex: number; satoshis: number; script: string }[];
};

function serveWoc(): void {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = String(input);
    if (url.endsWith(`/address/${v.address}/unspent`)) return new Response(v.unspentBody);
    const raw = v.rawTxHex[/\/tx\/([0-9a-f]{64})\/hex$/.exec(url)?.[1] ?? ''];
    return raw === undefined ? new Response('Not Found', { status: 404 }) : new Response(raw);
  });
}

afterEach(() => vi.restoreAllMocks());

describe('F-0198 funding listings hold bare P2PKH outputs only', () => {
  it('the vector has outputs of both kinds', () => {
    expect(v.outputs.filter((o) => o.kept)).toHaveLength(v.expected.length);
    expect(v.outputs.some((o) => !o.kept)).toBe(true);
  });

  it('WhatsOnChainProvider.getUtxos', async () => {
    serveWoc();
    expect(await new WhatsOnChainProvider('mainnet').getUtxos(v.address)).toEqual(v.expected);
  });

  it('RPCProvider.getUtxos', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response(JSON.stringify({ result: v.listunspent, error: null })));
    const provider = new RPCProvider('http://localhost:8332', 'u', 'p');
    expect(await provider.getUtxos(v.address)).toEqual(v.expected);
  });

  it('deploy() does not spend a token output, and refuses when only such outputs are left', async () => {
    serveWoc();
    const artifact = {
      contractName: 'Anyone', script: '51', abi: { constructor: { params: [] }, methods: [] },
    } as unknown as RunarArtifact;
    const provider = new WhatsOnChainProvider('mainnet');
    const signer = new LocalSigner('01'.padStart(64, '0'));
    let spent: string[] = [];
    vi.spyOn(provider, 'broadcast').mockImplementation(async (tx) => {
      spent = tx.inputs.map((i) => `${i.sourceTXID}:${i.sourceOutputIndex}`);
      return 'aa'.repeat(32);
    });
    await new RunarContract(artifact, []).deploy(provider, signer, { satoshis: 900 });
    expect(spent.sort()).toEqual(v.expected.map((u) => `${u.txid}:${u.outputIndex}`).sort());
    // 1300 sat in plain coins; the other outputs of the address hold 4451 sat.
    await expect(new RunarContract(artifact, []).deploy(provider, signer, { satoshis: 2000 }))
      .rejects.toThrow(/insufficient funds/i);
  });
});
