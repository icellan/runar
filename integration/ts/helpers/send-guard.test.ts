/**
 * F-1960: sendToAddress (and so fundAddress) must read the chain itself, not
 * rely on the globalSetup check. `fetch` is stubbed, so no node is needed; for
 * a node-less run point vitest at a config with no globalSetup, as for
 * helpers/node-rejection.test.ts. It proves the guard's decision from
 * getblockchaininfo, not anything about a real node's reply.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { sendToAddress, fundAddress } from './node.js';

function stubChain(chain: string): string[] {
  const seen: string[] = [];
  vi.stubGlobal('fetch', async (_url: string, init: { body: string }) => {
    const { method } = JSON.parse(init.body) as { method: string };
    seen.push(method);
    const result = method === 'getblockchaininfo' ? { chain } : 'txid';
    return { json: async () => ({ result, error: null }) };
  });
  return seen;
}

afterEach(() => vi.unstubAllGlobals());

describe('F-1960 regtest guard on send helpers', () => {
  for (const send of [sendToAddress, fundAddress]) {
    for (const chain of ['main', 'test', '']) {
      it(`${send.name} does not send on chain "${chain}"`, async () => {
        const seen = stubChain(chain);
        await expect(send('mxyz', 1)).rejects.toThrow('not regtest');
        expect(seen).not.toContain('sendtoaddress');
      });
    }
    it(`${send.name} sends on regtest`, async () => {
      const seen = stubChain('regtest');
      await send('mxyz', 1);
      expect(seen).toContain('sendtoaddress');
    });
  }
});
