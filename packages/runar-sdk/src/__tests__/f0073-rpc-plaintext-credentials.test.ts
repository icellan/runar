import { describe, it, expect, vi, afterEach } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { RPCProvider } from '../providers/rpc-provider.js';

// F-0073: RPCProvider sent the node's user and password as HTTP Basic, which is
// not encrypted, to any http:// host. Proves: with the shared URL vectors
// (conformance/sdk-rpc/url-vectors.json) a refused URL never reaches fetch, an
// allowed one does, and a redirect is not followed. Does not prove anything
// about TLS itself, or about a DNS or hosts-file override of `localhost`.

const { vectors } = JSON.parse(
  readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/sdk-rpc/url-vectors.json'),
    'utf8',
  ),
) as { vectors: Array<{ url: string; credentials: boolean; verdict: string }> };

const REFUSAL: Record<string, RegExp> = {
  plaintext: /refusing to send RPC credentials over plaintext http to non-loopback host/,
  userinfo: /credentials in the URL/,
  scheme: /unsupported URL scheme/,
};

afterEach(() => vi.restoreAllMocks());

describe('F-0073: RPCProvider and plaintext credentials', () => {
  it.each(vectors)('$url (credentials: $credentials): $verdict', async ({ url, credentials, verdict }) => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue({ json: async () => ({ result: '00', error: null }) } as unknown as Response);
    const p = credentials ? new RPCProvider(url, 'user', 's3cret') : new RPCProvider(url, '', '');
    if (verdict === 'allowed') {
      expect(await p.getRawTransaction('00')).toBe('00');
      expect(fetchSpy).toHaveBeenCalledOnce();
    } else {
      await expect(p.getRawTransaction('00')).rejects.toThrow(REFUSAL[verdict]);
      expect(fetchSpy).not.toHaveBeenCalled();
    }
  });

  it('does not follow a redirect', async () => {
    let hits = 0;
    const server: Server = createServer((req, res) => {
      hits++;
      if (req.url === '/') res.writeHead(307, { Location: '/moved' }).end();
      else res.end('{"result":"00","error":null}');
    });
    await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
    try {
      const p = new RPCProvider(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, 'u', 'p');
      await expect(p.getRawTransaction('00')).rejects.toThrow();
      expect(hits).toBe(1);
    } finally {
      server.close();
    }
  });
});
