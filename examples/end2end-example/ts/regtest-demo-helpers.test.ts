/**
 * Offline tests for the pure helpers the two regtest demos share
 * (regtest-demo-helpers.ts): the price prompt (F-0343), the confirmation
 * assertion (F-0344) and the mining fallback (F-0384).
 *
 * What this proves: the helpers' behaviour against fixtures (a scripted
 * prompt, a scripted RPC). What it does not prove: that the demo scripts wire
 * the helpers in correctly or that a node behaves as the fixtures assume; both
 * demos need a live regtest node and are not run in CI. The wiring is checked
 * by reading and by tsc, not here.
 */
import { describe, it, expect } from 'vitest';
import {
  RpcError,
  decodeRpcResponse,
  isUnsupportedCommand,
  mineBlocks,
  parsePriceAnswer,
  readPrice,
  requireConfirmed,
} from './regtest-demo-helpers.js';

describe('F-0343: price prompt', () => {
  it('rejects blank and whitespace-only input', () => {
    expect(parsePriceAnswer('')).toBeNull();
    expect(parsePriceAnswer('   ')).toBeNull();
    expect(parsePriceAnswer('\t\n')).toBeNull();
  });

  it('rejects zero in every spelling, because the contract requires a positive price', () => {
    for (const s of ['0', '00', '+0', '-0', '0.0', '0x0', '0e0', ' 0 ']) {
      expect(parsePriceAnswer(s), JSON.stringify(s)).toBeNull();
    }
  });

  it('accepts -1 (cancel) and whole prices from 1 to 100000', () => {
    expect(parsePriceAnswer('-1')).toBe(-1n);
    expect(parsePriceAnswer(' -1 ')).toBe(-1n);
    expect(parsePriceAnswer('1')).toBe(1n);
    expect(parsePriceAnswer('60002')).toBe(60002n);
    expect(parsePriceAnswer('100000')).toBe(100000n);
  });

  it('rejects out-of-range and non-integer input', () => {
    for (const s of ['-2', '100001', '1e3', '12.5', '0x10', 'abc', '1 2', '--1', '+5', '1n']) {
      expect(parsePriceAnswer(s), JSON.stringify(s)).toBeNull();
    }
  });

  it('re-prompts on blank and zero before returning a price, and reports each rejection', async () => {
    const answers = ['', '0', '   ', 'abc', '60002'];
    const asked: string[] = [];
    const rejected: string[] = [];
    const price = await readPrice(
      async (q) => {
        asked.push(q);
        return answers.shift()!;
      },
      (msg) => rejected.push(msg),
    );
    expect(price).toBe(60002n);
    expect(asked).toHaveLength(5);
    expect(rejected).toHaveLength(4);
    expect(answers).toEqual([]);
  });

  it('returns the cancel sentinel for -1 on the first try', async () => {
    let calls = 0;
    const price = await readPrice(
      async () => {
        calls++;
        return '-1';
      },
      () => {
        throw new Error('must not be reported as invalid');
      },
    );
    expect(price).toBe(-1n);
    expect(calls).toBe(1);
  });
});

describe('F-0344: confirmation assertion', () => {
  it('refuses zero, missing and non-integer confirmation counts', () => {
    for (const c of [0, -1, undefined, null, NaN, 1.5, '1' as unknown as number]) {
      expect(() => requireConfirmed('Funding TX', 'ab'.repeat(32), c as number | undefined), String(c)).toThrow(
        /Funding TX .* not confirmed/,
      );
    }
  });

  it('names the transaction in the refusal', () => {
    const txid = 'cd'.repeat(32);
    expect(() => requireConfirmed('Cancel TX', txid, 0)).toThrow(txid);
  });

  it('returns the count when at least one block confirms the transaction', () => {
    expect(requireConfirmed('Funding TX', 'ab'.repeat(32), 1)).toBe(1);
    expect(requireConfirmed('Funding TX', 'ab'.repeat(32), 7)).toBe(7);
  });
});

describe('F-0384: mining fallback', () => {
  function scripted(failures: Record<string, unknown>) {
    const calls: Array<[string, unknown[]]> = [];
    const rpc = async (method: string, params: unknown[] = []): Promise<unknown> => {
      calls.push([method, params]);
      if (method in failures) throw failures[method];
      if (method === 'getnewaddress') return 'addr-1';
      return [];
    };
    return { rpc, calls };
  }

  it('does not fall back when generate succeeds', async () => {
    const { rpc, calls } = scripted({});
    await mineBlocks(rpc, 2);
    expect(calls).toEqual([['generate', [2]]]);
  });

  it('falls back to getnewaddress + generatetoaddress when generate is not supported (method not found)', async () => {
    const { rpc, calls } = scripted({ generate: new RpcError('generate', { code: -32601, message: 'Method not found' }) });
    await mineBlocks(rpc, 3);
    expect(calls).toEqual([
      ['generate', [3]],
      ['getnewaddress', []],
      ['generatetoaddress', [3, 'addr-1']],
    ]);
  });

  it('falls back when generate is reported as deprecated or removed', async () => {
    const { rpc, calls } = scripted({ generate: new RpcError('generate', { code: -32, message: 'generate is deprecated' }) });
    await mineBlocks(rpc, 1);
    expect(calls.map((c) => c[0])).toEqual(['generate', 'getnewaddress', 'generatetoaddress']);
  });

  it('an authorization failure reaches the caller unchanged and triggers no fallback calls', async () => {
    const auth = new Error('RPC generate failed (HTTP 401): Unauthorized');
    const { rpc, calls } = scripted({ generate: auth });
    await expect(mineBlocks(rpc, 1)).rejects.toBe(auth);
    expect(calls).toEqual([['generate', [1]]]);
  });

  it('an unrelated RPC failure (node warming up) reaches the caller unchanged and triggers no fallback calls', async () => {
    const warming = new RpcError('generate', { code: -28, message: 'Loading block index...' });
    const { rpc, calls } = scripted({ generate: warming });
    await expect(mineBlocks(rpc, 1)).rejects.toBe(warming);
    expect(calls).toEqual([['generate', [1]]]);
  });

  it('a transport error reaches the caller unchanged and triggers no fallback calls', async () => {
    const down = new TypeError('fetch failed');
    const { rpc, calls } = scripted({ generate: down });
    await expect(mineBlocks(rpc, 1)).rejects.toBe(down);
    expect(calls).toHaveLength(1);
  });

  it('a failing fallback surfaces its own error', async () => {
    const boom = new RpcError('generatetoaddress', { code: -5, message: 'bad address' });
    const { rpc } = scripted({
      generate: new RpcError('generate', { code: -32601, message: 'Method not found' }),
      generatetoaddress: boom,
    });
    await expect(mineBlocks(rpc, 1)).rejects.toBe(boom);
  });

  it('isUnsupportedCommand recognises only the unsupported-command codes', () => {
    expect(isUnsupportedCommand(new RpcError('generate', { code: -32601, message: 'x' }))).toBe(true);
    expect(isUnsupportedCommand(new RpcError('generate', { code: -32, message: 'x' }))).toBe(true);
    expect(isUnsupportedCommand(new RpcError('generate', { code: -28, message: 'x' }))).toBe(false);
    expect(isUnsupportedCommand(new RpcError('generate', { message: 'x' }))).toBe(false);
    expect(isUnsupportedCommand(new Error('Method not found'))).toBe(false);
    expect(isUnsupportedCommand('Method not found')).toBe(false);
  });
});

describe('F-0384 (review fixes): non-2xx RPC replies keep their JSON error code', () => {
  const NOT_FOUND = '{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":1}';

  /** An rpc() built the way the demos build it, over scripted HTTP replies. */
  function httpRpc(replies: Record<string, { status: number; text: string }>) {
    const calls: string[] = [];
    const rpc = async (method: string): Promise<unknown> => {
      calls.push(method);
      const r = replies[method] ?? { status: 200, text: '{"result":"addr-1","error":null,"id":1}' };
      return decodeRpcResponse(method, r.status, r.text);
    };
    return { rpc, calls };
  }

  it('HTTP 404 with a -32601 body becomes an RpcError that isUnsupportedCommand matches', () => {
    let err: unknown;
    try {
      decodeRpcResponse('generate', 404, NOT_FOUND);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(RpcError);
    expect((err as RpcError).code).toBe(-32601);
    expect((err as RpcError).message).toContain('HTTP 404');
    expect((err as RpcError).message).toContain('Method not found');
    expect(isUnsupportedCommand(err)).toBe(true);
  });

  it('HTTP 500 with a JSON error body keeps its code', () => {
    const body = '{"result":null,"error":{"code":-32,"message":"generate is deprecated"},"id":1}';
    expect(() => decodeRpcResponse('generate', 500, body)).toThrow(RpcError);
    try {
      decodeRpcResponse('generate', 500, body);
    } catch (e) {
      expect((e as RpcError).code).toBe(-32);
      expect(isUnsupportedCommand(e)).toBe(true);
    }
  });

  it('a non-JSON body (502 gateway page, empty 401) stays a plain Error carrying status and text', () => {
    for (const [status, text] of [[502, '<html>Bad Gateway</html>'], [401, '']] as const) {
      let err: unknown;
      try {
        decodeRpcResponse('generate', status, text);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      expect(err).not.toBeInstanceOf(RpcError);
      expect((err as Error).message).toBe(`RPC generate failed (HTTP ${status}): ${text}`);
    }
  });

  it('a 2xx reply returns the result, or throws the RpcError for a 200 error reply', () => {
    expect(decodeRpcResponse('getnewaddress', 200, '{"result":"addr-1","error":null,"id":1}')).toBe('addr-1');
    expect(() => decodeRpcResponse('x', 200, '{"result":null,"error":{"code":-5,"message":"bad"},"id":1}')).toThrow(RpcError);
  });

  it('through the real decode path, HTTP 404 / -32601 from generate falls back', async () => {
    const { rpc, calls } = httpRpc({ generate: { status: 404, text: NOT_FOUND } });
    await mineBlocks(rpc, 2);
    expect(calls).toEqual(['generate', 'getnewaddress', 'generatetoaddress']);
  });

  it('through the real decode path, HTTP 500 / -28, HTTP 401 and HTTP 502 do not fall back', async () => {
    const cases: Array<{ status: number; text: string }> = [
      { status: 500, text: '{"result":null,"error":{"code":-28,"message":"Loading block index..."},"id":1}' },
      { status: 401, text: '' },
      { status: 502, text: '<html>Bad Gateway</html>' },
    ];
    for (const c of cases) {
      const { rpc, calls } = httpRpc({ generate: c });
      await expect(mineBlocks(rpc, 1)).rejects.toThrow(`HTTP ${c.status}`);
      expect(calls).toEqual(['generate']);
    }
  });
});
