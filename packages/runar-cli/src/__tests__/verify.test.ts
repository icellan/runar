// ---------------------------------------------------------------------------
// Tests for runar-cli/commands/verify.ts
// ---------------------------------------------------------------------------

import { describe, it, expect, vi, beforeAll, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { WhatsOnChainProvider } from 'runar-sdk';

describe('verifyCommand', () => {
  let verifyCommand: typeof import('../commands/verify.js').verifyCommand;

  beforeAll(async () => {
    const mod = await import('../commands/verify.js');
    verifyCommand = mod.verifyCommand;
  }, 60_000);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('is a function', () => {
    expect(typeof verifyCommand).toBe('function');
  });

  it('error path: invalid network sets exitCode=1', async () => {
    const mod = await import('../commands/verify.js');
    verifyCommand = mod.verifyCommand;

    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const prevExitCode = process.exitCode;
    process.exitCode = 0;

    await verifyCommand('0'.repeat(64), {
      artifact: '/tmp/no.json',
      network: 'regtest',
    });

    expect(process.exitCode).toBe(1);
    const errCalls = consoleErrSpy.mock.calls.map(c => c[0]);
    expect(errCalls.some(
      (msg: unknown) => typeof msg === 'string' && msg.includes('Invalid network'),
    )).toBe(true);

    consoleErrSpy.mockRestore();
    process.exitCode = prevExitCode;
  });

  it('error path: missing artifact file sets exitCode=1', async () => {
    const mod = await import('../commands/verify.js');
    verifyCommand = mod.verifyCommand;

    const consoleErrSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const prevExitCode = process.exitCode;
    process.exitCode = 0;

    const fake = path.join(os.tmpdir(), `runar-verify-missing-${Date.now()}.json`);
    await verifyCommand('0'.repeat(64), {
      artifact: fake,
      network: 'testnet',
    });

    expect(process.exitCode).toBe(1);
    const errCalls = consoleErrSpy.mock.calls.map(c => c[0]);
    expect(errCalls.some(
      (msg: unknown) => typeof msg === 'string' && msg.includes('Failed to load artifact'),
    )).toBe(true);

    consoleErrSpy.mockRestore();
    process.exitCode = prevExitCode;
  });

  // The provider is stubbed, so the verdict is the command's own and no test
  // contacts WhatsOnChain (F-1538). f0157-verify-parameterized.test.ts covers the
  // verdicts in detail.
  for (const [name, script, want] of [
    ['exits 0 when the output holds the artifact script', '76a90088ac', 0],
    ['exits 1 when the output holds another script', '51', 1],
  ] as const) {
    it(`happy path: ${name}`, async () => {
      const log: string[] = [];
      vi.spyOn(console, 'log').mockImplementation((m) => { log.push(String(m)); });
      vi.spyOn(console, 'error').mockImplementation((m) => { log.push(String(m)); });
      const txid = '0'.repeat(64);
      const fetchTx = vi.spyOn(WhatsOnChainProvider.prototype, 'getTransaction').mockResolvedValue({
        txid, version: 1, inputs: [], outputs: [{ satoshis: 1, script }], locktime: 0,
      });
      const prevExitCode = process.exitCode;
      process.exitCode = 0;
      const tmp = path.join(os.tmpdir(), `runar-verify-art-${process.pid}-${want}.json`);
      fs.writeFileSync(tmp, JSON.stringify({
        contractName: 'TestContract',
        script: '76a90088ac',
        asm: 'OP_DUP OP_HASH160 OP_0 OP_EQUALVERIFY OP_CHECKSIG',
        abi: { constructor: { params: [] }, methods: [] },
      }));
      try {
        await verifyCommand(txid, { artifact: tmp, network: 'testnet' });
        expect(process.exitCode, log.join('\n')).toBe(want);
      } finally {
        process.exitCode = prevExitCode;
        fs.unlinkSync(tmp);
      }
      expect(fetchTx).toHaveBeenCalledWith(txid);
      expect(log.join('\n')).toContain('Verifying contract');
    });
  }
});
