// ---------------------------------------------------------------------------
// F-0649: `runar deploy` must do what its flags say.
//
//   - a WIF of the other network was accepted: a mainnet key could fund a
//     "testnet" deploy and the reverse;
//   - `--satoshis 1e8` went through parseInt, so it locked 1 satoshi while the
//     header printed "Satoshis: 1e8";
//   - on testnet the signer address was a mainnet address, and the explorer
//     link pointed at mainnet.
//
// Proves: each wrong input exits 1 before RunarContract.deploy is called, and
// the matching key deploys with the exact amount, address and link of the
// chosen network. Does not prove anything about a live node: deploy is stubbed.
// ---------------------------------------------------------------------------

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { RunarContract } from 'runar-sdk';
import { deployCommand, decodeWIF } from '../commands/deploy.js';

// Private key 1, as Base58Check(version || key || 01).
const WIF = {
  mainnet: 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn',
  testnet: 'cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA',
};
const ADDRESS = {
  mainnet: '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH',
  testnet: 'mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r',
};
const EXPLORER = {
  mainnet: 'https://whatsonchain.com/tx/',
  testnet: 'https://test.whatsonchain.com/tx/',
};
const TXID = 'ab'.repeat(32);

const ARTIFACT = {
  version: 'runar-v0.1.0',
  compilerVersion: '0.0.0-test',
  contractName: 'NoOp',
  script: '51',
  asm: 'OP_1',
  abi: { constructor: { params: [] }, methods: [] },
  buildTimestamp: '1970-01-01T00:00:00.000Z',
};

describe('F-0649: runar deploy network, key and satoshis', () => {
  let dir: string;
  let artifactPath: string;
  let out: string[];
  let err: string[];
  let prevExitCode: typeof process.exitCode;
  const deploySpy = () => vi.spyOn(RunarContract.prototype, 'deploy');
  let deploy: ReturnType<typeof deploySpy>;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-f0649-'));
    artifactPath = path.join(dir, 'NoOp.json');
    fs.writeFileSync(artifactPath, JSON.stringify(ARTIFACT));
    out = [];
    err = [];
    vi.spyOn(console, 'log').mockImplementation((m: unknown) => void out.push(String(m)));
    vi.spyOn(console, 'error').mockImplementation((m: unknown) => void err.push(String(m)));
    deploy = deploySpy().mockResolvedValue({ txid: TXID, tx: {} } as never);
    prevExitCode = process.exitCode;
    process.exitCode = 0;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    process.exitCode = prevExitCode;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it.each([
    ['mainnet', 'testnet'],
    ['testnet', 'mainnet'],
  ] as const)('refuses a %s WIF with --network %s', async (keyNet, network) => {
    await deployCommand(artifactPath, { network, key: WIF[keyNet], satoshis: '1000' });
    expect(process.exitCode).toBe(1);
    expect(deploy).not.toHaveBeenCalled();
    expect(err.join('\n')).toContain(`the key is a ${keyNet} WIF, but --network is ${network}`);
    expect(err.join('\n')).not.toContain(WIF[keyNet]);
  });

  it.each(['1e8', '1000sats', '1.5', ' 1000', '+5', '0', '-1', '0x10', '', '9007199254740993'])(
    'refuses --satoshis %j',
    async (satoshis) => {
      await deployCommand(artifactPath, { network: 'testnet', key: WIF.testnet, satoshis });
      expect(process.exitCode).toBe(1);
      expect(deploy).not.toHaveBeenCalled();
      expect(err.join('\n')).toContain('Invalid satoshis value');
    },
  );

  it.each(['mainnet', 'testnet'] as const)('deploys on %s with the matching key', async (network) => {
    await deployCommand(artifactPath, { network, key: WIF[network], satoshis: '12345' });
    expect(err).toEqual([]);
    expect(process.exitCode).toBe(0);
    expect(deploy.mock.calls[0]![2]).toEqual({ satoshis: 12345 });
    expect(out.join('\n')).toContain(`Deployer address: ${ADDRESS[network]}`);
    expect(out.join('\n')).toContain(`Explorer: ${EXPLORER[network]}${TXID}`);
  });

  it('decodeWIF without a network still decodes both', () => {
    expect(decodeWIF(WIF.mainnet)).toBe('01'.padStart(64, '0'));
    expect(decodeWIF(WIF.testnet)).toBe('01'.padStart(64, '0'));
  });
});
