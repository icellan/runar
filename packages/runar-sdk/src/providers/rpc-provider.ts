// ---------------------------------------------------------------------------
// runar-sdk/providers/rpc-provider.ts — JSON-RPC provider for Bitcoin nodes
// ---------------------------------------------------------------------------

import type { Transaction } from '@bsv/sdk';
import type { Provider } from './provider.js';
import type { TransactionData, TxOutput, UTXO } from '../types.js';
import { InputLimits } from 'runar-ir-schema';
import { assertScriptHexUnderLimit } from '../errors.js';
import { isBareP2PKHScript } from '../script-utils.js';

export interface RPCProviderOptions {
  /** Auto-mine 1 block after broadcast (for regtest). Default: false. */
  autoMine?: boolean;
  /** Mining address for generatetoaddress. If empty, uses `generate`. */
  mineAddress?: string;
  /** Network name. Default: 'testnet'. */
  network?: 'mainnet' | 'testnet';
}

/**
 * The node's own JSON-RPC error reply, as opposed to a transport failure.
 * Carries the RPC method, the node's error code and its message; `message`
 * keeps the historical "RPC <method>: <node message>" text.
 */
export class RPCNodeError extends Error {
  constructor(
    readonly method: string,
    readonly code: number | undefined,
    readonly nodeMessage: string,
  ) {
    super(`RPC ${method}: ${nodeMessage}`);
    this.name = 'RPCNodeError';
  }
}

/** localhost, 127.0.0.0/8 or [::1], and an optional port. */
const LOOPBACK_AUTHORITY =
  /^(?:localhost|127(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}|\[(?:::1|(?:0{1,4}:){7}0{0,3}1)\])(?::\d*)?$/i;

/**
 * F-0073: HTTP Basic is not encrypted, so the user and password go over plain
 * http to a loopback host only. Everything before the first `/` counts as the
 * host, so a `?`, `#`, `\` or `@` in it cannot hide another host.
 */
function assertRpcUrlSafe(url: string, hasCredentials: boolean): void {
  const i = url.indexOf('://');
  const scheme = i < 0 ? 'http' : url.slice(0, i).toLowerCase();
  const authority = (i < 0 ? url : url.slice(i + 3)).split('/')[0]!;
  if (authority.includes('@')) {
    throw new Error(
      'RPCProvider: refusing a node URL with credentials in the URL; pass user and password to RPCProvider instead',
    );
  }
  if (scheme !== 'http' && scheme !== 'https') {
    throw new Error(
      `RPCProvider: unsupported URL scheme '${scheme}://' (only http:// and https:// are supported)`,
    );
  }
  if (scheme === 'http' && hasCredentials && !LOOPBACK_AUTHORITY.test(authority)) {
    throw new Error(
      `RPCProvider: refusing to send RPC credentials over plaintext http to non-loopback host '${authority}'; ` +
        'use an https:// URL or tunnel the node to localhost',
    );
  }
}

/**
 * RPCProvider implements Provider by making JSON-RPC calls to a Bitcoin node.
 * Suitable for regtest/testnet integration testing.
 */
export class RPCProvider implements Provider {
  private url: string;
  private user: string;
  private pass: string;
  private network: 'mainnet' | 'testnet';
  private autoMine: boolean;
  private mineAddress: string;

  constructor(url: string, user: string, pass: string, options?: RPCProviderOptions) {
    this.url = url;
    this.user = user;
    this.pass = pass;
    this.network = options?.network ?? 'testnet';
    this.autoMine = options?.autoMine ?? false;
    this.mineAddress = options?.mineAddress ?? '';
  }

  private async rpcCall(method: string, ...params: unknown[]): Promise<unknown> {
    assertRpcUrlSafe(this.url, this.user !== '' || this.pass !== '');
    const body = JSON.stringify({
      jsonrpc: '1.0',
      id: 'runar',
      method,
      params,
    });

    const auth = Buffer.from(`${this.user}:${this.pass}`).toString('base64');
    const response = await fetch(this.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Basic ${auth}`,
      },
      body,
      redirect: 'error', // the credentials must not follow one
      signal: AbortSignal.timeout(600_000), // 10 minutes
    });

    const json = (await response.json()) as { result: unknown; error: unknown };
    if (json.error) {
      const err = json.error as { code?: number; message?: string };
      throw new RPCNodeError(method, err.code, err.message ?? JSON.stringify(json.error));
    }
    return json.result;
  }

  private async mine(blocks: number): Promise<void> {
    if (this.mineAddress) {
      await this.rpcCall('generatetoaddress', blocks, this.mineAddress);
    } else {
      await this.rpcCall('generate', blocks);
    }
  }

  async getTransaction(txid: string): Promise<TransactionData> {
    const raw = (await this.rpcCall('getrawtransaction', txid, true)) as Record<string, unknown>;
    const rawHex = raw.hex as string;

    const outputs: TxOutput[] = [];
    const vout = raw.vout as Array<Record<string, unknown>>;
    if (vout) {
      for (const o of vout) {
        const valBTC = o.value as number;
        const sats = Math.round(valBTC * 1e8);
        const sp = o.scriptPubKey as Record<string, unknown>;
        const scriptHex = (sp?.hex as string) ?? '';
        outputs.push({ satoshis: sats, script: scriptHex });
      }
    }

    return {
      txid,
      version: 1,
      inputs: [],
      outputs,
      locktime: 0,
      raw: rawHex,
    };
  }

  async broadcast(tx: Transaction): Promise<string> {
    const rawTx = tx.toHex();
    const txid = (await this.rpcCall('sendrawtransaction', rawTx)) as string;
    if (this.autoMine) {
      await this.mine(1);
    }
    return txid;
  }

  /**
   * Lists the address's bare P2PKH outputs. Any other output is left out
   * (F-0198): it can be an ordinal or token, which a fee input would destroy.
   */
  async getUtxos(address: string): Promise<UTXO[]> {
    const utxoList = (await this.rpcCall('listunspent', 0, 9999999, [address])) as Array<
      Record<string, unknown>
    >;

    const utxos = utxoList.map((u) => ({
      txid: u.txid as string,
      outputIndex: u.vout as number,
      satoshis: Math.round((u.amount as number) * 1e8),
      script: u.scriptPubKey as string,
    }));
    // DoS-bound: reject pathological scripts at the provider boundary.
    for (const u of utxos) {
      if (u.script) {
        assertScriptHexUnderLimit(
          u.script, InputLimits.MAX_SCRIPT_BYTES,
          `RPCProvider.getUtxos(${address})`,
        );
      }
    }
    return utxos.filter((u) => isBareP2PKHScript(u.script));
  }

  async getContractUtxo(_scriptHash: string): Promise<UTXO | null> {
    return null;
  }

  getNetwork(): 'mainnet' | 'testnet' {
    return this.network;
  }

  async getRawTransaction(txid: string): Promise<string> {
    const rawHex = (await this.rpcCall('getrawtransaction', txid, false)) as string;
    return rawHex;
  }

  async getFeeRate(): Promise<number> {
    return 100;
  }
}
