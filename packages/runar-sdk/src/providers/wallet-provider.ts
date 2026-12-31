// ---------------------------------------------------------------------------
// runar-sdk/providers/wallet-provider.ts — BRC-100 wallet provider
// ---------------------------------------------------------------------------
//
// Provider implementation that uses a BRC-100 wallet for UTXO management,
// BSV Broadcaster for broadcast (EF format), and an optional overlay
// service for tx indexing.
// ---------------------------------------------------------------------------

import type { Provider } from './provider.js';
import { txToTransactionData, warnNonFatal } from './provider.js';
import type { Signer } from '../signers/signer.js';
import type { TransactionData, UTXO } from '../types.js';
import { buildP2PKHScript } from '../script-utils.js';
import {
  Hash,
  Transaction,
  Utils,
  type WalletClient,
  type WalletInterface,
  type Broadcaster,
} from '@bsv/sdk';

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/**
 * The default broadcasters: the BSV Association's public BSV Broadcaster
 * endpoints (the service was called Arcade before 0.19.0, hence the
 * hostnames). One per network, so the default always matches `network` — see
 * R-179. BSV Broadcaster submits at `POST /tx`, not ARC's `POST /v1/tx`.
 */
const BSV_BROADCASTER_URLS = {
  mainnet: 'https://arcade-us-1.bsvblockchain.tech',
  testnet: 'https://arcade-v2-testnet-us-1.bsvblockchain.tech',
} as const;

/**
 * ARC txStatus values returned with HTTP 200 for a transaction ARC did not
 * accept. Mirrors @bsv/sdk's ARC broadcaster; any status or extraInfo
 * containing ORPHAN (e.g. SEEN_IN_ORPHAN_MEMPOOL) is also a failure.
 */
const ARC_REJECTED_TX_STATUSES = [
  'DOUBLE_SPEND_ATTEMPTED', 'REJECTED', 'INVALID', 'MALFORMED', 'MINED_IN_STALE_BLOCK',
];

/**
 * F-042: validate a parsed 2xx ARC `/v1/tx` body. Returns ARC's txid only when ARC
 * accepted the transaction and that txid is `localTxid`; throws otherwise.
 */
function checkArcAccepted(json: unknown, localTxid: string): string {
  if (json === null || typeof json !== 'object' || Array.isArray(json)) {
    throw new Error('WalletProvider: ARC broadcast returned a non-JSON-object body');
  }
  const r = json as Record<string, unknown>;
  if (typeof r.status === 'number' && (r.status < 200 || r.status > 299)) {
    throw new Error(
      `WalletProvider: ARC broadcast failed (status ${r.status}): ${r.title ?? ''} ${r.detail ?? ''}`.trimEnd(),
    );
  }
  const txStatus = typeof r.txStatus === 'string' ? r.txStatus.toUpperCase() : '';
  const extraInfo = typeof r.extraInfo === 'string' ? r.extraInfo : '';
  if (
    ARC_REJECTED_TX_STATUSES.includes(txStatus) ||
    txStatus.includes('ORPHAN') ||
    extraInfo.toUpperCase().includes('ORPHAN')
  ) {
    throw new Error(`WalletProvider: ARC did not accept the transaction (txStatus ${String(r.txStatus)}): ${extraInfo}`);
  }
  if (typeof r.txid !== 'string' || r.txid === '') {
    throw new Error(`WalletProvider: ARC broadcast response carries no txid: ${JSON.stringify(r)}`);
  }
  if (r.txid.toLowerCase() !== localTxid) {
    throw new Error(`WalletProvider: ARC reported txid ${r.txid} but the transaction sent has txid ${localTxid}`);
  }
  return localTxid;
}

/**
 * F-0584: refuse `rawHex` unless it is non-empty hex whose reversed double
 * SHA-256 is `txid`. The overlay service is untrusted, and the cache can be
 * filled by a path that did not check. `source` names where the bytes are from.
 */
function verifyRawTxTxid(txid: string, rawHex: string, source: string): void {
  if (!/^(?:[0-9a-fA-F]{2})+$/.test(rawHex)) {
    throw new Error(`WalletProvider: ${source} for tx ${txid} is not a non-empty hex string`);
  }
  const got = Utils.toHex(Hash.hash256(Utils.toArray(rawHex, 'hex')).reverse());
  if (got !== txid.toLowerCase()) {
    throw new Error(`WalletProvider: txid mismatch: ${source} hashes to ${got}, requested ${txid}`);
  }
}

/**
 * `W` is the type of the wallet passed in. It is inferred from `wallet` at
 * construction, so `walletClient` returns the same type the caller passed;
 * the `WalletClient` default keeps existing type annotations and subclasses
 * (`extends WalletProvider`, `WalletProviderOptions`) meaning what they did.
 */
export interface WalletProviderOptions<W extends WalletInterface = WalletClient> {
  /**
   * BRC-100 wallet: any `WalletInterface`, such as a `WalletClient` or an
   * in-process wallet. The provider calls `listOutputs` and `createAction`.
   */
  wallet: W;
  /** Signer derived from the same wallet (e.g. WalletSigner). */
  signer: Signer;
  /** Wallet basket name for UTXO management (e.g. 'my-app'). */
  basket: string;
  /** Tag for funding UTXOs within the basket (default: 'funding'). */
  fundingTag?: string;
  /**
   * ARC broadcast endpoint (submits to `${arcUrl}/v1/tx`). Optional: when
   * omitted, the provider broadcasts to the BSV Broadcaster endpoint for
   * `network` ('https://arcade-us-1.bsvblockchain.tech' on mainnet,
   * 'https://arcade-v2-testnet-us-1.bsvblockchain.tech' on testnet).
   */
  arcUrl?: string;
  /** Overlay service URL for tx submission and raw tx lookups (optional). */
  overlayUrl?: string;
  /** Overlay topic names for tx submission (optional, e.g. ['tm_myapp']). */
  overlayTopics?: string[];
  /** Network (default: 'mainnet'). */
  network?: 'mainnet' | 'testnet';
  /** Fee rate in sats/KB (default: 100, i.e. 0.1 sat/byte). */
  feeRate?: number;
  /**
   * Injected `@bsv/sdk` Broadcaster (issue #107). When provided, `broadcast()`
   * delegates to this instance instead of the hardcoded ARC URL, so the SDK
   * and a downstream layer (e.g. wallet-toolbox) share ONE broadcaster/config
   * — keeping parent and child txs at the same ARC deployment (avoids
   * `SEEN_IN_ORPHAN_MEMPOOL`). Additive and non-breaking; omit for the default
   * fetch path (`arcUrl`, else BSV Broadcaster).
   */
  broadcaster?: Broadcaster;
  /**
   * N-040: timeout in milliseconds for the ARC `/v1/tx` broadcast request.
   * Without a bound, a hung ARC deployment (accepts the connection, never
   * responds) blocks `broadcast()` forever. Default: 30000 (30s).
   */
  arcTimeoutMs?: number;
}

// ---------------------------------------------------------------------------
// WalletProvider
// ---------------------------------------------------------------------------

export class WalletProvider<W extends WalletInterface = WalletClient> implements Provider {
  protected readonly wallet: W;
  protected readonly signer: Signer;
  protected readonly basket: string;
  protected readonly fundingTag: string;
  /** The ARC endpoint the caller passed, if any. */
  protected readonly arcUrl: string | undefined;
  /** The URL `broadcastTx` posts EF to: ARC's `/v1/tx` or BSV Broadcaster's `/tx`. */
  protected readonly broadcastUrl: string;
  protected readonly overlayUrl: string | undefined;
  protected readonly overlayTopics: string[] | undefined;
  protected readonly _network: 'mainnet' | 'testnet';
  protected readonly _feeRate: number;
  protected readonly broadcaster: Broadcaster | undefined;
  protected readonly arcTimeoutMs: number;
  protected readonly txCache = new Map<string, string>();

  constructor(options: WalletProviderOptions<W>) {
    this.wallet = options.wallet;
    this.signer = options.signer;
    this.basket = options.basket;
    this.fundingTag = options.fundingTag ?? 'funding';
    this._network = options.network ?? 'mainnet';
    // R-179: arcUrl and network used to be defaulted independently, so a
    // provider configured for testnet reported getNetwork() === 'testnet' and
    // broadcast every transaction to the MAINNET ARC, with nothing to say so.
    // The default is now derived from the network, as the sibling
    // GorillaPoolProvider derives its base URL; an explicit arcUrl is the
    // caller's choice and is used as given.
    this.arcUrl = options.arcUrl || undefined;
    this.broadcastUrl = this.arcUrl
      ? `${this.arcUrl}/v1/tx`
      : `${BSV_BROADCASTER_URLS[this._network]}/tx`;
    this.overlayUrl = options.overlayUrl;
    this.overlayTopics = options.overlayTopics;
    this._feeRate = options.feeRate ?? 100;
    this.broadcaster = options.broadcaster;
    this.arcTimeoutMs = options.arcTimeoutMs ?? 30_000;
  }

  // -------------------------------------------------------------------------
  // Typed accessors (used by RunarContract.deployWithWallet; also lets
  // consumers reach the wallet without reaching into internals)
  // -------------------------------------------------------------------------

  /** The BRC-100 wallet this provider wraps, typed as it was passed in. */
  get walletClient(): W {
    return this.wallet;
  }

  /** The wallet basket used for UTXO management. */
  get basketName(): string {
    return this.basket;
  }

  // -------------------------------------------------------------------------
  // Transaction cache
  // -------------------------------------------------------------------------

  /** Cache a raw tx hex by its txid (for EF parent lookups). */
  cacheTx(txid: string, rawHex: string): void {
    this.txCache.set(txid, rawHex);
  }

  /**
   * Fetch raw tx hex: local cache → overlay → throw. The bytes must hash to
   * `txid` whichever they came from, and an overlay failure other than a 404 is
   * reported as what it is (F-0584).
   *
   * Protected so subclasses can supply parents from another source (their
   * own index, a node RPC, …); the EF assembly in `broadcastTx` dispatches
   * through the override. An override is responsible for its own txid check.
   */
  protected async fetchRawTx(txid: string): Promise<string> {
    const cached = this.txCache.get(txid);
    if (cached !== undefined) {
      verifyRawTxTxid(txid, cached, 'the cached raw tx');
      return cached;
    }

    if (this.overlayUrl) {
      let resp: Response;
      try {
        resp = await fetch(`${this.overlayUrl}/api/tx/${txid}/hex`);
      } catch (e) {
        throw new Error(
          `WalletProvider: overlay request failed for tx ${txid}: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
      if (resp.ok) {
        const hex = (await resp.text()).trim();
        verifyRawTxTxid(txid, hex, 'the overlay answer');
        this.txCache.set(txid, hex);
        return hex;
      }
      if (resp.status !== 404) {
        throw new Error(`WalletProvider: overlay returned HTTP ${resp.status} for tx ${txid}`);
      }
    }

    throw new Error(
      `WalletProvider: could not fetch parent tx ${txid} (not in cache${this.overlayUrl ? ', not found in overlay' : ''})`,
    );
  }

  // -------------------------------------------------------------------------
  // Broadcast
  // -------------------------------------------------------------------------

  /**
   * Broadcast a transaction in EF format via BSV Broadcaster, or via ARC when
   * `arcUrl` is set.
   *
   * Protected so subclasses can reroute broadcast (e.g. through an overlay
   * that gates admission) while `broadcast()` and `ensureFunding()` keep
   * dispatching through the override.
   */
  protected async broadcastTx(tx: Transaction): Promise<string> {
    // Attach source transactions for EF format
    for (const input of tx.inputs) {
      if (input.sourceTransaction) continue;
      const parentTxid = input.sourceTXID;
      if (!parentTxid) continue;
      const parentHex = await this.fetchRawTx(parentTxid);
      input.sourceTransaction = Transaction.fromHex(parentHex);
    }

    // Issue #107: when a broadcaster is injected, delegate to it so the SDK and
    // the calling layer share ONE broadcaster instance/config (keeps parent +
    // child at the same ARC deployment → avoids SEEN_IN_ORPHAN_MEMPOOL). The
    // structured BroadcastFailure is flattened into a thrown Error to preserve
    // the existing `broadcast()` contract.
    if (this.broadcaster) {
      const result = await this.broadcaster.broadcast(tx);
      if (result.status === 'error') {
        throw new Error(
          `WalletProvider: injected broadcaster failed (${result.code}): ${result.description}`,
        );
      }
      const txid = result.txid;
      // N-040: same rule as F-042's checkArcAccepted — an injected broadcaster
      // answering with a different transaction's txid must not be treated as
      // having broadcast THIS transaction.
      const localTxid = tx.id('hex');
      if (txid.toLowerCase() !== localTxid) {
        throw new Error(
          `WalletProvider: injected broadcaster reported txid ${txid} but the transaction sent has txid ${localTxid}`,
        );
      }
      this.txCache.set(txid, tx.toHex());
      if (this.overlayUrl && this.overlayTopics && this.overlayTopics.length > 0) {
        this.submitToOverlay(tx).catch((e) => warnNonFatal('overlay submission', e));
      }
      return txid;
    }

    const efBytes = tx.toEFUint8Array();

    let resp: Response;
    try {
      resp = await fetch(this.broadcastUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: efBytes.buffer as ArrayBuffer,
        // N-040: bound the request so a hung broadcaster (accepts the
        // connection, never responds) fails closed instead of blocking
        // broadcast() forever.
        signal: AbortSignal.timeout(this.arcTimeoutMs),
      });
    } catch (e) {
      const service = this.arcUrl ? 'ARC' : 'BSV Broadcaster';
      throw new Error(
        `WalletProvider: ${service} broadcast to ${this.broadcastUrl} failed, the transaction was NOT broadcast: ` +
          `${e instanceof Error ? e.message : String(e)}`,
      );
    }
    if (!resp.ok) {
      const body = await resp.text();
      const service = this.arcUrl ? 'ARC' : 'BSV Broadcaster';
      throw new Error(`WalletProvider: ${service} broadcast failed (${resp.status}): ${body}`);
    }
    const txid = checkArcAccepted(await resp.json().catch(() => undefined), tx.id('hex'));

    // Cache for future EF lookups
    this.txCache.set(txid, tx.toHex());

    // Fire-and-forget: submit to overlay for indexing
    if (this.overlayUrl && this.overlayTopics && this.overlayTopics.length > 0) {
      this.submitToOverlay(tx).catch((e) => warnNonFatal('overlay submission', e));
    }

    return txid;
  }

  /** Submit a transaction to the overlay for indexing (non-fatal).
   * Protected so subclasses can adapt the submit request to their overlay. */
  protected async submitToOverlay(tx: Transaction): Promise<void> {
    if (!this.overlayUrl || !this.overlayTopics) return;

    const beef = tx.toBEEF();
    await fetch(`${this.overlayUrl}/submit`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Topics': JSON.stringify(this.overlayTopics),
      },
      body: JSON.stringify({
        beef: Array.from(beef),
        topics: this.overlayTopics,
      }),
    });
  }

  // -------------------------------------------------------------------------
  // Provider interface
  // -------------------------------------------------------------------------

  /**
   * Get UTXOs from the wallet's basket.
   * Returns only spendable P2PKH UTXOs locked to the signer's derived key.
   */
  async getUtxos(_address: string): Promise<UTXO[]> {
    const result = await this.wallet.listOutputs({
      basket: this.basket,
      tags: [this.fundingTag],
      tagQueryMode: 'all',
      include: 'locking scripts',
      limit: 100,
      seekPermission: false,
    });

    const derivedPubKey = await this.signer.getPublicKey();
    const expectedScript = buildP2PKHScript(derivedPubKey);

    const utxos: UTXO[] = [];
    for (const out of result.outputs) {
      if (!(out as any).spendable || !out.lockingScript) continue;
      if (out.lockingScript !== expectedScript) continue;

      const [txid, voutStr] = out.outpoint.split('.');
      utxos.push({
        txid: txid!,
        outputIndex: Number(voutStr),
        satoshis: out.satoshis,
        script: out.lockingScript,
      });
    }

    return utxos;
  }

  async getTransaction(txid: string): Promise<TransactionData> {
    // R-151: this used to fall back to
    //   { txid, version: 1, inputs: [], outputs: [], locktime: 0 }
    // on a cache miss OR a parse failure, so a caller could not tell "this
    // transaction has no outputs" from "I could not find this transaction".
    // The same shape was already fixed once in this SDK — txToTransactionData
    // in providers/provider.ts is that remediation — and never applied here.
    const cached = this.txCache.get(txid);
    if (cached === undefined) {
      throw new Error(
        `WalletProvider.getTransaction: transaction ${txid} is not in the provider's ` +
          `cache. A wallet provider only knows transactions it has broadcast or been ` +
          `given via cacheTx().`,
      );
    }
    verifyRawTxTxid(txid, cached, 'the cached raw tx');

    let tx: Transaction;
    try {
      tx = Transaction.fromHex(cached);
    } catch (e) {
      throw new Error(
        `WalletProvider.getTransaction: cached hex for ${txid} did not parse as a ` +
          `transaction: ${e instanceof Error ? e.message : String(e)}`,
      );
    }

    return txToTransactionData(txid, tx);
  }

  async broadcast(tx: any): Promise<string> {
    return this.broadcastTx(tx);
  }

  async getContractUtxo(_scriptHash: string): Promise<UTXO | null> {
    // Contract UTXOs typically come from overlay services or app logic,
    // not from the wallet provider.
    return null;
  }

  getNetwork(): 'mainnet' | 'testnet' {
    return this._network;
  }

  async getRawTransaction(txid: string): Promise<string> {
    return this.fetchRawTx(txid);
  }

  async getFeeRate(): Promise<number> {
    return this._feeRate;
  }

  // -------------------------------------------------------------------------
  // Funding
  // -------------------------------------------------------------------------

  /**
   * Ensure there are enough P2PKH funding UTXOs in the wallet basket.
   * Creates a new funding UTXO via the wallet if the balance is insufficient.
   *
   * @param minSatoshis - Minimum total satoshis required.
   */
  async ensureFunding(minSatoshis: number): Promise<void> {
    const address = await this.signer.getAddress();
    const utxos = await this.getUtxos(address);

    const totalAvailable = utxos.reduce((sum, u) => sum + u.satoshis, 0);
    if (totalAvailable >= minSatoshis) return;

    const derivedPubKey = await this.signer.getPublicKey();
    const lockingScript = buildP2PKHScript(derivedPubKey);
    const fundAmount = minSatoshis - totalAvailable;

    const result = await this.wallet.createAction({
      description: 'Runar contract funding',
      outputs: [{
        lockingScript,
        satoshis: fundAmount,
        outputDescription: 'Funding UTXO',
        basket: this.basket,
        tags: [this.fundingTag],
      }],
    });

    // F-248: this used to swallow both a BEEF parse failure and a funding
    // broadcast failure (routing each through warnNonFatal — a console.warn
    // — while still resolving normally). A method whose purpose is to
    // *guarantee* spendable funding must not report success when the funding
    // tx could not be parsed, or was not actually accepted onto the network;
    // the caller would otherwise deploy against a funding UTXO that may not
    // exist. Unlike the overlay submissions above (genuinely fire-and-forget
    // indexing after a transaction already broadcast elsewhere), this
    // broadcastTx call is the only attempt this method makes to get the
    // funding tx onto the network, so its failure is fatal to the guarantee.
    if (result.tx) {
      let tx: Transaction;
      try {
        tx = Transaction.fromAtomicBEEF(result.tx);
      } catch (e) {
        throw new Error(
          `WalletProvider.ensureFunding: funding tx BEEF returned by the wallet did not ` +
            `parse: ${e instanceof Error ? e.message : String(e)}`,
        );
      }

      const rawHex = tx.toHex();
      const txid = result.txid || '';
      if (txid) this.txCache.set(txid, rawHex);

      // F-0156: broadcast the BEEF-parsed tx itself. fromAtomicBEEF linked
      // each input to its parent from the wallet's BEEF; re-parsing rawHex
      // dropped those links, so broadcastTx had to re-fetch parents this
      // provider has never seen (the wallet's own UTXOs) and failed.
      try {
        await this.broadcastTx(tx);
      } catch (e) {
        throw new Error(
          `WalletProvider.ensureFunding: funding tx broadcast failed, the funding UTXO ` +
            `may not exist on-chain: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
    }
  }
}
