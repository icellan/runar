// ---------------------------------------------------------------------------
// runar-sdk/wots-plus-wallet.ts — RFC 8391 WOTS+ hybrid wallet helper
// ---------------------------------------------------------------------------
//
// Builds and spends outputs of the hybrid ECDSA + WOTS+ wallet template
// (templates/wots-plus-wallet-template.ts). No compiler needed: the compiled
// artifact ships in the template.
//
// ONE-TIME KEYS. Each WOTS+ key (one leaf index) must sign exactly one digest,
// ever. This helper is stateless and does NOT track used indices: re-signing
// a spend of the same output after any change (a fee bump, a different change
// output, a different funding input) produces a new ECDSA signature, so a new
// digest, and a second WOTS+ signature under the same key. Use a fresh index
// for every output, record each index once it has signed, and never re-sign a
// changed transaction with it.
// ---------------------------------------------------------------------------

import { Hash } from '@bsv/sdk';
import { wotsPlusAddresses, wotsPlusKeygenBytes, wotsPlusSignBytes } from 'runar-lang/runtime';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from './contract.js';
import { WOTS_PLUS_WALLET_TEMPLATE } from './templates/wots-plus-wallet-template.js';
import type { Signer } from './signers/signer.js';
import type { CallOptions, CallResult } from './types.js';

const SIGHASH_ALL_FORKID = 0x41;
const WOTS_SIG_BYTES = WOTS_PLUS_WALLET_TEMPLATE.wotsPlus.signatureBytes;

const toBytes = (hex: string, len: number, what: string): number[] => {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(hex) || hex.length !== len * 2) {
    throw new Error(`${what} must be ${len} bytes of hex, got ${hex.length / 2}`);
  }
  const out: number[] = [];
  for (let i = 0; i < hex.length; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16));
  return out;
};
const toHex = (b: number[]): string => b.map((x) => x.toString(16).padStart(2, '0')).join('');

/** One WOTS+ key: the leaf `index` of the XMSS tree (skSeed, pubSeed). */
export interface WotsPlusWalletKey {
  index: number;
  skSeed: string;
  pubSeed: string;
  otsAddress: string;
  ltreeAddress: string;
  /** The 104-byte verifyWOTSPlus public key (hex). Pushed when spending. */
  publicKey: string;
  /** sha256(publicKey) (hex): what the output's locking script commits to. */
  publicKeyHash: string;
}

/**
 * Derive the WOTS+ key at leaf `index` of the XMSS tree (skSeed, pubSeed):
 * OTS address type 0 and L-tree address type 1 with that index (and the given
 * layer / tree, default 0). skSeed is SECRET; pubSeed is public.
 */
export function wotsPlusWalletKey(opts: {
  skSeed: string;
  pubSeed: string;
  index: number;
  layer?: number;
  tree?: bigint;
}): WotsPlusWalletKey {
  const sk = toBytes(opts.skSeed, 32, 'WOTS+ skSeed');
  const ps = toBytes(opts.pubSeed, 32, 'WOTS+ pubSeed');
  const { otsAddress, ltreeAddress } = wotsPlusAddresses(opts.index, { layer: opts.layer, tree: opts.tree });
  const pk = wotsPlusKeygenBytes(sk, ps, otsAddress, ltreeAddress);
  return {
    index: opts.index,
    skSeed: opts.skSeed.toLowerCase(),
    pubSeed: opts.pubSeed.toLowerCase(),
    otsAddress: toHex(otsAddress),
    ltreeAddress: toHex(ltreeAddress),
    publicKey: toHex(pk),
    publicKeyHash: toHex(Hash.sha256(pk)),
  };
}

/**
 * A RunarContract for a new wallet output: the template filled with
 * hash160(ECDSA pubkey) and sha256(WOTS+ public key). Connect a provider and
 * signer, then deploy() it as usual.
 */
export function wotsPlusWalletContract(ecdsaPubKeyHash: string, key: WotsPlusWalletKey): RunarContract {
  toBytes(ecdsaPubKeyHash, 20, 'ecdsaPubKeyHash');
  toBytes(key.publicKeyHash, 32, 'WOTS+ publicKeyHash');
  return new RunarContract(
    WOTS_PLUS_WALLET_TEMPLATE.artifact as unknown as RunarArtifact,
    [ecdsaPubKeyHash, key.publicKeyHash],
  );
}

/**
 * Spend a wallet output. `signer` holds the ECDSA key the output commits to
 * (hash160 of its public key); the contract must be connected to a provider
 * and a funding signer (`connect`). ECDSA-signs the input with
 * SIGHASH_ALL|FORKID, WOTS+-signs sha256(ecdsaSig) with `key`, and
 * broadcasts. Spends the key: see ONE-TIME KEYS above.
 */
export async function spendWotsPlusWallet(
  contract: RunarContract,
  key: WotsPlusWalletKey,
  signer: Signer,
  options?: CallOptions,
): Promise<CallResult> {
  const sk = toBytes(key.skSeed, 32, 'WOTS+ skSeed');
  const ps = toBytes(key.pubSeed, 32, 'WOTS+ pubSeed');
  const ots = toBytes(key.otsAddress, 20, 'WOTS+ otsAddress');
  toBytes(key.publicKey, 104, 'WOTS+ publicKey');

  // spend(wotsSig, wotsPubKey, sig, pubKey): the WOTS+ signature is only
  // known after the ECDSA one, so it goes in as a same-length placeholder
  // and is supplied to finalizeCall as a late argument.
  const prepared = await contract.prepareCall(
    'spend', ['00'.repeat(WOTS_SIG_BYTES), key.publicKey, null, await signer.getPublicKey()], options,
  );
  // Stateless contract (no OP_CODESEPARATOR): the scriptCode is the whole
  // locking script of the output being spent.
  const ecdsaSig = await signer.sign(
    prepared.tx.toHex(), 0, prepared._contractUtxo.script, prepared._contractUtxo.satoshis, SIGHASH_ALL_FORKID,
  );
  if (parseInt(ecdsaSig.slice(-2), 16) !== SIGHASH_ALL_FORKID) {
    throw new Error(
      `spendWotsPlusWallet: the signer returned sighash type 0x${ecdsaSig.slice(-2)}, not SIGHASH_ALL|FORKID (0x41). ` +
        'Any other type leaves outputs or inputs unbound by the ECDSA signature the WOTS+ key signs.',
    );
  }
  const digest = Hash.sha256(toBytes(ecdsaSig, ecdsaSig.length / 2, 'ECDSA signature'));
  const wotsSig = toHex(wotsPlusSignBytes(digest, sk, ps, ots));
  return contract.finalizeCall(prepared, { 2: ecdsaSig }, { 0: wotsSig });
}
