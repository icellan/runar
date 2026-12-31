// ---------------------------------------------------------------------------
// runar-sdk/signers/local.ts — Local signer (private key in memory)
// ---------------------------------------------------------------------------
//
// Uses @bsv/sdk for real secp256k1 key derivation, address generation,
// and ECDSA signing with BIP-143 sighash preimage computation.
// ---------------------------------------------------------------------------

import type { Signer } from './signer.js';
import { PrivateKey, TransactionSignature, Hash, Transaction, Script } from '@bsv/sdk';

/** Order n of the secp256k1 group. */
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/** SIGHASH_ALL | SIGHASH_FORKID — the default BSV sighash type. */
const SIGHASH_ALL_FORKID = 0x41;

/**
 * Network the signer's P2PKH address is encoded for. Mainnet uses version
 * byte 0x00 (`1...`); testnet and regtest use 0x6f (`m...`/`n...`).
 */
export type LocalSignerNetwork = 'mainnet' | 'testnet' | 'regtest';

export interface LocalSignerOptions {
  /** Address network. Defaults to 'mainnet'. */
  network?: LocalSignerNetwork;
}

/**
 * Local (in-process) signer that holds a private key in memory.
 *
 * Suitable for CLI tooling and testing. Not recommended for production
 * wallets — use ExternalSigner with hardware wallet callbacks instead.
 */
export class LocalSigner implements Signer {
  private readonly bsvPrivKey: PrivateKey;
  private readonly privateKeyHex: string;
  private readonly addressPrefix: number;

  /**
   * Create a LocalSigner from a private key.
   *
   * @param keyInput - Either a 64-char hex string (raw 32-byte key) or a
   *                   WIF-encoded private key (Base58Check, starts with 5/K/L).
   * @param options  - Optional `network` for the address ('mainnet' default,
   *                   'testnet' or 'regtest'). Any other value is refused.
   */
  constructor(keyInput: string, options?: LocalSignerOptions) {
    // Mainnet is the default only when `options` or `options.network` is
    // omitted. A non-object options argument (e.g. a positional 'testnet')
    // or a null network is refused rather than silently read as mainnet.
    if (options !== undefined && (typeof options !== 'object' || options === null || Array.isArray(options))) {
      throw new Error(
        `LocalSigner: options must be an object such as { network: 'testnet' }, got ${options === null ? 'null' : Array.isArray(options) ? 'array' : typeof options}`,
      );
    }
    const network = options?.network === undefined ? 'mainnet' : options.network;
    if (network === 'mainnet') {
      this.addressPrefix = 0x00;
    } else if (network === 'testnet' || network === 'regtest') {
      this.addressPrefix = 0x6f;
    } else {
      throw new Error(
        `LocalSigner: unsupported network '${String(network)}' (expected 'mainnet', 'testnet' or 'regtest')`,
      );
    }
    if (/^[0-9a-fA-F]{64}$/.test(keyInput)) {
      // Raw hex private key
      this.bsvPrivKey = PrivateKey.fromHex(keyInput);
      this.privateKeyHex = keyInput;
    } else if (/^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(keyInput)) {
      // WIF-encoded private key
      this.bsvPrivKey = PrivateKey.fromWif(keyInput);
      this.privateKeyHex = this.bsvPrivKey.toHex();
    } else {
      throw new Error(
        'LocalSigner: expected a 64-char hex private key or a WIF-encoded key (starts with 5, K, or L)',
      );
    }
    // F-0451: @bsv/sdk takes any 32 bytes. 0 and n give no public key, and a
    // larger value signs as itself mod n, a key other than the one supplied.
    const d = BigInt(`0x${this.privateKeyHex}`);
    if (d < 1n || d >= SECP256K1_N) {
      throw new Error('LocalSigner: private key must be in [1, n-1] (n = the secp256k1 group order)');
    }
  }

  async getPublicKey(): Promise<string> {
    // Derive compressed public key via secp256k1 point multiplication.
    const pubKey = this.bsvPrivKey.toPublicKey();
    return pubKey.toDER('hex') as string;
  }

  async getAddress(): Promise<string> {
    // Bitcoin address = Base58Check( version + HASH160(pubkey) ), version
    // 0x00 on mainnet, 0x6f on testnet/regtest.
    return this.bsvPrivKey.toAddress([this.addressPrefix]);
  }

  /** Get the raw private key hex (for integration with @bsv/sdk). */
  getPrivateKeyHex(): string {
    return this.privateKeyHex;
  }

  async sign(
    txHex: string,
    inputIndex: number,
    subscript: string,
    satoshis: number,
    sigHashType: number = SIGHASH_ALL_FORKID,
  ): Promise<string> {
    // F-040: the subscript is the BIP-143 scriptCode. An empty one yields a
    // signature no OP_CHECKSIG accepts, so refuse it instead of signing.
    if (!subscript) {
      throw new Error(`LocalSigner.sign: refusing to sign input ${inputIndex} with an empty subscript (scriptCode); pass the locking script of the UTXO being spent`);
    }
    const scope = sigHashType;

    // Parse the raw transaction using @bsv/sdk's built-in parser.
    const tx = Transaction.fromHex(txHex);
    // F-0321: a negative, fractional or past-the-end index used to crash on
    // `undefined.sourceTXID` with an unrelated TypeError.
    if (!Number.isInteger(inputIndex) || inputIndex < 0 || inputIndex >= tx.inputs.length) {
      throw new Error(
        `LocalSigner.sign: input index ${inputIndex} out of range (tx has ${tx.inputs.length} inputs)`,
      );
    }
    const input = tx.inputs[inputIndex]!;

    const otherInputs = tx.inputs
      .filter((_inp, i) => i !== inputIndex)
      .map((inp) => ({
        sourceTXID: inp.sourceTXID!,
        sourceOutputIndex: inp.sourceOutputIndex,
        sequence: inp.sequence!,
      }));

    const outputs = tx.outputs.map((out) => ({
      satoshis: out.satoshis!,
      lockingScript: out.lockingScript,
    }));

    const preimage = TransactionSignature.format({
      sourceTXID: input.sourceTXID!,
      sourceOutputIndex: input.sourceOutputIndex,
      sourceSatoshis: satoshis,
      transactionVersion: tx.version,
      otherInputs: otherInputs as Parameters<typeof TransactionSignature.format>[0]['otherInputs'],
      outputs: outputs as unknown as Parameters<typeof TransactionSignature.format>[0]['outputs'],
      inputIndex,
      subscript: Script.fromHex(subscript) as unknown as Parameters<typeof TransactionSignature.format>[0]['subscript'],
      inputSequence: input.sequence!,
      lockTime: tx.lockTime,
      scope,
    });

    // PrivateKey.sign() internally SHA-256 hashes its input before signing.
    // We pass SHA256(preimage) so the total is SHA256(SHA256(preimage)) =
    // hash256(preimage), which is the correct BIP-143 sighash digest.
    const sighash = Hash.sha256(preimage);
    const signature = this.bsvPrivKey.sign(sighash);

    // Return DER-encoded signature with sighash byte appended
    const derHex = signature.toDER('hex') as string;
    return derHex + scope.toString(16).padStart(2, '0');
  }
}
