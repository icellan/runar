/**
 * Real ECDSA signing and verification for contract testing.
 *
 * Instead of mocking checkSig to always return true, we use a fixed
 * test message hash so that signature verification is real ECDSA.
 *
 * TEST_MESSAGE is the UTF-8 encoding of "runar-test-message-v1".
 * The @bsv/sdk internally SHA-256 hashes this before signing/verifying,
 * so the actual ECDSA digest is SHA256(TEST_MESSAGE).
 *
 * For Go/Rust/Python (which use raw-digest ECDSA APIs), the equivalent
 * digest is: SHA256("runar-test-message-v1") =
 *   ee5e6c74a298854942a9eadd789f2812b38936691230134ad50b884cc1f119fa
 */

import { PrivateKey, PublicKey, Signature, TransactionSignature } from '@bsv/sdk';
import { isStrictDerSignature } from 'runar-sdk';
import { TEST_KEYS } from '../test-keys.js';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** The raw test message bytes (UTF-8 encoding of "runar-test-message-v1"). */
export const TEST_MESSAGE = Array.from(
  new TextEncoder().encode('runar-test-message-v1'),
);

/**
 * SHA256(TEST_MESSAGE) — the actual ECDSA digest that gets signed/verified.
 * Exported for cross-language reference. Go/Rust/Python use this directly
 * with their raw-digest ECDSA APIs.
 */
export const TEST_MESSAGE_DIGEST =
  'ee5e6c74a298854942a9eadd789f2812b38936691230134ad50b884cc1f119fa';

// ---------------------------------------------------------------------------
// Signing helpers
// ---------------------------------------------------------------------------

/**
 * Sign the fixed test message with a private key.
 * Returns a DER-encoded ECDSA signature as a hex string.
 *
 * @param privKeyHex - 64-char hex private key
 */
export function signTestMessage(privKeyHex: string): string {
  const pk = PrivateKey.fromHex(privKeyHex);
  const sig = pk.sign(TEST_MESSAGE);
  const der = sig.toDER('hex') as string;
  signers.set(der, privKeyHex);
  return der;
}

/** DER test signature -> the private key that made it. */
const signers = new Map<string, string>(TEST_KEYS.map((k) => [k.testSig, k.privKey]));

/**
 * F-0214: the key behind a signature from {@link signTestMessage} or a
 * `TEST_KEYS` testSig, so the script leg of `TestContract.call` can make the
 * same key's signature over the spending transaction. `sigHashType` is the
 * trailing byte, when the signature carries one. `undefined` for any other bytes.
 */
export function privKeyOfTestSignature(sigHex: string): { privKey: string; sigHashType?: number } | undefined {
  const hex = sigHex.toLowerCase();
  const bare = signers.get(hex);
  if (bare !== undefined) return { privKey: bare };
  const withType = signers.get(hex.slice(0, -2));
  return withType === undefined ? undefined : { privKey: withType, sigHashType: parseInt(hex.slice(-2), 16) };
}

/**
 * Derive the compressed public key from a private key.
 * Returns a 33-byte compressed public key as a hex string.
 *
 * @param privKeyHex - 64-char hex private key
 */
export function pubKeyFromPrivKey(privKeyHex: string): string {
  const pk = PrivateKey.fromHex(privKeyHex);
  return pk.toPublicKey().toDER('hex') as string;
}

// ---------------------------------------------------------------------------
// Verification (used by interpreter and runtime builtins)
// ---------------------------------------------------------------------------

/**
 * Verify an ECDSA signature against a public key over TEST_MESSAGE.
 *
 * The signature can be either:
 *   - Raw DER bytes
 *   - DER + sighash byte (the last byte is stripped before parsing)
 *
 * @param sigBytes - DER-encoded signature bytes (with optional trailing sighash byte)
 * @param pubKeyBytes - Compressed or uncompressed public key bytes
 * @returns true if the signature is valid; a high S is refused, as OP_CHECKSIG does (F-0137)
 */
export function verifyTestMessageSig(
  sigBytes: Uint8Array,
  pubKeyBytes: Uint8Array,
): boolean {
  try {
    const pubKey = ecPublicKeyFromBytes(pubKeyBytes);
    const sig = parseDERSignature(sigBytes);
    if (!sig || !isLowS(sig)) return false;
    return pubKey.verify(TEST_MESSAGE, sig);
  } catch {
    return false;
  }
}

/**
 * F-227: why `OP_CHECKSIG` would ABORT the whole script on these operands,
 * or `null` when it would run and push a boolean.
 *
 * Mirrors `@bsv/sdk` `Spend`'s `checkSignatureEncoding` and
 * `checkPublicKeyEncoding` (version-1 consensus rule set), which run before
 * any verification and end the script on failure rather than pushing false:
 *   - a non-empty signature must be strict DER (BIP66) with a low S;
 *   - the public key must be 33 bytes behind 0x02/0x03 or 65 bytes behind
 *     0x04, and decode to a curve point.
 * An empty signature is well-encoded (it pushes false). A well-formed
 * signature that does not verify is NOT an encoding abort — `Spend` has no
 * NULLFAIL rule and pushes false; a real node enforces NULLFAIL (issue #106),
 * which the interpreter's `checkSig` applies after verification (N-198).
 *
 * The signature layout is the one {@link verifyTestMessageSig} accepts (bare
 * DER, or DER plus a trailing sighash-type byte), because the interpreter
 * signs a fixed test message rather than a sighash.
 */
export function checkSigEncodingError(
  sigBytes: Uint8Array,
  pubKeyBytes: Uint8Array,
): string | null {
  if (sigBytes.length > 0) {
    const der = derBody(sigBytes);
    if (!isStrictDerSignature(der)) return 'the signature is not strict DER';
    const sig = Signature.fromDER(der);
    if (!isLowS(sig)) {
      return 'the signature does not have a low S value';
    }
  }
  const prefix = pubKeyBytes[0];
  const len = pubKeyBytes.length;
  const shapeOk =
    ((prefix === 0x02 || prefix === 0x03) && len === 33) || (prefix === 0x04 && len === 65);
  if (!shapeOk) return 'the public key is not a 33-byte compressed or 65-byte uncompressed key';
  try {
    ecPublicKeyFromBytes(pubKeyBytes);
  } catch {
    return 'the public key is not a point on secp256k1';
  }
  return null;
}

/**
 * Verify an ECDSA signature given hex-encoded sig and pubkey.
 * Convenience wrapper for interpreter and runtime builtins.
 */
export function verifyTestMessageSigHex(
  sigHex: string,
  pubKeyHex: string,
): boolean {
  return verifyTestMessageSig(hexToBytes(sigHex), hexToBytes(pubKeyHex));
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

function ecPublicKeyFromBytes(bytes: Uint8Array): InstanceType<typeof PublicKey> {
  // @bsv/sdk PublicKey.fromDER takes number[]
  return PublicKey.fromDER(Array.from(bytes));
}

/**
 * Parse a DER signature, stripping a trailing sighash byte if present.
 *
 * DER format: 0x30 [totalLen] 0x02 [rLen] [r] 0x02 [sLen] [s]
 * Bitcoin adds a sighash byte after the DER envelope.
 * We detect this by comparing the declared DER length with actual length.
 */
function parseDERSignature(bytes: Uint8Array): InstanceType<typeof Signature> | null {
  if (bytes.length < 8) return null;
  const derBytes = derBody(bytes);

  // F-242: strict DER (BIP66), as OP_CHECKSIG on a node. Signature.fromDER
  // alone accepts an unpadded high-bit INTEGER.
  if (!isStrictDerSignature(derBytes)) return null;
  return Signature.fromDER(derBytes);
}

/** BIP62's low-S rule for secp256k1. */
function isLowS(sig: InstanceType<typeof Signature>): boolean {
  return new TransactionSignature(sig.r, sig.s, 0).hasLowS();
}

/** The DER part of a signature: `bytes` with a trailing sighash byte, if any, removed. */
function derBody(bytes: Uint8Array): number[] {
  // DER envelope: bytes[0] = 0x30, bytes[1] = declared length
  // If actual length = declared + 2, it's pure DER (0x30 + len byte + content)
  // If actual length = declared + 3, there's a trailing sighash byte
  const declaredLen = bytes[1]!;
  const expectedPureDER = declaredLen + 2;

  let derBytes: number[];
  if (bytes.length === expectedPureDER) {
    derBytes = Array.from(bytes);
  } else if (bytes.length === expectedPureDER + 1) {
    // Strip trailing sighash byte
    derBytes = Array.from(bytes.slice(0, expectedPureDER));
  } else {
    // Try as-is
    derBytes = Array.from(bytes);
  }
  return derBytes;
}
