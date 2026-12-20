// ---------------------------------------------------------------------------
// runar-lang/oracle/rabin.ts — Rabin signature oracle verification
// ---------------------------------------------------------------------------
// Rabin signatures provide a simple and cheap-to-verify digital signature
// scheme that can be implemented entirely in Bitcoin Script.  They are
// commonly used to bring external (oracle) data on-chain in a trust-
// minimised way.
//
// The Rúnar compiler inlines the Rabin verification as a fixed sequence of
// arithmetic opcodes (OP_MUL, OP_ADD, OP_MOD, OP_SHA256, OP_NUMEQUAL, etc.).
// ---------------------------------------------------------------------------

import type { ByteString, RabinSig, RabinPubKey } from '../types.js';

/**
 * Verify a Rabin signature on-chain.
 *
 * The compiled script checks
 *   (sig^2 + padding) mod pubkey == SHA-256(msg) mod pubkey
 * with a single squaring and a numeric comparison (OP_NUMEQUAL). `padding`
 * is added to `sig^2`; it is NOT appended to `msg`, and `msg` is hashed on
 * its own.
 *
 * Encoding: `sig`, `padding` and `pubkey` are each read as an
 * unsigned little-endian integer, and the 32-byte SHA-256 digest is read the
 * same way. A failed equation yields `false`.
 *
 * Two range gates abort the script (they do not return `false`):
 *   - 0 <= padding < 65536
 *   - sig < pubkey (sig >= 0 always holds under the unsigned reading)
 *
 * The signer chooses `padding` so that `SHA-256(msg) - padding` is a quadratic
 * residue modulo both secret primes. The second root `pubkey - sig` also
 * verifies.
 *
 * @param msg     - The message whose authenticity is being verified (hashed as is).
 * @param sig     - The Rabin signature (a large integer, < pubkey).
 * @param padding - Signer-chosen padding, added to `sig^2` (0 <= padding < 65536).
 * @param pubkey  - The Rabin public key (product of two secret primes).
 * @returns `true` if the signature is valid.
 */
export function verifyRabinSig(
  _msg: ByteString,
  _sig: RabinSig,
  _padding: ByteString,
  _pubkey: RabinPubKey,
): boolean {
  throw new Error(
    'verifyRabinSig() cannot be called at runtime — compile this contract with the Rúnar compiler.',
  );
}
