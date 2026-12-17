// ---------------------------------------------------------------------------
// runar-lang/ec.ts — secp256k1 elliptic curve constants
// ---------------------------------------------------------------------------

import type { Point } from './types.js';

/** secp256k1 field prime: 2^256 - 2^32 - 977 */
export const EC_P: bigint =
  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;

/** secp256k1 group order */
export const EC_N: bigint =
  0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;

/**
 * secp256k1 generator point (64 bytes: x[32] || y[32], big-endian).
 *
 * Lower-case hex, the encoding the runtime EC builtins produce: the native
 * runtime compares Points as strings, so an upper-case EC_G made
 * `ecMulGen(1n) === EC_G` false (F-0547).
 */
export const EC_G: Point =
  '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8' as unknown as Point;
