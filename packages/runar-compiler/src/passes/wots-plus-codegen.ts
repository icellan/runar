/**
 * verifyWOTSPlus: RFC 8391 WOTS+ (WOTSP-SHA2_256) verification with the XMSS
 * L-tree, in Bitcoin Script.
 *
 * Distinct from the legacy `verifyWOTS` (wots-codegen.ts), whose F is a
 * simplified tweak and whose public key is a flat hash. This one is the RFC
 * scheme and its public key commits to an XMSS leaf, checked byte for byte
 * against the RFC's reference implementation
 * (tests/vectors/wots-rfc8391/, runar-testing crypto/wots-plus.ts).
 *
 *   PRF(SEED, ADRS) = SHA-256(toByte(3,32) || SEED || ADRS)
 *   F(KEY, M)       = SHA-256(toByte(0,32) || KEY || M)
 *   H(KEY, M)       = SHA-256(toByte(1,32) || KEY || M)
 *   chain step s:   KEY = PRF(ADRS[hash=s, kam=0]); BM = PRF(ADRS[hash=s, kam=1]);
 *                   X = F(KEY, X xor BM)
 *   L-tree node:    H(KEY, (L xor BM1) || (R xor BM2)), kam 0 / 1 / 2
 *
 * Inputs (top of stack last):
 *   msg    — exactly 32 bytes, the digest that was signed (not hashed here)
 *   sig    — exactly 2144 bytes (67 x 32)
 *   pubkey — exactly 104 bytes:
 *            pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32)
 *            where an address is ADRS words 0..4 (layer, tree hi, tree lo,
 *            type, OTS / L-tree index), big-endian. The script fills in words
 *            5..7. Type words are not enforced (the key owner's choice).
 * Output: boolean (leaf recomputed from sig == leaf in pubkey).
 *
 * msg and sig lengths are gated: a 33-byte msg ending in 0x00 decodes to the
 * same 64 digits as its 32-byte prefix, so without the msg gate one signature
 * would verify for two different byte strings. The pubkey length needs no
 * gate of its own (see emitVerifyWOTSPlus).
 *
 * Size: two per-step tricks keep the 1005 chain steps near the 3-SHA floor.
 *  - The per-chain PRF prefix Pi = toByte(3,32)||SEED||ADRS[0..24) is built
 *    once per chain; each step appends be4(step)||000000 and then 00 (KEY)
 *    or 01 (BM), instead of pushing two full 8-byte address tails.
 *  - toByte(0,32) lives at the bottom of the working stack and is PICKed
 *    (2 bytes) instead of rebuilt with 0 32 NUM2BIN (4 bytes).
 */

import type { StackOp } from '../ir/index.js';

type Emit = (op: StackOp) => void;

const N = 32;
const LEN = 67;
const LEN1 = 64;
const SIG_BYTES = LEN * N; // 2144
const ADDRESS_BYTES = 20;

const op = (code: string): StackOp => ({ op: 'opcode', code });
const push = (value: bigint | Uint8Array): StackOp => ({ op: 'push', value });
const SWAP: StackOp = { op: 'swap' };
const DROP: StackOp = { op: 'drop' };

function be4(x: number): Uint8Array {
  return new Uint8Array([(x >>> 24) & 0xff, (x >>> 16) & 0xff, (x >>> 8) & 0xff, x & 0xff]);
}

/** be4(a) || be4(b) || 00 00 00 — ADRS words 5, 6 and the top 3 bytes of word 7. */
function adrsTail(a: number, b: number): Uint8Array {
  const out = new Uint8Array(11);
  out.set(be4(a), 0);
  out.set(be4(b), 4);
  return out;
}

/**
 * One WOTS+ chain, from the signature element to the public-key element.
 *
 * Entry: Z P sig csum endpts digit      (Z = toByte(0,32), P = PRF prefix
 *                                        toByte(3,32)||SEED||otsAddress)
 * Exit:  Z P sigRest csum' endpts'      (csum' = csum + 15 - digit,
 *                                        endpts' = endpts || chain end)
 * Alt-stack pushes and pops are balanced.
 */
function emitChain(e: Emit, chainIndex: number): void {
  e(op('OP_DUP')); e(push(15n)); e(SWAP); e(op('OP_SUB')); e(op('OP_TOALTSTACK')); // | 15-digit
  e(SWAP); e(op('OP_TOALTSTACK'));                                                 // | endpts
  e(SWAP); e(op('OP_TOALTSTACK'));                                                 // | csum
  e(SWAP); e(push(BigInt(N))); e(op('OP_SPLIT')); e(op('OP_TOALTSTACK'));          // Z P digit X | sigRest
  // Pi = P || be4(chainIndex)
  e(push(2n)); e(op('OP_PICK')); e(push(be4(chainIndex))); e(op('OP_CAT')); e(SWAP); // Z P digit Pi X
  for (let step = 0; step < 15; step++) {
    // Steps digit..14 run; earlier ones are skipped.
    e(push(2n)); e(op('OP_PICK'));
    if (step === 0) e(op('OP_NOT'));
    else { e(push(BigInt(step))); e(op('OP_LESSTHANOREQUAL')); }
    e({
      op: 'if',
      then: [
        op('OP_OVER'), push(new Uint8Array([...be4(step), 0, 0, 0])), op('OP_CAT'), // Pi X A   (A = ADRS[0..31))
        op('OP_DUP'), push(new Uint8Array([0])), op('OP_CAT'), op('OP_SHA256'),     // Pi X A KEY
        SWAP, push(new Uint8Array([1])), op('OP_CAT'), op('OP_SHA256'),             // Pi X KEY BM
        op('OP_ROT'), op('OP_XOR'), op('OP_CAT'),                                    // Pi KEY||(X^BM)
        push(4n), op('OP_PICK'), SWAP, op('OP_CAT'), op('OP_SHA256'),                // Pi X'      (Z at depth 4)
      ],
    });
  }
  e(op('OP_NIP')); e(op('OP_NIP'));                                                // Z P end
  for (let k = 0; k < 4; k++) e(op('OP_FROMALTSTACK'));                             // Z P end sigRest csum endpts 15-digit
  e(op('OP_ROT')); e(op('OP_ADD'));                                                 // Z P end sigRest endpts csum'
  e(SWAP); e(push(3n)); e(op('OP_ROLL')); e(op('OP_CAT'));                          // Z P sigRest csum' endpts'
}

/**
 * XMSS L-tree over the 67 concatenated chain ends.
 *
 * Entry: PL out(empty) buf   (PL = toByte(3,32)||SEED||ltreeAddress)
 * Exit:  PL "" root
 */
function emitLtree(e: Emit): void {
  let len = LEN;
  for (let height = 0; len > 1; height++) {
    for (let index = 0; index < Math.floor(len / 2); index++) {
      e(push(64n)); e(op('OP_SPLIT')); e(op('OP_TOALTSTACK'));                       // PL out L||R | rest
      e(push(2n)); e(op('OP_PICK')); e(push(adrsTail(height, index))); e(op('OP_CAT')); // PL out LR A
      e(op('OP_DUP')); e(push(new Uint8Array([1]))); e(op('OP_CAT')); e(op('OP_SHA256'));        // .. A BM1
      e(SWAP); e(op('OP_DUP')); e(push(new Uint8Array([2]))); e(op('OP_CAT')); e(op('OP_SHA256')); // .. BM1 A BM2
      e(SWAP); e(push(new Uint8Array([0]))); e(op('OP_CAT')); e(op('OP_SHA256'));                  // .. BM1 BM2 KEY
      e(op('OP_TOALTSTACK'));                                                         // PL out LR BM1 BM2 | rest KEY
      e(op('OP_CAT')); e(op('OP_XOR'));                                               // PL out masked
      e(op('OP_FROMALTSTACK')); e(SWAP); e(op('OP_CAT'));                             // PL out KEY||masked
      e(push(0n)); e(push(31n)); e(op('OP_NUM2BIN')); e(push(1n)); e(op('OP_CAT'));   // toByte(1,32)
      e(SWAP); e(op('OP_CAT')); e(op('OP_SHA256'));                                   // PL out node
      e(op('OP_CAT')); e(op('OP_FROMALTSTACK'));                                      // PL out' rest
    }
    // Odd count: the last node moves up unchanged. Even: rest is empty.
    if (len % 2 === 1) e(op('OP_CAT'));
    else e(DROP);
    e(op('OP_0')); e(SWAP);                                                           // PL "" nextLevel
    len = Math.ceil(len / 2);
  }
}

/**
 * verifyWOTSPlus(msg, sig, pubkey) -> boolean
 * Entry: msg sig pubkey   Exit: result
 */
export function emitVerifyWOTSPlus(e: Emit): void {
  // --- length gates + pubkey split ---------------------------------------
  // No pubkey gate: everything after byte 72 is the leaf, compared at the end
  // against a 32-byte root, so any length other than 104 already returns false
  // (under 72 bytes, OP_SPLIT aborts). Under assert() a gate could never be
  // observed. Note the msg and sig gates ABORT rather than return false, while
  // off-chain verifiers return false — see verifyWOTSPlus in runar-lang.
  e(op('OP_ROT')); e(op('OP_SIZE')); e(push(BigInt(N))); e(op('OP_EQUALVERIFY'));
  e(op('OP_ROT')); e(op('OP_ROT'));                                                 // msg sig pubkey
  e(push(BigInt(N))); e(op('OP_SPLIT'));
  e(push(BigInt(ADDRESS_BYTES))); e(op('OP_SPLIT'));
  e(push(BigInt(ADDRESS_BYTES))); e(op('OP_SPLIT'));                                // msg sig seed ots lt leaf
  e(op('OP_TOALTSTACK'));                                                           // | leaf
  e(push(0n)); e(push(32n)); e(op('OP_NUM2BIN')); e(push(3n)); e(op('OP_ROLL'));     // msg sig ots lt Z seed
  e(push(0n)); e(push(31n)); e(op('OP_NUM2BIN')); e(push(3n)); e(op('OP_CAT'));
  e(SWAP); e(op('OP_CAT'));                                                         // msg sig ots lt Z S3
  e(op('OP_ROT')); e(op('OP_OVER')); e(SWAP); e(op('OP_CAT')); e(op('OP_TOALTSTACK')); // msg sig ots Z S3 | leaf PL
  e(op('OP_ROT')); e(op('OP_CAT'));                                                 // msg sig Z P
  e(op('OP_2SWAP'));                                                                // Z P msg sig
  e(op('OP_SIZE')); e(push(BigInt(SIG_BYTES))); e(op('OP_EQUALVERIFY'));

  // --- 64 message chains, two per msg byte --------------------------------
  e(push(0n)); e(op('OP_0')); e(push(3n)); e(op('OP_ROLL'));                        // Z P sig csum=0 endpts="" msg
  for (let b = 0; b < N; b++) {
    if (b < N - 1) { e(push(1n)); e(op('OP_SPLIT')); e(SWAP); }                     // .. msgRest byte
    e(push(0n)); e(push(1n)); e(op('OP_NUM2BIN')); e(op('OP_CAT')); e(op('OP_BIN2NUM')); // unsigned byte value
    e(op('OP_DUP')); e(push(16n)); e(op('OP_DIV')); e(SWAP); e(push(16n)); e(op('OP_MOD')); // hi lo
    if (b < N - 1) { e(op('OP_TOALTSTACK')); e(SWAP); e(op('OP_TOALTSTACK')); }    // | lo msgRest
    else e(op('OP_TOALTSTACK'));                                                    // | lo
    emitChain(e, 2 * b);
    if (b < N - 1) { e(op('OP_FROMALTSTACK')); e(op('OP_FROMALTSTACK')); e(SWAP); e(op('OP_TOALTSTACK')); }
    else e(op('OP_FROMALTSTACK'));
    emitChain(e, 2 * b + 1);
    if (b < N - 1) e(op('OP_FROMALTSTACK'));
  }

  // --- 3 checksum chains: csum << 4, top three nibbles ------------------
  e(SWAP);                                                                          // Z P sig endpts csum
  e(op('OP_DUP')); e(push(16n)); e(op('OP_MOD')); e(op('OP_TOALTSTACK'));           // | d66
  e(op('OP_DUP')); e(push(16n)); e(op('OP_DIV')); e(push(16n)); e(op('OP_MOD')); e(op('OP_TOALTSTACK')); // | d66 d65
  e(push(256n)); e(op('OP_DIV')); e(push(16n)); e(op('OP_MOD')); e(op('OP_TOALTSTACK')); // | d66 d65 d64
  for (let c = 0; c < 3; c++) {
    e(op('OP_TOALTSTACK')); e(push(0n)); e(op('OP_FROMALTSTACK')); e(op('OP_FROMALTSTACK')); // Z P sig 0 endpts d
    emitChain(e, LEN1 + c);
    e(SWAP); e(DROP);                                                               // Z P sig endpts
  }
  e(SWAP); e(DROP);                                                                 // Z P endpts (sig now empty)
  e(op('OP_ROT')); e(op('OP_ROT')); e(op('OP_2DROP'));                              // endpts

  // --- L-tree, compare with the committed leaf ----------------------------
  e(op('OP_FROMALTSTACK')); e(SWAP); e(op('OP_0')); e(SWAP);                        // PL "" endpts
  emitLtree(e);                                                                     // PL "" root
  e(op('OP_FROMALTSTACK')); e(op('OP_EQUAL'));
  e(op('OP_NIP')); e(op('OP_NIP'));
}
