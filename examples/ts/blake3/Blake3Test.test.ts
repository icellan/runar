import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ScriptExecutionContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'Blake3Test.runar.ts'), 'utf8');

// ---- Compact reference BLAKE3 implementation (single block, <= 64 bytes) ----

const BLAKE3_IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// The IV as a chaining value: each 32-bit word little-endian (standard
// BLAKE3). This used to be the big-endian word dump, which after BUG-101 is a
// byte-swapped chaining value and not the IV (F-0012 / CL-GAP-194).
const BLAKE3_IV_HEX = BLAKE3_IV
  .map(w => [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, w >>> 24].map(b => b.toString(16).padStart(2, '0')).join(''))
  .join('');

const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START = 1;
const CHUNK_END = 2;
const ROOT = 8;

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function add32(a: number, b: number): number {
  return (a + b) >>> 0;
}

function g(
  state: number[], a: number, b: number, c: number, d: number,
  mx: number, my: number,
): void {
  state[a] = add32(add32(state[a]!, state[b]!), mx);
  state[d] = rotr32(state[d]! ^ state[a]!, 16);
  state[c] = add32(state[c]!, state[d]!);
  state[b] = rotr32(state[b]! ^ state[c]!, 12);
  state[a] = add32(add32(state[a]!, state[b]!), my);
  state[d] = rotr32(state[d]! ^ state[a]!, 8);
  state[c] = add32(state[c]!, state[d]!);
  state[b] = rotr32(state[b]! ^ state[c]!, 7);
}

function blake3Round(state: number[], m: number[]): void {
  g(state, 0, 4, 8, 12, m[0]!, m[1]!);
  g(state, 1, 5, 9, 13, m[2]!, m[3]!);
  g(state, 2, 6, 10, 14, m[4]!, m[5]!);
  g(state, 3, 7, 11, 15, m[6]!, m[7]!);
  g(state, 0, 5, 10, 15, m[8]!, m[9]!);
  g(state, 1, 6, 11, 12, m[10]!, m[11]!);
  g(state, 2, 7, 8, 13, m[12]!, m[13]!);
  g(state, 3, 4, 9, 14, m[14]!, m[15]!);
}

function permute(m: number[]): number[] {
  return MSG_PERM.map(i => m[i]!);
}

/**
 * Reference BLAKE3 single-block compression (standard, little-endian).
 * The chaining value and block are little-endian byte strings (a 4-byte
 * byte-string is a little-endian word), and the digest is output little-endian.
 */
function referenceBlake3Compress(
  cvHex: string,
  blockHex: string,
  blockLen: number = 64,
  flags: number = CHUNK_START | CHUNK_END | ROOT,
): string {
  const cvB = Buffer.from(cvHex, 'hex');
  const blockB = Buffer.from(blockHex, 'hex');
  const le = (b: Buffer, i: number) =>
    ((b[i * 4]! | (b[i * 4 + 1]! << 8) | (b[i * 4 + 2]! << 16) | (b[i * 4 + 3]! << 24)) >>> 0);

  const cv: number[] = [];
  for (let i = 0; i < 8; i++) cv.push(le(cvB, i));
  const m: number[] = [];
  for (let i = 0; i < 16; i++) m.push(le(blockB, i));

  const state: number[] = [
    cv[0]!, cv[1]!, cv[2]!, cv[3]!,
    cv[4]!, cv[5]!, cv[6]!, cv[7]!,
    BLAKE3_IV[0]!, BLAKE3_IV[1]!, BLAKE3_IV[2]!, BLAKE3_IV[3]!,
    0, 0, blockLen, flags,
  ];

  let msg = [...m];
  for (let r = 0; r < 7; r++) {
    blake3Round(state, msg);
    if (r < 6) msg = permute(msg);
  }

  // Output little-endian bytes of h[i] = state[i] ^ state[i+8]
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) {
    const w = (state[i]! ^ state[i + 8]!) >>> 0;
    out[i * 4] = w & 0xff;
    out[i * 4 + 1] = (w >>> 8) & 0xff;
    out[i * 4 + 2] = (w >>> 16) & 0xff;
    out[i * 4 + 3] = (w >>> 24) & 0xff;
  }
  return out.toString('hex');
}

/** Reference standard BLAKE3 hash of a message <= 64 bytes (single block). */
function referenceBlake3Hash(msgHex: string): string {
  // IV as little-endian bytes (standard BLAKE3 chaining value).
  const ivLe = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) ivLe.writeUInt32LE(BLAKE3_IV[i]! >>> 0, i * 4);
  const padded = msgHex.padEnd(128, '0');
  return referenceBlake3Compress(ivLe.toString('hex'), padded, msgHex.length / 2, CHUNK_START | CHUNK_END | ROOT);
}

// ---- Tests ----

describe('Blake3Test', () => {
  // Pre-compute the well-known hash: BLAKE3 of all-zero 64-byte block with IV chaining value
  const ALL_ZEROS_BLOCK = '00'.repeat(64);
  const EMPTY_HASH = referenceBlake3Hash('');

  // Sanity-check our reference against the official BLAKE3 empty-string KAT
  it('reference implementation produces known hash', () => {
    expect(EMPTY_HASH).toBe('af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262');
  });

  describe('verifyCompress', () => {
    it('accepts BLAKE3 compress of all-zeros block with IV chaining value', () => {
      // blake3Compress uses block_len=64 (a full 64-byte block), so this is NOT
      // the empty-string hash (which uses block_len=0) — compute it explicitly.
      const expected = referenceBlake3Compress(BLAKE3_IV_HEX, ALL_ZEROS_BLOCK);
      const contract = TestContract.fromSource(source, { expected });
      const result = contract.call('verifyCompress', {
        chainingValue: BLAKE3_IV_HEX,
        block: ALL_ZEROS_BLOCK,
      });
      expect(result.success).toBe(true);
    });

    // F-0012 / CL-GAP-194: the tests around this one grade the contract against
    // the in-file reference only. This one pins a literal: the standard BLAKE3
    // hash of the 64 bytes 0x00..0x3f (the input the official test vectors
    // use at input_len = 64; the literal was not re-fetched from upstream
    // here, but the in-file reference, itself pinned to the official
    // empty-string KAT above, reproduces it — asserted below).
    // A 64-byte message is one block, so its hash is a single compression of
    // the IV with block_len = 64 and CHUNK_START | CHUNK_END | ROOT — exactly
    // blake3Compress(IV, block). It passes only if BLAKE3_IV_HEX really is the
    // IV (little-endian words). Proves the interpreter's blake3Compress for
    // this one vector; the compiled script is pinned by execution elsewhere
    // (packages/runar-compiler blake3-output.test.ts, integration/*/blake3).
    it('accepts the official BLAKE3 64-byte known answer with the IV chaining value', () => {
      const block = Array.from({ length: 64 }, (_, i) => i.toString(16).padStart(2, '0')).join('');
      const kat = '4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98';
      expect(referenceBlake3Hash(block)).toBe(kat);
      const contract = TestContract.fromSource(source, { expected: kat });
      const result = contract.call('verifyCompress', { chainingValue: BLAKE3_IV_HEX, block });
      expect(result.success).toBe(true);
    });

    it('accepts BLAKE3 compress of "abc" padded to 64 bytes', () => {
      const abcBlock = '616263' + '00'.repeat(61);
      const expected = referenceBlake3Compress(BLAKE3_IV_HEX, abcBlock);

      const contract = TestContract.fromSource(source, { expected });
      const result = contract.call('verifyCompress', {
        chainingValue: BLAKE3_IV_HEX,
        block: abcBlock,
      });
      expect(result.success).toBe(true);
    });

    it('accepts BLAKE3 compress with non-IV chaining value', () => {
      const customCV = 'deadbeef'.repeat(8);
      const block = 'ff'.repeat(64);
      const expected = referenceBlake3Compress(customCV, block);

      const contract = TestContract.fromSource(source, { expected });
      const result = contract.call('verifyCompress', {
        chainingValue: customCV,
        block,
      });
      expect(result.success).toBe(true);
    });
  });

  describe('verifyHash', () => {
    it('accepts BLAKE3 hash of empty message', () => {
      const contract = TestContract.fromSource(source, {
        expected: EMPTY_HASH,
      });
      const result = contract.call('verifyHash', { message: '' });
      expect(result.success).toBe(true);
    });

    it('accepts BLAKE3 hash of "abc"', () => {
      const expected = referenceBlake3Hash('616263');
      const contract = TestContract.fromSource(source, { expected });
      const result = contract.call('verifyHash', { message: '616263' });
      expect(result.success).toBe(true);
    });

    it('accepts BLAKE3 hash of 32-byte message', () => {
      const msg = 'ab'.repeat(32);
      const expected = referenceBlake3Hash(msg);
      const contract = TestContract.fromSource(source, { expected });
      const result = contract.call('verifyHash', { message: msg });
      expect(result.success).toBe(true);
    });

    it('accepts BLAKE3 hash of full 64-byte message', () => {
      const msg = 'cd'.repeat(64);
      const expected = referenceBlake3Hash(msg);
      const contract = TestContract.fromSource(source, { expected });
      const result = contract.call('verifyHash', { message: msg });
      expect(result.success).toBe(true);
    });
  });

  describe('rejection', () => {
    it('rejects wrong expected hash for verifyCompress', () => {
      const wrongHash = '00'.repeat(32);
      const contract = TestContract.fromSource(source, {
        expected: wrongHash,
      });
      const result = contract.call('verifyCompress', {
        chainingValue: BLAKE3_IV_HEX,
        block: ALL_ZEROS_BLOCK,
      });
      expect(result.success).toBe(false);
    });

    it('rejects wrong expected hash for verifyHash', () => {
      const wrongHash = 'ff'.repeat(32);
      const contract = TestContract.fromSource(source, {
        expected: wrongHash,
      });
      const result = contract.call('verifyHash', { message: '616263' });
      expect(result.success).toBe(false);
    });
  });
});

// F-1032: short-message semantics, executed on the EMITTED script. Every other Script
// execution of verifyHash here uses a 64-byte message, where "block_len = actual length"
// and "block_len fixed at 64" give the same digest. These rows use messages whose lengths
// differ but whose zero-padded 64-byte blocks are identical, so they separate the two.
//
// The pinned digests are the standard BLAKE3 hashes of 32 and 64 zero bytes, taken from
// an independent implementation (lukechampine.com/blake3 v1.4.1, via a throwaway Go
// program); the 32-byte one is also the digest pinned by the Go and Rust example tests.
// Standard BLAKE3 uses the true message length as block_len, so
//   32 zero bytes -> 2ada83c1...  (block_len 32)
//   64 zero bytes -> 4d006976...  (block_len 64; equals blake3Compress(IV, zero block))
// and a message of 33 zero bytes pads to the same block as 32 but is a different message.
// Proves: the compiled verifyHash agrees with the host/test model and with standard
// BLAKE3 for these lengths, and does not collapse padded-identical messages. Does not
// prove other short lengths (1..31, 34..63).
const HASH_32_ZEROS = '2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda';
const HASH_64_ZEROS = '4d006976636a8696d909a630a4081aad4d7c50f81afdee04020bf05086ab6a55';

describe('Blake3Test short-message verifyHash on emitted Script (F-1032)', () => {
  const rows: Array<[string, string, string, boolean]> = [
    ['32 zero bytes against the 32-byte digest', '00'.repeat(32), HASH_32_ZEROS, true],
    ['64 zero bytes against the 64-byte digest', '00'.repeat(64), HASH_64_ZEROS, true],
    ['33 zero bytes (same padded block as 32) against the 32-byte digest', '00'.repeat(33), HASH_32_ZEROS, false],
    ['32 zero bytes (same padded block as 64) against the 64-byte digest', '00'.repeat(32), HASH_64_ZEROS, false],
    ['64 zero bytes against the 32-byte digest', '00'.repeat(64), HASH_32_ZEROS, false],
  ];
  it.each(rows)('%s', (_name, message, expected, accept) => {
    const contract = ScriptExecutionContract.fromSource(source, { expected });
    expect(contract.execute('verifyHash', [message]).success).toBe(accept);
  });

  it('the host/test model accepts the same 32-byte digest the emitted script accepts', () => {
    const contract = TestContract.fromSource(source, { expected: HASH_32_ZEROS });
    expect(contract.call('verifyHash', { message: '00'.repeat(32) }).success).toBe(true);
    const wrong = TestContract.fromSource(source, { expected: HASH_32_ZEROS });
    expect(wrong.call('verifyHash', { message: '00'.repeat(33) }).success).toBe(false);
  });
});

// F-1033: malformed input sizes, on the EMITTED script. The suites above only ever
// supply well-formed operands (32-byte chaining value, 64-byte block, <= 64-byte
// message) and vary the expected digest, so a missing operand-size guard would never
// show. Each malformed row is paired with a control that uses a MATCHING digest, so a
// rejection cannot be blamed on a wrong fixture:
//   verifyCompress controls: 32-byte cv + 64-byte block against the zero-input digest
//   verifyHash control:      the 64-byte zero message against its standard digest
// and the malformed rows reuse the SAME expected digest (compress) or the standard
// digest of the actual malformed message (65 bytes, from an independent implementation:
// lukechampine.com/blake3 v1.4.1), so only the operand size differs from a valid spend.
// Proves the emitted script refuses these lengths (cv 31/33, block 63/65, message 65);
// does not prove every other length, nor the native-tier behaviour.
const COMPRESS_EXPECTED = '3c523e448860d92eefcfadcebd1873a4c2b22bd0acb7276b78e5ff58fcbd43f2'; // compress(0^32, 0^64)
const HASH_64_ZEROS_DIGEST = '4d006976636a8696d909a630a4081aad4d7c50f81afdee04020bf05086ab6a55';
const HASH_65_ZEROS_DIGEST = 'a6f791da7707e3a05a7742248eefe43f9ad4626fc21b63675367c3d1d69ec91c';

describe('Blake3Test malformed operand sizes on emitted Script (F-1033)', () => {
  const compressRows: Array<[string, number, number, boolean]> = [
    ['control: 32-byte chaining value, 64-byte block', 32, 64, true],
    ['31-byte chaining value', 31, 64, false],
    ['33-byte chaining value', 33, 64, false],
    ['63-byte block', 32, 63, false],
    ['65-byte block', 32, 65, false],
  ];
  it.each(compressRows)('verifyCompress %s', (_name, cvLen, blockLen, accept) => {
    const contract = ScriptExecutionContract.fromSource(source, { expected: COMPRESS_EXPECTED });
    const r = contract.execute('verifyCompress', ['00'.repeat(cvLen), '00'.repeat(blockLen)]);
    expect(r.success).toBe(accept);
  });

  const hashRows: Array<[string, number, string, boolean]> = [
    ['control: 64-byte message', 64, HASH_64_ZEROS_DIGEST, true],
    ['65-byte message against its own standard digest', 65, HASH_65_ZEROS_DIGEST, false],
    ['65-byte message against the 64-byte digest', 65, HASH_64_ZEROS_DIGEST, false],
  ];
  it.each(hashRows)('verifyHash %s', (_name, msgLen, expected, accept) => {
    const contract = ScriptExecutionContract.fromSource(source, { expected });
    expect(contract.execute('verifyHash', ['00'.repeat(msgLen)]).success).toBe(accept);
  });
});
