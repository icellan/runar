import { describe, it, expect } from 'vitest';
import { buildWitness } from '../oracle/witness.js';
import { bytesToHex } from '../vm/index.js';

describe('buildWitness', () => {
  it('encodes a small positive bigint via its minimal-push opcode (OP_3)', () => {
    // 3 → OP_3 (0x53), the consensus minimal-push form (not a 1-byte data push)
    expect(bytesToHex(buildWitness([3n]))).toBe('53');
  });

  it('encodes small-int edge cases via OP_1NEGATE / OP_0 / OP_16', () => {
    expect(bytesToHex(buildWitness([-1n]))).toBe('4f'); // OP_1NEGATE
    expect(bytesToHex(buildWitness([0n]))).toBe('00'); // OP_0
    expect(bytesToHex(buildWitness([16n]))).toBe('60'); // OP_16
  });

  it('encodes a bigint above the OP_N range as a minimal data push', () => {
    // 100 (0x64) has no dedicated opcode → 1-byte data push
    expect(bytesToHex(buildWitness([100n]))).toBe('0164');
  });

  it('encodes booleans as OP_TRUE / OP_FALSE (0x51 / 0x00)', () => {
    expect(bytesToHex(buildWitness([true]))).toBe('51');
    expect(bytesToHex(buildWitness([false]))).toBe('00');
  });

  it('encodes raw bytes as a length-prefixed push', () => {
    expect(bytesToHex(buildWitness([new Uint8Array([0xde, 0xad])]))).toBe('02dead');
  });

  it('concatenates multiple args in order', () => {
    expect(bytesToHex(buildWitness([3n, 7n]))).toBe('5357');
  });

  // F-1754: consensus minimal push for a ByteString.
  it('pushes a single byte 0x01..0x10 as OP_1..OP_16 and 0x81 as OP_1NEGATE', () => {
    expect(bytesToHex(buildWitness([Uint8Array.of(0x01)]))).toBe('51');
    expect(bytesToHex(buildWitness([Uint8Array.of(0x05)]))).toBe('55');
    expect(bytesToHex(buildWitness([Uint8Array.of(0x10)]))).toBe('60');
    expect(bytesToHex(buildWitness([Uint8Array.of(0x81)]))).toBe('4f');
  });

  it('keeps a data push for single bytes outside that set', () => {
    expect(bytesToHex(buildWitness([Uint8Array.of(0x00)]))).toBe('0100');
    expect(bytesToHex(buildWitness([Uint8Array.of(0x11)]))).toBe('0111');
  });

  it.each([
    [75, '4b'],
    [76, '4c4c'],
    [255, '4cff'],
    [256, '4d0001'],
    [65535, '4dffff'],
    [65536, '4e00000100'],
  ])('prefixes a %i-byte payload with %s', (length, prefix) => {
    const payload = new Uint8Array(length).fill(0xab);
    expect(bytesToHex(buildWitness([payload]))).toBe(prefix + 'ab'.repeat(length));
  });
});
