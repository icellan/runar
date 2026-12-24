// F-0059: an inscription envelope with empty data or an empty content type
// must parse back.
//
// buildInscriptionEnvelope emits OP_0 (0x00) for an empty field. The reader
// only understood the 0x01..0x4e push opcodes, so the SDK could not find,
// parse or strip an envelope it had built itself: parseInscriptionEnvelope
// returned null and stripInscriptionEnvelope left the envelope in the script.
//
// Proves: every envelope the builder emits for empty data, an empty content
// type, both empty, and data lengths at each push-opcode boundary (1, 75, 76,
// 255, 256, 65535, 65536 bytes) is found, parsed back to the same fields and
// stripped cleanly, also when embedded between other opcodes.
// Does not prove: anything about 1-byte payloads 0x01..0x10 / 0x81 (F-0060,
// a separate item); the 1-byte case here uses 0xff, which every tier pushes
// directly. The builder's bytes are unchanged and are pinned elsewhere.

import { describe, it, expect } from 'vitest';
import {
  buildInscriptionEnvelope,
  parseInscriptionEnvelope,
  stripInscriptionEnvelope,
} from '../ordinals/envelope.js';
import { RunarContract } from '../contract.js';
import type { RunarArtifact } from 'runar-ir-schema';

// Minimal stateless P2PKH artifact (same shape as ordinals-contract.test.ts).
const p2pkhArtifact: RunarArtifact = {
  version: 'runar-v0.1.0',
  compilerVersion: '1.0.0-rc.1',
  contractName: 'P2PKH',
  abi: {
    constructor: { params: [{ name: 'pubKeyHash', type: 'Addr' }] },
    methods: [
      {
        name: 'unlock',
        params: [
          { name: 'sig', type: 'Sig' },
          { name: 'pubKey', type: 'PubKey' },
        ],
        isPublic: true,
      },
    ],
  },
  script: 'a9007c7c9c69007c7cac69',
  asm: 'OP_HASH160 OP_0 OP_SWAP OP_SWAP OP_NUMEQUAL OP_VERIFY OP_0 OP_SWAP OP_SWAP OP_CHECKSIG OP_VERIFY',
  constructorSlots: [
    { paramIndex: 0, byteOffset: 1 },
    { paramIndex: 0, byteOffset: 6 },
  ],
  buildTimestamp: '2026-01-01T00:00:00.000Z',
};

const PREFIX = '51'; // OP_1
const SUFFIX = '52'; // OP_2

function roundTrip(contentType: string, data: string): void {
  const envelope = buildInscriptionEnvelope(contentType, data);
  expect(parseInscriptionEnvelope(envelope)).toEqual({ contentType, data });
  const script = PREFIX + envelope + SUFFIX;
  expect(parseInscriptionEnvelope(script)).toEqual({ contentType, data });
  expect(stripInscriptionEnvelope(script)).toBe(PREFIX + SUFFIX);
}

describe('F-0059: envelopes with empty fields round-trip', () => {
  it('empty data', () => {
    expect(buildInscriptionEnvelope('text/plain', '')).toBe(
      '0063036f7264510a746578742f706c61696e000068',
    );
    roundTrip('text/plain', '');
  });

  it('empty content type', () => {
    expect(buildInscriptionEnvelope('', '0a0b')).toBe('0063036f72645100' + '00020a0b68');
    roundTrip('', '0a0b');
  });

  it('both empty', () => {
    expect(buildInscriptionEnvelope('', '')).toBe('0063036f7264510000' + '0068');
    roundTrip('', '');
  });

  for (const n of [1, 75, 76, 255, 256, 65535, 65536]) {
    it(`${n}-byte data at a push boundary`, () => {
      roundTrip('application/octet-stream', 'ff'.repeat(n));
      roundTrip('', 'ab'.repeat(n));
    });
  }

  it('fromUtxo recovers an empty-data inscription', () => {
    const original = new RunarContract(p2pkhArtifact, ['00'.repeat(20)]);
    original.withInscription({ contentType: 'text/plain', data: '' });
    const reconnected = RunarContract.fromUtxo(p2pkhArtifact, {
      txid: '00'.repeat(32),
      outputIndex: 0,
      satoshis: 1,
      script: original.getLockingScript(),
    });
    expect(reconnected.inscription).toEqual({ contentType: 'text/plain', data: '' });
  });
});

// F-0059 negative: a push opcode that is not two hex digits is not OP_0.
// parseInt('0z', 16), parseInt(' 0', 16) and parseInt('+0', 16) all return 0.
// Proves: an envelope whose content-type or data push byte is non-hex is not
// found, parsed or stripped. Does not prove: non-hex bytes elsewhere
// (PUSHDATA length bytes, the walker outside the envelope) are rejected.
describe('F-0059: a non-hex push opcode is not read as OP_0', () => {
  for (const s of [
    '0063036f726451zz00zz68',
    '0063036f7264510z000068',
    '0063036f726451 0000068',
    '0063036f726451+0000068',
  ]) {
    it(JSON.stringify(s), () => {
      expect(parseInscriptionEnvelope(s)).toBeNull();
      expect(stripInscriptionEnvelope(s)).toBe(s);
    });
  }
});
