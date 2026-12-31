// F-0060: a 1-byte inscription field is built as `01 <byte>` in all seven SDKs
// and read back in that form and as OP_1..OP_16 / OP_1NEGATE.
//
// The Go, Java and Zig builders used to write a 1-byte content type or data
// value in {0x01..0x10, 0x81} with the MINIMALDATA opcode (0x51..0x60 / 0x4f).
// Envelopes with that form stay readable.
//
// Proves: for each of the 17 values, an envelope whose data field or content
// type field is the OP_N opcode parses to exactly what the direct-push form
// parses to, is stripped cleanly, and is recovered by fromUtxo with the
// locking script carried through byte for byte (no re-encoding). OP_RESERVED
// (0x50) and OP_NOP (0x61), on either side of the OP_N range, are still not
// pushes. Every 1-byte value 0x00..0xff built by this tier round-trips.
// The builder writes `01 <byte>` for each of the 17 values.
// Does not prove: the other six SDKs (each asserts the same bytes).

import { describe, it, expect } from 'vitest';
import {
  buildInscriptionEnvelope,
  parseInscriptionEnvelope,
  stripInscriptionEnvelope,
} from '../ordinals/envelope.js';
import { RunarContract } from '../contract.js';
import type { RunarArtifact } from 'runar-ir-schema';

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

const HEAD = '0063036f726451'; // OP_FALSE OP_IF PUSH3 "ord" OP_1
const CT = '0a746578742f706c61696e'; // PUSH10 "text/plain"
const DATA = '026869'; // PUSH2 "hi"

// [opcode, the byte it pushes]
const OPN: Array<[string, string]> = [];
for (let n = 1; n <= 16; n++) {
  OPN.push([(0x50 + n).toString(16), n.toString(16).padStart(2, '0')]);
}
OPN.push(['4f', '81']);

describe('F-0060: OP_1..OP_16 / OP_1NEGATE are read as 1-byte pushes', () => {
  for (const [op, b] of OPN) {
    it(`data field ${op} == push ${b}`, () => {
      const opn = HEAD + CT + '00' + op + '68';
      const direct = HEAD + CT + '00' + '01' + b + '68';
      expect(parseInscriptionEnvelope(direct)).toEqual({ contentType: 'text/plain', data: b });
      expect(parseInscriptionEnvelope(opn)).toEqual({ contentType: 'text/plain', data: b });
      expect(stripInscriptionEnvelope('51' + opn + '52')).toBe('5152');
    });

    it(`content-type field ${op} == push ${b}`, () => {
      const opn = HEAD + op + '00' + DATA + '68';
      const direct = HEAD + '01' + b + '00' + DATA + '68';
      const want = parseInscriptionEnvelope(direct);
      expect(want).not.toBeNull();
      expect(parseInscriptionEnvelope(opn)).toEqual(want);
      expect(stripInscriptionEnvelope('51' + opn + '52')).toBe('5152');
    });
  }

  for (const op of ['50', '61']) {
    it(`${op} is not a push`, () => {
      for (const s of [HEAD + CT + '00' + op + '68', HEAD + op + '00' + DATA + '68']) {
        expect(parseInscriptionEnvelope(s)).toBeNull();
        expect(stripInscriptionEnvelope(s)).toBe(s);
      }
    });
  }

  it('every 1-byte value this tier builds round-trips', () => {
    for (let i = 0; i < 256; i++) {
      const b = i.toString(16).padStart(2, '0');
      expect(parseInscriptionEnvelope(buildInscriptionEnvelope('text/plain', b))).toEqual({
        contentType: 'text/plain',
        data: b,
      });
    }
  });

  it('fromUtxo recovers an OP_N inscription and keeps the script verbatim', () => {
    const bare = new RunarContract(p2pkhArtifact, ['00'.repeat(20)]).getLockingScript();
    const script = bare + HEAD + CT + '00' + '55' + '68';
    const reconnected = RunarContract.fromUtxo(p2pkhArtifact, {
      txid: '00'.repeat(32),
      outputIndex: 0,
      satoshis: 1,
      script,
    });
    expect(reconnected.inscription).toEqual({ contentType: 'text/plain', data: '05' });
    expect(reconnected.getLockingScript()).toBe(script);
  });

  it('the builder pushes the byte', () => {
    for (const [, b] of OPN) {
      expect(buildInscriptionEnvelope('text/plain', b)).toBe(HEAD + CT + '00' + '01' + b + '68');
      if (b === '81') continue; // not a UTF-8 string, so not a content type
      const ct = String.fromCharCode(parseInt(b, 16));
      expect(buildInscriptionEnvelope(ct, '6869')).toBe(HEAD + '01' + b + '00' + DATA + '68');
    }
  });
});
