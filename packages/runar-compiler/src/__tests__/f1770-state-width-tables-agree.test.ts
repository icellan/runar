// F-1770: a stack lowerer keeps several hand-written copies of the fixed-width
// table: the state reader, the pinned state-section length, the two state
// writers, and the constructor-slot growth. If one drifts, a contract deploys and
// its funds lock. This compiles one contract per fixed-width type and reads the
// width each copy put in the script, so a drift in any copy fails here.
//
// Byte patterns, where <n> is the minimal push of n, and rest is the state after `v`:
//   reader        OP_SIZE <w+rest> OP_SUB OP_SPLIT OP_NIP <w> OP_SPLIT
//   state length  OP_SIZE <1+w+rest> OP_NUMEQUALVERIFY
//   writer        <w> OP_NUM2BIN (numeric), or OP_SIZE <w> OP_NUMEQUALVERIFY
//   slot growth   OP_DUP <4-byte code-part length> OP_BIN2NUM OP_NUMEQUAL
//                 OP_VERIFY; the length exceeds the template by the push header
//                 plus w minus the one-byte placeholder
//
// Does not prove: that the script runs on chain, that other tiers agree (the
// conformance suite does that), or anything about the push-data framed types
// (ByteString, Sig, SigHashPreimage), which have no fixed width.

import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

const STATE = `import { StatefulSmartContract } from 'runar-lang';
class WidthTie extends StatefulSmartContract {
  v: @T;
  tail: bigint;
  constructor(v: @T, tail: bigint) { super(v, tail); this.v = v; this.tail = tail; }
  public update(next: @T) { this.v = next;@O }
}
`;
const SLOT = `import { StatefulSmartContract, assert } from 'runar-lang';
class WidthTieSlot extends StatefulSmartContract {
  readonly k: @T;
  note: ByteString;
  constructor(k: @T, note: ByteString) { super(k, note); this.k = k; this.note = note; }
  public update(next: @T, note: ByteString) { assert(this.k === next); this.note = note; }
}
`;
const ADD_OUTPUT = ' this.addOutput(1000n, next, this.tail);';

/** [type, declared width, is a raw byte type (else a script number)] */
const WIDTHS: ReadonlyArray<readonly [string, number, boolean]> = [
  ['bigint', 8, false],
  ['RabinSig', 8, false],
  ['RabinPubKey', 8, false],
  ['boolean', 1, false],
  ['PubKey', 33, true],
  ['Addr', 20, true],
  ['Ripemd160', 20, true],
  ['Sha256', 32, true],
  ['Point', 64, true],
  ['P256Point', 64, true],
  ['P384Point', 96, true],
];

function hexOf(source: string, type: string, extra = ''): string {
  const r = compile(source.replaceAll('@T', type).replace('@O', extra), { fileName: 'WidthTie.runar.ts' });
  if (!r.success || !r.scriptHex) throw new Error(r.diagnostics.map(d => d.message).join('; '));
  return r.scriptHex;
}

const byte = (n: number): string => n.toString(16).padStart(2, '0');
const push = (n: number): string => (n <= 16 ? byte(0x50 + n) : n <= 127 ? `01${byte(n)}` : `02${byte(n)}00`);
const count = (hex: string, needle: string): number => hex.split(needle).length - 1;

describe('F-1770: every fixed-width table of the stack lowerer agrees', () => {
  for (const [type, width, raw] of WIDTHS) {
    for (const extra of ['', ADD_OUTPUT]) {
      it(`${type}: state reader, section length and ${extra ? 'addOutput' : 'continuation'} writer use ${width}`, () => {
        // `tail` and, in the mutate-only contract, the 32-byte _spentOutpointHash.
        const rest = extra === '' ? 40 : 8;
        const hex = hexOf(STATE, type, extra);
        // The control has every other occurrence of these patterns and none for `v`.
        // (OP_SIZE 40 .. 32 OP_SPLIT also slices hashOutputs out of the preimage, so a
        // plain `at least one` would miss a drifted Sha256 reader.)
        const control = hexOf(STATE, type === 'PubKey' ? 'Addr' : 'PubKey', extra);
        const added = (needle: string): number => count(hex, needle) - count(control, needle);
        expect(added(`82${push(width + rest)}947f77${push(width)}7f`), 'reader').toBe(1);
        expect(count(hex, `82${push(1 + width + rest)}9d`), 'state length').toBe(1);
        if (raw) {
          // One check at method entry, one in the writer.
          expect(added(`82${push(width)}9d`), 'writer').toBe(2);
        } else {
          expect(added(`${push(width)}80`), 'writer').toBe(1);
        }
      });
    }

    it(`${type}: a constructor slot grows the code part by its pushed width`, () => {
      const hex = hexOf(SLOT, type);
      const pin = /7604(.{8})819c69/.exec(hex);
      expect(pin).not.toBeNull();
      const pinned = Buffer.from(pin![1]!, 'hex').readUInt32LE(0);
      expect(pinned - hex.length / 2).toBe(raw ? (width <= 75 ? 1 : 2) + width - 1 : 0);
    });
  }
});
