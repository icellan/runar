import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { runStatelessSigned } from '../oracle/real-crypto-execution.js';

/**
 * F-0166 (CL-BUG-038) — ByteString indexing `data[i]` must read the byte
 * UNSIGNED (0..255) on chain, the way TestContract reads it.
 *
 * `data[i]` lowers to `<data> <i> OP_SPLIT OP_NIP 1 OP_SPLIT OP_DROP` and then
 * converts the one-byte string to a number. A bare `OP_BIN2NUM` reads that
 * byte sign-magnitude: 0x80 is -0, 0x81..0xff are -1..-127. So
 * `assert(data[0n] < 100n)` ACCEPTED `data = ff` on chain (it read -127) while
 * the source and TestContract read 255 and reject. The fix appends a zero byte
 * before `OP_BIN2NUM` (the same `<00> OP_CAT OP_BIN2NUM` pad the unsigned
 * BIP-143 extractors use), so every byte reads as itself.
 *
 * WHAT THIS PROVES: the TS compiler's deployed (fold-ON) bytes, executed on the
 * real @bsv/sdk `Spend`, agree with the source and with TestContract for the
 * high-bit bytes 0x80, 0xc8, 0xff (the attack: a guard the source rejects is
 * accepted on chain) and for the controls 0x00, 0x05, 0x7f, at index 0 and at
 * a non-zero index. The equality contract pins the decoded VALUE (255, not
 * -127), so a reject is not just "the script failed for some other reason".
 * The pinned hex is the same string the Go, Rust and Python tier tests pin
 * (compilers/go/compiler/f0166_bytestring_index_unsigned_test.go,
 * compilers/rust/tests/f0166_bytestring_index_unsigned_tests.rs,
 * compilers/python/tests/test_f0166_bytestring_index_unsigned.py).
 *
 * WHAT THIS DOES NOT PROVE: anything about Ruby, Zig or Java, which refuse
 * ByteString indexing outright (a separate, fail-closed parity gap); nor that
 * the typechecker gives `data[i]` an explicit `bigint` type.
 */

const FILE = 'ByteIdx.runar.ts';

/** The reviewer's reproducer: `data[0]` read as a number and range-checked. */
const GUARD_SRC = `import { SmartContract, assert, ByteString } from 'runar-lang';

export class ByteIdx extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString): void {
    const v: bigint = data[0n];
    assert(v < 100n);
  }
}
`;

/** Pins the decoded value of the byte at index 1. */
const EQ_SRC = `import { SmartContract, assert, ByteString } from 'runar-lang';

export class ByteIdxEq extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString, want: bigint): void {
    const v: bigint = data[1n];
    assert(v === want);
  }
}
`;

function bytes(hex: string): Uint8Array {
  return Uint8Array.from(hex.match(/../g)!.map((h) => parseInt(h, 16)));
}

function run(source: string, args: (bigint | Uint8Array)[]) {
  const r = runStatelessSigned({
    source,
    fileName: FILE,
    method: 'check',
    args,
    constructorArgs: { k: 1n },
  });
  expect(r.reachedEngine, `never reached Spend: ${r.vmError ?? ''}`).toBe(true);
  return r;
}

describe('F-0166 — ByteString index reads the byte unsigned on chain', () => {
  it('pins the lowering: <00> OP_CAT before OP_BIN2NUM (same hex as Go/Rust/Python)', () => {
    const r = compile(GUARD_SRC, { fileName: FILE, constructorArgs: { k: 1n } });
    expect(r.success).toBe(true);
    expect(r.scriptHex).toBe(F0166_GUARD_HEX);
  });

  // [data byte at index 0, source/TestContract verdict for `v < 100n`]
  const guardCases: ReadonlyArray<readonly [string, boolean]> = [
    ['ff', false], // the attack: -127 < 100 on the old bytes
    ['c8', false], // 200 (read -72 before)
    ['80', false], // 128 (read -0 before)
    ['00', true],
    ['05', true],
    ['63', true], // 99
    ['64', false], // 100
    ['7f', false], // 127
  ];
  for (const [b, accepts] of guardCases) {
    it(`assert(data[0n] < 100n), data=${b}00 => ${accepts ? 'ACCEPT' : 'REJECT'} on chain and in TestContract`, () => {
      // Two bytes, so the push is never a minimal-encoding question.
      const r = run(GUARD_SRC, [bytes(b + '00')]);
      expect(r.vmAccepted, `chain disagreed with the source: ${r.vmError ?? '(accepted)'}`).toBe(accepts);
      expect(r.interpreterAccepted, `TestContract disagreed: ${r.interpreterError ?? '(accepted)'}`).toBe(accepts);
    });
  }

  // [byte at index 1, want, verdict]
  const eqCases: ReadonlyArray<readonly [string, bigint, boolean]> = [
    ['ff', 255n, true],
    ['ff', -127n, false], // what the old bytes decoded it as
    ['80', 128n, true],
    ['80', 0n, false], // old: -0 compares equal to 0
    ['c8', 200n, true],
    ['7f', 127n, true],
    ['00', 0n, true],
  ];
  for (const [b, want, accepts] of eqCases) {
    it(`data[1n] === ${want}, data=aa${b}bb => ${accepts ? 'ACCEPT' : 'REJECT'} on chain and in TestContract`, () => {
      const r = run(EQ_SRC, [bytes('aa' + b + 'bb'), want]);
      expect(r.vmAccepted, `chain disagreed with the source: ${r.vmError ?? '(accepted)'}`).toBe(accepts);
      expect(r.interpreterAccepted, `TestContract disagreed: ${r.interpreterError ?? '(accepted)'}`).toBe(accepts);
    });
  }
});

/**
 * `00 7f 77 51 7f 75 01 00 7e 81 01 64 9f` =
 * OP_0 OP_SPLIT OP_NIP OP_1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM <100>
 * OP_LESSTHAN. Before F-0166 it was `007f77517f758101649f` (no `<00> OP_CAT`).
 */
const F0166_GUARD_HEX = '007f77517f7501007e8101649f';
