/**
 * F-0197: `opcodeIndex` in the source map counted a whole raw byte span (the
 * checkPreimage binding block, an `asm()` body) as ONE opcode.
 *
 * Every consumer counts script chunks: `runar debug` and the Go `debug`
 * subcommand resolve the number of locking-script opcodes the VM has stepped,
 * and packages/decompiler/scripts/build-fingerprints.ts indexes the parsed
 * script. So every mapping after a multi-opcode span pointed too early.
 *
 * What this proves: a mapping after a raw span carries the index of the script
 * chunk it was emitted as, for pushes of every encoding, for truncated bodies,
 * and for a compiled stateful contract graded against an independent parse
 * of the script.
 * What it does not prove: the other six tiers (each has its own F-0197 test
 * with the same table), or the line/column side of a mapping.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';
import { emitMethod } from '../passes/06-emit.js';
import type { StackMethod } from '../ir/index.js';

/** [span hex, opcodes it holds]. The same table is in all seven tiers. */
const SPANS: Array<[string, number]> = [
  ['51', 1],
  ['515293', 3],
  ['004f75', 3],
  ['0351525375', 2], // direct push whose data looks like opcodes
  ['4c02515175', 2], // OP_PUSHDATA1
  ['4d0200515175', 2], // OP_PUSHDATA2
  ['4e02000000515175', 2], // OP_PUSHDATA4
  ['055151', 1], // truncated pushes run to the end of the span
  ['514c', 2],
  ['4d01', 1],
  ['4dffff51', 1],
  ['4e0000', 1],
  ['4effffffff51', 1],
];

function bytes(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

/** Byte offset of every script chunk: a parse that shares no code with the emitter. */
function chunkOffsets(hex: string): number[] {
  const b = bytes(hex);
  const offsets: number[] = [];
  for (let i = 0; i < b.length;) {
    offsets.push(i);
    const op = b[i++]!;
    if (op >= 0x01 && op <= 0x4b) i += op;
    else if (op === 0x4c) i += 1 + b[i]!;
    else if (op === 0x4d) i += 2 + b[i]! + b[i + 1]! * 256;
  }
  return offsets;
}

describe('F-0197: opcodeIndex counts the opcodes inside a raw span', () => {
  it.each(SPANS)('span %s holds %i opcode(s)', (hex, count) => {
    const method = {
      name: 'm',
      ops: [
        { op: 'raw_bytes', bytes: bytes(hex), in_arity: 0, out_arity: 0, sourceLoc: { file: 'C.runar.ts', line: 1, column: 0 } },
        { op: 'opcode', code: 'OP_ADD', sourceLoc: { file: 'C.runar.ts', line: 2, column: 0 } },
      ],
      maxStackDepth: 0,
    } as unknown as StackMethod;
    const r = emitMethod(method);
    expect(r.scriptHex).toBe(hex + '93');
    // One mapping for the whole span, at its first opcode.
    expect(r.sourceMap.map((m) => [m.opcodeIndex, m.line])).toEqual([[0, 1], [count, 2]]);
  });

  it('maps the statements after an asm() body to the opcodes they emitted', () => {
    const r = compile(`import { UnsafeSmartContract, asm, assert } from 'runar-lang';
class C extends UnsafeSmartContract {
  constructor() { super(); }
  public unlock(x: bigint) {
    asm({ body: '0351525375515275', in_arity: 0, out_arity: 1 });
    assert(x > 5n);
    asm({ body: '51', in_arity: 0, out_arity: 1 });
  }
}`, { fileName: 'C.runar.ts', disableConstantFolding: true });
    expect(r.success, JSON.stringify(r.diagnostics)).toBe(true);
    // 0351525375 51 52 75 | OP_SWAP OP_5 OP_GREATERTHAN OP_VERIFY | OP_1
    const hex = r.artifact!.script;
    const offsets = chunkOffsets(hex);
    const opsOnLine = (line: number) => r.artifact!.sourceMap!.mappings
      .filter((m) => m.line === line).map((m) => hex.slice(offsets[m.opcodeIndex]! * 2, offsets[m.opcodeIndex]! * 2 + 2));
    expect(opsOnLine(5)).toEqual(['03']);
    expect(opsOnLine(6).slice(-2)).toEqual(['a0', '69']);
    expect(opsOnLine(7).at(-1)).toBe('51');
  });

  it('maps no statement of a stateful contract into a checkPreimage binding block', () => {
    const file = resolve(__dirname, '../../../../examples/ts/stateful-counter/Counter.runar.ts');
    const source = readFileSync(file, 'utf8');
    const r = compile(source, { fileName: 'Counter.runar.ts', disableConstantFolding: true });
    expect(r.success, JSON.stringify(r.diagnostics)).toBe(true);
    const { script: hex, rawScriptSpans, sourceMap } = r.artifact!;
    const offsets = chunkOffsets(hex);
    expect(rawScriptSpans).toHaveLength(2);

    // The guard `assert(this.count > 0n)` is only in decrement, whose code
    // starts after the second binding block, and must land on the opcodes
    // OP_GREATERTHAN OP_VERIFY.
    const guardLine = source.split('\n').findIndex((l) => l.includes('assert(this.count > 0n)')) + 1;
    expect(guardLine).toBeGreaterThan(0);
    const guard = sourceMap!.mappings.filter((m) => m.line === guardLine).map((m) => offsets[m.opcodeIndex]!);
    expect(guard.length).toBeGreaterThan(0);
    for (const at of guard) expect(at).toBeGreaterThanOrEqual(rawScriptSpans![1]!.offset + rawScriptSpans![1]!.length);
    expect(guard.slice(-2).map((at) => hex.slice(at * 2, at * 2 + 2))).toEqual(['a0', '69']);

    for (const m of sourceMap!.mappings) {
      const at = offsets[m.opcodeIndex]!;
      for (const s of rawScriptSpans!) {
        expect(at > s.offset && at < s.offset + s.length, `line ${m.line} -> byte ${at}`).toBe(false);
      }
    }
  });
});
