/**
 * F-0078: `disassemble` read the OP_PUSHDATA4 length with a signed
 * `b3 << 24`, so any length >= 0x80000000 came out negative. Both bounds
 * checks then passed and the cursor moved backwards:
 *
 *  - `4e ff ff ff ff` (length -1) disassembled without error, as an empty
 *    push followed by a phantom opcode read from the length bytes;
 *  - `4e fb ff ff ff` (length -5) put the cursor back at 0 and looped,
 *    pushing ops until the heap ran out (exit 134 through `decompile()`).
 *
 * The looping case runs in a child process with a 128 MB heap and a wall cap,
 * because a synchronous loop cannot be timed out in-process.
 *
 * Proves: a high-bit OP_PUSHDATA4 length is read as unsigned, so it is a
 * push past the end of the script and `disassemble` throws `DisasmError`
 * (fail-closed) instead of mis-parsing or looping; a well-formed
 * OP_PUSHDATA4 still disassembles.
 * Does NOT prove: anything about scripts of 2 GiB or more (never built here),
 * or about the other decompiler layers beyond `disassemble`.
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { disassemble, DisasmError } from '../src/disasm.js';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../../..');
const WALL_CAP_MS = 15_000;

function hex(h: string): Uint8Array {
  return Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
}

describe('F-0078: disassemble reads the OP_PUSHDATA4 length as unsigned', () => {
  it('length 0xffffffff is a truncated push, not an empty push plus a phantom opcode', () => {
    expect(() => disassemble(hex('4effffffff'))).toThrow(DisasmError);
    expect(() => disassemble(hex('4effffffff'))).toThrow(/truncated OP_PUSHDATA4 payload/);
  });

  it('length 0xfffffffe (-2 signed) is rejected, not walked back over its own length bytes', () => {
    // Only -1/-2 are safe to run in-process before the fix; larger negative
    // lengths loop or walk from a huge negative cursor (see the child case).
    expect(() => disassemble(hex('4efeffffff'))).toThrow(DisasmError);
  });

  it('length 0x80000000 (top byte exactly 0x80; the old TypeError case) is rejected', () => {
    expect(() => disassemble(hex('4e00000080'))).toThrow(DisasmError);
    expect(() => disassemble(hex('4e00000080' + 'aabb'))).toThrow(/truncated OP_PUSHDATA4 payload/);
  });

  it('length 0xfffffffb (-5 signed) terminates with DisasmError instead of looping', () => {
    const disasm = pathToFileURL(resolve(repoRoot, 'packages/decompiler/src/disasm.ts')).href;
    const loader = pathToFileURL(resolve(repoRoot, 'node_modules/tsx/dist/loader.mjs')).href;
    const code =
      `import { disassemble } from '${disasm}';` +
      `try { disassemble(Uint8Array.from([0x4e,0xfb,0xff,0xff,0xff])); console.log('no-throw'); }` +
      `catch (e) { console.log(e.name); }`;
    const child = spawnSync(
      process.execPath,
      ['--max-old-space-size=256', '--import', loader, '--input-type=module', '-e', code],
      { encoding: 'utf8', timeout: WALL_CAP_MS },
    );
    expect(child.error, `killed after ${WALL_CAP_MS} ms (hang)`).toBeUndefined();
    expect(child.status, child.stderr.slice(0, 400)).toBe(0);
    expect(child.stdout.trim()).toBe('DisasmError');
  }, WALL_CAP_MS + 5_000);

  it('control: a well-formed OP_PUSHDATA4 still disassembles', () => {
    const ops = disassemble(hex('4e03000000' + 'aabbcc' + '51'));
    expect(ops).toHaveLength(2);
    expect(ops[0]!.name).toBe('OP_PUSHDATA4');
    expect(Array.from(ops[0]!.data!)).toEqual([0xaa, 0xbb, 0xcc]);
    expect(ops[0]!.size).toBe(8);
    expect(ops[1]!.offset).toBe(8);
  });
});
