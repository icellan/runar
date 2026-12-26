/**
 * F-0078: `parseScriptBytes` (analyzer/script-parser.ts) and `disassemble`
 * (vm/utils.ts) read the OP_PUSHDATA4 length with a signed `b3 << 24`, so a
 * length >= 0x80000000 came out negative and the cursor moved backwards:
 *
 *  - `4e ff ff ff ff` (length -1) parsed as a 4-byte push with
 *    `dataLength: -1`, then a phantom opcode read from the length bytes;
 *  - `4e fb ff ff ff` (length -5) put the cursor back at 0 and looped until
 *    the heap ran out.
 *
 * The looping case runs in a child process with a 64 MB heap and a wall cap,
 * because a synchronous loop cannot be timed out in-process.
 *
 * Both parsers are lenient by design for a truncated PUSHDATA1/2 payload
 * (script-parser clamps to the bytes present and keeps the declared length;
 * disassemble prints the bytes present). After the fix PUSHDATA4 behaves the
 * same way: one truncated push, declared length read unsigned.
 *
 * Proves: a high-bit OP_PUSHDATA4 length is read unsigned by both parsers,
 * the walk terminates, and the truncated push consumes the rest of the
 * script; a well-formed OP_PUSHDATA4 still parses.
 * Does NOT prove: that either parser rejects a truncated push (they are
 * lenient by design); anything about top-level OP_RETURN handling in
 * parseScriptBytes (CL-BUG-459's separate point, not addressed here).
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseScript } from '../analyzer/script-parser.js';
import { disassemble, hexToBytes } from '../vm/utils.js';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../../../..');
const WALL_CAP_MS = 15_000;

/** Run `expr` (which must evaluate to a JSON-able value) in a capped child. */
function runCapped(modulePath: string, names: string, expr: string): { error?: Error; status: number | null; stdout: string; stderr: string } {
  const mod = pathToFileURL(resolve(repoRoot, modulePath)).href;
  const loader = pathToFileURL(resolve(repoRoot, 'node_modules/tsx/dist/loader.mjs')).href;
  const code = `import { ${names} } from '${mod}'; console.log(JSON.stringify(${expr}));`;
  const child = spawnSync(
    process.execPath,
    ['--max-old-space-size=256', '--import', loader, '--input-type=module', '-e', code],
    { encoding: 'utf8', timeout: WALL_CAP_MS },
  );
  return { error: child.error, status: child.status, stdout: child.stdout, stderr: child.stderr };
}

describe('F-0078: analyzer parseScript reads the OP_PUSHDATA4 length as unsigned', () => {
  it('length 0xffffffff is one truncated push, not a 4-byte push plus a phantom opcode', () => {
    const ops = parseScript('4effffffff');
    expect(ops).toHaveLength(1);
    expect(ops[0]!.name).toBe('OP_PUSHDATA4');
    expect(ops[0]!.dataLength).toBe(0xffffffff);
    expect(ops[0]!.size).toBe(5);
    expect(ops[0]!.data!.length).toBe(0);
  });

  it('a truncated high-bit push clamps to the bytes present', () => {
    const ops = parseScript('4efeffffff' + 'aabb');
    expect(ops).toHaveLength(1);
    expect(ops[0]!.dataLength).toBe(0xfffffffe);
    expect(Array.from(ops[0]!.data!)).toEqual([0xaa, 0xbb]);
    expect(ops[0]!.size).toBe(7);
  });

  it('length 0x80000000 (top byte exactly 0x80; the old TypeError case) is one truncated push', () => {
    const ops = parseScript('4e00000080' + 'aabb');
    expect(ops).toHaveLength(1);
    expect(ops[0]!.dataLength).toBe(0x80000000);
    expect(Array.from(ops[0]!.data!)).toEqual([0xaa, 0xbb]);
    expect(ops[0]!.size).toBe(7);
  });

  it('length 0xfffffffb (-5 signed) terminates instead of looping', () => {
    const r = runCapped(
      'packages/runar-testing/src/analyzer/script-parser.ts',
      'parseScript',
      `parseScript('4efbffffff').map((o) => [o.name, o.dataLength, o.size])`,
    );
    expect(r.error, `killed after ${WALL_CAP_MS} ms (hang)`).toBeUndefined();
    expect(r.status, r.stderr.slice(0, 400)).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual([['OP_PUSHDATA4', 0xfffffffb, 5]]);
  }, WALL_CAP_MS + 5_000);

  it('control: a well-formed OP_PUSHDATA4 still parses', () => {
    const ops = parseScript('4e03000000aabbcc51');
    expect(ops).toHaveLength(2);
    expect(ops[0]!.dataLength).toBe(3);
    expect(ops[0]!.size).toBe(8);
    expect(ops[1]!.name).toBe('OP_1');
  });
});

describe('F-0078: vm/utils disassemble reads the OP_PUSHDATA4 length as unsigned', () => {
  it('a high-bit length prints the remaining bytes as one push, with no phantom opcode', () => {
    expect(disassemble(hexToBytes('4effffffff' + '51'))).toBe('51');
  });

  it('length 0x80000000 (top byte exactly 0x80) prints the remaining bytes as one push', () => {
    expect(disassemble(hexToBytes('4e00000080' + '51'))).toBe('51');
  });

  it('length 0xfffffffb (-5 signed) terminates instead of looping', () => {
    const r = runCapped(
      'packages/runar-testing/src/vm/utils.ts',
      'disassemble, hexToBytes',
      `disassemble(hexToBytes('4efbffffff'))`,
    );
    expect(r.error, `killed after ${WALL_CAP_MS} ms (hang)`).toBeUndefined();
    expect(r.status, r.stderr.slice(0, 400)).toBe(0);
    expect(JSON.parse(r.stdout)).toBe('');
  }, WALL_CAP_MS + 5_000);

  it('control: a well-formed OP_PUSHDATA4 still disassembles', () => {
    expect(disassemble(hexToBytes('4e03000000aabbcc51'))).toBe('aabbcc OP_1');
  });
});
