// ---------------------------------------------------------------------------
// conformance/sdk-vertical/f0078-walkscript-pushdata4.test.ts
// ---------------------------------------------------------------------------
//
// F-0078: `walkScript` (reference/script.ts) built the OP_PUSHDATA4 length as
// `b0 | b1<<8 | b2<<16 | (b3 * 0x1000000)`. The `|` coerces the whole
// expression to a SIGNED int32, so any length whose top byte is >= 0x80 came
// out negative. `sliceBytes` then saw `end <= start`, its truncation check
// passed, and the cursor moved backwards:
//
//  - `4e ff ff ff ff` (length -1): one empty push plus a phantom opcode read
//    from the length bytes, no error;
//  - `4e 00 00 00 80` (length -2^31): `slice(5*2, negative)` returned a
//    garbage substring and the cursor jumped to a huge negative offset;
//  - `4e fb ff ff ff` (length -5): cursor back to 0, loop until the heap
//    runs out.
//
// The looping case runs in a child process with a 64 MB heap and a wall cap,
// because a synchronous loop cannot be timed out in-process.
//
// Proves: the reference walker reads a high-bit OP_PUSHDATA4 length as
// unsigned, so it is a push past the end of the script and `walkScript`
// throws its existing truncation error (fail-closed); a well-formed
// OP_PUSHDATA4 still walks to the same elements.
// Does NOT prove: anything about scripts of 2 GiB or more (never built here),
// or anything about the seven SDK tiers this reference is compared against.
// ---------------------------------------------------------------------------

import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { describe, expect, it } from 'vitest';

import { walkScript } from './reference/script.js';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '../..');
const WALL_CAP_MS = 15_000;

describe('F-0078: walkScript reads the OP_PUSHDATA4 length as unsigned', () => {
  it('length 0xffffffff is a truncated push, not an empty push plus a phantom opcode', () => {
    expect(() => walkScript('4effffffff')).toThrow(/script truncated/);
  });

  it('length 0x80000000 (top byte exactly 0x80) is a truncated push', () => {
    expect(() => walkScript('4e00000080')).toThrow(/script truncated/);
    expect(() => walkScript('4e00000080' + 'aabbcc')).toThrow(/script truncated/);
  });

  it('length 0xfffffffb (-5 signed) throws instead of looping', () => {
    const mod = pathToFileURL(resolve(here, 'reference/script.ts')).href;
    const loader = pathToFileURL(resolve(repoRoot, 'node_modules/tsx/dist/loader.mjs')).href;
    const code =
      `import { walkScript } from '${mod}';` +
      `try { walkScript('4efbffffff'); console.log('no-throw'); }` +
      `catch (e) { console.log(/script truncated/.test(e.message) ? 'truncated' : 'other: ' + e.message); }`;
    const child = spawnSync(
      process.execPath,
      ['--max-old-space-size=64', '--import', loader, '--input-type=module', '-e', code],
      { encoding: 'utf8', timeout: WALL_CAP_MS },
    );
    expect(child.error, `killed after ${WALL_CAP_MS} ms (hang)`).toBeUndefined();
    expect(child.status, child.stderr.slice(0, 400)).toBe(0);
    expect(child.stdout.trim()).toBe('truncated');
  }, WALL_CAP_MS + 5_000);

  it('control: a well-formed OP_PUSHDATA4 still walks', () => {
    const ops = walkScript('4e03000000' + 'aabbcc' + '51');
    expect(ops).toHaveLength(2);
    expect(ops[0]).toEqual({
      offset: 0,
      opcode: 0x4e,
      byteLength: 8,
      headerBytes: 5,
      isPush: true,
      pushedHex: 'aabbcc',
    });
    expect(ops[1]!.offset).toBe(8);
  });
});
