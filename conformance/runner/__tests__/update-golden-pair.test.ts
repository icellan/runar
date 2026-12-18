import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { updateGoldenFiles, type CompilerOutput } from '../runner.js';

// F-0732 (CX-BUG-008): `updateGoldenFiles` wrote each golden independently
// behind its own `if (tsResult.irJson)` / `if (tsResult.scriptHex)` guard. A TS
// result that carried a script but no ANF IR therefore replaced
// expected-script.hex, left expected-ir.json stale, and the CLI printed
// `Updated`; and the two writes were sequential, so a failure on the second
// left the first already replaced.
//
// What this proves, with the TS compiler stubbed through the `deps` seam and a
// scratch fixture dir (no real golden is touched): a result missing either
// half of the pair, or whose IR is not JSON, is refused with an error naming
// the fixture and leaves BOTH existing goldens byte-for-byte; a failure while
// committing the second member rolls the first back, and no staging file is
// left behind; a complete pair is written as both files.
// What it does not prove: that the TS output is the right golden (the
// golden-provenance gate owns that), nor behaviour with the real TS compiler
// (update-golden-allowlist.test.ts covers the real restamp path).

const NAME = 'scratch-pair';
const SENTINEL_IR = '{"sentinel":"pre-existing golden"}\n';
const SENTINEL_HEX = 'deadbeef\n';

const sandboxes: string[] = [];
afterEach(() => {
  while (sandboxes.length > 0) rmSync(sandboxes.pop()!, { recursive: true, force: true });
});

function makeFixture(): string {
  const root = mkdtempSync(join(tmpdir(), 'runar-f0732-'));
  sandboxes.push(root);
  const dir = join(root, NAME);
  mkdirSync(dir, { recursive: true });
  // Source resolution only needs a file named after the fixture; the stubbed
  // compiler never reads it.
  writeFileSync(join(dir, 'source.json'), JSON.stringify({ sources: { '.runar.ts': 'Scratch.runar.ts' } }));
  writeFileSync(join(dir, 'Scratch.runar.ts'), '// stub\n');
  writeFileSync(join(dir, 'expected-ir.json'), SENTINEL_IR);
  writeFileSync(join(dir, 'expected-script.hex'), SENTINEL_HEX);
  return dir;
}

const out = (over: Partial<CompilerOutput>): CompilerOutput => ({
  irJson: '{"contractName":"Scratch"}',
  scriptHex: '51',
  scriptAsm: 'OP_1',
  success: true,
  durationMs: 1,
  ...over,
});

const goldens = (dir: string) => ({
  ir: readFileSync(join(dir, 'expected-ir.json'), 'utf-8'),
  hex: readFileSync(join(dir, 'expected-script.hex'), 'utf-8'),
});
const UNTOUCHED = { ir: SENTINEL_IR, hex: SENTINEL_HEX };

describe('F-0732: --update-golden writes a complete pair or nothing', () => {
  const INCOMPLETE: Array<[string, Partial<CompilerOutput>, RegExp]> = [
    ['script but no ANF IR', { irJson: '' }, /scratch-pair.*ANF IR/s],
    ['ANF IR but no script', { scriptHex: '' }, /scratch-pair.*script/s],
    ['whitespace-only script', { scriptHex: '  \n' }, /scratch-pair.*script/s],
    ['IR that is not JSON', { irJson: 'not json' }, /scratch-pair.*ANF IR/s],
  ];
  for (const [label, over, msg] of INCOMPLETE) {
    it(`refuses ${label} and preserves both goldens`, async () => {
      const dir = makeFixture();
      await expect(updateGoldenFiles(dir, { runTs: async () => out(over) })).rejects.toThrow(msg);
      expect(goldens(dir)).toEqual(UNTOUCHED);
      expect(readdirSync(dir).sort()).toEqual(
        ['Scratch.runar.ts', 'expected-ir.json', 'expected-script.hex', 'source.json'],
      );
    });
  }

  it('rolls back the first member when committing the second fails', async () => {
    const dir = makeFixture();
    const failOnHex = (from: string, to: string) => {
      if (to.endsWith('expected-script.hex')) throw new Error('simulated rename failure');
      renameSync(from, to);
    };
    await expect(
      updateGoldenFiles(dir, { runTs: async () => out({}), rename: failOnHex }),
    ).rejects.toThrow(/scratch-pair.*simulated rename failure/s);
    expect(goldens(dir)).toEqual(UNTOUCHED);
    expect(readdirSync(dir).sort()).toEqual(
      ['Scratch.runar.ts', 'expected-ir.json', 'expected-script.hex', 'source.json'],
    );
  });

  it('writes both files for a complete pair', async () => {
    const dir = makeFixture();
    await updateGoldenFiles(dir, { runTs: async () => out({}) });
    expect(goldens(dir)).toEqual({ ir: '{"contractName":"Scratch"}\n', hex: '51\n' });
    expect(readdirSync(dir).sort()).toEqual(
      ['Scratch.runar.ts', 'expected-ir.json', 'expected-script.hex', 'source.json'],
    );
  });

  it('still reports a failed compile and leaves goldens alone', async () => {
    const dir = makeFixture();
    await expect(
      updateGoldenFiles(dir, { runTs: async () => out({ success: false, error: 'boom', irJson: '', scriptHex: '' }) }),
    ).rejects.toThrow(/boom/);
    expect(goldens(dir)).toEqual(UNTOUCHED);
  });
});
