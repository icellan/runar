import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { runConformanceTest, updateGoldenFiles } from '../runner.js';

// F-0268 (CX-BUG-007): `--update-golden` compiled with whatever constant-folding
// mode RUNAR_DISABLE_CONSTANT_FOLDING selected. Every gate that reads the
// goldens takes them as fold-OFF output, so a restamp from a shell that still
// had the fold-ON companion run's `=0` set replaced both files of a fixture
// with bytes no gate expects.
//
// What this proves: on a scratch fixture whose bytes do depend on folding, the
// stamper writes the same fold-OFF pair with the variable unset, 0 and 1, and
// leaves the variable as it found it.
// What it does not prove: that any checked-in golden is correct. This never
// touches conformance/tests.

const VAR = 'RUNAR_DISABLE_CONSTANT_FOLDING';
const SOURCE = `
import { SmartContract, assert } from 'runar-lang';
class FoldProbe extends SmartContract {
  constructor() { super(); }
  public unlock(x: bigint) { const a = 2n + 3n; assert(x === a * 4n); }
}
`;

const root = mkdtempSync(join(tmpdir(), 'f0268-'));
const before = process.env[VAR];
const setFold = (v: string | undefined) => {
  if (v === undefined) delete process.env[VAR];
  else process.env[VAR] = v;
};
afterEach(() => setFold(before));
afterAll(() => rmSync(root, { recursive: true, force: true }));

function fixture(name: string): string {
  const dir = join(root, name);
  mkdirSync(dir);
  writeFileSync(join(dir, 'FoldProbe.runar.ts'), SOURCE);
  writeFileSync(join(dir, 'source.json'), JSON.stringify({ sources: { '.runar.ts': 'FoldProbe.runar.ts' }, compilers: ['ts'] }));
  return dir;
}

async function stamp(name: string, fold: string | undefined): Promise<{ ir: string; hex: string }> {
  const dir = fixture(name);
  setFold(fold);
  await updateGoldenFiles(dir);
  expect(process.env[VAR]).toBe(fold);
  return {
    ir: readFileSync(join(dir, 'expected-ir.json'), 'utf-8'),
    hex: readFileSync(join(dir, 'expected-script.hex'), 'utf-8'),
  };
}

/** What the comparison modes compile, which does follow the variable. */
async function compiled(name: string, fold: string): Promise<string> {
  const dir = fixture(name);
  setFold(fold);
  const result = await runConformanceTest(dir);
  return result.tsCompiler.scriptHex;
}

describe('F-0268: --update-golden stamps fold-OFF bytes', () => {
  it('writes the fold-OFF pair whatever the environment says', async () => {
    const off = await compiled('gate-off', '1');
    const on = await compiled('gate-on', '0');
    expect(on, 'the probe must depend on folding, or this test proves nothing').not.toBe(off);

    const unset = await stamp('unset', undefined);
    expect(unset.hex.trim()).toBe(off);
    expect(await stamp('fold-off', '1')).toEqual(unset);
    expect(await stamp('fold-on', '0')).toEqual(unset);
  });
});
