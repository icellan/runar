/**
 * F-0445 (CL-BUG-284): `runar compile` left the absolute path of the source in
 * the artifact's sourceMap and ANF, and `runar debug` compared breakpoints with
 * it as whole strings, so the documented `--break Contract.runar.ts:<line>`
 * never resolved.
 *
 * Proves: the source directory appears nowhere in a compiled artifact; a
 * breakpoint given as a file name, a partial path or the absolute path resolves
 * and stops; one that names no mapped file or line is reported; and the
 * debugger still finds the source text next to, or above, the artifact.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const ROOT = path.resolve(__dirname, '../../../..');
const LOADER = [
  path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
  path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
].find((p) => fs.existsSync(p))!;
const REL = 'examples/ts/stateful-counter/Counter.runar.ts';

let dir: string;
function runar(args: string[], input = ''): string {
  const r = spawnSync(
    process.execPath,
    ['--import', LOADER, path.join(ROOT, 'packages/runar-cli/src/bin.ts'), ...args],
    { cwd: dir, encoding: 'utf8', input, timeout: 60_000 },
  );
  expect(r.status, r.stderr).toBe(0);
  return r.stdout;
}

beforeAll(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'runar-f0445-')));
});
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

describe('F-0445', () => {
  it('writes no absolute source path into the artifact', () => {
    fs.copyFileSync(path.join(ROOT, REL), path.join(dir, 'Counter.runar.ts'));
    runar(['compile', 'Counter.runar.ts']);
    const outside = fs.readFileSync(path.join(dir, 'artifacts/Counter.runar.json'), 'utf8');
    expect(outside).not.toContain(dir);
    expect(outside).toContain('"sourceFile": "Counter.runar.ts"');
    expect(outside).toContain('"file": "Counter.runar.ts"');

    runar(['compile', path.join(ROOT, REL), '-o', 'in-repo']);
    const inside = fs.readFileSync(path.join(dir, 'in-repo/Counter.runar.json'), 'utf8');
    expect(inside).not.toContain(ROOT);
    expect(inside).toContain(`"sourceFile": "${REL}"`);
    expect(inside).toContain(`"file": "${REL}"`);
  }, 120_000);

  describe('runar debug --break <file>:<line>', () => {
    const SRC = `import { SmartContract, assert } from 'runar-lang';
class Two extends SmartContract {
  constructor() { super(); }
  public go(a: bigint) {
    const b = a + 1n;
    assert(b === 4n);
  }
}
`;
    const artifact = () => path.join(dir, 'artifacts/Two.runar.json');
    beforeAll(() => {
      fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'Two.runar.ts'), SRC);
      runar(['compile', 'Two.runar.ts']);
    }, 60_000);

    const debug = (file: string, spec: string) =>
      runar(['debug', file, '-m', 'go', '-a', '{"a":3}', '-b', spec], 'continue\nquit\n');

    for (const spec of ['Two.runar.ts:6', './Two.runar.ts:6']) {
      it(`resolves and stops at ${spec}`, () => {
        const out = debug(artifact(), spec);
        expect(out).toMatch(/Breakpoint 1 at Two\.runar\.ts:6 \(opcode #\d+\)/);
        expect(out).toMatch(/Hit breakpoint 1/i);
        expect(out).toContain('assert(b === 4n);');
      }, 60_000);
    }

    it('resolves an absolute path, and a name against a longer mapped path', () => {
      expect(debug(artifact(), `${path.join(dir, 'Two.runar.ts')}:6`)).toMatch(/\(opcode #\d+\)/);
      const deep = path.join(dir, 'artifacts/Deep.json');
      fs.writeFileSync(
        deep,
        fs.readFileSync(artifact(), 'utf8').replaceAll('"Two.runar.ts"', '"contracts/two/Two.runar.ts"'),
      );
      expect(debug(deep, 'two/Two.runar.ts:6')).toMatch(/contracts\/two\/Two\.runar\.ts:6 \(opcode #\d+\)/);
      // A suffix of the text is not a suffix of the path.
      expect(debug(deep, 'wo.runar.ts:6')).toContain('is not in the source map');
    }, 60_000);

    it('says so when no opcode comes from the line', () => {
      expect(debug(artifact(), 'Two.runar.ts:999')).toContain('no opcode comes from that line');
    }, 60_000);
  });
});
