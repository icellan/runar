/**
 * F-0445 (CL-BUG-284): `runar compile` left the absolute path of the source in
 * the artifact's sourceMap and ANF, and `runar debug` compared breakpoints with
 * it as whole strings, so the documented `--break Contract.runar.ts:<line>`
 * never resolved.
 *
 * Proves: the source directory appears nowhere in a compiled artifact; a
 * breakpoint given as a file name, a partial path or the absolute path resolves
 * and stops; one that names no mapped file or line is reported; the source is
 * named relative to the nearest pnpm-workspace.yaml, else the nearest
 * package.json or .git, else as typed when that stays below the working
 * directory, else by its file name; and the debugger shows the source text for
 * contracts/X.runar.ts compiled to artifacts/, the layout the docs use.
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
function runar(args: string[], input = '', cwd = dir): string {
  const r = spawnSync(
    process.execPath,
    ['--import', LOADER, path.join(ROOT, 'packages/runar-cli/src/bin.ts'), ...args],
    { cwd, encoding: 'utf8', input, timeout: 60_000 },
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

  const IN_DIR = 'contracts/Counter.runar.ts';
  for (const [cwd, source, want] of [
    ['npm', `<dir>/npm/${IN_DIR}`, IN_DIR],
    ['npm', IN_DIR, IN_DIR],
    ['npm/contracts', 'Counter.runar.ts', IN_DIR],
    ['npm', `<dir>/git/${IN_DIR}`, IN_DIR],
    ['bare', `<dir>/bare/${IN_DIR}`, 'Counter.runar.ts'],
    ['bare', `./${IN_DIR}`, IN_DIR],
    ['bare/artifacts', `../${IN_DIR}`, 'Counter.runar.ts'],
  ] as const) {
    it(`names ${source}, compiled in ${cwd}, ${want}`, () => {
      for (const project of ['npm', 'git', 'bare']) {
        fs.mkdirSync(path.join(dir, project, 'contracts'), { recursive: true });
        fs.copyFileSync(path.join(ROOT, REL), path.join(dir, project, IN_DIR));
      }
      fs.writeFileSync(path.join(dir, 'npm/package.json'), '{}');
      fs.mkdirSync(path.join(dir, 'git/.git'), { recursive: true });
      fs.mkdirSync(path.join(dir, 'bare/artifacts'), { recursive: true });
      runar(['compile', source.replace('<dir>', dir), '--ir', '-o', path.join(dir, 'out')], '', path.join(dir, cwd));
      const artifact = fs.readFileSync(path.join(dir, 'out/Counter.runar.json'), 'utf8');
      expect(artifact).not.toContain(dir);
      expect(artifact).toContain(`"sourceFile": "${want}"`);
      expect(artifact).toContain(`"file": "${want}"`);
    }, 60_000);
  }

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

    for (const marker of ['package.json', null]) {
      it(`shows the source of contracts/ from artifacts/, ${marker ?? 'no marker'}`, () => {
        const project = path.join(dir, `docs-${marker}`);
        fs.mkdirSync(path.join(project, 'contracts'), { recursive: true });
        fs.writeFileSync(path.join(project, 'contracts/Lock.runar.ts'), SRC);
        if (marker) fs.writeFileSync(path.join(project, marker), '{}');
        runar(['compile', 'contracts/Lock.runar.ts'], '', project);
        const args = ['debug', 'artifacts/Lock.runar.json', '-m', 'go', '-a', '{"a":3}', '-b', 'contracts/Lock.runar.ts:6'];
        expect(runar(args, 'continue\nquit\n', project)).toContain('assert(b === 4n);');
      }, 60_000);
    }

    it('says so when no opcode comes from the line', () => {
      expect(debug(artifact(), 'Two.runar.ts:999')).toContain('no opcode comes from that line');
    }, 60_000);
  });
});
