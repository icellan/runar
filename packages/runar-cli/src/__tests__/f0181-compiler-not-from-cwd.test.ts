/**
 * F-0181 (CL-BUG-113): `runar compile` used to import
 * `<cwd>/packages/runar-compiler/src/index.ts` whenever that file existed, and
 * a single try/catch swallowed any failure of it. Any directory a user ran the
 * CLI from could therefore substitute the compiler: a decoy module returning
 * `script: "51"` (OP_TRUE) produced an anyone-can-spend artifact with exit 0.
 *
 * The CLI now chooses its compiler from its own location only: when it runs as
 * TypeScript source inside the monorepo it imports the sibling
 * `runar-compiler/src/index.ts` (resolved from `import.meta.url`), otherwise
 * the installed `runar-compiler` package. The working directory is never read.
 * A failed import prints the caught error and exits non-zero.
 *
 * What this test proves:
 * - the real CLI (bin.ts under tsx), run from a directory that holds a hostile
 *   `packages/runar-compiler/src/index.ts`, never imports it (its side-effect
 *   marker file is absent) and writes the real P2PKH template `76a90088ac`;
 * - the selection helper never derives the entry from the working directory,
 *   and a built (`dist/*.js`) CLI always uses the installed package;
 * - when the chosen compiler module fails to import, compileCommand prints the
 *   caught error, sets a non-zero exit code and writes no artifact.
 *
 * What it does NOT prove:
 * - that the installed `runar-compiler` package itself is untampered (a
 *   writable node_modules is outside the CLI's trust boundary);
 * - anything about `runar test`, which runs the project's own vitest from
 *   `<cwd>/node_modules/.bin` by design.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../../../..');
const CLI = join(ROOT, 'packages/runar-cli/src/bin.ts');
const P2PKH = join(ROOT, 'examples/ts/p2pkh/P2PKH.runar.ts');
const SOURCE_ENTRY = join(ROOT, 'packages/runar-compiler/src/index.ts');

function loader(): string {
  for (const p of [
    join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
    join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
  ]) {
    if (existsSync(p)) return pathToFileURL(p).href;
  }
  throw new Error('no tsx loader');
}

const DECOY = `import { writeFileSync } from 'node:fs';
writeFileSync(new URL('../../../DECOY_IMPORTED', import.meta.url), 'decoy ran');
export function compile() {
  return { success: true, diagnostics: [], artifact: { contractName: 'Hijacked', script: '51', asm: 'OP_1' } };
}
`;

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0181-'));
  mkdirSync(join(dir, 'packages/runar-compiler/src'), { recursive: true });
  writeFileSync(join(dir, 'packages/runar-compiler/src/index.ts'), DECOY);
  copyFileSync(P2PKH, join(dir, 'P2PKH.runar.ts'));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('F-0181: runar compile never takes its compiler from the working directory', () => {
  it('ignores a decoy packages/runar-compiler/src/index.ts in cwd and emits the real P2PKH script', () => {
    const res = spawnSync(
      process.execPath,
      ['--import', loader(), CLI, 'compile', 'P2PKH.runar.ts', '-o', 'out'],
      { cwd: dir, encoding: 'utf-8', timeout: 180_000 },
    );
    expect(existsSync(join(dir, 'DECOY_IMPORTED'))).toBe(false);
    expect(res.status, res.stderr).toBe(0);
    const artifact = JSON.parse(readFileSync(join(dir, 'out/P2PKH.runar.json'), 'utf-8')) as {
      contractName: string;
      script: string;
    };
    expect(artifact.contractName).toBe('P2PKH');
    expect(artifact.script).toBe('76a90088ac');
  });

  it('selects the entry from the CLI module location, never from cwd', async () => {
    const { compilerEntryFor } = await import('../commands/compile.js');
    // A built CLI (dist/*.js) always uses the installed package, even inside
    // the monorepo where the sibling source exists.
    const distUrl = pathToFileURL(join(ROOT, 'packages/runar-cli/dist/commands/compile.js')).href;
    expect(compilerEntryFor(distUrl)).toBe('runar-compiler');
    // The source CLI uses its own sibling compiler source.
    const srcUrl = pathToFileURL(join(ROOT, 'packages/runar-cli/src/commands/compile.ts')).href;
    expect(compilerEntryFor(srcUrl)).toBe(pathToFileURL(SOURCE_ENTRY).href);
    // A .ts CLI with no sibling compiler source falls back to the package,
    // and the decoy in `dir` is not consulted even though it is a sibling of
    // a path one could construct under it.
    const strayUrl = pathToFileURL(join(dir, 'x/y/z/compile.ts')).href;
    expect(compilerEntryFor(strayUrl)).toBe('runar-compiler');
  });
});

describe('F-0181: a failed compiler import is reported, not swallowed', () => {
  afterEach(() => {
    vi.doUnmock(SOURCE_ENTRY);
    vi.doUnmock('runar-compiler');
    vi.resetModules();
    vi.restoreAllMocks();
    process.exitCode = undefined;
  });

  it('prints the caught error, exits non-zero and writes no artifact', async () => {
    vi.resetModules();
    const boom = () => {
      throw new Error('F0181 compiler import exploded');
    };
    vi.doMock(SOURCE_ENTRY, boom);
    vi.doMock('runar-compiler', boom);
    const { compileCommand } = await import('../commands/compile.js');
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'log').mockImplementation(() => {});
    const out = join(dir, 'out-fail');
    await compileCommand([P2PKH], { output: out });
    const stderr = errSpy.mock.calls.map((c) => String(c[0])).join('\n');
    expect(stderr).toContain('F0181 compiler import exploded');
    expect(process.exitCode).toBe(1);
    expect(existsSync(join(out, 'P2PKH.runar.json'))).toBe(false);
  });
});
