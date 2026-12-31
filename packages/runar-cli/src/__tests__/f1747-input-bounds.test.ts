/**
 * F-1747: R-269 put a size check in front of the file reads of `verify`,
 * `analyze` and `debug`. `deploy`, `codegen`, `decompile`, `compile` and the
 * source files `debug` shows were still read whole, and `compile --from-ir`
 * read the file before it measured it.
 *
 * Every oversized file here is sparse and larger than Node will read into a
 * string, so a command that reads before it measures fails with Node's own
 * error, not with the limit message.
 *
 * Proves: each command names the limit and sets a non-zero exit code, and the
 * same command on a small file gets past the check; `debug` still runs when a
 * source file is too large, and says so.
 * Does not prove: anything about stdin (`decompile -`, `analyze -`) or a pipe,
 * whose size is not known before the read.
 */
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { InputLimits } from 'runar-ir-schema';
import { deployCommand } from '../commands/deploy.js';
import { codegenCommand } from '../commands/codegen.js';
import { decompileCommand } from '../commands/decompile.js';
import { compileCommand } from '../commands/compile.js';
import { MAX_ARTIFACT_BYTES, MAX_SCRIPT_HEX_BYTES } from '../input-bounds.js';

const ROOT = path.resolve(__dirname, '../../../..');
const LOADER = [
  path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
  path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
].find((p) => fs.existsSync(p))!;
const TOO_LARGE = 2 ** 30;

let dir: string;
beforeAll(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f1747-'));
});
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

function sparse(name: string): string {
  const p = path.join(dir, name);
  fs.writeFileSync(p, '{');
  fs.truncateSync(p, TOO_LARGE);
  return p;
}
function small(name: string, content: string): string {
  const p = path.join(dir, name);
  fs.writeFileSync(p, content);
  return p;
}

const ARTIFACT = JSON.stringify({
  contractName: 'Tiny', script: '51', asm: 'OP_1',
  abi: { constructor: { params: [] }, methods: [{ name: 'go', params: [], isPublic: true }] },
});
const SOURCE = `import { SmartContract, assert } from 'runar-lang';
class Two extends SmartContract {
  constructor() { super(); }
  public go(a: bigint) { assert(a === 4n); }
}
`;

describe('F-1747: a file is measured before it is read', () => {
  const exitCode = process.exitCode;
  let out: string[];
  beforeEach(() => {
    out = [];
    process.exitCode = 0;
    const keep = (m: unknown) => { out.push(String(m)); return true; };
    vi.spyOn(console, 'log').mockImplementation(keep);
    vi.spyOn(console, 'error').mockImplementation(keep);
    vi.spyOn(process.stdout, 'write').mockImplementation(keep);
    vi.spyOn(process.stderr, 'write').mockImplementation(keep);
  });
  afterEach(() => {
    vi.restoreAllMocks();
    process.exitCode = exitCode;
  });

  const deployOpts = { network: 'testnet', key: 'not-a-key', satoshis: '1000' };
  const CASES: [string, number, string, string, (f: string) => unknown][] = [
    ['deploy', MAX_ARTIFACT_BYTES, 'json', ARTIFACT, (f) => deployCommand(f, deployOpts)],
    ['codegen', MAX_ARTIFACT_BYTES, 'json', ARTIFACT, (f) => codegenCommand([f], { lang: 'ts' })],
    ['decompile (artifact)', MAX_ARTIFACT_BYTES, 'json', ARTIFACT, (f) => decompileCommand(f, {})],
    ['decompile (hex)', MAX_SCRIPT_HEX_BYTES, 'hex', '51', (f) => decompileCommand(f, {})],
    ['compile --from-ir', InputLimits.MAX_IR_BYTES, 'json', '{}', (f) => compileCommand([], { output: path.join(dir, 'o'), fromIr: f })],
    ['compile', InputLimits.MAX_SOURCE_BYTES, 'runar.ts', SOURCE, (f) => compileCommand([f], { output: path.join(dir, 'o') })],
  ];

  CASES.forEach(([name, limit, ext, content, run], i) => {
    it(`${name} refuses an oversized file`, async () => {
      await run(sparse(`big${i}.${ext}`));
      expect(process.exitCode).toBeGreaterThan(0);
      expect(out.join('\n')).toContain(`is ${TOO_LARGE} bytes; limit is ${limit}`);
    });

    it(`${name} reads a small file (control)`, async () => {
      await run(small(`small${i}.${ext}`, content));
      expect(out.join('\n')).not.toMatch(/limit is \d+|Failed to load artifact|Error reading/);
    });
  });
});

describe('F-1747: debug and an oversized source file', () => {
  function runar(args: string[], input = ''): { status: number | null; out: string } {
    const r = spawnSync(
      process.execPath,
      ['--import', LOADER, path.join(ROOT, 'packages/runar-cli/src/bin.ts'), ...args],
      { cwd: dir, encoding: 'utf8', input, timeout: 90_000 },
    );
    return { status: r.status, out: `${r.stdout}${r.stderr}` };
  }

  it('shows the source of a normal file; warns and runs without it when it is too large', () => {
    small('Two.runar.ts', SOURCE);
    runar(['compile', 'Two.runar.ts']);
    const debug = () => runar(['debug', 'artifacts/Two.runar.json', '-m', 'go', '-a', '{"a":4}'], 'continue\nquit\n');

    const normal = debug();
    expect(normal.out).not.toMatch(/limit is/);

    sparse('Two.runar.ts');
    const big = debug();
    expect(big.out).toContain(`is ${TOO_LARGE} bytes; limit is ${InputLimits.MAX_SOURCE_BYTES}`);
    expect(big.status).toBe(normal.status);
  });
});
