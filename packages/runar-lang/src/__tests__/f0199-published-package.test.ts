/**
 * F-0199: contracts in a project that installs `runar-lang`.
 *
 * Vitest does not run plugins over `node_modules`, so the token contracts in
 * `runar-lang/tokens` have to be published with Script's operators in them.
 *
 * Proves, on the package's own `build` script and a copy of its published files
 * in a consumer's `node_modules`: a token can be constructed in plain Node and in
 * vitest, and its operators are rewritten; with the plugin the consumer's own
 * contract follows Script; without it that contract is refused.
 * Does not prove: anything about other bundlers.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const PKG = join(dirname(fileURLToPath(import.meta.url)), '../..');
const project = realpathSync(mkdtempSync(join(tmpdir(), 'runar-consumer-')));
const modules = join(project, 'node_modules');
// The assertions read the children's output as text, so it must not have colour codes in it.
const env: NodeJS.ProcessEnv = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^VITEST|^NODE_OPTIONS$|^FORCE_COLOR$/.test(k))),
  NO_COLOR: '1',
};

function vitest(config: string): { status: number | null; output: string } {
  writeFileSync(join(project, 'vitest.config.mjs'), config);
  const r = spawnSync(process.execPath, [join(PKG, 'node_modules/vitest/vitest.mjs'), 'run'], {
    cwd: project, encoding: 'utf8', env,
  });
  return { status: r.status, output: r.stdout + r.stderr };
}

beforeAll(() => {
  const installed = join(modules, 'runar-lang');
  mkdirSync(join(modules, '@bsv'), { recursive: true });
  mkdirSync(installed);
  const manifest = JSON.parse(readFileSync(join(PKG, 'package.json'), 'utf8')) as { scripts: { build: string } };
  // The build script, with its output in the consumer's project.
  for (const step of manifest.scripts.build.split(' && ')) {
    const [tool, ...args] = step.split(' ');
    const [script, rest] = tool === 'tsc'
      ? [join(PKG, 'node_modules/typescript/bin/tsc'), ['--outDir', join(installed, 'dist')]]
      : [join(PKG, args[0]!), [join(installed, 'dist')]];
    execFileSync(process.execPath, [script, ...rest], { cwd: PKG });
  }
  cpSync(join(PKG, 'package.json'), join(installed, 'package.json'));
  symlinkSync(realpathSync(join(PKG, 'node_modules/@bsv/sdk')), join(modules, '@bsv/sdk'));
  symlinkSync(realpathSync(join(PKG, 'node_modules/vitest')), join(modules, 'vitest'));
  writeFileSync(join(project, 'package.json'), '{"type":"module"}');
  writeFileSync(join(project, 'consumer.test.ts'), `
import { expect, it } from 'vitest';
import { SmartContract, assert } from 'runar-lang';
import { FungibleToken, NonFungibleToken } from 'runar-lang/tokens';

class Not extends SmartContract {
  constructor(readonly a: bigint) { super(a); }
  public check(expected: bigint): void { assert(~this.a === expected); }
  public value(): bigint { return ~this.a; }
}

it('constructs the published tokens', () => {
  const t = new FungibleToken('02' + '11'.repeat(32) as never, 5n, 0n, 'aa' as never);
  expect(t.balance).toBe(5n);
  expect(new NonFungibleToken('02' + '11'.repeat(32) as never, 'aa' as never, 'bb' as never)).toBeDefined();
});
it('runs an own contract with the operators of Script', () => {
  expect(new Not(5n).value()).toBe(-122n);
});
`);
}, 120_000);

afterAll(() => rmSync(project, { recursive: true, force: true }));

describe('F-0199: runar-lang as an installed package', () => {
  it('publishes tokens that can be constructed, with their operators rewritten', () => {
    const out = execFileSync(process.execPath, ['--input-type=module', '-e', `
      import { FungibleToken, NonFungibleToken } from 'runar-lang/tokens';
      const pk = '02' + '11'.repeat(32);
      console.log(new FungibleToken(pk, 5n, 0n, 'aa').balance, new NonFungibleToken(pk, 'aa', 'bb').owner === pk);
    `], { cwd: project, encoding: 'utf8', env });
    expect(out).toMatch(/^5n true\n/);
    expect(readFileSync(join(modules, 'runar-lang/dist/tokens/fungible.js'), 'utf8')).toContain('scriptOperators.binary("===", ');
  });

  it('follows Script in a consumer project with the plugin', () => {
    const r = vitest(`import { scriptOperators } from 'runar-lang/vitest';\nexport default { plugins: [scriptOperators()] };\n`);
    expect(r.output).toMatch(/Tests\s+2 passed/);
    expect(r.status).toBe(0);
  }, 60_000);

  it('refuses the own contract without the plugin; the tokens still work', () => {
    const r = vitest('export default {};\n');
    expect(r.output).toContain("Not runs with JavaScript's operators");
    expect(r.output).toMatch(/Tests\s+1 failed \| 1 passed/);
    expect(r.status).toBe(1);
  }, 60_000);
});
