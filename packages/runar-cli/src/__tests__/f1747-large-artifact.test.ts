/**
 * F-1747 follow-up: the size check used the ANF IR limit (16 MiB) for artifacts,
 * which also hold the script, its asm and a source map. The CLI refused what it
 * had just compiled: the P-384 wallet's artifact is about 46 MB. R-269 had the
 * same defect in `verify`, `analyze` and `debug`.
 *
 * Proves: every command that takes an artifact gets past the read with the real
 * P-384 wallet artifact, and `decompile` / `analyze` accept a hex file as large
 * as the largest script in the conformance corpus.
 * Does not prove: that every contract's artifact fits. The Go compiler's
 * bn254-pairing artifact with its source map is over 800 MB, more than Node can
 * read into a string at all.
 */
import { describe, it, expect, vi, beforeAll, afterEach, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { InputLimits } from 'runar-ir-schema';
import { WhatsOnChainProvider } from 'runar-sdk';
import { compileCommand } from '../commands/compile.js';
import { deployCommand } from '../commands/deploy.js';
import { codegenCommand } from '../commands/codegen.js';
import { decompileCommand } from '../commands/decompile.js';
import { analyzeCommand } from '../commands/analyze.js';
import { verifyCommand } from '../commands/verify.js';
import { verifyDeployedCommand } from '../commands/verify-deployed.js';
import { MAX_ARTIFACT_BYTES, MAX_SCRIPT_HEX_BYTES } from '../input-bounds.js';

const ROOT = path.resolve(__dirname, '../../../..');
const LOADER = [
  path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
  path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
].find((p) => fs.existsSync(p))!;

const exitCode = process.exitCode;
let dir: string;
let artifact: string;

/** Everything `run` prints. */
async function output(run: () => unknown): Promise<string> {
  const out: string[] = [];
  const keep = (m: unknown) => { out.push(String(m)); return true; };
  vi.spyOn(console, 'log').mockImplementation(keep);
  vi.spyOn(console, 'error').mockImplementation(keep);
  vi.spyOn(process.stdout, 'write').mockImplementation(keep);
  vi.spyOn(process.stderr, 'write').mockImplementation(keep);
  try {
    await run();
  } finally {
    vi.restoreAllMocks();
    process.exitCode = exitCode;
  }
  return out.join('\n');
}

beforeAll(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f1747-large-'));
  await output(() => compileCommand(
    [path.join(ROOT, 'examples/ts/p384-wallet/P384Wallet.runar.ts')], { output: dir },
  ));
  artifact = path.join(dir, 'P384Wallet.runar.json');
});
afterEach(() => vi.restoreAllMocks());
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

describe('F-1747: the CLI reads the artifacts it writes', () => {
  it('the artifact is larger than the IR limit, and the artifact limit leaves room', () => {
    const { size } = fs.statSync(artifact);
    expect(size).toBeGreaterThan(InputLimits.MAX_IR_BYTES);
    expect(size * 4).toBeLessThan(MAX_ARTIFACT_BYTES);
  });

  // The text is what each command prints once it has read the artifact.
  const CASES: [string, RegExp, () => unknown][] = [
    ['deploy', /constructor|key/i, () => deployCommand(artifact, { network: 'testnet', key: 'not-a-key', satoshis: '1000' })],
    ['codegen', /Generated: /, () => codegenCommand([artifact], { lang: 'ts', output: dir })],
    ['decompile', /verifyECDSA_P384/, () => decompileCommand(artifact, {})],
    ['analyze', /Total opcodes|finding|Analy/i, () => analyzeCommand(artifact, {} as never)],
    ['verify', /Verifying contract: P384Wallet/, () => {
      vi.spyOn(WhatsOnChainProvider.prototype, 'getTransaction').mockRejectedValue(new Error('stub'));
      return verifyCommand('0'.repeat(64), { artifact, network: 'testnet' });
    }],
    ['verify-deployed', /constructor args/i, () => verifyDeployedCommand(artifact)],
  ];
  for (const [name, want, run] of CASES) {
    it(name, async () => {
      const out = (await output(run)).slice(0, 2000);
      expect(out).not.toMatch(/limit is \d+|Failed to load artifact/);
      expect(out).toMatch(want);
    });
  }

  it('debug', () => {
    const r = spawnSync(
      process.execPath,
      ['--import', LOADER, path.join(ROOT, 'packages/runar-cli/src/bin.ts'), 'debug', artifact],
      { encoding: 'utf8', input: 'quit\n', timeout: 240_000 },
    );
    expect(`${r.stdout}${r.stderr}`).not.toMatch(/limit is \d+|Error/);
    expect(r.status).toBe(0);
  });

  it('a hex file as large as the largest conformance script fits', () => {
    const { size } = fs.statSync(path.join(ROOT, 'conformance/tests/bn254-pairing/expected-script.hex'));
    expect(size).toBeGreaterThan(InputLimits.MAX_SCRIPT_BYTES * 2);
    expect(size * 2).toBeLessThan(MAX_SCRIPT_HEX_BYTES);
  });
});
