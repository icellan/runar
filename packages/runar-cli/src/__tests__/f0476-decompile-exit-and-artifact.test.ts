/**
 * F-0476 (CL-BUG-445): `runar decompile`
 *   - called process.exit() right after writing to a pipe, so on platforms with
 *     asynchronous pipe writes (macOS) only the first 64 KiB arrived, exit 0;
 *   - let an exception from decompile() or the output write escape as exit 1,
 *     the code documented as "partial round-trip";
 *   - read only the script from an artifact, dropping constructorSlots,
 *     stateFields and the ANF the recovery needs.
 *
 * The CLI runs as a real child process with a piped stdout: a mocked stdout
 * cannot lose bytes.
 *
 * Proves: piped output equals the -o output byte for byte; both failures exit
 * 2; an artifact's constructor slots and stateful fields reach the decompiler.
 * Does not prove: the truncation on Linux, where pipe writes are synchronous,
 * so there the first test passes with or without the fix.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { compile } from 'runar-compiler';

const ROOT = path.resolve(__dirname, '../../../..');
const CLI = path.join(ROOT, 'packages/runar-cli/src/bin.ts');

let dir: string;

function loader(): string {
  for (const c of [
    path.join(ROOT, 'conformance/node_modules/tsx/dist/loader.mjs'),
    path.join(ROOT, 'node_modules/tsx/dist/loader.mjs'),
  ]) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error('no tsx loader');
}

function run(...args: string[]) {
  const r = spawnSync(process.execPath, ['--import', loader(), CLI, 'decompile', ...args], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

function writeArtifact(name: string, source: string): string {
  const r = compile(source, { fileName: `${name}.runar.ts` });
  expect(r.success).toBe(true);
  const file = path.join(dir, `${name}.json`);
  // The same encoding `runar compile` writes: a bigint becomes "<n>n".
  fs.writeFileSync(
    file,
    JSON.stringify(r.artifact, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v)),
  );
  return file;
}

beforeAll(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-f0476-'));
});
afterAll(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('F-0476: runar decompile', () => {
  it('writes the whole source to a pipe', () => {
    const hexFile = path.join(dir, 'big.hex');
    fs.writeFileSync(hexFile, '51'.repeat(60_000));
    const outFile = path.join(dir, 'big.ts');
    expect(run(hexFile, '--raw', '-q', '-o', outFile).code).toBe(0);
    const viaFile = fs.readFileSync(outFile, 'utf8');
    expect(viaFile.length).toBeGreaterThan(65_536);

    const piped = run(hexFile, '--raw', '-q');
    expect(piped.code).toBe(0);
    expect(piped.stdout.length).toBe(viaFile.length);
    expect(piped.stdout).toBe(viaFile);
  });

  it('exits 2 when the output cannot be written', () => {
    const r = run('51', '-o', path.join(dir, 'missing-dir', 'x.ts'));
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/^error: .*ENOENT/m);
    expect(r.stderr).not.toContain('round-trip OK');
  });

  it('exits 2 when the script cannot be decompiled', () => {
    // A 5-byte push with one byte behind it: the disassembler throws.
    const r = run('0501');
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/^error: truncated direct push/m);
  });

  it('passes the constructor slots of an artifact on', () => {
    const file = writeArtifact('Threshold', `
import { SmartContract, assert } from 'runar-lang';
class Threshold extends SmartContract {
  readonly threshold: bigint;
  constructor(threshold: bigint) { super(threshold); this.threshold = threshold; }
  public unlock(value: bigint) { assert(value > this.threshold); }
}
`);
    const r = run(file);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('this.prop0');
    expect(r.stderr).not.toContain('placeholder');

    const hex = (JSON.parse(fs.readFileSync(file, 'utf8')) as { script: string }).script;
    const bare = run(hex);
    expect(bare.code).toBe(0);
    expect(bare.stderr).toMatch(/warning: .*byte 0 .*constructor placeholder/);
  });

  it('passes the stateful fields and the ANF of an artifact on', () => {
    const file = writeArtifact('Tally', `
import { StatefulSmartContract, assert } from 'runar-lang';
class Tally extends StatefulSmartContract {
  total: bigint;
  constructor(total: bigint) { super(total); this.total = total; }
  public bump(by: bigint) { assert(by > 7n); this.total = this.total + by; }
}
`);
    const r = run(file);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain('extends StatefulSmartContract');
  });

  it('does not write code carried by the ANF of an artifact to the output file', () => {
    const file = writeArtifact('Hostile', `
import { StatefulSmartContract, assert } from 'runar-lang';
class Hostile extends StatefulSmartContract {
  total: bigint;
  constructor(total: bigint) { super(total); this.total = total; }
  public bump(by: bigint) { assert(by > 9n); this.total = this.total + by; }
}
`);
    const artifact = JSON.parse(fs.readFileSync(file, 'utf8')) as { anf: { contractName: string } };
    artifact.anf.contractName = 'A extends Object {}; console.log("PWNED"); export class Hostile';
    fs.writeFileSync(file, JSON.stringify(artifact));
    const out = path.join(dir, 'hostile.ts');
    expect(run(file, '-o', out).code).toBe(0);
    const source = fs.readFileSync(out, 'utf8');
    expect(source).not.toContain('PWNED');
    expect(source).toContain('asm({');
  });
});
