import { describe, it, expect, afterAll, afterEach } from 'vitest';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { runAllIrParityChecks, shutdownJavaDaemon } from '../runner.js';

// F-0113 (GK-GAP-003, CX-BUG-003): `--ir-parity` compared a fixture's output
// with expected-script.hex only when that file existed AND was non-blank, and
// it dropped any selected fixture without expected-ir.json before the run. On
// a fixture whose `compilers` allowlist names one tier, the golden is the ONLY
// oracle: with it missing or blank the row reported `ok` having compared no
// bytes at all, and a fixture with no IR golden was never reported.
//
// What this proves: in a scratch tests/ dir, `runAllIrParityChecks`
//   * fails a Go-only fixture whose expected-script.hex is missing, and one
//     whose expected-script.hex is whitespace-only, while Go emits non-empty
//     hex, with an error naming the fixture and the golden file;
//   * reports (as failed, not silently dropped) a selected fixture that has no
//     expected-ir.json, so `allOk` is false and the CLI exits nonzero;
//   * still passes an otherwise identical fixture that carries both goldens
//     (the fix is not a blanket failure).
// What it does not prove: that the goldens which DO exist are correct (that is
// golden-provenance's job), nor anything about the source-driven golden /
// multi-format modes, whose missing-golden rows are labelled VACUOUS (F-049).

const __dirname = dirname(fileURLToPath(import.meta.url));
const DONOR = resolve(__dirname, '../../tests/basic-p2pkh');
const DONOR_SOURCE = resolve(__dirname, '../../../examples/ts/p2pkh/P2PKH.runar.ts');

const sandboxes: string[] = [];
afterEach(() => {
  while (sandboxes.length > 0) rmSync(sandboxes.pop()!, { recursive: true, force: true });
});
afterAll(async () => {
  await shutdownJavaDaemon();
});

type Golden = 'present' | 'missing' | 'blank';

function makeTestsDir(): string {
  const root = mkdtempSync(join(tmpdir(), 'runar-f0113-'));
  sandboxes.push(root);
  const testsDir = join(root, 'tests');
  mkdirSync(testsDir, { recursive: true });
  return testsDir;
}

/** A Go-only fixture built from basic-p2pkh with each golden as requested. */
function addFixture(testsDir: string, name: string, ir: Golden, script: Golden): void {
  const dir = join(testsDir, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, 'source.json'),
    JSON.stringify({ sources: { '.runar.ts': DONOR_SOURCE }, compilers: ['go'] }, null, 2),
  );
  if (ir === 'present') copyFileSync(join(DONOR, 'expected-ir.json'), join(dir, 'expected-ir.json'));
  if (ir === 'blank') writeFileSync(join(dir, 'expected-ir.json'), ' \n\t\n');
  if (script === 'present') copyFileSync(join(DONOR, 'expected-script.hex'), join(dir, 'expected-script.hex'));
  if (script === 'blank') writeFileSync(join(dir, 'expected-script.hex'), '  \n\n');
}

describe('F-0113: --ir-parity fails closed on a missing or blank golden', () => {
  it('passes the control fixture that carries both goldens', async () => {
    const testsDir = makeTestsDir();
    addFixture(testsDir, 'control', 'present', 'present');
    const report = await runAllIrParityChecks(testsDir);
    const row = report.results.find((r) => r.fixture === 'control');
    expect(row?.status, JSON.stringify(row?.errors)).toBe('ok');
    expect(row!.activeCompilers).toEqual(['go']);
    expect(report.allOk).toBe(true);
  }, 120_000);

  it('fails a one-tier fixture whose expected-script.hex is missing', async () => {
    const testsDir = makeTestsDir();
    addFixture(testsDir, 'no-script-golden', 'present', 'missing');
    const report = await runAllIrParityChecks(testsDir);
    const row = report.results.find((r) => r.fixture === 'no-script-golden');
    expect(row, 'fixture must be reported').toBeDefined();
    expect(row!.status).toBe('failed');
    expect(row!.errors.join('\n')).toMatch(/no-script-golden.*expected-script\.hex.*missing/s);
    expect(report.allOk).toBe(false);
    expect(report.failures.some((f) => f.fixture === 'no-script-golden')).toBe(true);
  }, 120_000);

  it('fails a one-tier fixture whose expected-script.hex is whitespace-only', async () => {
    const testsDir = makeTestsDir();
    addFixture(testsDir, 'blank-script-golden', 'present', 'blank');
    const report = await runAllIrParityChecks(testsDir);
    const row = report.results.find((r) => r.fixture === 'blank-script-golden');
    expect(row, 'fixture must be reported').toBeDefined();
    expect(row!.status).toBe('failed');
    expect(row!.errors.join('\n')).toMatch(/blank-script-golden.*expected-script\.hex.*(empty|blank)/s);
    expect(report.allOk).toBe(false);
  }, 120_000);

  it('reports a selected fixture with no expected-ir.json instead of dropping it', async () => {
    const testsDir = makeTestsDir();
    addFixture(testsDir, 'control', 'present', 'present');
    addFixture(testsDir, 'no-ir-golden', 'missing', 'present');
    const report = await runAllIrParityChecks(testsDir);
    expect(report.results.map((r) => r.fixture).sort()).toEqual(['control', 'no-ir-golden']);
    const row = report.results.find((r) => r.fixture === 'no-ir-golden')!;
    expect(row.status).toBe('failed');
    expect(row.errors.join('\n')).toMatch(/no-ir-golden.*expected-ir\.json.*missing/s);
    expect(report.results.find((r) => r.fixture === 'control')!.status).toBe('ok');
    expect(report.allOk).toBe(false);
  }, 120_000);

  it('fails a selected fixture whose expected-ir.json is whitespace-only', async () => {
    const testsDir = makeTestsDir();
    addFixture(testsDir, 'blank-ir-golden', 'blank', 'present');
    const report = await runAllIrParityChecks(testsDir);
    const row = report.results.find((r) => r.fixture === 'blank-ir-golden');
    expect(row, 'fixture must be reported').toBeDefined();
    expect(row!.status).toBe('failed');
    expect(row!.errors.join('\n')).toMatch(/blank-ir-golden.*expected-ir\.json.*(empty|blank)/s);
    expect(report.allOk).toBe(false);
  }, 120_000);
});
