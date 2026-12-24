/**
 * F-0780 (CL-BUG-202): the IR and plain differential harnesses wrote
 *  - finding directories named by a millisecond timestamp alone, so two
 *    findings saved in the same millisecond (the IR harness saves every
 *    finding in one tight loop after the run) landed in the SAME directory and
 *    the second silently overwrote the first, and
 *  - per-compiler temp sources under FIXED names in a shared `.tmp/fuzz-ir` /
 *    `.tmp/fuzz` directory, so two runs sharing a checkout (CI matrix legs,
 *    a developer plus a watcher) overwrote each other's source between the
 *    write and the compiler reading it.
 * anf-differential.ts already fixed both for itself (N-228).
 *
 * Proves: (1) N programs that each produce a finding yield N distinct finding
 * directories; (2) a run never writes to the fixed shared temp name (a
 * sentinel planted there survives), i.e. its temp sources live in a private
 * per-run directory that two concurrent runs cannot share.
 * Does not prove: a real two-process race (a sentinel stands in for the other
 * run's file), nor finding-directory uniqueness inside runDifferentialFuzzing,
 * whose findings need a genuine cross-tier divergence; that harness got the same
 * naming change and is covered by reading plus the temp-path check below.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { runIRDifferentialFuzzing } from '../ir-differential.js';
import { runDifferentialFuzzing } from '../differential.js';

const TMP_ROOT = join(__dirname, '..', '..', '.tmp');
const created: string[] = [];
afterEach(() => {
  for (const p of created.splice(0)) rmSync(p, { recursive: true, force: true });
});

describe('F-0780 fuzz harness output naming', () => {
  it('IR harness: every finding gets its own directory even when saved in the same millisecond', async () => {
    const findingsDir = mkdtempSync(join(tmpdir(), 'f0780-findings-'));
    created.push(findingsDir);
    const N = 12;
    // Listing the tier twice makes every program a finding ("only ts compiled
    // it — no cross-tier comparison was made") without needing a second
    // toolchain, and all N findings are saved back-to-back after the loop.
    const report = await runIRDifferentialFuzzing(N, {
      compilers: ['ts', 'ts'],
      requireTiers: ['ts'],
      findingsDir,
      seed: 780,
    });
    expect(report.mismatchCount).toBe(N);
    expect(readdirSync(findingsDir).length).toBe(N);
  }, 300_000);

  it('IR harness: temp sources are not written under the fixed shared name', async () => {
    const shared = join(TMP_ROOT, 'fuzz-ir');
    mkdirSync(shared, { recursive: true });
    const sentinel = join(shared, 'fuzz-ts.runar.ts');
    writeFileSync(sentinel, 'SENTINEL-OF-ANOTHER-RUN', 'utf-8');
    created.push(sentinel);
    const findingsDir = mkdtempSync(join(tmpdir(), 'f0780-findings-'));
    created.push(findingsDir);

    await runIRDifferentialFuzzing(2, { compilers: ['ts'], findingsDir, seed: 781 });

    expect(existsSync(sentinel)).toBe(true);
    expect(readFileSync(sentinel, 'utf-8')).toBe('SENTINEL-OF-ANOTHER-RUN');
  }, 300_000);

  it('plain differential harness: temp sources are not written under the fixed shared name', async () => {
    const shared = join(TMP_ROOT, 'fuzz');
    mkdirSync(shared, { recursive: true });
    const sentinel = join(shared, 'fuzz-test.runar.ts');
    writeFileSync(sentinel, 'SENTINEL-OF-ANOTHER-RUN', 'utf-8');
    created.push(sentinel);
    const findingsDir = mkdtempSync(join(tmpdir(), 'f0780-findings-'));
    created.push(findingsDir);

    // compareHex routes the ts tier through the CLI, which reads a temp file.
    await runDifferentialFuzzing(1, { compilers: ['ts'], compareHex: true, findingsDir, seed: 782 });

    expect(readFileSync(sentinel, 'utf-8')).toBe('SENTINEL-OF-ANOTHER-RUN');
  }, 300_000);
});
