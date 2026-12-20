/**
 * F-0830 (CL-BUG-118): the "Live source-map runner" step in ci.yml is
 *
 *   out=$(mktemp) && npx tsx conformance/source-map/run.ts > "$out" 2>&1; rc=$?; cat "$out"; ...
 *
 * The runner is the LAST element of an `&&` list. Under GitHub's default
 * `bash -e` a failure there ends the shell immediately, so `cat "$out"` never
 * runs and the log shows none of the runner's own table. The step still failed
 * (fail-closed), but the reader of a red step had nothing to read.
 *
 * This test extracts the step's command and runs it under `bash -eo pipefail`
 * with a stub `npx` standing in for the runner:
 *   - runner prints RUNNER-DIAGNOSTIC and exits 1  -> step exits nonzero AND
 *     the diagnostic is in the output;
 *   - runner exits 0 but prints a SKIP row         -> step still fails (the
 *     F-0096 / N-372 rule is preserved), and the table is shown;
 *   - runner exits 0, clean table                  -> step passes.
 *
 * What it does not prove: that the real runner behaves the same, or that
 * GitHub's runner uses exactly these bash flags (it documents `bash -e` for
 * the default shell on Linux, plus `-o pipefail` when `shell: bash` is explicit).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const CI = readFileSync(join(resolve(__dirname, '..'), '.github/workflows/ci.yml'), 'utf-8');

function stepCommand(stepName: string): string {
  const lines = CI.split('\n');
  const at = lines.findIndex((l) => l.trim() === `- name: ${stepName}`);
  expect(at, `step "${stepName}" not found in ci.yml`).toBeGreaterThan(-1);
  const run = lines.findIndex((l, i) => i > at && /^\s+run: /.test(l));
  return lines[run]!.replace(/^\s+run: /, '');
}

const CMD = stepCommand('Live source-map runner (7 tiers, fail-closed)');

function runStep(stubBody: string): { code: number; out: string } {
  const root = mkdtempSync(join(tmpdir(), 'f0830-'));
  try {
    mkdirSync(join(root, 'bin'));
    writeFileSync(join(root, 'bin/npx'), `#!/bin/sh\n${stubBody}\n`);
    chmodSync(join(root, 'bin/npx'), 0o755);
    writeFileSync(join(root, 'step.sh'), CMD + '\n');
    const r = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', 'step.sh'], {
      cwd: root,
      encoding: 'utf-8',
      env: { PATH: `${join(root, 'bin')}:${process.env.PATH}`, TMPDIR: root },
    });
    return { code: r.status ?? -1, out: (r.stdout ?? '') + (r.stderr ?? '') };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe('F-0830: the live source-map step shows the runner output when the runner fails', () => {
  it('extracted the step command', () => {
    expect(CMD).toContain('conformance/source-map/run.ts');
  });

  it('a failing runner fails the step and its diagnostic is in the log', () => {
    const r = runStep('echo RUNNER-DIAGNOSTIC; echo some-stderr >&2; exit 1');
    expect(r.code, r.out).not.toBe(0);
    expect(r.out).toContain('RUNNER-DIAGNOSTIC');
    expect(r.out).toContain('some-stderr');
  });

  it('a SKIP row still fails the step even when the runner exits 0, and the table is shown', () => {
    const r = runStep('echo "go SKIP no compiler"; exit 0');
    expect(r.code, r.out).not.toBe(0);
    expect(r.out).toContain('go SKIP no compiler');
  });

  it('a clean runner passes the step', () => {
    const r = runStep('echo "all rows ok"; exit 0');
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain('all rows ok');
  });
});
