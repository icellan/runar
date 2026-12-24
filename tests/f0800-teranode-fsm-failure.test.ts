/**
 * F-0800 (CL-BUG-424): integration/teranode.sh `start` printed "Warning: Could
 * not set FSM state to RUNNING." after 30 failed attempts and carried on. On a
 * restart without `clean` the chain is already past the pre-mine target, so the
 * mining loop is skipped and the script ended with "Teranode regtest is
 * running." and exit 0 while the node was not RUNNING.
 *
 * The script runs here against stub `docker`, `curl` and `sleep` binaries on
 * PATH; no container, network or node is touched.
 *
 * Proves: a failing `setfsmstate` makes `start` exit non-zero without the
 * success banner, and a succeeding one still reaches exit 0 (control).
 * Does not prove: anything about a real Teranode.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const SCRIPT = resolve(__dirname, '..', 'integration/teranode.sh');
const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

function start(setFsmSucceeds: boolean): { status: number | null; out: string } {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'f0800-')));
  made.push(base);
  mkdirSync(join(base, 'integration'));
  copyFileSync(SCRIPT, join(base, 'integration/teranode.sh'));
  const bin = join(base, 'bin');
  mkdirSync(bin);
  const stub = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`);
    chmodSync(join(bin, name), 0o755);
  };
  // docker: compose up succeeds; getfsmstate reports IDLE; setfsmstate per case.
  stub(
    'docker',
    `case "$*" in
  *getfsmstate*) echo "Current state: IDLE"; exit 0;;
  *setfsmstate*) ${setFsmSucceeds ? 'exit 0' : 'echo "setfsmstate failed" >&2; exit 1'};;
  *) exit 0;;
esac`,
  );
  // curl: an http_code probe gets 200; a height query reports a chain already
  // past the pre-mine target, so the mining loop is skipped.
  stub(
    'curl',
    `case "$*" in
  *%{http_code}*) printf 200;;
  *) echo '{"result":{"blocks":20000}}';;
esac`,
  );
  stub('sleep', 'exit 0');
  const r = spawnSync('bash', [join(base, 'integration/teranode.sh'), 'start'], {
    encoding: 'utf8',
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
  });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

describe('F-0800: teranode.sh start', () => {
  it('control: succeeds when the FSM can be set to RUNNING', () => {
    const r = start(true);
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain('Teranode regtest is running.');
  });

  it('exits non-zero, without the success banner, when setfsmstate keeps failing', () => {
    const r = start(false);
    expect(r.status, `start reported success with the FSM not RUNNING:\n${r.out}`).not.toBe(0);
    expect(r.out).not.toContain('Teranode regtest is running.');
    expect(r.out).toContain('Could not set FSM state to RUNNING');
  });
});
