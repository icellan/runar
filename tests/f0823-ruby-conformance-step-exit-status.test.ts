/**
 * F-0823 (CX-BUG-014): the Ruby "conformance (IR -> hex)" step in ci.yml merged
 * stderr into stdout, compared bytes BEFORE looking at the exit status, and for
 * a fixture whose `compilers` allowlist excludes ruby treated ANY nonzero exit
 * as "refused; not a ruby target". So a Ruby crash, a missing file, a bad
 * argument or an interpreter error on such a fixture counted as a pass, and a
 * compiler that printed the right bytes and then failed also passed.
 *
 * This test extracts the step's own shell from ci.yml and runs it for real
 * (bash -eo pipefail, as GitHub's default shell does) against a scratch tree
 * with a stub `ruby` whose behaviour the test chooses. Each case is one
 * fixture:
 *
 *   - excluded fixture, nonzero exit with an unrelated error      -> step FAILS
 *   - excluded fixture, nonzero exit with the unsupported-feature
 *     diagnostic the real compiler prints ("call to unknown function") -> passes
 *   - targeted fixture, expected bytes on stdout but nonzero exit  -> step FAILS
 *   - targeted fixture, expected bytes, exit 0                     -> passes
 *   - excluded fixture, expected bytes, exit 0 (the R-037 "match
 *     byte for byte" arm)                                          -> passes
 *   - targeted fixture, wrong bytes, exit 0                        -> step FAILS
 *   - targeted fixture, error exit                                 -> step FAILS
 *
 * What it does not prove: that the real Ruby compiler still prints that
 * diagnostic for bn254-pairing (checked by hand: it prints "Compilation error:
 * Stack lowering: call to unknown function 'bn254MultiPairing4'" and exits 1;
 * if it is ever reworded the step goes red, loudly, not green). The stub
 * replaces `ruby`; jq is the real one, so the test needs jq on PATH.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const CI = readFileSync(join(resolve(__dirname, '..'), '.github/workflows/ci.yml'), 'utf-8');

/** The `run: |` body of the named step, dedented. */
function stepScript(stepName: string): string {
  const lines = CI.split('\n');
  const at = lines.findIndex((l) => l.trim() === `- name: ${stepName}`);
  expect(at, `step "${stepName}" not found in ci.yml`).toBeGreaterThan(-1);
  const run = lines.findIndex((l, i) => i > at && /^\s+run: \|\s*$/.test(l));
  const indent = lines[run]!.match(/^ */)![0].length + 2;
  const body: string[] = [];
  for (const l of lines.slice(run + 1)) {
    if (l.trim() !== '' && l.match(/^ */)![0].length < indent) break;
    body.push(l.slice(indent));
  }
  return body.join('\n');
}

const SCRIPT = stepScript('Ruby compiler conformance (IR -> hex)');
const HEX = 'aabbcc';

type Case = { allow: string[] | null; rc: number; stdout: string; stderr: string };

function runStep(c: Case): { code: number; out: string } {
  const root = mkdtempSync(join(tmpdir(), 'f0823-'));
  try {
    const fx = join(root, 'conformance/tests/fx');
    mkdirSync(fx, { recursive: true });
    writeFileSync(join(fx, 'expected-ir.json'), '{}');
    writeFileSync(join(fx, 'expected-script.hex'), HEX + '\n');
    writeFileSync(join(fx, 'source.json'), JSON.stringify(c.allow ? { compilers: c.allow } : {}));
    mkdirSync(join(root, 'bin'));
    writeFileSync(
      join(root, 'bin/ruby'),
      `#!/bin/sh\nprintf '%s' "$STUB_STDOUT"\nprintf '%s\\n' "$STUB_STDERR" >&2\nexit "$STUB_RC"\n`,
    );
    chmodSync(join(root, 'bin/ruby'), 0o755);
    writeFileSync(join(root, 'step.sh'), SCRIPT);
    const r = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', 'step.sh'], {
      cwd: root,
      encoding: 'utf-8',
      env: {
        PATH: `${join(root, 'bin')}:${process.env.PATH}`,
        STUB_STDOUT: c.stdout,
        STUB_STDERR: c.stderr,
        STUB_RC: String(c.rc),
      },
    });
    return { code: r.status ?? -1, out: (r.stdout ?? '') + (r.stderr ?? '') };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const REFUSAL = "Compilation error: Stack lowering: call to unknown function 'bn254MultiPairing4' (binding 't20').";

describe('F-0823: the Ruby IR->hex conformance step honours the compiler exit status', () => {
  it('extracted the step script', () => {
    expect(SCRIPT).toContain('--ir');
    expect(SCRIPT).toContain('expected-script.hex');
  });

  it('FAILS an excluded fixture whose compiler exits nonzero for an unrelated reason', () => {
    const r = runStep({ allow: ['go'], rc: 1, stdout: '', stderr: 'Compilation error: reading IR file: No such file or directory' });
    expect(r.code, r.out).not.toBe(0);
  });

  it('FAILS an excluded fixture whose compiler crashes with a Ruby exception', () => {
    const r = runStep({ allow: ['go'], rc: 1, stdout: '', stderr: "bin/runar-compiler-ruby:3:in 'require': cannot load such file (LoadError)" });
    expect(r.code, r.out).not.toBe(0);
  });

  it('passes an excluded fixture the compiler refuses with the unsupported-feature diagnostic', () => {
    const r = runStep({ allow: ['go'], rc: 1, stdout: '', stderr: REFUSAL });
    expect(r.code, r.out).toBe(0);
    expect(r.out).toContain('refused');
  });

  it('FAILS a targeted fixture that prints the expected bytes but exits nonzero', () => {
    const r = runStep({ allow: null, rc: 1, stdout: HEX, stderr: '' });
    expect(r.code, r.out).not.toBe(0);
  });

  it('FAILS a targeted fixture that exits nonzero with the refusal diagnostic (it IS a ruby target)', () => {
    const r = runStep({ allow: ['ruby'], rc: 1, stdout: '', stderr: REFUSAL });
    expect(r.code, r.out).not.toBe(0);
  });

  it('passes a targeted fixture with expected bytes and exit 0', () => {
    const r = runStep({ allow: null, rc: 0, stdout: HEX, stderr: '' });
    expect(r.code, r.out).toBe(0);
  });

  it('passes an excluded fixture that matches byte for byte with exit 0', () => {
    const r = runStep({ allow: ['go'], rc: 0, stdout: HEX, stderr: '' });
    expect(r.code, r.out).toBe(0);
  });

  it('FAILS a targeted fixture with wrong bytes and exit 0', () => {
    const r = runStep({ allow: null, rc: 0, stdout: 'deadbeef', stderr: '' });
    expect(r.code, r.out).not.toBe(0);
  });
});
