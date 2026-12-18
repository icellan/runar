import { describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');

interface GateRun {
  stdout: string;
  stderr: string;
  status: number;
}

/**
 * Run `<shell> -c <command>` and capture BOTH streams. bash reports
 * "cannot make pipe for process substitution: Too many open files" on stderr,
 * so a check that reads stdout alone can never see it (F-0866), and a
 * successful execFileSync does not return stderr at all.
 */
function runCapturingBoth(shell: string, command: string): GateRun {
  const r = spawnSync(shell, ['-c', command], { cwd: ROOT, encoding: 'utf8' });
  return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', status: r.status ?? 1 };
}

/** True when either stream carries the fd-exhaustion diagnostic. */
function hasFdExhaustionDiagnostic(run: GateRun): boolean {
  return /Too many open files/.test(run.stdout) || /Too many open files/.test(run.stderr);
}

/** The script's stock interpreter on this host: /bin/bash is 3.2.57 on macOS. */
function bashVersion(shell: string): string {
  return spawnSync(shell, ['-c', 'echo "$BASH_VERSION"'], { encoding: 'utf8' }).stdout.trim();
}

/**
 * `scripts/bump-version.sh --check` is a CI gate — it runs in the same
 * composite lint job as scripts/lint-no-silent-skips.sh. It failed on PR #153
 * with
 *
 *   ✗ packages/runar-rs/Cargo.toml dep runar-compiler-rust: 1.0.0-rc.1
 *   # `<0.3` keeps this crate on the same bsv-sdk as its `runar-compiler-rust`
 *
 * — reporting the version as WRONG while printing the RIGHT version. The
 * inter-crate dep check grepped the crate name unanchored, so a prose comment
 * that merely mentions `runar-compiler-rust` matched too; `$v` became two
 * lines and the equality test could never hold.
 *
 * The bug is in the gate, not in the manifest: a Cargo.toml is allowed to
 * mention a crate name in a comment. This pins that a passing tree passes,
 * and that the check reads dependency lines rather than any line containing
 * the name.
 */
describe('version consistency gate', () => {
  it('reports no drift on the current tree', () => {
    let stdout = '';
    let status = 0;
    try {
      stdout = execFileSync('bash', ['scripts/bump-version.sh', '--check'], {
        cwd: ROOT,
        encoding: 'utf8',
      });
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      status = e.status ?? 1;
      stdout = e.stdout ?? '';
    }
    expect(stdout, `gate reported drift:\n${stdout}`).not.toContain('✗');
    expect(status).toBe(0);
  });

  /**
   * CK17-FU4: on macOS's stock /bin/bash (3.2.57), `< <(...)` process
   * substitution never closes its pipe fd when the loop around it ends —
   * only when the enclosing shell exits. `--check` opens roughly 270 of
   * these over a single run (one per regex per file it reads), which is
   * past macOS's default per-process open-file soft limit (256), so a
   * fresh Terminal session hits "cannot make pipe for process substitution:
   * Too many open files" partway through and exits non-zero. N-172 fixed
   * two of these loops (the sdk-vertical ones) by reading into a variable
   * first and looping over a here-string instead, which reads from a temp
   * file rather than a long-lived pipe; the remaining four `< <(...)` sites
   * (check_exact's own loop, the sdk-output `input.json` sweep, the
   * Gemfile.lock loop, and the embedded-compiler-version sweep) still used
   * process substitution and still leaked. This pins a constrained fd
   * ulimit as a deterministic reproduction, since the default ulimit in
   * most dev/CI shells (including this test's) is high enough to mask it.
   */
  it('survives a constrained file-descriptor limit (bash 3.2 leaks process-substitution pipes)', () => {
    // /bin/bash, not whatever `bash` resolves to on PATH: on macOS it is the
    // stock 3.2.57 that actually leaks, whereas a PATH bash can be a newer
    // shell that masks the regression. On Linux CI /bin/bash is a modern bash
    // that does not leak, so this run cannot catch a reintroduction there; the
    // static `< <(` pin below is the check that does.
    const shell = '/bin/bash';
    const run = runCapturingBoth(shell, 'ulimit -n 64 && exec /bin/bash scripts/bump-version.sh --check');
    const context = `shell: /bin/bash ${bashVersion(shell)}\nstdout:\n${run.stdout}\nstderr:\n${run.stderr}`;
    expect(run.stdout, `gate reported drift or an fd error:\n${context}`).not.toContain('✗');
    expect(hasFdExhaustionDiagnostic(run), `fd exhaustion diagnostic on stdout or stderr:\n${context}`).toBe(false);
    expect(run.status, context).toBe(0);
  });

  it('detects the fd-exhaustion diagnostic on stderr even when the gate exits 0', () => {
    // A stub gate that prints the bash 3.2 message to stderr and still exits 0
    // is exactly what a stdout-only check could not see.
    const dir = mkdtempSync(join(tmpdir(), 'version-consistency-'));
    try {
      const stub = join(dir, 'gate.sh');
      writeFileSync(
        stub,
        '#!/bin/bash\necho ok\n' +
          'echo "bump-version.sh: line 1: cannot make pipe for process substitution: Too many open files" >&2\n' +
          'exit 0\n',
      );
      const run = runCapturingBoth('/bin/bash', `/bin/bash ${JSON.stringify(stub)}`);
      expect(run.status).toBe(0);
      expect(run.stdout).not.toContain('Too many open files');
      expect(hasFdExhaustionDiagnostic(run)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('keeps process substitution (`< <(`) out of the executable lines of bump-version.sh', () => {
    // Host-independent guard for the same leak: CI's bash 5 never leaks, so the
    // fd-limit run above cannot fail there. Comment lines may still explain why
    // here-strings are used instead.
    const offending = readFileSync(resolve(ROOT, 'scripts/bump-version.sh'), 'utf8')
      .split('\n')
      .map((text, i) => ({ text, line: i + 1 }))
      .filter(({ text }) => !text.trimStart().startsWith('#') && /<\s*<\(/.test(text));
    expect(
      offending.map((o) => `scripts/bump-version.sh:${o.line}: ${o.text.trim()}`),
      'process substitution leaks pipe fds on macOS bash 3.2',
    ).toEqual([]);
  });

  it('does not mistake a comment mentioning a crate for that crate\'s dep line', () => {
    // The manifest genuinely carries such a comment (the bsv-sdk floor note
    // references runar-compiler-rust). Keep it — it is the regression input.
    const manifest = resolve(ROOT, 'packages/runar-rs/Cargo.toml');
    const text = execFileSync('cat', [manifest], { encoding: 'utf8' });
    const mentions = text
      .split('\n')
      .filter((l) => l.includes('runar-compiler-rust'));
    expect(
      mentions.some((l) => l.trimStart().startsWith('#')),
      'expected a comment mentioning runar-compiler-rust to remain as the regression input',
    ).toBe(true);
    expect(mentions.some((l) => /^runar-compiler-rust\s*=/.test(l))).toBe(true);
  });
});
