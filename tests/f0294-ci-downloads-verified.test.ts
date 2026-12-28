/**
 * F-0294 / F-0118: CI ran downloads nobody had checked, and the dependency audit
 * did not read every lockfile.
 *
 *   - `elan-init.sh` was piped from the `master` branch into bash in six
 *     workflows, and `osv-scanner` was installed without a checksum. Both now go
 *     through `.github/scripts/install-*.sh`, which compare a sha256 first.
 *   - `conformance/package-lock.json`, five Go modules and four Rust lockfiles
 *     had no scan step.
 *
 * Does not prove that the pinned hashes are those of a trustworthy release, that
 * the elan binary fetched by elan-init.sh is verified (it is not), or that a
 * scan step finds anything.
 */
import { afterAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const WORKFLOWS = join(REPO, '.github/workflows');
const SCRIPTS = join(REPO, '.github/scripts');
const AUDIT = readFileSync(join(WORKFLOWS, 'dependency-audit.yml'), 'utf8');

/** Text without full-line comments, with `\` line continuations joined. */
const code = (text: string) => text.replace(/^\s*#.*$/gm, '').replace(/\\\n\s*/g, ' ');
const workflows = readdirSync(WORKFLOWS).filter((f) => /\.ya?ml$/.test(f)).sort();

const tmps: string[] = [];
afterAll(() => {
  for (const t of tmps) rmSync(t, { recursive: true, force: true });
});

describe('F-0294: downloads in CI are verified before they run', () => {
  it('no workflow downloads elan or osv-scanner itself', () => {
    expect(workflows.length).toBeGreaterThan(5);
    const direct = workflows.flatMap((f) =>
      code(readFileSync(join(WORKFLOWS, f), 'utf8'))
        .split('\n')
        .filter((l) => /\b(curl|wget)\b.*(elan|osv-scanner)/.test(l))
        .map((l) => `${f}: ${l.trim()}`),
    );
    expect(direct, 'use .github/scripts/install-*.sh, which check a sha256').toEqual([]);
  });

  it.each([
    'ci.yml',
    'runar-verification-regen.yml',
    'runar-verification-full.yml',
    'cross-compiler-bytewise.yml',
    'fuzzer-nightly.yml',
    'differential.yml',
  ])('%s installs elan through the verifying script', (f) => {
    expect(code(readFileSync(join(WORKFLOWS, f), 'utf8'))).toMatch(/^\s+run: bash \.github\/scripts\/install-elan\.sh$/m);
  });

  it.each(['install-elan.sh', 'install-osv-scanner.sh'])('%s stops at a download with another hash', (name) => {
    const dir = mkdtempSync(join(tmpdir(), 'f0294-'));
    tmps.push(dir);
    const ran = join(dir, 'ran');
    const bin = join(dir, 'bin');
    mkdirSync(bin);
    // `curl -o FILE URL` writes a payload that leaves a mark when it is executed;
    // `sudo` leaves the same mark, so installing the payload is caught as well.
    const stubs = {
      curl: `while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done\nprintf '#!/bin/sh\\ntouch "${ran}"\\n' > "$out"\ntouch "${dir}/fetched"`,
      sudo: `touch "${ran}"`,
    };
    for (const [n, body] of Object.entries(stubs)) {
      writeFileSync(join(bin, n), `#!/bin/bash\n${body}\n`);
      chmodSync(join(bin, n), 0o755);
    }
    const r = spawnSync('bash', [join(SCRIPTS, name)], {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, HOME: dir, GITHUB_PATH: join(dir, 'path') },
    });
    expect(existsSync(join(dir, 'fetched')), r.stderr).toBe(true);
    expect(r.status).not.toBe(0);
    expect(r.stdout + r.stderr).toMatch(/FAILED/);
    expect(existsSync(ran)).toBe(false);
  });

  it('the elan script is pinned to a commit, not a branch', () => {
    const src = code(readFileSync(join(SCRIPTS, 'install-elan.sh'), 'utf8'));
    expect(src).toMatch(/^commit=[0-9a-f]{40}\b/m);
    expect(src).toContain('leanprover/elan/$commit/elan-init.sh');
  });
});

describe('F-0118: the dependency audit reads every Go module, Cargo.lock and npm lockfile', () => {
  const dirs = (pattern: string) =>
    execFileSync('git', ['ls-files', '--', pattern], { cwd: REPO, encoding: 'utf8' })
      .split('\n').filter(Boolean).map(dirname).sort();
  /** Directory of every `run:` that starts with `cd <dir> &&` and uses the given scanner. */
  const scanned = (scanner: RegExp) =>
    [...code(AUDIT).matchAll(/^\s+run: cd (\S+) && (.+)$/gm)].filter((m) => scanner.test(m[2]!)).map((m) => m[1]!);

  it('Go', () => {
    const modules = dirs('*go.mod');
    expect(modules.length).toBeGreaterThanOrEqual(10);
    // No package here loads (the sources are deliberately invalid), so
    // govulncheck cannot run; osv-scanner reads its go.mod instead.
    const negatives = 'conformance/negatives';
    expect(scanned(/^(GOWORK=off )?govulncheck \.\/\.\.\.$/).sort()).toEqual(modules.filter((d) => d !== negatives));
    expect(code(AUDIT)).toMatch(/^\s+run: osv-scanner scan --lockfile conformance\/negatives\/go\.mod$/m);
  });

  it('Rust', () => {
    const locks = dirs('*Cargo.lock');
    expect(locks.length).toBeGreaterThanOrEqual(9);
    expect(scanned(/^cargo audit$/).sort()).toEqual(locks);
  });

  it('npm', () => {
    const locks = dirs('*package-lock.json');
    expect(locks).toContain('conformance');
    expect(scanned(/^npm audit --package-lock-only --audit-level=high$/).sort()).toEqual(locks);
  });
});
