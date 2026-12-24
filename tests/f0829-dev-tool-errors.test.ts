/**
 * F-0829 (CL-BUG-116): dev tools that swallowed errors.
 *
 *   - scripts/dev/affected-tests.py ignored the return codes of its `git diff`
 *     calls, so an unfetched or misspelt --base gave an empty diff and
 *     "no changed files", exit 0, and the caller skipped its tests.
 *   - Its plan() mapped no test command to optimizer/*.json, codegen/templates/**
 *     or packages/runar-rs-macros/, so edits there ran only the gates.
 *   - tools/analyzer-runner/java.sh exec'd a cached launcher once it existed,
 *     even after the Java sources changed (a stale build can fake cross-tier
 *     agreement or divergence), and built with whatever `gradle` is on PATH.
 *   - scripts/dev/warm-worktree.sh ran `npm install --prefer-offline` in
 *     conformance/, which can rewrite package-lock.json; CI uses `npm ci`.
 *
 * (`switch -C` resetting an existing branch is closed under F-0827.)
 *
 * Proves: each defect above is gone, using a throwaway tree with a stub
 * gradlew for java.sh. Does not prove: that the new mappings pick the best
 * possible tests, or that the real java build is fresh (gradle's own
 * up-to-date check decides that).
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const AFFECTED = join(ROOT, 'scripts/dev/affected-tests.py');
const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

describe('F-0829: affected-tests.py', () => {
  it('exits non-zero when --base does not resolve, instead of "no changed files"', () => {
    const r = spawnSync('python3', [AFFECTED, '--base', 'does-not-exist'], { cwd: ROOT, encoding: 'utf8' });
    const out = `${r.stdout}${r.stderr}`;
    expect(r.status, out).not.toBe(0);
    expect(out).not.toMatch(/no changed files/);
    expect(out).toMatch(/does-not-exist/);
  });

  const plan = (paths: string[]): string[] => {
    const code = [
      'import importlib.util, json, sys',
      `spec = importlib.util.spec_from_file_location("at", ${JSON.stringify(AFFECTED)})`,
      'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)',
      `cmds, _ = m.plan(${JSON.stringify(paths)}, "origin/main")`,
      'print(json.dumps(cmds))',
    ].join('\n');
    const r = spawnSync('python3', ['-c', code], { cwd: ROOT, encoding: 'utf8' });
    expect(r.status, r.stderr).toBe(0);
    return JSON.parse(r.stdout) as string[];
  };
  const gates = (c: string) => /lint-no-silent-skips|check-golden-provenance|wire-format-audit/.test(c);

  it.each([
    ['optimizer/peephole-rules.json', /f388-peephole-vector-coverage|r139-peephole-rules-json-parity/],
    ['optimizer/ec-rules.json', /r034-ec-rules-completeness/],
    ['codegen/templates/wrapper.ts.mustache', /r279-codegen-template-copies/],
    ['packages/runar-rs-macros/src/lib.rs', /cargo test/],
  ])('maps %s to a test command beyond the gates', (path, expected) => {
    const cmds = plan([path]).filter((c) => !gates(c));
    expect(cmds.join('\n'), `${path} runs only the gates`).toMatch(expected);
  });
});

describe('F-0829: tools/analyzer-runner/java.sh', () => {
  it('rebuilds with the gradle wrapper even when a cached launcher exists', () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), 'f0829-java-')));
    made.push(base);
    mkdirSync(join(base, 'tools/analyzer-runner'), { recursive: true });
    copyFileSync(join(ROOT, 'tools/analyzer-runner/java.sh'), join(base, 'tools/analyzer-runner/java.sh'));
    const pkg = join(base, 'packages/runar-java');
    mkdirSync(join(pkg, 'build/install/runar-analyzer/bin'), { recursive: true });
    const log = join(base, 'gradle.log');
    writeFileSync(join(pkg, 'gradlew'), `#!/bin/sh\necho "gradlew $*" >> "${log}"\n`);
    chmodSync(join(pkg, 'gradlew'), 0o755);
    const launcher = join(pkg, 'build/install/runar-analyzer/bin/runar-analyzer');
    writeFileSync(launcher, '#!/bin/sh\necho launched\n');
    chmodSync(launcher, 0o755);
    // A `gradle` on PATH must not be what builds.
    const bin = join(base, 'bin');
    mkdirSync(bin);
    writeFileSync(join(bin, 'gradle'), `#!/bin/sh\necho "system-gradle $*" >> "${log}"\n`);
    chmodSync(join(bin, 'gradle'), 0o755);

    const r = spawnSync('bash', [join(base, 'tools/analyzer-runner/java.sh'), 'x.hex'], {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
    });
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(0);
    expect(r.stdout.trim()).toBe('launched');
    const calls = existsSync(log) ? readFileSync(log, 'utf8') : '';
    expect(calls, 'cached launcher was reused without a rebuild').toMatch(/gradlew .*installDist/);
    expect(calls).not.toMatch(/system-gradle/);
  });

  it('fails, and does not exec the stale launcher, when the build fails', () => {
    const base = realpathSync(mkdtempSync(join(tmpdir(), 'f0829-java-')));
    made.push(base);
    mkdirSync(join(base, 'tools/analyzer-runner'), { recursive: true });
    copyFileSync(join(ROOT, 'tools/analyzer-runner/java.sh'), join(base, 'tools/analyzer-runner/java.sh'));
    const pkg = join(base, 'packages/runar-java');
    mkdirSync(join(pkg, 'build/install/runar-analyzer/bin'), { recursive: true });
    writeFileSync(join(pkg, 'gradlew'), '#!/bin/sh\nexit 1\n');
    chmodSync(join(pkg, 'gradlew'), 0o755);
    const launcher = join(pkg, 'build/install/runar-analyzer/bin/runar-analyzer');
    writeFileSync(launcher, '#!/bin/sh\necho launched\n');
    chmodSync(launcher, 0o755);
    const r = spawnSync('bash', [join(base, 'tools/analyzer-runner/java.sh'), 'x.hex'], { encoding: 'utf8' });
    expect(r.status).not.toBe(0);
    expect(r.stdout).not.toContain('launched');
  });
});

describe('F-0829: warm-worktree.sh conformance step', () => {
  it('installs conformance dependencies with npm ci, not npm install', () => {
    const live = readFileSync(join(ROOT, 'scripts/dev/warm-worktree.sh'), 'utf8')
      .split('\n')
      .filter((l) => !l.trimStart().startsWith('#'))
      .join('\n');
    expect(live).toMatch(/conformance'? ?&& npm ci/);
    expect(live).not.toMatch(/(^|[^p])npm install/);
  });
});
