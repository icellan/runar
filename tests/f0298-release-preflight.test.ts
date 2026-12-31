/**
 * F-0298 (CX-BUG-018): release.sh pushed the release tags before anything had
 * checked that the publish tools exist.
 *
 * F-0119 made publish-all.sh refuse a missing cargo / twine / gem /
 * `python3 -m build`, but release.sh only reached that refusal in its last
 * step, after the bump commit and the three tags were already public. twine,
 * build and gem were not in release.sh's own toolchain gate either. release.sh
 * now runs `publish-all.sh --preflight` right after the checkout gate.
 *
 * Method: a throwaway clone with a stub bump-version.sh, the real release.sh
 * and publish-all.sh from this tree, and a hermetic PATH (see F-0119: macOS
 * ships its own gem and python3, so deleting a stub must not uncover a real
 * tool). `git push` and every registry tool are stubs that only log.
 *
 * Proves: with a tool or the npm login missing, the release stops before the
 * build, the bump, any tag and any push, also under --skip-tests; `--skip
 * <tier>` reaches both the pre-flight and the publish; --preflight itself needs
 * no release tag and builds and uploads nothing.
 * Does not prove: anything about crates.io, PyPI or RubyGems credentials,
 * which are not probed.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const which = (t: string): string =>
  execFileSync('/bin/bash', ['--noprofile', '--norc', '-c', `command -v ${t}`], { encoding: 'utf8' }).trim();
const realGit = which('git');
const UTILS = ['bash', 'grep', 'sed', 'awk', 'head', 'tail', 'dirname', 'basename', 'rm', 'find', 'cat', 'env', 'wc', 'tr'];
const PKG_DIRS = [
  'compilers/rust',
  'packages/runar-rs-macros',
  'packages/runar-rs',
  'packages/runar-py',
  'compilers/python',
  'packages/runar-rb',
];
const TOOLS = ['pnpm', 'npm', 'cargo', 'twine', 'gem', 'python3', 'sleep', 'node'];

let base: string;
let counter = 0;

function gitEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('GIT_') || k.startsWith('RUNAR_')) delete env[k];
  return {
    ...env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CEILING_DIRECTORIES: base,
    GIT_AUTHOR_NAME: 'f0298',
    GIT_AUTHOR_EMAIL: 'f0298@example.invalid',
    GIT_COMMITTER_NAME: 'f0298',
    GIT_COMMITTER_EMAIL: 'f0298@example.invalid',
    ...extra,
  };
}

type Missing = 'cargo' | 'twine' | 'gem' | 'pnpm' | 'build' | 'npm-login';

function run(script: 'release.sh' | 'publish-all.sh', args: string[], missing: Missing[] = []) {
  const dir = join(base, `r${counter++}`);
  const [origin, work, stubs, utils] = ['origin', 'work', 'stubs', 'utils'].map((d) => join(dir, d)) as [string, string, string, string];
  const log = join(dir, 'stub.log');
  const git = (cwd: string, ...a: string[]) => execFileSync(realGit, a, { cwd, env: gitEnv(), encoding: 'utf8' }).trim();
  mkdirSync(join(origin, 'scripts'), { recursive: true });
  for (const d of PKG_DIRS) {
    mkdirSync(join(origin, d), { recursive: true });
    writeFileSync(join(origin, d, '.keep'), '');
  }
  writeFileSync(join(origin, '.gitignore'), '*.gem\n');
  writeFileSync(join(origin, 'package.json'), `${JSON.stringify({ name: 'f0298', version: '1.0.0' }, null, 2)}\n`);
  for (const s of ['release.sh', 'publish-all.sh']) {
    copyFileSync(join(ROOT, 'scripts', s), join(origin, 'scripts', s));
    chmodSync(join(origin, 'scripts', s), 0o755);
  }
  // Same contract as the real one: rewrite, commit, tag v<version>.
  writeFileSync(
    join(origin, 'scripts/bump-version.sh'),
    `#!/usr/bin/env bash
set -e
printf 'bump %s\\n' "$1" >> "$STUB_LOG"
sed "s/1\\.0\\.0/$1/" package.json > .git/p && cat .git/p > package.json
git commit -q -am "chore: bump all compiler and package versions to $1"
git tag "v$1"
`,
  );
  chmodSync(join(origin, 'scripts/bump-version.sh'), 0o755);
  git(origin, 'init', '-q', '-b', 'main');
  git(origin, 'add', '-A');
  git(origin, 'commit', '-q', '-m', 'base');
  git(dir, 'clone', '-q', origin, work);

  mkdirSync(stubs);
  mkdirSync(utils);
  const stub = (name: string, body: string) => {
    writeFileSync(join(stubs, name), `#!/bin/sh\nprintf '${name} %s\\n' "$*" >> "$STUB_LOG"\n${body}`);
    chmodSync(join(stubs, name), 0o755);
  };
  stub('git', `[ "$1" = "-C" ] && sub="$3" || sub="$1"\n[ "$sub" = "push" ] && exit 0\nexec "${realGit}" "$@"\n`);
  for (const t of TOOLS) {
    if (missing.includes(t as Missing)) continue;
    let body = 'exit 0\n';
    if (t === 'gem') body = '[ "$1" = "build" ] && : > runar-stub.gem\nexit 0\n';
    if (t === 'npm' && missing.includes('npm-login')) body = '[ "$1" = "whoami" ] && exit 1\nexit 0\n';
    if (t === 'python3') {
      const gone = [...(missing.includes('twine') ? ['twine'] : []), ...(missing.includes('build') ? ['build'] : [])];
      body = `${gone.map((m) => `[ "$2" = "${m}" ] && exit 1\n`).join('')}exit 0\n`;
    }
    stub(t, body);
  }
  for (const u of UTILS) symlinkSync(which(u), join(utils, u));
  writeFileSync(log, '');
  const env = gitEnv({ PATH: `${stubs}:${utils}`, STUB_LOG: log, RUNAR_RELEASE_REVIEWER: 'gh:release-tester' });
  for (const t of missing.filter((m) => m !== 'build' && m !== 'npm-login')) {
    const r = spawnSync(join(utils, 'bash'), ['--noprofile', '--norc', '-c', `command -v ${t}`], { env });
    expect(r.status, `${t} still resolves under the test PATH`).not.toBe(0);
  }
  const res = spawnSync(join(utils, 'bash'), [join(work, 'scripts', script), ...args], {
    cwd: work,
    env,
    encoding: 'utf8',
    input: '123456\n',
  });
  return {
    status: res.status ?? 1,
    out: `${res.stdout ?? ''}${res.stderr ?? ''}`,
    log: readFileSync(log, 'utf8'),
    commits: Number(git(work, 'rev-list', '--count', 'HEAD')),
    tags: git(work, 'tag', '-l'),
  };
}

const SIDE_EFFECTS = /^(bump |git (-C \S+ )?(push|commit|tag \S)|pnpm |cargo |twine upload|python3 -m build$|gem (build|push))/m;

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), 'f0298-'));
});
afterAll(() => {
  if (base) rmSync(base, { recursive: true, force: true });
});

describe('F-0298: release.sh checks the publisher before anything is committed, tagged or pushed', () => {
  const cases: Array<[Missing, RegExp]> = [
    ['twine', /twine/],
    ['build', /python3 -m build/],
    ['gem', /gem \(RubyGems/],
    ['cargo', /cargo \(crates\.io/],
    ['pnpm', /pnpm \(npm/],
    ['npm-login', /not logged in to npm/],
  ];
  for (const [missing, name] of cases) {
    it(`refuses with ${missing} missing`, () => {
      const r = run('release.sh', ['--skip-tests', '9.9.9'], [missing]);
      expect(r.status, r.out).not.toBe(0);
      expect(r.log, `side effect before the refusal:\n${r.log}`).not.toMatch(SIDE_EFFECTS);
      expect(r.commits).toBe(1);
      expect(r.tags).toBe('');
      expect(r.out).toMatch(name);
    });
  }

  it('positive control: with every tool present the release reaches the push and all four registries', () => {
    const r = run('release.sh', ['--skip-tests', '9.9.9']);
    expect(r.status, r.out).toBe(0);
    for (const re of [/^git push\b/m, /^pnpm -r publish\b/m, /^cargo publish\b/m, /^twine upload\b/m, /^gem push\b/m]) {
      expect(r.log).toMatch(re);
    }
  });

  it('--skip <tier> is an explicit partial release: passed to the publisher and reported', () => {
    const r = run('release.sh', ['--skip-tests', '--skip', 'python', '9.9.9'], ['twine']);
    expect(r.status, r.out).toBe(0);
    expect(r.log).toMatch(/^gem push\b/m);
    expect(r.log).not.toMatch(/twine upload/);
    expect(r.out).toMatch(/Python packages SKIPPED: PyPI does not have v9\.9\.9/);
  });

  it('rejects a bare --skip and an unknown tier before any side effect', () => {
    for (const args of [['--skip-tests', '9.9.9', '--skip'], ['--skip-tests', '--skip', 'bogus', '9.9.9']]) {
      const r = run('release.sh', args);
      expect(r.status, `accepted ${args.join(' ')}`).not.toBe(0);
      expect(r.log).not.toMatch(SIDE_EFFECTS);
    }
  });
});

describe('F-0298: publish-all.sh --preflight', () => {
  it('passes without a release tag, and builds and uploads nothing', () => {
    const r = run('publish-all.sh', ['--preflight']);
    expect(r.status, r.out).toBe(0);
    expect(r.log).not.toMatch(SIDE_EFFECTS);
    expect(r.out).not.toMatch(/All done/);
  });

  it('is rejected together with --dry-run, which enforces nothing', () => {
    expect(run('publish-all.sh', ['--preflight', '--dry-run'], ['twine']).status).not.toBe(0);
  });
});
