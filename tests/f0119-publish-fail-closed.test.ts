/**
 * F-0119 — scripts/publish-all.sh published a partial release.
 *
 * Recorded defects (CL-GAP-035 second half / tests-1-032, AG-BUG-057):
 *
 *   (a) A missing cargo, twine or gem only printed "Warning: ... skipping"
 *       and dropped that registry, and npm was then published anyway, so a
 *       machine without one toolchain shipped a release with one or more
 *       language tiers silently absent. `python3 -m build` was not checked at
 *       all: without it the script died in the PyPI step, after npm and
 *       crates.io had already been published.
 *   (b) `pnpm -r publish` never passed `--tag`, so a prerelease such as
 *       1.0.0-rc.1 became the npm `latest` dist-tag and every plain
 *       `npm install runar-*` picked up the release candidate.
 *
 * Method. Each test builds a throwaway git repo under the OS temp dir holding
 * a package.json at the version under test, the package directories the
 * script `cd`s into, and scripts/publish-all.sh from THIS working tree, tags
 * it v<version>, and runs the script with a HERMETIC PATH: a stub directory
 * (pnpm/npm/cargo/twine/gem/python3/sleep log their argv and succeed; git
 * forwards to the real git) plus a directory of symlinks to the few plain
 * utilities the script uses. Nothing else from the host PATH is visible —
 * macOS ships /usr/bin/gem and /usr/bin/python3, and a test that "removes"
 * cargo by deleting its stub must not fall through to a real cargo and a real
 * `cargo publish`. Each test asserts the dropped tool really is unresolvable
 * before it runs the script.
 *
 * What this proves: with any one (or several) of cargo / twine / gem /
 * `python3 -m build` unavailable, publish-all.sh exits non-zero, names every
 * missing tool, and issues no build and no publish/upload/push command at all;
 * the operator can consciously drop a tier with `--skip <tier>`, which is
 * announced and still publishes the rest; an unknown tier is rejected; a
 * prerelease version passes a non-`latest` dist-tag to `pnpm -r publish`
 * (derived from the prerelease identifier, `next` when none can be derived)
 * and a stable version passes none.
 *
 * What it does not prove: anything about the real registries or their
 * credentials (only npm has an offline credential check, `npm whoami`; cargo,
 * PyPI and RubyGems credentials are not probed), that `pnpm -r publish
 * --tag rc` sets the dist-tag on a real registry, or anything about
 * release.sh / bump-version.sh (F-0088, F-0086) or Java publishing (no
 * maven-publish configuration exists; still open).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const which = (t: string): string =>
  execFileSync('/bin/bash', ['--noprofile', '--norc', '-c', `command -v ${t}`], { encoding: 'utf8' }).trim();
const realGit = which('git');
const UTILS = ['bash', 'grep', 'sed', 'head', 'dirname', 'basename', 'rm', 'find', 'cat', 'env'];

// The directories publish-all.sh `cd`s into.
const PKG_DIRS = [
  'compilers/rust',
  'packages/runar-rs-macros',
  'packages/runar-rs',
  'packages/runar-py',
  'compilers/python',
  'packages/runar-rb',
];

const STUBS: Record<string, string> = {
  git: `#!/bin/sh\nexec "${realGit}" "$@"\n`,
  gem: `#!/bin/sh
printf 'gem %s\\n' "$*" >> "$STUB_LOG"
[ "$1" = "build" ] && : > runar-lang-stub.gem
exit 0
`,
  // python3 -m <module>: fails for any module listed in STUB_PY_MISSING, the
  // way a python3 without twine / build installed does.
  python3: `#!/bin/sh
printf 'python3 %s\\n' "$*" >> "$STUB_LOG"
if [ "$1" = "-m" ]; then
  for m in $STUB_PY_MISSING; do [ "$m" = "$2" ] && exit 1; done
fi
exit 0
`,
};
for (const t of ['pnpm', 'npm', 'cargo', 'twine', 'sleep']) {
  STUBS[t] = `#!/bin/sh\nprintf '${t} %s\\n' "$*" >> "$STUB_LOG"\nexit 0\n`;
}

const IRREVERSIBLE: Array<[string, RegExp]> = [
  ['build', /^pnpm run build/m],
  ['npm publish', /^pnpm -r publish\b/m],
  ['cargo publish', /^cargo publish\b/m],
  ['twine upload', /^twine upload\b/m],
  ['python -m twine upload', /^python3 -m twine upload\b/m],
  ['gem push', /^gem push\b/m],
];

let base: string;
let counter = 0;

function gitEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('GIT_')) delete env[k];
  return {
    ...env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CEILING_DIRECTORIES: base,
    GIT_AUTHOR_NAME: 'f0119',
    GIT_AUTHOR_EMAIL: 'f0119@example.invalid',
    GIT_COMMITTER_NAME: 'f0119',
    GIT_COMMITTER_EMAIL: 'f0119@example.invalid',
    ...extra,
  };
}

interface Opts {
  version: string;
  missing?: Array<'cargo' | 'twine' | 'gem' | 'build'>;
  args?: string[];
}

function publish(o: Opts): { status: number; out: string; log: string } {
  const dir = join(base, `r${counter++}`);
  const work = join(dir, 'work');
  const stubs = join(dir, 'stubs');
  const utils = join(dir, 'utils');
  const log = join(dir, 'stub.log');
  mkdirSync(join(work, 'scripts'), { recursive: true });
  mkdirSync(stubs);
  mkdirSync(utils);
  for (const d of PKG_DIRS) {
    mkdirSync(join(work, d), { recursive: true });
    writeFileSync(join(work, d, '.keep'), '');
  }
  writeFileSync(join(work, 'package.json'), `${JSON.stringify({ name: 'f0119', version: o.version }, null, 2)}\n`);
  copyFileSync(join(ROOT, 'scripts/publish-all.sh'), join(work, 'scripts/publish-all.sh'));
  const git = (...a: string[]) => execFileSync(realGit, a, { cwd: work, env: gitEnv(), encoding: 'utf8' });
  git('init', '-q', '-b', 'main');
  git('add', '-A');
  git('commit', '-q', '-m', 'base');
  git('tag', `v${o.version}`);

  const missing = o.missing ?? [];
  const pyMissing: string[] = [];
  for (const [name, body] of Object.entries(STUBS)) {
    if (missing.includes(name as 'cargo' | 'twine' | 'gem')) continue;
    writeFileSync(join(stubs, name), body);
    chmodSync(join(stubs, name), 0o755);
  }
  if (missing.includes('twine')) pyMissing.push('twine');
  if (missing.includes('build')) pyMissing.push('build');
  for (const u of UTILS) symlinkSync(which(u), join(utils, u));
  writeFileSync(log, '');

  const env = gitEnv({
    PATH: `${stubs}:${utils}`,
    STUB_LOG: log,
    STUB_PY_MISSING: pyMissing.join(' '),
  });
  // The hermetic PATH must really hide every tool this test drops.
  for (const t of missing.filter((m) => m !== 'build')) {
    const r = spawnSync(`${utils}/bash`, ['--noprofile', '--norc', '-c', `command -v ${t}`], { env });
    expect(r.status, `${t} still resolves under the test PATH`).not.toBe(0);
  }

  const res = spawnSync(`${utils}/bash`, [join(work, 'scripts/publish-all.sh'), ...(o.args ?? [])], {
    cwd: work,
    env,
    encoding: 'utf8',
    input: '123456\n',
  });
  return {
    status: res.status ?? 1,
    out: `${res.stdout ?? ''}${res.stderr ?? ''}`,
    log: readFileSync(log, 'utf8'),
  };
}

function expectNothingIrreversible(log: string, ctx: string): void {
  for (const [name, re] of IRREVERSIBLE) {
    expect(log, `${ctx}: ${name} was issued:\n${log}`).not.toMatch(re);
  }
}

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), 'f0119-'));
});

afterAll(() => {
  if (base) rmSync(base, { recursive: true, force: true });
});

describe('F-0119 (a): publish-all.sh fails closed on a missing publish tool', () => {
  const cases: Array<[Opts['missing'], RegExp[]]> = [
    [['cargo'], [/cargo/]],
    [['twine'], [/twine/]],
    [['gem'], [/gem/]],
    [['build'], [/python3 -m build/]],
    [['cargo', 'gem'], [/cargo/, /gem/]],
  ];
  for (const [missing, names] of cases) {
    it(`refuses, before building or publishing anything, with ${missing!.join(' + ')} missing`, () => {
      const res = publish({ version: '9.9.9', missing });
      expect(res.status, `publish-all.sh went ahead without ${missing!.join(', ')}:\n${res.out}\n${res.log}`).not.toBe(0);
      expectNothingIrreversible(res.log, `missing ${missing!.join(', ')}`);
      const at = res.out.search(/missing publish tools/i);
      expect(at, `no missing-tools refusal:\n${res.out}`).toBeGreaterThanOrEqual(0);
      const refusal = res.out.slice(at);
      for (const n of names) expect(refusal, `the refusal does not name ${n}:\n${res.out}`).toMatch(n);
      expect(res.out, 'the refusal must name the opt-out').toMatch(/--skip/);
    });
  }

  it('positive control: every tool present publishes all four registries', () => {
    const res = publish({ version: '9.9.9' });
    expect(res.status, res.out).toBe(0);
    for (const re of [/^pnpm -r publish\b/m, /^cargo publish\b/m, /^twine upload\b/m, /^gem push\b/m]) {
      expect(res.log).toMatch(re);
    }
  });

  it('--skip <tier> is the conscious opt-out: the tier is dropped loudly and the rest publish', () => {
    const res = publish({ version: '9.9.9', missing: ['twine'], args: ['--skip', 'python'] });
    expect(res.status, res.out).toBe(0);
    expect(res.log).toMatch(/^pnpm -r publish\b/m);
    expect(res.log).toMatch(/^cargo publish\b/m);
    expect(res.log).toMatch(/^gem push\b/m);
    expect(res.log).not.toMatch(/twine upload/);
    expect(res.out).toMatch(/Python.*SKIPPED/i);
  });

  it('--skip accepts several tiers', () => {
    const res = publish({ version: '9.9.9', missing: ['cargo', 'gem'], args: ['--skip', 'rust', '--skip', 'ruby'] });
    expect(res.status, res.out).toBe(0);
    expect(res.log).toMatch(/^pnpm -r publish\b/m);
    expect(res.log).not.toMatch(/^cargo /m);
    expect(res.log).not.toMatch(/^gem /m);
  });

  it('rejects an unknown --skip tier and a bare --skip before doing anything', () => {
    for (const args of [['--skip', 'bogus'], ['--skip']]) {
      const res = publish({ version: '9.9.9', args });
      expect(res.status, `accepted ${args.join(' ')}:\n${res.out}`).not.toBe(0);
      expectNothingIrreversible(res.log, args.join(' '));
    }
  });
});

describe('F-0119 (b): a prerelease does not become the npm `latest` dist-tag', () => {
  const npmLine = (log: string): string => log.split('\n').find((l) => /^pnpm -r publish\b/.test(l)) ?? '';

  for (const [version, tag] of [
    ['9.9.9-rc.1', 'rc'],
    ['9.9.9-beta', 'beta'],
    ['9.9.9-alpha.2+build.7', 'alpha'],
    ['9.9.9-1', 'next'],
  ] as const) {
    it(`${version} publishes with --tag ${tag}`, () => {
      const res = publish({ version });
      expect(res.status, res.out).toBe(0);
      const line = npmLine(res.log);
      expect(line, `no npm publish:\n${res.log}`).not.toBe('');
      expect(line).toMatch(new RegExp(`(^| )--tag ${tag}( |$)`));
    });
  }

  it('a stable version passes no --tag (npm keeps `latest`)', () => {
    const res = publish({ version: '9.9.9' });
    expect(res.status, res.out).toBe(0);
    const line = npmLine(res.log);
    expect(line).not.toBe('');
    expect(line).not.toMatch(/--tag/);
  });

  it('build metadata alone is not a prerelease', () => {
    const res = publish({ version: '9.9.9+build.7' });
    expect(res.status, res.out).toBe(0);
    expect(npmLine(res.log)).not.toMatch(/--tag/);
  });

  it('the --dry-run plan shows the dist-tag too', () => {
    const res = publish({ version: '9.9.9-rc.1', args: ['--dry-run'] });
    expect(res.status, res.out).toBe(0);
    expect(res.out).toMatch(/\[dry-run\].*pnpm -r publish --access public.*--tag rc/);
    // The pre-flight may probe tool versions (`python3 -m build --version`);
    // it must not build, publish or upload.
    expectNothingIrreversible(res.log, 'dry run');
    expect(res.log, 'dry run invoked pnpm').not.toMatch(/^pnpm /m);
  });
});
