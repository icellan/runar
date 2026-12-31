/**
 * F-0299 (CX-BUG-019): a "duplicate version" phrase anywhere in a batch's output
 * made publish-all.sh treat the whole failed batch as published.
 *
 * `pnpm -r publish` stops at the first package that fails, and one
 * `twine upload dist/*` covers the sdist and the wheel, so a duplicate could
 * hide packages that were never uploaded, or a second file that failed for
 * another reason. The script still printed the tier's success line.
 *
 * npm: pnpm (9.15.0, pinned in package.json) asks the registry about every
 * package first and skips those already published, so a re-run of a finished
 * batch exits 0 by itself. Any failure of the batch is now fatal. The stub
 * below models that: exit 0 is the already-published case.
 * PyPI: one upload per file, so "already exists" can only be about that file.
 *
 * Method: a tagged throwaway repo, and stubs for every publish tool. The twine
 * stub answers per file and, like the real one, stops at the first failure.
 *
 * Proves: one duplicate plus one failure, in either order, exits non-zero with
 * no success line for that tier and no later tier; a batch that was already
 * complete still passes.
 * Does not prove: the wording of the real registries, or that a file already on
 * PyPI has the same content as the one built now.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const realGit = execFileSync('bash', ['-c', 'command -v git'], { encoding: 'utf8' }).trim();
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
    GIT_AUTHOR_NAME: 'f0299',
    GIT_AUTHOR_EMAIL: 'f0299@example.invalid',
    GIT_COMMITTER_NAME: 'f0299',
    GIT_COMMITTER_EMAIL: 'f0299@example.invalid',
    ...extra,
  };
}

/** Per dist file suffix: what the registry answers. Default: accepted. */
type Pypi = Partial<Record<'whl' | 'gz', 'duplicate' | 'forbidden'>>;

function publish(o: { npm?: string; pypi?: Pypi } = {}) {
  const dir = join(base, `r${counter++}`);
  const work = join(dir, 'work');
  const stubs = join(dir, 'stubs');
  const log = join(dir, 'stub.log');
  mkdirSync(join(work, 'scripts'), { recursive: true });
  mkdirSync(stubs);
  for (const d of ['compilers/rust', 'packages/runar-rs-macros', 'packages/runar-rs', 'packages/runar-py', 'compilers/python', 'packages/runar-rb']) {
    mkdirSync(join(work, d), { recursive: true });
    writeFileSync(join(work, d, '.keep'), '');
  }
  writeFileSync(join(work, 'package.json'), '{\n  "name": "f0299",\n  "version": "9.9.9"\n}\n');
  copyFileSync(join(ROOT, 'scripts/publish-all.sh'), join(work, 'scripts/publish-all.sh'));
  const git = (...a: string[]) => execFileSync(realGit, a, { cwd: work, env: gitEnv() });
  git('init', '-q', '-b', 'main');
  git('add', '-A');
  git('commit', '-q', '-m', 'base');
  git('tag', 'v9.9.9');

  const stub = (name: string, body: string): void => {
    writeFileSync(join(stubs, name), `#!/bin/sh\nprintf '${name} %s\\n' "$*" >> "$STUB_LOG"\n${body}\nexit 0\n`);
    chmodSync(join(stubs, name), 0o755);
  };
  stub('pnpm', `[ "$1" = "-r" ] && { ${o.npm ?? ':'}; }`);
  for (const t of ['npm', 'cargo', 'sleep']) stub(t, '');
  stub('python3', 'if [ "$2" = "build" ] && [ -z "$3" ]; then mkdir -p dist; : > dist/pkg-9.9.9-py3-none-any.whl; : > dist/pkg-9.9.9.tar.gz; fi');
  const answer = (a?: string): string =>
    a === 'duplicate'
      ? 'echo "ERROR HTTPError: 400 File already exists (\'$f\')"; exit 1'
      : a === 'forbidden'
        ? 'echo "ERROR HTTPError: 403 Invalid or non-existent authentication information ($f)"; exit 1'
        : 'echo "Uploading $f"';
  stub('twine', `[ "$1" = "upload" ] || exit 0
shift
for f in "$@"; do case "$f" in
  *.whl) ${answer(o.pypi?.whl)} ;;
  *.gz) ${answer(o.pypi?.gz)} ;;
  *) echo "unexpected argument $f"; exit 2 ;;
esac; done`);
  stub('gem', '[ "$1" = "build" ] && : > runar-stub.gem');
  writeFileSync(log, '');
  const res = spawnSync('bash', [join(work, 'scripts/publish-all.sh')], {
    cwd: work,
    env: gitEnv({ PATH: `${stubs}:${process.env.PATH}`, STUB_LOG: log }),
    encoding: 'utf8',
    input: '123456\n',
  });
  return { status: res.status ?? 1, out: `${res.stdout}${res.stderr}`, log: readFileSync(log, 'utf8') };
}

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), 'f0299-'));
});
afterAll(() => {
  if (base) rmSync(base, { recursive: true, force: true });
});

const NPM_DUP = 'echo "npm error You cannot publish over the previously published versions: 9.9.9."';

describe('F-0299: npm', () => {
  for (const [name, npm] of [
    ['one duplicate and one failed package', `${NPM_DUP}; echo "npm error code E403 runar-sdk"; exit 1`],
    ['a duplicate that stopped the batch before the remaining packages', `${NPM_DUP}; exit 1`],
  ] as const) {
    it(`${name}: fails, claims nothing, publishes no later tier`, () => {
      const r = publish({ npm });
      expect(r.status, r.out).not.toBe(0);
      expect(r.out).not.toMatch(/npm packages published/);
      expect(r.out).not.toMatch(/All done/);
      expect(r.out, 'the registry error must be shown').toMatch(/previously published/);
      expect(r.log).not.toMatch(/^(cargo publish|twine upload|gem push)/m);
    });
  }

  it('control: a re-run with every package already published continues', () => {
    const r = publish({ npm: 'echo "There are no new packages that should be published"' });
    expect(r.status, r.out).toBe(0);
    expect(r.out).toMatch(/✓ npm packages published/);
    expect(r.out).toMatch(/All done/);
  });
});

describe('F-0299: PyPI', () => {
  for (const pypi of [
    { whl: 'duplicate', gz: 'forbidden' },
    { whl: 'forbidden', gz: 'duplicate' },
  ] as Pypi[]) {
    it(`wheel ${pypi.whl}, sdist ${pypi.gz}: fails and claims nothing`, () => {
      const r = publish({ pypi });
      expect(r.status, r.out).not.toBe(0);
      expect(r.out).not.toMatch(/Python packages published/);
      expect(r.out).not.toMatch(/All done/);
      expect(r.out, 'the real error must be shown').toMatch(/403 Invalid/);
      expect(r.log).not.toMatch(/^gem push/m);
    });
  }

  it('a duplicate wheel does not stop the sdist from being uploaded', () => {
    const r = publish({ pypi: { whl: 'duplicate' } });
    expect(r.status, r.out).toBe(0);
    expect(r.out.match(/Uploading \S*\.tar\.gz/g), r.out).toHaveLength(2);
  });

  it('control: a re-run with every file already uploaded continues', () => {
    const r = publish({ pypi: { whl: 'duplicate', gz: 'duplicate' } });
    expect(r.status, r.out).toBe(0);
    expect(r.out).toMatch(/✓ Python packages published/);
    expect(r.log).toMatch(/^gem push/m);
  });

  it('uploads each distribution file of both packages in its own call', () => {
    const r = publish();
    expect(r.status, r.out).toBe(0);
    const uploads = r.log.split('\n').filter((l) => l.startsWith('twine upload '));
    expect(uploads).toHaveLength(4);
    for (const u of uploads) expect(u.split(' ')).toHaveLength(3);
  });
});
