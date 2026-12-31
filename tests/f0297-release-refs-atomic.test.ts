/**
 * F-0297 (CX-BUG-016): release.sh pushed the branch and the release tags in two
 * separate pushes, so a rejected tag left the remote with the version bump but
 * not its tags; and a second run stopped at bump-version.sh's equal-version
 * guard, so a half-finished release could not be completed.
 *
 * Method: a BARE temp repo is the remote, with an `update` hook that rejects a
 * chosen ref; a temp clone runs the real release.sh from this tree. `git push`
 * is executed for real, but the git stub first refuses any push URL outside the
 * temp directory. bump-version.sh is a stub with the real one's contract
 * (rewrite, commit, tag v<version>); f0088-release-integrity.test.ts runs the
 * real one. Publish tools are stubs that only log.
 *
 * Proves: branch and tags land together or not at all; the push goes to the
 * branch's own upstream, not a literal `origin`; the same command completes a
 * release that stopped after the bump, after a rejected push, or after a legacy
 * branch-only push; and a tag that names another commit, locally or only on the
 * remote, or a HEAD that is not the bump commit, is refused with no new ref;
 * so is a tag moved while the gates run, or one whose remote tag object differs.
 * Does not prove: GitHub's own atomic-push behaviour, or anything about the
 * registries.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const realGit = execFileSync('bash', ['-c', 'command -v git'], { encoding: 'utf8' }).trim();
const V = '9.9.9';
const TAGS = [`compilers/go/v${V}`, `packages/runar-go/v${V}`, `v${V}`];
const SUBJECT = 'chore: bump all compiler and package versions to';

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
    GIT_AUTHOR_NAME: 'f0297',
    GIT_AUTHOR_EMAIL: 'f0297@example.invalid',
    GIT_COMMITTER_NAME: 'f0297',
    GIT_COMMITTER_EMAIL: 'f0297@example.invalid',
    ...extra,
  };
}
const git = (cwd: string, ...a: string[]): string =>
  execFileSync(realGit, a, { cwd, env: gitEnv(), encoding: 'utf8', stdio: 'pipe' }).trim();

const BUMP = `#!/usr/bin/env bash
set -e
printf 'bump %s\\n' "$1" >> "$STUB_LOG"
grep -q "\\"$1\\"" package.json && { echo "Already at version $1"; exit 1; }
printf '{\\n  "name": "f0297",\\n  "version": "%s"\\n}\\n' "$1" > package.json
git add -u
git commit -q -m "${SUBJECT} $1"
[ -z "$BUMP_DIES_BEFORE_TAG" ] || exit 1
git tag "v$1"
`;

class Repo {
  readonly dir = join(base, `r${counter++}`);
  readonly remote = join(this.dir, 'remote.git');
  readonly work = join(this.dir, 'work');
  readonly log = join(this.dir, 'stub.log');
  readonly baseCommit: string;

  constructor(remoteName = 'origin') {
    const seed = join(this.dir, 'seed');
    const stubs = join(this.dir, 'stubs');
    mkdirSync(join(seed, 'scripts'), { recursive: true });
    mkdirSync(stubs);
    for (const d of ['compilers/rust', 'packages/runar-rs-macros', 'packages/runar-rs', 'packages/runar-py', 'compilers/python', 'packages/runar-rb']) {
      mkdirSync(join(seed, d), { recursive: true });
      writeFileSync(join(seed, d, '.keep'), '');
    }
    writeFileSync(join(seed, '.gitignore'), '*.gem\n');
    writeFileSync(join(seed, 'package.json'), '{\n  "name": "f0297",\n  "version": "1.0.0"\n}\n');
    for (const s of ['release.sh', 'publish-all.sh']) copyFileSync(join(ROOT, 'scripts', s), join(seed, 'scripts', s));
    writeFileSync(join(seed, 'scripts/bump-version.sh'), BUMP);
    for (const s of ['release.sh', 'publish-all.sh', 'bump-version.sh']) chmodSync(join(seed, 'scripts', s), 0o755);
    git(seed, 'init', '-q', '-b', 'main');
    git(seed, 'add', '-A');
    git(seed, 'commit', '-q', '-m', 'base');
    git(this.dir, 'clone', '-q', '--bare', seed, this.remote);
    git(this.dir, 'clone', '-q', '-o', remoteName, this.remote, this.work);
    this.baseCommit = git(this.work, 'rev-parse', 'HEAD');
    expect(git(this.work, 'remote', 'get-url', '--push', remoteName)).toBe(this.remote);

    const stub = (name: string, body: string): void => {
      writeFileSync(join(stubs, name), `#!/bin/sh\nprintf '${name} %s\\n' "$*" >> "$STUB_LOG"\n${body}`);
      chmodSync(join(stubs, name), 0o755);
    };
    // A push only ever runs when every configured push URL is in the temp dir.
    stub(
      'git',
      `[ "$1" = "-C" ] && sub="$3" || sub="$1"
if [ "$sub" = "push" ]; then
  for r in $("${realGit}" remote); do
    case "$("${realGit}" remote get-url --push "$r")" in "${base}"/*) ;; *) echo "refusing a push outside ${base}" >&2; exit 97 ;; esac
  done
fi
exec "${realGit}" "$@"
`,
    );
    for (const t of ['pnpm', 'npm', 'cargo', 'twine', 'python3', 'sleep', 'node']) stub(t, 'exit 0\n');
    stub('gem', '[ "$1" = "build" ] && : > runar-stub.gem\nexit 0\n');
    writeFileSync(this.log, '');
  }

  /** Make the remote reject updates to `ref`; undefined accepts everything again. */
  reject(ref?: string): void {
    const hook = join(this.remote, 'hooks/update');
    mkdirSync(join(this.remote, 'hooks'), { recursive: true });
    writeFileSync(hook, `#!/bin/sh\n[ "$1" = "${ref ?? 'none'}" ] && exit 1\nexit 0\n`);
    chmodSync(hook, 0o755);
  }

  release(args: string[] = ['--skip-tests', V], extra: NodeJS.ProcessEnv = {}) {
    writeFileSync(this.log, '');
    const res = spawnSync('bash', [join(this.work, 'scripts/release.sh'), ...args], {
      cwd: this.work,
      env: gitEnv({ PATH: `${join(this.dir, 'stubs')}:${process.env.PATH}`, STUB_LOG: this.log, RUNAR_RELEASE_REVIEWER: 'gh:release-tester', ...extra }),
      encoding: 'utf8',
      input: '123456\n',
    });
    return { status: res.status ?? 1, out: `${res.stdout}${res.stderr}`, log: readFileSync(this.log, 'utf8') };
  }

  /** The bump commit as bump-version.sh leaves it, without its tag. */
  bumpCommit(): string {
    writeFileSync(join(this.work, 'package.json'), `{\n  "name": "f0297",\n  "version": "${V}"\n}\n`);
    git(this.work, 'commit', '-q', '-am', `${SUBJECT} ${V}`);
    return this.head();
  }

  head = (): string => git(this.work, 'rev-parse', 'HEAD');
  /** "<sha> <ref>" for every ref on the remote. */
  remoteRefs = (): string[] => git(this.remote, 'for-each-ref', '--format=%(objectname) %(refname)').split('\n').sort();
  released = (sha: string): string[] => [`${sha} refs/heads/main`, ...TAGS.map((t) => `${sha} refs/tags/${t}`)].sort();
}

const PUBLISHED = /^pnpm -r publish\b/m;

beforeAll(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'f0297-')));
});
afterAll(() => {
  if (base) rmSync(base, { recursive: true, force: true });
});

describe('F-0297: the release refs land together or not at all', () => {
  for (const ref of [...TAGS.map((t) => `refs/tags/${t}`), 'refs/heads/main']) {
    it(`a remote that rejects ${ref} keeps every ref at its original state`, () => {
      const r = new Repo();
      const before = r.remoteRefs();
      r.reject(ref);
      const res = r.release();
      expect(res.status, res.out).not.toBe(0);
      expect(res.log, 'never reached the push').toMatch(/^git push\b/m);
      expect(r.remoteRefs()).toEqual(before);
      expect(res.log).not.toMatch(PUBLISHED);
    });
  }

  it('positive control: branch and all three tags land on the bump commit, then it publishes', () => {
    const r = new Repo();
    const res = r.release();
    expect(res.status, res.out).toBe(0);
    expect(r.head()).not.toBe(r.baseCommit);
    expect(r.remoteRefs()).toEqual(r.released(r.head()));
    expect(res.log).toMatch(PUBLISHED);
  });

  it("pushes to the branch's own remote, whatever its name", () => {
    const r = new Repo('upstream');
    const res = r.release();
    expect(res.status, res.out).toBe(0);
    expect(r.remoteRefs()).toEqual(r.released(r.head()));
  });
});

describe('F-0297: the same command completes a half-finished release', () => {
  it('after a rejected push', () => {
    const r = new Repo();
    r.reject(`refs/tags/${TAGS[0]}`);
    const first = r.release();
    expect(first.status).not.toBe(0);
    expect(first.out, 'the failure must say how to finish').toMatch(/again/);
    const bump = r.head();
    r.reject();
    const res = r.release();
    expect(res.status, res.out).toBe(0);
    expect(r.head(), 'a second bump commit was made').toBe(bump);
    expect(res.log).not.toMatch(/^bump /m);
    expect(r.remoteRefs()).toEqual(r.released(bump));
    expect(res.log).toMatch(PUBLISHED);
  });

  it('after the bump was committed but no tag was created', () => {
    const r = new Repo();
    expect(r.release(undefined, { BUMP_DIES_BEFORE_TAG: '1' }).status).not.toBe(0);
    const bump = r.head();
    expect(bump).not.toBe(r.baseCommit);
    expect(git(r.work, 'tag', '-l')).toBe('');
    const res = r.release();
    expect(res.status, res.out).toBe(0);
    expect(r.remoteRefs()).toEqual(r.released(bump));
  });

  it('after a branch-only push (the state the old two-step push left)', () => {
    const r = new Repo();
    const bump = r.bumpCommit();
    git(r.work, 'tag', `v${V}`);
    git(r.work, 'push', '-q', 'origin', 'main');
    const res = r.release();
    expect(res.status, res.out).toBe(0);
    expect(r.remoteRefs()).toEqual(r.released(bump));
  });

  it('after everything was pushed and only the publish failed', () => {
    const r = new Repo();
    expect(r.release().status).toBe(0);
    const refs = r.remoteRefs();
    const res = r.release();
    expect(res.status, res.out).toBe(0);
    expect(r.remoteRefs()).toEqual(refs);
    expect(res.log).toMatch(PUBLISHED);
  });
});

describe('F-0297: a retry is refused unless every existing ref is this release', () => {
  const refuses = (r: Repo, reason: RegExp): void => {
    const refs = r.remoteRefs();
    const head = r.head();
    const res = r.release();
    expect(res.status, res.out).not.toBe(0);
    expect(res.out).toMatch(reason);
    expect(res.log).not.toMatch(/^(bump |git push|git tag \S|pnpm )/m);
    expect(r.remoteRefs()).toEqual(refs);
    expect(r.head()).toBe(head);
  };

  it('a local release tag names another commit', () => {
    const r = new Repo();
    git(r.work, 'tag', TAGS[0]!);
    r.bumpCommit();
    refuses(r, /tag compilers\/go\/v9\.9\.9 .*not HEAD/);
  });

  it('a tag that exists only on the remote names another commit', () => {
    const r = new Repo();
    git(r.remote, 'tag', TAGS[2]!, r.baseCommit);
    r.bumpCommit();
    // fetch would auto-follow the tag; keep it remote-only.
    git(r.work, 'config', 'remote.origin.tagOpt', '--no-tags');
    refuses(r, /tag v9\.9\.9 .*not HEAD/);
  });

  it('a first attempt whose tag exists only on the remote', () => {
    const r = new Repo();
    git(r.remote, 'tag', TAGS[1]!, r.baseCommit);
    git(r.work, 'config', 'remote.origin.tagOpt', '--no-tags');
    refuses(r, /tag packages\/runar-go\/v9\.9\.9 already exists/);
  });

  it('HEAD is at the target version but is not the bump commit', () => {
    const r = new Repo();
    r.bumpCommit();
    writeFileSync(join(r.work, 'extra.txt'), 'unreviewed\n');
    git(r.work, 'add', '-A');
    git(r.work, 'commit', '-q', '-m', 'unreviewed work on top');
    refuses(r, /not the version-bump commit/);
  });

  it('an unpushed commit sits under the bump commit', () => {
    const r = new Repo();
    writeFileSync(join(r.work, 'extra.txt'), 'unreviewed\n');
    git(r.work, 'add', '-A');
    git(r.work, 'commit', '-q', '-m', 'unreviewed work');
    r.bumpCommit();
    refuses(r, /upstream/);
  });

  it('the tree is dirty', () => {
    const r = new Repo();
    r.bumpCommit();
    writeFileSync(join(r.work, 'stray.txt'), 'x\n');
    refuses(r, /not clean/);
  });

  it('the branch has two push URLs, which one push cannot update atomically', () => {
    const r = new Repo();
    git(r.work, 'remote', 'set-url', '--add', '--push', 'origin', r.remote);
    git(r.work, 'remote', 'set-url', '--add', '--push', 'origin', join(r.dir, 'seed'));
    refuses(r, /more than one push URL/);
  });
});

it('the upstream moving while the gates run stops the release before the bump', () => {
  const r = new Repo();
  // `pnpm run build` is the first gate that runs after Step 0.
  const other = join(r.dir, 'other');
  git(r.dir, 'clone', '-q', r.remote, other);
  git(other, 'commit', '-q', '--allow-empty', '-m', 'landed meanwhile');
  writeFileSync(join(r.dir, 'stubs/pnpm'), `#!/bin/sh\nprintf 'pnpm %s\\n' "$*" >> "$STUB_LOG"\ncd "${other}" && "${realGit}" push -q origin main\n`);
  const res = r.release();
  expect(res.status, res.out).not.toBe(0);
  expect(res.log).not.toMatch(/^(bump |git push|git tag \S)/m);
  expect(r.head(), 'a local release commit was left behind').toBe(r.baseCommit);
});

for (const tag of TAGS) {
  it(`a resumed release stops when ${tag} is moved off HEAD while the gates run`, () => {
    const r = new Repo();
    r.bumpCommit();
    for (const t of TAGS) git(r.work, 'tag', t);
    const refs = r.remoteRefs();
    writeFileSync(
      join(r.dir, 'stubs/pnpm'),
      `#!/bin/sh\nprintf 'pnpm %s\\n' "$*" >> "$STUB_LOG"\n"${realGit}" tag -f "${tag}" "${r.baseCommit}"\n`,
    );
    const res = r.release();
    expect(git(r.work, 'rev-parse', tag), 'the stub did not move the tag').toBe(r.baseCommit);
    expect(res.status, res.out).not.toBe(0);
    expect(res.out).toContain(`tag ${tag} no longer names HEAD`);
    expect(res.log).not.toMatch(/^git push/m);
    expect(res.log).not.toMatch(PUBLISHED);
    expect(r.remoteRefs()).toEqual(refs);
  });
}

describe('F-0297: a remote release tag on HEAD that is a different tag object', () => {
  // Pushing over it is rejected every time, so "run it again" would loop.
  for (const local of ['no local tag', 'a lightweight local tag']) {
    it(`annotated on the remote, ${local}: refused at Step 0, and the printed command fixes it`, () => {
      const r = new Repo();
      const bump = r.bumpCommit();
      git(r.work, 'push', '-q', 'origin', 'main');
      git(r.remote, 'tag', '-a', '-m', 'signed off', `v${V}`, bump);
      git(r.work, 'config', 'remote.origin.tagOpt', '--no-tags');
      if (local !== 'no local tag') git(r.work, 'tag', `v${V}`);
      const refs = r.remoteRefs();

      const res = r.release();
      expect(res.status, res.out).not.toBe(0);
      expect(res.log).not.toMatch(/^(git push|git tag \S|pnpm )/m);
      expect(r.remoteRefs()).toEqual(refs);
      const fix = res.out.match(/^\s+git (fetch --force origin refs\/tags\/\S+)$/m);
      expect(fix, `no fetch command in:\n${res.out}`).not.toBeNull();

      git(r.work, ...fix![1]!.split(' '));
      const again = r.release();
      expect(again.status, again.out).toBe(0);
      const after = r.remoteRefs();
      for (const ref of refs) expect(after, 'an existing remote ref changed').toContain(ref);
      expect(after).toHaveLength(4);
    });
  }
});

it('a --dry-run plan of a resume does not claim that a stale local tag is on HEAD', () => {
  const r = new Repo();
  git(r.work, 'tag', `v${V}`);
  r.bumpCommit();
  const res = r.release(['--dry-run', '--skip-tests', V]);
  expect(res.status, res.out).toBe(0);
  expect(res.out).toContain(`[dry-run] git tag v${V}`);
  expect(res.out).not.toMatch(/already exists on HEAD/);
});

it('release.sh recognises exactly the commit subject bump-version.sh writes', () => {
  const bump = readFileSync(join(ROOT, 'scripts/bump-version.sh'), 'utf8');
  const release = readFileSync(join(ROOT, 'scripts/release.sh'), 'utf8');
  expect(bump).toContain(`commit -m "${SUBJECT} $NEW"`);
  expect(release).toContain(`"${SUBJECT} $new"`);
});
