/**
 * F-0827 (CX-BUG-024): scripts/dev/warm-worktree.sh `claim`.
 *
 *   - It created the pool lock first, then ran `git switch -q -C <branch> <base>`
 *     and the incremental build. Either step failing exited under `set -e` with
 *     the lock still present, so the worktree was stranded: not claimed by
 *     anyone, yet never offered again.
 *   - `switch -C` silently RESET an existing branch to the base, discarding its
 *     commits, although `claim` is documented as taking a *new* branch.
 *   - `build` was called from an `if`, where `set -e` is off, so only its last
 *     step's status would have counted.
 *
 * Everything runs in a throwaway origin + clone + warm worktree under the OS
 * temp dir, with stub `pnpm`/`npm`/... on PATH. No real repo, remote or tag is
 * touched.
 *
 * Proves: a failed build or branch creation releases the lock, leaves a clean
 * checkout resting on the base, keeps an existing branch intact, records a
 * dirty checkout instead of discarding it, and the next claim succeeds.
 * Does not prove: the real build commands (all stubbed) or `add`/`release`.
 */
import { describe, it, expect, beforeEach, afterAll } from 'vitest';
import { spawnSync, execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const SCRIPT = resolve(__dirname, '..', 'scripts/dev/warm-worktree.sh');
const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
};

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } }).trim();
}

interface Pool {
  main: string;
  warm: string;
  stubs: string;
}

function makePool(): Pool {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'f0827-')));
  made.push(base);
  const origin = join(base, 'origin.git');
  const main = join(base, 'main');
  execFileSync('git', ['init', '-q', '--bare', '-b', 'main', origin]);
  execFileSync('git', ['clone', '-q', origin, main], { env: { ...process.env, ...GIT_ENV } });
  git(main, 'checkout', '-q', '-b', 'main');
  writeFileSync(join(main, 'tracked.txt'), 'base\n');
  git(main, 'add', 'tracked.txt');
  git(main, 'commit', '-q', '-m', 'base');
  git(main, 'push', '-q', 'origin', 'main');
  const warm = join(main, '.worktrees', 'warm-1');
  git(main, 'worktree', 'add', '-q', '--detach', warm, 'origin/main');
  const stubs = join(base, 'stubs');
  mkdirSync(stubs);
  return { main, warm, stubs };
}

function stub(p: Pool, name: string, body: string): void {
  const f = join(p.stubs, name);
  writeFileSync(f, `#!/bin/sh\n${body}\n`);
  chmodSync(f, 0o755);
}

function claim(p: Pool, branch: string, env: Record<string, string> = {}) {
  const res = spawnSync('bash', [SCRIPT, 'claim', branch], {
    cwd: p.main,
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV, PATH: `${p.stubs}:${process.env.PATH}`, ...env },
  });
  return { status: res.status, stdout: res.stdout ?? '', out: `${res.stdout ?? ''}${res.stderr ?? ''}` };
}

const lockDir = (p: Pool) => join(p.main, '.git', 'warm-locks', 'warm-1');

describe('F-0827: warm-worktree.sh claim does not strand its lock', () => {
  let p: Pool;
  beforeEach(() => {
    p = makePool();
  });

  it('control: a claim whose build succeeds returns the worktree and holds the lock', () => {
    stub(p, 'pnpm', 'exit 0');
    for (const t of ['npm', 'go', 'cargo', 'zig']) stub(p, t, 'exit 0');
    const javaGradlew = join(p.warm, 'compilers/java');
    mkdirSync(javaGradlew, { recursive: true });
    writeFileSync(join(javaGradlew, 'gradlew'), '#!/bin/sh\nexit 0\n');
    chmodSync(join(javaGradlew, 'gradlew'), 0o755);
    mkdirSync(join(p.warm, 'conformance'), { recursive: true });
    for (const d of ['compilers/go', 'compilers/rust', 'compilers/zig']) mkdirSync(join(p.warm, d), { recursive: true });
    // untracked scaffolding above would make the tree dirty; ignore it
    writeFileSync(join(p.main, '.git', 'info', 'exclude'), '/compilers/\n/conformance/\n');
    const r = claim(p, 'feature/a');
    expect(r.status, r.out).toBe(0);
    expect(r.stdout.trim()).toBe(p.warm);
    expect(existsSync(lockDir(p))).toBe(true);
    expect(git(p.warm, 'rev-parse', '--abbrev-ref', 'HEAD')).toBe('feature/a');
  });

  it('a failing build releases the lock, restores the base, and the next branch can claim it', () => {
    stub(p, 'pnpm', 'echo "pnpm: boom" >&2; exit 1');
    const failed = claim(p, 'feature/a');
    expect(failed.status, failed.out).not.toBe(0);
    expect(existsSync(lockDir(p)), `lock stranded after a failed build:\n${failed.out}`).toBe(false);
    expect(git(p.warm, 'status', '--porcelain')).toBe('');
    expect(git(p.warm, 'rev-parse', '--abbrev-ref', 'HEAD'), 'checkout was left on the failed branch').toBe('HEAD');
    expect(git(p.main, 'branch', '--list', 'feature/a'), 'the half-claimed branch was left behind').toBe('');

    const next = claim(p, 'feature/b', { WARM_NO_BUILD: '1' });
    expect(next.status, next.out).toBe(0);
    expect(next.stdout.trim()).toBe(p.warm);
    expect(git(p.warm, 'rev-parse', '--abbrev-ref', 'HEAD')).toBe('feature/b');
  });

  it('a build that fails in its first step is not masked by a later step succeeding', () => {
    // pnpm is the first build step; npm/go/cargo/zig succeed. With `build`
    // called from an `if`, `set -e` is off and only the LAST step's status
    // would have counted.
    stub(p, 'pnpm', 'exit 1');
    for (const t of ['npm', 'go', 'cargo', 'zig']) stub(p, t, 'exit 0');
    const r = claim(p, 'feature/a');
    expect(r.status, `a failed first build step was ignored:\n${r.out}`).not.toBe(0);
  });

  it('refuses an existing branch instead of resetting it, and strands no lock', () => {
    git(p.main, 'checkout', '-q', '-b', 'taken');
    writeFileSync(join(p.main, 'tracked.txt'), 'taken work\n');
    git(p.main, 'commit', '-q', '-am', 'work on taken');
    const tip = git(p.main, 'rev-parse', 'taken');
    git(p.main, 'checkout', '-q', 'main');

    const r = claim(p, 'taken', { WARM_NO_BUILD: '1' });
    expect(r.status, r.out).not.toBe(0);
    expect(r.out).toMatch(/taken/);
    expect(git(p.main, 'rev-parse', 'taken'), 'switch -C reset the existing branch').toBe(tip);
    expect(existsSync(lockDir(p))).toBe(false);
    expect(git(p.warm, 'status', '--porcelain')).toBe('');
  });

  it('records a checkout the failed build left dirty instead of discarding it, and frees the lock', () => {
    stub(p, 'pnpm', 'echo changed > tracked.txt; exit 1');
    const failed = claim(p, 'feature/a');
    expect(failed.status).not.toBe(0);
    expect(existsSync(lockDir(p))).toBe(false);
    expect(readFileSync(join(p.warm, 'tracked.txt'), 'utf8'), 'dirty work was discarded').toBe('changed\n');
    const log = join(p.main, '.git', 'warm-locks', 'failed-claims.log');
    expect(existsSync(log)).toBe(true);
    expect(readFileSync(log, 'utf8')).toMatch(/warm-1.*feature\/a/s);

    // Once the operator restores the checkout, the next branch can claim it.
    git(p.warm, 'checkout', '-q', '--', 'tracked.txt');
    git(p.warm, 'switch', '-q', '--detach', 'origin/main');
    git(p.main, 'branch', '-q', '-D', 'feature/a');
    const next = claim(p, 'feature/b', { WARM_NO_BUILD: '1' });
    expect(next.status, next.out).toBe(0);
  });
});
