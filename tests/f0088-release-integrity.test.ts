/**
 * F-0088 — release integrity: the commit that is tagged and published must be
 * exactly the commit the operator checked out, plus the version bump, and
 * nothing else.
 *
 * Recorded defects (CL-GAP-035, CX-GAP-013, AG-BUG-057):
 *
 *   (a) scripts/release.sh never checked for a clean tree, the release branch
 *       or the upstream before committing, tagging, pushing and publishing.
 *   (b) scripts/bump-version.sh staged the release commit with `git add -A`,
 *       so any stray file (integration/.parallel-logs/*.pid, a previous
 *       release's .gem, conformance/sdk-vertical/.tmp/) or unrelated local
 *       edit was committed and tagged as part of the release.
 *   (c) scripts/publish-all.sh read the version from whatever was checked out
 *       and built/published it, with no check that the checkout IS the
 *       release tag.
 *   (d) the Ordinals sed in bump-version.sh used `\s`, which BSD sed (macOS,
 *       where `sed -i ''` makes this script run at all) does not understand,
 *       so packages/runar-rb/spec/sdk/ordinals_spec.rb never bumped.
 *
 * Method. Each test builds a throwaway git repository under the OS temp dir
 * holding the files bump-version.sh rewrites plus the three release scripts
 * from THIS working tree, clones it (so the clone has a real upstream without
 * anything ever being pushed), and runs the scripts there with a PATH of stub
 * binaries: `git` logs every call and forwards to real git except `push`
 * (logged only); cargo/pnpm/npm/npx/twine/gem/python3/sleep log and succeed.
 * Commits and tags are created ONLY inside those temp repos. Nothing here
 * touches this checkout's git state or any registry.
 *
 * On GNU sed (Linux CI) a `sed` shim drops the BSD `-i ''` suffix argument and
 * rewrites `\s` to a literal `s`, which is what BSD sed matches it as — so the
 * ordinals assertion means the same thing on both platforms. On macOS the
 * system BSD sed runs unshimmed.
 *
 * What this proves: for each of (a)-(d) the scripts refuse, or stage, exactly
 * as asserted, in a real git repo, and the refusals happen before any commit,
 * tag, push, build or publish command is issued; the positive controls show a
 * clean in-sync checkout still releases end to end (as far as the stubs).
 *
 * F-0086 (last describe): the bumped tree passes `--check` before it is staged,
 * and the provenance entries it re-pins carry the sign-off the operator gave.
 * `cargo update` and sdk-vertical/generate.ts are stubs that only move the version
 * strings, as the real ones do for a pure version bump.
 *
 * What it does not prove: anything about the real registries (all publish
 * tools are stubs), that the gates themselves pass, what the real compiler
 * generates, or that publish-all fails closed on a missing tool (CL-GAP-035
 * second half, not in this item).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const BUMP_SRC = readFileSync(join(ROOT, 'scripts/bump-version.sh'), 'utf8');
const OLD = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version as string;
const NEW = '9.9.9';
const REVIEWER = 'gh:release-tester';
const ALLOWLIST = 'conformance/golden-provenance-allowlist.json';

const realGit = execFileSync('bash', ['-c', 'command -v git'], { encoding: 'utf8' }).trim();
const realSed = execFileSync('bash', ['-c', 'command -v sed'], { encoding: 'utf8' }).trim();
const sedIsGnu = spawnSync(realSed, ['--version'], { encoding: 'utf8' }).status === 0;

let base: string; // temp root for everything below
let template: string; // file tree copied into every origin repo
let counter = 0;

/** Every file bump-version.sh names as `$ROOT/<path>`, reduced to what it reads/writes. */
function bumpPaths(): string[] {
  const out = new Set<string>(['package.json']);
  for (const m of BUMP_SRC.matchAll(/\$ROOT\/([A-Za-z0-9_./-]+)/g)) {
    const rel = m[1]!.replace(/\/+$/, '');
    const abs = join(ROOT, rel);
    if (!existsSync(abs)) continue;
    if (statSync(abs).isFile()) {
      out.add(rel);
    } else if (existsSync(join(abs, 'Cargo.lock'))) {
      out.add(`${rel}/Cargo.lock`); // RUST_LOCK_DIRS: sync_locks only touches the lock
    } else {
      // A directory bump walks with find (sdk-output tests) or --check reads.
      const walk = (d: string): void => {
        for (const e of readdirSync(join(ROOT, d), { withFileTypes: true })) {
          const r = `${d}/${e.name}`;
          if (e.isDirectory()) walk(r);
          else if (e.name.endsWith('.json')) out.add(r);
        }
      };
      walk(rel);
    }
  }
  return [...out];
}

const STUBS: Record<string, string> = {
  git: `#!/bin/sh
printf 'git %s\\n' "$*" >> "$STUB_LOG"
sub="$1"; [ "$sub" = "-C" ] && sub="$3"
[ "$sub" = "push" ] && exit 0
exec "${realGit}" "$@"
`,
  cargo: `#!/bin/sh
printf 'cargo %s\\n' "$*" >> "$STUB_LOG"
if [ "$1" = "update" ] && [ -f Cargo.lock ]; then
  echo '# stub cargo update' >> Cargo.lock
  [ -n "$STUB_STALE_LOCK" ] || perl -0pi -e 's/(name = "runar-compiler-rust"\nversion = ")[^"]*/\${1}$ENV{STUB_VERSION}/' Cargo.lock
fi
exit 0
`,
  npx: `#!/bin/sh
printf 'npx %s\n' "$*" >> "$STUB_LOG"
[ "$2" = "generate.ts" ] || exit 0
exec perl -pi -e 's/"version": "runar-v[^"]*"/"version": "runar-v$ENV{STUB_VERSION}"/; s/"compilerVersion": "[^"]*"/"compilerVersion": "$ENV{STUB_VERSION}"/; s/"contractName": "SlotBool"/"contractName": "Moved"/ if $ENV{STUB_COMPILER_CHANGED}' artifacts/*.json cases/*/input.json
`,
  gem: `#!/bin/sh
printf 'gem %s\\n' "$*" >> "$STUB_LOG"
[ "$1" = "build" ] && : > runar-lang-stub.gem
exit 0
`,
};
for (const t of ['pnpm', 'npm', 'twine', 'python3', 'sleep']) {
  STUBS[t] = `#!/bin/sh\nprintf '${t} %s\\n' "$*" >> "$STUB_LOG"\nexit 0\n`;
}
if (sedIsGnu) {
  STUBS.sed = `#!/usr/bin/env bash
# BSD-sed emulation on GNU sed: drop the BSD '-i' suffix argument and treat \\s
# as the literal 's' BSD sed matches it as.
args=(); prev=""
for a in "$@"; do
  if [ "$prev" = "-i" ] && [ -z "$a" ]; then prev="x"; continue; fi
  args+=("\${a//\\\\s/s}")
  prev="$a"
done
exec "${realSed}" "\${args[@]}"
`;
}

interface Repo {
  work: string;
  origin: string;
  log: string;
  env: NodeJS.ProcessEnv;
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync(realGit, args, { cwd, encoding: 'utf8', env: gitEnv() }).trim();
}

function gitEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('GIT_')) delete env[k];
  return {
    ...env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CEILING_DIRECTORIES: base,
    GIT_AUTHOR_NAME: 'f0088',
    GIT_AUTHOR_EMAIL: 'f0088@example.invalid',
    GIT_COMMITTER_NAME: 'f0088',
    GIT_COMMITTER_EMAIL: 'f0088@example.invalid',
    ...extra,
  };
}

/** origin (non-bare, branch main) holding the template, and a clone tracking it. */
function makeRepo(): Repo {
  const dir = join(base, `r${counter++}`);
  const origin = join(dir, 'origin');
  const work = join(dir, 'work');
  const stubs = join(dir, 'stubs');
  const log = join(dir, 'stub.log');
  cpSync(template, origin, { recursive: true });
  git(origin, 'init', '-q', '-b', 'main');
  git(origin, 'add', '-A');
  git(origin, 'commit', '-q', '-m', 'base');
  git(dir, 'clone', '-q', origin, work);
  mkdirSync(stubs);
  for (const [name, body] of Object.entries(STUBS)) {
    writeFileSync(join(stubs, name), body);
    chmodSync(join(stubs, name), 0o755);
  }
  writeFileSync(log, '');
  // Never let a script run against anything but the temp clone.
  expect(git(work, 'rev-parse', '--show-toplevel')).toBe(execFileSync('bash', ['-c', `cd "${work}" && pwd -P`], { encoding: 'utf8' }).trim());
  const env = gitEnv({ PATH: `${stubs}:${process.env.PATH}`, STUB_LOG: log, RUNAR_RELEASE_REVIEWER: REVIEWER, STUB_VERSION: NEW });
  return { work, origin, log, env };
}

function run(r: Repo, script: string, args: string[], input = '', extra: NodeJS.ProcessEnv = {}): { status: number; out: string; log: string } {
  const res = spawnSync('bash', [join(r.work, 'scripts', script), ...args], {
    cwd: r.work,
    env: { ...r.env, ...extra },
    encoding: 'utf8',
    input,
  });
  return {
    status: res.status ?? 1,
    out: `${res.stdout ?? ''}${res.stderr ?? ''}`,
    log: readFileSync(r.log, 'utf8'),
  };
}

const IRREVERSIBLE: Array<[string, RegExp]> = [
  ['git commit', /^git (-C \S+ )?commit\b/m],
  ['git tag (create)', /^git (-C \S+ )?tag \S/m],
  ['git push', /^git (-C \S+ )?push\b/m],
  ['npm publish', /^pnpm -r publish\b/m],
  ['cargo publish', /^cargo publish\b/m],
  ['twine upload', /^twine upload\b/m],
  ['gem push', /^gem push\b/m],
];

function expectNothingIrreversible(log: string, ctx: string): void {
  for (const [name, re] of IRREVERSIBLE) {
    expect(log, `${ctx}: ${name} was issued:\n${log}`).not.toMatch(re);
  }
}

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), 'f0088-'));
  template = join(base, 'template');
  for (const rel of bumpPaths()) {
    mkdirSync(dirname(join(template, rel)), { recursive: true });
    copyFileSync(join(ROOT, rel), join(template, rel));
  }
  // The scripts under test come from THIS working tree, not HEAD.
  for (const s of ['bump-version.sh', 'release.sh', 'publish-all.sh']) {
    mkdirSync(join(template, 'scripts'), { recursive: true });
    copyFileSync(join(ROOT, 'scripts', s), join(template, 'scripts', s));
  }
  for (const f of ['scripts/bump-provenance.mjs', 'conformance/scripts/check-golden-provenance.mjs', ALLOWLIST]) {
    mkdirSync(dirname(join(template, f)), { recursive: true });
    copyFileSync(join(ROOT, f), join(template, f));
  }
  writeFileSync(join(template, 'NOTES.txt'), 'an unrelated tracked file\n');
});

afterAll(() => {
  if (base) rmSync(base, { recursive: true, force: true });
});

describe('F-0088 (b): bump-version.sh stages only what it rewrote', () => {
  it('leaves untracked stray files out of the release commit, and leaves no rewrite unstaged', () => {
    const r = makeRepo();
    mkdirSync(join(r.work, 'integration/.parallel-logs'), { recursive: true });
    writeFileSync(join(r.work, 'integration/.parallel-logs/go.pid'), '4242\n');
    writeFileSync(join(r.work, 'stray-scratch.txt'), 'not part of any release\n');

    const res = run(r, 'bump-version.sh', [NEW]);
    expect(res.status, res.out).toBe(0);

    const committed = git(r.work, 'show', '--name-only', '--format=', 'HEAD').split('\n');
    expect(committed, 'stray untracked files were committed into the release').not.toContain('stray-scratch.txt');
    expect(committed).not.toContain('integration/.parallel-logs/go.pid');
    // Completeness: every rewrite made it in, including the lockfiles.
    expect(committed).toContain('package.json');
    expect(committed).toContain('compilers/rust/Cargo.lock');
    expect(git(r.work, 'status', '--porcelain', '--untracked-files=no'), 'bump left rewrites unstaged').toBe('');
    // The strays are still there, untouched and untracked.
    expect(git(r.work, 'status', '--porcelain')).toMatch(/\?\? stray-scratch\.txt/);
  });

  it('refuses a tree with unrelated tracked edits before rewriting, committing or tagging anything', () => {
    const r = makeRepo();
    writeFileSync(join(r.work, 'NOTES.txt'), 'a local edit that is not part of the release\n');

    const res = run(r, 'bump-version.sh', [NEW]);
    expect(res.status, `bump accepted a dirty tree:\n${res.out}`).not.toBe(0);
    expectNothingIrreversible(res.log, 'bump on a dirty tree');
    expect(res.out, 'told the operator to discard their own edit').not.toMatch(/git restore/);
    expect(JSON.parse(readFileSync(join(r.work, 'package.json'), 'utf8')).version).toBe(OLD);
    expect(git(r.work, 'status', '--porcelain', '--untracked-files=no')).toBe('M NOTES.txt');
  });
});

describe('F-0088 (d): the Ruby ordinals spec bumps under BSD sed', () => {
  it('rewrites every compilerVersion pin in ordinals_spec.rb', () => {
    const r = makeRepo();
    const res = run(r, 'bump-version.sh', [NEW]);
    expect(res.status, res.out).toBe(0);
    const spec = readFileSync(join(r.work, 'packages/runar-rb/spec/sdk/ordinals_spec.rb'), 'utf8');
    const esc = (v: string) => v.replace(/[.]/g, '\\.');
    expect(spec, `ordinals_spec.rb still pins ${OLD}`).not.toMatch(new RegExp(`'compilerVersion'\\s*=> '${esc(OLD)}'`));
    expect(spec).toMatch(new RegExp(`'compilerVersion'\\s*=> '${esc(NEW)}'`));
  });

  it('uses no \\s in a sed expression (BSD sed matches it as a literal s)', () => {
    const offenders = BUMP_SRC.split('\n')
      .map((l, i) => [i + 1, l] as const)
      .filter(([, l]) => /\bsed\b/.test(l) && /\\s/.test(l));
    expect(offenders.map(([n, l]) => `${n}: ${l.trim()}`)).toEqual([]);
  });
});

describe('F-0088 (a): release.sh refuses an unreleasable checkout before anything irreversible', () => {
  const refuse = (setup: (r: Repo) => void, ctx: string, reason: RegExp) => {
    const r = makeRepo();
    setup(r);
    // --skip-tests: the pre-flight is integrity, not a test gate, so it must
    // still run — and run before Step 2's build.
    const res = run(r, 'release.sh', ['--skip-tests', NEW], '123456\n');
    expect(res.status, `release.sh accepted ${ctx}:\n${res.out}`).not.toBe(0);
    expectNothingIrreversible(res.log, ctx);
    expect(res.log, `${ctx}: the build ran before the pre-flight`).not.toMatch(/^pnpm run build/m);
    expect(res.out).toMatch(reason);
  };

  it('refuses an untracked file in the tree', () => {
    refuse((r) => writeFileSync(join(r.work, 'stray.pid'), '1\n'), 'an untracked file', /not clean/);
  });

  it('refuses a modified tracked file', () => {
    refuse((r) => writeFileSync(join(r.work, 'NOTES.txt'), 'edit\n'), 'a modified file', /not clean/);
  });

  it('refuses a branch other than main', () => {
    refuse((r) => git(r.work, 'checkout', '-q', '-b', 'feature/x'), 'a non-release branch', /release branch/);
  });

  it('refuses a branch with no upstream', () => {
    refuse((r) => git(r.work, 'branch', '--unset-upstream'), 'no upstream', /upstream/);
  });

  it('refuses local commits the upstream does not have', () => {
    refuse(
      (r) => {
        writeFileSync(join(r.work, 'NOTES.txt'), 'unpushed\n');
        git(r.work, 'commit', '-q', '-am', 'unpushed');
      },
      'an unpushed local commit',
      /upstream/,
    );
  });

  it('refuses a checkout the upstream has moved past (fetches first)', () => {
    refuse(
      (r) => {
        writeFileSync(join(r.origin, 'NOTES.txt'), 'landed upstream\n');
        git(r.origin, 'commit', '-q', '-am', 'upstream moved');
      },
      'a stale checkout',
      /upstream/,
    );
  });

  it('refuses a version whose tag already exists', () => {
    refuse((r) => git(r.work, 'tag', `v${NEW}`), 'an existing release tag', /already exists/);
  });

  // bump-version.sh strips one leading `v` and tags v<stripped>. release.sh
  // used the argument verbatim, so `release.sh v9.9.9` looked for tag
  // `vv9.9.9`, missed an existing `v9.9.9`, and bump-version.sh then committed
  // and died on `git tag` — the committed-but-untagged release the gate exists
  // to prevent.
  it('refuses a v-prefixed version whose tag already exists, with no commit', () => {
    const r = makeRepo();
    git(r.work, 'tag', `v${NEW}`);
    const before = git(r.work, 'rev-parse', 'HEAD');
    const res = run(r, 'release.sh', ['--skip-tests', `v${NEW}`], '123456\n');
    expect(res.status, `release.sh v${NEW} accepted an existing tag:\n${res.out}`).not.toBe(0);
    expectNothingIrreversible(res.log, 'v-prefixed existing tag');
    expect(git(r.work, 'rev-parse', 'HEAD'), 'a release commit was created').toBe(before);
    expect(git(r.work, 'log', '--format=%s'), 'a release commit was created').not.toMatch(/bump/);
    expect(res.out).toMatch(new RegExp(`tag v${NEW.replace(/\./g, '\\.')} already exists`));
  });

  it('positive control: a v-prefixed version releases under the normalised version', () => {
    const r = makeRepo();
    const res = run(r, 'release.sh', ['--skip-tests', `v${NEW}`], '123456\n');
    expect(res.status, res.out).toBe(0);
    expect(res.log, 'a doubled v reached git').not.toMatch(/vv9/);
    expect(res.out).not.toMatch(/vv9/);
    expect(res.log).toMatch(/^git (-C \S+ )?commit\b/m);
    expect(res.log).toMatch(/^git (-C \S+ )?tag v9\.9\.9$/m);
    expect(res.log).toMatch(/^git (-C \S+ )?tag compilers\/go\/v9\.9\.9$/m);
    // F-0297: one atomic push, to the upstream branch, with full ref names.
    expect(res.log.match(/^git (-C \S+ )?push\b.*$/gm)).toEqual([
      'git push --atomic --no-follow-tags origin HEAD:refs/heads/main refs/tags/v9.9.9 refs/tags/compilers/go/v9.9.9 refs/tags/packages/runar-go/v9.9.9',
    ]);
    expect(res.log).toMatch(/^pnpm -r publish\b/m);
    expect(git(r.work, 'tag', '-l')).toBe(['compilers/go/v9.9.9', 'packages/runar-go/v9.9.9', 'v9.9.9'].join('\n'));
  });

  for (const bad of [`vv${NEW}`, 'v', '', 'not-a-version']) {
    it(`rejects the malformed version argument ${JSON.stringify(bad)} before anything irreversible`, () => {
      const r = makeRepo();
      const res = run(r, 'release.sh', ['--skip-tests', bad], '123456\n');
      expect(res.status, `release.sh accepted ${JSON.stringify(bad)}:\n${res.out}`).not.toBe(0);
      expectNothingIrreversible(res.log, `version ${JSON.stringify(bad)}`);
      expect(res.log, 'the build ran for a malformed version').not.toMatch(/^pnpm run build/m);
      expect(git(r.work, 'tag', '-l')).toBe('');
    });
  }

  it('RUNAR_RELEASE_BRANCH names a different release branch', () => {
    const r = makeRepo();
    git(r.work, 'checkout', '-q', '--track', '-b', 'release/1.x', 'origin/main');
    r.env = { ...r.env, RUNAR_RELEASE_BRANCH: 'release/1.x' };
    const res = run(r, 'release.sh', ['--skip-tests', NEW], '123456\n');
    expect(res.status, res.out).toBe(0);
    expect(res.out).toMatch(/ok: clean release\/1\.x/);
  });

  it('positive control: a clean, in-sync main releases end to end', () => {
    const r = makeRepo();
    const res = run(r, 'release.sh', ['--skip-tests', NEW], '123456\n');
    expect(res.status, res.out).toBe(0);
    const at = (re: RegExp) => res.log.search(re);
    const order = [
      at(/^pnpm run build/m),
      at(/^git (-C \S+ )?commit\b/m),
      at(/^git (-C \S+ )?tag v9\.9\.9$/m),
      at(/^git push --atomic .* HEAD:refs\/heads\/main /m),
      at(/^pnpm -r publish\b/m),
    ];
    expect(order.every((i) => i >= 0), res.log).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });
});

describe('F-0088: release.sh Step 0 refuses untracked files, so the gates must not leave any', () => {
  // These three are produced by the normal release gates / publish run
  // (sdk-vertical generate.ts scratch, run-all-parallel.sh logs, `gem build`).
  // Un-ignored, the next release's clean-tree pre-flight would refuse.
  for (const p of [
    'conformance/sdk-vertical/.tmp/x',
    'integration/.parallel-logs/go.pid',
    'packages/runar-rb/runar-lang-1.0.0.gem',
  ]) {
    it(`ignores ${p}`, () => {
      const res = spawnSync(realGit, ['check-ignore', '-q', '--no-index', p], { cwd: ROOT, env: gitEnv() });
      expect(res.status, `${p} is not git-ignored`).toBe(0);
    });
  }
});

describe('F-0088 (c): publish-all.sh publishes only the tagged commit', () => {
  const tagHead = (r: Repo) => git(r.work, 'tag', `v${OLD}`);

  const refuse = (setup: (r: Repo) => void, ctx: string, reason: RegExp) => {
    const r = makeRepo();
    setup(r);
    const res = run(r, 'publish-all.sh', [], '123456\n');
    expect(res.status, `publish-all.sh accepted ${ctx}:\n${res.out}`).not.toBe(0);
    expectNothingIrreversible(res.log, ctx);
    expect(res.log, `${ctx}: built before checking the checkout`).not.toMatch(/^pnpm run build/m);
    expect(res.out).toMatch(reason);
  };

  it('refuses when the release tag does not exist', () => {
    refuse(() => undefined, 'no release tag', /tag/);
  });

  it('refuses source edits committed after the release tag', () => {
    refuse(
      (r) => {
        tagHead(r);
        writeFileSync(join(r.work, 'NOTES.txt'), 'post-tag edit\n');
        git(r.work, 'commit', '-q', '-am', 'post-tag');
      },
      'HEAD past the tag',
      /is not the commit tagged/,
    );
  });

  it('refuses uncommitted edits on the tagged commit', () => {
    refuse(
      (r) => {
        tagHead(r);
        writeFileSync(join(r.work, 'NOTES.txt'), 'uncommitted\n');
      },
      'a dirty tagged checkout',
      /uncommitted/,
    );
  });

  it('positive control: HEAD at the tag publishes, untracked gate leftovers notwithstanding', () => {
    const r = makeRepo();
    tagHead(r);
    // What the release gates leave behind (sdk-vertical generate.ts scratch).
    mkdirSync(join(r.work, 'conformance/sdk-vertical/.tmp'), { recursive: true });
    writeFileSync(join(r.work, 'conformance/sdk-vertical/.tmp/x'), 'scratch\n');
    const res = run(r, 'publish-all.sh', [], '123456\n');
    expect(res.status, res.out).toBe(0);
    expect(res.log).toMatch(/^pnpm -r publish\b/m);
  });
});

describe('F-0086: the bumped tree passes --check before it is staged', () => {
  const ARTIFACTS = ['CodeSepMatrix', 'SlotBool', 'SlotMatrix'].map((n) => `conformance/sdk-vertical/artifacts/${n}.json`);
  const entries = (r: Repo): Array<Record<string, string>> =>
    JSON.parse(readFileSync(join(r.work, ALLOWLIST), 'utf8')).entries;

  it('regenerates the pins, signs their provenance entries, and then commits', () => {
    const r = makeRepo();
    const before = entries(r);
    const res = run(r, 'bump-version.sh', [NEW]);
    expect(res.status, res.out).toBe(0);
    const check = run(r, 'bump-version.sh', ['--check']);
    expect(check.status, check.out).toBe(0);

    const log = res.log.split('\n');
    const at = (re: RegExp): number => log.findIndex((l) => re.test(l));
    expect(at(/^pnpm --filter runar-compiler run build/)).toBeGreaterThan(-1);
    expect(at(/^npx tsx generate\.ts/)).toBeGreaterThan(at(/^pnpm --filter runar-compiler run build/));
    expect(at(/^git -C \S+ add -u/)).toBeGreaterThan(at(/^npx tsx generate\.ts/));

    const after = entries(r);
    expect(after.map((e) => e.path)).toEqual(before.map((e) => e.path));
    const changed = after.filter((e, i) => JSON.stringify(e) !== JSON.stringify(before[i]));
    expect(changed.map((e) => e.path).sort()).toEqual(ARTIFACTS);
    for (const e of changed) {
      expect(e.reviewer).toBe(REVIEWER);
      expect(e['review-status']).toBe('reviewed');
      expect(e.reason).toContain(`Release bump ${OLD} -> ${NEW}`);
      // The releaser signs the version change only: who reviewed the artifact stays on record.
      const old = before.find((b) => b.path === e.path)!;
      expect(e.reason).toContain(`|| PREVIOUS (reviewer ${old.reviewer}, ${old.date}): ${old.reason}`);
    }
    // The gate, on the release commit as CI sees it.
    const gate = spawnSync(
      process.execPath,
      ['conformance/scripts/check-golden-provenance.mjs', '--base', 'HEAD^'],
      { cwd: r.work, env: r.env, encoding: 'utf8' },
    );
    expect(gate.status, `${gate.stdout}${gate.stderr}`).toBe(0);

    // A second bump replaces the first bump's note and keeps the same review on record.
    const again = run(r, 'bump-version.sh', ['9.9.10'], '', { STUB_VERSION: '9.9.10' });
    expect(again.status, again.out).toBe(0);
    for (const e of entries(r).filter((x) => ARTIFACTS.includes(x.path!))) {
      const first = changed.find((c) => c.path === e.path)!;
      expect(e.reason).toContain(`Release bump ${NEW} -> 9.9.10`);
      expect(e.reason!.split(' || PREVIOUS (').slice(1)).toEqual(first.reason!.split(' || PREVIOUS (').slice(1));
    }
  });

  const refuses = (ctx: string, env: NodeJS.ProcessEnv, reason: RegExp): void => {
    it(`refuses ${ctx}, with nothing staged, committed or tagged`, () => {
      const r = makeRepo();
      Object.assign(r.env, env);
      const res = run(r, 'bump-version.sh', [NEW]);
      expect(res.status, res.out).not.toBe(0);
      expect(res.out).toMatch(reason);
      expectNothingIrreversible(res.log, ctx);
      expect(git(r.work, 'diff', '--cached', '--name-only')).toBe('');
    });
  };
  refuses('a file that the bump left at the old version', { STUB_STALE_LOCK: '1' }, /Cargo\.lock \(runar-compiler-rust/);
  refuses('a regeneration that moves more than the version', { STUB_COMPILER_CHANGED: '1' }, /changed more than the version strings/);
  refuses('a missing sign-off', { RUNAR_RELEASE_REVIEWER: '' }, /set RUNAR_RELEASE_REVIEWER/);
  refuses('a sign-off that names no person', { RUNAR_RELEASE_REVIEWER: 'fix-session: bump' }, /set RUNAR_RELEASE_REVIEWER/);

  it('release.sh refuses a missing sign-off before it builds', () => {
    const r = makeRepo();
    r.env.RUNAR_RELEASE_REVIEWER = '';
    const res = run(r, 'release.sh', ['--skip-tests', NEW], '123456\n');
    expect(res.status, res.out).not.toBe(0);
    expect(res.out).toMatch(/set RUNAR_RELEASE_REVIEWER/);
    expect(res.log).not.toMatch(/^pnpm run build/m);
    expectNothingIrreversible(res.log, 'a missing sign-off');
  });

  it('release.sh and bump-version.sh accept the same sign-offs', () => {
    const ere = (src: string): string => src.match(/REVIEWER_ERE='([^']+)'/)![1]!;
    expect(ere(readFileSync(join(ROOT, 'scripts/release.sh'), 'utf8'))).toBe(ere(BUMP_SRC));
  });
});
