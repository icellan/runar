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
 * and the provenance entries it re-pins keep the reviewer they had. `cargo update`
 * and the fixture generators are stubs that only move the version strings, as the
 * real ones do for a pure version bump.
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
const realMktemp = execFileSync('bash', ['-c', 'command -v mktemp'], { encoding: 'utf8' }).trim();
const sedIsGnu = spawnSync(realSed, ['--version'], { encoding: 'utf8' }).status === 0;

let base: string; // temp root for everything below
let template: string; // file tree copied into every origin repo
let counter = 0;

/** One pretty-printed and one compact SDK fixture of frozen-fixture-sources/regenerate.mjs. */
const FROZEN = [
  'packages/runar-java/src/test/resources/artifacts/raw-output.runar.json',
  'packages/runar-zig/src/fixtures/n189-sclen-artifact.json',
];
// The same generator writes these. Their synthetic artifacts stay at 0.1.0.
const MATCHES = ['fixtures', 'codesep'].map((n) => `conformance/sdk-matches-artifact/${n}.json`);
const FROZEN_STUB = `import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
appendFileSync(process.env.STUB_LOG, 'regenerate-frozen\\n');
for (const f of ${JSON.stringify([...FROZEN, ...MATCHES])}) {
  writeFileSync(f, readFileSync(f, 'utf8')
    .replace(/("version": ?"runar-v)(?!0\\.1\\.0")[^"]*"/g, '$1' + process.env.STUB_VERSION + '"')
    .replace(/("compilerVersion": ?")(?!0\\.1\\.0")[0-9.]+(?:-rc\\.\\d+)?(-[a-z]+)?"/g, (_, a, tier = '') => a + process.env.STUB_VERSION + tier + '"')
    .replace(/("buildTimestamp": ?")[^"]*"/g, '$1' + '2030-01-01T00:00:00.000Z"')
    .replace(process.env.STUB_FROZEN_CHANGED || /$^/, 'Moved'));
}
`;

type Entry = Record<string, string | undefined>;
function editEntries(dir: string, which: (e: Entry) => boolean, edit: (e: Entry) => void): void {
  const p = join(dir, ALLOWLIST);
  const doc = JSON.parse(readFileSync(p, 'utf8')) as { entries: Entry[] };
  doc.entries.filter(which).forEach(edit);
  writeFileSync(p, `${JSON.stringify(doc, null, 2)}\n`);
}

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
  // Every generator moves the version strings only, unless STUB_COMPILER_CHANGED.
  npx: `#!/bin/sh
printf 'npx %s\\n' "$*" >> "$STUB_LOG"
case "$2" in
  generate.ts) set -- artifacts/*.json cases/*/input.json ;;
  sdk-call/generate.ts) set -- sdk-call/*.json ;;
  *) exit 0 ;;
esac
exec perl -pi -e 's/("version": ?"runar-v)[^"]*"/$1$ENV{STUB_VERSION}"/g; s/("compilerVersion": ?")[^"]*"/$1$ENV{STUB_VERSION}"/g; s/"contractName": "$ENV{STUB_COMPILER_CHANGED}"/"contractName": "Moved"/ if $ENV{STUB_COMPILER_CHANGED}' "$@"
`,
  gem: `#!/bin/sh
printf 'gem %s\\n' "$*" >> "$STUB_LOG"
[ "$1" = "build" ] && : > runar-lang-stub.gem
exit 0
`,
};
for (const t of ['pnpm', 'npm', 'twine', 'python3', 'sleep', 'zig']) {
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
  for (const rel of new Set([...bumpPaths(), 'packages/runar-go/go.mod', 'integration/go/go.mod'])) {
    mkdirSync(dirname(join(template, rel)), { recursive: true });
    copyFileSync(join(ROOT, rel), join(template, rel));
  }
  // The scripts under test come from THIS working tree, not HEAD.
  for (const s of ['bump-version.sh', 'release.sh', 'publish-all.sh']) {
    mkdirSync(join(template, 'scripts'), { recursive: true });
    copyFileSync(join(ROOT, 'scripts', s), join(template, 'scripts', s));
  }
  const generators = readdirSync(join(ROOT, 'conformance/sdk-call')).filter((f) => /^generate.*\.ts$/.test(f));
  for (const f of [
    'scripts/bump-provenance.mjs',
    'conformance/scripts/check-golden-provenance.mjs',
    ALLOWLIST,
    ...FROZEN,
    ...generators.map((g) => `conformance/sdk-call/${g}`),
  ]) {
    mkdirSync(dirname(join(template, f)), { recursive: true });
    copyFileSync(join(ROOT, f), join(template, f));
  }
  // The real frozen-fixture generator needs four built compilers.
  mkdirSync(join(template, 'conformance/frozen-fixture-sources'), { recursive: true });
  writeFileSync(join(template, 'conformance/frozen-fixture-sources/regenerate.mjs'), FROZEN_STUB);
  mkdirSync(join(template, 'compilers/java'), { recursive: true });
  writeFileSync(join(template, 'compilers/java/gradlew'), '#!/bin/sh\nprintf \'gradlew %s\\n\' "$*" >> "$STUB_LOG"\n');
  chmodSync(join(template, 'compilers/java/gradlew'), 0o755);
  // Some current entries would rightly block a release. Give every entry a review here.
  editEntries(template, () => true, (e) => {
    if (!e.deleted) e['review-status'] = 'reviewed';
    if (/fix-session/.test(e.reviewer!) && !/reviews\//.test(e.reviewer!)) e.reviewer += '; independent review: reviews/template.md';
  });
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

// F-0285: the release scripts must run under GNU sed and mktemp as well as BSD.
// GNU sed takes the empty argument of BSD's `-i ''` for the script, and GNU
// mktemp refuses a `-t` template without X's. The strict stubs below behave that
// way on any host; every other test in this file runs the host's own tools.
describe('F-0285: the release scripts are portable to GNU userland', () => {
  const strict: Record<string, string> = {
    sed: `#!/bin/sh
prev=""
for a in "$@"; do
  if [ "$prev" = "-i" ] && [ -z "$a" ]; then
    echo "sed: can't read the expression: No such file or directory" >&2
    exit 2
  fi
  prev="$a"
done
exec "${realSed}" "$@"
`,
    mktemp: `#!/bin/sh
if [ "$1" = "-t" ]; then
  case "$2" in *X[X][X]*) ;; *) echo "mktemp: too few X's in template '$2'" >&2; exit 1 ;; esac
fi
exec "${realMktemp}" "$@"
`,
  };

  it('bumps under a sed that rejects the BSD -i argument, leaving no backup files', () => {
    const r = makeRepo();
    const stubs = join(r.work, '..', 'stubs');
    writeFileSync(join(stubs, 'sed'), strict.sed!);
    chmodSync(join(stubs, 'sed'), 0o755);
    const res = run(r, 'bump-version.sh', [NEW]);
    expect(res.status, res.out).toBe(0);
    expect(JSON.parse(readFileSync(join(r.work, 'package.json'), 'utf8')).version).toBe(NEW);
    expect(git(r.work, 'status', '--porcelain'), 'bump left files behind').toBe('');
  });

  it('release.sh creates its temp files under a strict mktemp', () => {
    const templates = readFileSync(join(ROOT, 'scripts/release.sh'), 'utf8').match(/mktemp -t [^)\s]+/g) ?? [];
    expect(templates.length).toBeGreaterThan(0);
    const dir = mkdtempSync(join(base, 'mktemp-'));
    writeFileSync(join(dir, 'mktemp'), strict.mktemp!);
    chmodSync(join(dir, 'mktemp'), 0o755);
    for (const call of templates) {
      const res = spawnSync('bash', ['-c', `f=$(${call}) && rm -f "$f"`], {
        env: { ...process.env, PATH: `${dir}:${process.env.PATH}` },
        encoding: 'utf8',
      });
      expect(res.status, `${call}: ${res.stderr}`).toBe(0);
    }
  });
});

// F-0295: release.sh tags compilers/go and packages/runar-go on one commit, so
// the version runar-go requires must be the one being released.
describe('F-0295: the bump moves the compilers/go requirement of runar-go', () => {
  it('rewrites the require line to the new version', () => {
    const r = makeRepo();
    const res = run(r, 'bump-version.sh', [NEW]);
    expect(res.status, res.out).toBe(0);
    const gomod = readFileSync(join(r.work, 'packages/runar-go/go.mod'), 'utf8');
    expect(gomod).toMatch(/^\tgithub\.com\/icellan\/runar\/compilers\/go v9\.9\.9$/m);
    expect(git(r.work, 'show', '--name-only', '--format=', 'HEAD')).toContain('packages/runar-go/go.mod');
    // integration/go requires compilers/go too and reaches runar-go through a
    // replace; left behind, its GOWORK=off build asks for `go mod tidy`.
    const integration = readFileSync(join(r.work, 'integration/go/go.mod'), 'utf8');
    expect(integration).toMatch(/^\tgithub\.com\/icellan\/runar\/compilers\/go v9\.9\.9$/m);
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
  const VERTICAL = ['CodeSepMatrix', 'SlotBool', 'SlotMatrix'].map((n) => `conformance/sdk-vertical/artifacts/${n}.json`);
  const REPINNED = [
    ...['array-outputs-then-call', 'binding-variant-spend', 'change-pkh', 'merge-null-args', 'mutate-only-counter-without-outpoint-field',
      'mutate-only-counter', 'outputs-then-call', 'preimage-param-call', 'script-code-params',
      'sighash-single-stateful', 'stateful-merge-prepared', 'stateless-witness', 'terminal-call',
    ].map((n) => `conformance/sdk-call/${n}.json`),
    ...VERTICAL,
  ];
  const entries = (r: Repo): Entry[] => JSON.parse(readFileSync(join(r.work, ALLOWLIST), 'utf8')).entries;
  const commit = (r: Repo): void => void git(r.work, 'commit', '-q', '-am', 'setup');

  it('regenerates the fixtures, keeps who reviewed them on record, and then commits', () => {
    const r = makeRepo();
    const before = entries(r);
    const frozenBefore = FROZEN.map((f) => readFileSync(join(r.work, f), 'utf8'));
    const res = run(r, 'bump-version.sh', [NEW]);
    expect(res.status, res.out).toBe(0);
    const check = run(r, 'bump-version.sh', ['--check']);
    expect(check.status, check.out).toBe(0);

    const log = res.log.split('\n');
    const at = (re: RegExp): number => log.findIndex((l) => re.test(l));
    const order = [
      /^pnpm --filter runar-compiler run build/,
      /^npx tsx generate\.ts/,
      /^npx tsx sdk-call\/generate\.ts/,
      /^regenerate-frozen/,
      /^git -C \S+ add -u/,
    ].map(at);
    expect(order).not.toContain(-1);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    // The frozen fixtures come from these compilers, so both are rebuilt first.
    for (const build of [/^zig build/, /^gradlew jar/]) {
      expect(at(build)).toBeGreaterThan(-1);
      expect(at(build)).toBeLessThan(at(/^regenerate-frozen/));
    }
    const generators = readdirSync(join(r.work, 'conformance/sdk-call')).filter((f) => /^generate.*\.ts$/.test(f));
    for (const g of generators) expect(res.log).toContain(`npx tsx sdk-call/${g}\n`);
    expect(res.log).toContain('npx tsx packages/runar-sdk/scripts/generate-wots-plus-wallet-template.ts\n');

    // Only version strings moved, not the build time.
    FROZEN.forEach((f, i) => {
      expect(readFileSync(join(r.work, f), 'utf8')).toBe(frozenBefore[i]!.split(OLD).join(NEW));
    });
    const slots = readFileSync(join(r.work, 'conformance/sdk-matches-artifact/slot-values.json'), 'utf8');
    expect(slots).not.toContain(OLD);
    expect(slots).toContain(`"runar-v${NEW}"`);

    const after = entries(r);
    expect(after.map((e) => e.path)).toEqual(before.map((e) => e.path));
    const changed = after.filter((e, i) => JSON.stringify(e) !== JSON.stringify(before[i]));
    expect(changed.map((e) => e.path).sort()).toEqual(REPINNED);
    for (const e of changed) {
      const old = before.find((b) => b.path === e.path)!;
      expect(e.reason).toContain(`Release bump ${OLD} -> ${NEW} by ${REVIEWER}`);
      expect(e.reason!.endsWith(` || PREVIOUS: ${old.reason}`)).toBe(true);
      // The releaser is not the reviewer: everything but the pin and the reason stays.
      expect({ ...e, sha256: '', reason: '' }).toEqual({ ...old, sha256: '', reason: '' });
      expect(e.sha256).not.toBe(old.sha256);
    }
    // The gate, on the release commit as CI sees it.
    const gate = spawnSync(
      process.execPath,
      ['conformance/scripts/check-golden-provenance.mjs', '--base', 'HEAD^'],
      { cwd: r.work, env: r.env, encoding: 'utf8' },
    );
    expect(gate.status, `${gate.stdout}${gate.stderr}`).toBe(0);

    // A second bump replaces the note of the first one.
    const again = run(r, 'bump-version.sh', ['9.9.10'], '', { STUB_VERSION: '9.9.10' });
    expect(again.status, again.out).toBe(0);
    for (const e of entries(r).filter((x) => REPINNED.includes(x.path!))) {
      expect(e.reason).toContain(`Release bump ${NEW} -> 9.9.10`);
      expect(e.reason!.match(/Release bump/g)).toHaveLength(1);
      expect(e.reason!.endsWith(` || PREVIOUS: ${before.find((b) => b.path === e.path)!.reason}`)).toBe(true);
    }
  });

  const refuses = (ctx: string, reason: RegExp, env: NodeJS.ProcessEnv, setup?: (r: Repo) => void, rewrites = true): void => {
    it(`refuses ${ctx}, with nothing staged, committed or tagged`, () => {
      const r = makeRepo();
      setup?.(r);
      Object.assign(r.env, env);
      writeFileSync(r.log, '');
      const res = run(r, 'bump-version.sh', [NEW]);
      expect(res.status, res.out).not.toBe(0);
      expect(res.out).toMatch(reason);
      expectNothingIrreversible(res.log, ctx);
      expect(git(r.work, 'diff', '--cached', '--name-only')).toBe('');
      if (!rewrites) expect(git(r.work, 'status', '--porcelain'), 'refused only after rewriting').toBe('');
    });
  };
  refuses('a file that the bump left at the old version', /Cargo\.lock \(runar-compiler-rust/, { STUB_STALE_LOCK: '1' });
  const MORE = (f: string): RegExp => new RegExp(`changed more than the version strings[\\s\\S]*${f}`);
  refuses('a regeneration that changes a vertical artifact', MORE('SlotBool\\.json'), { STUB_COMPILER_CHANGED: 'SlotBool' });
  refuses('a regeneration that changes a call vector', MORE('merge-null-args\\.json'), { STUB_COMPILER_CHANGED: 'TwoKeyMerge' });
  refuses('a regeneration that changes a frozen fixture', MORE('n189-sclen'), { STUB_FROZEN_CHANGED: 'ScLen' });
  refuses('a missing sign-off', /set RUNAR_RELEASE_REVIEWER/, { RUNAR_RELEASE_REVIEWER: '' }, undefined, false);
  refuses('a sign-off that names no person', /set RUNAR_RELEASE_REVIEWER/, { RUNAR_RELEASE_REVIEWER: 'fix-session: bump' }, undefined, false);
  refuses('a sign-off of two lines', /set RUNAR_RELEASE_REVIEWER/, { RUNAR_RELEASE_REVIEWER: 'gh:x\nanything' }, undefined, false);

  const UNREVIEWED = /has no real review[\s\S]*CodeSepMatrix\.json[\s\S]*SlotMatrix\.json/;
  const unreview = (r: Repo): void => {
    editEntries(r.work, (e) => e.path === VERTICAL[0], (e) => (e.reviewer = 'fix-session: F-0182 ctorParamIndex'));
    editEntries(r.work, (e) => e.path === VERTICAL[2], (e) => delete e['review-status']);
    commit(r);
  };
  refuses('entries without a real review', UNREVIEWED, {}, unreview, false);
  refuses('a pin that was stale before the bump', /stale[\s\S]*SlotBool\.json/, {}, (r) => {
    const f = join(r.work, VERTICAL[1]!);
    writeFileSync(f, readFileSync(f, 'utf8').replace('"SlotBool"', '"Unreviewed"'));
    commit(r);
  }, false);

  for (const [ctx, reason, env, setup] of [
    ['a missing sign-off', /set RUNAR_RELEASE_REVIEWER/, { RUNAR_RELEASE_REVIEWER: '' }, undefined],
    ['a sign-off of two lines', /set RUNAR_RELEASE_REVIEWER/, { RUNAR_RELEASE_REVIEWER: 'gh:x\nanything' }, undefined],
    ['entries without a real review', UNREVIEWED, {}, unreview],
  ] as Array<[string, RegExp, NodeJS.ProcessEnv, ((r: Repo) => void) | undefined]>) {
    it(`release.sh refuses ${ctx} before it builds`, () => {
      const r = makeRepo();
      if (setup) {
        setup(r);
        git(r.work, 'push', '-q', '--force', r.origin, 'HEAD:refs/heads/tmp');
        git(r.origin, 'reset', '-q', '--hard', 'tmp');
      }
      Object.assign(r.env, env);
      writeFileSync(r.log, '');
      const res = run(r, 'release.sh', ['--skip-tests', NEW], '123456\n');
      expect(res.status, res.out).not.toBe(0);
      expect(res.out).toMatch(reason);
      expect(res.log).not.toMatch(/^pnpm run build/m);
      expectNothingIrreversible(res.log, ctx);
    });
  }

  // The bump rewrites Version.java. A second literal in Cli.java kept the old version.
  it('the Java compiler has one version literal', () => {
    const cli = readFileSync(join(ROOT, 'compilers/java/src/main/java/runar/compiler/Cli.java'), 'utf8');
    expect(cli).not.toMatch(/"runar-v\d/);
  });

  it('release.sh and bump-version.sh accept the same sign-offs', () => {
    const ere = (src: string): string => src.match(/REVIEWER_ERE='([^']+)'/)![1]!;
    expect(ere(readFileSync(join(ROOT, 'scripts/release.sh'), 'utf8'))).toBe(ere(BUMP_SRC));
  });
});
