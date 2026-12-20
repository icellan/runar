/**
 * F-0828 (CL-BUG-114): scripts/bump-version.sh diagnostics.
 *
 *   1. `--check` with a dependency line deleted from packages/runar-rs/Cargo.toml
 *      aborted under `set -euo pipefail` (the failed grep inside `v=$(grep ...)`)
 *      after printing only "Expected version: ...", skipping every later check.
 *   2. A listed file that was deleted passed silently ("[ -f $f ] || return 0",
 *      "if [ -f ... ]", "|| continue").
 *   3. `cargo update --workspace 2>/dev/null` hid why a lock sync failed.
 *   4. <new-version> was only stripped of a leading `v`, so `1.0`, or a value
 *      holding `/` or `&`, went straight into sed.
 *
 * Every test runs against a throwaway copy of the script and of the files it
 * names; nothing touches the real repo, a remote or a tag.
 *
 * Proves: each of the four defects above is now visible and exits non-zero.
 * Does not prove: that the Cargo.lock check reads runar-lang or
 * runar-lang-macros (it still reads only runar-compiler-rust; not closed).
 */
import { describe, it, expect, beforeEach, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const SCRIPT = join(ROOT, 'scripts/bump-version.sh');

const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

/** A throwaway repo: the script plus every regular file it names as `$ROOT/<path>`. */
function makeRepo(): string {
  const repo = mkdtempSync(join(tmpdir(), 'f0828-'));
  made.push(repo);
  mkdirSync(join(repo, 'scripts'), { recursive: true });
  copyFileSync(SCRIPT, join(repo, 'scripts/bump-version.sh'));
  const src = readFileSync(SCRIPT, 'utf8');
  const rels = new Set<string>(['package.json']);
  for (const m of src.matchAll(/\$ROOT\/([A-Za-z0-9_./-]+)/g)) rels.add(m[1]!);
  for (const rel of rels) {
    const abs = join(ROOT, rel);
    if (!existsSync(abs) || !statSync(abs).isFile()) continue;
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    copyFileSync(abs, join(repo, rel));
  }
  return repo;
}

function run(repo: string, args: string[], env: NodeJS.ProcessEnv = {}): { status: number | null; out: string } {
  const res = spawnSync('bash', [join(repo, 'scripts/bump-version.sh'), ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
  return { status: res.status, out: `${res.stdout ?? ''}${res.stderr ?? ''}` };
}

describe('F-0828: bump-version.sh --check', () => {
  let repo: string;
  beforeEach(() => {
    repo = makeRepo();
  });

  it('control: the copied tree is consistent (without it every case below is vacuous)', () => {
    const r = run(repo, ['--check']);
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain('All versions consistent');
  });

  it.each([
    ['a package.json', 'packages/runar-cli/package.json'],
    ['a Cargo.toml', 'packages/runar-rs-macros/Cargo.toml'],
    ['a pyproject.toml', 'compilers/python/pyproject.toml'],
    ['the zig manifest', 'packages/runar-zig/build.zig.zon'],
    ['the gemspec', 'packages/runar-rb/runar.gemspec'],
    ['a check_exact file', 'packages/runar-java/README.md'],
    ['a Gemfile.lock', 'packages/runar-rb/Gemfile.lock'],
  ])('exits 1 and names the file when %s is missing', (_label, rel) => {
    rmSync(join(repo, rel));
    const r = run(repo, ['--check']);
    expect(r.status, `a deleted ${rel} passed --check:\n${r.out}`).toBe(1);
    expect(r.out).toContain(rel);
    expect(r.out).toMatch(/missing|not found|no such/i);
  });

  it('names the dependency shape it could not find instead of dying after "Expected version"', () => {
    const p = join(repo, 'packages/runar-rs/Cargo.toml');
    const kept = readFileSync(p, 'utf8')
      .split('\n')
      .filter((l) => !l.startsWith('runar-lang-macros = '))
      .join('\n');
    writeFileSync(p, kept);
    const r = run(repo, ['--check']);
    expect(r.status, r.out).toBe(1);
    expect(r.out).toContain('runar-lang-macros');
    expect(r.out).toContain('packages/runar-rs/Cargo.toml');
  });

  it('keeps checking after one failure (does not abort on the first missing shape)', () => {
    const p = join(repo, 'packages/runar-rs/Cargo.toml');
    writeFileSync(
      p,
      readFileSync(p, 'utf8')
        .split('\n')
        .filter((l) => !l.startsWith('runar-lang-macros = '))
        .join('\n'),
    );
    // pyproject.toml is read AFTER the dependency loop, so it is only reported
    // if the check survived the missing dependency line.
    writeFileSync(join(repo, 'compilers/python/pyproject.toml'), '[project]\nversion = "7.7.7"\n');
    const r = run(repo, ['--check']);
    expect(r.status).toBe(1);
    expect(r.out).toContain('compilers/python/pyproject.toml');
  });
});

/**
 * The version validator is the semver.org grammar (no leading zeros in numeric
 * identifiers, hyphens allowed inside identifiers, optional +build) and a real
 * newline is refused. bump-version.sh and release.sh must use the SAME one, or
 * `release.sh --check <v>` can pass a version the real release then dies on
 * (or, the other way, tag one Cargo rejects).
 */
const REFUSED: Array<[string, string]> = [
  ['an empty-ish minor', '1.0'],
  ['a bare number', '1'],
  ['a word', 'abc'],
  ['a slash', '1.0.0/evil'],
  ['an ampersand', '1.0.0&x'],
  ['a space', '1.0.0 2'],
  ['a literal backslash-n', '1.0.0\\n'],
  ['a trailing hyphen', '1.0.0-'],
  ['a path', '../1.0.0'],
  ['an absolute path', '/etc/passwd'],
  ['a leading zero in major', '01.0.0'],
  ['a leading zero in minor', '1.00.0'],
  ['a leading zero in patch', '1.0.01'],
  ['a leading zero in a numeric prerelease id', '1.0.0-rc.01'],
  ['an empty prerelease id', '1.0.0-rc..1'],
  ['an empty build id', '1.0.0+'],
  ['a real newline in the middle', '1.0.0\n2'],
  ['a real trailing newline', '1.0.0\n'],
  ['a second v prefix', 'vv1.0.0'],
  ['an option-like value', '-1.0.0'],
  ['an option-like word', '--force'],
];
const ACCEPTED = [
  '2.0.0',
  'v2.0.0',
  '0.0.0',
  '10.20.30',
  '2.0.0-rc.1',
  '2.0.0-rc-1',
  '2.0.0-alpha-1',
  '2.0.0-0',
  '2.0.0-x.7.z.92',
  '2.0.0-0a',
  '2.0.0+build.5',
  '2.0.0+build-5',
  '2.0.0-rc.1+build.5',
];

describe('F-0828: bump-version.sh <new-version> validation', () => {
  it.each(REFUSED)('refuses %s (%j) before rewriting anything', (_label, bad) => {
    const repo = makeRepo();
    const before = readFileSync(join(repo, 'package.json'), 'utf8');
    const r = run(repo, [bad]);
    expect(r.status, `accepted ${JSON.stringify(bad)}:\n${r.out}`).not.toBe(0);
    expect(r.out).toMatch(/not a valid (semver|version)|Unknown flag/i);
    expect(readFileSync(join(repo, 'package.json'), 'utf8')).toBe(before);
  });

  it.each(ACCEPTED)('gets past validation for %s', (ok) => {
    const repo = makeRepo();
    const r = run(repo, [ok]);
    // The temp dir is not a git checkout, so the run stops at the clean-tree
    // check; reaching it proves validation accepted the value. Nothing is
    // rewritten before that check.
    expect(r.out, `rejected ${ok}:\n${r.out}`).not.toMatch(/not a valid (semver|version)/i);
    expect(r.out).toMatch(/not a git checkout|uncommitted changes/);
  });
});

/** The ERE a script assigns to SEMVER_ERE (single-quoted, one line). */
function extractEre(file: string): string {
  const m = readFileSync(join(ROOT, file), 'utf8').match(/^\s*(?:local\s+)?SEMVER_ERE='([^'\n]+)'/m);
  if (!m) throw new Error(`${file} has no SEMVER_ERE='...' assignment`);
  return m[1]!;
}

describe('F-0828: release.sh and bump-version.sh agree on one version grammar', () => {
  it('both scripts carry the identical SEMVER_ERE', () => {
    expect(extractEre('scripts/release.sh')).toBe(extractEre('scripts/bump-version.sh'));
  });

  it.each(['scripts/release.sh', 'scripts/bump-version.sh'])('the %s ERE accepts and refuses the same matrix', (file) => {
    const ere = extractEre(file);
    const matches = (v: string) =>
      spawnSync('bash', ['-c', 'printf "%s\\n" "$1" | grep -Eq "$2"', 'bash', v, ere]).status === 0;
    for (const ok of ACCEPTED) expect(matches(ok.replace(/^v/, '')), `${file} refused ${ok}`).toBe(true);
    for (const [label, bad] of REFUSED) {
      // Newlines are refused by the scripts' separate no-newline check; the
      // ERE alone sees one line at a time.
      if (bad.includes('\n') && !bad.includes('\\n')) continue;
      expect(matches(bad.replace(/^v/, '')), `${file} accepted ${label} (${JSON.stringify(bad)})`).toBe(false);
    }
  });

  it('release.sh refuses the bad versions in a throwaway copy, before any gate or git call', () => {
    const base = mkdtempSync(join(tmpdir(), 'f0828-rel-'));
    made.push(base);
    mkdirSync(join(base, 'scripts'));
    copyFileSync(join(ROOT, 'scripts/release.sh'), join(base, 'scripts/release.sh'));
    writeFileSync(join(base, 'package.json'), JSON.stringify({ name: 'x', version: '1.0.0-rc.1' }) + '\n');
    for (const [label, bad] of REFUSED) {
      if (bad.startsWith('-')) continue; // option-like: handled by flag parsing, not the validator
      const r = spawnSync('bash', [join(base, 'scripts/release.sh'), '--dry-run', bad], {
        encoding: 'utf8',
        cwd: base,
        env: { ...process.env, RUNAR_RELEASE_ROOT: base },
      });
      const out = `${r.stdout}${r.stderr}`;
      expect(r.status, `release.sh accepted ${label} (${JSON.stringify(bad)}):\n${out}`).not.toBe(0);
      expect(out, label).not.toMatch(/=== Release/);
    }
  });
});

describe('F-0828: bump-version.sh --sync-locks keeps cargo stderr', () => {
  it('shows why `cargo update` failed', () => {
    const repo = makeRepo();
    mkdirSync(join(repo, 'compilers/rust'), { recursive: true });
    writeFileSync(join(repo, 'compilers/rust/Cargo.lock'), '# lock\n');
    const bin = join(repo, 'stub-bin');
    mkdirSync(bin);
    writeFileSync(join(bin, 'cargo'), '#!/bin/sh\necho "error: no matching package named zzz" >&2\nexit 101\n');
    chmodSync(join(bin, 'cargo'), 0o755);
    const r = run(repo, ['--sync-locks'], { PATH: `${bin}:${process.env.PATH}` });
    expect(r.status).not.toBe(0);
    expect(r.out).toContain('no matching package named zzz');
  });
});
