/**
 * F-0288: the golden-provenance gate accepted an allowlist entry that has no
 * `review-status`, and one whose `reviewer` is only the session that wrote the
 * fix (`fix-session: ...`), so an author could sign off their own golden.
 *
 * Entries that are new or changed against the merge-base must carry
 * `"review-status": "reviewed"`, and a `reviewer` that starts with a known human
 * sign-off (`gh:<handle>` or `siggi`) or names a review file
 * (`reviews/<name>.md`). A `fix-session` reviewer always needs the file. Entries that are identical to one at the
 * merge-base are left alone: requiring the fields everywhere would be a bulk
 * sign-off without a review.
 *
 * Does not prove that the named review exists or is independent. The review
 * files are kept outside this repository, so the gate can only check that one
 * is named.
 */

import { describe, it, expect, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const GATE = join(ROOT, 'conformance', 'scripts', 'check-golden-provenance.mjs');
const GOLDEN = 'conformance/tests/demo/expected-ir.json';
const ALLOWLIST = 'conformance/golden-provenance-allowlist.json';
const OLD = '{"contractName":"Demo"}\n';
const NEW = '{"contractName":"Demo","v":2}\n';

const tmps: string[] = [];
afterAll(() => {
  for (const t of tmps) rmSync(t, { recursive: true, force: true });
});

// Drop inherited GIT_* variables so git targets the scratch repo.
const ENV = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));

function git(repo: string, ...args: string[]): void {
  execFileSync(
    'git',
    ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', ...args],
    { stdio: ['ignore', 'pipe', 'pipe'], env: ENV },
  );
}

function write(repo: string, rel: string, body: string): void {
  mkdirSync(dirname(join(repo, rel)), { recursive: true });
  writeFileSync(join(repo, rel), body);
}

type Entry = Record<string, unknown>;

function entry(body: string, over: Entry = {}): Entry {
  return {
    path: GOLDEN,
    sha256: createHash('sha256').update(body).digest('hex'),
    'verified-against': 'differential-oracle',
    reason: 'demo: bytes confirmed by the differential oracle',
    reviewer: 'gh:somebody',
    ...over,
  };
}

/** `main` holds the golden at OLD plus `baseEntries`; branch `pr` commits the given state. */
function runGate(
  baseEntries: Entry[],
  prEntries: Entry[],
  prGolden: string,
  args: string[] = ['--base', 'main'],
): { code: number; out: string } {
  const repo = mkdtempSync(join(tmpdir(), 'f0288-'));
  tmps.push(repo);
  execFileSync('git', ['init', '-q', '-b', 'main', repo], { env: ENV });
  write(repo, GOLDEN, OLD);
  write(repo, ALLOWLIST, JSON.stringify({ entries: baseEntries }));
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'base');
  git(repo, 'checkout', '-q', '-b', 'pr');
  write(repo, GOLDEN, prGolden);
  write(repo, ALLOWLIST, JSON.stringify({ entries: prEntries }, null, 2));
  write(repo, 'note.txt', 'x\n');
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'pr');
  try {
    const out = execFileSync('node', [GATE, '--root', repo, ...args], {
      cwd: repo, env: ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { code: 0, out };
  } catch (e) {
    const err = e as { status?: number; stdout?: string; stderr?: string };
    return { code: err.status ?? -1, out: (err.stdout ?? '') + (err.stderr ?? '') };
  }
}

const REVIEWED = { 'review-status': 'reviewed' };
const REVIEW_FILE = 'fix-session: F-0000 demo; independent review: remediation/reviews/f0000.md (somebody)';

describe('F-0288: new and changed allowlist entries need a real sign-off', () => {
  it('a new entry without review-status is refused', () => {
    const r = runGate([], [entry(NEW)], NEW);
    expect(r.out).toMatch(/review-status/);
    expect(r.code).toBe(1);
  });

  it('a new entry with review-status "reviewed" passes (control)', () => {
    expect(runGate([], [entry(NEW, REVIEWED)], NEW).code).toBe(0);
  });

  it.each([
    'fix-session: F-0000 demo',
    'fix-session',
    'Fix-Session: F-0000 demo; independent review done',
    'gh:somebody (fix-session)',
    'fix-session: F-0000 demo; see remediation/reports/f0000.md',
    'fix_session: F-0000 demo',
    'author',
    'self',
    'reviewed by siggi',
  ])('a new entry signed only by %j is refused', (reviewer) => {
    const r = runGate([], [entry(NEW, { ...REVIEWED, reviewer })], NEW);
    expect(r.out).toMatch(/review file/);
    expect(r.code).toBe(1);
  });

  it('a fix-session entry that names a review file passes', () => {
    expect(runGate([], [entry(NEW, { ...REVIEWED, reviewer: REVIEW_FILE })], NEW).code).toBe(0);
  });

  it.each(['siggi', 'Siggi (repository owner)', 'gh:somebody'])(
    'a new entry signed by the known human sign-off %j passes',
    (reviewer) => {
      expect(runGate([], [entry(NEW, { ...REVIEWED, reviewer })], NEW).code).toBe(0);
    },
  );

  it('an entry identical to the merge-base is left alone, whatever the key order', () => {
    const legacy = entry(OLD, { reviewer: 'fix-session: legacy' });
    const reordered = Object.fromEntries(Object.entries(legacy).reverse());
    const r = runGate([legacy], [reordered], OLD);
    expect(r.code, r.out).toBe(0);
  });

  it('a changed entry must meet the rule, for a re-pin and for an edit with no golden change', () => {
    const legacy = entry(OLD, { reviewer: 'fix-session: legacy' });
    const repin = runGate([legacy], [entry(NEW, { reviewer: 'fix-session: legacy' })], NEW);
    expect(repin.out).toMatch(/review-status/);
    expect(repin.out).toMatch(/review file/);
    expect(repin.code).toBe(1);
    const edit = runGate([legacy], [{ ...legacy, reason: 'demo: a different reason text' }], OLD);
    expect(edit.code).toBe(1);
  });

  it('with no readable base every entry counts as new', () => {
    const legacy = entry(OLD);
    const args = ['--files', GOLDEN, '--base', 'no-such-ref'];
    const r = runGate([legacy], [legacy], OLD, args);
    expect(r.out).toMatch(/review-status/);
    expect(r.code).toBe(1);
    expect(runGate([legacy], [legacy], OLD, ['--files', GOLDEN, '--base', 'main']).code).toBe(0);
  });
});
