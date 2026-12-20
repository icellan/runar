/**
 * F-1169 (CL-DOC-029): the SDK READMEs' "Versioning and stability" sections
 * carried a version and promises the code does not keep (Rust "0.5.x" frozen
 * line, Ruby "Pre-1.0 stability promise" for 0.x.y, Python "deprecations are
 * signaled ... one minor release before removal"), and four example artifacts
 * still showed `runar-v0.1.0`.
 *
 * Proves:
 *   - `scripts/bump-version.sh --check` now reads the SDK READMEs and fails on a
 *     stale `version is \`0.` / `\`0.N.x\`` / `\`0.x.y\`` / "Pre-1.0 stability"
 *     claim (planted into a throwaway copy of the tree, so the real repo is
 *     never touched);
 *   - the real READMEs no longer carry those claims, and no longer promise a
 *     deprecation window the changelog does not keep;
 *   - the four example artifacts show the current version.
 * Does not prove: that the prose that replaced the old claims is accurate
 * beyond these patterns (that is a reading task), nor that the example
 * artifacts stay current at the next release bump (they are not rewritten by
 * bump-version.sh).
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  appendFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const SCRIPT = join(ROOT, 'scripts/bump-version.sh');
const SDK_READMES = ['runar-rs', 'runar-rb', 'runar-py'].map((p) => `packages/${p}/README.md`);

const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

function makeRepo(): string {
  const repo = mkdtempSync(join(tmpdir(), 'f1169-'));
  made.push(repo);
  mkdirSync(join(repo, 'scripts'), { recursive: true });
  copyFileSync(SCRIPT, join(repo, 'scripts/bump-version.sh'));
  const src = readFileSync(SCRIPT, 'utf8');
  const rels = new Set<string>(['package.json']);
  for (const m of src.matchAll(/\$ROOT\/([A-Za-z0-9_./-]+)/g)) rels.add(m[1]!);
  for (const rel of SDK_READMES) rels.add(rel);
  for (const rel of rels) {
    const abs = join(ROOT, rel);
    if (!existsSync(abs) || !statSync(abs).isFile()) continue;
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    copyFileSync(abs, join(repo, rel));
  }
  return repo;
}

function check(repo: string): { status: number | null; out: string } {
  const res = spawnSync('bash', [join(repo, 'scripts/bump-version.sh'), '--check'], { encoding: 'utf8' });
  return { status: res.status, out: `${res.stdout ?? ''}${res.stderr ?? ''}` };
}

describe('F-1169: SDK README version claims', () => {
  it('control: the copied tree passes --check (without it the planted cases are vacuous)', () => {
    const r = check(makeRepo());
    expect(r.status, r.out).toBe(0);
  });

  for (const [rel, stale] of [
    ['packages/runar-rs/README.md', '\nAs of this README the crate version is `0.5.x`.\n'],
    ['packages/runar-rb/README.md', '\n**Pre-1.0 stability promise:** within a `0.x.y` series, patch releases are bug-fix-only.\n'],
    ['packages/runar-py/README.md', '\nThe frozen line is `0.5.x`.\n'],
  ] as const) {
    it(`--check rejects a stale version claim planted in ${rel}`, () => {
      const repo = makeRepo();
      appendFileSync(join(repo, rel), stale);
      const r = check(repo);
      expect(r.status, r.out).not.toBe(0);
      expect(r.out).toContain(rel);
    });
  }

  it('the real SDK READMEs carry no 0.x version claim', () => {
    const re = /version is `0\.|`0\.[0-9]+\.x`|`0\.x\.y`|[Pp]re-1\.0 stability/;
    for (const rel of SDK_READMES) {
      const hits = readFileSync(join(ROOT, rel), 'utf8')
        .split('\n')
        .map((l, i) => [i + 1, l] as const)
        .filter(([, l]) => re.test(l));
      expect(hits, rel).toEqual([]);
    }
  });

  it('the Python README does not promise a one-minor deprecation window', () => {
    // CHANGELOG removes PreparedCall.opPushTxSig outright as BREAKING.
    expect(readFileSync(join(ROOT, 'packages/runar-py/README.md'), 'utf8')).not.toMatch(
      /one minor release before removal/,
    );
  });

  it('the Rust README does not claim the artifact `version` field governs wire formats', () => {
    // spec/artifact-format.md section 8: "No tier reads the `version` field."
    expect(readFileSync(join(ROOT, 'packages/runar-rs/README.md'), 'utf8')).not.toMatch(
      /governed by the `version` field/,
    );
  });

  it('example artifacts show the current version, not runar-v0.1.0', () => {
    const cur = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version as string;
    for (const rel of [
      'docs/integration-guide.md',
      'docs/compiler-architecture.md',
      'packages/runar-ir-schema/README.md',
      'spec/artifact-format.md',
    ]) {
      const text = readFileSync(join(ROOT, rel), 'utf8');
      expect(text, rel).not.toMatch(/"version":\s*"runar-v0\.1\.0"/);
      expect(text, rel).not.toMatch(/"compilerVersion":\s*"0\.1\.0"/);
      expect(text, rel).toContain(`"runar-v${cur}"`);
    }
  });
});
