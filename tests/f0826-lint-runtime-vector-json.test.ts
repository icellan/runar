/**
 * F-0826 (CX-BUG-022): the `_consumers` check in scripts/lint-no-silent-skips.sh
 * read the runtime-vector manifest with a python one-liner under
 * `2>/dev/null || true`. Malformed JSON became an empty consumer list, the loop
 * never ran, and the lint stayed green. A missing or mistyped `_consumers`
 * field was treated the same way (`d.get('_consumers', [])`).
 *
 * The script cds to its own repo root, so each case copies it into a throwaway
 * tree with a stub audit-test-skips.py (section 3 stubbed to pass) and a
 * manifest under test. Nothing touches the real repo.
 *
 * Proves: malformed JSON, a missing `_consumers`, a non-list and a non-string
 * entry each fail the lint with the parse/field error visible; a valid
 * manifest whose consumers exist still passes (control), and a missing
 * consumer file still fails.
 * Does not prove: sections 1-3 of the lint (stubbed or inapplicable here).
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const SCRIPT = resolve(__dirname, '..', 'scripts/lint-no-silent-skips.sh');
const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

function lint(manifest: string | null, files: string[] = []): { status: number | null; out: string } {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), 'f0826-')));
  made.push(repo);
  mkdirSync(join(repo, 'scripts'));
  copyFileSync(SCRIPT, join(repo, 'scripts/lint-no-silent-skips.sh'));
  writeFileSync(join(repo, 'scripts/audit-test-skips.py'), 'import sys\nsys.exit(0)\n');
  if (manifest !== null) {
    mkdirSync(join(repo, 'conformance/runtime-vectors'), { recursive: true });
    writeFileSync(join(repo, 'conformance/runtime-vectors/hashes.json'), manifest);
  }
  for (const f of files) {
    mkdirSync(dirname(join(repo, f)), { recursive: true });
    writeFileSync(join(repo, f), '');
  }
  const r = spawnSync('bash', [join(repo, 'scripts/lint-no-silent-skips.sh')], { cwd: repo, encoding: 'utf8' });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

describe('F-0826: runtime-vector _consumers check', () => {
  it('control: a valid manifest with existing consumers passes', () => {
    const r = lint(JSON.stringify({ _consumers: ['a/test_a.py'] }), ['a/test_a.py']);
    expect(r.status, r.out).toBe(0);
  });

  it('still fails a consumer that is not a file', () => {
    const r = lint(JSON.stringify({ _consumers: ['a/gone.py'] }));
    expect(r.status, r.out).not.toBe(0);
    expect(r.out).toContain('missing file: a/gone.py');
  });

  it('fails on malformed JSON and keeps the parse error visible', () => {
    const r = lint('{ "_consumers": [ "a/test_a.py", ');
    expect(r.status, `malformed JSON passed the lint:\n${r.out}`).not.toBe(0);
    expect(r.out).toMatch(/JSONDecodeError|Expecting|hashes\.json/);
  });

  it.each([
    ['a missing _consumers field', { _doc: 'x' }],
    ['a non-list _consumers', { _consumers: 'a/test_a.py' }],
    ['an empty _consumers list', { _consumers: [] }],
    ['a non-string consumer entry', { _consumers: ['a/test_a.py', 7] }],
  ])('fails on %s', (_label, body) => {
    const r = lint(JSON.stringify(body), ['a/test_a.py']);
    expect(r.status, `${_label} passed the lint:\n${r.out}`).not.toBe(0);
    expect(r.out).toContain('_consumers');
  });
});
