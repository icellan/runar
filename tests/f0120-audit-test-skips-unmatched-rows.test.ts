/**
 * F-0120 — scripts/audit-test-skips.py let a stale inventory row pass.
 *
 * Recorded defect (CL-GAP-038 / AG-BUG-063, title half): `reconcile()`
 * computes `unmatched_rows` — rows in docs/test-skips.md whose cited skip no
 * live skip site in that file pairs with — but `main()` never read the list.
 * A row is only reported STALE when its file has NO skip left at all, so a
 * phantom row for a skip that was deleted (or moved into another scope) in a
 * file that still carries some OTHER skip exited 0: the inventory kept
 * claiming a skip that no longer exists.
 *
 * Method. Each case builds a throwaway tree under the OS temp dir holding a
 * copy of scripts/audit-test-skips.py from THIS working tree at
 * `<tmp>/scripts/` (the script derives REPO_ROOT from its own location, so the
 * copy audits the scratch tree, not the repo), one Go test file with a single
 * live `t.Skip` inside `TestLive`, and a docs/test-skips.md whose table and
 * footers are otherwise internally consistent. The control case (only the row
 * for `TestLive`) must exit 0, which pins that the scratch inventory is clean
 * and that any failure in the other case is caused by the phantom row alone.
 * The phantom case adds a row for `TestGone` at the same file, a scope that
 * holds no skip.
 *
 * What this proves: the audit exits non-zero (bit 16) on an inventory row that
 * no live skip pairs with, even when the cited file still carries another
 * documented skip, and the failure names the inventory line and the cited
 * `path:line`.
 *
 * What it does not prove: anything about skip idioms the audit does not
 * recognise (`#[cfg_attr(..., ignore)]`, Rust `src/**` inline test modules,
 * `test.skip`, `xit`, `t.SkipNow()`, `@unittest.skipIf`, RSpec `skip:`), nor
 * lint-no-silent-skips.sh's `ci.yml` exclusion — those are separate findings.
 * It also does not prove the scope matcher pairs every legitimate row; that is
 * covered by the script's own `--self-test`.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const SCRIPT = join(ROOT, 'scripts', 'audit-test-skips.py');

const GO_TEST = [
  'package x',
  '',
  'import "testing"',
  '',
  'func TestLive(t *testing.T) {',
  '\tt.Skip("needs the regtest node")',
  '}',
  '',
  'func TestGone(t *testing.T) {',
  '\t_ = t',
  '}',
  '',
].join('\n');
const GO_PATH = 'compilers/go/x_test.go';

const LIVE_ROW =
  `| \`TestLive\` | \`${GO_PATH}:6\` | Environmental | Needs the regtest node. |`;
// Cites line 10 of a function that has no skip: the skip it documented is gone.
const PHANTOM_ROW =
  `| \`TestGone\` | \`${GO_PATH}:10\` | Environmental | Removed long ago. |`;

function inventory(rows: string[]): string {
  return [
    '# Test Skip Inventory',
    '',
    '## Inventory',
    '',
    '| Test | File:line | Category | Rationale |',
    '|---|---|---|---|',
    ...rows,
    '',
    '### Stale skips',
    '',
    'None.',
    '',
    '### Gap skips',
    '',
    'None.',
    '',
  ].join('\n');
}

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function runAudit(rows: string[]): { rc: number | null; out: string } {
  const dir = mkdtempSync(join(tmpdir(), 'f0120-'));
  dirs.push(dir);
  mkdirSync(join(dir, 'scripts'), { recursive: true });
  mkdirSync(join(dir, 'docs'), { recursive: true });
  mkdirSync(join(dir, 'compilers', 'go'), { recursive: true });
  copyFileSync(SCRIPT, join(dir, 'scripts', 'audit-test-skips.py'));
  writeFileSync(join(dir, GO_PATH), GO_TEST);
  writeFileSync(join(dir, 'docs', 'test-skips.md'), inventory(rows));
  const r = spawnSync('python3', [join(dir, 'scripts', 'audit-test-skips.py')], {
    cwd: dir,
    encoding: 'utf8',
  });
  return { rc: r.status, out: `${r.stdout}\n${r.stderr}` };
}

describe('F-0120: audit-test-skips.py fails on an inventory row no live skip pairs with', () => {
  it('control: a clean scratch inventory passes', () => {
    const { rc, out } = runAudit([LIVE_ROW]);
    expect(out).toContain('OK');
    expect(rc).toBe(0);
  });

  it('a phantom row in a file that still has another skip fails and is named', () => {
    // docs/test-skips.md line 8 is the second table row (header is line 5).
    const { rc, out } = runAudit([LIVE_ROW, PHANTOM_ROW]);
    expect(rc, out).not.toBe(0);
    expect(rc! & 16, out).toBe(16);
    expect(out).toContain('UNMATCHED inventory rows');
    expect(out).toContain(`docs/test-skips.md:8 cites ${GO_PATH}:10`);
    expect(out).not.toContain('OK —');
  });
});
