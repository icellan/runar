/**
 * F-0121 — scripts/audit-test-skips.py did not see several skip idioms and one
 * skip location, so skips written that way sat outside the inventory the lint
 * claims is complete (CL-GAP-038 / AG-BUG-063, detector half).
 *
 * Holes this file pins, one case each:
 *   - Rust `#[cfg_attr(<cond>, ignore)]` and `#[cfg_attr(<cond>, ignore = "...")]`
 *     (137 regtest-gated tests under integration/rust/tests were invisible);
 *   - Rust inline `#[cfg(test)]` modules under `src/` (only paths with a
 *     `tests` part, or `*_test.rs`, were scanned);
 *   - vitest `test` skip / skip-if calls, and the `xit` / `xdescribe` aliases;
 *   - `.mjs` / `.mts` / `.cjs` test files (only .ts/.tsx/.js were scanned);
 *   - Go `t.SkipNow()`;
 *   - Python `@unittest.skipIf` / `@unittest.skipUnless`;
 *   - RSpec `skip:` / `pending:` metadata on an example or a `context` block.
 *
 * Method. Same harness as tests/f0120-*: each case builds a throwaway tree
 * under the OS temp dir with a copy of scripts/audit-test-skips.py from THIS
 * working tree at `<tmp>/scripts/` (the script derives REPO_ROOT from its own
 * location, so the copy audits the scratch tree), one test source file holding
 * exactly one skip written in the idiom under test, and a docs/test-skips.md
 * whose footers are consistent.
 *
 * Each idiom gets two runs:
 *   1. undocumented: the inventory has no row for the file. The audit must exit
 *      with the ORPHAN bit (1) set and name `path:line` of the skip. Before this
 *      fix it exited 0 ("OK — 0 skip sites"), which is the defect.
 *   2. documented: one row names the scope the skip lives in. The audit must
 *      exit 0. This pins that the skip is not only SEEN but can be anchored by
 *      the scope resolver; a detector whose hits could never be documented
 *      would turn every such skip into a permanent failure.
 *
 * The vitest idioms are assembled from fragments (`'test' + '.skip'`) because
 * the real audit scans this file too: a literal call shape here would be an
 * orphan skip in the repo, and tests/n474-* would read a literal skip-if call
 * as a gate it must classify.
 *
 * What this proves: each idiom above, in a file the audit treats as a test
 * file, is discovered as a skip site, reported as an orphan when undocumented,
 * and anchors cleanly when a row names its scope.
 *
 * What it does not prove: that the patterns catch every spelling. Discovery is
 * line based, so an attribute or decorator split across lines (`#[cfg_attr(\n
 * not(...),\n ignore)]`) is still invisible; a vitest skip used as a bare
 * alias with no call on the same line is not caught by the new `test` form
 * (the pre-existing `it`/`describe` form is unchanged). It does not prove the
 * repo's inventory rows are accurate; that is the real audit run (rc 0) plus
 * review of the rows.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const SCRIPT = join(ROOT, 'scripts', 'audit-test-skips.py');

// Fragments so this file never carries a live vitest skip call itself.
const SKIP = '.sk' + 'ip';
const SKIP_IF = SKIP + 'If';
const X = 'x';

interface Case {
  name: string;
  path: string;
  lines: string[];
  /** 1-based line of the skip marker. */
  skipLine: number;
  /** First cell of the documenting row: must name the skip's scope. */
  scopeCell: string;
}

const CASES: Case[] = [
  {
    name: 'Rust #[cfg_attr(<cond>, ignore)] in an integration test',
    path: 'integration/rust/tests/regtest_case.rs',
    lines: ['#[test]', '#[cfg_attr(not(feature = "regtest"), ignore)]', 'fn test_live_node() {}', ''],
    skipLine: 2,
    scopeCell: '`test_live_node`',
  },
  {
    name: 'Rust #[cfg_attr(<cond>, ignore = "reason")]',
    path: 'integration/rust/tests/regtest_reason.rs',
    lines: [
      '#[cfg_attr(not(feature = "regtest"), ignore = "needs a regtest node")]',
      '#[test]',
      'fn test_with_reason() {}',
      '',
    ],
    skipLine: 1,
    scopeCell: '`test_with_reason`',
  },
  {
    name: 'Rust #[ignore] inside an inline #[cfg(test)] module under src/',
    path: 'packages/runar-rs/src/inline_mod.rs',
    lines: [
      'pub fn f() -> u8 { 1 }',
      '',
      '#[cfg(test)]',
      'mod tests {',
      '    #[test]',
      '    #[ignore]',
      '    fn slow_inline_case() {}',
      '}',
      '',
    ],
    skipLine: 6,
    scopeCell: '`slow_inline_case`',
  },
  {
    name: 'vitest test skip call',
    path: 'tests/idiom-a.test.ts',
    lines: ["import { test } from 'vitest';", '', `test${SKIP}('slow case', () => {});`, ''],
    skipLine: 3,
    scopeCell: '`slow case`',
  },
  {
    name: 'vitest test skip-if call',
    path: 'tests/idiom-b.test.ts',
    lines: [
      "import { test } from 'vitest';",
      'const nodeUp = false;',
      `test${SKIP_IF}(!nodeUp)('node case', () => {});`,
      '',
    ],
    skipLine: 3,
    scopeCell: '`node case`',
  },
  {
    name: 'xit alias',
    path: 'tests/idiom-c.test.ts',
    lines: ['', `${X}it('parked case', () => {});`, ''],
    skipLine: 2,
    scopeCell: '`parked case`',
  },
  {
    name: 'xdescribe alias',
    path: 'tests/idiom-d.test.ts',
    lines: ['', `${X}describe('parked suite', () => {});`, ''],
    skipLine: 2,
    scopeCell: '`parked suite`',
  },
  {
    name: '.mjs test file',
    path: 'tests/idiom-e.test.mjs',
    // A bare `it` skip names the enclosing `describe` (pre-existing rule).
    lines: ["import { describe, it } from 'vitest';", "describe('mjs suite', () => {", `  it${SKIP}('mjs case', () => {});`, '});', ''],
    skipLine: 3,
    scopeCell: '`mjs suite`',
  },
  {
    name: '.mts test file',
    path: 'tests/idiom-f.test.mts',
    // A bare `it` skip names the enclosing `describe` (pre-existing rule).
    lines: ["import { describe, it } from 'vitest';", "describe('mts suite', () => {", `  it${SKIP}('mts case', () => {});`, '});', ''],
    skipLine: 3,
    scopeCell: '`mts suite`',
  },
  {
    name: '.cjs test file',
    path: 'tests/idiom-g.test.cjs',
    // A bare `it` skip names the enclosing `describe` (pre-existing rule).
    lines: ["const { describe, it } = require('vitest');", "describe('cjs suite', () => {", `  it${SKIP}('cjs case', () => {});`, '});', ''],
    skipLine: 3,
    scopeCell: '`cjs suite`',
  },
  {
    name: 'Go t.SkipNow()',
    path: 'compilers/go/skipnow_test.go',
    lines: ['package x', '', 'import "testing"', '', 'func TestNow(t *testing.T) {', '\tt.SkipNow()', '}', ''],
    skipLine: 6,
    scopeCell: '`TestNow`',
  },
  {
    name: 'Python @unittest.skipIf',
    path: 'compilers/python/tests/test_skipif_idiom.py',
    lines: [
      'import unittest',
      '',
      '',
      'class T(unittest.TestCase):',
      `    @unittest${SKIP_IF}(True, "why")`,
      '    def test_conditional(self):',
      '        pass',
      '',
    ],
    skipLine: 5,
    scopeCell: '`test_conditional`',
  },
  {
    name: 'Python @unittest.skipUnless',
    path: 'compilers/python/tests/test_skipunless_idiom.py',
    lines: [
      'import unittest',
      '',
      '',
      'class T(unittest.TestCase):',
      '    @unittest.skipUnless(False, "why")',
      '    def test_unless(self):',
      '        pass',
      '',
    ],
    skipLine: 5,
    scopeCell: '`test_unless`',
  },
  {
    name: "RSpec example metadata skip: 'reason'",
    path: 'packages/runar-rb/spec/idiom_spec.rb',
    lines: ["RSpec.describe 'Thing' do", "  it 'does a thing', skip: 'not yet' do", '  end', 'end', ''],
    skipLine: 2,
    scopeCell: '`does a thing`',
  },
  {
    name: "RSpec example metadata pending: 'reason'",
    path: 'packages/runar-rb/spec/idiom_pending_spec.rb',
    lines: ["RSpec.describe 'Thing' do", "  it 'is not done', pending: 'later' do", '  end', 'end', ''],
    skipLine: 2,
    scopeCell: '`is not done`',
  },
  {
    name: 'RSpec context metadata skip: on a continuation line',
    path: 'packages/runar-rb/spec/idiom_context_spec.rb',
    lines: [
      "RSpec.describe 'Thing' do",
      "  context 'when the gem is available',",
      "          skip: 'no gem' do",
      "    it 'works' do",
      '    end',
      '  end',
      'end',
      '',
    ],
    skipLine: 3,
    scopeCell: '`when the gem is available`',
  },
];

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

function runAudit(c: Case, rows: string[]): { rc: number | null; out: string } {
  const dir = mkdtempSync(join(tmpdir(), 'f0121-'));
  dirs.push(dir);
  mkdirSync(join(dir, 'scripts'), { recursive: true });
  mkdirSync(join(dir, 'docs'), { recursive: true });
  mkdirSync(join(dir, dirname(c.path)), { recursive: true });
  copyFileSync(SCRIPT, join(dir, 'scripts', 'audit-test-skips.py'));
  writeFileSync(join(dir, c.path), c.lines.join('\n'));
  writeFileSync(join(dir, 'docs', 'test-skips.md'), inventory(rows));
  const r = spawnSync('python3', [join(dir, 'scripts', 'audit-test-skips.py')], {
    cwd: dir,
    encoding: 'utf8',
  });
  return { rc: r.status, out: `${r.stdout}\n${r.stderr}` };
}

describe('F-0121: audit-test-skips.py discovers every listed skip idiom', () => {
  for (const c of CASES) {
    describe(c.name, () => {
      it('undocumented: reported as an ORPHAN at its path:line', () => {
        const { rc, out } = runAudit(c, []);
        expect(rc, out).not.toBe(0);
        expect(rc! & 1, out).toBe(1);
        expect(out).toContain('ORPHAN skips');
        expect(out).toContain(`${c.path}:${c.skipLine}`);
      });

      it('documented: a row naming its scope anchors it and the audit passes', () => {
        const row = `| ${c.scopeCell} | \`${c.path}:${c.skipLine}\` | Environmental | Scratch row. |`;
        const { rc, out } = runAudit(c, [row]);
        expect(out).toContain('OK — 1 skip sites');
        expect(rc, out).toBe(0);
      });
    });
  }
});
