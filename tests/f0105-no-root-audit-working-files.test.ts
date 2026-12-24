/**
 * F-0105 (CL-DOC-191, AG-BUG-061): a review's working files were shipped in
 * the repository root.
 *
 * `COMBINED-findings.json` / `COMBINED-findings.md` (the findings ledger) and
 * `REMEDIATION-progress.md` (the remediation queue) were the tracking files of
 * one remediation run: ~57,600 lines of dispatcher state. Once that run ended
 * they stopped matching HEAD: the Markdown table reused F-ids for different
 * items than the JSON, cited fix commits that are not ancestors of HEAD, left
 * landed items unchecked, and the JSON carried local machine paths. Nothing
 * in CI, tests or docs read them as input (one test filtered them out of a
 * scan, one comment pointed at a list they never contained). A later audit
 * routing by their ids or commits would be misled, and a release would ship
 * them, so they were removed instead of regenerated.
 *
 * This guard keeps that class of file out of the root. It checks what git
 * TRACKS, not what exists on disk: a dispatcher may well keep such files in an
 * untracked working copy, and that is fine; committing them is not.
 *
 * It also pins the historical banner on the one docs/audit status document the
 * finding named: `2026-07-oracle-remediation-status.md` stays (other docs link
 * to it), but it must say it is a dated snapshot, not current status.
 *
 * What this does NOT prove: that no OTHER kind of scratch file is committed
 * (only the COMBINED-findings.* / REMEDIATION-* / RECONCILED-* family, at the
 * root, is checked), and that the
 * other docs/audit documents are current — they are left as they are.
 */

import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** Files git tracks at the repository root (no subdirectories). */
function trackedRootFiles(): string[] {
  return execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf-8' })
    .split('\n')
    .filter((f) => f && !f.includes('/'));
}

/**
 * Review/remediation working-file names that must never be committed at the
 * root: the family tests/r228-hosted-site-links.test.ts already filters out.
 */
const AUDIT_WORKING_FILE = /^(COMBINED-findings\..+|REMEDIATION-.+|RECONCILED-.+)$/;

describe('F-0105: no review working files are committed at the repo root', () => {
  it('the scan sees the root (non-vacuity)', () => {
    const files = trackedRootFiles();
    expect(files).toContain('README.md');
    expect(files).toContain('package.json');
  });

  it('no tracked root file is a findings ledger or remediation progress log', () => {
    const offenders = trackedRootFiles().filter((f) => AUDIT_WORKING_FILE.test(f));
    expect(
      offenders,
      'review working files are dispatcher state, not repository content; keep them out of the tree',
    ).toEqual([]);
  });
});

describe('F-0105: the 2026-07 oracle status document says it is a snapshot', () => {
  it('carries a dated historical banner before its first section', () => {
    const text = readFileSync(join(ROOT, 'docs/audit/2026-07-oracle-remediation-status.md'), 'utf-8');
    const head = text.slice(0, text.indexOf('\n## '));
    expect(head, 'banner missing or placed after the first section').toMatch(
      /\*\*Historical snapshot \(\d{4}-\d{2}-\d{2}\)\.\*\*/,
    );
  });
});
