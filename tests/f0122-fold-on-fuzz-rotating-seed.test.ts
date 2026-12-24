/**
 * F-0122 (CL-GAP-048 / AG-BUG-067 fold-ON clause) — the fold-ON cross-tier
 * ANF differential fuzz (`conformance/fuzzer/index.ts --anf --fold-on`) ran
 * ONLY on `pull_request`, on one fixed corpus (seed 424242, 40 programs). The
 * rotating-seed path — schedule, push to main, workflow_dispatch — ran the
 * ANF differential fold-OFF only, so the user-facing default (every CLI folds
 * constants unless `--disable-constant-folding` is passed) never saw a corpus
 * beyond those same 40 programs.
 *
 * This test reads `.github/workflows/fuzzer-nightly.yml` as text (no YAML
 * parser among the root deps; same approach as the sibling N-228 and R-111
 * tests) and asserts:
 *   1. the workflow still has non-PR triggers (schedule, push, dispatch), so
 *      the rotating-seed path is reachable at all;
 *   2. the `fuzz` job has at least one `--anf --fold-on` step that runs when
 *      `github.event_name != 'pull_request'`, and that step takes its seed
 *      from the resolved rotating `$SEED` rather than a fixed literal, carries
 *      a `--time-budget-ms`, and lists all seven tiers.
 *
 * What it proves: the committed workflow text schedules a rotating-seed
 * fold-ON ANF differential on every non-PR event.
 * What it does not prove: that GitHub Actions actually executes the step, that
 * the corpus finds anything, or that the fold-ON comparison itself is sound
 * (`conformance/fuzzer/__tests__/anf-fold-on.test.ts` covers that). It does
 * not cover the contract-level `--ir --hex --fold-on` path, nor a
 * `merge_group` trigger; both remain open under CL-GAP-048.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const WORKFLOW = '.github/workflows/fuzzer-nightly.yml';
const ALL_TIERS = ['ts', 'go', 'rust', 'python', 'zig', 'ruby', 'java'];

const read = (rel: string) => readFileSync(join(REPO, rel), 'utf-8');

/** Drop full-line comments so prose mentioning a flag cannot match. */
const codeLines = (text: string) => text.split('\n').filter((l) => !/^\s*#/.test(l));

/** The step blocks of the top-level `fuzz:` job only. */
function fuzzJobSteps(yml: string): string[] {
  const code = codeLines(yml).join('\n');
  const start = code.indexOf('\n  fuzz:\n');
  expect(start, 'fuzz job not found').toBeGreaterThan(-1);
  const rest = code.slice(start + 1);
  // Next job header: two-space indent, identifier, colon, end of line.
  const next = rest.slice(1).search(/\n  [A-Za-z0-9_-]+:\n/);
  const job = next === -1 ? rest : rest.slice(0, next + 1);
  return job.split(/\n      - /).slice(1);
}

const ifCondition = (step: string) => step.match(/^\s*if:\s*(.+)$/m)?.[1]?.trim() ?? '';

describe('F-0122: fold-ON ANF differential runs on the rotating-seed path', () => {
  it('the workflow keeps non-PR triggers', () => {
    const yml = read(WORKFLOW);
    const on = yml.slice(yml.indexOf('\non:\n'), yml.indexOf('\nenv:\n'));
    expect(on).toMatch(/\n  schedule:/);
    expect(on).toMatch(/\n  push:/);
    expect(on).toMatch(/\n  workflow_dispatch:/);
  });

  it('a non-PR --anf --fold-on step exists, on the rotating seed, all seven tiers, budgeted', () => {
    const steps = fuzzJobSteps(read(WORKFLOW));
    const foldOnAnf = steps.filter(
      (s) => /fuzzer\/index\.ts/.test(s) && /--anf\b/.test(s) && /--fold-on\b/.test(s),
    );
    const nonPr = foldOnAnf.filter((s) => ifCondition(s) === "github.event_name != 'pull_request'");
    expect(
      nonPr.map((s) => s.split('\n')[0]),
      'no fold-ON ANF differential step runs on schedule / push / workflow_dispatch',
    ).not.toEqual([]);

    for (const step of nonPr) {
      const name = step.split('\n')[0]!;
      expect(step, `${name}: seed must be the resolved rotating $SEED`).toMatch(/--seed[ \t]+"\$SEED"/);
      expect(step, `${name}: SEED must come from the Resolve step`).toMatch(
        /SEED:\s*\$\{\{\s*steps\.params\.outputs\.seed\s*\}\}/,
      );
      expect(step, `${name}: needs a wall-clock budget`).toMatch(/--time-budget-ms[ \t]+("?\$[A-Z_]+"?|\d+)/);
      const list = step.match(/--compilers[ \t]+([a-z,]+)/)?.[1]?.split(',') ?? [];
      expect(ALL_TIERS.filter((t) => !list.includes(t)), `${name}: missing tiers`).toEqual([]);
    }
  });
});
