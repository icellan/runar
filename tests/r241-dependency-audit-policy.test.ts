/**
 * R-241 (CL-GAP-063): the dependency-audit workflow's header states a severity
 * policy none of its jobs implement.
 *
 * The header said:
 *
 *   * HIGH / CRITICAL severity advisories  -> fail the job (block merge).
 *   * MEDIUM / LOW severity advisories     -> annotate / warn, do not fail.
 *
 * The go, rust, python, ruby and java scanner jobs do not filter by severity:
 * each fails on any advisory its scanner gates on, and each job's own comment
 * says so — cargo-audit "we accept the default exit policy", pip-audit "exits non-zero on any finding by default",
 * bundler-audit "exits non-zero on any advisory". The rust job's comment is the
 * clearest admission of the gap the finding names.
 *
 * The jobs are not wrong. Fail-on-any is STRICTER than the stated policy, and
 * each ecosystem's reason is already written beside it: the advisory databases
 * these scanners read only carry advisories at warning level or above for this
 * dependency surface. The defect is the header — a reader learns a rule the
 * repository does not follow, and files a bug the first time a MEDIUM advisory
 * blocks their merge.
 *
 * This test holds the header to what the jobs do: it may not promise a
 * warn-don't-fail tier while those scanner jobs fail on any finding. (The
 * ts-audit job DOES filter by severity — HIGH / CRITICAL only; see the F-0118
 * block below. This paragraph used to say every scanner job fails on any
 * finding.)
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const WF = '.github/workflows/dependency-audit.yml';

const workflow = () => readFileSync(join(ROOT, WF), 'utf8');

/** Everything above the first job — the file's policy statement. */
function header(): string {
  const text = workflow();
  const firstJob = text.indexOf('\njobs:');
  expect(firstJob, 'the workflow has no jobs: block').toBeGreaterThan(-1);
  return text.slice(0, firstJob);
}

/** Job ids declared under `jobs:`. */
function jobIds(): string[] {
  return [...workflow().matchAll(/^ {2}([a-z0-9-]+-audit):$/gm)].map((m) => m[1]!);
}

describe('R-241: the audit workflow documents the policy it enforces', () => {
  it('the workflow is where the test thinks it is', () => {
    expect(existsSync(join(ROOT, WF)), `${WF} moved`).toBe(true);
    expect(jobIds().length, 'no *-audit jobs found').toBeGreaterThanOrEqual(7);
  });

  it('does not promise that MEDIUM/LOW advisories only warn', () => {
    const offenders = header()
      .split('\n')
      .filter((l) => /MEDIUM|LOW/.test(l) && /warn|annotate|do not fail/i.test(l))
      .filter((l) => !/used to say|R-241/.test(l));
    expect(
      offenders,
      'the header promises a warn-only tier, and no job implements one — the ' +
        'go/rust/python/ruby/java scanners fail on any advisory they gate on, and ' +
        'ts-audit fails on HIGH/CRITICAL',
    ).toEqual([]);
  });

  it('states that the enforced behaviour is fail-on-any', () => {
    expect(header()).toMatch(/fail(s|ing)? on any (reported )?advisory/i);
  });

  it('every audit job is named in the header', () => {
    const h = header();
    const missing = jobIds().filter((id) => !h.includes(id.replace('-audit', '')));
    expect(missing, 'audit jobs the policy section does not account for').toEqual([]);
  });
});

/**
 * F-0118 (CL-DOC-183): R-241 fixed the header in the wrong direction for ONE
 * tier. The header said "What every scanner job actually does is FAIL ON ANY
 * ADVISORY it reports", but the ts-audit job runs scripts/check-ts-advisories.mjs,
 * which enforces only the severities in its `ENFORCED` set (high, critical) and
 * reports MEDIUM / LOW without failing. That script, and the baseline's
 * `_policy`, in turn claimed to match / mirror the other six tiers, which fail
 * on any advisory. Three files, three different policies.
 *
 * These tests read the script's ENFORCED set and require the header's ts-audit
 * entry to name exactly that, forbid the blanket "every scanner job" claim while
 * any tier filters by severity, and forbid the TS-side files from claiming parity
 * with the other tiers.
 *
 * What they prove: the prose in the three files agrees with the ENFORCED set and
 * with the scanner each job invokes. What they do NOT prove: what pnpm audit,
 * cargo-audit, pip-audit, etc. actually exit with on a given advisory (that is
 * the tools' behaviour, not checked offline here), nor whether MEDIUM / LOW
 * SHOULD be enforced for TS — that is a policy decision this test leaves alone.
 */
const SCRIPT = 'scripts/check-ts-advisories.mjs';
const BASELINE = 'audits/ts-dependency-advisories.json';

/** The severities the TS gate actually fails on, read from the script itself. */
function tsEnforced(): string[] {
  const src = readFileSync(join(ROOT, SCRIPT), 'utf8');
  const m = src.match(/const ENFORCED = new Set\(\[([^\]]*)\]\)/);
  expect(m, `${SCRIPT}: ENFORCED set not found`).not.toBeNull();
  return [...m![1]!.matchAll(/'([a-z]+)'/g)].map((x) => x[1]!);
}

/** The header bullet for one job: from `* <name>-audit` up to the next bullet. */
function headerBullet(job: string): string {
  const lines = header().split('\n');
  const start = lines.findIndex((l) => new RegExp(`^#\\s+\\*\\s+${job}\\b`).test(l));
  expect(start, `header has no bullet for ${job}`).toBeGreaterThan(-1);
  const out = [lines[start]!];
  for (let i = start + 1; i < lines.length; i++) {
    if (/^#\s+\*\s+/.test(lines[i]!) || /^#?\s*$/.test(lines[i]!)) break;
    out.push(lines[i]!);
  }
  // Strip the comment markers and collapse whitespace so a phrase wrapped
  // across two comment lines still matches.
  return out
    .map((l) => l.replace(/^#\s*/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const ALL_SEVERITIES = ['critical', 'high', 'moderate', 'low'];

describe('F-0118: the header, the TS gate and its baseline state the same per-tier policy', () => {
  it('the ts-audit header entry names the severities the TS gate enforces', () => {
    const enforced = tsEnforced();
    expect(enforced.length, 'ENFORCED is empty').toBeGreaterThan(0);
    const bullet = headerBullet('ts-audit');
    for (const sev of enforced) {
      expect(bullet, `ts-audit bullet does not name enforced severity ${sev}`).toMatch(
        new RegExp(sev, 'i'),
      );
    }
    const notEnforced = ALL_SEVERITIES.filter((s) => !enforced.includes(s));
    if (notEnforced.length > 0) {
      expect(
        bullet,
        'ts-audit bullet must say that MEDIUM / LOW are not enforced, since the gate skips them',
      ).toMatch(/not enforced/i);
    }
  });

  it('the header does not claim EVERY scanner job fails on any advisory while TS filters by severity', () => {
    const filtersBySeverity = ALL_SEVERITIES.some((s) => !tsEnforced().includes(s));
    if (!filtersBySeverity) return;
    expect(header()).not.toMatch(/every scanner job[\s\S]{0,40}fail on any advisory/i);
  });

  it('the header makes no blanket "every / all / no job" severity claim while TS filters by severity', () => {
    // Phrase pins on one old sentence miss the same claim in other words
    // ("No job here has ever filtered by severity" survived the first F-0118
    // pass). Normalise the header to prose, then reject any universal
    // quantifier over jobs paired with fail-on-any or never-filters, within
    // one sentence.
    const filtersBySeverity = ALL_SEVERITIES.some((s) => !tsEnforced().includes(s));
    if (!filtersBySeverity) return;
    const prose = header()
      .split('\n')
      .map((l) => l.replace(/^#\s?/, ''))
      .join(' ')
      .replace(/\s+/g, ' ');
    const blanket = [
      /\b(every|all)\s+(of\s+the\s+)?(scanner\s+)?jobs?\b[^.]{0,80}\bfail(s|ing)?\s+on\s+any\b/i,
      /\bno\s+job\b[^.]{0,80}\bfilter(s|ed|ing)?\s+by\s+severity\b/i,
      /\b(every|all)\s+(of\s+the\s+)?(scanner\s+)?jobs?\b[^.]{0,80}\bno\s+severity\s+filter/i,
    ];
    for (const re of blanket) {
      expect(prose, `header makes a blanket claim (${re}) that the ts-audit job contradicts`).not.toMatch(re);
    }
  });

  it('the fail-on-any topline does not cover output a job prints without failing', () => {
    // The rust bullet says cargo-audit prints informational warnings without
    // failing; govulncheck likewise prints imported-but-uncalled findings.
    // So "fail on any advisory their scanner REPORTS" overclaims for both.
    const prose = header()
      .split('\n')
      .map((l) => l.replace(/^#\s?/, ''))
      .join(' ')
      .replace(/\s+/g, ' ');
    expect(prose).not.toMatch(/fail(s)? on any advisory (it|their scanner|the scanner) reports/i);
  });

  it('the TS gate and its baseline do not claim to match the other six tiers', () => {
    const script = readFileSync(join(ROOT, SCRIPT), 'utf8');
    expect(script, `${SCRIPT} claims parity with the other tiers`).not.toMatch(
      /matching the other six tiers/i,
    );
    const policy = (JSON.parse(readFileSync(join(ROOT, BASELINE), 'utf8')) as { _policy: string })
      ._policy;
    expect(policy, `${BASELINE} _policy claims parity with the other tiers`).not.toMatch(
      /mirrors the six non-TS tiers/i,
    );
  });

  it('the java-audit header entry names the scanner the job runs', () => {
    // The job runs osv-scanner against the Gradle lockfiles; the bullet used to
    // say "dependency locking, not an advisory scanner".
    const bullet = headerBullet('java-audit');
    expect(bullet).toMatch(/osv-scanner/);
    expect(bullet).not.toMatch(/not an advisory scanner/i);
  });
});
