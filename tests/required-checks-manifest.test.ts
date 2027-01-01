import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * R-104 — "No file in the repository can prove any CI gate actually blocks a
 * merge."
 *
 * Branch protection lives in GitHub settings, so the repository can hold a
 * CLAIM (`.github/required-checks.json`) and a workflow that checks the claim
 * against the API. What the repository can enforce on its own — with no
 * network, on every run — is that the claim stays honest: that it names real
 * jobs, under the names GitHub actually matches, and accounts for every job in
 * every workflow. That is this test.
 *
 * F-0089: it used to read ci.yml alone, so a red job in any other workflow was
 * neither claimed as blocking nor recorded as not blocking. An entry for another
 * file now names it in `workflow`; without that field it means ci.yml.
 * What this does not prove: that branch protection on GitHub requires anything.
 *
 * Without it the manifest is a document, and a document drifts: rename a job,
 * and the workflow starts checking for a status check that no longer exists.
 */

const REPO = resolve(__dirname, '..');
const MANIFEST_PATH = resolve(REPO, '.github/required-checks.json');
const WORKFLOWS_DIR = resolve(REPO, '.github/workflows');
const CI = 'ci.yml';
const CI_PATH = resolve(WORKFLOWS_DIR, CI);
const WORKFLOW_PATH = resolve(REPO, '.github/workflows/required-checks.yml');
const SCRIPT_PATH = resolve(REPO, '.github/scripts/check-required-checks.mjs');

interface Entry {
  /** File under .github/workflows; ci.yml when omitted. */
  workflow?: string;
  job: string;
  check: string;
  reason?: string;
}
interface Manifest {
  branch: string;
  required: Entry[];
  not_required: Entry[];
}

interface Job {
  /** `<workflow file>/<job id>`: job ids repeat across workflows. */
  key: string;
  id: string;
  name: string;
}

/** Job ids and display names declared in one workflow, in file order. */
function jobsOf(workflow: string): Job[] {
  const lines = readFileSync(resolve(WORKFLOWS_DIR, workflow), 'utf-8').split('\n');
  const out: Job[] = [];
  let inJobs = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^jobs:\s*$/.test(line)) {
      inJobs = true;
      continue;
    }
    if (!inJobs) continue;
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (!m) continue;
    const id = m[1]!;
    // GitHub shows a job's `name:` if it has one, else the job id — and it is
    // that string branch protection matches, not the id.
    let name = id;
    for (let j = i + 1; j < lines.length; j++) {
      if (/^ {2}[A-Za-z0-9_-]+:\s*$/.test(lines[j]!)) break;
      const n = /^ {4}name:\s*(.+?)\s*$/.exec(lines[j]!);
      if (n) {
        name = n[1]!.replace(/^['"]|['"]$/g, '');
        break;
      }
    }
    out.push({ key: `${workflow}/${id}`, id, name });
  }
  return out;
}

const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf-8')) as Manifest;
const workflows = readdirSync(WORKFLOWS_DIR).filter((f) => /\.ya?ml$/.test(f)).sort();
const jobs = workflows.flatMap(jobsOf);
const all = [...manifest.required, ...manifest.not_required];
const keyOf = (e: Entry) => `${e.workflow ?? CI}/${e.job}`;

/** Workflow text without comments, up to `jobs:`, and the text of one job. */
function parts(workflow: string, job: string): { head: string; body: string } {
  const text = readFileSync(resolve(WORKFLOWS_DIR, workflow), 'utf-8').replace(/^\s*#.*\n/gm, '');
  const at = text.search(/^jobs:\s*$/m);
  const body = new RegExp(`^ {2}${job}:\\n([\\s\\S]*?)(?=^ {2}[A-Za-z0-9_-]+:\\s*$|(?![\\s\\S]))`, 'm').exec(text.slice(at))?.[1];
  return { head: text.slice(0, at), body: body ?? '' };
}

describe('R-104 required-checks manifest', () => {
  it('parses a non-trivial set of jobs out of ci.yml', () => {
    // If the scraper breaks, every comparison below passes vacuously.
    expect(jobsOf(CI).length).toBeGreaterThan(20);
    expect(jobsOf(CI).map((j) => j.id)).toContain('conformance');
  });

  it('parses at least one job out of every workflow', () => {
    expect(workflows).toContain(CI);
    expect(workflows.length).toBeGreaterThan(5);
    expect(workflows.filter((w) => jobsOf(w).length === 0)).toEqual([]);
  });

  it('names the branch it is a claim about', () => {
    expect(manifest.branch).toBeTruthy();
  });

  it('every entry names a job that exists in its workflow', () => {
    const keys = new Set(jobs.map((j) => j.key));
    const unknown = all.map(keyOf).filter((k) => !keys.has(k));
    expect(unknown.join(', ')).toBe('');
  });

  it("every entry's check string is the name GitHub will report", () => {
    const byKey = new Map(jobs.map((j) => [j.key, j.name]));
    const wrong = all
      .filter((e) => byKey.get(keyOf(e)) !== e.check)
      .map((e) => `${keyOf(e)}: manifest says ${JSON.stringify(e.check)}, the workflow says ${JSON.stringify(byKey.get(keyOf(e)))}`);
    expect(wrong.join('\n  ')).toBe('');
  });

  it('no other job reports under a required check name', () => {
    // Branch protection matches the name alone, so a second job with the same
    // name could satisfy the requirement.
    const shared = manifest.required.filter((e) => jobs.filter((j) => j.name === e.check).length !== 1);
    expect(shared.map((e) => e.check)).toEqual([]);
  });

  it('every job in every workflow is accounted for, in exactly one list', () => {
    const listed = new Map<string, number>();
    for (const e of all) listed.set(keyOf(e), (listed.get(keyOf(e)) ?? 0) + 1);

    const unaccounted = jobs.map((j) => j.key).filter((k) => !listed.has(k));
    expect(
      unaccounted.length === 0
        ? ''
        : `${unaccounted.length} job(s) are in neither list — add them to "required", ` +
          `or to "not_required" with a reason: ${unaccounted.join(', ')}`,
    ).toBe('');

    const duplicated = [...listed.entries()].filter(([, n]) => n > 1).map(([id]) => id);
    expect(duplicated.join(', ')).toBe('');
  });

  it('every not_required entry carries a reason', () => {
    const unexplained = manifest.not_required.filter((e) => (e.reason ?? '').length < 40).map(keyOf);
    expect(unexplained.join(', ')).toBe('');
  });

  it('the ANF-parity conformance job is claimed as blocking — the finding names it', () => {
    expect(manifest.required.map(keyOf)).toContain('ci.yml/conformance-anf-parity');
  });

  it('the differential and cross-compiler bytewise jobs are claimed as blocking (F-0089)', () => {
    expect(manifest.required.map(keyOf)).toEqual(
      expect.arrayContaining([
        'differential.yml/differential',
        'cross-compiler-bytewise.yml/cross-compiler-bytewise',
      ]),
    );
  });

  it('every required job reports on every pull request and in the merge queue', () => {
    // A required check that never reports blocks the merge forever.
    const silent = manifest.required.filter((e) => {
      const { head, body } = parts(e.workflow ?? CI, e.job);
      return (
        body === '' ||
        !/^ {2}pull_request:/m.test(head) ||
        !/^ {2}merge_group:/m.test(head) ||
        /^ {4}paths(-ignore)?:/m.test(head) ||
        /^ {4}if:/m.test(body)
      );
    });
    expect(silent.map(keyOf)).toEqual([]);
  });

  // The conformance jobs run nightly only, by the maintainer's decision of
  // 2026-12-08, so they cannot be required PR checks. Pin both halves of that
  // claim: the manifest lists them as not required, and ci.yml really does gate
  // them to the schedule + manual dispatch, with the schedule trigger present.
  // Otherwise the manifest would excuse a job that still runs (or never runs at
  // all).
  const ciText = readFileSync(CI_PATH, 'utf-8');
  const ciJob = (id: string) =>
    new RegExp(`^ {2}${id}:\\n([\\s\\S]*?)(?=^ {2}[A-Za-z0-9_-]+:\\s*$)`, 'm').exec(ciText)?.[1] ?? '';

  it.each(['conformance', 'conformance-rejection'])('the full %s job is nightly-only, and ci.yml says so', (id) => {
    expect(manifest.not_required.map(keyOf)).toContain(`ci.yml/${id}`);
    expect(ciJob(id)).toMatch(/^ {4}if: github\.event_name == 'schedule' \|\| github\.event_name == 'workflow_dispatch'$/m);
    expect(ciText).toMatch(/^ {2}schedule:\n {4}- cron: '[^']+'$/m);
  });

  // Rejection parity was split out of `conformance` because the two together
  // passed GitHub's 6-hour job limit, which cancelled every step after it. The
  // split must not lose the step, run it twice, or let it start without a tier.
  it('rejection parity runs in its own job, on the same compiler builds', () => {
    const run = 'run: cd conformance && npx vitest run negatives/';
    expect(ciJob('conformance-rejection')).toContain(run);
    expect(ciText.split(run).length - 1).toBe(1);
    const needs = (id: string) => /^ {4}needs: (.+)$/m.exec(ciJob(id))?.[1];
    expect(needs('conformance-rejection')).toBeTruthy();
    expect(needs('conformance-rejection')).toBe(needs('conformance'));
    const artifacts = (id: string) => [...ciJob(id).matchAll(/^ {10}name: (runar-\w+)$/gm)].map((m) => m[1]);
    expect(artifacts('conformance-rejection')).toEqual(['runar-go', 'runar-rust', 'runar-zig', 'runar-java']);
    expect(ciJob('conformance-rejection')).not.toMatch(/continue-on-error/);
  });

  // The job has an `if:` of its own (above). One on the step would let the job
  // report success without running the suite.
  it('the rejection parity step has no `if:`', () => {
    const run = 'run: cd conformance && npx vitest run negatives/';
    const step = (job: string) =>
      job.replace(/^\s*#.*\n/gm, '').split(/^ {6}- /m).slice(1).filter((s) => s.includes(run));
    const hasIf = (s: string) => /^(?: {8})?if\s*:/m.test(s);
    const job = ciJob('conformance-rejection');
    expect(step(job)).toHaveLength(1);
    expect(step(job).filter(hasIf)).toEqual([]);
    // The pattern finds an `if:` as a later key of the step and as its first.
    expect(step(job.replace(run, `if: false\n        ${run}`)).filter(hasIf)).toHaveLength(1);
    expect(hasIf(`if: always()\n        ${run}`)).toBe(true);
  });

  it('the workflow and the checker it runs both exist and are wired together', () => {
    expect(existsSync(SCRIPT_PATH)).toBe(true);
    expect(existsSync(WORKFLOW_PATH)).toBe(true);
    const wf = readFileSync(WORKFLOW_PATH, 'utf-8');
    expect(wf).toContain('.github/scripts/check-required-checks.mjs');
    const script = readFileSync(SCRIPT_PATH, 'utf-8');
    expect(script).toContain('required_status_checks');
    expect(script).toContain('required-checks.json');
  });
});
