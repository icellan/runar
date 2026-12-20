/**
 * F-0874 (CL-GAP-053, CX-GAP-005): required-checks.yml ran the PR-head checker
 * script with BRANCH_PROTECTION_TOKEN in its environment.
 *
 * The workflow triggers on `pull_request` when `.github/scripts/check-required-
 * checks.mjs` (or the workflow itself) changes. A same-repository branch gets
 * repository secrets on `pull_request`, and the job checked out the PR merge
 * commit and ran the script from it, so a PR that edited the script (or the
 * workflow) could print or send the `administration: read` token. Fork PRs get
 * no secrets, so the exposure is any contributor with push access to a branch.
 *
 * An `if: github.event_name != 'pull_request'` guard is NOT a boundary: on a
 * pull_request run the workflow file is the PR's own, so the PR deletes the
 * guard. The boundary has to be one the PR cannot edit: a GitHub Environment
 * (Settings -> Environments) whose deployment-branch rule admits only `main`.
 * A job that names `environment:` cannot read that environment's secrets from a
 * `refs/pull/N/merge` ref, whatever the PR does to the YAML. So the token must
 * be an ENVIRONMENT secret, read only by a job that declares the environment.
 *
 * What this proves (text-level, no YAML parser is a root dependency, so a shape
 * this test does not recognise fails it):
 *   - no workflow-level `env:` or other non-job text references a secret
 *     other than GITHUB_TOKEN;
 *   - in every workflow that has a `pull_request` trigger, a job that
 *     references any secret other than GITHUB_TOKEN declares `environment:`;
 *   - in required-checks.yml, the job that holds BRANCH_PROTECTION_TOKEN is
 *     skipped on pull_request (so a PR does not queue a deployment that the
 *     environment would reject), and a separate job without the secret still
 *     runs the checker on pull_request, so the PR-side validation stays.
 *
 * What it does not prove: that the Environment exists, holds the secret, and
 * restricts deployment branches to `main`. That is repository configuration; a
 * commit cannot create it. Until it exists the credentialed job fails closed
 * (the token is empty and the checker falls back to GITHUB_TOKEN, reporting
 * UNVERIFIED, or fails under REQUIRED_CHECKS_STRICT=1). The repository-level
 * secret of the same name must also be deleted, or it would still be readable
 * by pull_request runs.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const DIR = join(REPO, '.github/workflows');
const WF_NAME = 'required-checks.yml';

const workflows = () => readdirSync(DIR).filter((f) => /\.ya?ml$/.test(f)).sort();
const read = (f: string) => readFileSync(join(DIR, f), 'utf-8');
/** Full-line comments dropped, so prose that names a secret does not count. */
const code = (text: string) => text.split('\n').filter((l) => !/^\s*#/.test(l));

/** Split into the text before `jobs:` and each job's lines (2-space-indented ids). */
function parse(text: string): { head: string[]; jobs: Map<string, string[]> } {
  const lines = code(text);
  const start = lines.findIndex((l) => /^jobs:\s*$/.test(l));
  expect(start, 'no top-level jobs: block').toBeGreaterThan(-1);
  const jobs = new Map<string, string[]>();
  let cur: string[] | undefined;
  for (const l of lines.slice(start + 1)) {
    if (/^\S/.test(l)) break; // next top-level key
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(l);
    if (m) {
      cur = [];
      jobs.set(m[1]!, cur);
    } else cur?.push(l);
  }
  return { head: lines.slice(0, start), jobs };
}

const hasPullRequest = (head: string[]) => head.some((l) => /^ {2}pull_request(_target)?:/.test(l));
const secretsUsed = (lines: string[]) =>
  lines.flatMap((l) => [...l.matchAll(/secrets\.([A-Za-z0-9_]+)/g)].map((m) => m[1]!)).filter((s) => s !== 'GITHUB_TOKEN');
const declaresEnvironment = (lines: string[]) => lines.some((l) => /^ {4}environment:/.test(l));

describe('F-0874: a credential reachable from a pull_request run sits behind an Environment', () => {
  it('finds the workflows', () => {
    expect(workflows()).toContain(WF_NAME);
  });

  it('no workflow-level text (env: etc.) references a secret other than GITHUB_TOKEN', () => {
    const offenders = workflows().filter((f) => secretsUsed(parse(read(f)).head).length > 0);
    expect(offenders, 'a workflow-level secret reaches every job, including PR-triggered ones').toEqual([]);
  });

  it('in a workflow with a pull_request trigger, a job using a non-GITHUB_TOKEN secret declares environment:', () => {
    const offenders: string[] = [];
    for (const f of workflows()) {
      const { head, jobs } = parse(read(f));
      if (!hasPullRequest(head)) continue;
      for (const [id, lines] of jobs) {
        const used = secretsUsed(lines);
        if (used.length > 0 && !declaresEnvironment(lines)) offenders.push(`${f}:${id} uses ${used.join(',')}`);
      }
    }
    expect(
      offenders,
      'a PR can edit the script/workflow this job runs and read these secrets; scope them to an Environment restricted to main',
    ).toEqual([]);
  });

  it('required-checks.yml: the token job is skipped on pull_request and a token-less job covers PRs', () => {
    const { jobs } = parse(read(WF_NAME));
    const holders = [...jobs].filter(([, l]) => secretsUsed(l).includes('BRANCH_PROTECTION_TOKEN'));
    expect(holders.length, 'exactly one job holds BRANCH_PROTECTION_TOKEN').toBe(1);
    const [, holder] = holders[0]!;
    expect(declaresEnvironment(holder)).toBe(true);
    expect(holder.some((l) => /^ {4}if: .*github\.event_name != 'pull_request'/.test(l))).toBe(true);

    const prJobs = [...jobs].filter(([, l]) => l.some((x) => /^ {4}if: .*github\.event_name == 'pull_request'/.test(x)));
    expect(prJobs.length, 'a token-less job must still run the checker on pull_request').toBeGreaterThanOrEqual(1);
    for (const [id, l] of prJobs) {
      expect(secretsUsed(l), `${id} runs PR-head code and must hold no secret`).toEqual([]);
      expect(l.join('\n')).toContain('.github/scripts/check-required-checks.mjs');
    }
  });
});
