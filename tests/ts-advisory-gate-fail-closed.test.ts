/**
 * F-0126 (CX-BUG-021, AG-BUG-058 trailing clause) — the TS advisory gate must
 * fail CLOSED on anything that is not a recognisable `pnpm audit --json` report.
 *
 * `scripts/check-ts-advisories.mjs` used to keep `err.stdout` from the child,
 * drop its exit status, and accept any parsed JSON value as a report, defaulting
 * a missing `advisories` map to `{}`. A registry or network failure makes
 * `pnpm audit --json` print `{"error":{"code":"ECONNREFUSED",...}}` and exit 1 —
 * the SAME exit code as "vulnerabilities found" — so the gate read an outage as
 * an empty advisory set. With the real (non-empty) baseline that surfaced as a
 * misleading "stale baseline entries" failure; with an empty baseline it was a
 * clean PASS.
 *
 * These tests run a COPY of the script inside a scratch repo layout
 * (`<tmp>/scripts/check-ts-advisories.mjs` + `<tmp>/audits/ts-dependency-advisories.json`),
 * because the script resolves its baseline relative to its own location. A stub
 * `pnpm` on PATH prints a chosen stdout and exits with a chosen status. No
 * network is used, and the real baseline is never read.
 *
 * Exit-code contract asserted here: 0 = clean, 1 = policy failure (unlisted
 * HIGH/CRITICAL or stale baseline entry), 2 = harness failure (no usable report).
 *
 * What this proves: error JSON, HTML, empty and truncated output, wrong-shape
 * JSON, advisories of unknown severity, counts that contradict the advisory map,
 * and a child exit status outside pnpm's {0,1} are all rejected with exit 2 —
 * on both the spawned-`pnpm` path and the `--input` path — while the existing
 * policy (HIGH/CRITICAL enforced, MODERATE/LOW reported only, baseline + stale
 * detection) is unchanged.
 *
 * What this does NOT prove: that a LIVE `pnpm audit --json` report from the
 * real registry passes the shape check. The fixtures follow the shape pnpm 9.15.0
 * builds (advisories map + metadata.vulnerabilities{info,low,moderate,high,critical})
 * and the error format observed by pointing pnpm at a closed local port, but
 * no live registry response was fetched (no network in this environment).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, copyFileSync, chmodSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const SCRIPT = join(REPO, 'scripts/check-ts-advisories.mjs');

let root: string;

function counts(c: Partial<Record<string, number>> = {}) {
  return { info: 0, low: 0, moderate: 0, high: 0, critical: 0, ...c };
}

function advisory(id: string, module_name: string, severity: string) {
  return {
    id: Number(id),
    module_name,
    severity,
    title: `${module_name} is vulnerable`,
    github_advisory_id: `GHSA-${id}`,
    cves: [],
    findings: [{ version: '1.0.0', paths: [`.>${module_name}`] }],
  };
}

function report(advs: ReturnType<typeof advisory>[], c = counts()) {
  return JSON.stringify({
    actions: [],
    advisories: Object.fromEntries(advs.map((a) => [String(a.id), a])),
    muted: [],
    metadata: { vulnerabilities: c, dependencies: 10, devDependencies: 0, optionalDependencies: 0, totalDependencies: 10 },
  });
}

/** Lay out a scratch repo with the given baseline entries; returns its root. */
function scratchRepo(baseline: { module: string; advisory: string; severity: string }[]) {
  const dir = mkdtempSync(join(root, 'repo-'));
  mkdirSync(join(dir, 'scripts'));
  mkdirSync(join(dir, 'audits'));
  mkdirSync(join(dir, 'bin'));
  copyFileSync(SCRIPT, join(dir, 'scripts/check-ts-advisories.mjs'));
  writeFileSync(join(dir, 'audits/ts-dependency-advisories.json'), JSON.stringify({ advisories: baseline }));
  return dir;
}

/** Run the gate with a stub `pnpm` printing `stdout` and exiting `status`. */
function runStub(stdout: string, status: number, baseline: Parameters<typeof scratchRepo>[0] = []) {
  const dir = scratchRepo(baseline);
  writeFileSync(join(dir, 'stub-out'), stdout);
  const stub = join(dir, 'bin/pnpm');
  writeFileSync(stub, `#!/bin/sh\ncat "${join(dir, 'stub-out')}"\nexit ${status}\n`);
  chmodSync(stub, 0o755);
  const r = spawnSync(process.execPath, [join(dir, 'scripts/check-ts-advisories.mjs')], {
    cwd: dir,
    encoding: 'utf8',
    env: { ...process.env, PATH: `${join(dir, 'bin')}:${process.env.PATH}` },
  });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

/** Run the gate on a saved report via `--input`. */
function runInput(content: string, baseline: Parameters<typeof scratchRepo>[0] = []) {
  const dir = scratchRepo(baseline);
  writeFileSync(join(dir, 'report.json'), content);
  const r = spawnSync(
    process.execPath,
    [join(dir, 'scripts/check-ts-advisories.mjs'), '--input', join(dir, 'report.json')],
    { cwd: dir, encoding: 'utf8', env: { ...process.env, PATH: '/nonexistent' } },
  );
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'f0126-'));
});
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

// Observed verbatim from `pnpm audit --json --registry http://127.0.0.1:9/` (exit 1).
const PNPM_NET_ERROR = JSON.stringify(
  {
    error: {
      code: 'ECONNREFUSED',
      message:
        'request to http://127.0.0.1:9/-/npm/v1/security/audits failed, reason: connect ECONNREFUSED 127.0.0.1:9',
    },
  },
  null,
  2,
);
const PNPM_BAD_RESPONSE = JSON.stringify({ error: { code: 'ERR_PNPM_AUDIT_BAD_RESPONSE', message: '500' } });
const NPM_REGISTRY_ERROR = JSON.stringify({ error: { code: 'ENOTFOUND', summary: 'getaddrinfo ENOTFOUND registry.npmjs.org', detail: '' } });

describe('F-0126: harness failures exit 2 (spawned pnpm, empty baseline)', () => {
  const cases: [string, string, number][] = [
    ['pnpm network error JSON', PNPM_NET_ERROR, 1],
    ['pnpm AUDIT_BAD_RESPONSE JSON', PNPM_BAD_RESPONSE, 1],
    ['npm registry error JSON', NPM_REGISTRY_ERROR, 1],
    ['error key alongside a valid-looking report', JSON.stringify({ ...JSON.parse(report([])), error: { code: 'E500' } }), 1],
    ['HTML error page', '<html><body><h1>502 Bad Gateway</h1></body></html>', 1],
    ['empty stdout', '', 1],
    ['truncated JSON', report([advisory('1', 'lodash', 'high')], counts({ high: 1 })).slice(0, 60), 1],
    ['null', 'null', 1],
    ['array', '[]', 1],
    ['empty object', '{}', 1],
    ['advisories but no metadata', JSON.stringify({ advisories: {} }), 0],
    ['npm v7+ shape (vulnerabilities, no advisories)', JSON.stringify({ auditReportVersion: 2, vulnerabilities: {}, metadata: { vulnerabilities: counts() } }), 0],
    ['non-numeric count', report([], { ...counts(), high: 'lots' as unknown as number }), 0],
    ['advisory with unknown severity', report([advisory('2', 'lodash', 'High')], counts({ high: 1 })), 1],
    ['advisory with no module_name', report([{ ...advisory('3', 'x', 'high'), module_name: '' }], counts({ high: 1 })), 1],
    ['high advisory but high count is 0', report([advisory('4', 'lodash', 'high')], counts()), 1],
    ['high count > 0 but no high advisory', report([], counts({ high: 3 })), 1],
    ['exit 1 with an empty, all-zero report', report([]), 1],
    ['exit 0 with advisories present', report([advisory('5', 'lodash', 'moderate')], counts({ moderate: 1 })), 0],
    ['exit status 127 (command failed)', report([]), 127],
    ['exit status 2 with a valid report', report([advisory('6', 'lodash', 'high')], counts({ high: 1 })), 2],
  ];
  for (const [name, stdout, status] of cases) {
    it(name, () => {
      const r = runStub(stdout, status);
      expect(r.status, r.out).toBe(2);
      expect(r.out).toMatch(/harness failure/i);
    });
  }
});

describe('F-0126: harness failures exit 2 (--input, empty baseline)', () => {
  // CX-BUG-021's testable assertion: error-shaped JSON input + empty baseline.
  for (const [name, content] of [
    ['pnpm network error JSON', PNPM_NET_ERROR],
    ['npm registry error JSON', NPM_REGISTRY_ERROR],
    ['HTML', '<!DOCTYPE html><html></html>'],
    ['truncated JSON', '{"advisories": {'],
    ['empty object', '{}'],
  ] as const) {
    it(name, () => {
      const r = runInput(content);
      expect(r.status, r.out).toBe(2);
      expect(r.out).toMatch(/harness failure/i);
    });
  }
});

describe('F-0126: normal policy is unchanged', () => {
  it('clean report, exit 0 -> pass', () => {
    const r = runStub(report([]), 0);
    expect(r.status, r.out).toBe(0);
  });

  it('only moderate/low advisories -> reported, not enforced', () => {
    const r = runStub(
      report([advisory('10', 'a', 'moderate'), advisory('11', 'b', 'low')], counts({ moderate: 2, low: 1 })),
      1,
    );
    expect(r.status, r.out).toBe(0);
    expect(r.out).toMatch(/moderate=2 low=1/);
  });

  it('unlisted high advisory -> policy failure (1)', () => {
    const r = runStub(report([advisory('12', 'lodash', 'high')], counts({ high: 1 })), 1);
    expect(r.status, r.out).toBe(1);
    expect(r.out).toMatch(/lodash::GHSA-12/);
  });

  it('unlisted critical advisory via --input -> policy failure (1)', () => {
    const r = runInput(report([advisory('13', 'lodash', 'critical')], counts({ critical: 2 })));
    expect(r.status, r.out).toBe(1);
  });

  it('baselined high advisory -> pass', () => {
    const r = runStub(report([advisory('14', 'lodash', 'high')], counts({ high: 4 })), 1, [
      { module: 'lodash', advisory: 'GHSA-14', severity: 'high' },
    ]);
    expect(r.status, r.out).toBe(0);
  });

  it('stale baseline entry on a valid clean report -> policy failure (1)', () => {
    const r = runStub(report([]), 0, [{ module: 'lodash', advisory: 'GHSA-15', severity: 'high' }]);
    expect(r.status, r.out).toBe(1);
    expect(r.out).toMatch(/no longer reported/);
  });

  it('info-severity advisory is accepted and not enforced', () => {
    const r = runStub(report([advisory('16', 'a', 'info')], counts({ info: 1 })), 1);
    expect(r.status, r.out).toBe(0);
  });
});
