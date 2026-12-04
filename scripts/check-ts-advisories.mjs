#!/usr/bin/env node
/**
 * R-108 — the TypeScript/JS dependency-advisory gate.
 *
 * `.github/workflows/dependency-audit.yml` scans six tiers and said TypeScript
 * was "already covered by `pnpm audit` in the repo's main lifecycle". That
 * command appeared nowhere else in the repository, so the tier with the largest
 * third-party surface had no dependency scanning at all.
 *
 * Policy:
 *   HIGH / CRITICAL  -> fail, unless the advisory is listed in
 *                       `audits/ts-dependency-advisories.json`
 *   MEDIUM / LOW     -> reported, not enforced
 *
 * This is NOT the policy of the other tiers in that workflow: the go, rust,
 * python, ruby and java scanner jobs fail on ANY advisory they report, with no
 * severity filter (F-0118 — this comment used to claim it matched them). The
 * workflow header states the per-tier difference; `ENFORCED` below is the
 * single source of truth that tests/r241-dependency-audit-policy.test.ts reads.
 *
 * The baseline is not an amnesty. It exists because 21 HIGH/CRITICAL advisories
 * were already present when the gate was written, all of them in test, release
 * or compile-time tooling, and turning the gate on as a hard failure would have
 * blocked every merge on day one without making anything safer. What the gate
 * buys immediately is that advisory number 22 fails the build.
 *
 * A listed advisory that `pnpm audit` no longer reports is ALSO a failure: a
 * stale exemption is how a list like this stops describing reality.
 *
 * Usage:
 *   node scripts/check-ts-advisories.mjs                 # runs pnpm audit itself
 *   node scripts/check-ts-advisories.mjs --input a.json  # reads a saved report
 *
 * Exit status: 0 clean, 1 policy failure (unlisted HIGH/CRITICAL or stale
 * baseline entry), 2 harness failure (no usable `pnpm audit --json` report:
 * registry/network error JSON, non-JSON or empty output, wrong shape, or a
 * report that contradicts itself or pnpm's exit status). F-0126.
 */
import { readFileSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BASELINE = 'audits/ts-dependency-advisories.json';
const ENFORCED = new Set(['high', 'critical']);

/** Exit 2: the gate could not obtain a usable report. Never a clean verdict. */
function harnessFailure(msg) {
  console.error(`check-ts-advisories: harness failure, not a clean scan: ${msg}`);
  process.exit(2);
}

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const COUNTED = ['low', 'moderate', 'high', 'critical'];
const SEVERITIES = new Set(['info', ...COUNTED]);

function parseReport(text, source) {
  if (text.trim() === '') harnessFailure(`${source} produced no output`);
  try {
    return JSON.parse(text);
  } catch (e) {
    harnessFailure(`${source} output is not JSON (${e.message}): ${text.trim().slice(0, 120)}`);
  }
}

// F-0126: returns { report, status }. `status` is the child's exit status, or
// null for --input (a saved report carries none).
function readReport() {
  const i = process.argv.indexOf('--input');
  if (i >= 0 && process.argv[i + 1]) {
    const file = process.argv[i + 1];
    return { report: parseReport(readFileSync(file, 'utf8'), file), status: null };
  }
  // `pnpm audit --json` exits 1 when it finds anything AND when the registry
  // request fails (it then prints `{"error":{...}}` on stdout), so exit 1 alone
  // means neither "clean" nor "report". The status is kept and cross-checked
  // against the report in validateReport(); anything other than 0 or 1 (a
  // signal, command not found, a crash) is a harness failure outright.
  let out = '';
  let status = 0;
  try {
    out = execSync('pnpm audit --json', { cwd: REPO, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  } catch (err) {
    out = err.stdout ?? '';
    status = err.status;
  }
  if (status !== 0 && status !== 1) {
    harnessFailure(`pnpm audit exited with status ${status ?? 'null (killed by a signal)'}`);
  }
  return { report: parseReport(out, 'pnpm audit'), status };
}

// F-0126: accept only the report shape pnpm builds (an `advisories` map plus
// `metadata.vulnerabilities` counts). An error object, an npm-v7 report (which
// has no `advisories` map, so this script would read it as empty), unknown
// severities, and counts that contradict the advisory map are all harness
// failures: each of them used to collapse into "no advisories".
function validateReport(report, status) {
  if (!isObject(report)) harnessFailure(`report is not a JSON object`);
  if ('error' in report) {
    const e = report.error;
    harnessFailure(`audit returned an error: ${isObject(e) ? `${e.code ?? '?'} ${e.message ?? e.summary ?? ''}` : JSON.stringify(e)}`);
  }
  if (!isObject(report.advisories)) harnessFailure(`report has no \`advisories\` object`);
  const counts = report.metadata?.vulnerabilities;
  if (!isObject(counts)) harnessFailure(`report has no \`metadata.vulnerabilities\` object`);
  for (const [k, n] of Object.entries(counts)) {
    if (!Number.isInteger(n) || n < 0) harnessFailure(`metadata.vulnerabilities.${k} is not a count: ${JSON.stringify(n)}`);
  }
  for (const k of COUNTED) {
    if (!(k in counts)) harnessFailure(`metadata.vulnerabilities.${k} is missing`);
  }
  const seen = new Set();
  for (const [key, a] of Object.entries(report.advisories)) {
    if (!isObject(a) || typeof a.module_name !== 'string' || a.module_name === '') {
      harnessFailure(`advisory ${key} has no module_name`);
    }
    if (!SEVERITIES.has(a.severity)) harnessFailure(`advisory ${key} has unknown severity ${JSON.stringify(a.severity)}`);
    if (a.severity in counts && counts[a.severity] === 0) {
      harnessFailure(`advisory ${key} is ${a.severity} but metadata counts 0 ${a.severity}`);
    }
    seen.add(a.severity);
  }
  // An enforced severity that metadata counts but the advisory map omits would
  // pass this gate unseen (pnpm-level ignores or audit-level filtering; the
  // baseline is meant to be the only exemption mechanism).
  for (const s of ENFORCED) {
    if (counts[s] > 0 && !seen.has(s)) harnessFailure(`metadata counts ${counts[s]} ${s} but no ${s} advisory is listed`);
  }
  const total = Object.values(counts).reduce((x, y) => x + y, 0);
  const any = Object.keys(report.advisories).length > 0;
  if (status === 0 && any) harnessFailure(`pnpm audit exited 0 but reported advisories`);
  if (status === 1 && !any && total === 0) harnessFailure(`pnpm audit exited 1 with an empty report`);
}

function advisoryId(a, key) {
  return a.github_advisory_id ?? (Array.isArray(a.cves) && a.cves[0]) ?? key;
}

const baseline = JSON.parse(readFileSync(join(REPO, BASELINE), 'utf8'));
const allowed = new Map(baseline.advisories.map((e) => [`${e.module}::${e.advisory}`, e]));

const { report, status } = readReport();
validateReport(report, status);
const advisories = report.advisories;

const reported = new Map();
for (const [key, a] of Object.entries(advisories)) {
  if (!ENFORCED.has(a.severity)) continue;
  reported.set(`${a.module_name}::${advisoryId(a, key)}`, a);
}

const unlisted = [...reported.entries()].filter(([k]) => !allowed.has(k));
const stale = [...allowed.keys()].filter((k) => !reported.has(k));

const counts = report.metadata.vulnerabilities;
console.log(
  `pnpm audit: critical=${counts.critical ?? 0} high=${counts.high ?? 0} ` +
    `moderate=${counts.moderate ?? 0} low=${counts.low ?? 0}`,
);
console.log(`enforced (high+critical) distinct advisories: ${reported.size}`);
console.log(`baseline entries: ${allowed.size}`);

if (unlisted.length > 0) {
  console.error(`\n${unlisted.length} HIGH/CRITICAL advisory(ies) NOT in ${BASELINE}:`);
  for (const [k, a] of unlisted) {
    console.error(`  - ${k}  ${a.severity}  ${(a.title ?? '').slice(0, 90)}`);
  }
  console.error(
    `\nUpgrade the direct dependent that pulls it in. Adding it to the baseline is the ` +
      `last resort, and every entry needs a surface classification and a reason.`,
  );
}
if (stale.length > 0) {
  console.error(`\n${stale.length} baseline entry(ies) no longer reported — remove them:`);
  for (const k of stale) console.error(`  - ${k}`);
}

process.exit(unlisted.length > 0 || stale.length > 0 ? 1 : 0);
