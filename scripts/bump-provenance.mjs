#!/usr/bin/env node
// F-0086. Run by scripts/bump-version.sh, after the version-carrying fixtures have
// been regenerated for a new version and before anything is staged:
//
//   RUNAR_RELEASE_REVIEWER=gh:<handle> node scripts/bump-provenance.mjs <old> <new>
//
// 1. Requires that the fixtures changed in the two version strings and nowhere
//    else. A release must not carry a compiler change into a golden.
// 2. Re-pins the golden-provenance entry of each moved golden. The entry keeps its
//    reviewer, date and status: a version bump reviews nothing. The reason names
//    RUNAR_RELEASE_REVIEWER as the person who made the bump.
// 3. Runs the golden-provenance gate on the moved files.
//
// `--preflight <old>` checks only that every entry that the bump will re-pin can
// be re-pinned: its pin matches HEAD, and it names a real review.

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ALLOWLIST = 'conformance/golden-provenance-allowlist.json';
const GATE = join(ROOT, 'conformance/scripts/check-golden-provenance.mjs');
// Every file here that carries the old version must move.
const FIXTURE_DIRS = ['conformance/sdk-vertical', 'conformance/sdk-call', 'conformance/sdk-matches-artifact'];
// Any other fixture that moved must be a pure version change too.
const isFixture = (f) =>
  /^(conformance\/.*\.(json|hex)|packages\/.*\.json|packages\/runar-sdk\/src\/templates\/.*\.ts)$/.test(f) &&
  !/(^|\/)package\.json$/.test(f);
const PREVIOUS_RE = /^Release bump \S+ -> \S+ by \S+: .*?( \|\| PREVIOUS: .*)$/s;

const fail = (msg) => {
  console.error(`bump-provenance: ${msg}`);
  process.exit(1);
};
const list = (files) => `\n  ${files.join('\n  ')}`;
const git = (...args) => execFileSync('git', ['-C', ROOT, ...args], { maxBuffer: 64 * 1024 * 1024 });
const lines = (buf) => buf.toString('utf8').split('\n').filter(Boolean);
const atHead = (f) => git('show', `HEAD:${f}`);
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const restamp = (text, from, to) =>
  text
    .replace(new RegExp(`("version": ?"runar-v)${escapeRe(from)}"`, 'g'), (_, head) => `${head}${to}"`)
    .replace(new RegExp(`("compilerVersion": ?")${escapeRe(from)}(-[a-z]+)?"`, 'g'), (_, head, tier = '') => `${head}${to}${tier}"`);
const maskTime = (text) => text.replace(/("buildTimestamp": ?")[^"]*"/g, '$1"');

const allowlist = JSON.parse(readFileSync(join(ROOT, ALLOWLIST), 'utf8'));

/** Refuses unless every allowlist entry whose golden carries `from` may be re-pinned. */
function requireReviewed(from) {
  const grep = spawnSync('git', ['-C', ROOT, 'grep', '-lF', from, 'HEAD', '--', 'conformance', 'packages'], { encoding: 'utf8' });
  const carriers = new Set(lines(grep.stdout).map((l) => l.replace(/^HEAD:/, '')).filter(isFixture));
  const affected = allowlist.entries.filter((e) => {
    if (e.deleted || !carriers.has(e.path)) return false;
    const text = atHead(e.path).toString('utf8');
    return restamp(text, from, '') !== text;
  });
  if (!affected.length) fail(`no entry of ${ALLOWLIST} pins a golden at version ${from}`);

  const stale = affected.filter((e) => e.sha256 !== sha256(atHead(e.path)));
  if (stale.length) {
    fail(`these pins in ${ALLOWLIST} were stale before the bump; the goldens changed without a review:${list(stale.map((e) => e.path))}`);
  }

  // The gate itself decides what a real review is. In a directory without a base
  // version it checks every entry by its rules for new entries.
  const dir = mkdtempSync(join(tmpdir(), 'runar-bump-provenance-'));
  let bad;
  try {
    mkdirSync(join(dir, 'conformance'));
    writeFileSync(join(dir, ALLOWLIST), JSON.stringify({ entries: affected }));
    const res = spawnSync(process.execPath, [GATE, '--root', dir, '--json', '--files', ''], { encoding: 'utf8' });
    bad = JSON.parse(res.stdout).badEntries;
    if ((res.status === 0) !== (bad.length === 0)) throw new Error(`exit ${res.status}`);
  } catch (err) {
    fail(`could not check the entries with ${GATE}: ${err.message}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  if (bad.length) {
    fail(
      `the bump re-pins these entries of ${ALLOWLIST}, but each has no real review. Review the goldens first:` +
        list(bad.map(({ entry, problems }) => `${entry.path}\n    ${problems.join('\n    ')}`)),
    );
  }
}

const args = process.argv.slice(2);
if (args[0] === '--preflight' && args.length === 2) {
  requireReviewed(args[1]);
  process.exit(0);
}
const [oldVersion, newVersion] = args;
const releaser = process.env.RUNAR_RELEASE_REVIEWER;
if (args.length !== 2 || oldVersion.startsWith('-')) fail('usage: bump-provenance.mjs <old-version> <new-version> | --preflight <old-version>');
if (!releaser || /\s/.test(releaser)) fail('RUNAR_RELEASE_REVIEWER must name the person who releases');
requireReviewed(oldVersion);

const added = lines(git('ls-files', '--others', '--exclude-standard', '--', ...FIXTURE_DIRS));
if (added.length) fail(`the regeneration added files:${list(added)}`);

const moved = lines(git('diff', '--name-only', '--no-renames', 'HEAD')).filter(isFixture);
const tracked = lines(git('ls-files', '--', ...FIXTURE_DIRS)).filter(isFixture);
const wrong = [...new Set([...moved, ...tracked])].filter((f) => {
  let now;
  try {
    now = readFileSync(join(ROOT, f), 'utf8');
  } catch {
    return true; // deleted
  }
  const want = restamp(atHead(f).toString('utf8'), oldVersion, newVersion);
  if (now === want) return false;
  if (maskTime(now) !== maskTime(want)) return true;
  // The generators stamp the build time. Keep the recorded one.
  writeFileSync(join(ROOT, f), want);
  return false;
});
if (wrong.length) {
  fail(
    'the regeneration changed more than the version strings, or left an old version in place, so this is\n' +
      `not a pure version bump. Land the change with its own review first:${list(wrong)}`,
  );
}

for (const entry of allowlist.entries.filter((e) => moved.includes(e.path))) {
  const previous = PREVIOUS_RE.exec(entry.reason)?.[1] ?? ` || PREVIOUS: ${entry.reason}`;
  entry.sha256 = sha256(readFileSync(join(ROOT, entry.path)));
  entry.reason =
    `Release bump ${oldVersion} -> ${newVersion} by ${releaser}: regenerated by its generator; ` +
    `scripts/bump-provenance.mjs checked that only "version" and "compilerVersion" changed.${previous}`;
}
writeFileSync(join(ROOT, ALLOWLIST), JSON.stringify(allowlist, null, 2) + '\n');

try {
  execFileSync(process.execPath, [GATE, '--root', ROOT, '--base', 'HEAD', '--files', moved.join(',')], { cwd: ROOT, stdio: 'inherit' });
} catch {
  fail('the golden-provenance gate refuses the regenerated goldens');
}
