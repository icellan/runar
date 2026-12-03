/**
 * R-280 (CL-GAP-067): the Zig benchmark README hardcodes someone's home
 * directory — `cd /Users/satchmo/code/runar` — in every one of its run
 * instructions.
 *
 * Nobody else has that path, so every command in the file fails on the first
 * line for every reader. The benchmarks themselves are fine: the harness
 * (`compilers/zig/scripts/benchmark_compare.py`) is present and the contract
 * lists still compile. What does not work is the only documentation for
 * running them.
 *
 * The scan is repo-wide over checked-in Markdown rather than aimed at the one
 * file, because a hardcoded home directory is a mistake that arrives by
 * copy-paste from a terminal and lands anywhere. Untracked working files are
 * excluded: they are scratch, not documentation.
 *
 * The finding's other halves are recorded, not fixed: the benchmarks are still
 * un-automated (nothing in CI runs them, and making them a CI job is a
 * performance-budget decision, not a docs fix), and the directory was last
 * touched 2026-03-22.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** Markdown files git actually tracks. */
function trackedMarkdown(): string[] {
  const out = execFileSync('git', ['ls-files', '*.md'], { cwd: ROOT, encoding: 'utf-8' });
  return out.split('\n').filter(Boolean);
}

/** `/Users/<name>/…` or `/home/<name>/…` — a path only its author has. */
const HOME_PATH = /(^|[\s"'`(=])(\/Users\/[a-z][a-z0-9._-]*|\/home\/[a-z][a-z0-9._-]*)\//gim;

describe('R-280: no checked-in doc hardcodes a developer home directory', () => {
  it('the scan finds the repo markdown', () => {
    const files = trackedMarkdown();
    expect(files.length, 'git ls-files returned no markdown').toBeGreaterThan(20);
    expect(files).toContain('compilers/zig/benchmarks/README.md');
  });

  it('every tracked markdown file uses repo-relative paths', () => {
    const offenders: string[] = [];
    for (const rel of trackedMarkdown()) {
      const text = readFileSync(join(ROOT, rel), 'utf-8');
      for (const m of text.matchAll(HOME_PATH)) {
        const line = text.slice(0, m.index).split('\n').length;
        offenders.push(`${rel}:${line}: ${m[2]}/…`);
      }
    }
    expect(
      offenders,
      'these instructions only work on the machine they were written on',
    ).toEqual([]);
  });
});

/**
 * F-0105 (AG-BUG-061): the scan above covered Markdown only, so a home path in
 * a JSON vector (`tests/vectors/sp1/v6.0.0/vk.json` `source`), a Python
 * script's error message, or a README using a personal checkout layout
 * (`~/gitcheckout/...`) went unseen. This widens the check to EVERY tracked
 * file (a file kind no list names is exactly where the next one lands),
 * skipping only binaries (content with a NUL byte), symlinks and submodules.
 * It adds the tilde and Windows forms and drops R-280's leading-character
 * class, which let `file:///Users/…`, `key:/home/…` and `-I/home/…` through.
 * A user name may start with any character.
 *
 * `~/<dir>/` is flagged only when `<dir>` is NOT hidden: `~/.cargo`, `~/.sp1`
 * and the like are tool-standard locations every reader has; `~/gitcheckout/`
 * is one developer's directory layout. Placeholders (`/home/<user>/`,
 * `/home/$USER/`) are not names and are not flagged.
 *
 * Allowlist rules: exact file + exact matched prefix + exact hit count, each
 * with a reason. A count that is off in either direction FAILS: a second leak
 * cannot hide behind an allowlisted one, and a fixed leak forces its entry
 * out. What this does not prove: that binary files carry no home path, or that
 * other machine-specific roots (`/root/`, `/Volumes/`, `$HOME/<dir>`) are absent.
 */

/** A path segment that is a real name, not a placeholder. */
const NAME = String.raw`[^\s/\\"'\x60<>|*?:;,()\[\]{}$]+`;
/**
 * POSIX home: `/Users/<name>/` or `/home/<name>/`, preceded by anything (no
 * leading-character class: `-I/home/…` and `key:/home/…` are leaks too), except
 * a lone drive letter, which the Windows rule owns, so `C:/Users/…` counts once.
 */
const POSIX_HOME = new RegExp(String.raw`(?<!(?<![A-Za-z])[A-Za-z]:)(/(?:Users|home)/${NAME})/`, 'g');
/** Windows home: `C:\Users\<name>\`, `C:/Users/<name>/`, JSON-escaped `C:\\Users\\…`; a lone drive letter, so `file:///Users/…` is POSIX. */
const WINDOWS_HOME = new RegExp(String.raw`(?<![A-Za-z])([A-Za-z]:[\\/]+Users[\\/]+${NAME})[\\/]`, 'g');
/** `~/<non-hidden dir>/…` — a personal directory layout. */
const TILDE_HOME = new RegExp(String.raw`(~/(?!\.)${NAME})/`, 'g');

const HOME_PATH_ALLOWLIST: ReadonlyArray<{ file: string; match: string; count: number; reason: string }> = [
  {
    file: 'tests/r280-no-absolute-home-paths.test.ts',
    match: '/Users/satchmo',
    count: 1,
    reason: 'the header quotes the R-280 finding it guards against',
  },
  {
    file: 'tests/r280-no-absolute-home-paths.test.ts',
    match: '~/gitcheckout',
    count: 2,
    reason: 'the F-0105 comment names the layout the tilde rule exists to catch',
  },
  {
    file: 'tests/vectors/sp1/v6.0.0/vk.json',
    match: '/Users/siggioskarsson',
    count: 1,
    reason:
      'PENDING (F-0105): the `source` field leaks a home path, but the file is a golden/vector under ' +
      'conformance/scripts/check-golden-provenance.mjs and any edit needs a provenance-allowlist ' +
      'sign-off from the maintainer. Remove this entry when the file is fixed.',
  },
  {
    file: 'examples/go/SP1Verifier.groth16.vk.json',
    match: '/Users/siggioskarsson',
    count: 1,
    reason:
      'PENDING (F-0105): byte-identical `cp` of tests/vectors/sp1/v6.0.0/vk.json (see ' +
      'examples/go/SP1Verifier_README.md); fix together with it. Remove this entry then.',
  },
];

/** Every tracked regular file (symlinks, mode 120000, and submodules, 160000, excluded). */
function trackedFiles(): string[] {
  const out = execFileSync('git', ['ls-files', '-s', '-z'], { cwd: ROOT, encoding: 'utf-8', maxBuffer: 1 << 28 });
  return out
    .split('\0')
    .filter(Boolean)
    .map((entry) => {
      const [meta, path] = entry.split('\t');
      return { mode: meta!.split(' ')[0], path: path! };
    })
    .filter((e) => e.mode !== '120000' && e.mode !== '160000')
    .map((e) => e.path);
}

/** Every home-path match in `text`: the matched prefix (no trailing separator) and its offset. */
function findHomePaths(text: string): Array<{ match: string; index: number }> {
  const found: Array<{ match: string; index: number }> = [];
  for (const re of [POSIX_HOME, WINDOWS_HOME, TILDE_HOME]) {
    for (const m of text.matchAll(re)) found.push({ match: m[1]!, index: m.index! });
  }
  return found;
}

/** Runs the scan; a file that cannot be read is recorded, not thrown, so it fails a named assertion. */
function scanTracked() {
  const files = trackedFiles();
  const binary: string[] = [];
  const hits: Array<{ file: string; line: number; match: string }> = [];
  const unreadable: string[] = [];
  for (const rel of files) {
    let buf: Buffer;
    try {
      buf = readFileSync(join(ROOT, rel));
    } catch (e) {
      unreadable.push(`${rel}: ${(e as Error).message}`);
      continue;
    }
    if (buf.includes(0)) {
      binary.push(rel);
      continue;
    }
    const text = buf.toString('utf-8');
    for (const f of findHomePaths(text)) {
      hits.push({ file: rel, line: text.slice(0, f.index).split('\n').length, match: f.match });
    }
  }
  return { files, binary, hits, unreadable };
}

describe('F-0105: no tracked text file of any shipped kind hardcodes a home directory', () => {
  let scan: ReturnType<typeof scanTracked>;
  beforeAll(() => {
    scan = scanTracked();
  });
  const allowed = (h: { file: string; match: string }) =>
    HOME_PATH_ALLOWLIST.some((a) => a.file === h.file && a.match === h.match);

  it('the scan covers every tracked file, not an extension list (non-vacuity)', () => {
    expect(scan.files).toContain('package.json');
    expect(scan.files).toContain('compilers/zig/scripts/benchmark_compare.py');
    expect(scan.files).toContain('tests/vectors/sp1/v6.0.0/vk.json');
    // No extension at all, and an extension no list ever named.
    expect(scan.files).toContain('compilers/ruby/Gemfile');
    expect(scan.files).toContain('runar-verification/RunarVerification.lean');
    expect(scan.binary).not.toContain('compilers/ruby/Gemfile');
    // The binary skip is real but small: most of the tree is text.
    expect(scan.binary.length).toBeLessThan(scan.files.length / 10);
  });

  it('every tracked text file could be read', () => {
    expect(scan.unreadable).toEqual([]);
  });

  it('the patterns catch the shapes a paste brings in, and leave placeholders alone', () => {
    // Built from placeholders (@U = Users, @H = home, @T = tilde) so this
    // file's own source does not contain the paths it probes for.
    const fill = (t: string) => t.replace(/@U/g, 'Users').replace(/@H/g, 'home').replace(/@T/g, '~');
    const leaks = [
      'file:///@U/bob/x',
      'path:/@H/bob/x',
      'x,/@U/bob/x',
      '[/@U/bob/x]',
      '-I/@H/bob/include/',
      '/@U/_bob/x',
      '/@U/1bob/x',
      String.raw`C:\@U\bob\x`,
      String.raw`"C:\\@U\\bob\\x"`,
      'C:/@U/bob/x',
      'cd @T/gitcheckout/runar',
      '(@T/code/runar)',
    ].map(fill);
    const missed = leaks.filter((l) => findHomePaths(l).length !== 1);
    expect(missed, 'home paths the scan does not see').toEqual([]);

    const clean = [
      '@T/.cargo/bin',
      '@T/.sp1/circuits/x',
      '/path/to/runar/tests',
      '/@H/<user>/x',
      '/@H/$USER/x',
      'https://github.com/users/bob/repos',
    ].map(fill);
    const flagged = clean.filter((c) => findHomePaths(c).length !== 0);
    expect(flagged, 'non-personal paths the scan flags').toEqual([]);
  });

  it('every hit is allowlisted', () => {
    const offenders = scan.hits.filter((h) => !allowed(h)).map((h) => `${h.file}:${h.line}: ${h.match}/…`);
    expect(offenders, 'these paths only exist on the machine they were written on').toEqual([]);
  });

  it('every allowlist entry matches exactly its expected number of hits', () => {
    // A count, not "at least one": a second leak in an allowlisted file must
    // not hide behind the first, and a fixed leak forces its entry out.
    const wrong = HOME_PATH_ALLOWLIST.map((a) => ({
      entry: `${a.file} ${a.match}`,
      expected: a.count,
      actual: scan.hits.filter((h) => h.file === a.file && h.match === a.match).length,
    })).filter((r) => r.actual !== r.expected);
    expect(wrong, 'allowlist counts are out of date').toEqual([]);
  });
});
