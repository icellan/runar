import { describe, expect, it, beforeAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const RELEASE_SH = resolve(ROOT, 'scripts/release.sh');
const PUBLISH_SH = resolve(ROOT, 'scripts/publish-all.sh');

// A version that exists in no tag namespace, so even a catastrophically broken
// dry run cannot collide with a real release tag.
const VERSION = '99.99.99-dryrun';

/**
 * `scripts/release.sh` is the one script in this repo that commits, tags,
 * pushes and publishes. Two recorded defects:
 *
 *   R-045 / CL-BUG-074 — it re-ran `git add -A && git commit` and
 *   `git tag "v$NEW"` that `scripts/bump-version.sh` had *already* performed
 *   two steps earlier. Under `set -euo pipefail` the duplicate commit exits 1
 *   ("nothing to commit, working tree clean") and the duplicate tag exits 128
 *   ("tag already exists"), so the release aborted *after* the bump had been
 *   committed and tagged locally and *before* anything was pushed or
 *   published — a half-finished release.
 *
 *   CL-BUG-085 — it invoked no test suite, no lint and no typecheck anywhere
 *   before commit, tag, push and publish. `grep -E 'test|vitest|pytest|cargo
 *   test|go test|rake|gradlew|conformance|lint|typecheck' scripts/release.sh`
 *   matched nothing in all 56 lines.
 *
 *   R-049 — the gate `pnpm run test:all` alone still let two vacuous passes
 *   through. A tier whose toolchain is absent is unmeasured, not green; and
 *   the conformance runner exits 0 on a filtered run that proved nothing. So
 *   the gate now (a) aborts on a missing toolchain and (b) asserts the
 *   runner's reported COUNTS against the fixtures on disk. `--check` runs
 *   every gate and releases nothing, which is the mode a human can actually
 *   exercise; the tests below drive its assertion helper directly.
 *
 * These tests drive the script's `--dry-run` mode, which prints the command
 * plan prefixed `[dry-run] ` and executes none of it. They assert the *ordered
 * sequence of commands the script would run* — an exit-0 dry run that silently
 * skipped a step would pass a bare exit-code check and prove nothing.
 *
 * Nothing here may commit, tag, push or publish. The final test pins that.
 */

function plan(...args: string[]): { stdout: string; steps: string[]; status: number } {
  let stdout = '';
  let status = 0;
  try {
    stdout = execFileSync('bash', [RELEASE_SH, ...args], {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env },
    });
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    status = e.status ?? 1;
    stdout = (e.stdout ?? '') + (e.stderr ?? '');
  }
  const steps = stdout
    .split('\n')
    .filter((l) => l.startsWith('[dry-run] '))
    .map((l) => l.slice('[dry-run] '.length).trim());
  return { stdout, steps, status };
}

const indexOfStep = (steps: string[], needle: string | RegExp): number =>
  steps.findIndex((s) => (typeof needle === 'string' ? s.includes(needle) : needle.test(s)));

describe('scripts/release.sh — dry-run command plan', () => {
  let steps: string[];
  let stdout: string;

  beforeAll(() => {
    const r = plan('--dry-run', VERSION);
    expect(r.status, `dry run exited ${r.status}:\n${r.stdout}`).toBe(0);
    steps = r.steps;
    stdout = r.stdout;
  });

  it('emits a non-empty plan (an exit-0 no-op is not a passing release)', () => {
    expect(steps.length, `no [dry-run] plan lines in:\n${stdout}`).toBeGreaterThanOrEqual(6);
  });

  it('runs a test gate, and runs it before anything is mutated', () => {
    const test = indexOfStep(steps, /pnpm run (test|test:all|test:ci)\b/);
    expect(test, `no test-suite step in plan:\n${steps.join('\n')}`).toBeGreaterThanOrEqual(0);

    const bump = indexOfStep(steps, 'scripts/bump-version.sh');
    expect(bump).toBeGreaterThanOrEqual(0);
    // The whole point of R-045 is "don't fail after you have already mutated".
    expect(test, 'the test gate must run before bump-version.sh commits and tags').toBeLessThan(bump);
  });

  it('also gates on lint and typecheck before mutating', () => {
    const bump = indexOfStep(steps, 'scripts/bump-version.sh');
    for (const gate of ['lint:silent-skips', 'typecheck']) {
      const i = indexOfStep(steps, gate);
      expect(i, `no ${gate} step in plan:\n${steps.join('\n')}`).toBeGreaterThanOrEqual(0);
      expect(i).toBeLessThan(bump);
    }
  });

  it('delegates the commit and the v-tag to bump-version.sh instead of repeating them', () => {
    const bump = steps.filter((s) => s.includes('scripts/bump-version.sh'));
    expect(bump, 'expected exactly one bump-version.sh invocation').toHaveLength(1);
    expect(bump[0]).toContain(VERSION);

    // R-045: these are the two duplicated commands that aborted the release.
    expect(
      steps.filter((s) => /^git commit\b/.test(s)),
      `release.sh must not re-commit; bump-version.sh already did:\n${steps.join('\n')}`,
    ).toHaveLength(0);
    expect(
      steps.filter((s) => /^git add\b/.test(s)),
      'release.sh must not re-stage; bump-version.sh already did',
    ).toHaveLength(0);
    expect(
      steps.filter((s) => s === `git tag v${VERSION}`),
      `release.sh must not re-create v${VERSION}; bump-version.sh already tagged it`,
    ).toHaveLength(0);
  });

  it('still creates the two Go-module tags, which bump-version.sh does not', () => {
    expect(steps).toContain(`git tag compilers/go/v${VERSION}`);
    expect(steps).toContain(`git tag packages/runar-go/v${VERSION}`);
  });

  it('pushes the branch and all three tags in one atomic push, then publishes', () => {
    // F-0297: this pinned `git push` followed by `git push origin <tags>`, the
    // two-step push that could leave the branch public without its tags.
    const pushes = steps.filter((s) => /^git push\b/.test(s));
    expect(pushes, 'expected exactly one push').toHaveLength(1);
    const push = steps.indexOf(pushes[0]!);
    // F-0298: the plan also runs `publish-all.sh --preflight`, before the bump.
    const publish = indexOfStep(steps, /scripts\/publish-all\.sh$/);

    expect(publish, 'no publish-all.sh in plan').toBeGreaterThanOrEqual(0);

    expect(steps[push]).toBe(
      `git push --atomic --no-follow-tags origin HEAD:refs/heads/main refs/tags/v${VERSION} ` +
        `refs/tags/compilers/go/v${VERSION} refs/tags/packages/runar-go/v${VERSION}`,
    );

    const bump = indexOfStep(steps, 'scripts/bump-version.sh');
    expect(bump).toBeLessThan(push);
    expect(push).toBeLessThan(publish);
    expect(publish, 'publish must be the last step').toBe(steps.length - 1);

    const preflight = indexOfStep(steps, /scripts\/publish-all\.sh --preflight$/);
    expect(preflight, 'no publisher pre-flight in plan').toBeGreaterThanOrEqual(0);
    expect(preflight, 'the publisher pre-flight must precede the bump').toBeLessThan(bump);
    expect(steps.filter((s) => s.includes('publish-all.sh'))).toHaveLength(2);
  });
});

// F-0735 (CX-BUG-025): the test above checks the tag push with
// `toContain(`v${VERSION}`)` on the same string that it checks for
// `compilers/go/v${VERSION}` and `packages/runar-go/v${VERSION}`. Both Go
// refs CONTAIN the main `v${VERSION}` substring, so a push of the two Go tags
// alone satisfies all three assertions and the main release tag could go
// missing unnoticed. It also asserts the Go tags are created, but not that
// they are created BEFORE the push that publishes them.
//
// `tagPushProblems` compares the push's complete ref arguments against the
// exact expected set and checks the creation order. What this proves: the real
// plan satisfies it, and synthetic plans that (a) push both Go refs and omit
// the main ref, (b) push an extra or duplicated ref, (c) create a Go tag after
// the push, or (d) never create one, are each reported. What it does not
// prove: that the tags point at the right commit, or that bump-version.sh
// really creates the main tag (the delegation test above pins that).
function tagPushProblems(steps: string[], version: string): string[] {
  const problems: string[] = [];
  const goTags = [`compilers/go/v${version}`, `packages/runar-go/v${version}`];
  // F-0297: the branch travels in the same atomic push, and refs are full names.
  const expected = ['HEAD:refs/heads/main', ...[`v${version}`, ...goTags].map((t) => `refs/tags/${t}`)].sort();

  const pushes = steps
    .map((s, i) => [i, s] as const)
    .filter(([, s]) => /^git push(\s|$)/.test(s));
  if (pushes.length !== 1) {
    problems.push(`expected exactly one tag push, found ${pushes.length}`);
    return problems;
  }
  const [pushIdx, pushStep] = pushes[0]!;
  const words = pushStep.split(/\s+/).slice(2);
  if (!words.includes('--atomic')) problems.push('the push is not --atomic');
  const refs = words.filter((w) => !w.startsWith('--')).slice(1).sort();
  if (JSON.stringify(refs) !== JSON.stringify(expected)) {
    problems.push(`tag push refs [${refs.join(', ')}] != expected [${expected.join(', ')}]`);
  }
  for (const tag of goTags) {
    const created = steps.map((s, i) => (s === `git tag ${tag}` ? i : -1)).filter((i) => i >= 0);
    if (created.length !== 1) {
      problems.push(`expected exactly one \`git tag ${tag}\`, found ${created.length}`);
    } else if (created[0]! >= pushIdx) {
      problems.push(`\`git tag ${tag}\` (step ${created[0]}) does not precede the tag push (step ${pushIdx})`);
    }
  }
  return problems;
}

describe('scripts/release.sh — the tag push carries exactly the three release tags (F-0735)', () => {
  const V = VERSION;
  const good = [
    'scripts/bump-version.sh ' + V,
    `git tag compilers/go/v${V}`,
    `git tag packages/runar-go/v${V}`,
    `git push --atomic origin HEAD:refs/heads/main refs/tags/v${V} refs/tags/compilers/go/v${V} refs/tags/packages/runar-go/v${V}`,
    'scripts/publish-all.sh',
  ];

  it('the real dry-run plan pushes exactly {v, compilers/go/v, packages/runar-go/v}, after creating both Go tags', () => {
    const r = plan('--dry-run', V);
    expect(r.status, r.stdout).toBe(0);
    expect(tagPushProblems(r.steps, V)).toEqual([]);
  });

  it('accepts a well-formed plan whatever the ref order', () => {
    expect(tagPushProblems(good, V)).toEqual([]);
    const reordered = [...good];
    reordered[3] = `git push --atomic origin refs/tags/packages/runar-go/v${V} refs/tags/v${V} HEAD:refs/heads/main refs/tags/compilers/go/v${V}`;
    expect(tagPushProblems(reordered, V)).toEqual([]);
  });

  it('rejects a push of both Go refs that omits the main release ref', () => {
    const broken = [...good];
    broken[3] = `git push --atomic origin HEAD:refs/heads/main refs/tags/compilers/go/v${V} refs/tags/packages/runar-go/v${V}`;
    // The old assertions (substring checks on the same string) all pass here.
    expect(broken[3]).toContain(`v${V}`);
    expect(broken[3]).toContain(`compilers/go/v${V}`);
    expect(broken[3]).toContain(`packages/runar-go/v${V}`);
    const problems = tagPushProblems(broken, V);
    expect(problems.length).toBeGreaterThan(0);
    expect(problems.join('\n')).toMatch(/!= expected/);
  });

  it('rejects a push with an extra or duplicated ref', () => {
    const extra = [...good];
    extra[3] = `${good[3]} refs/tags/v0.0.1`;
    expect(tagPushProblems(extra, V)).not.toEqual([]);
    const dup = [...good];
    dup[3] = `${good[3]} refs/tags/compilers/go/v${V}`;
    expect(tagPushProblems(dup, V)).not.toEqual([]);
  });

  it('rejects a Go tag created after the push, or never created', () => {
    const late = [good[0]!, good[2]!, good[3]!, good[1]!, good[4]!];
    expect(tagPushProblems(late, V).join('\n')).toMatch(/does not precede/);
    const never = good.filter((s) => s !== `git tag packages/runar-go/v${V}`);
    expect(tagPushProblems(never, V).join('\n')).toMatch(/exactly one `git tag packages\/runar-go/);
  });

  it('rejects a push that is not atomic, that omits the branch, or a separate branch push (F-0297)', () => {
    expect(tagPushProblems(good.map((s) => s.replace(' --atomic', '')), V)).toEqual(['the push is not --atomic']);
    expect(tagPushProblems(good.map((s) => s.replace(' HEAD:refs/heads/main', '')), V).join('\n')).toMatch(/!= expected/);
    expect(tagPushProblems([...good.slice(0, 3), 'git push', ...good.slice(3)], V)).not.toEqual([]);
  });

  it('rejects a plan with no tag push, or two', () => {
    expect(tagPushProblems(good.filter((s) => !s.startsWith('git push')), V)).not.toEqual([]);
    expect(tagPushProblems([...good, good[3]!], V)).not.toEqual([]);
  });
});


describe('scripts/release.sh — flags', () => {
  it('--skip-tests drops only the test gate, keeps the rest of the plan, and warns', () => {
    const withTests = plan('--dry-run', VERSION);
    const skipped = plan('--dry-run', '--skip-tests', VERSION);
    expect(skipped.status).toBe(0);

    expect(indexOfStep(skipped.steps, /pnpm run test/)).toBe(-1);
    expect(skipped.steps.length).toBeLessThan(withTests.steps.length);

    // Everything that is not a test step survives.
    for (const needle of [
      'scripts/bump-version.sh',
      `git tag compilers/go/v${VERSION}`,
      'git push',
      /scripts\/publish-all\.sh --preflight$/,
      /scripts\/publish-all\.sh$/,
    ]) {
      expect(indexOfStep(skipped.steps, needle), `--skip-tests dropped ${needle}`).toBeGreaterThanOrEqual(0);
    }
    expect(skipped.stdout.toUpperCase()).toContain('WARNING');
  });

  it('rejects an unknown flag and a missing version instead of guessing', () => {
    expect(plan('--dry-run', '--nope', VERSION).status).not.toBe(0);
    expect(plan('--dry-run').status).not.toBe(0);
  });
});

describe('scripts/release.sh — the dry run must not touch git state', () => {
  it('creates no commit and no tag in this checkout', () => {
    const head = () => execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
    const before = head();
    plan('--dry-run', VERSION);
    expect(head()).toBe(before);
    const tags = execFileSync('git', ['tag', '--list', `*${VERSION}*`], { cwd: ROOT, encoding: 'utf8' }).trim();
    expect(tags, `dry run created tags: ${tags}`).toBe('');
  });

  it('routes every side-effecting command through the dry-run guard', () => {
    const src = readFileSync(RELEASE_SH, 'utf8');
    const offenders = src
      .split('\n')
      .map((line, i) => [i + 1, line] as const)
      .filter(([, line]) => !line.trimStart().startsWith('#'))
      // A bare `git push` / `git tag` / `git commit` / `pnpm -r publish` at the
      // start of a statement bypasses the guard and would fire for real.
      .filter(([, line]) => /(^|;|&&|\|\||!)\s*(git\s+(push|tag|commit|add)|pnpm\s+-r\s+publish|cargo\s+publish|npm\s+publish)\b/.test(line));
    expect(
      offenders.map(([n, l]) => `${n}: ${l.trim()}`),
      'unguarded side-effecting command in release.sh',
    ).toEqual([]);
  });
});


/**
 * Drive one of release.sh's gate helpers directly. Sourcing the script with
 * RUNAR_RELEASE_LIB=1 defines the helpers and runs nothing else, so the gate
 * logic is testable without a release — and, more to the point, testable
 * against the *vacuous* runner output that an exit-code check waves through.
 */
function lib(fn: string, ...args: string[]): { status: number; out: string } {
  try {
    const out = execFileSync(
      'bash',
      ['-c', 'RUNAR_RELEASE_LIB=1 . "$1"; shift; "$@"', 'bash', RELEASE_SH, fn, ...args],
      { cwd: ROOT, encoding: 'utf8', env: { ...process.env, RUNAR_RELEASE_ROOT: ROOT } },
    );
    return { status: 0, out };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return { status: e.status ?? 1, out: (e.stdout ?? '') + (e.stderr ?? '') };
  }
}

describe('scripts/release.sh — the gates R-049 added', () => {
  let steps: string[];

  beforeAll(() => {
    const r = plan('--dry-run', VERSION);
    expect(r.status, r.stdout).toBe(0);
    steps = r.steps;
  });

  it('gates on toolchains, the 7-tier golden board and the script-size baseline, all before mutating', () => {
    const bump = indexOfStep(steps, 'scripts/bump-version.sh');
    expect(bump).toBeGreaterThanOrEqual(0);

    const gates: Array<[string, RegExp]> = [
      ['toolchain check', /command -v .*\bzig\b.*\bruby\b/],
      ['7-tier golden conformance', /conformance && .*npx tsx runner\/index\.ts/],
      ['script-size baseline', /script-size-check/],
    ];
    for (const [name, re] of gates) {
      const i = indexOfStep(steps, re);
      expect(i, `no ${name} gate in plan:\n${steps.join('\n')}`).toBeGreaterThanOrEqual(0);
      expect(i, `the ${name} gate must run before bump-version.sh`).toBeLessThan(bump);
    }
  });

  it('pins the conformance concurrency (the default limiter has OOM-killed release boxes)', () => {
    const i = indexOfStep(steps, /npx tsx runner\/index\.ts/);
    expect(steps[i]).toMatch(/RUNAR_CONFORMANCE_CONCURRENCY=\d+/);
  });

  it('aborts when a tier toolchain is missing rather than releasing on a partial board', () => {
    // command -v is a builtin, so an empty PATH still resolves nothing.
    let status = 0;
    let out = '';
    try {
      out = execFileSync(
        'bash',
        ['-c', 'RUNAR_RELEASE_LIB=1 . "$1"; PATH=/nonexistent-dir gate_toolchains', 'bash', RELEASE_SH],
        { cwd: ROOT, encoding: 'utf8', env: { ...process.env, RUNAR_RELEASE_ROOT: ROOT } },
      );
    } catch (err) {
      const e = err as { status?: number; stdout?: string; stderr?: string };
      status = e.status ?? 1;
      out = (e.stdout ?? '') + (e.stderr ?? '');
    }
    expect(status, `gate_toolchains passed with an empty PATH:\n${out}`).not.toBe(0);
    expect(out).toMatch(/missing toolchains/);
  });
});

/**
 * F-0154. The 28 runar-testing files that drive the Go / Zig / Java / Rust CLIs
 * skip on a dev clone where those binaries are not built, and fail only when
 * CI=true / GITHUB_ACTIONS=true / RUNAR_REQUIRE_NATIVE_COMPILERS=1 says skipping
 * is not allowed. Before that gate existed they were this release's only HARD
 * check that the native CLIs were built (Step 2 builds TS + Rust only, the
 * toolchain gate checks commands, not outputs, and the conformance runner only
 * warns). So the release must refuse missing outputs itself, and must run the
 * suite with the require flag set.
 */
function nativeGateAt(root: string): { status: number; out: string } {
  try {
    const out = execFileSync(
      'bash',
      ['-c', 'RUNAR_RELEASE_LIB=1 . "$1"; gate_native_outputs', 'bash', RELEASE_SH],
      { cwd: ROOT, encoding: 'utf8', env: { ...process.env, RUNAR_RELEASE_ROOT: root } },
    );
    return { status: 0, out };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return { status: e.status ?? 1, out: (e.stdout ?? '') + (e.stderr ?? '') };
  }
}

describe('scripts/release.sh — the native compiler outputs gate (F-0154)', () => {
  it('runs the native-output check and the require-flagged test suite before mutating', () => {
    const { steps, status, stdout } = plan('--dry-run', VERSION);
    expect(status, stdout).toBe(0);
    const bump = indexOfStep(steps, 'scripts/bump-version.sh');
    const check = indexOfStep(steps, /test -e .*compilers\/go\/runar-go/);
    const suite = indexOfStep(steps, /pnpm run test:all/);
    expect(check, `no native-output check in plan:\n${steps.join('\n')}`).toBeGreaterThanOrEqual(0);
    expect(check, 'the native-output check must precede the test suite').toBeLessThan(suite);
    expect(suite).toBeLessThan(bump);
    expect(steps[suite], 'test:all must run with the native gate held shut').toMatch(
      /RUNAR_REQUIRE_NATIVE_COMPILERS=1 pnpm run test:all/,
    );
  });

  it('aborts, naming each build command, when the native outputs are missing', () => {
    const empty = mkdtempSync(join(tmpdir(), 'runar-f0154-release-'));
    const r = nativeGateAt(empty);
    expect(r.status, `gate_native_outputs passed on an empty tree:\n${r.out}`).not.toBe(0);
    for (const needle of [
      'compilers/go/runar-go',
      'cd compilers/go && go build -o runar-go .',
      'compilers/rust/target/release/runar-compiler-rust',
      'cd compilers/rust && cargo build --release',
      'compilers/zig/zig-out/bin/runar-zig',
      'cd compilers/zig && zig build -Doptimize=ReleaseSafe',
      'compilers/java/build/libs',
      'cd compilers/java && ./gradlew jar',
    ]) {
      expect(r.out).toContain(needle);
    }
  });

  it('passes when all four outputs exist (control: the gate is not stuck shut)', () => {
    const root = mkdtempSync(join(tmpdir(), 'runar-f0154-release-'));
    for (const p of ['compilers/go', 'compilers/rust/target/release', 'compilers/zig/zig-out/bin', 'compilers/java/build/libs']) {
      mkdirSync(join(root, p), { recursive: true });
    }
    for (const p of [
      'compilers/go/runar-go',
      'compilers/rust/target/release/runar-compiler-rust',
      'compilers/zig/zig-out/bin/runar-zig',
      'compilers/java/build/libs/runar-java-compiler.jar',
    ]) {
      writeFileSync(join(root, p), '');
    }
    const r = nativeGateAt(root);
    expect(r.status, r.out).toBe(0);
  });
});

describe('scripts/release.sh — the conformance gate refuses a vacuous pass', () => {
  let dir: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'runar-release-gate-'));
  });

  // The runner colours its summary line, so the green fixture below carries
  // real escape codes: the gate has to strip ANSI before it can match.
  const ESC = String.fromCharCode(27);
  const BOLD = `${ESC}[1m`;
  const RESET = `${ESC}[0m`;
  const GREEN = `${ESC}[32m`;

  const logWith = (name: string, body: string): string => {
    const p = join(dir, name);
    writeFileSync(p, body, 'utf8');
    return p;
  };

  it('accepts a full green board, colour codes and all', () => {
    const log = logWith(
      'green.log',
      `  PASS p2pkh\n${BOLD}Summary:${RESET} ${GREEN}74 passed${RESET}, 0 failed, 0 skipped (74 total)\n`,
    );
    const r = lib('assert_conformance_summary', log, '74');
    expect(r.status, r.out).toBe(0);
    expect(r.out).toMatch(/74\/74 fixtures passed/);
  });

  it('rejects a filtered run that exercised fewer fixtures than exist on disk', () => {
    const log = logWith('short.log', 'Summary: 3 passed, 0 failed, 71 skipped (74 total)\n');
    const r = lib('assert_conformance_summary', log, '74');
    expect(r.status).not.toBe(0);
    expect(r.out).toMatch(/only 3 of 74/);
  });

  it('rejects the 0-passed/0-failed board that every exit-code check calls green', () => {
    const log = logWith('vacuous.log', 'Summary: 0 passed, 0 failed, 0 skipped (0 total)\n');
    const r = lib('assert_conformance_summary', log, '74');
    expect(r.status, `a 0/0 board was accepted:\n${r.out}`).not.toBe(0);
  });

  it('F-049: parses the vacuous-count Summary and rejects vacuous rows as not passed', () => {
    const green = logWith('vac-green.log', 'Summary: 74 passed, 0 failed, 0 skipped, 0 vacuous (74 total)\n');
    expect(lib('assert_conformance_summary', green, '74').status).toBe(0);
    const vac = logWith('vac.log', 'Summary: 70 passed, 0 failed, 0 skipped, 4 vacuous (74 total)\n');
    const r = lib('assert_conformance_summary', vac, '74');
    expect(r.status).not.toBe(0);
    expect(r.out).toMatch(/only 70 of 74/);
  });

  it('rejects a board with failures', () => {
    const log = logWith('red.log', 'Summary: 73 passed, 1 failed, 0 skipped (74 total)\n');
    const r = lib('assert_conformance_summary', log, '74');
    expect(r.status).not.toBe(0);
    expect(r.out).toMatch(/1 conformance fixture/);
  });

  it('treats a missing summary line as failure, not as silence', () => {
    const log = logWith('crashed.log', 'Error: Cannot find module tsx\n');
    const r = lib('assert_conformance_summary', log, '74');
    expect(r.status).not.toBe(0);
    expect(r.out).toMatch(/no Summary line/);
  });

  it('counts the fixtures on disk rather than trusting a hardcoded number', () => {
    const r = lib('conformance_fixture_count');
    expect(r.status, r.out).toBe(0);
    expect(Number(r.out.trim())).toBeGreaterThan(50);
  });
});

describe('scripts/release.sh — --check', () => {
  it('is rejected alongside --dry-run: one prints the plan, the other runs the gates', () => {
    const r = plan('--dry-run', '--check', VERSION);
    expect(r.status).not.toBe(0);
    expect(r.stdout).toMatch(/mutually exclusive/);
  });

  it('routes every irreversible command through the mutate guard', () => {
    // Same shape as the R-045 guard test, restated for --check: the mode that
    // runs the gates for real must not be able to reach a git or publish
    // command.
    const src = readFileSync(RELEASE_SH, 'utf8');
    // Named, not counted: a count (it was `>= 6`) says nothing about which
    // command lost its guard, and F-0297 merged two pushes into one.
    for (const cmd of [
      /^\s*mutate "\$ROOT\/scripts\/bump-version\.sh"/m,
      /^\s*mutate git tag "\$1"/m,
      /^\s*if ! mutate git push --atomic /m,
      /^\s*mutate "\$ROOT\/scripts\/publish-all\.sh"/m,
    ]) {
      expect(src, `not mutate-guarded: ${cmd}`).toMatch(cmd);
    }
    // Every mention of a mutating script outside those lines is the pre-flight.
    const calls = src
      .split('\n')
      .filter((l) => /^[^#]*"\$ROOT\/scripts\/(bump-version|publish-all)\.sh"/.test(l) && !/^\s*mutate /.test(l));
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatch(/^gate "\$ROOT\/scripts\/publish-all\.sh" --preflight /);
    expect(src).toMatch(/if \[ -n "\$DRY_RUN" \] \|\| \[ -n "\$CHECK" \]/);
  });
});

/**
 * `scripts/publish-all.sh` is the registry side of the release. Recorded
 * defects (R-049):
 *
 *   * `return 1` in the twine failure path — a `return` in a script body, not
 *     a function, so bash answered "return: can only `return` from a function
 *     or sourced script" and the operator never saw the upload error.
 *   * no publish path for the Ruby gem, even though README.md documents
 *     `gem install runar-lang` and bump-version.sh bumps the gemspec on every
 *     release. Java and Zig have no upload channel at all, which is now
 *     stated in the output instead of being silently absent.
 *
 * --dry-run is a pure plan printer, so these tests are offline: nothing here
 * contacts npm, crates.io, PyPI or RubyGems.
 */
describe('scripts/publish-all.sh — dry-run plan', () => {
  let out: string;

  beforeAll(() => {
    out = execFileSync('bash', [PUBLISH_SH, '--dry-run'], {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env },
    });
  });

  it('plans an upload for every tier that has a registry', () => {
    const tiers: Array<[string, RegExp]> = [
      ['npm', /\[dry-run\].*pnpm -r publish --access public/],
      ['crates.io', /\[dry-run\].*cargo publish/],
      ['PyPI', /\[dry-run\].*twine upload dist/],
      ['RubyGems', /\[dry-run\].*gem build runar\.gemspec.*gem push/],
    ];
    for (const [tier, re] of tiers) {
      expect(out, `no ${tier} publish step in the plan:\n${out}`).toMatch(re);
    }
  });

  it('publishes the three Rust crates in dependency order', () => {
    const crates = ['compilers/rust', 'packages/runar-rs-macros', 'packages/runar-rs'];
    const at = crates.map((c) => out.indexOf(`${c} && cargo publish`));
    expect(
      at.every((i) => i >= 0),
      `not all crates in the plan:\n${out}`,
    ).toBe(true);
    expect(at[0]).toBeLessThan(at[1]);
    expect(at[1]).toBeLessThan(at[2]);
  });

  it('names the tiers it does NOT upload instead of omitting them', () => {
    expect(out).toMatch(/Go modules \(git tags\)/);
    expect(out).toMatch(/Zig package \(git tags\)/);
    expect(out, 'the Java gap must be visible at release time').toMatch(/Java packages — NOT PUBLISHED/);
  });

  it('does not claim anything was published', () => {
    expect(out).not.toMatch(/npm packages published$/m);
    expect(out).toMatch(/not performed/);
  });

  it('rejects an unrecognised argument rather than treating it as a real publish', () => {
    let status = 0;
    try {
      execFileSync('bash', [PUBLISH_SH, '--nope'], { cwd: ROOT, encoding: 'utf8', stdio: 'pipe' });
    } catch (err) {
      status = (err as { status?: number }).status ?? 1;
    }
    expect(status).not.toBe(0);
  });

  it('has no `return` outside a function (the bash diagnostic that masked the twine error)', () => {
    const lines = readFileSync(PUBLISH_SH, 'utf8').split('\n');
    let depth = 0;
    const offenders: string[] = [];
    lines.forEach((line, i) => {
      if (/^[A-Za-z_][A-Za-z0-9_]*\(\)\s*\{/.test(line)) depth += 1;
      else if (depth > 0 && /^\}/.test(line)) depth -= 1;
      else if (depth === 0 && /^\s*return\b/.test(line)) offenders.push(`${i + 1}: ${line.trim()}`);
    });
    expect(
      offenders,
      'a `return` in the script body exits with a shell diagnostic, not your error',
    ).toEqual([]);
  });
});


/**
 * R-049, found while running `--check` for real: the release gate was
 * `pnpm --filter runar-conformance run script-size-check`, and conformance/ is
 * not a pnpm workspace member (pnpm-workspace.yaml lists packages/* and
 * integration/ts). pnpm printed "No projects matched the filters" and exited
 * 0, so the gate — and the CI job of the same name — ran nothing at all.
 */
describe('scripts/release.sh — the script-size gate runs something', () => {
  let dir: string;

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'runar-release-size-'));
  });

  const logWith = (name: string, body: string): string => {
    const p = join(dir, name);
    writeFileSync(p, body, 'utf8');
    return p;
  };

  it('does not invoke the checker through a pnpm filter that matches no project', () => {
    const src = readFileSync(RELEASE_SH, 'utf8');
    const live = src
      .split('\n')
      .filter((l) => !l.trimStart().startsWith('#'))
      .join('\n');
    expect(live, 'pnpm --filter runar-conformance exits 0 having run nothing').not.toMatch(
      /--filter runar-conformance/,
    );
    expect(live).toMatch(/runner\/script-size-check\.ts/);
  });

  it('accepts a full board', () => {
    const log = logWith('ok.log', 'Summary: ok=74 warn=0 fail=0 missing=0 (total=74)\n');
    const r = lib('assert_script_size_summary', log, '74');
    expect(r.status, r.out).toBe(0);
    expect(r.out).toMatch(/74\/74 fixtures within the size baseline/);
  });

  it('rejects a regression and a fixture with no baseline', () => {
    const failed = lib(
      'assert_script_size_summary',
      logWith('fail.log', 'Summary: ok=73 warn=0 fail=1 missing=0 (total=74)\n'),
      '74',
    );
    expect(failed.status).not.toBe(0);

    const missing = lib(
      'assert_script_size_summary',
      logWith('missing.log', 'Summary: ok=73 warn=0 fail=0 missing=1 (total=74)\n'),
      '74',
    );
    expect(missing.status, 'an unbaselined fixture is unmeasured, not passing').not.toBe(0);
  });

  it('rejects a run that covered fewer fixtures than exist, and one with no summary at all', () => {
    const short = lib(
      'assert_script_size_summary',
      logWith('short.log', 'Summary: ok=2 warn=0 fail=0 missing=0 (total=2)\n'),
      '74',
    );
    expect(short.status).not.toBe(0);
    expect(short.out).toMatch(/covered 2 of 74/);

    const silent = lib(
      'assert_script_size_summary',
      logWith('silent.log', 'No projects matched the filters\n'),
      '74',
    );
    expect(silent.status, 'the exact output the broken gate produced must not pass').not.toBe(0);
    expect(silent.out).toMatch(/no Summary line/);
  });

  // F-0825 / CX-BUG-020: the grep stopped at `missing=N`, so a summary with no
  // `(total=N)` matched, sed left the whole line in $total, `[ "$total" -lt ... ]`
  // errored (status 2, which `if` reads as false) and the gate echoed "ok".
  // Proves a malformed summary fails and says so, distinct from a short run.
  // Does not prove the real checker never emits such a line.
  it('rejects a malformed summary with no (total=N) instead of passing it', () => {
    const r = lib(
      'assert_script_size_summary',
      logWith('no-total.log', 'Summary: ok=4 warn=0 fail=0 missing=0\n'),
      '4',
    );
    expect(r.status, `a summary with no total was accepted:\n${r.out}`).not.toBe(0);
    expect(r.out).toMatch(/malformed/);
    expect(r.out).not.toMatch(/fixtures within the size baseline/);
  });
});
