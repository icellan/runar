/**
 * F-0781 (CL-BUG-205): two diagnostics described a run inaccurately.
 *
 *  1. `vacuityReason` always said "no tier output was compared with a golden
 *     file" and named BOTH artifacts, even when one side had been verified
 *     (a Go-only fixture whose IR golden is absent but whose script golden was
 *     compared: scriptGoldenChecked = 1).
 *  2. The INCOMPLETE COVERAGE banner counted tiers that a fixture's `compilers`
 *     allowlist excluded as "produced no results", which reads as a missing
 *     toolchain ("5 of 7 tiers produced no results: Rust, Python, ...") on a
 *     run where those tiers were installed and correctly not invoked.
 *
 * Proves: the vacuity reason names only the side that went unverified, with the
 * golden clause matching the fold mode; a tier whose every excluded row was an
 * allowlist exclusion is reported separately and does not trigger the INCOMPLETE
 * COVERAGE banner, while a tier with no results for any other reason still does;
 * generateReport carries the allowlist exclusions through from the rows.
 * Does not prove: that the runner populates `allowlistExcluded` for every code
 * path that builds a row (the two fixture-level builders do; stub rows do not).
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { vacuityReason } from '../runner.js';
import {
  generateReport,
  printReportToConsole,
  type ConformanceReport,
} from '../report.js';

afterEach(() => {
  delete process.env.RUNAR_DISABLE_CONSTANT_FOLDING;
});

const cmp = (compared: number) => ({ ok: true, compared });

describe('F-0781 vacuityReason', () => {
  it('names only the IR side when the script golden was compared', () => {
    const r = vacuityReason(cmp(1), cmp(1), 0, 1)!;
    expect(r).toContain('IR compared across 1 tier(s)');
    expect(r).not.toContain('script');
    expect(r).toContain('no golden file');
  });

  it('names only the script side when the IR golden was compared', () => {
    const r = vacuityReason(cmp(1), cmp(1), 1, 0)!;
    expect(r).toContain('script compared across 1 tier(s)');
    expect(r).not.toContain('IR');
  });

  it('names both sides when neither was verified', () => {
    const r = vacuityReason(cmp(1), cmp(0), 0, 0)!;
    expect(r).toContain('IR compared across 1 tier(s)');
    expect(r).toContain('script compared across 0 tier(s)');
  });

  it('is undefined when both sides were verified (two tiers, or a golden)', () => {
    expect(vacuityReason(cmp(2), cmp(2), 0, 0)).toBeUndefined();
    expect(vacuityReason(cmp(1), cmp(1), 1, 1)).toBeUndefined();
  });

  it('says the golden comparison was skipped under fold-ON, not that none matched', () => {
    process.env.RUNAR_DISABLE_CONSTANT_FOLDING = '0';
    const r = vacuityReason(cmp(1), cmp(1), 0, 0)!;
    expect(r).toContain('golden comparison skipped under fold-ON');
    expect(r).not.toContain('no golden file');
  });
});

const capture = (r: ConformanceReport): string => {
  const lines: string[] = [];
  const spy = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => {
    lines.push(a.map(String).join(' '));
  });
  try {
    printReportToConsole(r);
  } finally {
    spy.mockRestore();
  }
  return lines.join('\n').replace(/\x1b\[[0-9;]*m/g, '');
};

const base = (compilers: ConformanceReport['compilers']): ConformanceReport => ({
  timestamp: '2026-12-18T00:00:00.000Z',
  totalTests: 1,
  passed: 1,
  failed: 0,
  skipped: 0,
  vacuous: 0,
  results: [{ testName: 'go-only', status: 'pass', irMatch: true, scriptMatch: true, errors: [], timings: {} }],
  compilers,
});
const tier = (name: string, o: Partial<ConformanceReport['compilers'][number]>) => ({
  name,
  available: true,
  testsRun: 1,
  testsSucceeded: 1,
  averageDurationMs: 1,
  ...o,
});

describe('F-0781 INCOMPLETE COVERAGE banner', () => {
  it('does not call allowlist-excluded tiers missing', () => {
    const out = capture(base([
      tier('TypeScript', {}),
      tier('Go', {}),
      tier('Rust', { available: false, testsRun: 0, testsSucceeded: 0, excluded: 3, allowlistExcluded: 3 }),
    ]));
    expect(out).not.toContain('INCOMPLETE COVERAGE');
    expect(out).toContain('excluded by the fixtures');
    expect(out).toContain('Rust');
  });

  it('still flags a tier with no results for a non-allowlist reason', () => {
    const out = capture(base([
      tier('TypeScript', {}),
      tier('Go', { available: false, testsRun: 0, testsSucceeded: 0, excluded: 3, allowlistExcluded: 1 }),
    ]));
    expect(out).toContain('INCOMPLETE COVERAGE');
    expect(out).toContain('1 of 2 tiers produced no results: Go');
  });

  it('keeps flagging a tier with no allowlist information at all (previous behaviour)', () => {
    const out = capture(base([tier('TypeScript', {}), tier('Zig', { available: false, testsRun: 0, testsSucceeded: 0 })]));
    expect(out).toContain('INCOMPLETE COVERAGE');
  });
});

describe('F-0781 generateReport carries allowlist exclusions', () => {
  it('counts rows a tier was excluded from by the allowlist', () => {
    const ok = { irJson: '{}', scriptHex: '00', scriptAsm: '', success: true, durationMs: 1 };
    const rep = generateReport([
      {
        testName: 'go-only',
        tsCompiler: ok,
        goCompiler: ok,
        irMatch: true,
        scriptMatch: true,
        errors: [],
        allowlistExcluded: ['rust', 'python', 'zig', 'ruby', 'java'],
      },
    ]);
    const rust = rep.compilers.find((c) => c.name === 'Rust')!;
    expect(rust.available).toBe(false);
    expect(rust.allowlistExcluded).toBe(1);
    expect(rust.excluded).toBe(1);
    expect(rep.compilers.find((c) => c.name === 'Go')!.allowlistExcluded).toBe(0);
  });
});
