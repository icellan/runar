import { describe, it, expect } from 'vitest';
import {
  generateReport,
  formatReportAsJSON,
  formatReportAsMarkdown,
} from '../report.js';
import { foldOnSkippedResult, type ConformanceResult, type HarnessFault } from '../runner.js';

// F-0733 (CX-BUG-011): the report marked TypeScript `available: true` and
// counted every row as a TS run, so a fold-ON skip (whose placeholder carries
// `success: true`) even added a TS success; and the JSON / Markdown were
// rendered before the harness verdict existed and carried no structured
// harness status, so a saved report from a run with a dead subprocess read as
// a normal result.
//
// What this proves: for a run with one real row, one fold-ON skipped row, one
// allowlist-excluded row and one harness fault, the saved JSON and Markdown
// credit TS with only the real row, state the skipped and excluded counts, and
// carry the harness faults and a `harness-failure` verdict; a clean run keeps
// `pass`, a failing run `fail`, an empty run `harness-failure`.
// What it does not prove: that the runner records every real fault (that is
// subprocess-integrity.test.ts), or the exit-code mapping in index.ts.

const out = (success: boolean, error = '', durationMs = 5) => ({
  irJson: '',
  scriptHex: '',
  scriptAsm: '',
  success,
  error,
  durationMs,
});

const realRow: ConformanceResult = {
  testName: 'real [.runar.ts]',
  format: '.runar.ts',
  tsCompiler: out(true, '', 10),
  goCompiler: out(true),
  irMatch: true,
  scriptMatch: true,
  errors: [],
};
const skippedRow = foldOnSkippedResult('known-divergence', '.runar.sol', 'tracked elsewhere');
// A fixture whose allowlist excludes TS: the runner supplies a failed stub.
const excludedRow: ConformanceResult = {
  testName: 'go-only [.runar.ts]',
  format: '.runar.ts',
  tsCompiler: { ...out(false, 'Format not supported by TS compiler', 0), notRun: 'excluded' },
  goCompiler: out(true),
  irMatch: true,
  scriptMatch: true,
  errors: [],
  vacuous: 'single tier',
};
const fault: HarnessFault = {
  cmd: 'ruby',
  kind: 'timeout',
  detail: 'ruby on Real.runar.rb timed out after 180000ms',
  durationMs: 180000,
};

describe('F-0733: the saved report is truthful about what ran', () => {
  const report = generateReport([realRow, skippedRow, excludedRow], { harnessFaults: [fault] });
  const ts = report.compilers.find((c) => c.name === 'TypeScript')!;

  it('credits TS only with the row it attempted', () => {
    expect(ts.testsRun).toBe(1);
    expect(ts.testsSucceeded).toBe(1);
    expect(ts.skipped).toBe(1);
    expect(ts.excluded).toBe(1);
    expect(ts.failedToStart).toBe(0);
    expect(ts.available).toBe(true);
  });

  it('does not report a timing for a tier that did not run', () => {
    const byName = Object.fromEntries(report.results.map((r) => [r.testName, r]));
    expect(byName['real [.runar.ts]']!.timings.ts).toBe(10);
    expect(byName['known-divergence [.runar.sol] (fold-on skipped)']!.timings.ts).toBeUndefined();
    expect(byName['go-only [.runar.ts]']!.timings.ts).toBeUndefined();
  });

  it('an all-skipped run does not claim TS was available', () => {
    const r = generateReport([skippedRow]);
    const t = r.compilers.find((c) => c.name === 'TypeScript')!;
    expect(t.available).toBe(false);
    expect(t.testsRun).toBe(0);
    expect(t.testsSucceeded).toBe(0);
  });

  it('carries the harness faults and verdict in the JSON', () => {
    const saved = JSON.parse(formatReportAsJSON(report)) as typeof report;
    expect(saved.verdict).toBe('harness-failure');
    expect(saved.harness?.faults).toEqual([fault]);
    expect(saved.harness?.emptyRun).toBe(false);
    const t = saved.compilers.find((c) => c.name === 'TypeScript')!;
    expect(t.testsRun).toBe(1);
  });

  it('states the verdict, faults and skipped counts in the Markdown', () => {
    const md = formatReportAsMarkdown(report);
    expect(md).toMatch(/\*\*Verdict:\*\* harness-failure/);
    expect(md).toContain('## Harness Faults');
    expect(md).toContain(fault.detail);
  });

  it('verdicts: clean = pass, failing row = fail, empty run = harness-failure', () => {
    expect(generateReport([realRow]).verdict).toBe('pass');
    const failing: ConformanceResult = { ...realRow, errors: ['Script mismatch'], scriptMatch: false };
    expect(generateReport([failing]).verdict).toBe('fail');
    expect(generateReport([], { emptyRun: true }).verdict).toBe('harness-failure');
    // A fault outranks a divergence: the run did not measure parity.
    expect(generateReport([failing], { harnessFaults: [fault] }).verdict).toBe('harness-failure');
  });
});
