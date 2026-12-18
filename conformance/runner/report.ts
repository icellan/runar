import type { ConformanceResult, CompilerOutput, HarnessFault } from './runner.js';

// ---------------------------------------------------------------------------
// Report types
// ---------------------------------------------------------------------------

export interface ConformanceReport {
  timestamp: string;
  totalTests: number;
  passed: number;
  failed: number;
  skipped: number;
  /**
   * Rows that ran without error but verified nothing — fewer than two tiers
   * compared and no golden checked (F-049). Never included in `passed`.
   */
  vacuous: number;
  results: TestResult[];
  compilers: CompilerInfo[];
  /**
   * F-0733: the run's verdict, computed BEFORE the report is rendered so a
   * saved JSON / Markdown report carries it. `harness-failure` means the runner
   * could not obtain a verdict (a compiler subprocess died, or no fixture was
   * evaluated) and outranks `fail`: such a run proves nothing about parity.
   * Always set by `generateReport`; optional only so hand-built reports and
   * reports saved by older runners still type-check.
   */
  verdict?: 'pass' | 'fail' | 'harness-failure';
  /** The harness faults behind a `harness-failure` verdict. */
  harness?: { faults: HarnessFault[]; emptyRun: boolean };
}

export interface GenerateReportOptions {
  /** Harness faults recorded during the run (`getHarnessFaults()`). */
  harnessFaults?: readonly HarnessFault[];
  /** True when the run evaluated no fixtures at all (`emptyFixtureSetError`). */
  emptyRun?: boolean;
}

export interface TestResult {
  testName: string;
  status: 'pass' | 'fail' | 'skip' | 'vacuous';
  irMatch: boolean;
  scriptMatch: boolean;
  errors: string[];
  /** Why a 'vacuous' row verified nothing (F-049). */
  vacuousReason?: string;
  timings: {
    ts?: number;
    go?: number;
    rust?: number;
    python?: number;
    zig?: number;
    ruby?: number;
    java?: number;
  };
}

export interface CompilerInfo {
  name: string;
  available: boolean;
  /** Rows this tier was actually invoked for (F-0733: not rows it was excluded from or skipped on). */
  testsRun: number;
  testsSucceeded: number;
  averageDurationMs: number;
  /** Rows the tier was excluded from (compilers allowlist, unsupported format, binary absent). */
  excluded?: number;
  /** Rows no tier ran on (fold-ON allowlisted, or no source to compile). */
  skipped?: number;
  /** Attempted rows where the tier's process could not even be spawned. */
  failedToStart?: number;
  /**
   * F-0781: of `excluded`, rows the fixture's `compilers` allowlist excluded the
   * tier from on purpose. A tier whose every excluded row was one of these was
   * not missing, just not wanted on these fixtures.
   */
  allowlistExcluded?: number;
}

// ---------------------------------------------------------------------------
// Report generation
// ---------------------------------------------------------------------------

/**
 * N-374: a tier is "available" only if it actually ran. A result is not
 * evidence of that when the child could not even be spawned (`spawn java
 * ENOENT`): every fixture then carries a defined-but-failed result, and
 * "has any result" used to read as available.
 */
const SPAWN_ENOENT_RE = /\bspawn \S+ ENOENT\b/;
function tierRan(outputs: CompilerOutput[]): boolean {
  return outputs.some((o) => o.success || !SPAWN_ENOENT_RE.test(o.error ?? ''));
}

/** Per-tier counts: attempted / excluded / skipped / failed-to-start. */
function tierInfo(
  name: string,
  id: string,
  results: ConformanceResult[],
  pick: (r: ConformanceResult) => CompilerOutput | undefined,
): CompilerInfo {
  const attempted: CompilerOutput[] = [];
  let excluded = 0;
  let skipped = 0;
  let allowlistExcluded = 0;
  for (const r of results) {
    const o = pick(r);
    // A row on which no tier ran (fold-ON skip, no source) is `skipped` for
    // every tier; a tier with no output or a stub on a row others ran is
    // `excluded` from it.
    if (r.tsCompiler.notRun === 'skipped') skipped++;
    else if (o === undefined || o.notRun !== undefined) {
      excluded++;
      if (r.allowlistExcluded?.includes(id)) allowlistExcluded++;
    } else attempted.push(o);
  }
  const succeeded = attempted.filter((o) => o.success);
  const durations = succeeded.map((o) => o.durationMs);
  return {
    name,
    available: tierRan(attempted),
    testsRun: attempted.length,
    testsSucceeded: succeeded.length,
    averageDurationMs: durations.length > 0 ? durations.reduce((a, b) => a + b, 0) / durations.length : 0,
    excluded,
    skipped,
    allowlistExcluded,
    failedToStart: attempted.filter((o) => !o.success && SPAWN_ENOENT_RE.test(o.error ?? '')).length,
  };
}

/** Build a structured ConformanceReport from raw runner results. */
export function generateReport(
  results: ConformanceResult[],
  opts: GenerateReportOptions = {},
): ConformanceReport {
  const timestamp = new Date().toISOString();

  const testResults: TestResult[] = results.map((r) => {
    const hasErrors = r.errors.length > 0;

    // A tier that produced NO result (undefined) was not run for this fixture
    // (allowlisted out, or its binary was unavailable) — distinct from a tier
    // that ran and FAILED (a defined result with success=false). A fixture is
    // genuinely "skipped" only when nothing was evaluated at all. TS always has
    // a result, so treat its source-not-found stub as "not run" too. Java is
    // included here — the old check omitted it entirely.
    const notRun = (c?: { success: boolean }) => c === undefined;
    const tsNotRun = !r.tsCompiler.success && /not found/i.test(r.tsCompiler.error ?? '');
    const allCompilersSkipped =
      tsNotRun &&
      notRun(r.goCompiler) && notRun(r.rustCompiler) && notRun(r.pythonCompiler) &&
      notRun(r.zigCompiler) && notRun(r.rubyCompiler) && notRun(r.javaCompiler);

    let status: TestResult['status'];
    if (hasErrors || !r.irMatch || !r.scriptMatch) {
      // A real mismatch or error is ALWAYS a failure — it must never be masked
      // as a skip (which drops it from report.failed and passes CI). The old
      // code checked all-skipped FIRST, so a fixture where every tier failed
      // (all success=false) was reported 'skip' and hidden (audit #17).
      status = 'fail';
    } else if (allCompilersSkipped) {
      status = 'skip';
    } else if (r.vacuous !== undefined) {
      // F-049: no error, but nothing was compared either. Reporting this as
      // 'pass' made a compile-success check indistinguishable from a
      // cross-validated one.
      status = 'vacuous';
    } else {
      status = 'pass';
    }

    return {
      testName: r.testName,
      status,
      irMatch: r.irMatch,
      scriptMatch: r.scriptMatch,
      errors: r.errors,
      ...(status === 'vacuous' ? { vacuousReason: r.vacuous } : {}),
      timings: {
        ts: r.tsCompiler.notRun ? undefined : r.tsCompiler.durationMs,
        go: r.goCompiler?.durationMs,
        rust: r.rustCompiler?.durationMs,
        python: r.pythonCompiler?.durationMs,
        zig: r.zigCompiler?.durationMs,
        ruby: r.rubyCompiler?.durationMs,
        java: r.javaCompiler?.durationMs,
      },
    };
  });

  // Compiler statistics (F-0733: a tier is credited only with rows it was
  // actually invoked for; excluded / skipped / failed-to-start are explicit).
  const compilers: CompilerInfo[] = [
    tierInfo('TypeScript', 'ts', results, (r) => r.tsCompiler),
    tierInfo('Go', 'go', results, (r) => r.goCompiler),
    tierInfo('Rust', 'rust', results, (r) => r.rustCompiler),
    tierInfo('Python', 'python', results, (r) => r.pythonCompiler),
    tierInfo('Zig', 'zig', results, (r) => r.zigCompiler),
    tierInfo('Ruby', 'ruby', results, (r) => r.rubyCompiler),
    // Java: keep in step with `runner.ts`'s tier list. This block was once
    // missing while `javaCompiler` was already compared, so the banner read
    // like "Java did not run" and a 7-tier parity claim looked like 6.
    tierInfo('Java', 'java', results, (r) => r.javaCompiler),
  ];

  const faults = [...(opts.harnessFaults ?? [])];
  const emptyRun = opts.emptyRun === true;
  const failed = testResults.filter((r) => r.status === 'fail').length;
  const verdict: NonNullable<ConformanceReport['verdict']> =
    faults.length > 0 || emptyRun ? 'harness-failure' : failed > 0 ? 'fail' : 'pass';

  return {
    timestamp,
    totalTests: results.length,
    passed: testResults.filter((r) => r.status === 'pass').length,
    failed: testResults.filter((r) => r.status === 'fail').length,
    skipped: testResults.filter((r) => r.status === 'skip').length,
    vacuous: testResults.filter((r) => r.status === 'vacuous').length,
    results: testResults,
    compilers,
    verdict,
    harness: { faults, emptyRun },
  };
}

// ---------------------------------------------------------------------------
// Markdown formatter
// ---------------------------------------------------------------------------

/** Render a ConformanceReport as Markdown suitable for CI comments or logs. */
export function formatReportAsMarkdown(report: ConformanceReport): string {
  const lines: string[] = [];

  lines.push('# Rúnar Conformance Test Report');
  lines.push('');
  lines.push(`**Date:** ${report.timestamp}`);
  lines.push(`**Total:** ${report.totalTests} | **Passed:** ${report.passed} | **Failed:** ${report.failed} | **Skipped:** ${report.skipped} | **Vacuous:** ${report.vacuous}`);
  if (report.verdict !== undefined) {
    lines.push(`**Verdict:** ${report.verdict}`);
  }
  lines.push('');

  // F-0733: a run whose subprocesses died, or that evaluated nothing, did not
  // measure parity; say so in the saved report, not only on stderr.
  const faults = report.harness?.faults ?? [];
  if (faults.length > 0 || report.harness?.emptyRun) {
    lines.push('## Harness Faults');
    lines.push('');
    lines.push('These are NOT conformance results: the runner could not obtain a verdict from the tier(s) below, so this run proves nothing about cross-tier parity either way.');
    lines.push('');
    for (const f of faults) {
      lines.push(`- [${f.kind}] ${f.detail}`);
    }
    if (report.harness?.emptyRun) lines.push('- no fixture was evaluated');
    lines.push('');
  }

  // Compiler availability table
  lines.push('## Compilers');
  lines.push('');
  lines.push('| Compiler | Available | Tests Run | Succeeded | Excluded | Skipped | Failed To Start | Avg Duration |');
  lines.push('|----------|-----------|-----------|-----------|----------|---------|-----------------|-------------|');
  for (const c of report.compilers) {
    const available = c.available ? 'Yes' : 'No';
    const avgMs = c.averageDurationMs > 0 ? `${c.averageDurationMs.toFixed(1)}ms` : '-';
    lines.push(`| ${c.name} | ${available} | ${c.testsRun} | ${c.testsSucceeded} | ${c.excluded ?? '-'} | ${c.skipped ?? '-'} | ${c.failedToStart ?? '-'} | ${avgMs} |`);
  }
  lines.push('');

  // Results table
  lines.push('## Test Results');
  lines.push('');
  lines.push('| Test | Status | IR Match | Script Match | Errors |');
  lines.push('|------|--------|----------|-------------|--------|');
  for (const r of report.results) {
    const statusIcon = r.status === 'pass' ? 'PASS' : r.status === 'fail' ? 'FAIL' : r.status === 'vacuous' ? 'VACUOUS' : 'SKIP';
    const irMatch = r.irMatch ? 'Yes' : 'No';
    const scriptMatch = r.scriptMatch ? 'Yes' : 'No';
    const errors = r.errors.length > 0 ? r.errors.join('; ') : '-';
    lines.push(`| ${r.testName} | ${statusIcon} | ${irMatch} | ${scriptMatch} | ${errors} |`);
  }
  lines.push('');

  // Timing details
  lines.push('## Timing Details');
  lines.push('');
  lines.push('| Test | TS (ms) | Go (ms) | Rust (ms) | Python (ms) | Zig (ms) | Ruby (ms) |');
  lines.push('|------|---------|---------|-----------|-------------|----------|-----------|');
  for (const r of report.results) {
    const ts = r.timings.ts !== undefined ? r.timings.ts.toFixed(1) : '-';
    const go = r.timings.go !== undefined ? r.timings.go.toFixed(1) : '-';
    const rust = r.timings.rust !== undefined ? r.timings.rust.toFixed(1) : '-';
    const python = r.timings.python !== undefined ? r.timings.python.toFixed(1) : '-';
    const zig = r.timings.zig !== undefined ? r.timings.zig.toFixed(1) : '-';
    const ruby = r.timings.ruby !== undefined ? r.timings.ruby.toFixed(1) : '-';
    lines.push(`| ${r.testName} | ${ts} | ${go} | ${rust} | ${python} | ${zig} | ${ruby} |`);
  }
  lines.push('');

  // Failure details
  const failures = report.results.filter((r) => r.status === 'fail');
  if (failures.length > 0) {
    lines.push('## Failure Details');
    lines.push('');
    for (const f of failures) {
      lines.push(`### ${f.testName}`);
      lines.push('');
      for (const err of f.errors) {
        lines.push(`- ${err}`);
      }
      lines.push('');
    }
  }

  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// JSON formatter
// ---------------------------------------------------------------------------

/** Render a ConformanceReport as formatted JSON for machine consumption. */
export function formatReportAsJSON(report: ConformanceReport): string {
  return JSON.stringify(report, null, 2);
}

// ---------------------------------------------------------------------------
// Console formatter (for terminal output)
// ---------------------------------------------------------------------------

/** Print a colorized summary to the console. */
export function printReportToConsole(report: ConformanceReport): void {
  const RESET = '\x1b[0m';
  const GREEN = '\x1b[32m';
  const RED = '\x1b[31m';
  const YELLOW = '\x1b[33m';
  const BOLD = '\x1b[1m';
  const DIM = '\x1b[2m';

  console.log('');
  console.log(`${BOLD}Rúnar Conformance Test Report${RESET}`);
  console.log(`${DIM}${report.timestamp}${RESET}`);
  console.log('');

  // Compiler info
  for (const c of report.compilers) {
    const status = c.available ? `${GREEN}available${RESET}` : `${DIM}not found${RESET}`;
    console.log(`  ${c.name}: ${status}`);
  }
  console.log('');

  // Per-test results
  for (const r of report.results) {
    let icon: string;
    let color: string;
    switch (r.status) {
      case 'pass':
        icon = 'PASS';
        color = GREEN;
        break;
      case 'fail':
        icon = 'FAIL';
        color = RED;
        break;
      case 'skip':
        icon = 'SKIP';
        color = YELLOW;
        break;
      case 'vacuous':
        icon = 'VACUOUS';
        color = YELLOW;
        break;
    }
    const timing = r.timings.ts !== undefined ? `${DIM}(${r.timings.ts.toFixed(0)}ms)${RESET}` : '';
    console.log(`  ${color}${icon}${RESET} ${r.testName} ${timing}`);
    if (r.vacuousReason) {
      console.log(`       ${YELLOW}${r.vacuousReason}${RESET}`);
    }

    if (r.errors.length > 0) {
      for (const err of r.errors) {
        console.log(`       ${RED}${err}${RESET}`);
      }
    }
  }

  // Summary
  console.log('');
  const passColor = report.passed > 0 ? GREEN : DIM;
  const failColor = report.failed > 0 ? RED : DIM;
  const skipColor = report.skipped > 0 ? YELLOW : DIM;
  const vacuousColor = report.vacuous > 0 ? YELLOW : DIM;
  console.log(
    `${BOLD}Summary:${RESET} ` +
    `${passColor}${report.passed} passed${RESET}, ` +
    `${failColor}${report.failed} failed${RESET}, ` +
    `${skipColor}${report.skipped} skipped${RESET}, ` +
    `${vacuousColor}${report.vacuous} vacuous${RESET} ` +
    `(${report.totalTests} total)`,
  );

  if (report.verdict === 'harness-failure') {
    console.log('');
    console.log(
      `${BOLD}${RED}Verdict: HARNESS FAILURE${RESET} — ` +
      `${report.harness?.faults.length ?? 0} compiler subprocess fault(s)` +
      `${report.harness?.emptyRun ? ', no fixture evaluated' : ''}; this run measured no parity verdict.`,
    );
  }

  // R-103: a run that never exercised a tier must not be mistakable for full
  // coverage. The runner only hard-fails on a missing toolchain in CI (or when
  // RUNAR_CONFORMANCE_STRICT is set); everywhere else the summary has to say
  // out loud which tiers contributed nothing.
  // F-0781: a tier whose every excluded row was a fixture-allowlist exclusion
  // was not exercised on purpose (e.g. a Go-only fixture); that is not a missing
  // toolchain and is reported on its own line.
  const allowlistOnly = (c: CompilerInfo): boolean =>
    !c.available && c.testsRun === 0 && (c.failedToStart ?? 0) === 0 &&
    (c.excluded ?? 0) > 0 && c.allowlistExcluded === c.excluded;
  const notWanted = report.compilers.filter(allowlistOnly).map((c) => c.name);
  const absent = report.compilers.filter((c) => !c.available && !allowlistOnly(c)).map((c) => c.name);
  if (notWanted.length > 0) {
    console.log('');
    console.log(
      `  Not run, excluded by the fixtures' compilers allowlist (not missing): ` +
      `${BOLD}${notWanted.join(', ')}${RESET}.`,
    );
  }
  if (absent.length > 0) {
    console.log('');
    console.log(
      `${BOLD}${YELLOW}INCOMPLETE COVERAGE:${RESET} ` +
      `${absent.length} of ${report.compilers.length} tiers produced no results: ` +
      `${BOLD}${absent.join(', ')}${RESET}.`,
    );
    console.log(
      `  This run covers ${report.compilers.length - absent.length} tiers, not ${report.compilers.length}. ` +
      `Set RUNAR_CONFORMANCE_STRICT=1 to exit non-zero instead.`,
    );
  }
  console.log('');
}
