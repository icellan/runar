/**
 * SCOPE (testing-gap remediation, plan design principle P8): this fuzzer is
 * HORIZONTAL — its oracle is TIER AGREEMENT, not correctness. Seven tiers that
 * share one bug agree with each other perfectly and this mode stays green;
 * both 2026-08 fund-safety bugs were of exactly that shape. It is necessary and
 * it is NOT fund-safety-complete on its own. The absolute oracles are
 * `--execute` / `--tri-modal` (stateless fragments) and `--spend-oracle`
 * (full deploy->call transaction context + an independent post-state pin).
 * See `conformance/fuzzer/README.md`.
 */

/**
 * IR-based differential fuzzer.
 *
 * Uses the language-neutral generator in `runar-testing/src/fuzzer/` to produce
 * richer contracts than the legacy string-based generator (multiple property
 * types, stateful contracts, built-in calls, if/else bodies, and so on) and
 * then feeds the rendered source through every available compiler.
 *
 * Two rendering strategies:
 *   - "ts"     — render to TypeScript once; every compiler parses the same .runar.ts
 *                (exercises the 6 compiler back-ends with the same front-end input).
 *   - "native" — render each compiler's native source format (.runar.ts, .runar.go,
 *                .runar.rs, .runar.py, etc.) — exercises each compiler's frontend too.
 *                Also renders `.runar.sol` and `.runar.move`, which are no compiler's
 *                native format, and feeds both to every compiler (F-1763).
 */
import fc from 'fast-check';
import { writeFileSync, mkdirSync, mkdtempSync, existsSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';

import {
  arbGeneratedContract,
  arbGeneratedStatefulContract,
  arbGeneratedContractWideLoops,
  arbGeneratedStatefulContractWideLoops,
  withExtraKinds,
  renderTypeScript,
  renderGo,
  renderRust,
  renderPython,
  renderZig,
  renderRuby,
  renderJava,
  RENDERERS,
  FORMAT_EXTENSIONS,
} from '../../packages/runar-testing/src/fuzzer/index.js';
import type { GeneratedContract } from '../../packages/runar-testing/src/fuzzer/index.js';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type CompilerName = 'ts' | 'go' | 'rust' | 'python' | 'zig' | 'ruby' | 'java';
export type RenderStrategy = 'ts' | 'native';

/** Formats that are no tier's native one; `native` feeds them to every tier. */
const SHARED_FORMATS = ['sol', 'move'] as const;
type SharedFormat = (typeof SHARED_FORMATS)[number];

/**
 * One (tier, source format) pair of a run: the tier's own name for the source
 * the render strategy gives it, `<tier>-sol` / `<tier>-move` for the shared
 * formats (F-1763).
 */
export type LaneName = CompilerName | `${CompilerName}-${SharedFormat}`;

export interface Lane {
  name: LaneName;
  compiler: CompilerName;
  /** Set for a shared-format lane. */
  format?: SharedFormat;
}

/** The lanes a run requests for `compilers` under `strategy`, grouped by tier. */
export function lanesFor(compilers: readonly CompilerName[], strategy: RenderStrategy): Lane[] {
  return compilers.flatMap((compiler): Lane[] => [
    { name: compiler, compiler },
    ...(strategy === 'native'
      ? SHARED_FORMATS.map((format): Lane => ({ name: `${compiler}-${format}`, compiler, format }))
      : []),
  ]);
}

export interface IRFuzzerOptions {
  seed?: number;
  compilers?: CompilerName[];
  verbose?: boolean;
  /** Compare final hex script instead of IR. */
  compareHex?: boolean;
  /** Include stateful contracts in the generated distribution. */
  includeStateful?: boolean;
  /**
   * Opt-in (N-400): also draw `addRawOutput`, `addDataOutput` (stateful only)
   * and a call to a private helper method — the kinds no other mode reaches.
   * Off by default so the fixed-seed corpora of the CI gates stay unchanged.
   */
  extraKinds?: boolean;
  /** How each compiler should receive its source — shared TS or per-language. */
  renderStrategy?: RenderStrategy;
  /** Directory to save failing cases. */
  findingsDir?: string;
  /**
   * Tiers that MUST have compiled at least one program. A tier that produced
   * nothing for the whole run is a FAILURE, not a smaller run.
   *
   * Without this the harness degrades silently. `everProduced` exists to tell
   * "this compiler is not installed" from "this compiler rejected THIS
   * program", so a tier whose binary is present but which rejects or crashes
   * on ALL N generated programs never enters the set, is filtered out of every
   * divergence report, leaves `match` true, and the run prints
   * "N programs, 0 mismatches" and exits 0 — a seven-tier gate reporting
   * success having compared six. Same rule, same wording, as
   * `canonical-json-differential.ts`'s `requireTiers`.
   *
   * Defaults (in the CLI) to the requested `compilers`. Pass an empty array to
   * opt out for an exploratory local run. A required tier is required in every
   * lane the render strategy gives it, so a `.runar.sol` frontend that refuses
   * the whole corpus fails too.
   */
  requireTiers?: readonly CompilerName[];
  /**
   * Constant folding OFF (default, `true`) passes `--disable-constant-folding`
   * to every tier and `disableConstantFolding: true` to the in-process TS tier,
   * matching the checked-in goldens. `false` is the fold-ON mode (N-399): the
   * flag is omitted everywhere so every tier runs its default pipeline, folder
   * included, on the same rendered source. Requires `compareHex`: the ANF-depth
   * compare is taken straight out of the frontends, and whether that ANF is
   * pre- or post-fold is not uniform across tiers, so a fold-ON ANF compare
   * would not be a like-for-like check.
   */
  disableConstantFolding?: boolean;
}

/** What one program's run told us about tier PRESENCE (not about bytes). */
export interface IRProgramOutcome {
  /** Tiers that emitted output for this program. */
  received: readonly LaneName[];
  /** Tiers that emitted nothing — rejected it, crashed, or are not installed. */
  failed: readonly LaneName[];
}

export interface IRRunClassification {
  perProgram: { match: boolean; details?: string }[];
  /** Tiers that produced output for at least one program in the WHOLE run. */
  everProduced: LaneName[];
  requiredTiers: LaneName[];
  /** Required tiers that were never requested, or produced nothing all run. */
  missingRequiredTiers: LaneName[];
  /** Programs every tier rejected — tiers agree, reported not failed. */
  allRejectedCount: number;
  /** Programs where a multi-tier run left a single survivor: no comparison. */
  noComparisonCount: number;
}

/**
 * Decide, ONCE and at the END of a run, what each program's tier presence
 * means. Doing this inside the program loop is what made `everProduced` a
 * prefix set: a tier that rejected program 0 and accepted program 1 was not
 * flagged on program 0, because at that instant nothing had yet proved the
 * tier was installed.
 */
export function classifyIRRun(args: {
  programs: readonly IRProgramOutcome[];
  compilers: readonly LaneName[];
  requireTiers: readonly LaneName[];
}): IRRunClassification {
  const { programs, compilers, requireTiers } = args;

  const everProducedSet = new Set<LaneName>();
  for (const p of programs) for (const c of p.received) everProducedSet.add(c);

  // "Not compared" has two causes and both must fail: the tier was never
  // requested, or it was requested and never produced anything.
  const missingRequiredTiers = requireTiers.filter(
    (t) => !compilers.includes(t) || !everProducedSet.has(t),
  );

  let allRejectedCount = 0;
  let noComparisonCount = 0;
  const perProgram = programs.map((p) => {
    if (p.received.length === 0) {
      allRejectedCount++;
      return { match: true };
    }

    const reasons: string[] = [];
    const rejected = p.failed.filter((c) => everProducedSet.has(c));
    if (rejected.length > 0) {
      reasons.push(
        `rejected by ${rejected.join(', ')} but accepted by ${p.received.join(', ')}`,
      );
    }
    // A multi-tier run that left one survivor compared nothing.
    if (compilers.length >= 2 && p.received.length === 1) {
      noComparisonCount++;
      reasons.push(`only ${p.received[0]} compiled it — no cross-tier comparison was made`);
    }
    return reasons.length > 0 ? { match: false, details: reasons.join('; ') } : { match: true };
  });

  return {
    perProgram,
    everProduced: [...everProducedSet],
    requiredTiers: [...requireTiers],
    missingRequiredTiers: [...missingRequiredTiers],
    allRejectedCount,
    noComparisonCount,
  };
}

export interface IRDifferentialReport {
  results: IRDifferentialResult[];
  mismatchCount: number;
  allRejectedCount: number;
  noComparisonCount: number;
  everProduced: LaneName[];
  requiredTiers: LaneName[];
  /**
   * Required tiers that were never requested, or produced output on ZERO
   * programs. Non-empty means the run PROVED NOTHING about those tiers and the
   * caller must fail.
   */
  missingRequiredTiers: LaneName[];
  /**
   * Fold-ON runs only (0 otherwise): programs whose in-process TS bytes
   * differ between folding ON and OFF. 0 on a fold-ON run means the folder
   * changed nothing that was compared, i.e. the run was fold-OFF under another
   * name (N-003's failure mode) and the caller must fail it. Counted only when
   * the `ts` tier is in the run.
   */
  foldedPrograms: number;
}

export interface IRDifferentialResult {
  contractName: string;
  /** Rendered source(s) that were fed into each compiler (keyed by lane). */
  sources: Partial<Record<LaneName, string>>;
  outputs: Partial<Record<LaneName, string>>;
  match: boolean;
  mismatchDetails?: string;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const ROOT = resolve(__dirname, '../..');

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

const TS_EXT = '.runar.ts';

/** Per-compiler extension + renderer for the "native" strategy. */
const NATIVE_RENDERERS: Record<CompilerName, { ext: string; render: (c: GeneratedContract) => string }> = {
  ts: { ext: '.runar.ts', render: renderTypeScript },
  go: { ext: '.runar.go', render: renderGo },
  rust: { ext: '.runar.rs', render: renderRust },
  python: { ext: '.runar.py', render: renderPython },
  zig: { ext: '.runar.zig', render: renderZig },
  ruby: { ext: '.runar.rb', render: renderRuby },
  java: { ext: '.runar.java', render: renderJava },
};

/**
 * The Java compiler parses all 9 .runar.* formats (TS, Sol, Move, Go, Rust,
 * Python, Zig, Ruby, Java) just like the other 6 compilers. We could in
 * principle feed it the shared .runar.ts source under the 'ts' render
 * strategy, but routing Java through `renderJava` is simpler and more
 * reliable: the dedicated Java renderer produces .runar.java that exercises
 * the Java frontend's primary path and avoids any TS-parser quirks specific
 * to the Java tier. So Java always gets its own rendered source regardless
 * of the chosen strategy, plus the shared formats under `native`.
 */
function renderForCompiler(
  compiler: CompilerName,
  contract: GeneratedContract,
  strategy: RenderStrategy,
  format?: SharedFormat,
): { source: string; ext: string } {
  if (format) {
    return { source: RENDERERS[format](contract), ext: FORMAT_EXTENSIONS[format] };
  }
  if (compiler === 'java') {
    return { source: renderJava(contract), ext: '.runar.java' };
  }
  if (strategy === 'ts') {
    return { source: renderTypeScript(contract), ext: TS_EXT };
  }
  const { ext, render } = NATIVE_RENDERERS[compiler];
  return { source: render(contract), ext };
}

// ---------------------------------------------------------------------------
// Compiler invocation
// ---------------------------------------------------------------------------

function runProcess(cmd: string, args: string[], opts: { cwd?: string; timeout?: number } = {}): string | null {
  try {
    return execFileSync(cmd, args, {
      timeout: opts.timeout ?? 20_000,
      encoding: 'utf-8',
      cwd: opts.cwd ?? ROOT,
      stdio: ['pipe', 'pipe', 'pipe'],
    }).trim();
  } catch {
    return null;
  }
}

function findBinary(relative: string): string | null {
  const candidate = resolve(ROOT, relative);
  try {
    execFileSync(candidate, ['--help'], { stdio: 'pipe', timeout: 5000 });
    return candidate;
  } catch {
    return null;
  }
}

/**
 * Find the Java compiler shaded jar, mirroring the Go / Rust / Ruby
 * discovery pattern in `conformance/runner/runner.ts:findJavaBinary`.
 *
 * Accepts either the canonical `runar-java.jar` launcher or the versioned
 * `runar-java-compiler-<version>.jar` Gradle produces by default.
 *
 * Returns the absolute jar path (caller invokes `java -jar <path>`) or null
 * when no jar is on disk or no `java` executable is reachable.
 */
function findJavaJar(): string | null {
  const libsDir = resolve(ROOT, 'compilers/java/build/libs');
  if (!existsSync(libsDir)) return null;
  try {
    execFileSync('java', ['-version'], { stdio: 'pipe', timeout: 5000 });
  } catch {
    return null;
  }
  const preferred = join(libsDir, 'runar-java.jar');
  if (existsSync(preferred)) return preferred;
  try {
    const entries = readdirSync(libsDir);
    for (const entry of entries) {
      if (entry.startsWith('runar-java-compiler-') && entry.endsWith('.jar')) {
        return join(libsDir, entry);
      }
    }
  } catch { /* ignore */ }
  return null;
}

interface CompilerDispatch {
  name: CompilerName;
  /** Run the compiler on the file, returning hex/IR on stdout or null on failure. */
  run: (file: string, hex: boolean) => string | null;
}

/**
 * The `--source` argument tail every native tier receives. Fold-OFF appends
 * `--disable-constant-folding`; fold-ON (N-399) omits it, so the tier runs its
 * default pipeline with the constant folder enabled.
 */
export function sourceArgs(file: string, hex: boolean, disableConstantFolding: boolean): string[] {
  return [
    '--source', file,
    hex ? '--hex' : '--emit-ir',
    ...(disableConstantFolding ? ['--disable-constant-folding'] : []),
  ];
}

function dispatch(disableConstantFolding: boolean): Record<CompilerName, CompilerDispatch> {
  const go = findBinary('compilers/go/runar-go');
  const rust = findBinary('compilers/rust/target/release/runar-compiler-rust');
  const zig = findBinary('compilers/zig/zig-out/bin/runar-zig');
  const rubyScript = resolve(ROOT, 'compilers/ruby/bin/runar-compiler-ruby');
  const hasRuby = existsSync(rubyScript) && (() => {
    try {
      execFileSync('ruby', ['--version'], { stdio: 'pipe', timeout: 5000 });
      return true;
    } catch { return false; }
  })();
  const javaJar = findJavaJar();

  return {
    ts: {
      name: 'ts',
      run: (file, hex) => tsCompileRun(file, hex, disableConstantFolding),
    },
    go: {
      name: 'go',
      run: (file, hex) => {
        if (!go) return null;
        return runProcess(go, sourceArgs(file, hex, disableConstantFolding));
      },
    },
    rust: {
      name: 'rust',
      run: (file, hex) => {
        if (!rust) return null;
        return runProcess(rust, sourceArgs(file, hex, disableConstantFolding));
      },
    },
    python: {
      name: 'python',
      run: (file, hex) =>
        runProcess('python3', [
          '-m', 'runar_compiler',
          ...sourceArgs(file, hex, disableConstantFolding),
        ], { cwd: resolve(ROOT, 'compilers/python') }),
    },
    zig: {
      name: 'zig',
      run: (file, hex) => {
        if (!zig) return null;
        return runProcess(zig, sourceArgs(file, hex, disableConstantFolding));
      },
    },
    ruby: {
      name: 'ruby',
      run: (file, hex) => {
        if (!hasRuby) return null;
        return runProcess('ruby', [rubyScript, ...sourceArgs(file, hex, disableConstantFolding)]);
      },
    },
    java: {
      name: 'java',
      run: (file, hex) => {
        if (!javaJar) return null;
        return runProcess('java', [
          '-jar', javaJar,
          ...sourceArgs(file, hex, disableConstantFolding),
        ]);
      },
    },
  };
}

// ---------------------------------------------------------------------------
// TypeScript compilation (via dynamic import of runar-compiler)
// ---------------------------------------------------------------------------

type RunarCompileFn = (
  source: string,
  options?: { fileName?: string; disableConstantFolding?: boolean },
) => {
  success: boolean;
  anf?: unknown;
  artifact?: { script?: string };
};

let _cachedCompile: RunarCompileFn | null | undefined;

async function loadTsCompile(): Promise<RunarCompileFn | null> {
  if (_cachedCompile !== undefined) return _cachedCompile;
  try {
    const srcEntry = resolve(ROOT, 'packages/runar-compiler/src/index.ts');
    const mod = (await import(pathToFileURL(srcEntry).href)) as Record<string, unknown>;
    if (typeof mod.compile === 'function') {
      _cachedCompile = mod.compile as RunarCompileFn;
      return _cachedCompile;
    }
  } catch {
    // fall through
  }
  _cachedCompile = null;
  return _cachedCompile;
}

function tsCompileRun(file: string, hex: boolean, disableConstantFolding: boolean): string | null {
  // This path is sync-by-contract; use a cached loaded compile fn.
  const compile = _cachedCompile;
  if (!compile) return null;
  try {
    const source = readFileSync(file, 'utf-8');
    const result = compile(source, { fileName: file, disableConstantFolding });
    // PIPELINE-DEPTH SYMMETRY (2026-08-06). The native tiers answer `--emit-ir`
    // straight out of the frontend: their ANF is produced and printed WITHOUT
    // ever running stack lowering or emit. `compile()` has no stop-at-ANF
    // option, so it always runs the full pipeline — and used to return null
    // here whenever a LATER pass failed. The result was a phantom finding:
    // any stack-lowering defect in a generated contract was reported as
    // "rejected by ts but accepted by go, rust, python, zig, ruby, java" even
    // though the other six had simply never reached the failing pass.
    // (The widened branch corpus hit this on its first run.) `compile()` does
    // return the ANF alongside the failure, so in ANF-compare mode we use it
    // and match the natives' depth exactly.
    //
    // The corollary is that ANF-compare mode gates FRONTEND parity only, in
    // every tier. Stack lowering and emit are gated by `--hex`, which drives
    // all seven tiers end to end.
    if (hex) {
      if (!result.success) return null;
      return result.artifact?.script ?? null;
    }
    if (!result.anf) return null;
    // JSON.stringify can't serialise BigInt values directly (the TS ANF pass
    // emits bigint literal values as native BigInt). Match what the other
    // compilers emit on stdout — bigints as bare JSON numbers — so the
    // cross-compiler diff stays sensible.
    return stringifyWithBigint(result.anf);
  } catch (e) {
    if (process.env.FUZZ_DEBUG) console.error('ts-compile throw:', (e as Error).message);
    return null;
  }
}


function stringifyWithBigint(value: unknown): string {
  return JSON.stringify(value, (_k, v) => {
    if (typeof v === 'bigint') {
      // Match Go/Rust/Python/Java JCS: bare integer when representable, else
      // a decimal string. Bitcoin-sized constants are well within safe
      // integer range for fuzzer-generated contracts, but keep the fallback.
      if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) {
        return Number(v);
      }
      return v.toString();
    }
    return v;
  });
}

// ---------------------------------------------------------------------------
// Comparison helpers
// ---------------------------------------------------------------------------

/**
 * Recursively sort object keys so two tiers that emit the same ANF in a
 * different key order compare equal.
 *
 * The previous implementation was `JSON.stringify(obj, Object.keys(obj).sort(), 2)`.
 * An ARRAY second argument to `JSON.stringify` is not a key ordering — it is a
 * property ALLOW-LIST, applied at EVERY nesting depth. Seeded with the ROOT's
 * keys (`contractName`, `methods`, `properties`), it deleted every key that did
 * not happen to share a name with a root key, at every level: each method
 * serialised as `{}` and each property as `{}`. ANF-compare mode was therefore
 * asserting little beyond "the tiers agree on the contract name and on how many
 * methods there are" — which is why it never saw the readonly-rendering split
 * that `--hex` surfaced immediately (see the READONLY PARITY note in
 * `packages/runar-testing/src/fuzzer/renderers.ts`).
 */
function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      // `sourceLoc` carries {file, line, column} back to the ORIGINATING source.
      // Under `--render native` every tier compiles a DIFFERENT file, so these
      // legitimately differ and say nothing about ANF parity. (Source-map
      // fidelity has its own tests; it is not what this differential gates.)
      if (k === 'sourceLoc') continue;
      out[k] = sortKeysDeep((value as Record<string, unknown>)[k]);
    }
    return out;
  }
  return value;
}

function canonicalizeJson(s: string): string {
  try {
    return JSON.stringify(sortKeysDeep(JSON.parse(s)), null, 2);
  } catch {
    return s;
  }
}

function normalizeOutput(output: string, compareHex: boolean): string {
  return compareHex ? output.trim().toLowerCase() : canonicalizeJson(output);
}

// ---------------------------------------------------------------------------
// Findings persistence
// ---------------------------------------------------------------------------

function saveFinding(
  findingsDir: string,
  result: IRDifferentialResult,
  programIndex: number,
): void {
  // F-0780: a millisecond timestamp alone collides when findings are saved in
  // one tight loop (the second would silently overwrite the first). The program
  // index is unique within a run and the pid separates concurrent runs that
  // share a findings directory (same as anf-differential.ts, N-228).
  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const dir = join(findingsDir, `${ts}-${process.pid}-${programIndex}`);
  mkdirSync(dir, { recursive: true });

  for (const [compiler, source] of Object.entries(result.sources)) {
    if (source) writeFileSync(join(dir, `source-${compiler}.txt`), source, 'utf-8');
  }
  for (const [compiler, output] of Object.entries(result.outputs)) {
    if (output !== undefined) writeFileSync(join(dir, `output-${compiler}.txt`), output, 'utf-8');
  }
  writeFileSync(
    join(dir, 'finding.json'),
    JSON.stringify(
      {
        timestamp: ts,
        contractName: result.contractName,
        mismatchDetails: result.mismatchDetails,
      },
      null,
      2,
    ),
    'utf-8',
  );
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

export async function runIRDifferentialFuzzing(
  numPrograms: number,
  options: IRFuzzerOptions = {},
): Promise<IRDifferentialReport> {
  const compilers = options.compilers ?? ['ts', 'go', 'rust', 'python', 'zig', 'ruby', 'java'];
  const strategy: RenderStrategy = options.renderStrategy ?? 'ts';
  const compareHex = options.compareHex ?? true;
  const disableConstantFolding = options.disableConstantFolding ?? true;
  if (!disableConstantFolding && !compareHex) {
    throw new Error(
      'ir-differential: fold-ON requires compareHex (--hex). The ANF-depth compare reads each ' +
        "frontend's ANF, which is not uniformly post-fold across tiers.",
    );
  }
  const verbose = options.verbose ?? false;
  const findingsDir = options.findingsDir ?? join(__dirname, '..', 'fuzz-findings-ir');

  // F-0780: a private directory per run. The per-compiler temp sources used to
  // be written under fixed names (`fuzz-<compiler><ext>`) in one shared
  // directory, so two runs sharing a checkout overwrote each other's source
  // between the write and the compiler reading it.
  const tmpRoot = join(__dirname, '..', '.tmp', 'fuzz-ir');
  mkdirSync(tmpRoot, { recursive: true });
  const tmpDir = mkdtempSync(join(tmpRoot, `run-${process.pid}-`));

  // Load the TS compiler once; subsequent iterations reuse the cached fn.
  if (compilers.includes('ts')) await loadTsCompile();

  // Countdown and closed-bound loops (F-300) have no native Go / Rust / Python /
  // Zig / Ruby surface form, so only the `ts` strategy (TypeScript source for
  // six tiers, `renderJava` for Java) can feed them to every tier. The `native`
  // strategy keeps the ascending unit-step subset its renderers can express.
  const wide = strategy === 'ts';
  const statelessArb = wide ? arbGeneratedContractWideLoops : arbGeneratedContract;
  const statefulArb = wide ? arbGeneratedStatefulContractWideLoops : arbGeneratedStatefulContract;
  const baseArb = options.includeStateful ? fc.oneof(statelessArb, statefulArb) : statelessArb;
  const arb = options.extraKinds ? withExtraKinds(baseArb) : baseArb;

  const contracts = fc.sample(arb, { numRuns: numPrograms, seed: options.seed });
  const compilerMap = dispatch(disableConstantFolding);
  let foldedPrograms = 0;
  const lanes = lanesFor(compilers, strategy);
  const requireTiers = lanesFor(options.requireTiers ?? compilers, strategy).map((l) => l.name);
  const results: IRDifferentialResult[] = [];
  // Tier PRESENCE per program. It is classified after the loop, against the
  // complete `everProduced` set — see `classifyIRRun`.
  const outcomes: IRProgramOutcome[] = [];

  for (let i = 0; i < contracts.length; i++) {
    const contract = contracts[i]!;
    const sources: Partial<Record<LaneName, string>> = {};
    const outputs: Partial<Record<LaneName, string>> = {};
    const failed: LaneName[] = [];

    if (verbose) console.log(`\n--- IR Fuzz program ${i + 1}/${contracts.length}: ${contract.name} ---`);

    for (const { name: lane, compiler, format } of lanes) {
      const { source, ext } = renderForCompiler(compiler, contract, strategy, format);
      sources[lane] = source;

      const tmpFile = join(tmpDir, `fuzz-${compiler}${ext}`);
      writeFileSync(tmpFile, source, 'utf-8');

      const raw = compilerMap[compiler].run(tmpFile, compareHex);
      if (raw === null) {
        if (verbose) console.log(`    ${lane}: (no output)`);
        failed.push(lane);
        continue;
      }
      outputs[lane] = normalizeOutput(raw, compareHex);
      if (lane === 'ts' && !disableConstantFolding) {
        const unfolded = tsCompileRun(tmpFile, compareHex, true);
        if (unfolded !== null && normalizeOutput(unfolded, compareHex) !== outputs[lane]) foldedPrograms++;
      }
      if (verbose) console.log(`    ${lane}: ${outputs[lane]!.slice(0, 60)}${outputs[lane]!.length > 60 ? '...' : ''}`);
    }

    const received = Object.entries(outputs) as Array<[LaneName, string]>;
    let mismatchDetails: string | undefined;

    if (received.length >= 2) {
      // Emit every pairwise divergence (not just the first) so a multi-compiler
      // split — e.g. Java vs TS/Go/Rust — is immediately legible in the log.
      const [refName, refOutput] = received[0]!;
      const mismatches: string[] = [];
      for (let j = 1; j < received.length; j++) {
        const [otherName, otherOutput] = received[j]!;
        if (refOutput !== otherOutput) {
          mismatches.push(`${refName} vs ${otherName}`);
        }
      }
      if (mismatches.length > 0) {
        mismatchDetails = `Output mismatch: ${mismatches.join(', ')}`;
      }
    }

    outcomes.push({ received: received.map(([n]) => n), failed: [...failed] });
    results.push({
      contractName: contract.name,
      sources,
      outputs,
      // Filled in after the loop, once tier presence can be judged against the
      // whole run rather than a prefix of it.
      match: true,
      mismatchDetails,
    });
  }

  rmSync(tmpDir, { recursive: true, force: true });

  // Tier presence is judged ONCE, here, against the complete run. A tier that
  // produced nothing at all is a missing tier, not an absent toolchain we get
  // to ignore.
  const classification = classifyIRRun({ programs: outcomes, compilers: lanes.map((l) => l.name), requireTiers });

  let mismatchCount = 0;
  for (let i = 0; i < results.length; i++) {
    const result = results[i]!;
    const verdict = classification.perProgram[i]!;
    const parts = [result.mismatchDetails, verdict.details].filter(Boolean);
    result.match = verdict.match && !result.mismatchDetails;
    result.mismatchDetails = parts.length > 0 ? parts.join('; ') : undefined;

    if (!result.match) {
      mismatchCount++;
      if (verbose) console.log(`  MISMATCH (${result.contractName}): ${result.mismatchDetails}`);
      saveFinding(findingsDir, result, i);
    }
  }

  console.log('');
  console.log(
    `IR differential fuzzing complete: ${contracts.length} programs, ${mismatchCount} mismatches` +
      (classification.allRejectedCount > 0
        ? `, ${classification.allRejectedCount} rejected by every tier`
        : ''),
  );
  if (!disableConstantFolding) {
    console.log(`  Folded: ${foldedPrograms} program(s) whose TS bytes folding changed`);
  }
  console.log(
    `  Tiers that compiled at least one program: ${classification.everProduced.join(', ') || '(none)'}`,
  );
  if (classification.noComparisonCount > 0) {
    console.log(
      `  Programs with a single surviving tier (no comparison made): ${classification.noComparisonCount}`,
    );
  }

  return {
    results,
    mismatchCount,
    allRejectedCount: classification.allRejectedCount,
    noComparisonCount: classification.noComparisonCount,
    everProduced: classification.everProduced,
    requiredTiers: classification.requiredTiers,
    missingRequiredTiers: classification.missingRequiredTiers,
    foldedPrograms,
  };
}
